// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ReplicationAgent.h"

#include "DrsClient.h"

#include <QHostAddress>
#include <QHostInfo>
#include <QTimeZone>

#include <algorithm>

namespace {

// The slot a REPLTIMES bit addresses: 15-minute units counted from Sunday
// 00:00 UTC, 672 to the week.
int slotIndex(const QDateTime &utc)
{
    const QDateTime stamp = utc.toUTC();
    // QDate::dayOfWeek is Monday=1 .. Sunday=7; the schedule's week opens on
    // Sunday, so Sunday is day 0 here.
    const int daysSinceSunday = stamp.date().dayOfWeek() % 7;
    const int secondsOfDay =
        stamp.time().hour() * 3600 + stamp.time().minute() * 60 + stamp.time().second();
    return daysSinceSunday * 96 + secondsOfDay / ReplicationAgent::kSlotSeconds;
}

// Whether a source address can be dialled from here. A literal address needs no
// resolver; a name has to resolve before the connect, and a DSA name that only
// the peer's own DNS knows resolves nowhere else.
bool resolvesLocally(const QString &host)
{
    QHostAddress literal;
    if (literal.setAddress(host))
        return true;
    const QHostInfo info = QHostInfo::fromName(host);
    return info.error() == QHostInfo::NoError && !info.addresses().isEmpty();
}

bool bitSet(const QByteArray &schedule, int slot)
{
    // Within a byte the earliest slot is the most significant bit.
    const quint8 octet = quint8(schedule.at(slot / 8));
    return (octet & (0x80u >> (slot % 8))) != 0;
}

} // namespace

ReplicationAgent::ReplicationAgent(QObject *parent)
    : QObject(parent)
{
}

void ReplicationAgent::setSource(const QString &host, quint16 port)
{
    m_host = host;
    m_port = port;
    // A new source is announced on its own account, whether or not it falls
    // back to the same address the old one did.
    m_announcedFallback.clear();
}

void ReplicationAgent::setFallbackSource(const QString &host, quint16 port)
{
    m_fallbackHost = host;
    m_fallbackPort = port;
}

void ReplicationAgent::setCredentials(const QString &domain, const QString &user,
                                      const QString &password)
{
    m_domain = domain;
    m_user = user;
    m_password = password;
    m_credentialsSet = !user.isEmpty() && !password.isEmpty();
}

void ReplicationAgent::setRegistration(const QUuid &dsaGuid, const QString &dsaName)
{
    m_dsaGuid = dsaGuid;
    m_dsaName = dsaName;
    m_registrationSet = !dsaGuid.isNull() && !dsaName.isEmpty();
}

void ReplicationAgent::setNamingContext(const QString &dn)
{
    setNamingContexts(dn.isEmpty() ? QStringList() : QStringList{dn});
}

void ReplicationAgent::setNamingContexts(const QStringList &dns)
{
    m_ncs = dns;
    // A cursor belongs to the naming context whose USN space it counts, so one
    // dropped from the list takes its position with it rather than leaving a
    // value that a later re-add would resume from wrongly.
    for (auto it = m_cursors.begin(); it != m_cursors.end();) {
        if (!m_ncs.contains(it.key()))
            it = m_cursors.erase(it);
        else
            ++it;
    }
}

QString ReplicationAgent::source() const
{
    if (m_host.isEmpty())
        return QString();
    return QStringLiteral("%1:%2").arg(m_host).arg(m_port == 0 ? m_epmPort : m_port);
}

bool ReplicationAgent::slotAllowed(const QByteArray &schedule, const QDateTime &utc)
{
    if (schedule.size() != kScheduleBytes || !utc.isValid())
        return false;
    return bitSet(schedule, slotIndex(utc));
}

QDateTime ReplicationAgent::nextSlotStart(const QByteArray &schedule, const QDateTime &utc)
{
    if (schedule.size() != kScheduleBytes || !utc.isValid())
        return QDateTime();
    const qint64 seconds = utc.toUTC().toSecsSinceEpoch();
    // Start at the first boundary strictly after `utc`, then walk the 672 that
    // follow it: the same weekday next week addresses the same slot index, so
    // one pass covers every future slot the schedule can allow.
    qint64 boundary = seconds - (seconds % kSlotSeconds) + kSlotSeconds;
    for (int i = 0; i < kSlotsPerWeek; ++i, boundary += kSlotSeconds) {
        const QDateTime candidate = QDateTime::fromSecsSinceEpoch(boundary, QTimeZone::utc());
        if (bitSet(schedule, slotIndex(candidate)))
            return candidate;
    }
    return QDateTime();
}

qint64 ReplicationAgent::nextCycleDelayMs(const QByteArray &schedule, quint32 flags,
                                          int intervalSeconds, const QDateTime &utc)
{
    const qint64 fallback = qint64(qMax(1, intervalSeconds)) * 1000;
    if (!utc.isValid())
        return fallback;
    // MS-DRSR's REPS_FROM: the schedule identifies the intervals a cycle is
    // initiated in only when periodic replication is enabled, which is what
    // DRS_PER_SYNC says. Without it the cycle is event-driven, and for this
    // agent that is the configured interval.
    if ((flags & kDrsPerSync) == 0 || schedule.size() != kScheduleBytes)
        return fallback;
    const QDateTime next = nextSlotStart(schedule, utc);
    if (!next.isValid())
        return -1;
    return qMax<qint64>(1000, utc.toUTC().msecsTo(next));
}

int ReplicationAgent::pullOnce(QString *error)
{
    auto fail = [error](const QString &text) {
        if (error)
            *error = text;
        return -1;
    };

    if (m_host.isEmpty())
        return fail(QStringLiteral("no replication source configured"));
    if (m_ncs.isEmpty())
        return fail(QStringLiteral("no naming context configured"));
    if (!m_sink)
        return fail(QStringLiteral("no store to apply the changes to"));

    // The published name first; the configured partner when it does not resolve
    // here. The fallback is reported once, because a pull that follows it every
    // few seconds would otherwise say so every few seconds.
    QString host = m_host;
    quint16 port = m_port;
    const bool fellBack = !m_fallbackHost.isEmpty() && !resolvesLocally(m_host);
    if (fellBack) {
        host = m_fallbackHost;
        if (m_fallbackPort != 0)
            port = m_fallbackPort;
    }
    // The address the pull actually talks to, which is the one the summaries
    // below name: reporting the name a fallback replaced would describe a
    // connection that was never made.
    QString dialed = QStringLiteral("%1:%2").arg(host).arg(port == 0 ? m_epmPort : port);
    const QString announced = dialed;
    if (fellBack && m_announcedFallback != announced) {
        m_announcedFallback = announced;
        emit sourceUnresolved(m_host, announced);
    }

    // A stock DC publishes more partitions than this tree starts with — its DNS
    // application partitions, which the local root DSE cannot name. Ask the
    // source's root DSE once, best effort: a source that does not answer over
    // LDAP leaves the configured list alone rather than failing the pull — and
    // says so, because a pull that silently covers three partitions where the
    // source publishes five looks exactly like a source that has three.
    if (!m_askedNamingContexts) {
        m_askedNamingContexts = true;
        QStringList published = m_ncs;
        const QString suffix = m_ncs.value(0);
        QString rootDseError;
        if (!suffix.isEmpty()
            && DrsWire::fetchRootDseNamingContexts(host, m_ldapPort, suffix, &published,
                                                  &rootDseError)) {
            for (const QString &dn : published) {
                if (!m_ncs.contains(dn, Qt::CaseInsensitive))
                    m_ncs.append(dn);
            }
        } else if (!suffix.isEmpty()) {
            emit sourceNamingContextsUnread(
                host, m_ldapPort,
                rootDseError.isEmpty()
                    ? QStringLiteral("the root DSE named no naming context")
                    : rootDseError);
        }
    }

    DrsClient client;
    client.setPeer(host, port);
    client.setEpmPort(m_epmPort);
    if (m_credentialsSet)
        client.setCredentials(m_domain, m_user, m_password);

    QString step;
    if (!client.connectToPeer(&step))
        return fail(step);
    // A port the mapper handed back is the endpoint the summaries below name.
    // The mapper's own address is where discovery happened, not where DRS is
    // spoken, and a reader checking discovery by hand would dial the wrong one.
    if (port == 0)
        dialed = QStringLiteral("%1:%2").arg(host).arg(client.peerPort());
    if (!client.bindInterface(&step)) {
        client.close();
        return fail(step);
    }
    if (!client.dsBind(&step)) {
        client.close();
        return fail(step);
    }

    int applied = 0;
    quint32 cycles = 0;
    // Every ATTID this client cannot name is a value it drops, so the pull
    // reports them rather than losing them in silence.
    QSet<quint32> unnamed;
    // One bind serves every naming context: they are the same DSA, and the
    // cursor that matters is per NC because each numbers its own changes.
    for (const QString &nc : m_ncs) {
        quint64 from = m_cursors.value(nc, 0);
        bool moreData = true;
        while (moreData && cycles < 1000) {
            QList<DirectoryObject> objects;
            QList<DrsWire::LinkValue> links;
            quint64 usnHigh = 0;
            QString cycleError;
            if (!client.getNCChanges(nc, from, &objects, &usnHigh, &moreData, &cycleError,
                                     &unnamed, &links)) {
                client.close();
                return fail(cycleError);
            }
            applied += m_sink(objects, links);
            // The cursor moves over this cycle's high-water mark only after the
            // store has taken it.
            from = usnHigh;
            ++cycles;
        }
        m_cursors.insert(nc, from);
    }

    m_cycles += cycles;

    // The source can only ask this DC to pull when it knows which DSA this is,
    // and it learns that from the configuration objects a DC publishes about
    // itself. Create them on the source once, after a pull has completed: a
    // DsReplicaUpdateRefs that names a DSA the source has no object for is a
    // reference it cannot resolve, and a source that cannot resolve a partner
    // never queues it a DsReplicaSync.
    if (!m_published && !m_publishObjects.isEmpty()) {
        int created = 0;
        QString failure;
        for (const DrsWire::AddEntryObject &object : m_publishObjects) {
            quint32 werr = 0;
            QString step;
            QList<QUuid> reported;
            // Each object is its own call, and one the source will not take does
            // not hold back the rest: the Server object and its NTDS Settings
            // object are created separately, and a source that already holds
            // the Server object still has to be given the DSA beneath it.
            if (!client.addEntry(object, &werr, &step, &reported)) {
                if (failure.isEmpty())
                    failure = step;
                continue;
            }
            // The identity is the source's to keep: the DSA GUID a source
            // records in its repsTo is looked up as the objectGUID of this
            // DC's CN=NTDS Settings, and a source that stores one of its own
            // choosing — as 4.24.7 does — leaves that reference naming an
            // object nothing can resolve, so it never queues this partner a
            // DsReplicaSync. Reading back what the source used and adopting it
            // keeps the two halves of the announcement pointing at one object.
            if (object.isSelf && !reported.isEmpty() && reported.first() != m_dsaGuid) {
                const QString domainSuffix = m_dsaName.section(QStringLiteral("_msdcs."), 1);
                m_dsaGuid = reported.first();
                if (!domainSuffix.isEmpty())
                    m_dsaName = m_dsaGuid.toString(QUuid::WithoutBraces).toLower()
                        + QStringLiteral("._msdcs.") + domainSuffix;
                // The registration named the old identity, so it has to be made
                // again: the reference the source holds and the object it holds
                // have to name the same DSA.
                m_registered = false;
                emit identityAdopted(m_dsaGuid);
                emit published(QStringLiteral("%1 stored as %2; the DSA GUID follows it")
                                   .arg(m_dsaName, m_dsaGuid.toString(QUuid::WithoutBraces)));
            }
            // A source that already holds the object is one this DSA published
            // to before: the identity is the same, so the object is this DC's.
            // 0x20ee is what 4.24.7 answers for an object it holds — its dsdb
            // reports the clash as an internal failure rather than naming it —
            // so it is counted as published and the refusal is not repeated.
            if (werr == 0x00000000u                      // ERROR_SUCCESS
                || werr == 0x00002071u                   // ERROR_DS_OBJ_STRING_NAME_EXISTS
                || werr == 0x000020eeu                   // WERR_DS_INTERNAL_FAILURE, for a held object
                || werr == 0x000001f5u) {                // ERROR_OBJECT_ALREADY_EXISTS
                ++created;
                continue;
            }
            if (failure.isEmpty())
                failure = QStringLiteral("DsAddEntry for %1 was refused with 0x%2")
                              .arg(object.dn)
                              .arg(werr, 8, 16, QLatin1Char('0'));
        }
        if (created == m_publishObjects.size()) {
            m_published = true;
            emit published(QStringLiteral("published %1 object(s) of %2 in %3's configuration")
                               .arg(created)
                               .arg(m_dsaName, dialed));
        } else if (failure != m_announcedPublishFailure) {
            m_announcedPublishFailure = failure;
            emit publicationFailed(
                QStringLiteral("Publishing this DSA's objects on %1 failed: %2")
                    .arg(dialed, failure));
        }
    }

    // The reverse link, once: a DC that has taken changes from a source tells
    // that source it replicates from it, which is the announcement AD keeps as
    // the source's repsTo and what a stock Samba join sends as DsReplicaUpdateRefs.
    // It waits for a completed pull because a reference to a replica that has
    // never pulled is a claim this DC cannot make yet.
    if (m_registrationSet && !m_registered) {
        bool all = true;
        QString failure;
        for (const QString &nc : m_ncs) {
            QString step;
            if (!client.updateRefs(nc, m_dsaGuid, m_dsaName, DrsWire::kUpdateRefsAddWrite, &step)) {
                all = false;
                failure = step;
                break;
            }
        }
        if (all) {
            m_registered = true;
            emit registered(QStringLiteral("%1 replicates %2 naming context(s) from %3; "
                                           "the source records it as repsTo")
                                .arg(m_dsaName)
                                .arg(m_ncs.size())
                                .arg(dialed));
        } else {
            emit registrationFailed(
                QStringLiteral("The reverse registration with %1 failed: %2")
                    .arg(dialed, failure));
        }
    }

    client.dsUnbind();
    client.close();

    QString summary = QStringLiteral("pulled %1 object(s) from %2 in %3 cycle(s) over %4 naming "
                                     "context(s)")
                          .arg(applied)
                          .arg(dialed)
                          .arg(cycles)
                          .arg(m_ncs.size());
    if (unnamed != m_unnamedReported) {
        m_unnamedReported = unnamed;
        summary.append(QStringLiteral("; left %1 ATTID(s) unnamed").arg(unnamed.size()));
        QList<quint32> sorted = unnamed.values();
        std::sort(sorted.begin(), sorted.end());
        QStringList named;
        for (quint32 attid : sorted)
            named.append(QStringLiteral("0x%1").arg(attid, 8, 16, QLatin1Char('0')));
        if (!named.isEmpty())
            summary.append(QStringLiteral(": ") + named.join(QLatin1Char(' ')));
    }
    emit pulled(summary);
    return applied;
}
