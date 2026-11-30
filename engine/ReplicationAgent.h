// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef REPLICATIONAGENT_H
#define REPLICATIONAGENT_H

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QList>
#include <QObject>
#include <QSet>
#include <QUuid>
#include <QString>
#include <QStringList>

#include <functional>

#include "DrsClient.h"
#include "resultsmodel.h"

// The DRA half of a pull: what a DC runs to take changes from a partner on its
// own schedule, instead of waiting for an administrator to call DsReplicaSync.
// It composes the wire client (DrsClient) with the store's apply path
// (LdapServer::applyReplication) and keeps the USN cursor between pulls, so
// each one asks only for what the last one did not already take.
class ReplicationAgent : public QObject
{
    Q_OBJECT

public:
    // Applies one cycle's objects, and the membership edges the reply carried
    // outside any attribute block, to the local store and returns how many it
    // acted on. LdapServer::applyReplication and applyReplicationLinks are this
    // tree's implementation.
    using Sink = std::function<int(const QList<DirectoryObject> &,
                                   const QList<DrsWire::LinkValue> &)>;

    explicit ReplicationAgent(QObject *parent = nullptr);

    // A DC publishes DRSUAPI on a dynamic port, so the port may be left 0 and
    // resolved through the source's endpoint mapper.
    void setSource(const QString &host, quint16 port = 0);
    // What to dial when the configured source names a machine this host cannot
    // resolve. A connection object the KCC writes names the partner by its
    // published DSA name, and a name only the peer's own DNS knows is not
    // dialable: the pull would fail against it forever. dc.conf's
    // replicaHost:replicaPort is what an administrator actually configured, so
    // it stands in for the name rather than the pull giving up on it.
    void setFallbackSource(const QString &host, quint16 port = 0);
    void setEpmPort(quint16 port) { m_epmPort = port; }
    void setCredentials(const QString &domain, const QString &user, const QString &password);
    void setNamingContext(const QString &dn);
    // A DC replicates three naming contexts — the domain it holds and the
    // forest's configuration and schema partitions — and each has its own USN
    // space, so each keeps its own cursor. Pulling one of them and calling that
    // replication is what leaves a partner without the topology that names it.
    void setNamingContexts(const QStringList &dns);
    // The port the source answers LDAP on, used only to read its root DSE.
    void setLdapPort(quint16 port) { m_ldapPort = port == 0 ? 389 : port; }
    void setSink(Sink sink) { m_sink = std::move(sink); }

    // How this DSA names itself to the source once a pull has succeeded: its
    // GUID and the GUID CNAME under _msdcs that resolves to it. With that set,
    // the first completed pull is followed by DsReplicaUpdateRefs for each
    // naming context, which is the reverse link AD keeps as the source's
    // repsTo. Left unset, the agent only pulls.
    void setRegistration(const QUuid &dsaGuid, const QString &dsaName);

    // This DSA's own objects — the Server and NTDS Settings entries the source
    // needs to have, in its own configuration, before it can name this DC as a
    // replication partner. Published with DsAddEntry on the first completed
    // pull. Without them the source records the repsTo this agent registers and
    // still cannot resolve the DSA it names, so it never sends it a
    // DsReplicaSync.
    void setPublishObjects(const QList<DrsWire::AddEntryObject> &objects)
    {
        m_publishObjects = objects;
    }

    QString source() const;
    QStringList namingContexts() const { return m_ncs; }
    quint64 lastUsn() const { return m_cursors.value(m_ncs.value(0), 0); }
    quint64 lastUsnFor(const QString &nc) const { return m_cursors.value(nc, 0); }
    quint32 cycles() const { return m_cycles; }

    // REPLTIMES (MS-DRSR 5.165, the field REPS_FROM calls rtSchedule): 84 bytes,
    // one bit per 15-minute slot of the week that starts Sunday 00:00 UTC, the
    // most significant bit of each byte being the earliest slot. The IDL's
    // drsuapi_DrsOptions names the flag that makes it authoritative:
    // DRSUAPI_DRS_PER_SYNC (reference/specs/samba-drsuapi.idl).
    static constexpr quint32 kDrsPerSync = 0x00000040u;
    static constexpr int kScheduleBytes = 84;
    static constexpr int kSlotSeconds = 15 * 60;
    static constexpr int kSlotsPerWeek = 7 * 96;

    static bool slotAllowed(const QByteArray &schedule, const QDateTime &utc);
    // The first allowed slot boundary strictly after `utc`, or an invalid value
    // when the schedule names no interval in the whole week.
    static QDateTime nextSlotStart(const QByteArray &schedule, const QDateTime &utc);
    // Milliseconds until the next pull: the next allowed slot when the link has
    // DRS_PER_SYNC, the configured interval otherwise. -1 means the schedule
    // allows no interval, so the caller should stay idle.
    static qint64 nextCycleDelayMs(const QByteArray &schedule, quint32 flags,
                                   int intervalSeconds, const QDateTime &utc);

    // One pull: connect, bind, follow fMoreData until the source is drained,
    // apply each cycle, unbind. Returns the objects applied, or -1 with `error`
    // set. The cursor advances only over cycles the store has taken, so a pull
    // that fails part-way is retried from the same place rather than skipping
    // changes.
    int pullOnce(QString *error = nullptr);

signals:
    // The source stopped resolving and the pull is following the fallback
    // address instead. Emitted once per address, not once per cycle.
    void sourceUnresolved(const QString &name, const QString &fallback);
    // The source's root DSE was not readable, so the pull covers only the
    // partitions configured here. Emitted once, when the read is tried.
    void sourceNamingContextsUnread(const QString &host, quint16 port,
                                    const QString &error);
    void pulled(const QString &summary);
    void registered(const QString &summary);
    void registrationFailed(const QString &detail);
    // The DSA's own objects were created on the source (or were already
    // there). Said once per agent, with the count that landed.
    void published(const QString &summary);
    // Publishing failed and will be retried on the next completed pull. Said
    // once per distinct failure, so a five-second interval does not repeat it.
    void publicationFailed(const QString &detail);
    // The source stored an identity of its own for this DSA's NTDS Settings
    // object, and the registration now names that one. Everything that names
    // this DSA from outside — the GUID CNAME a partner resolves, above all —
    // has to move with it.
    void identityAdopted(const QUuid &guid);

private:
    QString m_host;
    quint16 m_port = 0;
    QString m_fallbackHost;
    quint16 m_fallbackPort = 0;
    quint16 m_epmPort = 135;
    // The fallback address last reported, so a failing name is announced once
    // rather than on every cycle of a five-second interval.
    QString m_announcedFallback;
    QString m_domain;
    QString m_user;
    QString m_password;
    bool m_credentialsSet = false;
    QStringList m_ncs;
    Sink m_sink;
    QHash<QString, quint64> m_cursors;
    quint32 m_cycles = 0;
    QUuid m_dsaGuid;
    QString m_dsaName;
    bool m_registrationSet = false;
    bool m_registered = false;
    QList<DrsWire::AddEntryObject> m_publishObjects;
    bool m_published = false;
    QString m_announcedPublishFailure;
    // The ATTIDs the source served that this client has no name for, as last
    // reported: a pull names them once rather than on every interval.
    QSet<quint32> m_unnamedReported;
    // The source's root DSE is asked for its naming contexts once per agent:
    // the partitions a DC holds do not change between cycles.
    bool m_askedNamingContexts = false;
    // LDAP on the source, which is where the root DSE is read. 389 unless the
    // partner publishes something else, as a dev set on one host does.
    quint16 m_ldapPort = 389;
};

#endif // REPLICATIONAGENT_H
