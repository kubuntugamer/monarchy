// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "MachineJoin.h"

#include "LdapClient.h"

namespace MachineJoin {

QByteArray unicodePwdValue(const QString &password)
{
    // Both quotes stay inside the encoded value: AD's unicodePwd is a quoted
    // UTF-16LE string, and a server that trims them before decoding leaves one
    // behind, which is how a machine account ends up keyed one character off
    // from the secret its machine derived keys from.
    const QString quoted = QLatin1Char('"') + password + QLatin1Char('"');
    QByteArray value;
    value.resize(quoted.size() * 2);
    for (int i = 0; i < quoted.size(); ++i) {
        const ushort unit = quoted.at(i).unicode();
        value[2 * i] = char(unit & 0xff);
        value[2 * i + 1] = char(unit >> 8);
    }
    return value;
}

QString drsServicePrincipalName(const QUuid &dsaGuid, const QString &dnsDomain)
{
    if (dsaGuid.isNull() || dnsDomain.isEmpty())
        return QString();
    return QStringLiteral("E3514235-4B06-11D1-AB04-00C04FC2DCD2/%1/%2")
        .arg(dsaGuid.toString(QUuid::WithoutBraces).toLower(), dnsDomain.toLower());
}

namespace {

QByteArray utf8(const QString &text)
{
    return text.toUtf8();
}

// A name is compared the way the directory compares one: without regard to
// case, so a service principal the peer spells differently is not added twice.
bool containsName(const QStringList &names, const QString &wanted)
{
    for (const QString &name : names) {
        if (name.compare(wanted, Qt::CaseInsensitive) == 0)
            return true;
    }
    return false;
}

} // namespace

Result ensure(const Peer &peer, const QString &dn, const QString &cn,
              const QString &sAMAccountName, const QString &dnsHostName,
              const QStringList &spns, const QString &password, QString *error)
{
    Result result;
    LdapClient client;
    if (!client.open(peer.host, peer.port, error))
        return result;
    // A clear-text simple bind is refused by every DC that follows AD's default,
    // so the socket is encrypted before the credential goes over it.
    if (!client.startTls(error))
        return result;
    if (!client.bind(peer.bindDn, peer.bindPassword, error))
        return result;

    QString searchError;
    const QList<LdapClient::Entry> found =
        client.search(dn, 0, QStringLiteral("(objectClass=*)"),
                      {QStringLiteral("servicePrincipalName")}, &searchError);
    // An empty answer is either "the peer holds no such object" or a refusal,
    // and only the result code tells them apart: a base that is not there is
    // noSuchObject (32), which is exactly the case this call creates.
    if (client.lastResultCode() != 0 && client.lastResultCode() != 32) {
        if (error)
            *error = searchError.isEmpty()
                         ? QStringLiteral("the peer refused to search for %1").arg(dn)
                         : searchError;
        return result;
    }

    if (found.isEmpty()) {
        if (password.isEmpty()) {
            if (error)
                *error = QStringLiteral("no password to create %1 with").arg(dn);
            return result;
        }
        QMap<QString, QList<QByteArray>> attributes;
        attributes.insert(QStringLiteral("objectClass"),
                          {utf8(QStringLiteral("top")), utf8(QStringLiteral("person")),
                           utf8(QStringLiteral("organizationalPerson")),
                           utf8(QStringLiteral("user")), utf8(QStringLiteral("computer"))});
        attributes.insert(QStringLiteral("cn"), {utf8(cn)});
        attributes.insert(QStringLiteral("sAMAccountName"), {utf8(sAMAccountName)});
        attributes.insert(QStringLiteral("dNSHostName"), {utf8(dnsHostName)});
        // 532480 = SERVER_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION, the value
        // 4.24.7 gives its own DC's account and the one a security descriptor
        // for a controller is written against.
        attributes.insert(QStringLiteral("userAccountControl"),
                          {utf8(QStringLiteral("532480"))});
        QList<QByteArray> names;
        for (const QString &spn : spns)
            names.append(utf8(spn));
        attributes.insert(QStringLiteral("servicePrincipalName"), names);
        attributes.insert(QStringLiteral("unicodePwd"), {unicodePwdValue(password)});
        if (!client.add(dn, attributes, error))
            return result;
        result.ok = true;
        result.created = true;
        result.detail = QStringLiteral("created %1 on %2").arg(dn, peer.host);
        return result;
    }

    // The account exists, so the password is the peer's to keep. What this DC
    // can still be missing is the service principal its partner's KDC looks up,
    // and that one name is what makes a DRS ticket possible at all.
    const QStringList present =
        found.first().attrs.value(QStringLiteral("servicePrincipalName"));
    QStringList missing;
    for (const QString &spn : spns) {
        if (!containsName(present, spn))
            missing.append(spn);
    }
    if (missing.isEmpty()) {
        result.ok = true;
        result.detail = QStringLiteral("%1 already carries the DRS service principal").arg(dn);
        return result;
    }

    QList<QByteArray> names;
    for (const QString &spn : present)
        names.append(utf8(spn));
    for (const QString &spn : missing)
        names.append(utf8(spn));
    QMap<QString, QList<QByteArray>> changes;
    changes.insert(QStringLiteral("servicePrincipalName"), names);
    if (!client.modify(dn, changes, error))
        return result;
    result.ok = true;
    result.detail = QStringLiteral("added %1 to %2").arg(missing.join(QStringLiteral(", ")), dn);
    return result;
}

} // namespace MachineJoin
