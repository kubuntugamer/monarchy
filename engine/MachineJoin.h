// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef MACHINEJOIN_H
#define MACHINEJOIN_H

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QUuid>

// A DC that is a second controller in an existing domain cannot be served DRS
// by its partner until the partner's KDC can mint it a service ticket, and that
// KDC mints one only for an account the domain's directory holds. This module
// writes that account — this DC's own machine account — into the partner's
// directory with the password this DC also stores locally, which is what a join
// does before a machine becomes a DC.
namespace MachineJoin {

// The value an LDAP add or modify carries for unicodePwd: the password quoted
// and encoded UTF-16LE, which is the form `net ads join` writes and the one the
// server reads back as the account secret.
QByteArray unicodePwdValue(const QString &password);

// The service principal name a DSA answers DRS under. Samba 4.24.7 registers
// exactly this three-part form on its own DC's computer account and no
// two-part one, so that is the shape written here.
QString drsServicePrincipalName(const QUuid &dsaGuid, const QString &dnsDomain);

struct Peer {
    QString host;
    quint16 port = 389;
    QString bindDn;       // the account the write is made as, in the realm
    QString bindPassword;
};

struct Result {
    bool ok = false;
    bool created = false;
    QString detail;
};

// Create `dn` on the peer as a DC machine account with `password` and `spns`,
// or, when the peer already holds it, add the service principal names it lacks.
// An account that is already there keeps the password it has: rolling a
// machine's secret on every start would invalidate every ticket in flight, and
// only the machine itself may roll it.
Result ensure(const Peer &peer, const QString &dn, const QString &cn,
              const QString &sAMAccountName, const QString &dnsHostName,
              const QStringList &spns, const QString &password, QString *error);

} // namespace MachineJoin

#endif // MACHINEJOIN_H
