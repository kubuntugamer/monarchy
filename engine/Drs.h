// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef DRS_H
#define DRS_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QHostAddress>
#include <QObject>
#include <QString>
#include <QUuid>

#include <functional>

#include "Ntlm.h"
#include "Rpc.h"
#include "Samr.h"
#include "resultsmodel.h"

// DRSUAPI (MS-DRSR, reference/specs/samba-drsuapi.idl): the replication
// interface. The DC answers DsBind / DsUnbind and DsGetNCChanges against the
// same store SAMR, LSAD, Netlogon and LDAP serve, filtered by uSNChanged the
// way AD serves change state, plus DsCrackNames and DsGetDomainControllerInfo
// for the name and DC lookups a DCSync-style client makes first.
// DsReplicaSync asks the daemon
// for a pull and DsReplicaUpdateRefs records a replica of this DSA; other calls
// are refused with kWerrNotSupported rather than described falsely.

// A replication source registered with DsReplicaAdd: the naming context it
// feeds and the address to pull from. DsReplicaMod addresses such a link by the
// source DSA's GUID, which level 2 of Add carries and level 1 does not, and it
// can also replace the schedule the link was registered with.
struct ReplicaSource
{
    QString ncDn;
    QString address;
    quint32 options = 0;
    QUuid sourceDsa;
    QString sourceDsaDn;
    QByteArray schedule;
};

// A destination a DsReplicaUpdateRefs call registered: the DSA that replicates
// this naming context from here, named the way the call names it — its GUID and
// the GUID CNAME under _msdcs that resolves to it. AD keeps one per NC as the
// source DSA's repsTo.
struct ReplicaDestination
{
    QString ncDn;
    QUuid destDsa;
    QString destDsaName;
    quint32 options = 0;
};

namespace Drs {

Rpc::Interface interface();

// The repsTo value AD keeps on a source DSA. AD stores an opaque blob; this
// packs the fields a DsReplicaUpdateRefs call carries so the record survives a
// restart and still names the destination it was made for: the options word,
// the destination's GUID, its DNS name, then the naming context, both strings
// UTF-8 and NUL-terminated.
QString packReplicaDestination(const ReplicaDestination &destination);
bool unpackReplicaDestination(const QString &value, ReplicaDestination *destination);

// The canonical MS-DRSR §5.12.2 prefix map: entry id → partial binary OID
// (DER encoding of the OID with the final sub-identifier's bytes stripped).
QList<QPair<quint32, QByteArray>> prefixTable();
QByteArray partialBinaryOid(const char *oidText);

// objectClass is the one replicated attribute whose values are not strings:
// each value is a drsuapi_DsObjectClassId, the class's governsID reduced the
// same way an attribute's OID becomes an ATTID (u32 prefix table entry << 16 |
// final arc). A stock DC serves a user as 0x000A0009, 0x00010007, 0x00010006,
// 0x00010000 — user, organizationalPerson, person, top, most specific first.
// The table below is the class half of a Samba 4.24.7 schema read back through
// governsID and lDAPDisplayName; an id it does not carry stays unnamed.
QString classNameForClassId(quint32 classId);
quint32 classIdForClass(const QString &className);

// The attribute half of the same map: an ATTID is an attribute's attributeID
// reduced the same way (u32 prefix entry << 16 | final arc), and the schema
// partition names what it carries. The table is the 1499 attributeSchema rows
// of a stock Samba 4.24.7 (DrsAttributes.inc), each with its oMSyntax — the
// value that decides how an attribute's bytes decode, and the only thing that
// tells a 4-byte integer from a Unicode string. An id the table does not carry
// stays unnamed; syntax 0 means the same thing.
QString attributeNameForId(quint32 attid);
quint32 attributeIdForName(const QString &name); // case-insensitive
quint8 attributeSyntaxForId(quint32 attid);

// The ATTID-to-OID pair of rules from the same section: the high word of an
// ATTID is the prefix-table index, the low word its last sub-identifier. Values
// of an OID-string attribute (oMSyntax 6) travel over DRSUAPI as that 32-bit
// ATTID — attributeSyntax, attributeID and governsID among them — so a pull
// needs both directions to hold the dotted text the LDAP side serves.
QString oidFromAttid(quint32 attid);
quint32 attidFromOid(const QString &oid);

// The store's text for one attribute value, back into the bytes its syntax
// gives it — the writer half of the same table a pull reads through.
QList<QByteArray> attributeValueBytes(quint32 attid, const QString &text);

// The attribute set a DsAddEntry call carries for one object: objectClass as
// the drsuapi_DsObjectClassId words a GetNCChanges reply would carry it in, and
// every other attribute in the syntax its ATTID names. This is the writer half
// of the same table attrValues serves a pull from, and it is what lets this DC
// publish its own Server and NTDS Settings objects on a source that has never
// heard of it.
QList<QPair<quint32, QList<QByteArray>>> addEntryAttributes(const DirectoryObject &object);

// Stable per-DC identity, derived from the domain SID and DC name so cursors
// and GUID checks survive a restart without a store write.
QUuid invocationId(const QString &domainSid, const QString &dcName);
QUuid sourceDsaGuid(const QString &domainSid, const QString &dcName);

} // namespace Drs

class DrsServer : public QObject
{
    Q_OBJECT

public:
    explicit DrsServer(QObject *parent = nullptr);

    void setConfig(const Samr::Config &config);
    void setDomainNames(const QString &netbios, const QString &serverName,
                        const QString &dnsDomain);
    void setObjectProvider(std::function<QList<DirectoryObject>()> provider);
    void setAuthenticator(Rpc::Authenticator authenticator);
    // A partner binds this endpoint sealed and with a Kerberos ticket, which
    // the RPC layer hands to the KDC's acceptor: the same AP-REQ path SAMR
    // answers, so one realm credential opens both.
    void setKerberosAcceptor(Rpc::KerberosAcceptor acceptor, Rpc::KerberosFinisher finisher);
    void setInvocationId(const QUuid &invocationId) { m_invocationId = invocationId; }
    void setSourceDsaGuid(const QUuid &guid) { m_sourceDsaGuid = guid; }

    bool listen(quint16 port = 0, const QHostAddress &address = QHostAddress::LocalHost);
    void close();
    bool isListening() const;
    quint16 serverPort() const;
    RpcServer *rpc() const { return m_rpc; }

    // One request in, one response out (endpoint and tests).
    QByteArray handleCall(quint16 opnum, const QByteArray &stub);

    // The links an administrator registered at run time, so the daemon's pull
    // agent can start using one without a restart.
    QList<ReplicaSource> replicaSources() const { return m_replicaSources; }

    // Register a link. DsReplicaAdd calls this for a link that arrived over the
    // wire; the daemon calls it at start-up for one it read back from the
    // directory, where it is kept as a connection object so a registered
    // partner survives a restart. An address already registered for the same
    // naming context is not added twice.
    void addReplicaSource(const ReplicaSource &source);

    // The destinations that replicate from this DC, as DsReplicaUpdateRefs
    // registered them. The daemon keeps them in the directory and reads them
    // back at start-up, so this list is also how it recovers one.
    QList<ReplicaDestination> replicaDestinations() const { return m_replicaDestinations; }
    void addReplicaDestination(const ReplicaDestination &destination);

signals:
    void requestReceived(const QString &operation);
    void replicaSourceAdded(const QString &address, const QString &ncDn);
    void replicaSourceModified(const QString &previousAddress, const QString &address,
                               const QString &ncDn);
    void replicaSourceRemoved(const QString &address, const QString &ncDn);
    void replicaDestinationAdded(const QString &ncDn, const QString &destDsaName);

    // A DsReplicaSync call was accepted. It names one naming context and the
    // stub carries no measured position for that name, so the signal names
    // none: the daemon pulls every naming context it replicates, which is a
    // superset of the one asked for.
    void replicaSyncRequested();

private:
    QByteArray drsBind(const QByteArray &stub);
    QByteArray drsUnbind(const QByteArray &stub);
    QByteArray drsReplicaSync(const QByteArray &stub);
    QByteArray drsReplicaAdd(const QByteArray &stub);
    QByteArray drsReplicaDel(const QByteArray &stub);
    QByteArray drsReplicaMod(const QByteArray &stub);
    QByteArray drsReplicaGetInfo(const QByteArray &stub);
    QByteArray drsUpdateRefs(const QByteArray &stub);
    QByteArray drsGetNCChanges(const QByteArray &stub);
    QByteArray drsDomainControllerInfo(const QByteArray &stub);
    QByteArray drsCrackNames(const QByteArray &stub);

    // The DC's own name, which the DSA's GUID and the DN DsGetDomainControllerInfo
    // answers with are keyed on. A Samr::Config's netbios field names the
    // domain, not the DC, so the server name is kept apart from it.
    QString dsaName() const;

    QList<DirectoryObject> directory() const;
    quint64 storeUsn(const DirectoryObject &object) const;
    QString baseDn() const { return m_config.baseDn; }

    Samr::Config m_config;
    QString m_dnsDomain;
    QString m_serverName;
    QUuid m_invocationId;
    QUuid m_sourceDsaGuid;
    RpcServer *m_rpc = nullptr;
    std::function<QList<DirectoryObject>()> m_provider;
    QHash<QUuid, QString> m_handles; // bind handle → principal state
    QList<ReplicaSource> m_replicaSources;
    QList<ReplicaDestination> m_replicaDestinations;
};

#endif // DRS_H
