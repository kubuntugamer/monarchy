// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef SAMR_H
#define SAMR_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QObject>
#include <QString>

#include <functional>

#include "Rpc.h"
#include "resultsmodel.h"

// SAMR (MS-SAMR), the Security Account Manager remote interface: the one ADUC,
// usrmgr and every provisioning script use to list and manage accounts. It runs
// over DCE/RPC (Rpc.h) with NDR marshalling (Ndr.h) and is backed by the same
// directory the LDAP and Kerberos sides serve.
namespace Samr {

struct Config {
    QString realm;
    QString netbios;
    QString domainSid; // "S-1-5-21-x-y-z"
    QString baseDn;    // "DC=corp,DC=example,DC=com", where new accounts land
};

// What the RPC server needs from the directory to honour writes. The LDAP
// engine implements it, so an account created over SAMR is the same object a
// search returns, with the same SID and group membership.
struct WriteBackend {
    // Allocates the object's relative id, stamps objectSid and stores it.
    std::function<bool(DirectoryObject *object, QString *error)> create;
    std::function<bool(const QString &dn, const QString &attribute, const QString &value,
                       QString *error)> set;
    // Sets the account credential: the verifiers AD keeps for simple bind,
    // NTLM and Kerberos, stamped with a fresh pwdLastSet. Refuses a password
    // the domain policy rejects.
    std::function<bool(const QString &dn, const QString &password, QString *error)> setPassword;
    // Sets the credential from an NT hash instead of a password, which is what
    // a SamrSetInformationUser class 18 call carries.
    std::function<bool(const QString &dn, const QByteArray &ntHash, QString *error)> setNtHash;
    std::function<bool(const QString &dn, QString *error)> remove;
    std::function<bool(const QString &groupDn, const QString &memberDn, QString *error)> addMember;
    std::function<bool(const QString &groupDn, const QString &memberDn, QString *error)> removeMember;
};

// Opnums this implementation answers.
enum Opnum : quint16 {
    OpConnect = 0,
    OpCloseHandle = 1,
    // SamrQuerySecurityObject (3): the descriptor behind a handle. `net user`
    // asks for a user's DACL after it has read the record.
    OpQuerySecurityObject = 3,
    OpLookupDomainInSamServer = 5,
    OpEnumerateDomainsInSamServer = 6,
    OpOpenDomain = 7,
    OpQueryInformationDomain = 8,
    // SamrSetInformationDomain (9) takes the same handle + information class
    // and then the arm inline, the way the query answers it.
    OpSetInformationDomain = 9,
    OpCreateGroupInDomain = 10,
    OpEnumerateGroupsInDomain = 11,
    // SamrCreateAliasInDomain (14) and SamrEnumerateAliasesInDomain (15): an
    // alias is AD's domain-local group, so both work over the same objects as
    // the group calls and are told apart by the group's groupType.
    OpCreateAliasInDomain = 14,
    OpEnumerateAliasesInDomain = 15,
    // SamrGetAliasMembership (16): which domain-local groups a set of SIDs
    // belongs to. `net user /domain` asks for it after GetGroupsForUser to
    // print the local group memberships its account has.
    OpGetAliasMembership = 16,
    OpEnumerateUsersInDomain = 13,
    // MS-SAMR function 0x14/0x15, after OpenGroup (0x13).
    OpQueryInformationGroup = 20,
    OpSetInformationGroup = 21,
    OpLookupNamesInDomain = 17,
    OpLookupIdsInDomain = 18,
    OpOpenGroup = 19,
    OpAddMemberToGroup = 22,
    OpDeleteGroup = 23,
    OpRemoveMemberFromGroup = 24,
    OpGetMembersInGroup = 25,
    OpOpenAlias = 27,
    OpQueryInformationAlias = 28,
    OpSetInformationAlias = 29,
    OpDeleteAlias = 30,
    OpAddMemberToAlias = 31,
    OpRemoveMemberFromAlias = 32,
    OpGetMembersInAlias = 33,
    OpOpenUser = 34,
    OpGetGroupsForUser = 39,
    // SamrGetUserPwInfo (44): the domain password policy behind a user handle,
    // as samr_PwInfo { uint16 min_password_length; uint32 password_properties; }.
    // A Windows 2000 join asks for it after creating its machine account.
    OpGetUserPwInfo = 44,
    // SamrRemoveMemberFromForeignDomain (45): one member named by SID, taken out
    // of every group in the domain. A Windows 2000 client issues it before
    // SamrDeleteUser.
    OpRemoveMemberFromForeignDomain = 45,
    OpDeleteUser = 35,
    // SamrQueryInformationUser (36) is the pre-revision form of the (2) call:
    // same [in] handle + [in] class, same [out] Buffer union + NTSTATUS.
    OpQueryInformationUser = 36,
    // SamrQueryInformationDomain2 (46) is the (2) form of the domain query:
    // same [in] handle + [in] level, same [out] Buffer union, and it is the
    // call `net accounts /domain` makes for its lockout line.
    OpQueryInformationDomain2 = 46,
    OpQueryInformationUser2 = 47,
    // SamrQueryDisplayInfo2 (48): the display enumeration `net group /domain`
    // lists the domain's groups with, at level 3. It is the call that ended
    // that command on a Windows 2000 client with "the network request is not
    // supported" while the server answered it with an empty stub.
    OpQueryDisplayInfo2 = 48,
    OpCreateUser2 = 50,
    // Both set-information calls take the same union: 37 is
    // SamrSetInformationUser (the one class 18 hash sets arrive on), 58 is
    // SamrSetInformationUser2.
    OpSetInformationUser = 37,
    OpSetInformationUser2 = 58,
    // SamrConnect2 (57) is what ADUC, Samba's tools and most scripts open the
    // server with; SamrConnect (0) is the original and SamrConnect5 (64) the
    // revision-negotiating form. All three return a server handle.
    OpConnect2 = 57,
    OpConnect4 = 62,
    OpConnect5 = 64
};

Rpc::Interface interface();

// Maps AD userAccountControl bits to SAMR's ACB acct_flags bits, the numbering
// NETLOGON's SamLogon reply carries in the same word (Samba pdb_get_acct_ctrl).
quint32 accountFlagsFor(quint32 control);

} // namespace Samr

class SamrServer : public QObject
{
    Q_OBJECT

public:
    explicit SamrServer(QObject *parent = nullptr);

    void setConfig(const Samr::Config &config);
    Samr::Config config() const { return m_config; }
    void setObjectProvider(std::function<QList<DirectoryObject>()> provider);
    void setWriteBackend(Samr::WriteBackend backend);
    // RPC authentication (NTLMSSP): the endpoint verifies the client's bind
    // against the same directory it serves.
    void setAuthenticator(Rpc::Authenticator authenticator);
    // RPC authentication (Kerberos): the bind's AP-REQ is accepted by the KDC,
    // which is also what seals the per-call tokens afterwards.
    void setKerberosAcceptor(Rpc::KerberosAcceptor acceptor, Rpc::KerberosFinisher finisher);
    void setDomainNames(const QString &domain, const QString &serverName,
                        const QString &dnsDomain = QString());

    // The DC serves SAMR on the loopback address. Authentication (NTLMSSP and
    // Kerberos) is in place, but there is no per-account authorization model
    // behind it, so the endpoint is not published on the network yet.
    bool listen(quint16 port = 0, const QHostAddress &address = QHostAddress::LocalHost);
    void close();
    bool isListening() const;
    quint16 serverPort() const;
    RpcServer *rpc() const { return m_rpc; }

    // One NDR request in, one NDR response out. Used by the RPC endpoint and by
    // the tests, so the marshalling can be checked without a socket.
    // `sessionKey` is the NTLM session key the call authenticated with; the
    // password information classes cannot be decoded without it.
    QByteArray handleCall(quint16 opnum, const QByteArray &stub,
                          const QByteArray &sessionKey = QByteArray());

    // The domain's global groups in the order the enumerations return them,
    // for the downlevel RAP answer `net group /domain` reads after SAMR.
    QStringList globalGroupNames() const;

signals:
    void requestReceived(const QString &operation);

private:
    struct Handle {
        enum Kind { None, Server, Domain, User, Group, Alias } kind = None;
        QString dn;   // domain or user object
        quint32 rid = 0;
    };

    QList<DirectoryObject> directory() const;
    // The SIDs a domain-local group carries, for a stored alias and for one of
    // the BUILTIN aliases the directory does not store itself.
    QList<QByteArray> aliasMemberSids(const QString &aliasDn, quint32 aliasRid) const;
    // The domain NC object: the lockout policy and the domain-wide attributes
    // live on it.
    DirectoryObject domainObject() const;
    QList<DirectoryObject> users() const;
    QList<DirectoryObject> groups() const;
    QList<DirectoryObject> aliases() const;
    // The stored <alias>, created if this tree predates the objects.
    QString ensureBuiltinAlias(const QString &sidText, QString *error);
    QByteArray newHandle(Handle::Kind kind, const QString &dn, quint32 rid);
    bool lookupHandle(const QByteArray &handle, Handle::Kind kind, Handle *out) const;

    Samr::Config m_config;
    std::function<QList<DirectoryObject>()> m_provider;
    Samr::WriteBackend m_writes;
    RpcServer *m_rpc = nullptr;
    QHash<QByteArray, Handle> m_handles;
};

#endif // SAMR_H
