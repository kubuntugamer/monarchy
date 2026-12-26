// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef DRSCLIENT_H
#define DRSCLIENT_H

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QSet>
#include <QString>
#include <QUuid>

#include "Ntlm.h"
#include "resultsmodel.h"

class QTcpSocket;

// The outbound half of DRSUAPI: what a DC runs to pull a cycle from a partner
// (MS-DRSR §3.1.4 step 1). The decoder is kept separate from the socket so the
// marshalling can be checked against a reply the server built without any
// network at all.
namespace DrsWire {

// The DRS_HANDLE a DsBind reply carries: a 16-byte GUID plus a 4-byte pad.
constexpr int kHandleSize = 20;

// One DCE/RPC bind for the DRSUAPI interface, offering NDR32 only. An NTLMSSP
// NEGOTIATE rides in `authToken` when the caller has credentials.
QByteArray bindPdu(quint32 callId, const QByteArray &abstractUuid, quint16 major,
                   quint16 minor, const QByteArray &authToken = QByteArray(),
                   quint8 authLevel = 6);

// One DCE/RPC request PDU for `opnum` with this stub.
QByteArray requestPdu(quint32 callId, quint16 opnum, const QByteArray &stub);

// DsBind (opnum 0) request stub: a client DSA GUID and an extensions word that
// declares the GetNCChanges shapes this client understands.
QByteArray dsBindRequest();

// Pulls the handle and the call's ErrorCode out of a DsBind reply.
bool parseDsBindReply(const QByteArray &stub, QByteArray *handle, quint32 *werr);

// The naming contexts the source publishes, read from its root DSE over LDAP
// (RFC 4512 §5.1). A DC holds more partitions than the three this tree starts
// with — the DNS application partitions are the two it notices — and a pull
// that asks only for its own three never learns they exist. Best effort: a
// source that does not answer leaves the caller's list as it was. Only entries
// that equal `suffix` or end with it plus a comma are returned, so an unrelated
// service on the same address cannot add a partition to this pull.
bool fetchRootDseNamingContexts(const QString &host, quint16 port, const QString &suffix,
                                QStringList *contexts, QString *error = nullptr);

// DsGetNCChanges (opnum 3) request: a V8 request filtered by USN, asking for
// the whole naming context under `ncDn`. Only the object half of a cycle is
// requested (no extended operation), which is what a pull replication uses.
QByteArray getNCChangesRequest(const QByteArray &handle, const QString &ncDn,
                               quint64 fromUsn, quint32 maxObjects, quint32 maxBytes = 0);

// One linked value from a reply's rgValues: a membership edge that is not in
// any object's attribute block. A stock DC sends `member` this way — the value
// names the group, the attribute and the member, not the group's whole list —
// so a client that reads only attribute blocks loses every group that arrived
// with members already on it.
struct LinkValue {
    QString objectDn; // the object whose attribute holds the link
    quint32 attid = 0;
    QString valueDn;
    bool present = true; // FALSE is a link that was deleted from the attribute
    // The record's own timeChanged, as ISO. A pure link update does not move the
    // object's uSNChanged, so the object is not re-sent and this stamp is the
    // only news of it; the object's whenChanged has to take this value.
    QString whenChanged;
};

// Decodes a V6 GetNCChanges reply into the objects it carries, reports the
// cursor the reply advances (the USN to ask from next time) and whether the
// server still holds changes this cycle did not fit.
// `unnamedAttids`, when given, receives every ATTID the reply carried that this
// client could not turn into a stored attribute: an id the schema has no name
// for, or password material whose blob did not decode. Those values are
// dropped, and a pull that drops them silently leaves a partner's accounts
// without the attributes this side never learned to read.
// `links`, when given, receives the reply's linked values.
// `sessionKey`, when given, is the RPC session key the reply travelled under. A
// stock DC individually encrypts its secret attributes on top of the transport
// (MS-DRSR 4.1.10.5.11), and that key is what opens them; without it those
// values are reported in `unnamedAttids` rather than stored wrong.
bool parseGetNCChangesReply(const QByteArray &stub, QList<DirectoryObject> *objects,
                            quint64 *usnHigh, bool *moreData, quint32 *werr,
                            QSet<quint32> *unnamedAttids = nullptr,
                            QList<LinkValue> *links = nullptr,
                            const QByteArray &sessionKey = QByteArray());

// DRS_ADD_REF | DRS_DEL_REF | DRS_WRIT_REP: what a join puts in
// DsReplicaUpdateRefs, and what makes the reference the source keeps an active
// one rather than a note.
constexpr quint32 kUpdateRefsAddWrite = 0x0000001cu;

// One object a DsAddEntry call creates: the DN and GUID that name it, and its
// attributes as ATTID/value pairs where each value is already the bytes a
// GetNCChanges reply would carry for it (MS-DRSR drsuapi_DsAttributeValue).
struct AddEntryObject {
    QString dn;
    QUuid guid;
    QList<QPair<quint32, QList<QByteArray>>> attributes;
    // This is the object that *is* this DSA — its CN=NTDS Settings. Its
    // objectGUID is the DSA GUID a source resolves a repsTo through, so a
    // source that stores a different one leaves this DC unnamed and
    // un-notified; the caller reads the identity the source actually used back
    // from the reply for this entry.
    bool isSelf = false;
};

// DsAddEntry (opnum 17) level 2 (drsuapi_DsAddEntryRequest2): the handle, the
// level, the request union's referent, then one DsReplicaObjectListItem with no
// successor. Every pointee is deferred past the structure that names it, in the
// order the pointers were written — the identifier first, then the attribute
// array, then each attribute's value array, then the value bytes themselves.
QByteArray addEntryRequest(const QByteArray &handle, const AddEntryObject &object);

// Reads a DsAddEntry reply: its WERROR, and, when asked, the identities the
// source reports for the objects it created. The reply is level 3 — the out
// level, the counter's discriminant, the null `id`, the error-data version and
// its referent, then the object count and array — and its error data is a v1
// record followed by the array of `{guid, sid}` the source stored. Those GUIDs
// are not necessarily the ones the request asked for, which is the whole point
// of reading them: `objects` receives them in the order the reply lists them.
bool parseAddEntryReply(const QByteArray &stub, quint32 *werr,
                        QList<QUuid> *objects = nullptr);

// DsReplicaUpdateRefs (opnum 4) level 1: the handle, the naming context as a
// DSNAME, the destination DSA's GUID, the name that resolves to it — its GUID
// CNAME under _msdcs — and the options word, then the two deferred bodies in
// pointer order.
QByteArray updateRefsRequest(const QByteArray &handle, const QString &ncDn,
                             const QUuid &destDsa, const QString &destDsaName,
                             quint32 options);

// One attribute value decoded to the text the store keeps, the same way a pull
// decodes it — the syntax table is the whole of the behaviour, with no socket.
QString attributeValueText(quint32 attid, const QByteArray &bytes);

} // namespace DrsWire

class DrsClient : public QObject
{
    Q_OBJECT

public:
    explicit DrsClient(QObject *parent = nullptr);
    ~DrsClient() override;

    // ncacn_ip_tcp to a DRS endpoint. A DC publishes DRS on a dynamic port, so
    // a peer can be named by host alone (port 0) and the port looked up through
    // its endpoint mapper first, the way Windows does it.
    void setPeer(const QString &host, quint16 port);
    void setEpmPort(quint16 port) { m_epmPort = port; }
    quint16 peerPort() const { return m_port; }
    void setTimeouts(int connectMs, int readMs);

    // The security provider. With credentials the bind carries an NTLMSSP
    // NEGOTIATE, the answer carries the CHALLENGE and an AUTH3 completes it;
    // every call is then signed, and sealed at level 6. Without credentials the
    // client binds unauthenticated, which a peer that enforces authentication
    // faults rather than serving.
    void setCredentials(const QString &domain, const QString &user, const QString &password);
    // 1 connect, 2 integrity, 6 privacy (MS-RPCE §2.2.3.5). Default 6.
    void setAuthLevel(quint8 level) { m_authLevel = level; }
    bool isAuthenticated() const { return m_authenticated; }

    // Resolves the port when only a host was given; connectToPeer() calls it.
    bool resolvePeer(QString *error = nullptr);
    bool connectToPeer(QString *error = nullptr);
    void close();
    bool isConnected() const;

    // The DCE bind of the interface, separate from DsBind: the transport
    // handshake has to succeed before any call can be made.
    bool bindInterface(QString *error = nullptr);

    // DsBind (0), which every other call's handle comes from, and DsUnbind (1).
    bool dsBind(QString *error = nullptr);
    bool dsUnbind(QString *error = nullptr);

    // One pull cycle. The caller applies the objects with
    // LdapServer::applyReplication and asks again while `moreData` is true.
    bool getNCChanges(const QString &ncDn, quint64 fromUsn,
                      QList<DirectoryObject> *objects, quint64 *usnHigh,
                      bool *moreData, QString *error = nullptr,
                      QSet<quint32> *unnamedAttids = nullptr,
                      QList<DrsWire::LinkValue> *links = nullptr);

    // DsReplicaUpdateRefs (4): tell the peer that this DSA, named by `destDsa`
    // and the `destDsaName` that resolves to it, replicates `ncDn` from it.
    // This is the reverse of the link a pull uses, and what a stock Samba join
    // sends instead of DsReplicaAdd.
    bool updateRefs(const QString &ncDn, const QUuid &destDsa, const QString &destDsaName,
                    quint32 options, QString *error = nullptr);

    // DsAddEntry (17): create `object` in the peer's directory. `werr` carries
    // the call's own status — a source that already holds the object answers
    // with an "exists" error, which the caller reads as published. `created`,
    // when given, receives the identities the source reports: a source that
    // keeps its own objectGUID rather than the identifier's says so here and
    // nowhere else. false means the call could not be made or its reply could
    // not be read.
    bool addEntry(const DrsWire::AddEntryObject &object, quint32 *werr = nullptr,
                  QString *error = nullptr, QList<QUuid> *created = nullptr);

    // Any other opnum, for the calls this class does not model yet.
    bool call(quint16 opnum, const QByteArray &stub, QByteArray *replyStub,
              QString *error = nullptr);

    QByteArray handle() const { return m_handle; }
    bool interfaceBound() const { return m_interfaceBound; }

signals:
    // One line per call, for the same tracing the server side emits.
    void callCompleted(const QString &operation);

private:
    bool writePdu(const QByteArray &pdu, QString *error);
    // Reads one whole message, joining fragments until PFC_LAST_FRAG. A signed
    // reply is verified and unsealed here; a bind_ack's token comes back in
    // `authToken`.
    bool readMessage(quint32 callId, quint8 *type, QByteArray *body, QByteArray *authToken,
                     quint32 *faultStatus, QString *error);
    bool callInternal(quint16 opnum, const QString &name, const QByteArray &stub,
                      QByteArray *replyStub, QString *error);

    QTcpSocket *m_socket = nullptr;
    QString m_host;
    quint16 m_port = 0;
    quint16 m_epmPort = 135;
    int m_connectTimeoutMs = 5000;
    int m_readTimeoutMs = 30000;
    quint32 m_callId = 0;
    QByteArray m_handle;
    QByteArray m_buffer;
    bool m_interfaceBound = false;

    // NTLMSSP session state: the keys the per-PDU signatures use and the two
    // directions' sequence numbers, which start at zero on each side.
    QString m_domain;
    QString m_user;
    QString m_password;
    bool m_credentialsSet = false;
    bool m_authenticated = false;
    quint8 m_authLevel = 6;
    Ntlm::SessionKeys m_keys;
    Ntlm::Sealer m_sendSealer;
    Ntlm::Sealer m_recvSealer;
    quint32 m_sendSeq = 0;
    quint32 m_recvSeq = 0;
};

#endif // DRSCLIENT_H
