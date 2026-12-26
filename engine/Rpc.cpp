// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Rpc.h"

#include "Asn1.h"
#include "Gss.h"
#include "Schannel.h"

#include <QStringList>

#include <QHostAddress>
#include <QRandomGenerator>
#include <QTcpServer>
#include <QTcpSocket>
#include <QDebug>

#include <memory>

namespace {

// PDU types (DCE 1.1 §12.6.3.1).
enum : quint8 {
    PduRequest = 0,
    PduResponse = 2,
    PduFault = 3,
    PduBind = 11,
    PduBindAck = 12,
    PduBindNak = 13,
    PduAlterContext = 14,
    PduAlterContextResp = 15,
    PduAuth3 = 16
};

// Rejection reasons in a bind_ack result (DCE 1.1 §12.6.3.3).
enum : quint16 {
    ResultAcceptance = 0,
    ResultProviderRejection = 2,
    ReasonNotSupported = 1,
    ReasonTransferSyntaxesNotSupported = 2
};

enum : quint32 {
    FaultAccessDenied = 0x00000005u,
    FaultOpRangeError = 0x1c010002u,
    FaultProtoError = 0x1c010009u
};

// RPC_C_AUTHN_WINNT, RPC_C_AUTHN_GSS_NEGOTIATE and RPC_C_AUTHN_GSS_KERBEROS:
// the security providers AD endpoints see. Windows and Samba negotiate with
// SPNEGO even when the only mechanism on offer is NTLMSSP, so both have to be
// understood; a Kerberos bind arrives either as auth_type 16 (a bare AP-REQ)
// or as auth_type 9 with the Kerberos mechanism inside.
enum : quint8 {
    AuthTypeSpnego = 9,
    AuthTypeNtlm = 10,
    AuthTypeKerberos = 16,
    AuthTypeNetworkLogon = Schannel::AuthType
};

constexpr quint16 kMaxFrag = 4280;

void putLe16(QByteArray &out, quint16 value)
{
    out.append(char(value & 0xff));
    out.append(char((value >> 8) & 0xff));
}

void putLe32(QByteArray &out, quint32 value)
{
    out.append(char(value & 0xff));
    out.append(char((value >> 8) & 0xff));
    out.append(char((value >> 16) & 0xff));
    out.append(char((value >> 24) & 0xff));
}

quint16 readLe16(const QByteArray &data, int pos)
{
    if (pos < 0 || pos + 2 > data.size())
        return 0;
    return quint16(quint8(data.at(pos)) | (quint8(data.at(pos + 1)) << 8));
}

quint32 readLe32(const QByteArray &data, int pos)
{
    if (pos < 0 || pos + 4 > data.size())
        return 0;
    return quint32(quint8(data.at(pos))) | (quint32(quint8(data.at(pos + 1))) << 8)
           | (quint32(quint8(data.at(pos + 2))) << 16) | (quint32(quint8(data.at(pos + 3))) << 24);
}

// Whether a token is a Kerberos message with `tag` (an AP-REQ is 0x6E, an
// AP-REP 0x6F), bare or inside the GSS-API envelope a SPNEGO client may add.
// A SPNEGO NegTokenInit that lists Kerberos among several mechanisms but sends
// an NTLMSSP token has to fall through to the NTLMSSP path instead.
bool isKerberosMessage(const QByteArray &token, quint8 tag)
{
    QByteArray current = token;
    if (!current.isEmpty() && quint8(current.at(0)) == 0x60) {
        QByteArray inner;
        if (!Gss::stripGssEnvelope(current, &inner))
            return false;
        current = inner;
    }
    // The GSS-API framing in front of the message names it: 0x0100 for an
    // AP-REQ, 0x0200 for an AP-REP (RFC 4121 §4.1).
    if (current.size() >= 3
        && ((quint8(current.at(0)) == 0x01 && quint8(current.at(1)) == 0x00)
            || (quint8(current.at(0)) == 0x02 && quint8(current.at(1)) == 0x00)))
        current = current.mid(2);
    return !current.isEmpty() && quint8(current.at(0)) == tag;
}

// The Kerberos mechanism a SPNEGO offer lists first, in its dotted form. RFC
// 4178 has the acceptor choose, and a client that offered Microsoft's
// 1.2.840.48018.1.2.2 ahead of the IETF OID treats a different answer as a
// downgrade: Samba's spnego then requires a mechListMIC in both directions,
// which is a second negotiation this server has no reason to enter when the
// mechanism the client asked for first is the one that was going to be used.
QString firstKerberosMechanism(const QByteArray &token)
{
    Asn1::Element outer;
    if (!Asn1::parse(token, &outer) || outer.tag != 0x60)
        return {};
    for (const Asn1::Element &wrapper : outer.children) {
        if (wrapper.tag != 0xA0) // negTokenInit [0]
            continue;
        Asn1::Element init;
        if (!Asn1::parse(wrapper.value, &init) || init.tag != 0x30)
            continue;
        const Asn1::Element *mechTypes = Asn1::child(init, 0xA0);
        if (!mechTypes)
            continue;
        Asn1::Element list;
        if (!Asn1::parse(mechTypes->value, &list) || list.tag != 0x30)
            continue;
        for (const Asn1::Element &oid : list.children) {
            if (oid.tag != 0x06)
                continue;
            if (oid.value == Gss::kMsKrb5MechOid)
                return QStringLiteral("1.2.840.48018.1.2.2");
            if (oid.value == Gss::kKrb5MechOid)
                return QStringLiteral("1.2.840.113554.1.2.2");
            return {}; // another mechanism is preferred: keep the IETF answer
        }
    }
    return {};
}

// The mechTypes of a SPNEGO NegTokenInit in the two byte forms implementations
// sign: the DER MechTypeList itself (the sequence a client keeps from its own
// offer) and the [0] field that wraps it. RFC 4178 names "the DER encoding of
// the mechTypes list" without settling which of the two, and the two differ only
// in that wrapper, so both are offered to the verifier.
void spnegoMechanisms(const QByteArray &token, QByteArray *list, QByteArray *field)
{
    Asn1::Element outer;
    if (!Asn1::parse(token, &outer) || outer.tag != 0x60)
        return;
    for (const Asn1::Element &wrapper : outer.children) {
        if (wrapper.tag != 0xA0) // negTokenInit [0]
            continue;
        Asn1::Element init;
        if (!Asn1::parse(wrapper.value, &init) || init.tag != 0x30)
            continue;
        const Asn1::Element *mechTypes = Asn1::child(init, 0xA0);
        if (!mechTypes)
            continue;
        Asn1::Element sequence;
        if (!Asn1::parse(mechTypes->value, &sequence) || sequence.tag != 0x30)
            continue;
        *list = Asn1::tlv(0x30, sequence.value);
        *field = Asn1::tlv(0xA0, sequence.value);
        return;
    }
}

void padTo4(QByteArray &out)
{
    while (out.size() % 4 != 0)
        out.append('\0');
}

// Common header: version, type, flags, data representation, lengths, call id.
void appendHeader(QByteArray &out, quint8 type, quint32 callId, quint16 authLength)
{
    out.append(char(5));    // rpc_vers
    out.append(char(0));    // rpc_vers_minor
    out.append(char(type)); // PTYPE
    out.append(char(0x03)); // PFC_FIRST_FRAG | PFC_LAST_FRAG
    out.append(char(0x10)); // little-endian integers and characters
    out.append(char(0));
    out.append(char(0));
    out.append(char(0));
    putLe16(out, 0); // frag_length, patched below
    putLe16(out, authLength);
    putLe32(out, callId);
}

void patchFragLength(QByteArray &pdu)
{
    const quint16 length = quint16(pdu.size());
    pdu[8] = char(length & 0xff);
    pdu[9] = char((length >> 8) & 0xff);
}

quint16 transferSyntaxVersion(const QByteArray &data, int pos)
{
    return readLe16(data, pos);
}

// A GSS-SPNEGO NegTokenResp (RFC 4178 §4.2.2) carrying an NTLMSSP message.
// Answering a NegTokenInit with this is what lets a Windows or Samba client
// continue the exchange; a bare NTLMSSP token would not be understood.
QByteArray spnegoResponse(const QByteArray &ntlmsspToken, quint8 negState)
{
    QByteArray fields;
    // negState: 0 accept-completed, 1 accept-incomplete (challenge sent).
    fields.append(Asn1::tlv(0xA0, Asn1::tlv(0x0A, QByteArray(1, char(negState)))));
    // supportedMech: one mechanism, NTLMSSP (1.3.6.1.4.1.311.2.2.10).
    fields.append(Asn1::tlv(0xA1, Asn1::objectIdentifier(
                                     QStringLiteral("1.3.6.1.4.1.311.2.2.10"))));
    if (!ntlmsspToken.isEmpty())
        fields.append(Asn1::tlv(0xA2, Asn1::octets(0x04, ntlmsspToken)));
    return Asn1::tlv(0xA1, Asn1::sequence(fields));
}

} // namespace

namespace Rpc {

const QByteArray kNdrSyntaxUuid =
    QByteArray::fromHex("04 5d 88 8a eb 1c c9 11 9f e8 08 00 2b 10 48 60");
const QByteArray kNdrsSyntaxUuid =
    QByteArray::fromHex("33 05 71 71 ba be 37 84 84 09 9d 89 2b 89 6c 66");

} // namespace Rpc

RpcServer::RpcServer(QObject *parent) : QObject(parent) {}

RpcServer::~RpcServer()
{
    close();
}

void RpcServer::setInterface(const Rpc::Interface &interface, Rpc::Handler handler)
{
    m_interface = interface;
    m_handler = std::move(handler);
}

void RpcServer::setAuthenticator(Rpc::Authenticator authenticator)
{
    m_authenticator = std::move(authenticator);
}

void RpcServer::setKerberosAcceptor(Rpc::KerberosAcceptor acceptor, Rpc::KerberosFinisher finisher)
{
    m_kerberosAcceptor = std::move(acceptor);
    m_kerberosFinisher = std::move(finisher);
}

void RpcServer::setSchannelAcceptor(Rpc::SchannelAcceptor acceptor)
{
    m_schannelAcceptor = std::move(acceptor);
}

void RpcServer::setDomainNames(const QString &domain, const QString &serverName,
                               const QString &dnsDomain)
{
    m_domain = domain;
    m_serverName = serverName;
    m_dnsDomain = dnsDomain;
}

RpcServer::Verifier RpcServer::splitVerifier(const QByteArray &pdu)
{
    Verifier verifier;
    verifier.bodyEnd = pdu.size();
    const quint16 authLength = readLe16(pdu, 10);
    if (authLength == 0 || pdu.size() < 24 + int(authLength))
        return verifier;
    const int trailerPos = pdu.size() - 8 - int(authLength);
    verifier.present = true;
    verifier.type = quint8(pdu.at(trailerPos));
    verifier.level = quint8(pdu.at(trailerPos + 1));
    verifier.padLength = quint8(pdu.at(trailerPos + 2));
    verifier.contextId = readLe32(pdu, trailerPos + 4);
    verifier.token = pdu.mid(trailerPos + 8, authLength);
    verifier.bodyEnd = qMax(0, trailerPos - int(verifier.padLength));
    return verifier;
}

void RpcServer::appendVerifier(QByteArray &pdu, const Client::Security &security, quint8 padLength,
                               const QByteArray &token)
{
    pdu.append(char(security.type));
    pdu.append(char(security.level));
    pdu.append(char(padLength));
    pdu.append(char(0));
    putLe32(pdu, security.contextId);
    pdu.append(token);
    patchFragLength(pdu);
}

bool RpcServer::listen(quint16 port, const QHostAddress &address)
{
    if (!m_server) {
        m_server = new QTcpServer(this);
        connect(m_server, &QTcpServer::newConnection, this, &RpcServer::onNewConnection);
    }
    if (!m_server->listen(address, port))
        return false;
    return true;
}

void RpcServer::Client::write(const QByteArray &data)
{
    if (sink) {
        sink(data);
        return;
    }
    if (socket)
        socket->write(data);
}

struct RpcServer::ChannelState {
    Client *client = nullptr;
    QByteArray out;
};

RpcServer::Channel::Channel() = default;

RpcServer::Channel::~Channel()
{
    if (m_state && m_state->client) {
        delete m_state->client;
        m_state->client = nullptr;
    }
}

QByteArray RpcServer::Channel::feed(const QByteArray &pdu)
{
    if (!m_state || !m_state->client || !m_server)
        return QByteArray();
    ChannelState *state = m_state.get();
    Client *client = state->client;
    state->out.clear();
    client->sink = [state](const QByteArray &data) { state->out.append(data); };
    m_server->handlePdu(client, pdu);
    client->sink = nullptr;
    QByteArray out = state->out;
    state->out.clear();
    return out;
}

QString RpcServer::Channel::user() const
{
    if (!m_state || !m_state->client)
        return QString();
    return m_state->client->security.user;
}

bool RpcServer::Channel::bound() const
{
    return m_state && m_state->client && m_state->client->assocGroup != 0;
}

void RpcServer::Channel::setTransportIdentity(const QString &user)
{
    if (!m_state || !m_state->client || user.isEmpty())
        return;
    Client *client = m_state->client;
    client->security.active = true;
    client->security.transportOnly = true;
    client->security.user = user;
    // Level 1 (connect) is what a transport that authenticates the connection
    // rather than each PDU reports; nothing is signed on this pipe.
    client->security.level = 1;
}

void RpcServer::Channel::setTransportSessionKey(const QByteArray &sessionKey)
{
    if (!m_state || !m_state->client || sessionKey.isEmpty())
        return;
    m_state->client->security.transportSessionKey = sessionKey;
}

RpcServer::Channel *RpcServer::newChannel(const QString &peer)
{
    auto *channel = new Channel;
    channel->m_server = this;
    channel->m_state = std::make_unique<ChannelState>();
    channel->m_state->client = new Client;
    channel->m_state->client->peer = peer;
    return channel;
}

void RpcServer::close()
{
    for (Client *client : m_clients) {
        if (client->socket) {
            client->socket->disconnect(this);
            client->socket->abort();
            client->socket->deleteLater();
        }
        delete client;
    }
    m_clients.clear();
    if (m_server) {
        m_server->close();
        m_server->deleteLater();
        m_server = nullptr;
    }
}

bool RpcServer::isListening() const
{
    return m_server && m_server->isListening();
}

quint16 RpcServer::serverPort() const
{
    return m_server ? m_server->serverPort() : 0;
}

void RpcServer::onNewConnection()
{
    while (m_server && m_server->hasPendingConnections()) {
        QTcpSocket *socket = m_server->nextPendingConnection();
        auto *client = new Client;
        client->socket = socket;
        client->peer = socket->peerAddress().toString();
        m_clients.append(client);
        connect(socket, &QTcpSocket::readyRead, this, &RpcServer::onReadyRead);
        connect(socket, &QTcpSocket::disconnected, this, &RpcServer::onDisconnected);
        if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
            qWarning("RPC accepted peer=%s", client->peer.toUtf8().constData());
    }
}

void RpcServer::onReadyRead()
{
    auto *socket = qobject_cast<QTcpSocket *>(sender());
    if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
        qWarning("RPC readyRead socket=%p", reinterpret_cast<void *>(socket));
    if (!socket)
        return;
    Client *client = nullptr;
    for (Client *candidate : m_clients) {
        if (candidate->socket == socket) {
            client = candidate;
            break;
        }
    }
    if (!client)
        return;

    client->buffer.append(socket->readAll());
    while (client->buffer.size() >= 16) {
        const quint16 fragLength = readLe16(client->buffer, 8);
        if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
            qWarning("RPC read buffer=%lld frag=%u",
                     static_cast<long long>(client->buffer.size()),
                     static_cast<unsigned>(fragLength));
        if (fragLength < 16) {
            client->buffer.clear();
            socket->disconnectFromHost();
            return;
        }
        if (client->buffer.size() < fragLength)
            return; // wait for the rest of the fragment
        const QByteArray pdu = client->buffer.left(fragLength);
        client->buffer.remove(0, fragLength);
        handlePdu(client, pdu);
    }
}

void RpcServer::onDisconnected()
{
    auto *socket = qobject_cast<QTcpSocket *>(sender());
    if (!socket)
        return;
    for (int i = 0; i < m_clients.size(); ++i) {
        if (m_clients[i]->socket == socket) {
            delete m_clients[i];
            m_clients.removeAt(i);
            break;
        }
    }
    socket->deleteLater();
}

bool RpcServer::trace() const
{
    if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
        return true;
    // One interface at a time: tracing every RPC on a DC buries the one session
    // that is being diagnosed under the console's polling.
    const QString only = qEnvironmentVariable("MONARCHY_RPC_TRACE_ONLY");
    return !only.isEmpty() && m_interface.name.contains(only, Qt::CaseInsensitive);
}

void RpcServer::handlePdu(Client *client, const QByteArray &pdu)
{
    if (trace())
        qWarning("RPC pdu type=%u size=%d pdu=%s", quint8(pdu.at(2)), int(pdu.size()),
                 pdu.toHex().constData());
    const quint8 type = quint8(pdu.at(2));
    const quint32 callId = readLe32(pdu, 12);

    switch (type) {
    case PduBind:
    case PduAlterContext: {
        const bool alter = type == PduAlterContext;
        const QByteArray reply = handleBind(client, pdu, alter);
        if (client->canWrite() && !reply.isEmpty())
            client->write(reply);
        break;
    }
    case PduRequest: {
        if (!m_handler) {
            if (client->canWrite())
                client->write(faultPdu(callId, FaultProtoError));
            return;
        }
        const Verifier verifier = splitVerifier(pdu);
        const quint8 flags = quint8(pdu.at(3));
        int pos = 16;
        pos += 4;                                  // alloc_hint
        const quint16 contextId = readLe16(pdu, pos);
        pos += 2;
        const quint16 opnum = readLe16(pdu, pos);
        pos += 2;
        // PFC_FIRST_FRAG is 0x01, not an object-UUID marker, and the AD
        // management interfaces are context-bound, so no object UUID follows.
        Q_UNUSED(flags)
        // The signature is the last `token.size()` bytes; the sec_trailer sits
        // immediately in front of it, and the stub ends where the trailer starts.
        const int signatureOffset = verifier.present ? pdu.size() - verifier.token.size()
                                                     : pdu.size();
        const int sealedEnd = verifier.present ? signatureOffset - 8 : pdu.size();
        if (pos > sealedEnd) {
            if (client->canWrite())
                client->write(faultPdu(callId, FaultProtoError));
            return;
        }
        QByteArray stub = pdu.mid(pos, sealedEnd - pos);

        // With a security provider configured, nothing is served before a bind
        // has authenticated: an unauthenticated call is refused, not honoured.
        if ((m_authenticator || m_kerberosAcceptor) && !client->security.active) {
            if (client->canWrite())
                client->write(faultPdu(callId, FaultAccessDenied));
            return;
        }

        if (trace())
            qWarning("RPC request auth active=%d level=%d verifier=%d token=%d stub=%d",
                     int(client->security.active), int(client->security.level),
                     int(verifier.present), int(verifier.token.size()), int(stub.size()));

        // An authenticated session must carry a verifier on every call: the
        // signature covers the PDU with its own field excluded (MS-RPCE §2.2.3.4,
        // with the NTLMSSP rules of MS-NLMP §3.4.5.2). Connect level (DCE
        // RPC_C_AUTHN_LEVEL_CONNECT, 2) is the exception: the bind authenticated
        // the connection and later PDUs carry nothing, which is what NTLM clients
        // that complete at connect level send. Kerberos keeps its own rule below.
        if (client->security.active && !client->security.transportOnly) {
            const bool perPduRequired =
                client->security.kerberos ? client->security.level >= 2
                                          : client->security.level > 2;
            if (!verifier.present && perPduRequired) {
                if (client->canWrite())
                    client->write(faultPdu(callId, FaultProtoError));
                return;
            }
            if (!verifier.present) {
                // Connect level: nothing to verify and nothing to unpad.
            } else if (client->security.schannel) {
                if (!verifySchannelRequest(client, verifier, &stub)) {
                    emit requestReceived(
                        QStringLiteral("%1 refused: bad Netlogon signature").arg(m_interface.name));
                    return;
                }
                stub.truncate(stub.size() - int(verifier.padLength));
            } else if (client->security.kerberos) {
                if (!verifyKerberosRequest(client, verifier, &stub)) {
                    emit requestReceived(
                        QStringLiteral("%1 refused: bad Kerberos token").arg(m_interface.name));
                    return;
                }
                stub.truncate(stub.size() - int(verifier.padLength));
            } else {
                // The signature covers the PDU as it was before sealing: the
                // sender signs the plaintext stub and only then ciphers it.
                // Unseal once, rebuild that form, and verify against it
                // (MS-RPCE §2.2.3.4).
                QByteArray plainStub = client->security.privacy
                                           ? client->security.recvSealer.apply(stub)
                                           : stub;
                QByteArray signedData = pdu.left(signatureOffset);
                if (client->security.privacy)
                    signedData.replace(pos, plainStub.size(), plainStub);
                const QByteArray expected = Ntlm::mac(client->security.keys.clientSigningKey,
                                                      client->security.recvSeq, signedData);
                const bool signatureOk =
                    verifier.token.size() == 16 && readLe32(verifier.token, 0) == 1
                    && readLe32(verifier.token, 12) == client->security.recvSeq
                    && Ntlm::secureEquals(expected, verifier.token.mid(4, 8));
                if (!signatureOk) {
                    if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
                        qWarning("RPC signature mismatch seq=%u expected=%s token=%s pdu=%s",
                                 client->security.recvSeq, expected.toHex().constData(),
                                 verifier.token.toHex().constData(), pdu.toHex().constData());
                    emit requestReceived(
                        QStringLiteral("%1 refused: bad signature").arg(m_interface.name));
                    return;
                }
                stub = plainStub;
                stub.truncate(stub.size() - int(verifier.padLength));
                ++client->security.recvSeq;
            }
        }

        Rpc::Call call;
        call.peer = client->peer;
        call.user = client->security.kerberos ? client->security.gss.user
                                              : client->security.user;
        call.contextId = contextId;
        call.opnum = opnum;
        call.stub = stub;
        // The interfaces that cipher their own payload (SAMR's password
        // buffers) key it off the session key: NTLM's exported key, or for
        // Kerberos the service ticket's session key (RFC 4120 §7.5.1).
        if (client->security.transportOnly)
            call.sessionKey = client->security.transportSessionKey;
        else
            call.sessionKey = client->security.kerberos
                                  ? client->security.gss.ticketKey
                                  : client->security.keys.sessionBaseKey;
        emit requestReceived(QStringLiteral("%1 call %2 (opnum %3)")
                                 .arg(m_interface.name)
                                 .arg(callId)
                                 .arg(opnum));

        const QByteArray replyStub = m_handler(call);
        if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
            qWarning("RPC reply opnum %u stub %s", opnum, replyStub.toHex().constData());
        if (!client->canWrite())
            return;

        // A reply carries a verifier when the call did. A Kerberos context at
        // connect level has none: the bind was the whole authentication.
        const bool signedReply = client->security.active && verifier.present;
        const bool kerberosReply = signedReply && client->security.kerberos;
        const bool tokenReply = kerberosReply ? client->security.level >= 2 : signedReply;

        // Netlogon's provider signs the stub and its padding, and seals that
        // whole region under the channel key (MS-NRPC 3.1.4.2.1).
        const int signatureLength =
            client->security.schannel && tokenReply
                ? Schannel::signatureSize(client->security.schannelFlags)
                : 16;

        // A reply goes out as a chain of response PDUs when it does not fit in
        // one fragment (DCE 1.1 §12.6.3.2): each fragment carries a slice of
        // the stub, every fragment is signed or sealed with its own sequence
        // number, and the first and last flags mark the chain. frag_length is
        // a 16-bit field, so a single PDU above 65,535 bytes wraps it and the
        // client rejects the answer.
        const int maxFragment = client->maxRecvFrag > 0
            ? qMin<int>(client->maxRecvFrag, kMaxFrag) : kMaxFrag;
        int chunkLimit = maxFragment - 24;
        if (kerberosReply && tokenReply) {
            // Sealed stubs are padded to a whole cipher block and carry a
            // 60-byte CFX wrap token or a 28-byte MIC token.
            const int tokenSize = client->security.privacy ? 60 : 28;
            chunkLimit = ((maxFragment - 24 - 8 - tokenSize - 16) / 16) * 16;
        } else if (tokenReply) {
            // 8-byte sec_trailer, the signature, and room for the block
            // padding Schannel may add to a sealed payload.
            chunkLimit = ((maxFragment - 24 - 8 - signatureLength - 16) / 4) * 4;
        }
        if (chunkLimit < 16)
            chunkLimit = 16;

        const auto encodeFragment = [&](const QByteArray &chunk, bool firstFrag,
                                        bool lastFrag) -> QByteArray {
            const quint32 allocHint = quint32(replyStub.size());
            QByteArray payload = chunk;
            int pad = 0;
            QByteArray kerberosToken;
            if (kerberosReply && tokenReply) {
                pad = (16 - (payload.size() % 16)) % 16;
                payload.append(QByteArray(pad, '\0'));
                if (client->security.privacy) {
                    const Gss::DceMessage sealed =
                        Gss::dceSeal(payload, client->security.gss.sendSeq,
                                     client->security.gss.etype, client->security.gss.key);
                    if (sealed.payload.size() != payload.size())
                        return QByteArray();
                    payload = sealed.payload;
                    kerberosToken = sealed.verifier;
                } else {
                    kerberosToken = Gss::dceMic(payload, client->security.gss.sendSeq,
                                                client->security.gss.etype,
                                                client->security.gss.key);
                }
                if (kerberosToken.isEmpty())
                    return QByteArray();
                ++client->security.gss.sendSeq;
            } else if (tokenReply) {
                pad = (4 - (chunk.size() % 4)) % 4;
                payload.append(QByteArray(pad, '\0'));
            }

            QByteArray response;
            appendHeader(response, PduResponse, callId,
                         quint16(kerberosReply ? kerberosToken.size()
                                               : (tokenReply ? signatureLength : 0)));
            response[3] = char((firstFrag ? 0x01 : 0x00) | (lastFrag ? 0x02 : 0x00));
            putLe32(response, allocHint);
            putLe16(response, contextId);
            response.append(char(0)); // cancel_count
            response.append(char(0)); // reserved
            const int payloadStart = response.size();
            response.append(payload);
            if (kerberosReply) {
                appendVerifier(response, client->security, quint8(pad), kerberosToken);
            } else if (tokenReply && client->security.schannel) {
                QByteArray sealedPayload;
                const QByteArray signature = Schannel::sign(
                    client->security.schannelFlags, client->security.schannelKey,
                    client->security.schannelSeq, false /* the server is not the initiator */,
                    payload, client->security.privacy, &sealedPayload);
                response.replace(payloadStart, payload.size(), sealedPayload);
                appendVerifier(response, client->security, quint8(pad), signature);
                ++client->security.schannelSeq;
            } else if (tokenReply) {
                appendVerifier(response, client->security, quint8(pad), QByteArray(16, '\0'));
                const int signatureOffset = response.size() - 16;
                QByteArray signature;
                putLe32(signature, 1);
                signature.append(Ntlm::mac(client->security.keys.serverSigningKey,
                                           client->security.sendSeq,
                                           response.left(signatureOffset)));
                putLe32(signature, client->security.sendSeq);
                response.replace(signatureOffset, 16, signature);
                // Sign the plaintext, then cipher it in place: the receiver
                // unseals first and verifies the same bytes we signed.
                if (client->security.privacy)
                    response.replace(payloadStart, payload.size(),
                                     client->security.sendSealer.apply(payload));
                ++client->security.sendSeq;
            } else {
                patchFragLength(response);
            }
            return response;
        };

        const int total = replyStub.size();
        int offset = 0;
        bool firstFrag = true;
        while (offset < total || firstFrag) {
            const int take = qMin(total - offset, chunkLimit);
            const bool lastFrag = offset + take >= total;
            const QByteArray fragment =
                encodeFragment(replyStub.mid(offset, take), firstFrag, lastFrag);
            if (fragment.isEmpty()) {
                if (client->canWrite())
                    client->write(faultPdu(callId, FaultProtoError));
                return;
            }
            client->write(fragment);
            offset += take;
            firstFrag = false;
            if (lastFrag)
                break;
        }
        break;
    }
    case PduAuth3:
        handleAuth3(client, pdu);
        break;
    default:
        break;
    }
}

void RpcServer::handleAuth3(Client *client, const QByteArray &pdu)
{
    const Verifier verifier = splitVerifier(pdu);
    if (!verifier.present)
        return;

    // A Kerberos client whose GSS state machine wanted a reply to its bind
    // sends the closing AP-REP as an AUTH3 instead of an alter_context.
    if (client->security.kerberos) {
        const QByteArray inner = Gss::spnegoNegotiatedToken(verifier.token);
        const QByteArray closing = inner.isEmpty() ? verifier.token : inner;
        if (isKerberosMessage(closing, 0x6F))
            finishKerberos(client, closing);
        return;
    }

    if (!m_authenticator || client->security.challenge.isEmpty())
        return;
    // The client answers inside the wrapper it used: SPNEGO keeps the NTLMSSP
    // AUTHENTICATE in a NegTokenResp, a raw NTLMSSP client sends it directly.
    const QByteArray token = verifier.type == AuthTypeSpnego
                                 ? Ntlm::embeddedToken(verifier.token)
                                 : verifier.token;
    if (Ntlm::messageType(token) != 3)
        return;

    if (!verifyAuthenticate(client, token, verifier.level))
        return;

    // A SPNEGO client is not finished when its AUTHENTICATE is accepted: its
    // GSS state machine still waits for the accept-completed NegTokenResp,
    // which an AUTH3 reply carries. Raw NTLMSSP needs no answer.
    if (verifier.type == AuthTypeSpnego && client->canWrite()) {
        const QByteArray accept = spnegoResponse(QByteArray(), 0);
        QByteArray reply;
        appendHeader(reply, PduAuth3, readLe32(pdu, 12), quint16(accept.size()));
        putLe32(reply, 0); // alloc_hint
        putLe16(reply, 0); // p_cont_id
        reply.append(char(0)); // cancel_count
        reply.append(char(0)); // reserved
        appendVerifier(reply, client->security, 0, accept);
        client->write(reply);
    }
}

QByteArray RpcServer::handleBind(Client *client, const QByteArray &pdu, bool alterContext)
{
    const quint32 callId = readLe32(pdu, 12);
    const quint16 maxXmit = readLe16(pdu, 16);
    const quint16 maxRecv = readLe16(pdu, 18);
    if (maxRecv >= 256)
        client->maxRecvFrag = qMin(maxRecv, kMaxFrag);
    const quint32 assocGroup = readLe32(pdu, 20);
    const int count = quint8(pdu.at(24));
    const Verifier verifier = splitVerifier(pdu);

    // One result per presentation context, in the order they were offered.
    // Windows and Samba bind NDR32 and NDR64 in the same PDU and expect an
    // answer for each, so a single result is a protocol error to them; this
    // server speaks NDR32 only, which is the context it accepts.
    struct ContextResult {
        bool accepted = false;
        quint16 reason = ReasonNotSupported;
    };
    QList<ContextResult> results;
    int pos = 28;
    bool accepted = false;
    quint16 contextId = 0;
    for (int i = 0; i < count && pos + 24 <= verifier.bodyEnd; ++i) {
        const quint16 id = readLe16(pdu, pos);
        const int syntaxCount = quint8(pdu.at(pos + 2));
        pos += 4;
        const QByteArray abstractUuid = pdu.mid(pos, 16);
        const quint16 major = readLe16(pdu, pos + 16);
        const quint16 minor = readLe16(pdu, pos + 18);
        pos += 20;

        bool ndr32 = false;
        for (int s = 0; s < syntaxCount && pos + 20 <= pdu.size(); ++s) {
            if (pdu.mid(pos, 16) == Rpc::kNdrSyntaxUuid
                && transferSyntaxVersion(pdu, pos + 16) == 2)
                ndr32 = true;
            pos += 20;
        }
        // The AD management interfaces are published as 1.0, and clients that
        // predate that (and Samba's own tools) still bind them as 0.0; a DC
        // accepts both for SAMR/LSAD.
        const bool versionOk = (major == m_interface.major && minor == m_interface.minor)
                               || (major <= 1 && minor == 0);
        ContextResult result;
        if (abstractUuid != m_interface.uuid || !versionOk) {
            result.reason = ReasonNotSupported; // abstract syntax not supported
        } else if (!ndr32) {
            // NDR64 alone: the interface is known, the transfer syntax is not.
            result.reason = ReasonTransferSyntaxesNotSupported;
        } else {
            result.accepted = true;
            if (!accepted)
                contextId = id;
            accepted = true;
        }
        results.append(result);
    }

    const auto appendResults = [&results](QByteArray &reply) {
        reply.append(char(results.size()));
        reply.append(char(0));
        putLe16(reply, 0);
        for (const ContextResult &result : results) {
            putLe16(reply, result.accepted ? ResultAcceptance : ResultProviderRejection);
            putLe16(reply, result.accepted ? 0 : result.reason);
            reply.append(Rpc::kNdrSyntaxUuid);
            putLe16(reply, 2);
            putLe16(reply, 0);
        }
        padTo4(reply);
    };

    if (!alterContext) {
        if (accepted) {
            client->assocGroup = assocGroup != 0 ? assocGroup : 0x00000001u;
            emit requestReceived(QStringLiteral("%1 bind accepted (context %2)")
                                     .arg(m_interface.name)
                                     .arg(contextId));
        } else {
            emit requestReceived(QStringLiteral("%1 bind rejected").arg(m_interface.name));
        }
    }

    // NTLMSSP: the client's NEGOTIATE travels in the auth verifier and the
    // answer carries the CHALLENGE; the AUTHENTICATE that follows may arrive in
    // an AUTH3 PDU or in an alter_context, and both are answered in place. With
    // SPNEGO the NTLMSSP message sits inside an ASN.1 wrapper, and so does the
    // answer. Windows and Samba negotiate that way, raw-NTLMSSP clients do not.
    QByteArray authToken;

    // Kerberos: the AP-REQ travels in the bind (auth_type 16, or 9 with the
    // Kerberos mechanism inside) and the AP-REP goes back in the ack. A client
    // that already holds a context sends its closing AP-REP in an
    // alter_context, which completes mutual authentication.
    // A pipe the transport already authenticated can take up Netlogon's own
    // provider on top: that is exactly what a join does once its channel exists.
    if (verifier.present && verifier.type == AuthTypeNetworkLogon && !client->security.schannel
        && !client->security.kerberos)
        authToken = acceptSchannelBind(client, verifier);
    else if (verifier.present && verifier.level != 0 && !client->security.active)
        authToken = acceptKerberosBind(client, verifier);
    else if (verifier.present && client->security.kerberos
             && client->security.awaitingFinal) {
        const QByteArray inner = Gss::spnegoNegotiatedToken(verifier.token);
        const QByteArray closing = inner.isEmpty() ? verifier.token : inner;
        if (isKerberosMessage(closing, 0x6F)
            && finishKerberos(client, closing) && verifier.type == AuthTypeSpnego)
            // supportedMech is optional in a NegTokenResp, and the mechanism was
            // settled in the bind: repeating it here says nothing new.
            authToken = Gss::spnegoResponse(0, QString(), QByteArray());
    } else if (verifier.present && client->security.kerberos
               && !client->security.spnegoMechTypes.isEmpty()) {
        authToken = answerMechListMic(client, verifier.token);
    }

    const bool spnego = !authToken.isEmpty()
                        || (verifier.present && verifier.type == AuthTypeSpnego);
    const QByteArray presented =
        verifier.token.isEmpty()
            ? verifier.token
            : (spnego ? Ntlm::embeddedToken(verifier.token) : verifier.token);
    if (authToken.isEmpty() && !client->security.kerberos && verifier.present
        && verifier.level != 0 && m_authenticator && !presented.isEmpty()
        && (verifier.type == AuthTypeNtlm || spnego)) {
        client->security.type = verifier.type;
        client->security.contextId = verifier.contextId;
        const int messageType = Ntlm::messageType(presented);
        if (messageType == 1) {
            QByteArray challenge(8, '\0');
            for (int i = 0; i < 8; ++i)
                challenge[i] = char(QRandomGenerator::system()->generate() & 0xff);
            client->security.level = verifier.level;
            client->security.challenge = challenge;
            authToken = Ntlm::challengeToken(challenge, m_domain, m_serverName, m_dnsDomain);
            if (spnego)
                authToken = spnegoResponse(authToken, 1); // accept-incomplete
        } else if (messageType == 3 && verifyAuthenticate(client, presented, verifier.level)) {
            if (spnego)
                authToken = spnegoResponse(QByteArray(), 0); // accept-completed
        }
    }

    QByteArray reply;
    appendHeader(reply, alterContext ? PduAlterContextResp : PduBindAck, callId,
                 quint16(authToken.size()));
    putLe16(reply, qMin(maxXmit, kMaxFrag));
    putLe16(reply, qMin(maxRecv, kMaxFrag));
    putLe32(reply, alterContext ? assocGroup : client->assocGroup);
    reply.append(char(0)); // sec_addr_len: no secondary address for TCP
    padTo4(reply);
    appendResults(reply);
    if (!authToken.isEmpty())
        appendVerifier(reply, client->security, 0, authToken);
    else
        patchFragLength(reply);
    return reply;
}

QByteArray RpcServer::acceptSchannelBind(Client *client, const Verifier &verifier)
{
    if (!m_schannelAcceptor || !verifier.present || verifier.level < 2)
        return {};

    const Schannel::BindMessage message = Schannel::parseBind(verifier.token);
    if (!message.parsed) {
        emit requestReceived(QStringLiteral("%1 bind refused: not an NL_AUTH_MESSAGE")
                                 .arg(m_interface.name));
        return {};
    }

    // A message that carries only the UTF-8 names still names its channel
    // through the identity the transport authenticated.
    const QString computer =
        message.computer.isEmpty() ? client->security.user : message.computer;

    Rpc::SchannelCredentials credentials;
    if (!m_schannelAcceptor(message.domain, computer, &credentials)) {
        // Without an established channel there is no key to seal with, so the
        // bind is declined rather than accepted unauthenticated: a client that
        // asks for authenticated RPC and does not get it must fail here.
        client->security.rejected = true;
        emit requestReceived(QStringLiteral("%1 Netlogon bind refused for %2")
                                 .arg(m_interface.name, computer));
        return {};
    }

    client->security.type = verifier.type;
    client->security.level = verifier.level;
    client->security.contextId = verifier.contextId;
    client->security.schannel = true;
    client->security.active = true;
    // The channel replaces the transport's blanket identity: from here every
    // call has to carry a signature made with the channel's key.
    client->security.transportOnly = false;
    client->security.keys.sessionBaseKey = credentials.sessionKey;
    client->security.privacy = verifier.level >= 6;
    client->security.schannelKey = credentials.sessionKey;
    client->security.schannelFlags = credentials.negotiateFlags;
    client->security.schannelSeq = 0;
    if (!credentials.account.isEmpty())
        client->security.user = credentials.account;
    else if (!computer.isEmpty() && client->security.user.isEmpty())
        client->security.user = computer;
    emit requestReceived(
        QStringLiteral("%1 authenticated as %2 (Netlogon channel, level %3)")
            .arg(m_interface.name, client->security.user)
            .arg(verifier.level));
    return Schannel::bindResponse();
}

bool RpcServer::verifySchannelRequest(Client *client, const Verifier &verifier, QByteArray *stub)
{
    if (!client->security.schannel || client->security.level < 2)
        return true;
    if (!verifier.present || verifier.token.isEmpty())
        return false;
    if (!Schannel::open(client->security.schannelFlags, client->security.schannelKey,
                        client->security.schannelSeq, true /* the client is the initiator */,
                        verifier.token, stub)) {
        if (trace())
            qWarning("RPC Netlogon signature: flags=0x%x seq=%llu key=%s sig=%s",
                     client->security.schannelFlags,
                     static_cast<unsigned long long>(client->security.schannelSeq),
                     client->security.schannelKey.toHex().constData(),
                     verifier.token.toHex().constData());
        if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
            qWarning("RPC Netlogon signature refused at seq %llu",
                     static_cast<unsigned long long>(client->security.schannelSeq));
        return false;
    }
    ++client->security.schannelSeq;
    return true;
}

QByteArray RpcServer::acceptKerberosBind(Client *client, const Verifier &verifier)
{
    if (!m_kerberosAcceptor || !verifier.present || verifier.level == 0)
        return {};

    // auth_type 16 carries the AP-REQ directly; auth_type 9 wraps it in a
    // SPNEGO NegTokenInit, and the answer has to go back the same way.
    bool spnego = false;
    QByteArray apReq;
    if (verifier.type == AuthTypeKerberos) {
        apReq = verifier.token;
    } else if (verifier.type == AuthTypeSpnego && Gss::carriesKerberos(verifier.token)) {
        apReq = Gss::kerberosToken(verifier.token);
        spnego = true;
    }
    if (!isKerberosMessage(apReq, 0x6E)) // not an AP-REQ: let the NTLMSSP path try
        return {};

    Rpc::KerberosContext context;
    QString error;
    if (!m_kerberosAcceptor(apReq, &context, &error)) {
        // A rejected bind does not authenticate the connection: the calls that
        // follow are refused, never served unauthenticated.
        client->security.rejected = true;
        if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
            qWarning("RPC Kerberos bind refused: %s", qPrintable(error));
        emit requestReceived(QStringLiteral("%1 Kerberos bind refused: %2")
                                 .arg(m_interface.name, error));
        return {};
    }

    // The same level floor the NTLMSSP path applies: a Kerberos context below
    // it never becomes usable, so no call is served at a level the interface
    // does not accept.
    if (verifier.level < m_interface.minimumAuthLevel) {
        client->security.rejected = true;
        emit requestReceived(
            QStringLiteral("%1 refused: %2 authenticated at level %3, below the level %4 "
                           "this interface serves")
                .arg(m_interface.name, context.user)
                .arg(int(verifier.level))
                .arg(int(m_interface.minimumAuthLevel)));
        return {};
    }

    client->security.type = verifier.type;
    client->security.level = verifier.level;
    client->security.contextId = verifier.contextId;
    client->security.kerberos = true;
    client->security.active = true;
    client->security.privacy = verifier.level >= 6;
    client->security.user = context.user;
    client->security.gss = context;
    client->security.awaitingFinal = true;
    if (spnego)
        spnegoMechanisms(verifier.token, &client->security.spnegoMechTypes,
                         &client->security.spnegoMechTypesField);
    emit requestReceived(QStringLiteral("%1 authenticated as %2 (Kerberos, level %3)")
                             .arg(m_interface.name, context.user)
                             .arg(verifier.level));

    if (!spnego)
        return context.replyToken;
    // The mechToken stays a bare AP-REP, and the negState says the context is
    // complete. A client that binds DRSUAPI asks for DCE style, and MIT's GSS
    // initiator reads the AP-REP *raw* in that mode — it skips the OID and
    // token-id frame entirely (`/* Raw AP-REP */` in mutual_auth) — so framing it
    // is a decode error on the client's side. The negState was the other half:
    // "accept-incomplete" tells the initiator more tokens are coming, so Samba's
    // spnego threw away its half-built context and restarted the mechanism, and
    // the AP-REP it then handed to a brand-new gss context failed with "a
    // parameter was malformed". Both were measured as NT_STATUS_LOGON_FAILURE on
    // `samba-tool drs replicate`.
    QString mech = firstKerberosMechanism(verifier.token);
    if (mech.isEmpty())
        mech = QStringLiteral("1.2.840.113554.1.2.2");
    return Gss::spnegoResponse(0, mech, context.replyToken);
}

bool RpcServer::finishKerberos(Client *client, const QByteArray &token)
{
    if (!m_kerberosFinisher || !client->security.kerberos || !client->security.awaitingFinal)
        return false;

    QString error;
    if (!m_kerberosFinisher(token, client->security.gss, &error)) {
        if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
            qWarning("RPC Kerberos closing token refused: %s", qPrintable(error));
        // The context is only established once mutual authentication completes,
        // so a bad AP-REP costs the whole session.
        client->security.rejected = true;
        client->security.active = false;
        emit requestReceived(QStringLiteral("%1 Kerberos mutual authentication failed: %2")
                                 .arg(m_interface.name, error));
        return false;
    }
    client->security.awaitingFinal = false;
    emit requestReceived(QStringLiteral("%1 Kerberos context established for %2")
                             .arg(m_interface.name, client->security.user));
    return true;
}

QByteArray RpcServer::answerMechListMic(Client *client, const QByteArray &token)
{
    // NegTokenResp { ..., mechListMIC [3] OCTET STRING }. A token without one
    // (the ordinary completed handshake) is not this leg.
    Asn1::Element outer;
    if (!Asn1::parse(token, &outer) || outer.tag != 0xA1)
        return {};
    Asn1::Element sequence;
    if (!Asn1::parse(outer.value, &sequence) || sequence.tag != 0x30)
        return {};
    const Asn1::Element *micField = Asn1::child(sequence, 0xA3);
    if (!micField)
        return {};
    Asn1::Element octets;
    if (!Asn1::parse(micField->value, &octets) || octets.tag != 0x04)
        return {};
    const QByteArray mic = octets.value;

    Client::Security &security = client->security;
    quint64 seq = 0;
    QByteArray signedData;
    for (const QByteArray &candidate : {security.spnegoMechTypes,
                                        security.spnegoMechTypesField}) {
        if (Gss::checkCfxMic(mic, candidate, security.gss.etype, security.gss.key,
                             false /* the initiator signed it */, &seq)) {
            signedData = candidate;
            break;
        }
    }
    if (signedData.isEmpty()) {
        security.rejected = true;
        emit requestReceived(
            QStringLiteral("%1 refused: the SPNEGO mechListMIC does not verify over "
                           "the mechanisms the client offered")
                .arg(m_interface.name));
        return {};
    }
    // The MIC is the last use of its sequence number, so the calls that follow
    // start one past it — the same rule the per-message tokens obey.
    if (quint32(seq) >= security.gss.recvSeq)
        security.gss.recvSeq = quint32(seq) + 1;

    const QByteArray answer =
        Gss::cfxMic(signedData, security.gss.sendSeq, security.gss.etype,
                    security.gss.key, true /* the acceptor signs back */);
    if (answer.isEmpty()) {
        security.rejected = true;
        return {};
    }
    ++security.gss.sendSeq;

    QByteArray fields;
    fields.append(Asn1::tlv(0xA0, Asn1::tlv(0x0A, QByteArray(1, '\0')))); // accept-completed
    fields.append(Asn1::tlv(0xA3, Asn1::octets(0x04, answer)));
    emit requestReceived(
        QStringLiteral("%1 SPNEGO mechListMIC verified and answered").arg(m_interface.name));
    return Asn1::tlv(0xA1, Asn1::sequence(fields));
}

bool RpcServer::verifyKerberosRequest(Client *client, const Verifier &verifier,
                                      QByteArray *stub)
{
    Client::Security &security = client->security;
    if (security.level < 2)
        return true; // the bind authenticated the connection; no per-PDU token

    if (!verifier.present || verifier.token.isEmpty())
        return false;

    quint64 seq = 0;
    if (security.privacy) {
        QByteArray sealed;
        if (!Gss::dceUnseal(verifier.token, *stub, security.gss.etype, security.gss.key, &sealed,
                            &seq)) {
            if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
                qWarning("RPC Kerberos unseal failed: token=%s payload=%s",
                         verifier.token.toHex().constData(), stub->toHex().constData());
            return false;
        }
        if (seq != security.gss.recvSeq)
            return false;
        *stub = sealed;
    } else {
        if (!Gss::checkDceMic(verifier.token, *stub, security.gss.etype, security.gss.key, &seq))
            return false;
        if (seq != security.gss.recvSeq)
            return false;
    }
    ++security.gss.recvSeq;
    return true;
}

void RpcServer::hangUpAfterRefusedBind(Client *client)
{
    if (QTcpSocket *socket = client->socket) {
        QMetaObject::invokeMethod(
            socket, [socket]() { socket->disconnectFromHost(); }, Qt::QueuedConnection);
    }
}

bool RpcServer::verifyAuthenticate(Client *client, const QByteArray &ntlmsspToken, quint8 level)
{
    Ntlm::Authenticate authenticate;
    if (!Ntlm::parseAuthenticate(ntlmsspToken, &authenticate))
        return false;

    Rpc::AuthRequest request;
    request.user = authenticate.user;
    request.domain = authenticate.domain;
    request.challenge = client->security.challenge;
    request.ntResponse = authenticate.ntResponse;
    request.lmResponse = authenticate.lmResponse;
    request.flags = authenticate.flags;

    // An interface may serve nothing below a level, and the level is only known
    // once the AUTHENTICATE declares it: a DRSUAPI context that authenticates at
    // connect level and signs no call is refused here rather than served, which
    // is what a Samba DC does with the same bind.
    if (level < m_interface.minimumAuthLevel) {
        client->security.rejected = true;
        client->security.challenge.clear();
        emit requestReceived(
            QStringLiteral("%1 refused: %2 authenticated at level %3, below the level %4 "
                           "this interface serves")
                .arg(m_interface.name, authenticate.user)
                .arg(level)
                .arg(m_interface.minimumAuthLevel));
        hangUpAfterRefusedBind(client);
        return false;
    }

    Ntlm::SessionKeys keys;
    if (!m_authenticator(request, &keys)) {
        // A failed AUTHENTICATE ends the session: serving the calls that follow
        // would be an authentication downgrade.
        client->security.rejected = true;
        client->security.challenge.clear();
        emit requestReceived(QStringLiteral("%1 authentication failed for %2")
                                 .arg(m_interface.name, authenticate.user));
        hangUpAfterRefusedBind(client);
        return false;
    }

    client->security.keys = keys;
    client->security.user = authenticate.user;
    // The level the AUTH3 declares is the one the session runs at. The bind's
    // sec_trailer carries the level the client asked for when it still had no
    // context to use, and a client need not keep that: impacket asks for
    // PKT_PRIVACY at the bind and then completes at connect level, because
    // set_credentials() resets its level before the AUTHENTICATE is built.
    // Keeping the higher level would demand a verifier on calls it sends
    // unverified by design.
    client->security.level = level;
    client->security.privacy = client->security.level >= 6;
    client->security.active = true;
    if (client->security.privacy) {
        client->security.recvSealer.reset(keys.clientSealingKey);
        client->security.sendSealer.reset(keys.serverSealingKey);
    }
    client->security.challenge.clear();
    emit requestReceived(QStringLiteral("%1 authenticated as %2 (level %3)")
                             .arg(m_interface.name, authenticate.user)
                             .arg(client->security.level));
    return true;
}

QByteArray RpcServer::faultPdu(quint32 callId, quint32 status)
{
    QByteArray fault;
    appendHeader(fault, PduFault, callId, 0);
    putLe32(fault, 0); // alloc_hint
    putLe16(fault, 0); // p_cont_id
    fault.append(char(0)); // cancel_count
    fault.append(char(0)); // reserved
    putLe32(fault, status);
    putLe32(fault, 0); // reserved
    patchFragLength(fault);
    return fault;
}
