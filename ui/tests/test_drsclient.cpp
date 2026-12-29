// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// The outbound half of replication: a client that binds a peer's DRSUAPI
// endpoint, authenticates with NTLMSSP, pulls a GetNCChanges cycle and hands
// the decoded objects to LdapServer::applyReplication. The marshal layer is
// exercised against replies the server built with no socket at all; the
// convergence cases run the whole thing over loopback, with the peer's server
// on its own thread because the client blocks while it waits.

#include <QtTest>

#include <QDate>
#include <QDateTime>
#include <QHash>
#include <QHostAddress>
#include <QTime>
#include <QTimeZone>

#include <optional>
#include <QMutex>
#include <QMutexLocker>
#include <QSemaphore>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThread>

#include <functional>
#include <tuple>
#include <utility>

#include "Drs.h"
#include "DrsClient.h"
#include "Epm.h"
#include "Ndr.h"
#include "LdapServer.h"
#include "Ntlm.h"
#include "ReplicationAgent.h"

namespace {

const QString kBaseDn = QStringLiteral("DC=corp,DC=example,DC=com");
const QString kDomain = QStringLiteral("CORP");
const QString kAccount = QStringLiteral("svc-repl");
const QString kPassword = QStringLiteral("R3pl!cate-2026");

Samr::Config config()
{
    Samr::Config out;
    out.realm = QStringLiteral("CORP.EXAMPLE.COM");
    out.netbios = kDomain;
    out.baseDn = kBaseDn;
    out.domainSid = QStringLiteral("S-1-5-21-1-2-3");
    return out;
}

DirectoryObject domainObject()
{
    DirectoryObject domain;
    domain.id = kBaseDn;
    domain.name = QStringLiteral("corp.example.com");
    domain.type = QStringLiteral("Domain");
    domain.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("1"));
    return domain;
}

DirectoryObject alice()
{
    DirectoryObject user;
    user.id = QStringLiteral("CN=alice,CN=Users,") + kBaseDn;
    user.name = QStringLiteral("alice");
    user.type = QStringLiteral("User");
    user.attributes.insert(QStringLiteral("sAMAccountName"), QStringLiteral("alice"));
    user.attributes.insert(QStringLiteral("userPrincipalName"),
                           QStringLiteral("alice@corp.example.com"));
    user.attributes.insert(QStringLiteral("objectGUID"),
                           QStringLiteral("{33333333-3333-3333-3333-333333333333}"));
    user.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("2"));
    return user;
}

QList<DirectoryObject> fixture()
{
    return QList<DirectoryObject>{domainObject(), alice()};
}

// UTF-16LE with a terminator, for the request builders below; the suite pins
// the bytes by hand instead of borrowing the marshal layer it is testing.
QByteArray wideString(const QString &text)
{
    QByteArray out;
    out.reserve((text.size() + 1) * 2);
    for (const QChar ch : text + QChar(u'\0')) {
        out.append(char(ch.unicode() & 0xff));
        out.append(char((ch.unicode() >> 8) & 0xff));
    }
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

void appendU32(QByteArray &out, quint32 value)
{
    for (int i = 0; i < 4; ++i)
        out.append(char((value >> (8 * i)) & 0xff));
}

quint32 readU32(const QByteArray &bytes)
{
    quint32 value = 0;
    for (int i = 0; i < 4 && i < bytes.size(); ++i)
        value |= quint32(quint8(bytes.at(i))) << (8 * i);
    return value;
}

// One deferred DSNAME as the server reads it: counts, the empty GUID and SID
// slots, then the characters.
void appendDsName(QByteArray &out, const QString &dn)
{
    const quint32 units = quint32(dn.size() + 1);
    appendU32(out, units);
    appendU32(out, 0);
    appendU32(out, 0);
    out.append(QByteArray(16 + 28, '\0'));
    appendU32(out, units * 2);
    out.append(wideString(dn));
}

// DsReplicaAdd level 1 (MS-DRSR 4.1.19): handle, level, the two referents, the
// 84-byte schedule and the options, then the deferred bodies.
QByteArray replicaAddStub(const QByteArray &handle, const QString &ncDn, const QString &address)
{
    QByteArray out = handle;
    appendU32(out, 1u);
    appendU32(out, 0x00020004u);
    appendU32(out, 0x00020008u);
    out.append(QByteArray(84, '\0'));
    appendU32(out, 0u);
    appendDsName(out, ncDn);
    const QByteArray wide = wideString(address);
    appendU32(out, quint32(wide.size() / 2));
    out.append(wide);
    return out;
}

// DsReplicaDel level 1 (MS-DRSR 4.1.20): the same shape, but the address is a
// UTF-8 byte string with max count, offset and actual count.
QByteArray replicaDelStub(const QByteArray &handle, const QString &ncDn, const QString &address)
{
    QByteArray out = handle;
    appendU32(out, 1u);
    appendU32(out, 0x00020004u);
    appendU32(out, 0x00020008u);
    appendU32(out, 0u);
    appendDsName(out, ncDn);
    const QByteArray utf8 = (address + QChar(u'\0')).toUtf8();
    appendU32(out, quint32(utf8.size()));
    appendU32(out, 0u);
    appendU32(out, quint32(utf8.size()));
    out.append(utf8);
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

// objects() returns a QList by value, so a pointer into it dangles as soon as
// the range-for ends. Return the object itself; nullopt means absent.
std::optional<DirectoryObject> liveObject(const LdapServer &store, const QString &name)
{
    for (const DirectoryObject &object : store.objects()) {
        if (object.name == name)
            return object;
    }
    return std::nullopt;
}

// The acceptor side, wired the way DcService wires it: the password's NT hash
// verifies the NTLMv2 response and derives the keys the per-PDU signatures use.
Rpc::Authenticator passwordAuthenticator(const QString &domain, const QString &user,
                                         const QString &password)
{
    const QByteArray ntHash = Ntlm::ntowfV1(password);
    return [domain, user, ntHash](const Rpc::AuthRequest &request, Ntlm::SessionKeys *keys) {
        if (request.user.compare(user, Qt::CaseInsensitive) != 0
            || request.domain.compare(domain, Qt::CaseInsensitive) != 0)
            return false;
        if (!Ntlm::verifyNtlmv2(ntHash, request.user, request.domain, request.challenge,
                                request.ntResponse))
            return false;
        return Ntlm::sessionKeys(ntHash, request.user, request.domain,
                                 request.ntResponse.left(16), keys, request.flags);
    };
}

// The store the peer serves, guarded because the peer reads it on its own
// thread while the test rewrites it between cycles.
struct SharedObjects {
    QMutex mutex;
    QList<DirectoryObject> objects;

    QList<DirectoryObject> snapshot()
    {
        QMutexLocker lock(&mutex);
        return objects;
    }
    void set(const QList<DirectoryObject> &next)
    {
        QMutexLocker lock(&mutex);
        objects = next;
    }
};

// A stand-in for a host's endpoint mapper: it answers the DCE bind and then an
// ept_lookup with a tower naming the port the peer actually serves on. Windows
// registers DRSUAPI the same way, on a port nobody configured by hand.
class EpmStubServer : public QObject
{
public:
    explicit EpmStubServer(quint16 dynamicPort,
                           std::function<void(const QByteArray &)> recorder = {})
        : m_dynamicPort(dynamicPort)
        , m_recorder(std::move(recorder))
    {
        m_server.listen(QHostAddress::LocalHost, 0);
        connect(&m_server, &QTcpServer::newConnection, this, [this]() {
            while (QTcpSocket *socket = m_server.nextPendingConnection()) {
                connect(socket, &QTcpSocket::readyRead, this,
                        [this, socket]() { onData(socket); });
                connect(socket, &QObject::destroyed, this,
                        [this, socket]() { m_buffers.remove(socket); });
                connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
            }
        });
    }

    quint16 port() const { return m_server.serverPort(); }

private:
    void onData(QTcpSocket *socket)
    {
        QByteArray &buffer = m_buffers[socket];
        buffer.append(socket->readAll());
        while (buffer.size() >= 16) {
            const quint16 length = quint16(quint8(buffer.at(8)) | (quint8(buffer.at(9)) << 8));
            if (length < 16 || buffer.size() < length)
                break;
            const QByteArray pdu = buffer.left(length);
            buffer.remove(0, length);
            answer(socket, pdu);
        }
    }

    void answer(QTcpSocket *socket, const QByteArray &pdu)
    {
        const quint8 type = quint8(pdu.at(2));
        const quint32 callId = quint32(quint8(pdu.at(12)))
                               | (quint32(quint8(pdu.at(13))) << 8)
                               | (quint32(quint8(pdu.at(14))) << 16)
                               | (quint32(quint8(pdu.at(15))) << 24);
        if (type == 11)
            socket->write(bindAck(callId));
        else if (type == 0) {
            if (m_recorder)
                m_recorder(pdu.mid(24)); // the request stub, past the header
            socket->write(lookupReply(callId));
        }
    }

    static void appendLe16(QByteArray &out, quint16 value)
    {
        out.append(char(value & 0xff));
        out.append(char((value >> 8) & 0xff));
    }
    static void appendLe32(QByteArray &out, quint32 value)
    {
        appendLe16(out, quint16(value & 0xffff));
        appendLe16(out, quint16(value >> 16));
    }
    static QByteArray responsePdu(quint8 type, quint32 callId, const QByteArray &body)
    {
        const int overhead = type == 2 ? 24 : 16; // a response echoes the call header
        const quint16 total = quint16(overhead + body.size());
        QByteArray out;
        out.append(char(5));    // rpc_vers
        out.append(char(0));    // rpc_vers_minor
        out.append(char(type)); // PTYPE
        out.append(char(0x03)); // first | last fragment
        out.append(char(0x10)); // little-endian
        out.append(QByteArray(3, '\0'));
        appendLe16(out, total);
        out.append(QByteArray(2, '\0')); // auth_length
        appendLe32(out, callId);
        if (type == 2)
            out.append(QByteArray(8, '\0')); // alloc_hint, context, cancel, reserved
        out.append(body);
        return out;
    }

    QByteArray bindAck(quint32 callId) const
    {
        QByteArray body;
        appendLe16(body, 5840);   // max_xmit_frag
        appendLe16(body, 5840);   // max_recv_frag
        appendLe32(body, 0x1001); // assoc_group
        appendLe16(body, 0);      // secondary address length
        appendLe16(body, 0);
        body.append(char(1)); // one presented context
        body.append(QByteArray(3, '\0'));
        appendLe16(body, 0); // acceptance
        appendLe16(body, 0); // reason
        body.append(Rpc::kNdrSyntaxUuid);
        appendLe32(body, 2); // NDR32
        return responsePdu(12, callId, body);
    }

    QByteArray lookupReply(quint32 callId) const
    {
        // The reply a stock 4.24.7 epmapper sends for one match, read off the
        // wire: the handle in place, num_ents as a plain word, the conformant
        // array as max/offset/actual, then one entry — object GUID, a referent
        // to the tower, the annotation as offset/length/bytes — and the tower
        // itself deferred behind the array, opened by its length and the
        // subcontext length. The floors come from the server's own builder, so
        // a change to the tower shape cannot pass here and fail against a DC.
        Epm::Entry entry;
        entry.uuid = Drs::interface().uuid;
        entry.major = Drs::interface().major;
        entry.minor = Drs::interface().minor;
        entry.port = m_dynamicPort;
        entry.annotation = QStringLiteral("drsuapi");
        const QByteArray tower = Epm::tower(entry, QHostAddress::LocalHost, QString());
        const QByteArray annotation = QByteArrayLiteral("drsuapi\0");

        QByteArray stub;
        stub.append(QByteArray(20, '\0')); // ept_lookup_handle
        appendLe32(stub, 1);               // num_ents
        appendLe32(stub, 1);               // maximum count
        appendLe32(stub, 0);               // offset
        appendLe32(stub, 1);               // actual count
        stub.append(QByteArray(16, '\0')); // object: no GUID on these
        appendLe32(stub, 2);               // tower referent
        appendLe32(stub, 0);               // annotation offset
        appendLe32(stub, quint32(annotation.size()));
        stub.append(annotation);
        while (stub.size() % 4 != 0)
            stub.append('\0');
        appendLe32(stub, quint32(tower.size())); // tower_length
        appendLe32(stub, quint32(tower.size())); // subcontext length
        stub.append(tower);
        while (stub.size() % 4 != 0)
            stub.append('\0');
        appendLe32(stub, 0); // status
        return responsePdu(2, callId, stub);
    }

    QTcpServer m_server;
    quint16 m_dynamicPort;
    std::function<void(const QByteArray &)> m_recorder;
    QHash<QTcpSocket *, QByteArray> m_buffers;
};

// A DrsServer with its own event loop, so a blocking client on the test thread
// can talk to it. It stands behind an endpoint mapper, as a DC does.
class DrsServerThread : public QThread
{
public:
    DrsServerThread(std::function<QList<DirectoryObject>()> provider, Samr::Config config,
                    Rpc::Authenticator authenticator = {})
        : m_provider(std::move(provider))
        , m_config(std::move(config))
        , m_authenticator(std::move(authenticator))
    {
    }

    ~DrsServerThread() override
    {
        // A test that fails before it quits the peer must not turn into an
        // abort: destroy the thread only once its event loop has stopped.
        quit();
        wait(5000);
    }

    void waitUntilListening()
    {
        m_ready.acquire();
    }

    // The ept_lookup stub the client sent through the mapper, so a test can
    // check the bytes rather than only that the query was answered.
    QByteArray epmLookupStub()
    {
        QMutexLocker lock(&m_epmMutex);
        return m_epmStub;
    }

    quint16 port() const { return m_port; }
    quint16 epmPort() const { return m_epmPort; }

    // One stub call on the peer's own thread. The topology calls read and write
    // the server's handle table, which the event loop also touches, so they are
    // serialised onto that thread instead of called straight from the test.
    QByteArray handleCall(quint16 opnum, const QByteArray &stub)
    {
        DrsServer *server = nullptr;
        {
            QMutexLocker lock(&m_serverMutex);
            server = m_server;
        }
        if (!server || !isRunning())
            return QByteArray();
        QByteArray reply;
        QMetaObject::invokeMethod(
            server, [server, opnum, stub, &reply]() { reply = server->handleCall(opnum, stub); },
            Qt::BlockingQueuedConnection);
        return reply;
    }

    QList<ReplicaDestination> replicaDestinations()
    {
        DrsServer *server = nullptr;
        {
            QMutexLocker lock(&m_serverMutex);
            server = m_server;
        }
        if (!server || !isRunning())
            return {};
        QList<ReplicaDestination> found;
        QMetaObject::invokeMethod(
            server,
            [server, &found]() { found = server->replicaDestinations(); },
            Qt::BlockingQueuedConnection);
        return found;
    }

    int replicaSourceCount()
    {
        DrsServer *server = nullptr;
        {
            QMutexLocker lock(&m_serverMutex);
            server = m_server;
        }
        if (!server || !isRunning())
            return 0;
        int count = 0;
        QMetaObject::invokeMethod(
            server,
            [server, &count]() { count = server->replicaSources().size(); },
            Qt::BlockingQueuedConnection);
        return count;
    }

protected:
    void run() override
    {
        DrsServer server;
        {
            QMutexLocker lock(&m_serverMutex);
            m_server = &server;
        }
        server.setConfig(m_config);
        server.setObjectProvider(m_provider);
        if (m_authenticator) {
            server.setDomainNames(kDomain, QStringLiteral("DC01"),
                                  QStringLiteral("corp.example.com"));
            server.setAuthenticator(m_authenticator);
        }
        QObject::connect(&server, &DrsServer::requestReceived, [](const QString &line) {
            qWarning("DRS: %s", qPrintable(line));
        });
        const bool listening = server.listen(0);
        m_port = listening ? server.serverPort() : 0;
        EpmStubServer epm(m_port, [this](const QByteArray &stub) {
            QMutexLocker lock(&m_epmMutex);
            m_epmStub = stub;
        });
        m_epmPort = epm.port();
        m_ready.release();
        if (listening)
            exec();
    }

private:
    std::function<QList<DirectoryObject>()> m_provider;
    Samr::Config m_config;
    Rpc::Authenticator m_authenticator;
    quint16 m_port = 0;
    quint16 m_epmPort = 0;
    QMutex m_serverMutex;
    QMutex m_epmMutex;
    QByteArray m_epmStub;
    DrsServer *m_server = nullptr;
    QSemaphore m_ready;
};

} // namespace

class DrsClientTest : public QObject
{
    Q_OBJECT

private slots:
    // The wire layer alone: a bind reply and a GetNCChanges reply produced by
    // the server, decoded without a socket. If this fails the framing is
    // wrong, not the network.
    void marshalRoundTripWithoutASocket()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([]() { return fixture(); });

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(server.handleCall(0, DrsWire::dsBindRequest()),
                                          &handle, &werr));
        QCOMPARE(werr, quint32(0));
        QCOMPARE(handle.size(), DrsWire::kHandleSize);

        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        QVERIFY(DrsWire::parseGetNCChangesReply(
            server.handleCall(3, DrsWire::getNCChangesRequest(handle, kBaseDn, 0, 1000)),
            &objects, &usnHigh, &moreData, &werr));
        QCOMPARE(werr, quint32(0));
        QVERIFY(!moreData);
        QCOMPARE(objects.size(), 2);
        QVERIFY(usnHigh > 0);

        const DirectoryObject *user = nullptr;
        for (const DirectoryObject &object : objects) {
            if (object.name == QStringLiteral("alice"))
                user = &object;
        }
        QVERIFY(user != nullptr);
        QCOMPARE(user->type, QStringLiteral("User"));
        QCOMPARE(user->attributes.value(QStringLiteral("sAMAccountName")),
                 QStringLiteral("alice"));
        QVERIFY(!user->attributes.value(QStringLiteral("objectGUID")).isEmpty());
    }

    // A DsBind reply from a stock DC, byte for byte as Samba 4.24.7 sent it:
    // a 48-byte info block, so 84 bytes in all, with the handle at 60 and the
    // status at 80. The parser used to require 88 and refused this reply.
    void acceptsTheEightyFourByteBindReplyAStockDcSends()
    {
        const QByteArray reply = QByteArray::fromHex(
            "0800020030000000300000006fffff2f5d2dcb4d5d666e4e9a69e76bfcdf3b0f"
            "000000000000000002000000c1761131d2a4344eb707967c37822bc500000000"
            "362c52905e365f439b72b181ca85fccb00000000");
        QCOMPARE(reply.size(), 84);

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(reply, &handle, &werr));
        QCOMPARE(werr, quint32(0));
        QCOMPARE(handle.toHex(),
                 QByteArrayLiteral("00000000362c52905e365f439b72b181ca85fccb"));

        // The last word is load-bearing: a reply cut before the status is not
        // a reply.
        QVERIFY(!DrsWire::parseDsBindReply(reply.left(80), &handle, &werr));
    }

    // The naming context in a GetNCChanges request is a DSNAME, and its two
    // counts are not the same number: the conformant count carries the
    // terminator, NameLen does not, and the byte size sums the fixed part and
    // the characters. A stock server refused a stub whose NameLen repeated the
    // conformant count (`got 20 expected 21`), so the offsets are pinned
    // against the values its own 272-byte request carries for the same name.
    void aGetNCChangesRequestCountsTheNameWithoutItsTerminator()
    {
        const QByteArray stub = DrsWire::getNCChangesRequest(
            QByteArray(DrsWire::kHandleSize, '\0'), QStringLiteral("DC=cyberdyne,DC=lan"), 0,
            1000);
        QCOMPARE(stub.size(), 244);
        QCOMPARE(readU32(stub.mid(0x94, 4)), 96u);  // structLen: 56 + 40
        QCOMPARE(readU32(stub.mid(0xc8, 4)), 19u);  // NameLen: the characters
        QCOMPARE(readU32(stub.mid(0x90, 4)), 20u);  // conformant count: with the NUL
        QCOMPARE(stub.mid(0xcc), Ndr::utf16le(QStringLiteral("DC=cyberdyne,DC=lan\0")));
    }

    // The uptodate vector in a reply from a stock DC: the deferred array's own
    // conformant count, four bytes of padding to the struct's eight-byte
    // boundary, then the four head words and the cursors. Samba 4.24.7 writes
    // exactly `1, 0, 2, 0, 1, 0` there and puts its prefix table's 42 at 304;
    // reading five words from the count made the cursor count zero and asked
    // for the table at 268.
    void anUptodateVectorFollowsItsArrayCountOnAnEightByteBoundary()
    {
        QByteArray stub;
        appendU32(stub, 6); // pdwOutVersion
        appendU32(stub, 6); // union tag: DRS_MSG_GETCHGREPLY_V6
        stub.append(QByteArray(32, '\0')); // uuidDsaObjSrc, uuidInvocIdSrc
        appendU32(stub, 0x00020000u);      // pNC: present
        while (stub.size() % 8 != 0)
            stub.append('\0');
        auto appendU64 = [&stub](quint64 value) {
            for (int i = 0; i < 8; ++i)
                stub.append(char((value >> (8 * i)) & 0xff));
        };
        for (int i = 0; i < 3; ++i)       // usnvecFrom echoes the request
            appendU64(0);
        appendU64(0);    // usnTo.usnHighObjUpdate
        appendU64(0);    // usnTo.usnReserved
        appendU64(4194); // usnTo.usnHighPropUpdate
        appendU32(stub, 0x00020004u); // pUpToDateVecSrc
        appendU32(stub, 42);          // PrefixTableSrc.PrefixCount
        appendU32(stub, 0x00020008u); // pPrefixEntry
        appendU32(stub, 0);           // ulExtendedRet
        appendU32(stub, 0);           // cNumObjects
        appendU32(stub, 0);           // cNumBytes
        appendU32(stub, 0);           // pObjects: none
        appendU32(stub, 0);           // fMoreData
        appendU32(stub, 0);           // nc_object_count
        appendU32(stub, 0);           // nc_linked_attributes_count
        appendU32(stub, 0);           // linked_attributes_count
        appendU32(stub, 0);           // linked_attributes: none
        appendU32(stub, 0);           // drs_error

        // The naming context, exactly as the reply defers it: 20 units with
        // the terminator, a 96-byte struct, NameLen 19.
        QCOMPARE(stub.size(), 148);
        const QByteArray chars = wideString(QStringLiteral("DC=cyberdyne,DC=lan"));
        appendU32(stub, 20); // conformant count, terminator included
        appendU32(stub, 96); // structLen: 56 + 40
        appendU32(stub, 24); // SidLen
        stub.append(QByteArray(16 + 28, '\0')); // GUID and the SID slot
        appendU32(stub, 19);                    // NameLen: the characters
        stub.append(chars);

        // The vector: count, pad to 8, four head words, one 32-byte cursor.
        QCOMPARE(stub.size(), 248);
        appendU32(stub, 1);                     // conformant array count
        appendU32(stub, 0);                     // pad to the struct's eight
        QCOMPARE(stub.size(), 256);
        appendU32(stub, 2);                     // dwVersion
        appendU32(stub, 0);                     // dwReserved1
        appendU32(stub, 1);                     // cNumCursors
        appendU32(stub, 0);                     // dwReserved2
        stub.append(QByteArray::fromHex("eb8f3321a1f24f2d9c1e8a5b6f0d3c2e")); // invocation
        appendU64(4194);                        // usnHighPropUpdate
        appendU64(0);                           // timeLastSyncSuccess
        QCOMPARE(stub.size(), 304);

        // The prefix table: its own count, the triples, then the OID bytes.
        appendU32(stub, 42);
        for (quint32 i = 0; i < 42; ++i) {
            appendU32(stub, i); // ndx
            appendU32(stub, 2); // length
            appendU32(stub, 0x00020010u + i);
        }
        for (quint32 i = 0; i < 42; ++i) {
            appendU32(stub, 2); // the array's own count
            stub.append(QByteArray::fromHex("5504"));
            while (stub.size() % 4 != 0)
                stub.append('\0');
        }

        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseGetNCChangesReply(stub, &objects, &usnHigh, &moreData, &werr));
        QCOMPARE(werr, quint32(0));
        QVERIFY(!moreData);
        QVERIFY(objects.isEmpty());
        QCOMPARE(usnHigh, quint64(4194));

        // The four bytes of padding are load-bearing: without them every head
        // word moves up one and the table count is read from the cursors.
        QByteArray unpadded = stub.left(248) + stub.mid(256);
        QVERIFY(!DrsWire::parseGetNCChangesReply(unpadded, &objects, &usnHigh, &moreData,
                                                &werr));
    }

    // Samba 4.24.7 put 227 chain elements in one reply: every header
    // contiguous at 32 bytes from 1392, then every body from 8656. The walk
    // nested once per element and refused at depth 65, so it never read a
    // body of that reply. 200 elements is enough to pin the cap.
    void aChainLongerThanSixtyFourElementsParses()
    {
        QList<DirectoryObject> many{domainObject()};
        for (int i = 0; i < 199; ++i) {
            DirectoryObject user = alice();
            user.id = QStringLiteral("CN=user%1,CN=Users,").arg(i) + kBaseDn;
            user.name = QStringLiteral("user%1").arg(i);
            many.append(user);
        }

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([many]() { return many; });

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(server.handleCall(0, DrsWire::dsBindRequest()),
                                          &handle, &werr));
        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        QVERIFY(DrsWire::parseGetNCChangesReply(
            server.handleCall(3, DrsWire::getNCChangesRequest(handle, kBaseDn, 0, 1000)),
            &objects, &usnHigh, &moreData, &werr));
        QCOMPARE(objects.size(), 200);
        // Bodies are deferred deepest-first, so the order of the decoded list
        // is the walk's, not the batch's: membership is what this pins.
        QSet<QString> ids;
        for (const DirectoryObject &object : objects)
            ids.insert(object.id);
        QCOMPARE(ids.size(), 200);
        QVERIFY(ids.contains(kBaseDn));
        QVERIFY(ids.contains(QStringLiteral("CN=user198,CN=Users,") + kBaseDn));
    }

    // The attribute array in that reply: 25 triples, and two of them are a
    // value-less (attrTyp, 0, null) — 0x00090037 and 0x00090040. Our reader
    // required a referent for every triple and stopped at 8928. The array is
    // deferred, so a zero count with a live referent would be a body that
    // never comes.
    void anAttributeWithNoValuesCarriesANullArrayReferent()
    {
        QByteArray stub;
        appendU32(stub, 6); // pdwOutVersion
        appendU32(stub, 6); // union tag: DRS_MSG_GETCHGREPLY_V6
        stub.append(QByteArray(32, '\0')); // uuidDsaObjSrc, uuidInvocIdSrc
        appendU32(stub, 0x00020000u);      // pNC: present
        while (stub.size() % 8 != 0)
            stub.append('\0');
        auto appendU64 = [&stub](quint64 value) {
            for (int i = 0; i < 8; ++i)
                stub.append(char((value >> (8 * i)) & 0xff));
        };
        for (int i = 0; i < 6; ++i) // usnvecFrom, then usnTo
            appendU64(0);
        appendU32(stub, 0x00020004u); // pUpToDateVecSrc
        appendU32(stub, 0);           // PrefixTableSrc.PrefixCount
        appendU32(stub, 0);           // pPrefixEntry: none
        appendU32(stub, 0);           // ulExtendedRet
        appendU32(stub, 1);           // cNumObjects
        appendU32(stub, 0);           // cNumBytes
        appendU32(stub, 0x00020020u); // pObjects
        appendU32(stub, 0);           // fMoreData
        appendU32(stub, 1);           // nc_object_count
        appendU32(stub, 0);           // nc_linked_attributes_count
        appendU32(stub, 0);           // linked_attributes_count
        appendU32(stub, 0);           // linked_attributes: none
        appendU32(stub, 0);           // drs_error
        appendDsName(stub, kBaseDn);

        appendU32(stub, 1); // the vector's conformant count
        while (stub.size() % 8 != 0)
            stub.append('\0');
        appendU32(stub, 2); // dwVersion
        appendU32(stub, 0); // dwReserved1
        appendU32(stub, 1); // cNumCursors
        appendU32(stub, 0); // dwReserved2
        stub.append(QByteArray(16, '\0')); // uuidSourceDsaInvocationID
        appendU64(7); // usnHighPropUpdate
        appendU64(0); // timeLastSyncSuccess
        appendU32(stub, 0); // the prefix table's own count

        appendU32(stub, 0);           // pNextEntInf: the last element
        appendU32(stub, 0x00020040u); // pName
        appendU32(stub, 1);           // ulFlags: ENTINF_FROM_MASTER
        appendU32(stub, 3);           // AttrBlock.attrCount
        appendU32(stub, 0x00020044u); // pAttr
        appendU32(stub, 1);           // fIsNCPrefix
        appendU32(stub, 0);           // pParentGuid: none
        appendU32(stub, 0);           // pMetaDataExt: none
        appendDsName(stub, kBaseDn);

        appendU32(stub, 3); // the deferred array's max_count
        appendU32(stub, 0x00090037u); // a value-less attribute
        appendU32(stub, 0);           // valCount
        const int nullReferent = stub.size();
        appendU32(stub, 0);           // pAVal: null
        appendU32(stub, 3);           // cn
        appendU32(stub, 1);           // valCount
        appendU32(stub, 0x00020048u); // pAVal
        // An ATTID this client has no name for, carrying a value: the value is
        // dropped, and that is what the pull has to be able to report. Prefix
        // 0x29 is outside the measured map, so no schema row can carry it.
        appendU32(stub, 0x00290001u);
        appendU32(stub, 1);           // valCount
        appendU32(stub, 0x00020050u); // pAVal
        appendU32(stub, 1);           // ATTRVAL_ARRAY.max_count
        const QByteArray cn = Ndr::utf16le(kBaseDn);
        appendU32(stub, quint32(cn.size()));
        appendU32(stub, 0x0002004cu); // pVal
        appendU32(stub, quint32(cn.size())); // PBYTE_ARRAY.max_count
        stub.append(cn);
        // A value leaf opens on a four-byte boundary, so the next array does
        // too; the reader aligns here and would otherwise be read two bytes
        // into the count that follows.
        while (stub.size() % 4 != 0)
            stub.append('\0');
        appendU32(stub, 1);           // the unnamed attribute's ATTRVAL_ARRAY
        appendU32(stub, 4);
        appendU32(stub, 0x00020054u);
        appendU32(stub, 4);           // PBYTE_ARRAY.max_count
        stub.append("mail");

        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        quint32 werr = 1;
        QSet<quint32> unnamed;
        QVERIFY(DrsWire::parseGetNCChangesReply(stub, &objects, &usnHigh, &moreData, &werr,
                                                &unnamed));
        QCOMPARE(objects.size(), 1);
        QCOMPARE(objects.at(0).id, kBaseDn);
        QCOMPARE(objects.at(0).attributes.value(QStringLiteral("cn")), kBaseDn);
        // Only an ATTID that carried a value loses something; the value-less
        // 0x00090037 drops nothing and is not reported.
        QCOMPARE(unnamed.size(), 1);
        QVERIFY(unnamed.contains(0x00290001u));
        QVERIFY(!unnamed.contains(0x00000003u)); // cn is named, not dropped

        // A non-null referent on a zero count would be a body the reader still
        // has to find, so it is refused rather than left unread.
        QByteArray liveReferent = stub;
        liveReferent[nullReferent] = '\x48';
        QVERIFY(!DrsWire::parseGetNCChangesReply(liveReferent, &objects, &usnHigh,
                                                 &moreData, &werr));
    }

    // Measured on a stock 4.24.7 DC: its schema serves isDeleted under
    // 1.2.840.113556.1.2.48, which is ATTID 0x00020030, and a pull carries the
    // tombstone flag under exactly that id. 1.2.840.113556.1.4.3 — the id this
    // client used to name isDeleted — is replPropertyMetaData, so the flag was
    // read from an attribute that does not carry it while the real one was
    // dropped, and a partner was told the value belonged to the wrong name.
    void aTombstoneFlagIsReadUnderIsDeletedAndNotUnderReplPropertyMetaData()
    {
        QByteArray stub;
        appendU32(stub, 6); // pdwOutVersion
        appendU32(stub, 6); // union tag: DRS_MSG_GETCHGREPLY_V6
        stub.append(QByteArray(32, '\0')); // uuidDsaObjSrc, uuidInvocIdSrc
        appendU32(stub, 0x00020000u);      // pNC: present
        while (stub.size() % 8 != 0)
            stub.append('\0');
        for (int i = 0; i < 6; ++i) // usnvecFrom, then usnTo
            stub.append(QByteArray(8, '\0'));
        appendU32(stub, 0x00020004u); // pUpToDateVecSrc
        appendU32(stub, 0);           // PrefixTableSrc.PrefixCount
        appendU32(stub, 0);           // pPrefixEntry: none
        appendU32(stub, 0);           // ulExtendedRet
        appendU32(stub, 1);           // cNumObjects
        appendU32(stub, 0);           // cNumBytes
        appendU32(stub, 0x00020020u); // pObjects
        appendU32(stub, 0);           // fMoreData
        appendU32(stub, 1);           // nc_object_count
        appendU32(stub, 0);           // nc_linked_attributes_count
        appendU32(stub, 0);           // linked_attributes_count
        appendU32(stub, 0);           // linked_attributes: none
        appendU32(stub, 0);           // drs_error
        appendDsName(stub, kBaseDn);

        appendU32(stub, 1); // the vector's conformant count
        while (stub.size() % 8 != 0)
            stub.append('\0');
        appendU32(stub, 2); // dwVersion
        appendU32(stub, 0); // dwReserved1
        appendU32(stub, 1); // cNumCursors
        appendU32(stub, 0); // dwReserved2
        stub.append(QByteArray(16, '\0')); // uuidSourceDsaInvocationID
        stub.append(QByteArray(8, '\0'));  // usnHighPropUpdate
        stub.append(QByteArray(8, '\0'));  // timeLastSyncSuccess
        appendU32(stub, 0);                // the prefix table's own count

        appendU32(stub, 0);           // pNextEntInf: the last element
        appendU32(stub, 0x00020040u); // pName
        appendU32(stub, 1);           // ulFlags: ENTINF_FROM_MASTER
        appendU32(stub, 3);           // AttrBlock.attrCount
        appendU32(stub, 0x00020044u); // pAttr
        appendU32(stub, 1);           // fIsNCPrefix
        appendU32(stub, 0);           // pParentGuid: none
        appendU32(stub, 0);           // pMetaDataExt: none
        appendDsName(stub, kBaseDn);

        const QByteArray cn = Ndr::utf16le(kBaseDn);
        // The deferred array's count, then the three entries: the tombstone
        // flag, the same value under the id that used to be called isDeleted,
        // and a plain name to prove the chain still reads.
        appendU32(stub, 3);
        appendU32(stub, 0x00020030u); // isDeleted: BOOLEAN
        appendU32(stub, 1);
        appendU32(stub, 0x00020060u); // pAVal
        appendU32(stub, 0x00090003u); // replPropertyMetaData
        appendU32(stub, 1);
        appendU32(stub, 0x00020070u); // pAVal
        appendU32(stub, 0x00000003u); // cn
        appendU32(stub, 1);
        appendU32(stub, 0x00020080u); // pAVal

        appendU32(stub, 1);           // ATTRVAL_ARRAY.max_count
        appendU32(stub, 4);           // the flag is four bytes little-endian
        appendU32(stub, 0x00020064u); // pVal
        appendU32(stub, 4);           // PBYTE_ARRAY.max_count
        stub.append(QByteArray::fromHex("01000000"));
        while (stub.size() % 4 != 0)
            stub.append('\0');
        appendU32(stub, 1);           // the second array
        appendU32(stub, 4);
        appendU32(stub, 0x00020074u);
        appendU32(stub, 4);           // four bytes of metadata placeholder
        stub.append("meta");
        appendU32(stub, 1); // the third array
        appendU32(stub, quint32(cn.size()));
        appendU32(stub, 0x00020084u);
        appendU32(stub, quint32(cn.size()));
        stub.append(cn);
        while (stub.size() % 4 != 0)
            stub.append('\0');

        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        quint32 werr = 1;
        QSet<quint32> unnamed;
        QVERIFY(DrsWire::parseGetNCChangesReply(stub, &objects, &usnHigh, &moreData, &werr,
                                                &unnamed));
        QCOMPARE(objects.size(), 1);
        QCOMPARE(objects.at(0).attributes.value(QStringLiteral("isDeleted")),
                 QStringLiteral("TRUE"));
        QCOMPARE(objects.at(0).attributes.value(QStringLiteral("cn")), kBaseDn);
        // Nothing is filed under isDeleted twice, and the id that means
        // replPropertyMetaData is named as that and not as the tombstone flag.
        QCOMPARE(Drs::attributeNameForId(0x00090003u),
                 QStringLiteral("replPropertyMetaData"));
        QVERIFY(!unnamed.contains(0x00020030u));
    }

    // pMetaDataExt: every chain element carries one body behind its parent
    // GUID, and node 0 — the NC head — has no parent GUID body to skip, so its
    // metadata follows its attribute block directly. Each body is a count, the
    // deferred array's own count on the stream-absolute eight-byte boundary,
    // then 40-byte entries. Which of the two pads is present depends on where
    // the body starts, so a fixed four bytes is right for one element and four
    // bytes early for the next. Samba 4.24.7 writes both shapes in one reply
    // and our reader stopped at 14824 reading a DSNAME where a body began.
    void aChainElementSkipsItsMetadataBodyOnTheStreamBoundary()
    {
        auto reply = [](const QString &dn) {
            QByteArray stub;
            appendU32(stub, 6); // pdwOutVersion
            appendU32(stub, 6); // union tag: DRS_MSG_GETCHGREPLY_V6
            stub.append(QByteArray(32, '\0')); // uuidDsaObjSrc, uuidInvocIdSrc
            appendU32(stub, 0x00020000u);      // pNC: present
            while (stub.size() % 8 != 0)
                stub.append('\0');
            for (int i = 0; i < 6; ++i)
                stub.append(QByteArray(8, '\0')); // usnvecFrom, usnTo
            appendU32(stub, 0x00020004u); // pUpToDateVecSrc
            appendU32(stub, 0);           // PrefixTableSrc.PrefixCount
            appendU32(stub, 0);           // pPrefixEntry: none
            appendU32(stub, 0);           // ulExtendedRet
            appendU32(stub, 1);           // cNumObjects
            appendU32(stub, 0);           // cNumBytes
            appendU32(stub, 0x00020020u); // pObjects
            appendU32(stub, 0);           // fMoreData
            appendU32(stub, 1);           // nc_object_count
            appendU32(stub, 0);           // nc_linked_attributes_count
            appendU32(stub, 0);           // linked_attributes_count
            appendU32(stub, 0);           // linked_attributes: none
            appendU32(stub, 0);           // drs_error
            appendDsName(stub, dn);

            appendU32(stub, 1); // the vector's conformant count
            while (stub.size() % 8 != 0)
                stub.append('\0');
            appendU32(stub, 2); // dwVersion
            appendU32(stub, 0); // dwReserved1
            appendU32(stub, 1); // cNumCursors
            appendU32(stub, 0); // dwReserved2
            stub.append(QByteArray(16, '\0')); // uuidSourceDsaInvocationID
            stub.append(QByteArray(16, '\0')); // usnHighPropUpdate, last sync
            appendU32(stub, 0); // the prefix table's own count

            appendU32(stub, 0);           // pNextEntInf: the last element
            appendU32(stub, 0x00020040u); // pName
            appendU32(stub, 1);           // ulFlags: ENTINF_FROM_MASTER
            appendU32(stub, 0);           // AttrBlock.attrCount
            appendU32(stub, 0);           // pAttr: none
            appendU32(stub, 1);           // fIsNCPrefix
            appendU32(stub, 0);           // pParentGuid: none
            appendU32(stub, 0x00020060u); // pMetaDataExt
            appendDsName(stub, dn);

            const int bodyStart = stub.size();
            appendU32(stub, 3); // cNumProps
            while (stub.size() % 8 != 0)
                stub.append('\0');
            const int maxAt = stub.size();
            appendU32(stub, 3); // the array's own count mirrors cNumProps
            while (stub.size() % 8 != 0)
                stub.append('\0');
            for (int i = 0; i < 3; ++i) {
                appendU32(stub, 1); // dwVersion
                appendU32(stub, 0);
                stub.append(QByteArray(8, '\0'));  // timeChanged
                stub.append(QByteArray(16, '\0')); // uuidDsaOriginating
                stub.append(QByteArray(8, '\0'));  // usnOriginating
            }
            return std::make_tuple(stub, bodyStart, maxAt - bodyStart);
        };

        // The name length decides the body's place on an eight-byte boundary,
        // and with it which pad the body carries.
        const QStringList names{QStringLiteral("DC=cyberdyne,DC=lan"),
                                QStringLiteral("CN=averylongname,CN=Users,DC=cyberdyne,DC=lan")};
        QSet<int> parities;
        QSet<int> maxOffsets;
        for (const QString &dn : names) {
            const auto built = reply(dn);
            parities.insert(std::get<1>(built) % 8);
            maxOffsets.insert(std::get<2>(built));
            QList<DirectoryObject> objects;
            quint64 usnHigh = 0;
            bool moreData = true;
            quint32 werr = 1;
            QVERIFY(DrsWire::parseGetNCChangesReply(std::get<0>(built), &objects, &usnHigh,
                                                    &moreData, &werr));
            QCOMPARE(objects.size(), 1);
            QCOMPARE(objects.at(0).id, dn);
        }
        // Both parities were exercised: one body pads after the first count,
        // the other only after the second.
        QCOMPARE(parities.size(), 2);
        QCOMPARE(maxOffsets.size(), 2);
    }

    // A stock DC does not put a group's members in the group's attribute block:
    // it sends them as rgValues entries that name the group, the attribute and
    // one member each. Reading only attribute blocks left every group that
    // arrived with members already on it with none, so the shape is pinned here:
    // a 72-byte REPLVALINF_V1 record, then the object's DSNAME and the value.
    void aLinkedValueNamesTheGroupAndTheMember()
    {
        const QString group = QStringLiteral("CN=Nostromo Crew,CN=Users,DC=cyberdyne,DC=lan");
        const QString member = QStringLiteral("CN=Ellen Ripley,CN=Users,DC=cyberdyne,DC=lan");

        // An attribute value's DSNAME: its own total length, SidLen, the GUID,
        // the 28-byte SID slot, NameLen and the characters with a terminator.
        const auto attributeDsName = [](const QString &dn) {
            QByteArray out;
            appendU32(out, 0); // total, patched below
            appendU32(out, 0); // SidLen
            out.append(QByteArray(16 + 28, '\0'));
            appendU32(out, quint32(dn.size()));
            out.append(wideString(dn));
            out.append(QByteArray(2, '\0')); // the terminator
            while (out.size() % 4 != 0)
                out.append('\0');
            QByteArray total;
            appendU32(total, quint32(out.size()));
            total.append(out.mid(4));
            return total;
        };

        QByteArray stub;
        appendU32(stub, 6); // pdwOutVersion
        appendU32(stub, 6); // union tag: DRS_MSG_GETCHGREPLY_V6
        stub.append(QByteArray(32, '\0')); // uuidDsaObjSrc, uuidInvocIdSrc
        appendU32(stub, 0);                // pNC: none
        for (int i = 0; i < 3; ++i) {      // usnvecFrom echoes the request
            while (stub.size() % 8 != 0)
                stub.append('\0');
            stub.append(QByteArray(8, '\0'));
        }
        stub.append(QByteArray(24, '\0')); // usnTo, reserved, usnHighProp
        appendU32(stub, 0); // pUpToDateVecSrc: none
        appendU32(stub, 0); // PrefixTableSrc: no entries
        appendU32(stub, 0);
        appendU32(stub, 0); // ulExtendedRet
        appendU32(stub, 0); // cNumObjects: objects travel nowhere else
        appendU32(stub, 0); // cNumBytes
        appendU32(stub, 0); // pObjects: none
        appendU32(stub, 0); // fMoreData
        appendU32(stub, 0); // cNumNcSizeObjects
        appendU32(stub, 0); // cNumNcSizeValues
        appendU32(stub, 1); // cNumValues
        appendU32(stub, 1); // rgValues: present
        appendU32(stub, 0); // dwDRSError

        const QByteArray value = attributeDsName(member);
        appendU32(stub, 0); // the prefix table's own count: no entries
        appendU32(stub, 1); // the array's own count
        while (stub.size() % 8 != 0)
            stub.append('\0');
        appendU32(stub, 0x00020000u);       // pObject referent
        appendU32(stub, 0x0000001fu);       // attrTyp: member
        appendU32(stub, quint32(value.size())); // Aval.valLen
        appendU32(stub, 0x00020004u);       // Aval.pVal referent
        appendU32(stub, 1);                 // fIsPresent
        while (stub.size() % 8 != 0)
            stub.append('\0');
        // VALUE_META_DATA_EXT_V1, with the link's own timeChanged in place:
        // timeCreated, dwVersion and padding, then timeChanged as 100-ns ticks
        // since 1601 — a link update does not move uSNChanged, so this stamp is
        // the only record of when the group last changed.
        QByteArray meta(48, '\0');
        const qint64 changedSeconds =
            QDateTime(QDate(2026, 11, 29), QTime(20, 18, 10), QTimeZone::UTC)
                .toSecsSinceEpoch();
        const quint64 changedTicks = quint64(changedSeconds + 11644473600LL) * 10000000ULL;
        for (int i = 0; i < 8; ++i)
            meta[16 + i] = char((changedTicks >> (8 * i)) & 0xff);
        stub.append(meta);
        appendDsName(stub, group);         // the object's DSNAME
        appendU32(stub, quint32(value.size()));
        stub.append(value);

        QList<DirectoryObject> objects;
        QList<DrsWire::LinkValue> links;
        quint64 usnHigh = 0;
        bool moreData = true;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseGetNCChangesReply(stub, &objects, &usnHigh, &moreData, &werr,
                                                nullptr, &links));
        QCOMPARE(werr, quint32(0));
        QCOMPARE(links.size(), 1);
        QCOMPARE(links.at(0).objectDn, group);
        QCOMPARE(links.at(0).valueDn, member);
        QCOMPARE(links.at(0).attid, quint32(0x1f));
        QVERIFY(links.at(0).present);
        QCOMPARE(links.at(0).whenChanged, QStringLiteral("2026-11-29T20:18:10Z"));
    }

    // pUpToDateVecSrc is optional: Samba 4.24.7 answered the Configuration NC
    // with a NULL referent and wrote no vector at all, leaving the prefix table
    // directly behind the fixed part. Our reader refused the reply instead of
    // reading that table, so the pull never reached the other naming contexts.
    void aNullUptodateVectorLeavesThePrefixTableBehindTheFixedPart()
    {
        QByteArray stub;
        appendU32(stub, 6); // pdwOutVersion
        appendU32(stub, 6); // union tag: DRS_MSG_GETCHGREPLY_V6
        stub.append(QByteArray(32, '\0')); // uuidDsaObjSrc, uuidInvocIdSrc
        appendU32(stub, 0x00020000u);      // pNC: present
        while (stub.size() % 8 != 0)
            stub.append('\0');
        auto appendU64 = [&stub](quint64 value) {
            for (int i = 0; i < 8; ++i)
                stub.append(char((value >> (8 * i)) & 0xff));
        };
        for (int i = 0; i < 3; ++i) // usnvecFrom echoes the request
            appendU64(0);
        appendU64(0);    // usnTo.usnHighObjUpdate
        appendU64(0);    // usnTo.usnReserved
        appendU64(4194); // usnTo.usnHighPropUpdate
        appendU32(stub, 0);           // pUpToDateVecSrc: NULL, no body follows
        appendU32(stub, 1);           // PrefixTableSrc.PrefixCount
        appendU32(stub, 0x00020008u); // pPrefixEntry
        appendU32(stub, 0);           // ulExtendedRet
        appendU32(stub, 0);           // cNumObjects
        appendU32(stub, 0);           // cNumBytes
        appendU32(stub, 0);           // pObjects: none
        appendU32(stub, 0);           // fMoreData
        appendU32(stub, 0);           // nc_object_count
        appendU32(stub, 0);           // nc_linked_attributes_count
        appendU32(stub, 0);           // linked_attributes_count
        appendU32(stub, 0);           // linked_attributes: none
        appendU32(stub, 0);           // drs_error
        appendDsName(stub, kBaseDn);

        // The table, with no vector bytes in front of it.
        appendU32(stub, 1); // the array's own count
        appendU32(stub, 0); // ndx
        appendU32(stub, 2); // length
        appendU32(stub, 0x00020010u);
        appendU32(stub, 2); // the leaf array's own count
        stub.append(QByteArray::fromHex("5504"));

        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseGetNCChangesReply(stub, &objects, &usnHigh, &moreData, &werr));
        QCOMPARE(werr, quint32(0));
        QVERIFY(!moreData);
        QVERIFY(objects.isEmpty());
        // With no cursor to report, the high-water mark comes from usnTo.
        QCOMPARE(usnHigh, quint64(4194));
    }

    // A capped cycle reports fMoreData and the cursor it reached, and asking
    // again from that cursor delivers the rest. This is the loop a pull
    // replication runs.
    void batchingAsksAgainUntilMoreDataIsFalse()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([]() { return fixture(); });

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(server.handleCall(0, DrsWire::dsBindRequest()),
                                          &handle, &werr));

        QStringList delivered;
        quint64 fromUsn = 0;
        bool moreData = true;
        int cycles = 0;
        while (moreData && cycles < 10) {
            QList<DirectoryObject> objects;
            quint64 usnHigh = 0;
            QVERIFY(DrsWire::parseGetNCChangesReply(
                server.handleCall(3, DrsWire::getNCChangesRequest(handle, kBaseDn, fromUsn, 1)),
                &objects, &usnHigh, &moreData, &werr));
            QCOMPARE(werr, quint32(0));
            QVERIFY(objects.size() <= 1);
            for (const DirectoryObject &object : objects)
                delivered.append(object.id);
            QVERIFY(usnHigh >= fromUsn);
            fromUsn = usnHigh;
            ++cycles;
        }
        QVERIFY(!moreData);
        QCOMPARE(cycles, 2);
        QCOMPARE(delivered.size(), 2);
    }

    // The whole path over a socket, authenticated: bind, NTLMSSP, DsBind,
    // signed and sealed GetNCChanges, apply. The second store must end up
    // holding what the first one serves, and must follow a later deletion.
    void anAuthenticatedPeerAnswersASealedSession()
    {
        LdapServer source;
        source.addObject(domainObject());
        source.addObject(alice());

        SharedObjects shared;
        shared.set(source.objects() + source.tombstones());

        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config(),
                             passwordAuthenticator(kDomain, kAccount, kPassword));
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), peer.port());
        client.setCredentials(kDomain, kAccount, kPassword);
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        QVERIFY2(client.bindInterface(&error), qPrintable(error));
        QVERIFY(client.isAuthenticated());
        QVERIFY2(client.dsBind(&error), qPrintable(error));

        LdapServer target;
        target.addObject(domainObject());

        quint64 fromUsn = 0;
        bool moreData = false;
        int cycles = 0;
        do {
            QList<DirectoryObject> objects;
            quint64 usnHigh = 0;
            QVERIFY2(client.getNCChanges(kBaseDn, fromUsn, &objects, &usnHigh, &moreData,
                                         &error),
                     qPrintable(error));
            target.applyReplication(objects);
            fromUsn = usnHigh;
            ++cycles;
        } while (moreData && cycles < 10);

        const auto aliceOnTarget = liveObject(target, QStringLiteral("alice"));
        QVERIFY(aliceOnTarget.has_value());
        QCOMPARE(aliceOnTarget->attributes.value(QStringLiteral("sAMAccountName")),
                 QStringLiteral("alice"));
        QCOMPARE(aliceOnTarget->attributes.value(QStringLiteral("objectGUID")).toLower(),
                 QStringLiteral("{33333333-3333-3333-3333-333333333333}"));

        // The deletion travels the same signed session.
        QVERIFY(source.removeObject(alice().id));
        shared.set(source.objects() + source.tombstones());
        QList<DirectoryObject> deletion;
        quint64 deletionUsn = 0;
        moreData = false;
        QVERIFY2(client.getNCChanges(kBaseDn, 0, &deletion, &deletionUsn, &moreData, &error),
                 qPrintable(error));
        QVERIFY(target.applyReplication(deletion) >= 1);
        QVERIFY(!liveObject(target, QStringLiteral("alice")).has_value());
        QCOMPARE(target.tombstones().size(), 1);

        QVERIFY2(client.dsUnbind(&error), qPrintable(error));
        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // A GetNCChanges reply larger than one fragment goes out as a chain of
    // response PDUs, each sealed with its own sequence number, and the client
    // joins them back into one stub. Before fragmentation the wrapped 16-bit
    // frag_length made the client reject anything past 65,535 bytes.
    void aSealedReplyLargerThanOneFragmentIsSplitAndReassembled()
    {
        LdapServer source;
        source.addObject(domainObject());
        const int many = 400;
        for (int i = 0; i < many; ++i) {
            DirectoryObject user;
            user.id = QStringLiteral("CN=user%1,CN=Users,").arg(i) + kBaseDn;
            user.name = QStringLiteral("user%1").arg(i);
            user.type = QStringLiteral("User");
            user.attributes.insert(QStringLiteral("sAMAccountName"),
                                   QStringLiteral("user%1").arg(i));
            user.attributes.insert(QStringLiteral("objectGUID"),
                                   QStringLiteral("{00000000-0000-0000-0000-%1}")
                                       .arg(i, 12, 10, QLatin1Char('0')));
            user.attributes.insert(QStringLiteral("uSNChanged"),
                                   QString::number(10 + i));
            source.addObject(user);
        }

        SharedObjects shared;
        shared.set(source.objects() + source.tombstones());
        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config(),
                             passwordAuthenticator(kDomain, kAccount, kPassword));
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), peer.port());
        client.setCredentials(kDomain, kAccount, kPassword);
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        QVERIFY2(client.bindInterface(&error), qPrintable(error));
        QVERIFY2(client.dsBind(&error), qPrintable(error));

        int delivered = 0;
        quint64 fromUsn = 0;
        bool moreData = true;
        int cycles = 0;
        while (moreData && cycles < 10) {
            QList<DirectoryObject> objects;
            quint64 usnHigh = 0;
            QVERIFY2(client.getNCChanges(kBaseDn, fromUsn, &objects, &usnHigh, &moreData,
                                         &error),
                     qPrintable(error));
            delivered += objects.count();
            fromUsn = usnHigh;
            ++cycles;
        }
        QVERIFY(!moreData);
        QCOMPARE(delivered, many + 1);

        QVERIFY2(client.dsUnbind(&error), qPrintable(error));
        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // cMaxBytes (max_ndr_size) bounds the reply the partner asked for: a
    // request under a cap the whole domain does not fit gets a cut reply with
    // fMoreData set, and asking again from its cursor delivers the rest.
    void aReplyLargerThanTheByteCapIsCutToFit()
    {
        QList<DirectoryObject> many{domainObject()};
        const int total = 60;
        for (int i = 0; i < total; ++i) {
            DirectoryObject user;
            user.id = QStringLiteral("CN=user%1,CN=Users,").arg(i) + kBaseDn;
            user.name = QStringLiteral("user%1").arg(i);
            user.type = QStringLiteral("User");
            user.attributes.insert(QStringLiteral("sAMAccountName"),
                                   QStringLiteral("user%1").arg(i));
            user.attributes.insert(QStringLiteral("uSNChanged"), QString::number(10 + i));
            many.append(user);
        }

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([&many]() { return many; });

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(server.handleCall(0, DrsWire::dsBindRequest()),
                                          &handle, &werr));
        const quint32 cap = 4000;
        int delivered = 0;
        quint64 fromUsn = 0;
        bool moreData = true;
        int cycles = 0;
        while (moreData && cycles < 40) {
            const QByteArray reply = server.handleCall(
                3, DrsWire::getNCChangesRequest(handle, kBaseDn, fromUsn, 1000, cap));
            QVERIFY(reply.size() <= int(cap));
            QList<DirectoryObject> objects;
            quint64 usnHigh = 0;
            QVERIFY(DrsWire::parseGetNCChangesReply(reply, &objects, &usnHigh, &moreData,
                                                    &werr));
            QCOMPARE(werr, quint32(0));
            QVERIFY(!objects.isEmpty());
            delivered += objects.count();
            QVERIFY(usnHigh > fromUsn);
            fromUsn = usnHigh;
            ++cycles;
        }
        QVERIFY(!moreData);
        QCOMPARE(delivered, total + 1);
    }

    // A host without a port is enough: the endpoint mapper names the DRSUAPI
    // port, and the session then runs exactly as it does with a known port.
    void aDynamicPeerPortIsFoundThroughTheEndpointMapper()
    {
        DrsServerThread peer([]() { return fixture(); }, config());
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);
        QVERIFY(peer.epmPort() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), 0);
        client.setEpmPort(peer.epmPort());
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        QCOMPARE(client.peerPort(), peer.port());

        // The query that found it, in the shape a stock epmapper reads: the
        // inquiry, a null object referent, the interface's referent and then
        // the id it points at, which is 60 bytes in all. Moving that id behind
        // the argument list — where a deferred pointer would normally put it —
        // is answered by a 4.24.7 mapper with an NDR fault, so the in-place
        // form is the measured one.
        const QByteArray lookup = peer.epmLookupStub();
        QCOMPARE(lookup.size(), 60);
        // MATCH_BY_IF: a stock epmapper only consults the interface id at 1.
        QCOMPARE(readU32(lookup.mid(0, 4)), 1u); // inquiry
        QCOMPARE(readU32(lookup.mid(4, 4)), 0u); // object: absent
        QVERIFY(readU32(lookup.mid(8, 4)) != 0); // interface referent: present
        QCOMPARE(lookup.mid(12, 16), Drs::interface().uuid);
        QCOMPARE(readU32(lookup.mid(28, 4)), 4u); // major 4, minor 0
        QCOMPARE(readU32(lookup.mid(32, 4)), 1u); // vers_option
        QCOMPARE(lookup.mid(36, 20), QByteArray(20, '\0')); // entry handle
        // A page wide enough that a mapper which ignores the interface filter
        // still reaches DRSUAPI: 4.24.7 answers 3 pipe and socket entries first.
        QCOMPARE(readU32(lookup.mid(56, 4)), 32u); // max_ents

        QVERIFY2(client.bindInterface(&error), qPrintable(error));
        QVERIFY2(client.dsBind(&error), qPrintable(error));

        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = false;
        QVERIFY2(client.getNCChanges(kBaseDn, 0, &objects, &usnHigh, &moreData, &error),
                 qPrintable(error));
        QCOMPARE(objects.size(), 2);

        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // The agent is the DRA half: a partner named once, pulled when asked,
    // applying into a real store with a cursor that survives between pulls.
    // objectClass is a chain, most general first (MS-ADTS 3.1.1.3), and that is
    // what a stock DC serves: the 4.24.7 reply carried four values for a user.
    // Our reader took the first of them, so every pulled account was named
    // "top" and lost its kind; the class kept has to be the most specific one
    // the chain carries, whatever order the sender put them in.
    void aPulledObjectIsTypedByTheMostSpecificClassInItsChain()
    {
        DirectoryObject computer = alice();
        computer.id = QStringLiteral("CN=wks01,CN=Computers,") + kBaseDn;
        computer.name = QStringLiteral("wks01");
        computer.type = QStringLiteral("Computer");
        computer.attributes.insert(QStringLiteral("sAMAccountName"),
                                   QStringLiteral("wks01$"));
        computer.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("3"));
        const QList<DirectoryObject> batch{domainObject(), alice(), computer};

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([batch]() { return batch; });

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(server.handleCall(0, DrsWire::dsBindRequest()),
                                          &handle, &werr));
        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        QVERIFY(DrsWire::parseGetNCChangesReply(
            server.handleCall(3, DrsWire::getNCChangesRequest(handle, kBaseDn, 0, 1000)),
            &objects, &usnHigh, &moreData, &werr));

        QString userType;
        QString computerType;
        QString chain;
        for (const DirectoryObject &object : objects) {
            if (object.id == alice().id) {
                userType = object.type;
                chain = object.attributes.value(QStringLiteral("objectClass"));
            }
            if (object.id == computer.id)
                computerType = object.type;
        }
        // A computer is a user and a computer; the computer in the chain wins.
        QCOMPARE(userType, QStringLiteral("User"));
        QCOMPARE(computerType, QStringLiteral("Computer"));
        // The whole chain is kept the way an LDAP write keeps it.
        QCOMPARE(chain, QStringLiteral("top;person;organizationalPerson;user"));
    }

    // A pulled nTSecurityDescriptor is a binary blob kept as raw UTF-16 code
    // units. Its last code unit can be 0x0000 (a SID whose final sub-authority
    // has a zero high half), and that code unit is data: chopping it cut two
    // bytes off every pulled descriptor, so the parent's SD failed NDR unpack
    // at commit prepare (Box B 8135475564).
    void aPulledSecurityDescriptorKeepsItsTrailingZeroCodeUnit()
    {
        const QByteArray sd = QByteArray::fromHex("0100048001020000");
        const QString asStored = QString::fromUtf16(
            reinterpret_cast<const char16_t *>(sd.constData()), sd.size() / 2);
        QVERIFY(asStored.endsWith(QChar(u'\0')));
        QCOMPARE(DrsWire::attributeValueText(0x00020119u, sd), asStored);
        QCOMPARE(Drs::attributeValueBytes(0x00020119u, asStored),
                 QList<QByteArray>() << sd);

        DirectoryObject user = alice();
        user.attributes.insert(QStringLiteral("nTSecurityDescriptor"), asStored);
        const QList<DirectoryObject> batch{domainObject(), user};
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([batch]() { return batch; });

        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(server.handleCall(0, DrsWire::dsBindRequest()),
                                          &handle, &werr));
        QList<DirectoryObject> objects;
        quint64 usnHigh = 0;
        bool moreData = true;
        QVERIFY(DrsWire::parseGetNCChangesReply(
            server.handleCall(3, DrsWire::getNCChangesRequest(handle, kBaseDn, 0, 1000)),
            &objects, &usnHigh, &moreData, &werr));

        QString pulled;
        for (const DirectoryObject &object : objects) {
            if (object.id == user.id)
                pulled = object.attributes.value(QStringLiteral("nTSecurityDescriptor"));
        }
        QCOMPARE(pulled, asStored);
    }

    // A syntax-127 value is either a DS-DN (attributeSyntax 2.5.5.1) or a
    // DN-Binary blob (2.5.5.7: wellKnownObjects, otherWellKnownObjects, ...).
    // The blob is not text: it carries binary parts with 0x003B code units and
    // lone surrogates, and fromUtf16 chopped its trailing 0x0000 code units.
    // It is kept as hex and goes back on the wire byte for byte, with no ';'
    // split and no DN re-encoding (Box B 8137826009).
    void aPulledDnBinaryValueKeepsItsBytes()
    {
        // Samba 4.24.7 schema_syntax.c DN-BINARY vector for wellKnownObjects.
        const QByteArray blob = QByteArray::fromHex(
            "8C00000000000000298C37A81963B345B2166A3108452D6C0000000000000000"
            "00000000000000000000000000000000000000002900000043004E003D005500"
            "73006500720073002C00440043003D00610064002C00440043003D0072007500"
            "740068002C00440043003D00610062006100720074006C00650074002C004400"
            "43003D006E0065007400000014000000A9D1CA15768811D1ADED00C04FD8D5CD");
        QCOMPARE(blob.size(), 160);
        const quint32 wellKnownObjects = 0x0009026Au;
        const QString stored = DrsWire::attributeValueText(wellKnownObjects, blob);
        QCOMPARE(stored, QString::fromLatin1(blob.toHex()));
        QCOMPARE(Drs::attributeValueBytes(wellKnownObjects, stored),
                 QList<QByteArray>() << blob);

        // Two values joined by ';' stay two values: hex holds no ';'.
        const QByteArray second = QByteArray::fromHex("0400000000000000");
        const QString joined = stored + QLatin1Char(';')
                               + QString::fromLatin1(second.toHex());
        QCOMPARE(Drs::attributeValueBytes(wellKnownObjects, joined),
                 (QList<QByteArray>() << blob << second));

        // A DS-DN value is still read as its DN text and re-encoded as a
        // drsuapi_DsReplicaObjectIdentifier3.
        const QString dn = QStringLiteral("CN=Person,CN=Schema,CN=Configuration,DC=corp,DC=example,DC=com");
        const QByteArray chars = Ndr::utf16le(dn + QLatin1Char('\0'));
        QByteArray dsName;
        appendU32(dsName, quint32(4 + 4 + 16 + 28 + 4 + chars.size()));
        appendU32(dsName, 0u);
        dsName.append(QByteArray(16 + 28, '\0'));
        appendU32(dsName, quint32(dn.size()));
        dsName.append(chars);
        QCOMPARE(DrsWire::attributeValueText(0x0009030Eu, dsName), dn);
        const QList<QByteArray> wire = Drs::attributeValueBytes(0x0009030Eu, dn);
        QCOMPARE(wire.size(), 1);
        QVERIFY(wire.first().endsWith(chars));
    }

    // gPLink is single-valued and its value holds ';' before the flags word.
    // Splitting on ';' sent "[LDAP://..." and "0]" as two values, and Samba
    // refused the NC root in its commit (Box B 8173966161).
    void aSingleValuedGPLinkIsNotSplitOnItsSemicolon()
    {
        const quint32 gPLink = 0x0009037Bu;
        const QString link = QStringLiteral(
            "[LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,"
            "DC=cyberdyne,DC=lan;0]");
        const QList<QByteArray> wire = Drs::attributeValueBytes(gPLink, link);
        QCOMPARE(wire.size(), 1);
        QCOMPARE(wire.first(), Ndr::utf16le(link));

        // gPOptions is the other single-valued attribute beside it, an INTEGER.
        const quint32 gPOptions = 0x0009037Cu;
        QCOMPARE(Drs::attributeValueBytes(gPOptions, QStringLiteral("0")),
                 QList<QByteArray>() << QByteArray::fromHex("00000000"));
    }

    void aPullAgentConvergesTwoStores()
    {
        SharedObjects shared;
        shared.set(fixture());

        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config());
        peer.start();
        peer.waitUntilListening();

        LdapServer target;
        ReplicationAgent agent;
        agent.setSource(QStringLiteral("127.0.0.1"), peer.port());
        agent.setNamingContext(kBaseDn);
        agent.setSink([&target](const QList<DirectoryObject> &objects,
                            const QList<DrsWire::LinkValue> &) {
            return target.applyReplication(objects);
        });

        QString error;
        const int first = agent.pullOnce(&error);
        QVERIFY2(first >= 0, qPrintable(error));
        QCOMPARE(first, 2);
        QVERIFY(liveObject(target, QStringLiteral("alice")).has_value());
        QVERIFY(agent.lastUsn() > 0);

        // The cursor is the point: a second pull takes nothing new.
        QCOMPARE(agent.pullOnce(&error), 0);

        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // A DC holds three naming contexts and the DRA pulls each: a partner that
    // only ever takes the domain NC leaves the other DC's configuration empty —
    // no servers, no sites, none of the topology that names it — and no error is
    // raised, because every pull succeeds. The cursors have to be separate too:
    // each NC numbers its own changes, so one shared counter either skips
    // changes or asks for them forever.
    void aPullAgentCarriesEveryNamingContext()
    {
        const QString configDn = QStringLiteral("CN=Configuration,") + kBaseDn;
        DirectoryObject configuration;
        configuration.id = configDn;
        configuration.name = QStringLiteral("Configuration");
        configuration.type = QStringLiteral("Container");
        configuration.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("3"));
        DirectoryObject sites;
        sites.id = QStringLiteral("CN=Sites,") + configDn;
        sites.name = QStringLiteral("Sites");
        sites.type = QStringLiteral("Container");
        sites.attributes.insert(QStringLiteral("objectGUID"),
                                QStringLiteral("{44444444-4444-4444-4444-444444444444}"));
        sites.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("4"));

        QList<DirectoryObject> objects = fixture();
        objects.append(configuration);
        objects.append(sites);

        SharedObjects shared;
        shared.set(objects);
        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config());
        peer.start();
        peer.waitUntilListening();

        LdapServer target;
        ReplicationAgent agent;
        agent.setSource(QStringLiteral("127.0.0.1"), peer.port());
        agent.setNamingContexts({kBaseDn, configDn});
        agent.setSink([&target](const QList<DirectoryObject> &pulled,
                            const QList<DrsWire::LinkValue> &) {
            return target.applyReplication(pulled);
        });

        QString error;
        const int applied = agent.pullOnce(&error);
        QVERIFY2(applied >= 0, qPrintable(error));
        QCOMPARE(applied, 4); // the domain NC's two and the configuration's two
        QVERIFY(liveObject(target, QStringLiteral("alice")).has_value());
        QVERIFY(liveObject(target, QStringLiteral("Sites")).has_value());
        QVERIFY(agent.lastUsnFor(kBaseDn) > 0);
        QVERIFY(agent.lastUsnFor(configDn) > 0);

        // Each cursor sits at its own NC's high-water mark, and a second pull
        // over the same pair takes nothing.
        QCOMPARE(agent.pullOnce(&error), 0);

        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // The reverse link: once a pull has completed, the agent tells its source
    // that it replicates from it, naming itself by its DSA GUID CNAME — the
    // shape a Samba join sends. The source keeps it as repsTo, and it happens
    // once rather than on every cycle.
    void aPullAgentRegistersItselfWithTheSource()
    {
        DrsServerThread peer([]() { return fixture(); }, config());
        peer.start();
        peer.waitUntilListening();

        LdapServer target;
        ReplicationAgent agent;
        agent.setSource(QStringLiteral("127.0.0.1"), peer.port());
        agent.setNamingContext(kBaseDn);
        agent.setSink([&target](const QList<DirectoryObject> &objects,
                            const QList<DrsWire::LinkValue> &) {
            return target.applyReplication(objects);
        });
        const QUuid dsa = QUuid::fromString(QStringLiteral("00112233-4455-6677-8899-aabbccddeeff"));
        const QString dsaName =
            QStringLiteral("00112233-4455-6677-8899-aabbccddeeff._msdcs.corp.example.com");
        agent.setRegistration(dsa, dsaName);

        QStringList registered;
        QObject::connect(&agent, &ReplicationAgent::registered,
                         [&registered](const QString &summary) { registered.append(summary); });

        QString error;
        QVERIFY2(agent.pullOnce(&error) >= 0, qPrintable(error));
        QCOMPARE(registered.size(), 1);
        const QList<ReplicaDestination> destinations = peer.replicaDestinations();
        QCOMPARE(destinations.size(), 1);
        QCOMPARE(destinations.first().ncDn, kBaseDn);
        QCOMPARE(destinations.first().destDsa, dsa);
        QCOMPARE(destinations.first().destDsaName, dsaName);
        QCOMPARE(destinations.first().options, DrsWire::kUpdateRefsAddWrite);

        // The registration is once per process: a second cycle that takes
        // nothing new is still a pull that succeeded.
        QCOMPARE(agent.pullOnce(&error), 0);
        QCOMPARE(peer.replicaDestinations().size(), 1);
        QCOMPARE(registered.size(), 1);

        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // The stub a registration sends follows librpc/idl/drsuapi.idl, so a peer
    // whose reader is Samba's generated one finds the fields where the IDL
    // puts them: both referents, the GUID and the options word as scalars in
    // that order, then the identifier (GUID, the fixed 28-byte SID slot, the DN
    // as a conformant array) and the DNS name as a single-byte string. The
    // identifier's __ndr_size words are [value] fields and are absent.
    void theUpdateRefsStubFollowsTheIdlLayout()
    {
        const QByteArray handle(20, '\x11');
        const QUuid dsa = QUuid::fromString(QStringLiteral("00112233-4455-6677-8899-aabbccddeeff"));
        const QString ncDn = kBaseDn;
        const QString dsaName = QStringLiteral("00112233-4455-6677-8899-aabbccddeeff._msdcs.corp.example.com");
        const QByteArray stub = DrsWire::updateRefsRequest(handle, ncDn, dsa, dsaName, 0x1cu);

        auto word = [&stub](int at) {
            return quint32(quint8(stub.at(at))) | (quint32(quint8(stub.at(at + 1))) << 8)
                | (quint32(quint8(stub.at(at + 2))) << 16)
                | (quint32(quint8(stub.at(at + 3))) << 24);
        };

        QCOMPARE(stub.left(20), handle);
        QCOMPARE(word(20), 1u); // level
        // The three words a measured stock-client stub carries here: one, then
        // two filler words where the struct's `[ref]` slots are.
        QCOMPARE(word(24), 1u);
        QCOMPARE(word(28), 0xaef1aef1u);
        QCOMPARE(word(32), 0xaef1aef1u);
        QByteArray dsaBytes;
        dsaBytes.append(char(dsa.data1 & 0xff));
        dsaBytes.append(char((dsa.data1 >> 8) & 0xff));
        dsaBytes.append(char((dsa.data1 >> 16) & 0xff));
        dsaBytes.append(char((dsa.data1 >> 24) & 0xff));
        dsaBytes.append(char(dsa.data2 & 0xff));
        dsaBytes.append(char((dsa.data2 >> 8) & 0xff));
        dsaBytes.append(char(dsa.data3 & 0xff));
        dsaBytes.append(char((dsa.data3 >> 8) & 0xff));
        dsaBytes.append(QByteArray(reinterpret_cast<const char *>(dsa.data4), 8));
        QCOMPARE(stub.mid(36, 16), dsaBytes);
        QCOMPARE(word(52), 0x1cu); // options

        // The naming context's identifier: the array's maximum count, the
        // identifier's byte size, the SID length, the GUID and SID slot, the
        // character count, then the characters.
        const int body = 56;
        const quint32 dnUnits = quint32(ncDn.size() + 1);
        QCOMPARE(word(body), dnUnits);
        QCOMPARE(word(body + 4), 2u * dnUnits + 56u);
        QCOMPARE(word(body + 8), 0u);
        QCOMPARE(stub.mid(body + 12, 44), QByteArray(44, '\0')); // GUID and SID slot
        QCOMPARE(word(body + 56), dnUnits - 1);
        QCOMPARE(stub.mid(body + 60, int(dnUnits) * 2),
                 Ndr::utf16le(ncDn + QChar(u'\0')));

        const int nameAt = (body + 60 + int(dnUnits) * 2 + 3) & ~3;
        const QByteArray nameBytes = dsaName.toLatin1() + '\0';
        QCOMPARE(word(nameAt), quint32(nameBytes.size()));
        QCOMPARE(word(nameAt + 4), 0u);
        QCOMPARE(word(nameAt + 8), quint32(nameBytes.size()));
        QCOMPARE(stub.mid(nameAt + 12, nameBytes.size()), nameBytes);
    }

    // DsAddEntry level 2 is the one operation whose layout could not be read off
    // the IDL: the pointees are deferred in pointer order, and the order below
    // is the one Samba 4.24.7's own NDR produces and ndrdump accepts. The offsets
    // are absolute, so an edit that moves a field breaks this test even when the
    // packer and the parser are changed together.
    void theAddEntryStubFollowsTheMeasuredLayout()
    {
        DrsWire::AddEntryObject object;
        object.dn = QStringLiteral("CN=NTDS Settings,CN=DC1,CN=Servers");
        object.guid = QUuid::fromString(QStringLiteral("00112233-4455-6677-8899-aabbccddeeff"));
        object.attributes = {
            { 0x00090001u, { Ndr::utf16le(QStringLiteral("DC1") + QChar(u'\0')),
                             Ndr::utf16le(QStringLiteral("DCX") + QChar(u'\0')) } },
            { 0x0002000eu, { QByteArray("DC=corp,DC=example,DC=com\0", 24) } },
        };

        const QByteArray handle(20, '\x33');
        const QByteArray stub = DrsWire::addEntryRequest(handle, object);
        const auto word = [&stub](int at) -> quint32 {
            if (at < 0 || at + 4 > stub.size())
                return 0xdeadbeefu;
            return quint32(quint8(stub.at(at))) | (quint32(quint8(stub.at(at + 1))) << 8)
                | (quint32(quint8(stub.at(at + 2))) << 16)
                | (quint32(quint8(stub.at(at + 3))) << 24);
        };

        // in place: the handle, the level and its discriminant, then the list
        // item — a NULL successor, the identifier, the flags, the attribute
        // count and the array.
        QCOMPARE(stub.left(20), handle);
        QCOMPARE(word(20), 2u);
        QCOMPARE(word(24), 2u);
        QCOMPARE(word(28), 0u); // next_object
        QVERIFY(word(32) != 0); // the identifier's referent
        QCOMPARE(word(36), 0u); // flags
        QCOMPARE(word(40), 2u); // attribute count
        QVERIFY(word(44) != 0); // the attribute array's referent

        // the identifier: the DN array's size word, __ndr_size, the empty SID,
        // the GUID, the 28-byte SID slot and the characters.
        const QString dn = object.dn;
        const quint32 units = quint32(dn.size() + 1);
        QCOMPARE(word(48), units);
        QCOMPARE(word(52), 2u * units + 56u);
        QCOMPARE(word(56), 0u);
        QByteArray guidBytes;
        for (const int shift : { 0, 8, 16, 24 })
            guidBytes.append(char((object.guid.data1 >> shift) & 0xff));
        guidBytes.append(char(object.guid.data2 & 0xff));
        guidBytes.append(char((object.guid.data2 >> 8) & 0xff));
        guidBytes.append(char(object.guid.data3 & 0xff));
        guidBytes.append(char((object.guid.data3 >> 8) & 0xff));
        guidBytes.append(QByteArray(reinterpret_cast<const char *>(object.guid.data4), 8));
        QCOMPARE(stub.mid(60, 16), guidBytes);
        QCOMPARE(stub.mid(76, 28), QByteArray(28, '\0'));
        QCOMPARE(word(104), units - 1);
        QCOMPARE(stub.mid(108, int(units) * 2), Ndr::utf16le(dn + QChar(u'\0')));

        // the attribute array's own count word, then every element's head in
        // place: an ATTID, its value count and the referent to its values.
        QCOMPARE(word(180), 2u);
        QCOMPARE(word(184), 0x00090001u);
        QCOMPARE(word(188), 2u);
        QVERIFY(word(192) != 0);
        QCOMPARE(word(196), 0x0002000eu);
        QCOMPARE(word(200), 1u);
        QVERIFY(word(204) != 0);

        // then one attribute's value array, its value heads and its blobs, all
        // before the next attribute's value array.
        QCOMPARE(word(208), 2u);
        QCOMPARE(word(212), 8u);
        QVERIFY(word(216) != 0);
        QCOMPARE(word(220), 8u);
        QVERIFY(word(224) != 0);
        QCOMPARE(word(228), 8u);
        QCOMPARE(stub.mid(232, 8), Ndr::utf16le(QStringLiteral("DC1") + QChar(u'\0')));
        QCOMPARE(word(240), 8u);
        QCOMPARE(stub.mid(244, 8), Ndr::utf16le(QStringLiteral("DCX") + QChar(u'\0')));
        QCOMPARE(word(252), 1u);
        QCOMPARE(word(256), 24u);
        QVERIFY(word(260) != 0);
        QCOMPARE(word(264), 24u);
        QCOMPARE(stub.mid(268, 24), QByteArray("DC=corp,DC=example,DC=com\0", 24));
        QCOMPARE(stub.size(), 292);
    }

    // The reply's WERROR is its last word. Both stubs below are 4.24.7's own
    // answers to a publish of a fresh nTDSDSA: the 96-byte one accepted the
    // object (and carries the GUID it created), the 48-byte one refused an
    // object the source already held.
    void theAddEntryResultIsTheRepliesLastWord()
    {
        const QByteArray accepted = QByteArray::fromHex(
            "0300000003000000000000000100000024000200010000002800020001000000"
            "00000000000000000000000001000000c64f473815ec9448868a34c188d0515a"
            "0000000000000000000000000000000000000000000000000000000000000000");
        const QByteArray refused = QByteArray::fromHex(
            "0300000003000000000000000100000024000200000000000000000001000000ee200000"
            "0000000000000000ee200000");
        QCOMPARE(accepted.size(), 96);
        QCOMPARE(refused.size(), 48);

        quint32 werr = 0xdeadbeefu;
        QList<QUuid> created;
        QVERIFY(DrsWire::parseAddEntryReply(accepted, &werr, &created));
        QCOMPARE(werr, 0u);
        // The identity the source stored. It is not the one the request asked
        // for — 4.24.7 keeps its own — which is why the reply carries it.
        QCOMPARE(created.size(), 1);
        QCOMPARE(created.first(),
                 QUuid::fromString(QStringLiteral("38474fc6-ec15-4894-868a-34c188d0515a")));
        // The request asked for 1e7950dc-66eb-58f8-8a16-f789d4ecf489, which is
        // the uuid5 the Server object's identity is derived from; the source
        // kept its own instead.
        QVERIFY(created.first() != QUuid::fromString(QStringLiteral("1e7950dc-66eb-58f8-8a16-f789d4ecf489")));

        created.clear();
        QVERIFY(DrsWire::parseAddEntryReply(refused, &werr, &created));
        QCOMPARE(werr, 0x20eeu); // WERR_DS_INTERNAL_FAILURE: already published
        QVERIFY(created.isEmpty());

        werr = 0xdeadbeefu;
        QVERIFY(!DrsWire::parseAddEntryReply(QByteArray(3, '\0'), &werr));
    }

    // A deletion reaches the other store through the same agent, and the store
    // keeps it as a tombstone rather than forgetting the object ever existed.
    void aPullAgentCarriesDeletions()
    {
        LdapServer source;
        source.addObject(domainObject());
        source.addObject(alice());

        SharedObjects shared;
        shared.set(source.objects() + source.tombstones());

        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config());
        peer.start();
        peer.waitUntilListening();

        LdapServer target;
        ReplicationAgent agent;
        agent.setSource(QStringLiteral("127.0.0.1"), peer.port());
        agent.setNamingContext(kBaseDn);
        agent.setSink([&target](const QList<DirectoryObject> &objects,
                            const QList<DrsWire::LinkValue> &) {
            return target.applyReplication(objects);
        });

        QString error;
        QVERIFY2(agent.pullOnce(&error) >= 0, qPrintable(error));
        QVERIFY(liveObject(target, QStringLiteral("alice")).has_value());

        QVERIFY(source.removeObject(alice().id));
        shared.set(source.objects() + source.tombstones());
        const int second = agent.pullOnce(&error);
        QVERIFY2(second >= 1,
                 qPrintable(QStringLiteral("applied=%1 cursor=%2 error=%3")
                                .arg(second)
                                .arg(agent.lastUsn())
                                .arg(error)));
        QVERIFY(!liveObject(target, QStringLiteral("alice")).has_value());
        QCOMPARE(target.tombstones().size(), 1);

        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // The whole path an administrator walks: register a link through the
    // topology call, pull changes over loopback TCP, see a deletion converge on
    // the second store, then retire the link through the wire again.
    void aRegisteredLinkIsPulledAndRetired()
    {
        LdapServer source;
        source.addObject(domainObject());
        source.addObject(alice());

        SharedObjects shared;
        shared.set(source.objects() + source.tombstones());

        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config());
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        // Bind first: the topology calls take the context handle DsBind returns.
        QByteArray handle;
        quint32 werr = 1;
        QVERIFY(DrsWire::parseDsBindReply(peer.handleCall(0, DrsWire::dsBindRequest()), &handle,
                                          &werr));
        QCOMPARE(werr, quint32(0));

        const QString address = QStringLiteral("127.0.0.1:%1").arg(peer.port());
        QCOMPARE(readU32(peer.handleCall(5, replicaAddStub(handle, kBaseDn, address))), quint32(0));
        QCOMPARE(peer.replicaSourceCount(), 1);

        LdapServer target;
        ReplicationAgent agent;
        agent.setSource(QStringLiteral("127.0.0.1"), peer.port());
        agent.setNamingContext(kBaseDn);
        agent.setSink([&target](const QList<DirectoryObject> &objects,
                            const QList<DrsWire::LinkValue> &) {
            return target.applyReplication(objects);
        });

        QString error;
        QVERIFY2(agent.pullOnce(&error) >= 0, qPrintable(error));
        QVERIFY(liveObject(target, QStringLiteral("alice")).has_value());

        // A deletion on the source reaches the second store on the next cycle.
        QVERIFY(source.removeObject(alice().id));
        shared.set(source.objects() + source.tombstones());
        QVERIFY2(agent.pullOnce(&error) >= 1, qPrintable(error));
        QVERIFY(!liveObject(target, QStringLiteral("alice")).has_value());
        QCOMPARE(target.tombstones().size(), 1);

        // Retiring the link removes it, and a second delete reports that there
        // is no such source rather than succeeding twice.
        QCOMPARE(readU32(peer.handleCall(6, replicaDelStub(handle, kBaseDn, address))), quint32(0));
        QCOMPARE(peer.replicaSourceCount(), 0);
        QCOMPARE(readU32(peer.handleCall(6, replicaDelStub(handle, kBaseDn, address))),
                 quint32(0x00002104));

        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // A source is named the way the KCC names one — by its published DSA name —
    // and a name nothing resolves here is not dialable. The pull follows the
    // address dc.conf configured instead of failing against the name every
    // cycle, and says so once.
    void anUnresolvableSourceFallsBackToTheConfiguredPartner()
    {
        LdapServer source;
        source.addObject(domainObject());
        source.addObject(alice());

        SharedObjects shared;
        shared.set(source.objects() + source.tombstones());

        DrsServerThread peer([&shared]() { return shared.snapshot(); }, config());
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        LdapServer target;
        ReplicationAgent agent;
        // .invalid never resolves (RFC 2606), which is what a partner's DSA
        // name looks like from a host whose resolver does not know the forest.
        agent.setSource(QStringLiteral("dc1.two.example.invalid"), 0);
        agent.setFallbackSource(QStringLiteral("127.0.0.1"), peer.port());
        agent.setNamingContext(kBaseDn);
        agent.setSink([&target](const QList<DirectoryObject> &objects,
                            const QList<DrsWire::LinkValue> &) {
            return target.applyReplication(objects);
        });

        QString unresolvedName;
        QString fellBackTo;
        int announcements = 0;
        connect(&agent, &ReplicationAgent::sourceUnresolved, this,
                [&](const QString &name, const QString &fallback) {
                    unresolvedName = name;
                    fellBackTo = fallback;
                    ++announcements;
                });

        QString error;
        QVERIFY2(agent.pullOnce(&error) >= 0, qPrintable(error));
        QVERIFY(liveObject(target, QStringLiteral("alice")).has_value());
        QCOMPARE(unresolvedName, QStringLiteral("dc1.two.example.invalid"));
        QCOMPARE(fellBackTo, QStringLiteral("127.0.0.1:%1").arg(peer.port()));
        // Once per address: the second cycle finds the name unresolved again and
        // stays quiet about it.
        QVERIFY2(agent.pullOnce(&error) >= 0, qPrintable(error));
        QCOMPARE(announcements, 1);

        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // A wrong password completes the transport bind and the challenge, then the
    // first call is refused: the client never gets a usable session.
    void aWrongPasswordIsRefused()
    {
        DrsServerThread peer([]() { return fixture(); }, config(),
                             passwordAuthenticator(kDomain, kAccount, kPassword));
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), peer.port());
        client.setCredentials(kDomain, kAccount, QStringLiteral("not-the-password"));
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        QVERIFY2(client.bindInterface(&error), qPrintable(error));
        QVERIFY(!client.dsBind(&error));
        // A rejected AUTHENTICATE ends the session: the peer either faults the
        // next call or, as this tree's server does, hangs up so no call can be
        // served without a completed authentication.
        QVERIFY2(error.contains(QStringLiteral("faulted"))
                     || error.contains(QStringLiteral("closed")),
                 qPrintable(error));
        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // With no credentials the client sends no verifier, and a peer that
    // enforces authentication refuses the call rather than serving it.
    void anAuthenticatedPeerRefusesAnUnboundCall()
    {
        DrsServerThread peer([]() { return fixture(); }, config(),
                             [](const Rpc::AuthRequest &, Ntlm::SessionKeys *) { return false; });
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), peer.port());
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        QVERIFY2(client.bindInterface(&error), qPrintable(error));
        QVERIFY(!client.isAuthenticated());
        QVERIFY(!client.dsBind(&error));
        QVERIFY2(error.contains(QStringLiteral("faulted")), qPrintable(error));
        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // DRSUAPI is served only from a session that verifies every call. A client
    // that authenticates at connect level (2) never gets a session: the bind
    // that completes below the interface's floor is refused, which is what a
    // Samba DC does with the same client. Level 5, what the stock drsuapi
    // client asks for, stays served (anAuthenticatedPeerAnswersASealedSession
    // is the level-6 half of that).
    void aConnectLevelSessionIsRefused()
    {
        DrsServerThread peer([]() { return fixture(); }, config(),
                             passwordAuthenticator(kDomain, kAccount, kPassword));
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), peer.port());
        client.setCredentials(kDomain, kAccount, kPassword);
        client.setAuthLevel(2);
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        // The refusal lands on the AUTHENTICATE, so the bind itself may fail
        // with the peer hanging up; either way no call is served.
        const bool bound = client.bindInterface(&error);
        QVERIFY(!bound || !client.isAuthenticated() || !client.dsBind(&error));
        QVERIFY2(error.contains(QStringLiteral("closed"))
                     || error.contains(QStringLiteral("faulted"))
                     || error.contains(QStringLiteral("not bound")),
                 qPrintable(error));
        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }

    // ...and the level the stock client asks for is still served: 5 is packet
    // integrity, the stub travels signed rather than sealed, and the interface's
    // floor sits below it.
    void anIntegrityLevelSessionIsServed()
    {
        DrsServerThread peer([]() { return fixture(); }, config(),
                             passwordAuthenticator(kDomain, kAccount, kPassword));
        peer.start();
        peer.waitUntilListening();
        QVERIFY(peer.port() != 0);

        DrsClient client;
        client.setPeer(QStringLiteral("127.0.0.1"), peer.port());
        client.setCredentials(kDomain, kAccount, kPassword);
        client.setAuthLevel(5);
        QString error;
        QVERIFY2(client.connectToPeer(&error), qPrintable(error));
        QVERIFY2(client.bindInterface(&error), qPrintable(error));
        QVERIFY(client.isAuthenticated());
        QVERIFY2(client.dsBind(&error), qPrintable(error));
        client.close();
        peer.quit();
        QVERIFY(peer.wait(5000));
    }
};

QTEST_MAIN(DrsClientTest)
#include "test_drsclient.moc"
