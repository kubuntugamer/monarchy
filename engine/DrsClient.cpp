// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "DrsClient.h"

#include <algorithm>

#include <QDateTime>
#include <QSet>
#include <QTimeZone>
#include <QDeadlineTimer>
#include <QTcpSocket>
#include <QUuid>

#include "Asn1.h"
#include "CredentialBlob.h"
#include "Drs.h"
#include "Ndr.h"

namespace {

// DCE/RPC PDU types (DCE 1.1 §12.6) and the fragment flag this client joins on.
constexpr quint8 PduRequest = 0;
constexpr quint8 PduResponse = 2;
constexpr quint8 PduFault = 3;
constexpr quint8 PduBind = 11;
constexpr quint8 PduBindAck = 12;
constexpr quint8 PduBindNak = 13;
constexpr quint8 PduAuth3 = 16; // MS-RPCE PTYPE_AUTH3
constexpr quint8 PduFlagLast = 0x02;

// RPC_C_AUTHN_WINNT: NTLMSSP as the RPC security provider (MS-RPCE §2.2.3).
constexpr quint8 AuthTypeNtlm = 10;

constexpr int kHeaderSize = 16;
constexpr int kResponseHeader = 24; // alloc_hint, context, cancel_count, reserved
constexpr quint16 kMaxFrag = 5840;
constexpr int kAuthTokenSize = 16; // one NTLMSSP_MESSAGE_SIGNATURE

constexpr quint32 kWerrOk = 0;
constexpr quint32 kResultAcceptance = 0;

// ATTIDs the server emits (MS-DRSR §5.12.2 prefix map). Anything outside this
// set is skipped rather than invented into an attribute name.
constexpr quint32 kAttidObjectClass = 0x00000000u;
constexpr quint32 kAttidCn = 0x00000003u;
constexpr quint32 kAttidDescription = 0x0000000Du;
constexpr quint32 kAttidMember = 0x0000001Fu;
constexpr quint32 kAttidDistinguishedName = 0x00000031u;
constexpr quint32 kAttidInstanceType = 0x00020001u;
constexpr quint32 kAttidWhenCreated = 0x00020002u;
constexpr quint32 kAttidName = 0x00090001u;
constexpr quint32 kAttidObjectGuid = 0x00090002u;
// invocationId is 1.2.840.113556.1.2.115 with GUID syntax: a pull carries the
// sixteen octets, and reading them as a plain octet string stored 32 hex chars.
constexpr quint32 kAttidInvocationId = 0x00020073u;
// isDeleted is 1.2.840.113556.1.2.48, not 1.2.840.113556.1.4.3: the latter is
// replPropertyMetaData, so reading the flag from it named every tombstone
// after the wrong attribute. Measured on a stock 4.24.7 DC, whose schema
// serves isDeleted under attributeID 1.2.840.113556.1.2.48 and whose pull
// carries exactly that ATTID.
constexpr quint32 kAttidIsDeleted = 0x00020030u;
constexpr quint32 kAttidUserAccountControl = 0x00090008u;
constexpr quint32 kAttidObjectSid = 0x00090092u;
constexpr quint32 kAttidSamAccountName = 0x000900DDu;
constexpr quint32 kAttidUserPrincipalName = 0x00090290u;
constexpr quint32 kAttidWhenChanged = 0x00020003u;
// The password's two halves: unicodePwd carries the NT one-way function and
// supplementalCredentials the Kerberos keys (MS-DRSR 5.16.4, MS-SAMR 2.2.10.1).
constexpr quint32 kAttidUnicodePwd = 0x0009005Au;
constexpr quint32 kAttidSupplementalCredentials = 0x0009007Du;

quint32 negotiationFlags()
{
    return Ntlm::kNegotiateUnicode | Ntlm::kNegotiateNtlm | Ntlm::kNegotiateSign
           | Ntlm::kNegotiateSeal | Ntlm::kNegotiateAlwaysSign
           | Ntlm::kNegotiateExtendedSessionSecurity | Ntlm::kNegotiateTargetInfo
           | Ntlm::kNegotiate128 | Ntlm::kNegotiate56;
}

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

void putLe64(QByteArray &out, quint64 value)
{
    putLe32(out, quint32(value & 0xffffffffu));
    putLe32(out, quint32(value >> 32));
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
           | (quint32(quint8(data.at(pos + 2))) << 16)
           | (quint32(quint8(data.at(pos + 3))) << 24);
}

quint64 readLe64(const QByteArray &data, int pos)
{
    return quint64(readLe32(data, pos)) | (quint64(readLe32(data, pos + 4)) << 32);
}

// The RID an objectSid ends with: the revision and the identifier authority
// come first, then the sub-authorities, of which the last one is what the
// password material is obfuscated under.
quint32 ridFromSid(const QByteArray &sid)
{
    if (sid.size() < 8)
        return 0;
    const int count = quint8(sid.at(1));
    if (count == 0 || 8 + 4 * count != sid.size())
        return 0;
    return readLe32(sid, sid.size() - 4);
}

void padTo4(QByteArray &out)
{
    while (out.size() % 4 != 0)
        out.append('\0');
}

void padTo8(QByteArray &out)
{
    while (out.size() % 8 != 0)
        out.append('\0');
}

// Common 16-byte header: version, type, flags, data representation, lengths.
void appendHeader(QByteArray &out, quint8 type, quint32 callId)
{
    out.append(char(5));    // rpc_vers
    out.append(char(0));    // rpc_vers_minor
    out.append(char(type)); // PTYPE
    out.append(char(0x03)); // PFC_FIRST_FRAG | PFC_LAST_FRAG
    out.append(char(0x10)); // little-endian
    out.append(char(0));
    out.append(char(0));
    out.append(char(0));
    putLe16(out, 0); // frag_length, patched below
    putLe16(out, 0); // auth_length, patched by appendAuthVerifier
    putLe32(out, callId);
}

void patchFragmentLength(QByteArray &pdu)
{
    const quint16 length = quint16(pdu.size());
    pdu[8] = char(length & 0xff);
    pdu[9] = char((length >> 8) & 0xff);
}

// sec_trailer (MS-RPCE §2.2.2.11) followed by the token. The trailer's pad
// length tells the receiver how much of the body is alignment, which is why a
// signed stub is padded before the signature is computed.
void appendAuthVerifier(QByteArray &pdu, quint8 authType, quint8 authLevel, quint8 padLength,
                        quint32 contextId, const QByteArray &token)
{
    pdu.append(char(authType));
    pdu.append(char(authLevel));
    pdu.append(char(padLength));
    pdu.append(char(0));
    putLe32(pdu, contextId);
    pdu.append(token);
    const quint16 authLength = quint16(token.size());
    pdu[10] = char(authLength & 0xff);
    pdu[11] = char((authLength >> 8) & 0xff);
    patchFragmentLength(pdu);
}

QByteArray guidBytes(const QUuid &guid)
{
    QByteArray out;
    putLe32(out, guid.data1);
    putLe16(out, guid.data2);
    putLe16(out, guid.data3);
    out.append(reinterpret_cast<const char *>(guid.data4), 8);
    return out;
}

QUuid guidFromBytes(const QByteArray &bytes)
{
    if (bytes.size() != 16)
        return QUuid();
    return QUuid(readLe32(bytes, 0), readLe16(bytes, 4), readLe16(bytes, 6),
                 quint8(bytes.at(8)), quint8(bytes.at(9)), quint8(bytes.at(10)),
                 quint8(bytes.at(11)), quint8(bytes.at(12)), quint8(bytes.at(13)),
                 quint8(bytes.at(14)), quint8(bytes.at(15)));
}

QString fromUtf16(const QByteArray &bytes)
{
    QString text = QString::fromUtf16(reinterpret_cast<const char16_t *>(bytes.constData()),
                                      bytes.size() / 2);
    while (text.endsWith(QChar(u'\0')))
        text.chop(1);
    return text;
}

// A replicated time (oMSyntax 24) does not travel as a FILETIME: a stock DC
// writes it as seconds since 1601-01-01, eight bytes. Measured on Samba 4.24.7:
// CN=Ellen Ripley's whenCreated 2026-11-29T16:31:09Z arrives as
// 0x00000003211CE44D = 13440443469, which is that second count exactly. Read
// as 100-ns ticks it lands in 1601, which is what this DC used to serve.
QString drsTimeToIso(const QByteArray &bytes)
{
    if (bytes.size() != 8)
        return QString();
    const quint64 seconds = readLe64(bytes, 0);
    if (seconds == 0)
        return QString();
    const qint64 msecs = qint64(seconds) * 1000 - Q_INT64_C(11644473600000);
    return QDateTime::fromMSecsSinceEpoch(msecs, QTimeZone::UTC).toString(Qt::ISODate);
}

// A replicated attribute stamped as a time carries seconds since 1601 (measured
// on whenCreated). A stamp in an element's metadata is a different unit: a
// DSTIME, 100-ns intervals since 1601, which is what a FILETIME is. Reading
// that one as seconds put it tens of thousands of years out, so drsTimeToIso
// refused it and every pulled object kept the whenCreated it arrived with — and
// never saw a later change move it.
QString drsMetaTicksToIso(quint64 ticks)
{
    if (ticks == 0)
        return QString();
    // A partner that stamps in seconds is still read correctly: no seconds
    // count reaches the tick epoch.
    if (ticks < Q_INT64_C(116444736000000000))
        ticks *= 10000000ull;
    const qint64 seconds = qint64(ticks / 10000000ull) - Q_INT64_C(11644473600);
    return QDateTime::fromSecsSinceEpoch(seconds, QTimeZone::UTC).toString(Qt::ISODate);
}

QString drsMetaTimeToIso(const QByteArray &bytes)
{
    if (bytes.size() != 8)
        return QString();
    return drsMetaTicksToIso(readLe64(bytes, 0));
}

QByteArray isoToDrsTime(const QDateTime &time)
{
    QByteArray bytes;
    const quint64 seconds = quint64(time.toSecsSinceEpoch() + 11644473600LL);
    for (int i = 0; i < 8; ++i)
        bytes.append(char((seconds >> (8 * i)) & 0xff));
    return bytes;
}

// One DSNAME as the reply defers it: the conformant character count precedes
// the struct, the name characters close it (MS-RPCE §14.3.7.2).
bool walkDsName(Ndr::Reader *reader, QString *dn, QUuid *guid = nullptr)
{
    quint32 count = 0;
    quint32 structLen = 0;
    quint32 sidLen = 0;
    quint32 nameLen = 0;
    if (!reader->u32(&count) || !reader->u32(&structLen) || !reader->u32(&sidLen))
        return false;
    QByteArray guidBytes;
    if (!reader->bytes(16, &guidBytes) || !reader->skip(28) || !reader->u32(&nameLen))
        return false;
    if (count > 4096)
        return false;
    QByteArray chars;
    if (!reader->bytes(int(count) * 2, &chars))
        return false;
    reader->align(4);
    *dn = fromUtf16(chars);
    if (guid)
        *guid = guidFromBytes(guidBytes);
    return true;
}

// A DN-syntax value is a DSNAME body, not a character string. Two shapes
// travel, and both are measured on Samba 4.24.7:
//
//   * the deferred one the chain's pNC uses — conformant character count, then
//     structLen, SidLen, GUID, the 28-byte SID slot, NameLen, characters;
//   * the one a plain attribute value uses — its own total byte length first,
//     then SidLen, GUID, the slot, NameLen, characters, with no character
//     count. A pulled user's objectCategory is 158 bytes opening
//     `9e000000 00000000`, which is this shape and not the other.
//
// Reading only the first shape left objectCategory as mojibake, so this accepts
// either and trusts the one that yields a DN.
QString plainDsNameValueToDn(const QByteArray &bytes)
{
    Ndr::Reader reader(bytes);
    quint32 total = 0;
    quint32 sidLen = 0;
    quint32 nameLen = 0;
    if (!reader.u32(&total) || !reader.u32(&sidLen) || !reader.skip(16)
        || !reader.skip(28) || !reader.u32(&nameLen))
        return QString();
    if (total != quint32(bytes.size()) || nameLen > 4096)
        return QString();
    QByteArray chars;
    if (!reader.bytes(int(nameLen + 1) * 2, &chars))
        return QString();
    return fromUtf16(chars);
}

// A member value is a DSNAME body, not a character string: a group's member
// list carries distinguished names the same way the request's pNC does.
QString dsNameValueToDn(const QByteArray &bytes)
{
    Ndr::Reader reader(bytes);
    QString dn;
    if (walkDsName(&reader, &dn) && dn.contains(QLatin1Char('=')))
        return dn;
    const QString plain = plainDsNameValueToDn(bytes);
    return plain.contains(QLatin1Char('=')) ? plain : QString();
}

// One REPLENTINFLIST element: its DN, the objectGUID the sender's DSNAME
// carries, the change stamp from its metadata, and the attribute values it
// carries.
struct ChainEntry {
    QString dn;
    QUuid guid;
    QString whenChanged;
    QHash<quint32, QList<QByteArray>> values;
};

bool walkAttrBlock(Ndr::Reader *reader, quint32 declaredCount, ChainEntry *entry)
{
    quint32 maxCount = 0;
    if (!reader->u32(&maxCount) || maxCount != declaredCount || maxCount > 4096)
        return false;
    QVector<QPair<quint32, quint32>> attrs; // attid, value count
    for (quint32 i = 0; i < maxCount; ++i) {
        quint32 attid = 0;
        quint32 valCount = 0;
        quint32 arrayRef = 0;
        if (!reader->u32(&attid) || !reader->u32(&valCount) || !reader->u32(&arrayRef))
            return false;
        // An attribute with no values is still an ATTR: a stock DC writes
        // (attrTyp, 0, null) for it, so only a zero count may carry no array.
        if (valCount > 4096 || (valCount == 0 ? arrayRef != 0 : arrayRef == 0))
            return false;
        attrs.append(qMakePair(attid, valCount));
    }
    for (const auto &attr : attrs) {
        if (attr.second == 0)
            continue; // no ATTRVAL_ARRAY was pointed at
        quint32 count = 0;
        if (!reader->u32(&count) || count != attr.second)
            return false;
        QVector<quint32> lengths;
        for (quint32 i = 0; i < count; ++i) {
            quint32 valueLength = 0;
            quint32 valueRef = 0;
            if (!reader->u32(&valueLength) || !reader->u32(&valueRef))
                return false;
            if (valueRef == 0 || valueLength > (1u << 20))
                return false;
            lengths.append(valueLength);
        }
        for (quint32 valueLength : lengths) {
            quint32 leafCount = 0;
            if (!reader->u32(&leafCount) || leafCount != valueLength)
                return false;
            QByteArray value;
            if (!reader->bytes(int(leafCount), &value))
                return false;
            reader->align(4);
            entry->values[attr.first].append(value);
        }
    }
    return true;
}

// The chain is written deepest element first: pNextEntInf's body precedes this
// element's own DSNAME and attribute block.
bool walkChain(Ndr::Reader *reader, QList<ChainEntry> *entries, int depth = 0)
{
    // A stock DC put 227 list elements in one reply, every header contiguous
    // and every body behind them; the old cap of 64 refused that reply before
    // it read a single body.
    if (depth > 4096)
        return false;
    quint32 nextRef = 0;
    quint32 nameRef = 0;
    quint32 flags = 0;
    quint32 attrCount = 0;
    quint32 attrBlockRef = 0;
    quint32 isNcHead = 0;
    quint32 parentRef = 0;
    quint32 metaDataRef = 0;
    if (!reader->u32(&nextRef) || !reader->u32(&nameRef) || !reader->u32(&flags)
        || !reader->u32(&attrCount) || !reader->u32(&attrBlockRef)
        || !reader->u32(&isNcHead) || !reader->u32(&parentRef)
        || !reader->u32(&metaDataRef))
        return false;
    if (nameRef == 0 || (attrCount != 0 && attrBlockRef == 0))
        return false;
    if (nextRef != 0 && !walkChain(reader, entries, depth + 1))
        return false;

    ChainEntry entry;
    if (!walkDsName(reader, &entry.dn, &entry.guid))
        return false;
    if (attrCount != 0 && !walkAttrBlock(reader, attrCount, &entry))
        return false;
    if (isNcHead == 0 && !reader->skip(16)) // the parent GUID body
        return false;
    // pMetaDataExt: a stock DC sends one body per element behind its parent
    // GUID, and node 0 has no parent body to skip so its metadata follows its
    // attribute block directly. Both counts land on the stream-absolute
    // eight-byte boundary, so the padding after each depends on where the
    // body starts; a fixed four bytes is right for one element and four bytes
    // early for the next. Each entry is dwVersion, a reserved word, the
    // timeChanged FILETIME, the originating DSA GUID and its USN.
            if (metaDataRef != 0) {
        quint32 propCount = 0;
        if (!reader->u32(&propCount) || propCount > 4096)
            return false;
        reader->align(8);
        quint32 propMax = 0;
        if (!reader->u32(&propMax) || propMax != propCount)
            return false;
        reader->align(8);
        // One PROPERTY_META_DATA_EXT per property: dwVersion, the stamp, the
        // originating DSA and its USN. The stamp is the object's whenChanged,
        // which this client used to skip — so every pulled object served a
        // whenCreated and no whenChanged at all.
        // One record per property, and each carries that property's own stamp.
        // The object's whenChanged is the newest of them, not the first: the
        // first record is usually objectClass, whose stamp is when the object
        // was created, which is why a pulled object kept showing its creation
        // time after every later change.
        quint64 newest = 0;
        for (quint32 i = 0; i < propCount; ++i) {
            quint32 version = 0;
            if (!reader->u32(&version))
                return false;
            reader->align(8);
            QByteArray stamp;
            if (!reader->bytes(8, &stamp) || !reader->skip(16))
                return false;
            reader->align(8);
            quint64 usn = 0;
            if (!reader->u64(&usn))
                return false;
            if (stamp.size() == 8)
                newest = qMax(newest, readLe64(stamp, 0));
        }
        entry.whenChanged = drsMetaTicksToIso(newest);
    }
    entries->append(entry);
    return true;
}

// The reply's rgValues, which is where a stock DC puts every `member` edge that
// was not in some object's attribute block. A V6 reply sends REPLVALINF_V1
// records of a fixed 72 bytes each — the object referent, attrTyp, valLen, the
// value referent, fIsPresent, then a 48-byte VALUE_META_DATA_EXT_V1 (timeCreated,
// dwVersion, timeChanged, the originating DSA and its USN) — followed by the two
// bodies each record points at, in record order: the object's DSNAME, then the
// value's length and bytes. Reading only the attribute blocks is why a group
// that arrived with members already on it landed here with none.
bool walkLinkValues(Ndr::Reader *reader, quint32 count, QList<DrsWire::LinkValue> *links)
{
    if (count > 4096)
        return false;
    quint32 arrayMax = 0;
    if (!reader->u32(&arrayMax) || arrayMax != count)
        return false;
    reader->align(8);
    struct Record {
        quint32 attid = 0;
        quint32 valLen = 0;
        bool present = true;
        QString whenChanged;
    };
    QVector<Record> records;
    for (quint32 i = 0; i < count; ++i) {
        quint32 objectRef = 0;
        quint32 attid = 0;
        quint32 valLen = 0;
        quint32 valueRef = 0;
        quint32 present = 0;
        if (!reader->u32(&objectRef) || !reader->u32(&attid) || !reader->u32(&valLen)
            || !reader->u32(&valueRef) || !reader->u32(&present))
            return false;
        reader->align(8);
        // VALUE_META_DATA_EXT_V1: timeCreated (8), dwVersion (4) and its padding,
        // timeChanged (8), the originating DSA's GUID (16) and its USN (8).
        QByteArray meta;
        if (!reader->bytes(48, &meta))
            return false;
        records.append(Record{attid, valLen, present != 0,
                              drsMetaTicksToIso(readLe64(meta, 16))});
    }
    for (const Record &record : records) {
        QString objectDn;
        if (!walkDsName(reader, &objectDn))
            return false;
        quint32 length = 0;
        if (!reader->u32(&length) || length != record.valLen || length > (1u << 20))
            return false;
        QByteArray blob;
        if (!reader->bytes(int(length), &blob))
            return false;
        reader->align(4);
        DrsWire::LinkValue link;
        link.objectDn = objectDn;
        link.attid = record.attid;
        link.present = record.present;
        link.valueDn = dsNameValueToDn(blob);
        link.whenChanged = record.whenChanged;
        if (!link.valueDn.isEmpty())
            links->append(link);
    }
    return true;
}

// One LDAPMessage out of a stream: the outer SEQUENCE's bytes are not needed,
// only where the next one starts.
bool takeLdapMessage(QByteArray *buffer, Asn1::Element *message)
{
    if (buffer->size() < 2)
        return false;
    int consumed = 0;
    if (!Asn1::parse(*buffer, message, &consumed) || consumed <= 0)
        return false;
    buffer->remove(0, consumed);
    return true;
}

bool fetchRootDseNamingContextsImpl(const QString &host, quint16 port, const QString &suffix,
                                    QStringList *contexts, QString *error)
{
    if (!contexts)
        return false;
    QTcpSocket socket;
    socket.connectToHost(host, port);
    if (!socket.waitForConnected(3000)) {
        if (error)
            *error = QStringLiteral("root DSE: %1 did not accept an LDAP connection").arg(host);
        return false;
    }

    // An anonymous simple bind, then a base-object search for the one attribute
    // that names the partitions. A stock DC allows anonymous reads of the root
    // DSE even when it refuses a simple bind over cleartext.
    const auto send = [&socket](const QByteArray &op, quint32 id) {
        QByteArray message = Asn1::integer(0x02, id);
        message.append(op);
        const QByteArray pdu = Asn1::sequence(message);
        return socket.write(pdu) == pdu.size() && socket.waitForBytesWritten(3000);
    };
    QByteArray bindAuth = Asn1::tlv(0x80, QByteArray());
    QByteArray bindBody = Asn1::integer(0x02, 3);
    bindBody.append(Asn1::octets(0x04, QByteArray()));
    bindBody.append(bindAuth);
    if (!send(Asn1::tlv(0x60, bindBody), 1)) {
        if (error)
            *error = QStringLiteral("root DSE: the bind could not be sent");
        return false;
    }

    QByteArray buffer;
    const auto readOne = [&](Asn1::Element *message) {
        QDeadlineTimer deadline(3000);
        while (true) {
            if (takeLdapMessage(&buffer, message))
                return true;
            const qint64 remaining = deadline.remainingTime();
            if (remaining <= 0)
                return false;
            if (!socket.waitForReadyRead(int(remaining)))
                return takeLdapMessage(&buffer, message);
            buffer.append(socket.readAll());
        }
    };

    Asn1::Element message;
    if (!readOne(&message) || !Asn1::child(message, 0x61)) {
        if (error)
            *error = QStringLiteral("root DSE: no bind response");
        return false;
    }
    const Asn1::Element *bindResponse = Asn1::child(message, 0x61);
    const QList<const Asn1::Element *> bindFields = Asn1::children(*bindResponse, 0x0A);
    if (bindFields.isEmpty() || Asn1::toInteger(*bindFields.first()) != 0) {
        if (error)
            *error = QStringLiteral("root DSE: the anonymous bind was refused");
        return false;
    }

    QByteArray searchBody = Asn1::octets(0x04, QByteArray()); // base object
    searchBody.append(Asn1::integer(0x0A, 0));                 // scope: base
    searchBody.append(Asn1::integer(0x0A, 0));                 // derefAliases: never
    searchBody.append(Asn1::integer(0x02, 0));                 // sizeLimit
    searchBody.append(Asn1::integer(0x02, 10));                // timeLimit
    searchBody.append(Asn1::tlv(0x01, QByteArray(1, '\0')));  // typesOnly: false
    searchBody.append(Asn1::tlv(0x87, QByteArrayLiteral("objectClass"))); // present
    QByteArray wanted = Asn1::octets(0x04, QByteArrayLiteral("namingContexts"));
    searchBody.append(Asn1::sequence(wanted));
    if (!send(Asn1::tlv(0x63, searchBody), 2)) {
        if (error)
            *error = QStringLiteral("root DSE: the search could not be sent");
        return false;
    }

    const QString lowered = suffix.toLower();
    bool done = false;
    QStringList found;
    while (!done && readOne(&message)) {
        if (const Asn1::Element *entry = Asn1::child(message, 0x64)) {
            // The entry carries one SEQUENCE of PartialAttributes, and each of
            // those is a SEQUENCE of its own: type, then the SET of values.
            for (const Asn1::Element *list : Asn1::children(*entry, 0x30))
            for (const Asn1::Element *attribute : Asn1::children(*list, 0x30)) {
                const Asn1::Element *type = Asn1::child(*attribute, 0x04);
                if (!type || Asn1::toString(*type).compare(QLatin1String("namingContexts"),
                                                           Qt::CaseInsensitive) != 0)
                    continue;
                const Asn1::Element *set = Asn1::child(*attribute, 0x31);
                if (!set)
                    continue;
                for (const Asn1::Element *value : Asn1::children(*set, 0x04)) {
                    const QString dn = Asn1::toString(*value);
                    const QString dnLower = dn.toLower();
                    if (dnLower == lowered
                        || dnLower.endsWith(QLatin1Char(',') + lowered))
                        found.append(dn);
                }
            }
        }
        done = Asn1::child(message, 0x65) != nullptr; // SearchResultDone
    }
    socket.write(Asn1::sequence(Asn1::integer(0x02, 3) + Asn1::tlv(0x42, QByteArray())));
    socket.flush();
    socket.disconnectFromHost();

    for (const QString &dn : found) {
        if (!contexts->contains(dn, Qt::CaseInsensitive))
            contexts->append(dn);
    }
    return !found.isEmpty();
}

// The name an ATTID carries, from the schema table both DCs measure against.
// An id outside it is unnamed, and the caller counts it rather than inventing
// a name: fifteen hardcoded ids used to leave a pulled account with no mail,
// no sn and no pwdLastSet, and one of them named the wrong attribute.
QString attributeName(quint32 attid)
{
    return Drs::attributeNameForId(attid);
}

// How the schema says an attribute's bytes decode. Two attributes share the
// octet-string syntax and are still not hex — a GUID and a SID have their own
// wire forms — so they are named ids, not syntax cases.
QString valueText(quint32 attid, const QByteArray &bytes)
{
    switch (attid) {
    case kAttidObjectGuid:
    case kAttidInvocationId: {
        const QUuid guid = guidFromBytes(bytes);
        return guid.isNull() ? QString() : guid.toString();
    }
    case kAttidObjectSid:
        return Ndr::sidToString(bytes);
    default:
        break;
    }

    switch (Drs::attributeSyntaxForId(attid)) {
    case 1: // BOOLEAN: four bytes little-endian, a stock DC's form
        return (bytes.size() == 4 && readLe32(bytes, 0) != 0) ? QStringLiteral("TRUE")
                                                              : QStringLiteral("FALSE");
    case 2:  // INTEGER: four bytes
    case 10: // ENUMERATED
        return bytes.size() == 4 ? QString::number(readLe32(bytes, 0)) : QString();
    case 65: // LARGE_INTEGER: eight bytes (pwdLastSet, lastLogonTimestamp)
    {
        if (bytes.size() != 8)
            return QString();
        quint64 value = readLe64(bytes, 0);
        // pwdLastSet is the one LARGE_INTEGER this store keeps in Unix seconds,
        // because the password-age arithmetic compares it with the clock; a
        // stock DC sends it as 100-ns intervals since 1601. Storing the ticks
        // raw made the LDAP path convert them a second time, and the served
        // value overflowed into a timestamp in the year 50120.
        if (attributeName(attid).compare(QLatin1String("pwdLastSet"), Qt::CaseInsensitive) == 0) {
            constexpr quint64 kEpochOffset = 11644473600ull * 10000000ull;
            if (value >= kEpochOffset)
                value = (value - kEpochOffset) / 10000000ull;
        }
        return QString::number(value);
    }
    case 24: // time: seconds since 1601, not 100-ns ticks
        return drsTimeToIso(bytes);
    case 127: // DN syntax: 2.5.5.1 is a DN, 2.5.5.7 a DN-Binary blob
    {
        const QString dn = dsNameValueToDn(bytes);
        if (!dn.isEmpty())
            return dn;
        // A DN-Binary blob (wellKnownObjects, otherWellKnownObjects, ...) is
        // not text: keep its exact wire bytes as hex. Reading it with
        // fromUtf16 chopped trailing 0x0000 code units, and the blob's own
        // 0x003B code units collided with the ';' that joins a list of values
        // (Box B 8137826009).
        return QString::fromLatin1(bytes.toHex());
    }
    case 6: // OID string: the wire carries the four-byte ATTID, not the text
    {
        if (bytes.size() == 4) {
            const QString oid = Drs::oidFromAttid(readLe32(bytes, 0));
            if (!oid.isEmpty())
                return oid;
        }
        return fromUtf16(bytes);
    }
    case 4:  // octet string with no better form: hex, not a misread string
        return QString::fromLatin1(bytes.toHex());
    case 66: // security descriptor: raw UTF-16 code units, binary. A trailing
             // 0x0000 code unit is data, not a terminator: a SID whose last
             // sub-authority has a zero high half ends in one, and fromUtf16's
             // chop cut two bytes off every pulled descriptor, so Samba's
             // ndr_pull_security_descriptor failed on the parent's SD at commit
             // prepare (Box B 8135475564).
        return QString::fromUtf16(reinterpret_cast<const char16_t *>(bytes.constData()),
                                  bytes.size() / 2);
    default:
        return fromUtf16(bytes);
    }
}

// objectClass is a chain, most general first (MS-ADTS 3.1.1.3): a user is
// top, person, organizationalPerson, user; a computer adds computer, which is
// both a user and a computer. Taking the first value names every pulled object
// "top", so the class the store keeps is the most specific one the chain
// carries, and the chain's order does not decide it.
int classSpecificity(const QString &lowered)
{
    if (lowered == QLatin1String("top"))
        return 0;
    if (lowered == QLatin1String("person"))
        return 1;
    if (lowered == QLatin1String("organizationalperson"))
        return 2;
    if (lowered == QLatin1String("user") || lowered == QLatin1String("group")
        || lowered == QLatin1String("organizationalunit")
        || lowered == QLatin1String("container") || lowered == QLatin1String("domain"))
        return 3;
    if (lowered == QLatin1String("computer") || lowered == QLatin1String("domaindns"))
        return 4;
    return -1; // a class this store does not name
}

// objectClass travels lowercase (AD serves "user" and "group"); the console
// and the rest of the store name the types "User" and "Security Group".
QString displayTypeFromClass(const QString &objectClass)
{
    const QString lowered = objectClass.toLower();
    if (lowered == QLatin1String("user"))
        return QStringLiteral("User");
    if (lowered == QLatin1String("group"))
        return QStringLiteral("Security Group");
    if (lowered == QLatin1String("computer"))
        return QStringLiteral("Computer");
    if (lowered == QLatin1String("organizationalunit"))
        return QStringLiteral("Organizational Unit");
    if (lowered == QLatin1String("container"))
        return QStringLiteral("Container");
    if (lowered == QLatin1String("domain"))
        return QStringLiteral("Domain");
    if (objectClass.isEmpty())
        return QString();
    QString capitalized = objectClass;
    capitalized[0] = capitalized.at(0).toUpper();
    return capitalized;
}

DirectoryObject toDirectoryObject(const ChainEntry &entry, QSet<quint32> *unnamed,
                                  const QByteArray &sessionKey)
{
    DirectoryObject object;
    quint32 rid = 0;
    for (auto it = entry.values.constBegin(); it != entry.values.constEnd(); ++it) {
        if (it.key() == kAttidObjectSid && !it.value().isEmpty())
            rid = ridFromSid(it.value().first());
    }
    object.id = entry.dn;
    // The sender's own objectGUID travels in the entry's DSNAME, and this
    // client used to skip it: every pulled object was re-identified from its
    // DN, so the same account had one identity on each DC.
    if (!entry.guid.isNull())
        object.attributes.insert(QStringLiteral("objectGUID"), entry.guid.toString());
    if (!entry.whenChanged.isEmpty())
        object.attributes.insert(QStringLiteral("whenChanged"), entry.whenChanged);

    QString cn;
    QString name;
    QString objectClass;
    int classRank = -1;
    for (auto it = entry.values.constBegin(); it != entry.values.constEnd(); ++it) {
        const quint32 attid = it.key();
        const QString text = it.value().isEmpty() ? QString() : valueText(attid, it.value().first());
        if (attid == kAttidObjectClass) {
            // The whole chain is what says which class the object is; a chain
            // with no class this store names leaves the most specific value
            // standing, which is what a sender that serves one value means by
            // it. The chain is kept the way an LDAP write keeps it (joined by
            // ';'), so the matcher and the entry builder read a pulled object
            // and a written one alike.
            // Each value is a drsuapi_DsObjectClassId, four bytes
            // little-endian, not a UTF-16 name: reading them as strings is
            // what served `07 01` where a class belonged. A stock DC writes
            // the chain most specific first; the store keeps it the other way
            // round, the way an LDAP write and the provisioner keep it.
            QStringList chain;
            for (const QByteArray &value : it.value()) {
                if (value.size() != 4)
                    continue;
                const QString candidate =
                    Drs::classNameForClassId(readLe32(value, 0));
                if (candidate.isEmpty())
                    continue;
                chain.prepend(candidate);
                const int rank = classSpecificity(candidate.toLower());
                if (rank > classRank) {
                    classRank = rank;
                    objectClass = candidate.toLower();
                }
            }
            if (!chain.isEmpty())
                object.attributes.insert(QStringLiteral("objectClass"),
                                         chain.join(QLatin1Char(';')));
            if (objectClass.isEmpty() && !chain.isEmpty())
                objectClass = chain.last();
            continue;
        }
        if (attid == kAttidMember) {
            for (const QByteArray &value : it.value()) {
                const QString member = dsNameValueToDn(value);
                if (!member.isEmpty())
                    object.members.append(member);
            }
            continue;
        }
        // The password arrives as its material, and this store keys accounts
        // from exactly that material: its own attribute names carry the NT hash
        // and the Kerberos keys, and its KDC reads them from there. Dropping the
        // two attributes left every pulled account keyed by whatever this DC had
        // invented — its own krbtgt included, so a ticket or a PAC the partner's
        // KDC sealed could not be opened or checked here at all.
        if (attid == kAttidUnicodePwd) {
            const QByteArray ntHash =
                CredentialBlob::unicodePwdNtHash(it.value().value(0), sessionKey, rid);
            if (!ntHash.isEmpty())
                object.attributes.insert(QStringLiteral("ntHash"),
                                         QString::fromLatin1(ntHash.toHex()));
            else if (unnamed)
                unnamed->insert(attid);
            continue;
        }
        if (attid == kAttidSupplementalCredentials) {
            const QByteArray raw = it.value().value(0);
            const QByteArray plain =
                sessionKey.isEmpty() ? raw : CredentialBlob::decryptSecretAttribute(raw, sessionKey);
            CredentialBlob::Keys keys;
            QString detail;
            if (!plain.isEmpty()
                && CredentialBlob::supplementalCredentials(plain, &keys, &detail)) {
                if (!keys.ntHash.isEmpty())
                    object.attributes.insert(QStringLiteral("ntHash"),
                                             QString::fromLatin1(keys.ntHash.toHex()));
                if (!keys.aes128.isEmpty())
                    object.attributes.insert(QStringLiteral("aes128Key"),
                                             QString::fromLatin1(keys.aes128.toHex()));
                if (!keys.aes256.isEmpty())
                    object.attributes.insert(QStringLiteral("aes256Key"),
                                             QString::fromLatin1(keys.aes256.toHex()));
                if (!keys.salt.isEmpty())
                    object.attributes.insert(QStringLiteral("kerberosSalt"), keys.salt);
            } else if (unnamed) {
                // The blob did not yield keys. It is not an ATTID this store
                // does not name, so it is reported on the same channel a pull
                // uses for the rest of what it could not use, and the account
                // keeps the key it already had.
                unnamed->insert(attid);
            }
            continue;
        }
        const QString attribute = attributeName(attid);
        // The rest of the password material is history this store does not roll
        // back to: a password change here replaces the hash and the keys, so a
        // replicated old hash would only re-admit a password that was replaced.
        static const QSet<QString> kSecrets = {
            QStringLiteral("ntpwdhistory"),
            QStringLiteral("dbcspwd"),
        };
        if (kSecrets.contains(attribute.toLower()))
            continue;
        // A replicated attribute can carry several values (proxyAddresses,
        // otherTelephone, ...). The store keeps multi-valued attributes as
        // ';'-joined lists, the same way objectClass is kept, so a pulled
        // account does not lose every value but the first.
        QStringList texts;
        for (const QByteArray &value : it.value()) {
            const QString one = valueText(attid, value);
            if (!one.isEmpty())
                texts.append(one);
        }
        const QString joined = texts.join(QLatin1Char(';'));
        if (attribute.isEmpty() || joined.isEmpty()) {
            // An ATTID without a name is not turned into one, and the value is
            // dropped: enough of those and a pulled account has no mail, no sn
            // and no pwdLastSet, with nothing said about it. The caller can ask
            // for the set, so a pull can report what it left behind.
            if (attribute.isEmpty() && unnamed)
                unnamed->insert(attid);
            continue;
        }
        object.attributes.insert(attribute, joined);
        if (attid == kAttidCn)
            cn = joined;
        else if (attid == kAttidName)
            name = joined;
        else if (attid == kAttidDescription)
            object.description = joined;
    }

    object.type = displayTypeFromClass(objectClass);
    if (!cn.isEmpty())
        object.name = cn;
    else if (!name.isEmpty())
        object.name = name;
    else {
        const int eq = object.id.indexOf(QLatin1Char('='));
        const int comma = object.id.indexOf(QLatin1Char(','));
        object.name = eq >= 0 && comma > eq ? object.id.mid(eq + 1, comma - eq - 1)
                                           : object.id;
    }
    return object;
}

// The endpoint mapper (MS-RPCE §6.2): the fixed-port service a host registers
// its dynamic endpoints with. AD puts DRSUAPI on an arbitrary port, so a client
// told only "this host" asks here first instead of guessing.
const QUuid kEpmInterface =
    QUuid::fromString(QStringLiteral("{e1af8308-5d1f-11c9-91a4-08002b14a0fa}"));
const QUuid kTcpProtocol =
    QUuid::fromString(QStringLiteral("{045d888a-eb1c-c911-9fe8-08002b104860}"));

bool sendPdu(QTcpSocket *socket, const QByteArray &pdu)
{
    return socket->write(pdu) == pdu.size() && socket->waitForBytesWritten(3000);
}

bool readPdu(QTcpSocket *socket, QByteArray *buffer, QByteArray *pdu)
{
    QDeadlineTimer deadline(3000);
    auto fillTo = [&](int target) {
        while (buffer->size() < target) {
            const qint64 remaining = deadline.remainingTime();
            if (remaining <= 0)
                return false;
            if (!socket->waitForReadyRead(int(remaining))) {
                buffer->append(socket->readAll());
                return buffer->size() >= target;
            }
            buffer->append(socket->readAll());
        }
        return true;
    };
    if (!fillTo(kHeaderSize))
        return false;
    const quint16 length = readLe16(*buffer, 8);
    if (length < kHeaderSize || !fillTo(length))
        return false;
    *pdu = buffer->left(length);
    buffer->remove(0, length);
    return true;
}

bool bindAccepted(const QByteArray &pdu)
{
    if (pdu.size() < kHeaderSize + 14 || quint8(pdu.at(2)) != PduBindAck)
        return false;
    const QByteArray body = pdu.mid(kHeaderSize);
    const int secAddrLength = readLe16(body, 8);
    int pos = 10 + secAddrLength;
    pos += (4 - (pos % 4)) % 4;
    if (pos + 4 > body.size())
        return false;
    const int results = quint8(body.at(pos));
    for (int i = 0; i < results; ++i) {
        const int offset = pos + 4 + i * 24;
        if (offset + 24 > body.size())
            break;
        if (readLe16(body, offset) == kResultAcceptance)
            return true;
    }
    return false;
}

// Whether a tower's first floor names this interface: the floor's left-hand
// side opens with the one-byte UUID protocol id and then the interface UUID in
// the same byte order a bind carries.
bool towerNamesInterface(const QByteArray &tower, const QByteArray &uuid)
{
    if (tower.size() < 22)
        return false;
    const quint16 lhsLength = readLe16(tower, 2);
    if (lhsLength < 17 || tower.size() < 4 + lhsLength)
        return false;
    if (quint8(tower.at(4)) != 0x0d)
        return false;
    return tower.mid(5, 16) == uuid;
}

// A tower is a list of floors; a transport floor names its protocol in the
// left-hand side and carries the address in the right. The TCP address opens
// with the port in network order (MS-RPCE §6.2.1.2).
bool parseTowerPort(const QByteArray &tower, quint16 *port)
{
    int pos = 0;
    const quint16 floors = readLe16(tower, pos);
    pos += 2;
    for (int i = 0; i < floors; ++i) {
        const quint16 lhsLength = readLe16(tower, pos);
        pos += 2;
        if (pos + int(lhsLength) + 2 > tower.size())
            return false;
        const QByteArray lhs = tower.mid(pos, lhsLength);
        pos += lhsLength;
        const quint16 rhsLength = readLe16(tower, pos);
        pos += 2;
        if (pos + int(rhsLength) > tower.size())
            return false;
        // The transport floor a stock epmapper writes is the one-byte protocol
        // 0x07 (ncacn_ip_tcp) with the port as its two-byte right-hand side; a
        // tower written with the transport's own UUID instead carries the port
        // the same way, so both forms are read here. Looking only for the UUID
        // form is why a stock tower never yielded a port.
        const bool tcpFloor = (lhsLength == 1 && quint8(lhs.at(0)) == 0x07)
                              || (lhsLength == 16 && guidFromBytes(lhs) == kTcpProtocol);
        if (tcpFloor && rhsLength >= 2) {
            const quint16 found = quint16((quint8(tower.at(pos)) << 8)
                                          | quint8(tower.at(pos + 1)));
            if (found != 0) {
                *port = found;
                return true;
            }
        }
        pos += rhsLength;
    }
    return false;
}

bool lookupEndpoint(const QString &host, quint16 epmPort, const QByteArray &ifaceUuid,
                    quint16 major, quint16 minor, quint16 *port, QString *error)
{
    QTcpSocket socket;
    socket.connectToHost(host, epmPort);
    if (!socket.waitForConnected(3000)) {
        if (error)
            *error = QStringLiteral("the endpoint mapper at %1:%2 is unreachable: %3")
                         .arg(host)
                         .arg(epmPort)
                         .arg(socket.errorString());
        return false;
    }
    QByteArray buffer;
    if (!sendPdu(&socket,
                 DrsWire::bindPdu(1, guidBytes(kEpmInterface), 3, 0, QByteArray(), 0))) {
        if (error)
            *error = QStringLiteral("could not send the endpoint mapper bind");
        return false;
    }
    QByteArray pdu;
    if (!readPdu(&socket, &buffer, &pdu) || !bindAccepted(pdu)) {
        if (error)
            *error = QStringLiteral("the endpoint mapper refused the bind");
        return false;
    }

    QByteArray stub;
    // RPC_C_EP_MATCH_BY_IF, not RPC_C_EP_ALL_ELTS: at 0 a stock epmapper
    // ignores the interface id and returns the first entries of its own
    // namespace, which is how a Samba mapper answered with the dns and browser
    // pipes and never with DRSUAPI.
    putLe32(stub, 1); // inquiry_type
    putLe32(stub, 0); // object: null referent
    // The interface is a `[in,ptr]` argument, so its referent sits in the fixed
    // part and the id follows it; a stock epmapper (pidl) reads the referent's
    // data in place, and moving that data behind the argument list — the way a
    // deferred pointer is normally written — is answered with an NDR fault.
    putLe32(stub, 0x00020000u);
    stub.append(ifaceUuid);
    putLe16(stub, major);
    putLe16(stub, minor);
    putLe32(stub, 1);                   // vers_option: major version only
    stub.append(QByteArray(20, '\0')); // ept_lookup_handle
    // A stock mapper ignores the interface filter and pages its whole table, so
    // the page has to be wide enough to reach the entry actually wanted: four
    // entries ended before DRSUAPI on a Samba DC, which publishes 32.
    putLe32(stub, 32);                  // max_ents
    if (!sendPdu(&socket, DrsWire::requestPdu(2, 2, stub))) {
        if (error)
            *error = QStringLiteral("could not send the endpoint query");
        return false;
    }
    if (!readPdu(&socket, &buffer, &pdu) || quint8(pdu.at(2)) != PduResponse) {
        if (error)
            *error = QStringLiteral("the endpoint mapper did not answer the query");
        return false;
    }

    // The reply is ept_lookup's: the entry handle in place, num_ents as a plain
    // word (`[out] uint32 *` carries no referent on the wire, which a stock
    // epmapper confirms), then the array as max_count/offset/actual_count and
    // one entry per match: object GUID, a referent to the tower, and the
    // annotation as offset/length/bytes. The towers themselves are deferred
    // behind the whole array, one referent each, in the order the entries name
    // them. Reading this as status/tower-length/offset — which is what this did
    // — walked the array off its own alignment after the first entry.
    const QByteArray replyStub = pdu.mid(kResponseHeader);
    Ndr::Reader reader(replyStub);
    quint32 numEnts = 0;
    quint32 maxCount = 0;
    quint32 arrayOffset = 0;
    quint32 actualCount = 0;
    if (!reader.skip(20) || !reader.u32(&numEnts) || !reader.u32(&maxCount)
        || !reader.u32(&arrayOffset) || !reader.u32(&actualCount)) {
        if (error)
            *error = QStringLiteral("the endpoint reply could not be parsed");
        return false;
    }
    struct TowerRef {
        quint32 referent = 0;
    };
    QList<TowerRef> refs;
    for (quint32 i = 0; i < numEnts && i < 32; ++i) {
        quint32 referent = 0;
        quint32 annotationOffset = 0;
        quint32 annotationLength = 0;
        if (!reader.skip(16) || !reader.u32(&referent) || !reader.u32(&annotationOffset)
            || !reader.u32(&annotationLength))
            break;
        if (!reader.skip(int(annotationLength)))
            break;
        reader.align(4);
        if (referent != 0)
            refs.append(TowerRef{referent});
    }
    // The deferred referents travel in referent-id order; a mapper that named
    // them out of order still gets paired up by the id the entry carried.
    std::sort(refs.begin(), refs.end(), [](const TowerRef &a, const TowerRef &b) {
        return a.referent < b.referent;
    });
    for (const TowerRef &ref : refs) {
        quint32 towerLength = 0;
        quint32 towerSubLength = 0;
        QByteArray tower;
        if (!reader.u32(&towerLength) || !reader.u32(&towerSubLength)
            || !reader.bytes(int(towerLength), &tower))
            break;
        reader.align(4);
        // The mapper is not trusted to have honoured the interface filter: a
        // stock Samba mapper answers with the first entries of its table
        // whatever was asked for, so the answer is matched on the interface a
        // tower names in its own first floor rather than on the request.
        if (towerNamesInterface(tower, ifaceUuid) && parseTowerPort(tower, port))
            return true;
    }
    if (error)
        *error = QStringLiteral("%1 does not register DRSUAPI on a TCP port").arg(host);
    return false;
}

} // namespace

namespace DrsWire {

bool fetchRootDseNamingContexts(const QString &host, quint16 port, const QString &suffix,
                                QStringList *contexts, QString *error)
{
    return fetchRootDseNamingContextsImpl(host, port, suffix, contexts, error);
}

QByteArray bindPdu(quint32 callId, const QByteArray &abstractUuid, quint16 major,
                   quint16 minor, const QByteArray &authToken, quint8 authLevel)
{
    QByteArray pdu;
    appendHeader(pdu, PduBind, callId);
    putLe16(pdu, kMaxFrag); // max_xmit_frag
    putLe16(pdu, kMaxFrag); // max_recv_frag
    putLe32(pdu, 0);        // assoc_group: let the server assign one
    pdu.append(char(1));    // one presentation context
    pdu.append(char(0));
    putLe16(pdu, 0);
    putLe16(pdu, 0); // context id
    pdu.append(char(1)); // one transfer syntax
    pdu.append(char(0));
    pdu.append(abstractUuid);
    putLe16(pdu, major);
    putLe16(pdu, minor);
    pdu.append(Rpc::kNdrSyntaxUuid);
    putLe16(pdu, 2); // NDR32
    putLe16(pdu, 0);
    if (!authToken.isEmpty())
        appendAuthVerifier(pdu, AuthTypeNtlm, authLevel, 0, 0, authToken);
    else
        patchFragmentLength(pdu);
    return pdu;
}

QByteArray requestPdu(quint32 callId, quint16 opnum, const QByteArray &stub)
{
    QByteArray pdu;
    appendHeader(pdu, PduRequest, callId);
    putLe32(pdu, quint32(stub.size())); // alloc_hint
    putLe16(pdu, 0);                    // context id
    putLe16(pdu, opnum);
    pdu.append(stub);
    patchFragmentLength(pdu);
    return pdu;
}

QByteArray dsBindRequest()
{
    // puuidClientDsa: a GUID of this client's choosing, which the DC checks
    // against the replication topology; pextClient declares the shapes.
    QByteArray stub;
    putLe32(stub, 0x00020000u); // referent: present
    stub.append(guidBytes(QUuid::createUuid()));
    putLe32(stub, 0x00020001u); // pextClient referent
    putLe32(stub, 52);          // DRS_EXTENSIONS.cb
    putLe32(stub, 52);          // rgb conformant count
    QByteArray ext;
    putLe32(ext, 0x25100000u); // GETCHGREQ V5/V8/V10, GETCHGREPLY V6
    ext.append(QByteArray(16, '\0')); // SiteObjGuid
    putLe32(ext, 0u);                 // Pid
    putLe32(ext, 0u);                 // dwReplEpoch
    putLe32(ext, 0u);                 // dwFlagsExt
    ext.append(QByteArray(16, '\0')); // ConfigObjGuid
    putLe32(ext, 0u);                 // dwExtCaps
    stub.append(ext);
    return stub;
}

bool parseDsBindReply(const QByteArray &stub, QByteArray *handle, quint32 *werr)
{
    // The floor is the fixed part alone: the array and structure header, the
    // handle and the status. The info block between them is as long as its own
    // count says, which is 48 bytes from Samba 4.24.7 and 52 from this server,
    // so requiring the larger reply refused a valid one.
    if (!handle || !werr || stub.size() < 12 + kHandleSize + 4)
        return false;
    if (readLe32(stub, 0) == 0) // ppextServer: a DsBind reply always carries it
        return false;
    const quint32 cb = readLe32(stub, 4);
    if (cb > 4096)
        return false;
    const int handleOffset = 12 + int(cb);
    if (stub.size() < handleOffset + kHandleSize + 4)
        return false;
    *handle = stub.mid(handleOffset, kHandleSize);
    *werr = readLe32(stub, handleOffset + kHandleSize);
    return true;
}

QByteArray getNCChangesRequest(const QByteArray &handle, const QString &ncDn,
                               quint64 fromUsn, quint32 maxObjects, quint32 maxBytes)
{
    QByteArray stub = handle.left(kHandleSize);
    if (stub.size() < kHandleSize)
        stub.append(QByteArray(kHandleSize - stub.size(), '\0'));
    putLe32(stub, 8); // dwInVersion
    putLe32(stub, 8); // pmsgIn union tag: DRS_MSG_GETCHGREQ_V8
    padTo8(stub);     // the arm carries LONGLONG fields
    stub.append(QByteArray(16, '\0')); // uuidDsaObjDest
    stub.append(QByteArray(16, '\0')); // uuidInvocIdSrc
    putLe32(stub, 0x00020000u);        // pNC referent: present
    for (int i = 0; i < 3; ++i) {      // usnvecFrom
        padTo8(stub);
        putLe64(stub, i == 0 ? fromUsn : 0);
    }
    putLe32(stub, 0); // pUpToDateVecDest: none
    putLe32(stub, 0); // ulFlags
    putLe32(stub, maxObjects);
    putLe32(stub, maxBytes); // cMaxBytes: 0 is no byte cap
    putLe32(stub, 0); // ulExtendedOp: a plain pull cycle
    padTo8(stub);
    putLe64(stub, 0); // liFsmoInfo
    putLe32(stub, 0); // pPartialAttrSet
    putLe32(stub, 0); // pPartialAttrSetEx1
    putLe32(stub, 0); // PrefixTableDest.PrefixCount
    putLe32(stub, 0); // pPrefixEntry

    // The identifier's counts are the ones a stock client writes: the
    // conformant count carries the terminator, NameLen does not, and the byte
    // size is the fixed part (12 + 16 + the 28-byte SID slot) plus the
    // characters — the same arithmetic updateRefsRequest uses, and the reason
    // Samba's own stub reads 96 for a 19-character name. Writing the count into
    // NameLen failed on a stock server as `got 20 expected 21`, which is the
    // array check comparing the two words.
    const QByteArray chars = Ndr::utf16le(ncDn + QChar(u'\0'));
    const quint32 units = quint32(chars.size() / 2);
    putLe32(stub, units);                  // conformant count, terminator included
    putLe32(stub, 56 + quint32(chars.size())); // structLen
    putLe32(stub, 0);                          // SidLen
    stub.append(QByteArray(16, '\0'));         // Guid
    stub.append(QByteArray(28, '\0'));         // Sid slot
    putLe32(stub, units - 1);                  // NameLen, terminator excluded
    stub.append(chars);
    return stub;
}

QByteArray updateRefsRequest(const QByteArray &handle, const QString &ncDn,
                             const QUuid &destDsa, const QString &destDsaName,
                             quint32 options)
{
    QByteArray stub = handle.left(kHandleSize);
    if (stub.size() < kHandleSize)
        stub.append(QByteArray(kHandleSize - stub.size(), '\0'));
    putLe32(stub, 1); // level: V1
    // Samba's marshaller puts three words between the level and the GUID: a
    // one, then two 0xaef1aef1 filler words where the struct's two `[ref]`
    // pointer slots sit. A reader steps over the slots without looking at
    // them, so these are copied from a captured stock-client stub rather than
    // chosen, and a peer that reads them strictly sees what it writes itself.
    putLe32(stub, 1);
    putLe32(stub, 0xaef1aef1u);
    putLe32(stub, 0xaef1aef1u);
    stub.append(guidBytes(destDsa));  // dest_dsa_guid
    putLe32(stub, options);

    // The naming context is a drsuapi_DsReplicaObjectIdentifier, and its body
    // on the wire is the one Samba writes: the conformant array's maximum count
    // (terminator included) and the identifier's byte size, the SID's length,
    // the GUID, the fixed 28-byte SID slot, the character count (terminator
    // excluded) and the UTF-16 characters. A join offers the DN alone, with a
    // zero GUID and SID, so the SID length is zero.
    const QByteArray chars = Ndr::utf16le(ncDn + QChar(u'\0'));
    const quint32 units = quint32(chars.size() / 2);
    const quint32 fixedBytes = 12 + 16 + 28; // the three size words, GUID, SID slot
    putLe32(stub, units);
    putLe32(stub, 2u * units + fixedBytes);
    putLe32(stub, 0);
    stub.append(QByteArray(16 + 28, '\0'));
    putLe32(stub, units - 1);
    stub.append(chars);
    // NDR aligns the next deferred body: the characters end on a half-word
    // when the DN length is odd, and the name starts after it.
    while (stub.size() % 4 != 0)
        stub.append('\0');

    // The name is a deferred `[charset(DOS),string]` body, present even when it
    // is empty (a lone terminator) so the body the referent promises always
    // exists. Both counts carry the terminator.
    const QByteArray nameBytes = destDsaName.toLatin1() + '\0';
    putLe32(stub, quint32(nameBytes.size()));
    putLe32(stub, 0);
    putLe32(stub, quint32(nameBytes.size()));
    stub.append(nameBytes);
    while (stub.size() % 4 != 0)
        stub.append('\0');
    return stub;
}

QByteArray addEntryRequest(const QByteArray &handle, const AddEntryObject &object)
{
    // The arrangement below is measured, not derived: the same structures packed
    // with Samba 4.24.7's own NDR and then that stub read back with
    //   ndrdump drsuapi drsuapi_DsAddEntry in --hex-input <hex>
    // reports "pull returned Success" for one value, two values and four
    // attributes, and three alternatives it rejects are named where they sit.
    QByteArray stub = handle.left(kHandleSize);
    if (stub.size() < kHandleSize)
        stub.append(QByteArray(kHandleSize - stub.size(), '\0'));
    putLe32(stub, 2); // level: V2 (drsuapi_DsAddEntryRequest2)
    putLe32(stub, 2); // the union's discriminant: the level again

    quint32 referent = 0x00020000;
    const auto nextReferent = [&referent]() { return ++referent; };

    // in place: the list item's NULL successor, the identifier, the flags, the
    // attribute count and the attribute array. A stub that put the successor
    // first read the identifier as NULL and ran off the end of the stub.
    putLe32(stub, 0); // next_object: one object per call
    const quint32 identifierReferent = nextReferent();
    putLe32(stub, identifierReferent);
    putLe32(stub, 0); // flags: no DRS_REPLICA_OBJECT_* bit is set here
    putLe32(stub, quint32(object.attributes.size()));
    const quint32 attributesReferent = nextReferent();
    putLe32(stub, attributesReferent);

    // the identifier: its DN array's own size word first, then __ndr_size — the
    // body's length less that first word — the SID length, the GUID, the
    // 28-byte dom_sid28 and the character count. The store's object has no SID
    // of its own, so the SID is the empty one.
    const QByteArray chars = Ndr::utf16le(object.dn + QChar(u'\0'));
    const quint32 units = quint32(chars.size() / 2);
    putLe32(stub, units);
    putLe32(stub, 2u * units + 56);
    putLe32(stub, 0); // SID length
    stub.append(guidBytes(object.guid));
    stub.append(QByteArray(28, '\0'));
    putLe32(stub, units - 1);
    stub.append(chars);
    while (stub.size() % 4 != 0)
        stub.append('\0');

    // the attribute array: its own count word, then every element's head in
    // place — an ATTID, its value count and the referent to its value array.
    // Without that count word Samba read the first ATTID as the array size and
    // said "Bad Array Size".
    putLe32(stub, quint32(object.attributes.size()));
    QList<quint32> valueArrays;
    for (const auto &attribute : object.attributes) {
        putLe32(stub, attribute.first);
        putLe32(stub, quint32(attribute.second.size()));
        valueArrays.append(nextReferent());
        putLe32(stub, valueArrays.last());
    }

    // then, attribute by attribute, its value array — a count word and one head
    // per value, being __ndr_size and the blob's referent — followed by those
    // blobs, each a length word and its bytes padded to four. Samba reads one
    // attribute's values and blobs before the next attribute's; writing every
    // value array first and every blob after them is "Buffer Size Error".
    for (const auto &attribute : object.attributes) {
        putLe32(stub, quint32(attribute.second.size()));
        for (const QByteArray &value : attribute.second) {
            putLe32(stub, quint32(value.size()));
            putLe32(stub, nextReferent());
        }
        for (const QByteArray &value : attribute.second) {
            putLe32(stub, quint32(value.size()));
            stub.append(value);
            while (stub.size() % 4 != 0)
                stub.append('\0');
        }
    }
    return stub;
}

bool parseAddEntryReply(const QByteArray &stub, quint32 *werr, QList<QUuid> *objects)
{
    // The WERROR is the reply's last word, not its first. A 4.24.7 refusal is
    // 48 bytes and opens with the out level (0x3) and the union's discriminant
    // (0x3) — reading the first word made every answer, success included, look
    // like a refusal of 0x3. Samba's own answer for an object it already holds
    // is 0x20ee at the end, twice: once in the error info and once as the
    // result.
    if (!werr || stub.size() < 4)
        return false;
    *werr = readLe32(stub, stub.size() - 4);

    if (!objects)
        return true;
    objects->clear();
    // The reply carries no handle: it opens with the out level. Measured from a
    // 4.24.7 acceptance — level 3, the counter's discriminant 3, a null `id`,
    // the error-data version 1 and its referent, then the count and the array's
    // referent, and the identity the source stored at offset 48. One object per
    // call is what this client sends, and the SID that follows the GUID is the
    // one an empty SID takes, so no stride is claimed here.
    constexpr int kFirstIdentityAt = 48;
    if (readLe32(stub, 0) != 3 || readLe32(stub, 4) != 3)
        return true; // not the counter this reader knows: WERROR only
    if (readLe32(stub, 20) != 1 || stub.size() < kFirstIdentityAt + 16)
        return true;
    if (*werr != 0)
        return true; // a refusal's counter names the objects it would have made
    objects->append(guidFromBytes(stub.mid(kFirstIdentityAt, 16)));
    return true;
}

bool parseGetNCChangesReply(const QByteArray &stub, QList<DirectoryObject> *objects,
                            quint64 *usnHigh, bool *moreData, quint32 *werr,
                            QSet<quint32> *unnamedAttids, QList<DrsWire::LinkValue> *links,
                            const QByteArray &sessionKey)
{
    if (!objects || !usnHigh || !moreData || !werr)
        return false;
    Ndr::Reader reader(stub);
    quint32 outVersion = 0;
    quint32 tag = 0;
    if (!reader.u32(&outVersion) || !reader.u32(&tag))
        return false;
    if (outVersion != 1 && outVersion != 6)
        return false;
    if (!reader.skip(32)) // uuidDsaObjSrc, uuidInvocIdSrc
        return false;
    quint32 ncRef = 0;
    if (!reader.u32(&ncRef))
        return false;
    for (int i = 0; i < 3; ++i) { // usnvecFrom echoes the request
        reader.align(8);
        quint64 echo = 0;
        if (!reader.u64(&echo))
            return false;
    }
    quint64 usnToHigh = 0;
    quint64 reserved = 0;
    quint64 usnHighProp = 0;
    if (!reader.u64(&usnToHigh) || !reader.u64(&reserved) || !reader.u64(&usnHighProp))
        return false;
    quint32 utdRef = 0;
    quint32 prefixCount = 0;
    quint32 prefixRef = 0;
    quint32 extRet = 0;
    quint32 objectCount = 0;
    quint32 numBytes = 0;
    quint32 objectsRef = 0;
    quint32 more = 0;
    if (!reader.u32(&utdRef) || !reader.u32(&prefixCount) || !reader.u32(&prefixRef)
        || !reader.u32(&extRet) || !reader.u32(&objectCount) || !reader.u32(&numBytes)
        || !reader.u32(&objectsRef) || !reader.u32(&more))
        return false;
    quint32 drsError = 0;
    quint32 valueCount = 0;
    quint32 valuesRef = 0;
    if (outVersion == 6) {
        quint32 ncSizeObjects = 0;
        quint32 ncSizeValues = 0;
        if (!reader.u32(&ncSizeObjects) || !reader.u32(&ncSizeValues)
            || !reader.u32(&valueCount) || !reader.u32(&valuesRef)
            || !reader.u32(&drsError))
            return false;
    }
    *moreData = more != 0;
    *werr = drsError;

    if (ncRef != 0) {
        QString ncDn;
        if (!walkDsName(&reader, &ncDn))
            return false;
    }

    // UPTODATE_VECTOR_V2_EXT: the deferred array's own conformant count, then
    // the four head words on the eight-byte boundary the cursors' USN needs,
    // then one cursor per source DSA. Samba 4.24.7 writes `1, 0, 2, 0, 1, 0`
    // from the count on: the second word is padding, not a field. Reading five
    // words from the count made the cursor count zero and asked for the prefix
    // table four bytes early.
    // pUpToDateVecSrc is optional: a stock DC may answer with a NULL referent
    // and write no vector at all, leaving the prefix table directly behind the
    // fixed part. Only a live referent introduces the array.
    quint64 cursorHigh = 0;
    if (utdRef != 0) {
        quint32 arrayCount = 0;
        if (!reader.u32(&arrayCount) || arrayCount > 1024)
            return false;
        reader.align(8);
        quint32 vectorVersion = 0;
        quint32 headReserved = 0;
        quint32 cursorCount = 0;
        quint32 tailReserved = 0;
        if (!reader.u32(&vectorVersion) || !reader.u32(&headReserved)
            || !reader.u32(&cursorCount) || !reader.u32(&tailReserved))
            return false;
        if (cursorCount > 1024)
            return false;
        for (quint32 i = 0; i < cursorCount; ++i) {
            if (!reader.skip(16)) // uuidSourceDsaInvocationID
                return false;
            reader.align(8);
            quint64 high = 0;
            if (!reader.u64(&high))
                return false;
            if (vectorVersion >= 2) {
                quint64 lastSync = 0;
                if (!reader.u64(&lastSync))
                    return false;
            }
            if (i == 0)
                cursorHigh = high;
        }
    }
    *usnHigh = cursorHigh != 0 ? cursorHigh : qMax(usnToHigh, usnHighProp);

    // The prefix table: the deferred conformant array opens with its own
    // max_count (the spine's count above only mirrors it), then the
    // (ndx, length, referent) triples, then the OID bytes.
    if (prefixCount > 4096)
        return false;
    quint32 tableCount = 0;
    if (!reader.u32(&tableCount) || tableCount != prefixCount)
        return false;
    QVector<quint32> lengths;
    for (quint32 i = 0; i < prefixCount; ++i) {
        quint32 ndx = 0;
        quint32 length = 0;
        quint32 elementsRef = 0;
        if (!reader.u32(&ndx) || !reader.u32(&length) || !reader.u32(&elementsRef))
            return false;
        if (length > 4096)
            return false;
        lengths.append(length);
    }
    for (quint32 length : lengths) {
        quint32 maxCount = 0;
        if (!reader.u32(&maxCount) || maxCount != length)
            return false;
        QByteArray oid;
        if (!reader.bytes(int(length), &oid))
            return false;
    }

    objects->clear();
    // A cycle can carry linked values and no objects at all — that is what a
    // membership change on an already-replicated object looks like — so the
    // value array is read whether or not any object travelled with it.
    if (objectCount != 0) {
        if (objectsRef == 0)
            return false;
        QList<ChainEntry> entries;
        if (!walkChain(&reader, &entries))
            return false;
        for (const ChainEntry &entry : entries) {
            if (entry.dn.isEmpty())
                continue;
            objects->append(toDirectoryObject(entry, unnamedAttids, sessionKey));
        }
        if (objects->size() != int(objectCount))
            return false;
    }
    if (valueCount != 0) {
        if (valuesRef == 0 || !links)
            return false;
        if (!walkLinkValues(&reader, valueCount, links))
            return false;
    }
    return true;
}

// One attribute value as the store keeps it, exposed so the syntax table can be
// driven without a socket.
QString attributeValueText(quint32 attid, const QByteArray &bytes)
{
    return valueText(attid, bytes);
}

} // namespace DrsWire

DrsClient::DrsClient(QObject *parent) : QObject(parent) {}

DrsClient::~DrsClient()
{
    delete m_socket;
}

void DrsClient::setPeer(const QString &host, quint16 port)
{
    m_host = host;
    m_port = port;
}

void DrsClient::setTimeouts(int connectMs, int readMs)
{
    m_connectTimeoutMs = qMax(1, connectMs);
    m_readTimeoutMs = qMax(1, readMs);
}

void DrsClient::setCredentials(const QString &domain, const QString &user,
                               const QString &password)
{
    m_domain = domain;
    m_user = user;
    m_password = password;
    m_credentialsSet = !user.isEmpty() && !password.isEmpty();
}

bool DrsClient::resolvePeer(QString *error)
{
    if (m_port != 0)
        return true;
    if (m_host.isEmpty()) {
        if (error)
            *error = QStringLiteral("no peer configured");
        return false;
    }
    const Rpc::Interface interface = Drs::interface();
    quint16 port = 0;
    if (!lookupEndpoint(m_host, m_epmPort, interface.uuid, interface.major, interface.minor,
                        &port, error))
        return false;
    m_port = port;
    return true;
}

bool DrsClient::connectToPeer(QString *error)
{
    close();
    if (m_host.isEmpty()) {
        if (error)
            *error = QStringLiteral("no peer configured");
        return false;
    }
    if (m_port == 0 && !resolvePeer(error))
        return false;
    m_socket = new QTcpSocket(this);
    m_socket->connectToHost(m_host, m_port);
    if (!m_socket->waitForConnected(m_connectTimeoutMs)) {
        if (error)
            *error = QStringLiteral("connect to %1:%2 failed: %3")
                         .arg(m_host)
                         .arg(m_port)
                         .arg(m_socket->errorString());
        close();
        return false;
    }
    m_socket->setSocketOption(QAbstractSocket::LowDelayOption, 1);
    m_buffer.clear();
    m_callId = 0;
    return true;
}

void DrsClient::close()
{
    if (m_socket) {
        m_socket->abort();
        delete m_socket;
        m_socket = nullptr;
    }
    m_buffer.clear();
    m_interfaceBound = false;
    m_authenticated = false;
    m_handle.clear();
    m_sendSeq = 0;
    m_recvSeq = 0;
}

bool DrsClient::isConnected() const
{
    return m_socket && m_socket->state() == QAbstractSocket::ConnectedState;
}

bool DrsClient::writePdu(const QByteArray &pdu, QString *error)
{
    if (!isConnected()) {
        if (error)
            *error = QStringLiteral("not connected");
        return false;
    }
    if (m_socket->write(pdu) != pdu.size() || !m_socket->waitForBytesWritten(m_readTimeoutMs)) {
        if (error)
            *error = QStringLiteral("write failed: %1").arg(m_socket->errorString());
        return false;
    }
    return true;
}

bool DrsClient::readMessage(quint32 callId, quint8 *type, QByteArray *body,
                            QByteArray *authToken, quint32 *faultStatus, QString *error)
{
    *faultStatus = 0;
    body->clear();
    if (authToken)
        authToken->clear();
    QDeadlineTimer deadline(m_readTimeoutMs);
    forever {
        while (m_buffer.size() < kHeaderSize) {
            if (deadline.hasExpired()) {
                if (error)
                    *error = QStringLiteral("timed out waiting for a reply");
                return false;
            }
            if (!m_socket->waitForReadyRead(int(qMax<qint64>(1, deadline.remainingTime())))) {
                if (error)
                    *error = QStringLiteral("read failed: %1").arg(m_socket->errorString());
                return false;
            }
            m_buffer.append(m_socket->readAll());
        }
        const quint16 fragLength = readLe16(m_buffer, 8);
        if (fragLength < kHeaderSize) {
            if (error)
                *error = QStringLiteral("malformed fragment length %1").arg(fragLength);
            return false;
        }
        while (m_buffer.size() < fragLength) {
            if (deadline.hasExpired()) {
                if (error)
                    *error = QStringLiteral("timed out mid-fragment");
                return false;
            }
            if (!m_socket->waitForReadyRead(int(qMax<qint64>(1, deadline.remainingTime())))) {
                if (error)
                    *error = QStringLiteral("read failed: %1").arg(m_socket->errorString());
                return false;
            }
            m_buffer.append(m_socket->readAll());
        }
        const QByteArray fragment = m_buffer.left(fragLength);
        m_buffer.remove(0, fragLength);
        if (readLe32(fragment, 12) != callId) {
            if (error)
                *error = QStringLiteral("reply for the wrong call id");
            return false;
        }
        *type = quint8(fragment.at(2));
        const quint8 flags = quint8(fragment.at(3));
        const quint16 authLength = readLe16(fragment, 10);
        const int bodyStart = (*type == PduResponse || *type == PduFault) ? kResponseHeader
                                                                         : kHeaderSize;
        const int trailerPos = authLength == 0 ? fragment.size() : fragment.size() - 8
                                                                         - int(authLength);
        if (trailerPos < bodyStart) {
            if (error)
                *error = QStringLiteral("truncated auth verifier");
            return false;
        }

        if (*type == PduFault) {
            *faultStatus = readLe32(fragment, bodyStart);
        } else if (*type == PduResponse) {
            if (authLength != 0) {
                if (!m_authenticated) {
                    if (error)
                        *error = QStringLiteral("peer signed the reply before authenticating");
                    return false;
                }
                const quint8 padLength = quint8(fragment.at(trailerPos + 2));
                QByteArray payload = fragment.mid(bodyStart, trailerPos - bodyStart);
                const QByteArray token = fragment.mid(trailerPos + 8, authLength);
                if (m_authLevel >= 6)
                    payload = m_recvSealer.apply(payload);
                // The signature covers the plaintext form: the same PDU with
                // the sealed stub put back (MS-RPCE §2.2.3.4).
                QByteArray signedData = fragment.left(fragment.size() - authLength);
                signedData.replace(bodyStart, payload.size(), payload);
                const bool signatureOk =
                    token.size() == kAuthTokenSize && readLe32(token, 0) == 1
                    && readLe32(token, 12) == m_recvSeq
                    && Ntlm::secureEquals(
                        Ntlm::mac(m_keys.serverSigningKey, m_recvSeq, signedData),
                        token.mid(4, 8));
                if (!signatureOk) {
                    if (error)
                        *error = QStringLiteral("the peer's reply signature did not verify");
                    return false;
                }
                ++m_recvSeq;
                if (int(padLength) > payload.size()) {
                    if (error)
                        *error = QStringLiteral("bad auth padding in the reply");
                    return false;
                }
                payload.truncate(payload.size() - int(padLength));
                body->append(payload);
            } else {
                body->append(fragment.mid(bodyStart, trailerPos - bodyStart));
            }
        } else if (*type == PduBindAck || *type == PduBindNak) {
            if (authLength != 0 && authToken)
                *authToken = fragment.mid(trailerPos + 8, authLength);
            body->append(fragment.mid(bodyStart, trailerPos - bodyStart));
        } else {
            if (error)
                *error = QStringLiteral("unexpected PDU type %1").arg(*type);
            return false;
        }
        if (flags & PduFlagLast)
            break;
    }
    return true;
}

bool DrsClient::bindInterface(QString *error)
{
    const Rpc::Interface interface = Drs::interface();
    const QByteArray negotiate =
        m_credentialsSet ? Ntlm::negotiateToken(negotiationFlags()) : QByteArray();
    const quint32 callId = ++m_callId;
    if (!writePdu(DrsWire::bindPdu(callId, interface.uuid, interface.major, interface.minor,
                                  negotiate, m_authLevel),
                  error))
        return false;
    quint8 type = 0;
    quint32 faultStatus = 0;
    QByteArray body;
    QByteArray token;
    if (!readMessage(callId, &type, &body, &token, &faultStatus, error))
        return false;
    if (type == PduBindNak) {
        if (error)
            *error = QStringLiteral("the peer refused the bind");
        return false;
    }
    if (type != PduBindAck) {
        if (error)
            *error = QStringLiteral("expected a bind_ack, got PDU type %1").arg(type);
        return false;
    }
    // max_xmit, max_recv, assoc_group, then the secondary address, then one
    // result per offered context.
    if (body.size() < 10) {
        if (error)
            *error = QStringLiteral("truncated bind_ack");
        return false;
    }
    const quint16 secAddrLength = readLe16(body, 8);
    int pos = 10 + int(secAddrLength);
    pos += (4 - (pos % 4)) % 4;
    if (pos + 4 > body.size()) {
        if (error)
            *error = QStringLiteral("truncated bind_ack results");
        return false;
    }
    const int resultCount = quint8(body.at(pos));
    bool accepted = false;
    quint16 reason = 0;
    for (int i = 0; i < resultCount; ++i) {
        const int offset = pos + 4 + i * 24;
        if (offset + 24 > body.size())
            break;
        if (readLe16(body, offset) == kResultAcceptance)
            accepted = true;
        else if (reason == 0)
            reason = readLe16(body, offset + 2);
    }
    if (!accepted) {
        if (error)
            *error = QStringLiteral("the peer rejected the DRSUAPI interface (reason %1)")
                         .arg(reason);
        return false;
    }
    m_interfaceBound = true;
    if (!m_credentialsSet)
        return true;

    // The bind_ack carried the CHALLENGE: answer it with an NTLMv2 response in
    // an AUTH3 PDU. A raw-NTLMSSP peer sends no reply to that, so the next call
    // is where a wrong password shows up (as an access-denied fault).
    Ntlm::Challenge challenge;
    if (token.isEmpty() || !Ntlm::parseChallenge(Ntlm::embeddedToken(token), &challenge)) {
        if (error)
            *error = QStringLiteral("the peer did not challenge the NTLMSSP bind");
        return false;
    }
    const QByteArray ntHash = Ntlm::ntowfV1(m_password);
    QByteArray ntResponse;
    QByteArray proof;
    if (!Ntlm::ntlmv2Response(ntHash, m_user, m_domain, challenge.serverChallenge,
                              challenge.targetInfo, &ntResponse, &proof)) {
        if (error)
            *error = QStringLiteral("could not build the NTLMv2 response");
        return false;
    }
    const QByteArray authenticate =
        Ntlm::authenticateToken(m_domain, m_user, negotiationFlags(), ntResponse);
    QByteArray auth3;
    appendHeader(auth3, PduAuth3, ++m_callId);
    putLe32(auth3, 0); // alloc_hint
    putLe16(auth3, 0); // p_cont_id
    auth3.append(char(0)); // cancel_count
    auth3.append(char(0)); // reserved
    appendAuthVerifier(auth3, AuthTypeNtlm, m_authLevel, 0, 0, authenticate);
    if (!writePdu(auth3, error))
        return false;

    if (!Ntlm::sessionKeys(ntHash, m_user, m_domain, proof, &m_keys, negotiationFlags())) {
        if (error)
            *error = QStringLiteral("could not derive the NTLM session keys");
        return false;
    }
    m_sendSealer.reset(m_keys.clientSealingKey);
    m_recvSealer.reset(m_keys.serverSealingKey);
    m_sendSeq = 0;
    m_recvSeq = 0;
    m_authenticated = true;
    return true;
}

bool DrsClient::callInternal(quint16 opnum, const QString &name, const QByteArray &stub,
                             QByteArray *replyStub, QString *error)
{
    if (!m_interfaceBound) {
        if (error)
            *error = QStringLiteral("the interface is not bound");
        return false;
    }
    const quint32 callId = ++m_callId;
    QByteArray pdu;
    if (m_authenticated) {
        // A signed call pads the stub, signs the plaintext PDU, and only then
        // seals it; the receiver unseals and verifies against that same form.
        const int padLength = (4 - (stub.size() % 4)) % 4;
        QByteArray padded = stub;
        padded.append(QByteArray(padLength, '\0'));
        appendHeader(pdu, PduRequest, callId);
        putLe32(pdu, quint32(stub.size())); // alloc_hint: the unpadded size
        putLe16(pdu, 0);                    // context id
        putLe16(pdu, opnum);
        const int stubStart = pdu.size();
        pdu.append(padded);
        pdu.append(char(AuthTypeNtlm));
        pdu.append(char(m_authLevel));
        pdu.append(char(padLength));
        pdu.append(char(0));
        putLe32(pdu, 0); // auth context id: none was negotiated
        // The signature covers the PDU as the peer will verify it, so both
        // header length words are stamped before signing: the fragment length
        // counts the token that is appended next.
        const quint16 signedLength = quint16(pdu.size() + kAuthTokenSize);
        pdu[8] = char(signedLength & 0xff);
        pdu[9] = char((signedLength >> 8) & 0xff);
        pdu[10] = char(kAuthTokenSize & 0xff);
        pdu[11] = char((kAuthTokenSize >> 8) & 0xff);
        const QByteArray signatureMac = Ntlm::mac(m_keys.clientSigningKey, m_sendSeq, pdu);
        QByteArray signature;
        putLe32(signature, 1);
        signature.append(signatureMac);
        putLe32(signature, m_sendSeq);
        pdu.append(signature);
        patchFragmentLength(pdu);
        if (m_authLevel >= 6)
            pdu.replace(stubStart, padded.size(), m_sendSealer.apply(padded));
        ++m_sendSeq;
    } else {
        pdu = DrsWire::requestPdu(callId, opnum, stub);
    }
    if (!writePdu(pdu, error))
        return false;
    quint8 type = 0;
    quint32 faultStatus = 0;
    if (!readMessage(callId, &type, replyStub, nullptr, &faultStatus, error))
        return false;
    if (type == PduFault) {
        if (error)
            *error = QStringLiteral("%1 was faulted by the peer (NCA status 0x%2)")
                         .arg(name)
                         .arg(faultStatus, 8, 16, QLatin1Char('0'));
        return false;
    }
    if (type != PduResponse) {
        if (error)
            *error = QStringLiteral("%1 got PDU type %2").arg(name).arg(type);
        return false;
    }
    emit callCompleted(name);
    return true;
}

bool DrsClient::updateRefs(const QString &ncDn, const QUuid &destDsa,
                           const QString &destDsaName, quint32 options, QString *error)
{
    QByteArray reply;
    if (!callInternal(4, QStringLiteral("DsReplicaUpdateRefs"),
                      DrsWire::updateRefsRequest(m_handle, ncDn, destDsa, destDsaName, options),
                      &reply, error))
        return false;
    if (reply.size() < 4) {
        if (error)
            *error = QStringLiteral("DsReplicaUpdateRefs reply could not be parsed");
        return false;
    }
    const quint32 werr = readLe32(reply, 0);
    if (werr != kWerrOk) {
        if (error)
            *error = QStringLiteral("DsReplicaUpdateRefs refused: 0x%1")
                         .arg(werr, 8, 16, QLatin1Char('0'));
        return false;
    }
    return true;
}

bool DrsClient::addEntry(const DrsWire::AddEntryObject &object, quint32 *werr,
                         QString *error, QList<QUuid> *created)
{
    QByteArray reply;
    if (!callInternal(17, QStringLiteral("DsAddEntry"),
                      DrsWire::addEntryRequest(m_handle, object), &reply, error))
        return false;
    quint32 status = 0;
    if (!DrsWire::parseAddEntryReply(reply, &status, created)) {
        if (error)
            *error = QStringLiteral("DsAddEntry reply could not be parsed");
        return false;
    }

    if (werr)
        *werr = status;
    return true;
}

bool DrsClient::call(quint16 opnum, const QByteArray &stub, QByteArray *replyStub,
                     QString *error)
{
    return callInternal(opnum, QStringLiteral("opnum %1").arg(opnum), stub, replyStub, error);
}

bool DrsClient::dsBind(QString *error)
{
    QByteArray reply;
    if (!callInternal(0, QStringLiteral("DsBind"), DrsWire::dsBindRequest(), &reply, error))
        return false;
    quint32 werr = 0;
    if (!DrsWire::parseDsBindReply(reply, &m_handle, &werr)) {
        if (error)
            *error = QStringLiteral("DsBind reply could not be parsed");
        return false;
    }
    if (werr != kWerrOk) {
        if (error)
            *error = QStringLiteral("DsBind refused (Win32 error %1)").arg(werr);
        return false;
    }
    return true;
}

bool DrsClient::dsUnbind(QString *error)
{
    QByteArray stub = m_handle;
    QByteArray reply;
    if (!callInternal(1, QStringLiteral("DsUnbind"), stub, &reply, error))
        return false;
    if (reply.size() >= DrsWire::kHandleSize + 4) {
        const quint32 werr = readLe32(reply, DrsWire::kHandleSize);
        if (werr != kWerrOk) {
            if (error)
                *error = QStringLiteral("DsUnbind refused (Win32 error %1)").arg(werr);
            return false;
        }
    }
    m_handle.clear();
    return true;
}

bool DrsClient::getNCChanges(const QString &ncDn, quint64 fromUsn,
                             QList<DirectoryObject> *objects, quint64 *usnHigh,
                             bool *moreData, QString *error, QSet<quint32> *unnamedAttids,
                             QList<DrsWire::LinkValue> *links)
{
    if (m_handle.isEmpty()) {
        if (error)
            *error = QStringLiteral("DsBind has not been called");
        return false;
    }
    QByteArray reply;
    if (!callInternal(3, QStringLiteral("DsGetNCChanges"),
                      DrsWire::getNCChangesRequest(m_handle, ncDn, fromUsn, 1000), &reply,
                      error))
        return false;
    quint32 werr = 0;
    // The reply's secret attributes are sealed with the RPC session key, which
    // is the one NTLMSSP exported, not the base key the signatures come from.
    const QByteArray sessionKey =
        Ntlm::exportedSessionKey(m_keys.sessionBaseKey, negotiationFlags());
    if (!DrsWire::parseGetNCChangesReply(reply, objects, usnHigh, moreData, &werr,
                                         unnamedAttids, links, sessionKey)) {
        if (error)
            *error = QStringLiteral("GetNCChanges reply could not be parsed");
        return false;
    }
    if (werr != kWerrOk) {
        if (error)
            *error = QStringLiteral("GetNCChanges refused (DRS error %1)").arg(werr);
        return false;
    }
    return true;
}
