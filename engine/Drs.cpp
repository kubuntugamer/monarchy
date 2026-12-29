// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Drs.h"

#include <QCryptographicHash>
#include <QDateTime>

#include <algorithm>

#include "Ndr.h"
#include "ObjectGuid.h"

namespace {

constexpr quint32 kWerrOk = 0x00000000u;
constexpr quint32 kWerrInvalidHandle = 0x000006f7u; // ERROR_INVALID_HANDLE
constexpr quint32 kWerrNotSupported = 0x00000057u; // ERROR_INVALID_PARAMETER
// The DRS-specific errors this server returns for the topology calls
// (MS-DRSR 5 / WinError.h): a parameter the method rejects, a naming context
// it does not hold, and a delete that matches no source.
constexpr quint32 kWerrDrsInvalidParameter = 0x000020F5u;
constexpr quint32 kWerrDrsBadNc = 0x000020F8u;
constexpr quint32 kWerrDrsNoReplica = 0x00002104u;
// DRS_OPTIONS bits (MS-DRSR 5.41). DsReplicaDel accepts exactly these, and
// 0x8000 in this method means DRS_NO_SOURCE: expunge the whole NC replica.
constexpr quint32 kDrsNoSourceOption = 0x00008000u;
constexpr quint32 kReplicaDelOptions = 0x0000D191u;
// drsuapi_DrsUpdate (reference/specs/samba-drsuapi.idl, annotated "see
// DRS_MSG_REPMOD_V1"): the bits DsReplicaMod's modify_fields carries. These are
// the constants that were unverified when this call was first left refused.
constexpr quint32 kDrsUpdateFlags = 0x00000001u;
constexpr quint32 kDrsUpdateAddress = 0x00000002u;
constexpr quint32 kDrsUpdateSchedule = 0x00000004u;
constexpr quint32 kDrsUpdateAll = kDrsUpdateFlags | kDrsUpdateAddress | kDrsUpdateSchedule;
constexpr quint32 kExtRetNone = 0x00000000u;
constexpr quint32 kExtRetSuccess = 0x00000001u;
constexpr quint32 kExopReplObj = 0x00000006u; // EXOP_REPL_OBJ
// PrefixTableSrc.PrefixCount: 42 entries, the prefix map prefixEntries() serves
// (41 OID prefixes plus the trailing schemaInfo blob).
constexpr quint32 kPrefixEntryCount = 0x0000002Au;
// cMaxObjects when a partner asks for no limit: the cycle is cut here instead.
constexpr quint32 kDefaultBatchCap = 1000u;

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
    putLe32(out, quint32((value >> 32) & 0xffffffffu));
}

// An NDR GUID: the three integer fields little-endian, then Data4 as-is.
QByteArray guidBytes(const QUuid &guid)
{
    QByteArray out;
    putLe32(out, guid.data1);
    out.append(char(guid.data2 & 0xffu));
    out.append(char((guid.data2 >> 8) & 0xffu));
    out.append(char(guid.data3 & 0xffu));
    out.append(char((guid.data3 >> 8) & 0xffu));
    for (int i = 0; i < 8; ++i)
        out.append(char(guid.data4[i]));
    return out;
}

// A DRS_HANDLE is a policy_handle: 20 bytes flat on the wire (MS-LSAD's
// handle layout, what the reference IDL typedefs and what clients unpack as a
// 20-byte struct). The first 16 are this server's UUID key; the last 4 pad.
constexpr int kDrsHandleSize = 20;

QUuid guidFromBytes(const QByteArray &data)
{
    if (data.size() < 16)
        return QUuid();
    QUuid guid;
    guid.data1 = quint32(quint8(data[0])) | (quint32(quint8(data[1])) << 8)
        | (quint32(quint8(data[2])) << 16) | (quint32(quint8(data[3])) << 24);
    guid.data2 = quint16(quint8(data[4]) | (quint8(data[5]) << 8));
    guid.data3 = quint16(quint8(data[6]) | (quint8(data[7]) << 8));
    for (int i = 0; i < 8; ++i)
        guid.data4[i] = quint8(data[8 + i]);
    return guid;
}

// Stable per-DC identity, derived so it survives restarts without a write.

// A reply stub carrying just a status.
QByteArray stubReply(quint32 status)
{
    QByteArray out;
    putLe32(out, status);
    return out;
}

// The GUID an object wears on the wire: the stored objectGUID when the
// directory has one, otherwise the derived form. The DSNAME, the objectGuid
// attribute and the EXOP_REPL_OBJ target must all agree on it.
QUuid objectWireGuid(const DirectoryObject &object)
{
    const QUuid stored(object.attributes.value(QStringLiteral("objectGUID")));
    return stored.isNull() ? objectGuidFor(object.id) : stored;
}

// The whole OID in DER (ITU-T X.690), every arc encoded, as Samba's
// ber_write_OID_String writes it. A prefix-table entry keeps all of its arcs;
// the ATTID low word is one further sub-identifier appended to the prefix
// (MS-DRSR 5.12.2, dsdb_schema_pfm_oid_from_attid). Dropping the last arc here
// made id 0x09 decode as 1.2.840.113556.1 instead of 1.2.840.113556.1.4, so a
// Samba DRS client could not map sAMAccountName (0x000900DD).
QByteArray berOid(const QString &oidText)
{
    QList<quint64> arcs;
    const QStringList parts = oidText.split(QLatin1Char('.'));
    for (const QString &part : parts) {
        bool ok = false;
        const quint64 arc = part.toULongLong(&ok);
        if (!ok)
            return QByteArray();
        arcs.append(arc);
    }
    if (arcs.count() < 2)
        return QByteArray();

    QByteArray out;
    out.append(char(arcs[0] * 40 + arcs[1]));
    // Every sub-identifier after the root pair, the last one included.
    for (int i = 2; i < arcs.count(); ++i) {
        quint64 value = arcs[i];
        QByteArray encoded;
        while (value > 0) {
            encoded.prepend(char(value & 0x7f));
            value >>= 7;
        }
        if (encoded.isEmpty())
            encoded.append('\0');
        for (int k = 0; k < encoded.size(); ++k) {
            char octet = encoded[k];
            if (k != encoded.size() - 1)
                octet |= char(0x80);
            out.append(octet);
        }
    }
    return out;
}

// Canonical attids for the served schema prefix (MS-DRSR 5.12.2 with the
// Windows prefix table indexes): attid = (ndx << 16) | lastSubId.
constexpr quint32 kAttidObjectClass = 0x00000000u;        // 2.5.4.0
constexpr quint32 kAttidCn = 0x00000003u;                 // 2.5.4.3
constexpr quint32 kAttidDescription = 0x0000000Du;        // 2.5.4.13
constexpr quint32 kAttidMember = 0x0000001Fu;             // 2.5.4.31
constexpr quint32 kAttidDistinguishedName = 0x00000031u;  // 2.5.4.49
constexpr quint32 kAttidInstanceType = 0x00020001u;       // 1.2.840.113556.1.2.1
constexpr quint32 kAttidWhenCreated = 0x00020002u;        // 1.2.840.113556.1.2.2
constexpr quint32 kAttidName = 0x00090001u;               // 1.2.840.113556.1.4.1
constexpr quint32 kAttidObjectGuid = 0x00090002u;         // 1.2.840.113556.1.4.2
constexpr quint32 kAttidUserAccountControl = 0x00090008u; // 1.2.840.113556.1.4.8
constexpr quint32 kAttidObjectSid = 0x00090092u;          // 1.2.840.113556.1.4.146
constexpr quint32 kAttidSamAccountName = 0x000900DDu;     // 1.2.840.113556.1.4.221
constexpr quint32 kAttidUserPrincipalName = 0x00090290u;  // 1.2.840.113556.1.4.656
// 1.2.840.113556.1.2.48. Serving the flag under 1.2.840.113556.1.4.3 told a
// partner the value belonged to replPropertyMetaData, which is not what it
// read back as, and the partner's tombstone was not a tombstone.
constexpr quint32 kAttidIsDeleted = 0x00020030u;
constexpr quint32 kAttidReply = kAttidSamAccountName;     // placeholder, unused


// NDR deferral, modelled explicitly: a node marshals its spine where the
// node sits, then every referent body follows in pointer order, depth-first,
// recursively. That is the layout the peer's two-pass fromString /
// fromStringReferents walk parses; scalars align to 4, USN (LONGLONG) to 8,
// and pointer referent bodies open on a 4 boundary (MS-RPCE 14.2).
struct Node {
    struct Piece {
        int align = 4; // 4, 8 for USN, or 0 for raw payload bytes.
        QByteArray bytes;
    };
    QVector<Piece> spine;
    QVector<Node> children;
};

Node::Piece u32Piece(quint32 value)
{
    Node::Piece piece;
    putLe32(piece.bytes, value);
    return piece;
}

Node::Piece u64Piece(quint64 value)
{
    Node::Piece piece;
    putLe64(piece.bytes, value);
    piece.align = 8;
    return piece;
}

Node::Piece guidPiece(const QUuid guid)
{
    Node::Piece piece;
    piece.bytes = guidBytes(guid);
    return piece;
}

// Value buffers, SID slots, character arrays: no padding inside, the next
// aligned piece pads for itself.
Node::Piece rawPiece(QByteArray bytes)
{
    Node::Piece piece;
    piece.bytes = bytes;
    piece.align = 0;
    return piece;
}

void padTo(QByteArray &out, int offset, int boundary)
{
    while (offset % boundary != 0) {
        out.append('\0');
        ++offset;
    }
}

int flatten(const Node &node, QByteArray &out, int offset)
{
    for (const Node::Piece &piece : node.spine) {
        if (piece.align > 0) {
            padTo(out, offset, piece.align);
            offset = out.size();
        }
        out.append(piece.bytes);
        offset += piece.bytes.size();
    }
    for (const Node &child : node.children) {
        padTo(out, offset, 4); // pointer referent bodies align to 4
        offset = flatten(child, out, out.size());
    }
    return offset;
}

// Referent ids only have to be unique and non-zero.
struct Referents {
    quint32 next = 0x00020000u;
    quint32 take() { return next++; }
};

// One directory attribute on the wire: the canonical ATTID and its values.
struct AttrValue {
    quint32 attid = 0;
    QList<QByteArray> values;
};

// DSNAME (MS-DRSR 5.50) wire form: structLen, SidLen, GUID, the fixed 28-byte
// SID slot, NameLen (characters WITHOUT the terminator), then the string
// array (max_count then the UTF-16 characters WITH the terminator; peers
// slice StringName[:-1]).
Node dsNameNode(const QString &dn, const QUuid &guid, const QString &sidText)
{
    Node node;
    QByteArray sidBytes = sidText.isEmpty() ? QByteArray() : Ndr::sidFromString(sidText);
    const quint32 sidLen = quint32(sidBytes.size());
    while (sidBytes.size() < 28)
        sidBytes.append('\0');
    const QByteArray chars = Ndr::utf16le(dn + QLatin1Char('\0'));

    // The conformant StringName count precedes the struct (MS-RPCE 14.3.7.2).
    QByteArray countBytes;
    putLe32(countBytes, quint32(chars.size() / 2));
    node.spine.append(Node::Piece{4, countBytes});
    QByteArray structLenBytes;
    putLe32(structLenBytes, 4 + 4 + 16 + 28 + 4 + 4 + quint32(chars.size()));
    node.spine.append(Node::Piece{4, structLenBytes});
    QByteArray sidLenBytes;
    putLe32(sidLenBytes, sidLen);
    node.spine.append(Node::Piece{4, sidLenBytes});
    node.spine.append(guidPiece(guid));
    node.spine.append(rawPiece(sidBytes));
    QByteArray nameLenBytes;
    putLe32(nameLenBytes, quint32(dn.size()));
    node.spine.append(Node::Piece{4, nameLenBytes});
    node.spine.append(rawPiece(chars));
    return node;
}

QByteArray dsNameBytes(const QString &dn, const QUuid &guid, const QString &sidText)
{
    QByteArray out;
    flatten(dsNameNode(dn, guid, sidText), out, 0);
    return out;
}

// The DSNAME shape an attribute *value* carries, which is not the deferred
// shape above: its own total byte length first, then SidLen, the GUID, the
// 28-byte SID slot, NameLen and the characters with their terminator, and no
// character count. Measured on a pulled user's objectCategory — 158 bytes
// opening `9e000000 00000000` — where the deferred shape is what the chain's
// pNC uses.
QByteArray attributeDsNameBytes(const QString &dn, const QUuid &guid,
                                const QString &sidText = QString())
{
    const QByteArray chars = Ndr::utf16le(dn + QLatin1Char('\0'));
    QByteArray sidBytes = sidText.isEmpty() ? QByteArray() : Ndr::sidFromString(sidText);
    // The SID slot is fixed at 28 bytes (dom_sid28: at most five sub-authorities).
    // A member's SID has to ride in it: without the SID component Samba stores
    // the link as "<GUID=...>;DN" and dbcheck reports a missing DN SID component
    // for member (Box B 8174271611).
    if (sidBytes.size() > 28)
        sidBytes.clear();
    const quint32 sidLen = quint32(sidBytes.size());
    while (sidBytes.size() < 28)
        sidBytes.append('\0');
    QByteArray out;
    putLe32(out, quint32(4 + 4 + 16 + 28 + 4 + chars.size()));
    putLe32(out, sidLen);
    out.append(guidBytes(guid));
    out.append(sidBytes);
    putLe32(out, quint32(dn.size()));
    out.append(chars);
    return out;
}

// The class chain a partner reads objectClass as (MS-ADTS 3.1.1.3), most
// general first. One word is not what a DC serves, and the class a partner
// types the object by is the most specific entry: a computer that arrives as
// only "user" is a user account to every client that pulls it.
QStringList classChain(const DirectoryObject &object)
{
    const QString type = object.type.toLower();
    const QStringList user{QStringLiteral("top"), QStringLiteral("person"),
                           QStringLiteral("organizationalPerson"), QStringLiteral("user")};
    switch (object.kind) {
    case ObjectKind::User:
        return user;
    case ObjectKind::Computer:
        return user + QStringList{QStringLiteral("computer")};
    case ObjectKind::Group:
        return {QStringLiteral("top"), QStringLiteral("group")};
    case ObjectKind::Ou:
        return {QStringLiteral("top"), QStringLiteral("organizationalUnit")};
    case ObjectKind::Container:
        return {QStringLiteral("top"), QStringLiteral("container")};
    case ObjectKind::Domain:
        return {QStringLiteral("top"), QStringLiteral("domain"), QStringLiteral("domainDNS")};
    case ObjectKind::Unknown:
        break;
    }
    // An object whose kind was never derived is named by its type word, which
    // is how this side has always served it.
    if (type == QLatin1String("user"))
        return user;
    if (type == QLatin1String("computer"))
        return user + QStringList{QStringLiteral("computer")};
    if (type == QLatin1String("security group") || type == QLatin1String("group")
        || type == QLatin1String("distribution group"))
        return {QStringLiteral("top"), QStringLiteral("group")};
    if (type == QLatin1String("organizational unit") || type == QLatin1String("ou"))
        return {QStringLiteral("top"), QStringLiteral("organizationalUnit")};
    if (type == QLatin1String("container"))
        return {QStringLiteral("top"), QStringLiteral("container")};
    if (type == QLatin1String("domain"))
        return {QStringLiteral("top"), QStringLiteral("domain"), QStringLiteral("domainDNS")};
    if (type.isEmpty())
        return QStringList();
    return {type};
}

// The store's text for one attribute, back into the bytes its syntax gives it:
// the reverse of the reader's valueText(), and the reason a pulled user can be
// served as the user it was. A syntax with no form here is not guessed at — the
// attribute is left out rather than sent as a string a partner would misread.
QList<QByteArray> encodeAttributeValues(quint32 attid, const QString &text)
{
    QList<QByteArray> out;
    if (attid == kAttidObjectGuid) {
        const QUuid guid(text);
        if (!guid.isNull())
            out.append(guidBytes(guid));
        return out;
    }
    if (attid == kAttidObjectSid) {
        if (!text.isEmpty())
            out.append(Ndr::sidFromString(text));
        return out;
    }

    const quint8 syntax = Drs::attributeSyntaxForId(attid);
    if (syntax == 0)
        return out;
    // nTSecurityDescriptor is one self-relative security descriptor kept as
    // its raw bytes in a UTF-16 string. It is one binary value, not a list:
    // splitting it on ';' would cut it at any 0x003B code unit (Box B
    // 8134865899 noted the risk), so it bypasses the split and travels whole.
    if (syntax == 66) {
        if (!text.isEmpty())
            out.append(Ndr::utf16le(text));
        return out;
    }
    // A single-valued attribute can hold ';' inside its one value: gPLink is
    // "[LDAP://CN=...;0]" and gPOptions is the word beside it. Splitting them
    // sent two values and Samba refused the NC root ("SINGLE-VALUE attribute
    // gPLink ... specified more than once", Box B 8173966161), so both travel
    // whole.
    const bool wholeValue = attid == Drs::attributeIdForName(QStringLiteral("gPLink"))
                            || attid == Drs::attributeIdForName(QStringLiteral("gPOptions"));
    // The store keeps multi-valued attributes ';'-joined, the same convention
    // the reader writes and objectClass already uses.
    const QStringList parts = wholeValue ? QStringList{text}
                                         : text.split(QLatin1Char(';'));
    for (const QString &part : parts) {
        if (part.isEmpty())
            continue;
        switch (syntax) {
        case 1: // BOOLEAN: four bytes little-endian, 1 or 0. Samba's
               // dsdb_syntax_BOOL_drsuapi_to_ldb refuses any blob whose length
               // is not 4 (WERR_FOOBAR = WERR_GEN_FAILURE), and its writer
               // sends SIVAL 0x00000001 / 0x00000000 (schema_syntax.c). A
               // one-byte 01 failed the kadmin conversion on box B (8111815201).
        {
            QByteArray bytes;
            putLe32(bytes, part.compare(QLatin1String("TRUE"), Qt::CaseInsensitive) == 0
                               ? 1u
                               : 0u);
            out.append(bytes);
            break;
        }
        case 2:  // INTEGER
        case 10: // ENUMERATED
        {
            bool ok = false;
            const quint32 value = part.toUInt(&ok);
            if (!ok)
                return {};
            QByteArray bytes;
            putLe32(bytes, value);
            out.append(bytes);
            break;
        }
        case 65: // LARGE_INTEGER
        {
            bool ok = false;
            quint64 value = part.toULongLong(&ok);
            if (!ok)
                return {};
            // pwdLastSet is held in Unix seconds here and travels as 100-ns
            // intervals since 1601; sending the stored number raw served the
            // seconds count as ticks, which a partner reads as 1601-01-01.
            if (attid == Drs::attributeIdForName(QStringLiteral("pwdLastSet"))
                && value > 0)
                value = value * 10000000ull + 11644473600ull * 10000000ull;
            QByteArray bytes;
            putLe64(bytes, value);
            out.append(bytes);
            break;
        }
        case 24: // time: seconds since 1601, not 100-ns ticks (measured)
        {
            const QDateTime time = QDateTime::fromString(part, Qt::ISODate);
            if (!time.isValid())
                return {};
            QByteArray bytes;
            putLe64(bytes, quint64(time.toSecsSinceEpoch() + 11644473600LL));
            out.append(bytes);
            break;
        }
        case 4: // octet string kept as hex
        {
            const QByteArray bytes = QByteArray::fromHex(part.toLatin1());
            if (bytes.isEmpty())
                continue;
            out.append(bytes);
            break;
        }
        case 6: // OID string: the four-byte ATTID, not the dotted text
        {
            const quint32 attid = Drs::attidFromOid(part.trimmed());
            if (attid == 0)
                return {};
            QByteArray bytes;
            putLe32(bytes, attid);
            out.append(bytes);
            break;
        }
        case 127: // DN syntax: 2.5.5.1 is a DS-DN, 2.5.5.7 a DN-Binary blob
        {
            // A DN value (attributeSyntax 2.5.5.1) is stored as its text and
            // travels as a drsuapi_DsReplicaObjectIdentifier3. A DN-Binary
            // value (2.5.5.7: wellKnownObjects, otherWellKnownObjects, ...) is
            // not a DN: the pull keeps its wire blob as hex, because the blob
            // holds 0x003B code units and lone surrogates, and it goes back
            // byte for byte with no ';' split and no DN re-encoding (Box B
            // 8137826009). Hex holds no ';', so a joined list still splits.
            const QString blob = part.trimmed();
            bool isHex = !blob.isEmpty() && (blob.size() % 2) == 0;
            if (isHex) {
                for (const QChar c : blob) {
                    if (!((c >= QLatin1Char('0') && c <= QLatin1Char('9'))
                          || (c >= QLatin1Char('a') && c <= QLatin1Char('f'))
                          || (c >= QLatin1Char('A') && c <= QLatin1Char('F')))) {
                        isHex = false;
                        break;
                    }
                }
            }
            if (isHex)
                out.append(QByteArray::fromHex(blob.toLatin1()));
            else
                out.append(attributeDsNameBytes(part, objectGuidFor(part)));
            break;
        }
        default:
            out.append(Ndr::utf16le(part));
            break;
        }
    }
    return out;
}

// Built here, next to the encoders it uses, but declared in namespace Drs: a
// client that publishes this DSA's own objects needs the same attribute bytes a
// pull would carry for them.
QList<QPair<quint32, QList<QByteArray>>> addEntryAttributesBytes(const DirectoryObject &object)
{
    QList<QPair<quint32, QList<QByteArray>>> attrs;

    // objectClass travels as class id words, most specific first, which is the
    // reverse of the order the store keeps the chain in.
    QList<QByteArray> classes;
    const QStringList chain = object.attributes.value(QStringLiteral("objectClass"))
                                  .split(QLatin1Char(';'), Qt::SkipEmptyParts);
    for (auto it = chain.crbegin(); it != chain.crend(); ++it) {
        const quint32 classId = Drs::classIdForClass(it->trimmed());
        if (classId == 0)
            continue;
        QByteArray value;
        putLe32(value, classId);
        classes.append(value);
    }
    if (!classes.isEmpty())
        attrs.append(qMakePair(kAttidObjectClass, classes));

    // invocationId is a GUID carried as sixteen octets, and the store holds it
    // as a UUID string, so the octet-string path (hex) would misread it.
    const QByteArray invocation =
        guidBytes(QUuid(object.attributes.value(QStringLiteral("invocationId"))));
    const QUuid invocationGuid(
        QUuid::fromRfc4122(invocation)); // null when the store carries none
    if (!invocationGuid.isNull())
        attrs.append(qMakePair(Drs::attributeIdForName(QStringLiteral("invocationId")),
                               QList<QByteArray>{invocation}));

    // Everything else: the text the store keeps, encoded the way its syntax
    // says. Attributes with no syntax here, and the ones this store derives
    // rather than holds (name, distinguishedName, objectGUID, whenChanged),
    // stay out.
    static const QStringList kCarried = {QStringLiteral("cn"), QStringLiteral("dNSHostName"),
                                         QStringLiteral("options"),
                                         QStringLiteral("hasMasterNCs")};
    // A DSA an outside DC has to know about states which naming contexts it
    // masters in msDS-hasMasterNCs, and the KCC reads that name, not the older
    // hasMasterNCs, before it will build a connection: Samba 4.24.7's own NTDS
    // Settings carries both, with msDS-HasDomainNCs and a behaviour version
    // beside them, and a DSA published with only hasMasterNCs is one no partner
    // ever schedules a pull from. The value is the same list; a store that
    // holds the newer spelling keeps it, and one written before this uses the
    // older. The domain NC is the suffix of the NTDS Settings DN below the
    // configuration NC, which is where this object sits by construction.
    QString masterNcs = object.attributes.value(QStringLiteral("msDS-hasMasterNCs"));
    if (masterNcs.isEmpty())
        masterNcs = object.attributes.value(QStringLiteral("hasMasterNCs"));
    QString domainNc = object.attributes.value(QStringLiteral("msDS-HasDomainNCs"));
    if (domainNc.isEmpty()) {
        const QString marker = QStringLiteral("CN=Configuration,");
        const int at = object.id.indexOf(marker, 0, Qt::CaseInsensitive);
        if (at > 0)
            domainNc = object.id.mid(at + marker.size());
    }
    for (const QString &name : kCarried) {
        const QString text = object.attributes.value(name);
        if (text.isEmpty())
            continue;
        const quint32 attid = Drs::attributeIdForName(name);
        if (attid == 0)
            continue;
        QList<QByteArray> values;
        for (const QString &part : text.split(QLatin1Char(';'), Qt::SkipEmptyParts)) {
            const QList<QByteArray> encoded = encodeAttributeValues(attid, part.trimmed());
            for (const QByteArray &value : encoded)
                values.append(value);
        }
        if (!values.isEmpty())
            attrs.append(qMakePair(attid, values));
    }
    for (const QPair<QString, QString> &extra :
         {qMakePair(QStringLiteral("msDS-hasMasterNCs"), masterNcs),
          qMakePair(QStringLiteral("msDS-HasDomainNCs"), domainNc)}) {
        if (extra.second.isEmpty())
            continue;
        const quint32 attid = Drs::attributeIdForName(extra.first);
        if (attid == 0)
            continue;
        QList<QByteArray> values;
        for (const QString &part : extra.second.split(QLatin1Char(';'))) {
            const QString nc = part.trimmed();
            if (nc.isEmpty())
                continue;
            for (const QByteArray &value : encodeAttributeValues(attid, nc))
                values.append(value);
        }
        if (!values.isEmpty())
            attrs.append(qMakePair(attid, values));
    }
    return attrs;
}

// Attribute values served for one object, aligned to the canonical attids.
// Password material (unicodePwd, supplementalCredentials) is deliberately not
// served: this DC offers replication-level conformance, not secret export.
QList<AttrValue> attrValues(const DirectoryObject &object, const QUuid &guid,
                            const QList<DirectoryObject> &all)
{
    QList<AttrValue> attrs;
    QSet<quint32> emitted;
    const QString sidText = object.attributes.value(QStringLiteral("objectSid"));
    const auto add = [&attrs, &emitted](quint32 attid, QList<QByteArray> values) {
        QList<QByteArray> present;
        for (const QByteArray &value : values) {
            if (!value.isEmpty())
                present.append(value);
        }
        if (!present.isEmpty()) {
            attrs.append(AttrValue{attid, present});
            emitted.insert(attid);
        }
    };

    const QString sam = object.attributes.value(QStringLiteral("sAMAccountName"));
    add(kAttidSamAccountName, {Ndr::utf16le(sam)});
    add(kAttidObjectSid, {Ndr::sidFromString(sidText)});
    const int slash = object.id.indexOf(QLatin1Char('='));
    add(kAttidName, {Ndr::utf16le(object.id.mid(slash + 1,
                                                 object.id.indexOf(QLatin1Char(','), slash) - slash - 1))});
    // distinguishedName is a DN-syntax value: a drsuapi_DsReplicaObjectIdentifier3
    // (total length, SidLen, GUID, 28-byte SID slot, character count, UTF-16
    // with terminator), never a bare UTF-16 string. Samba's DN reader pulls
    // that struct and read the DN's first characters as __ndr_size_dn when it
    // got a bare string (Box B 8111360917: Pull bytes 13107430,
    // WERR_INSUFFICIENT_BUFFER). A stock DC leaves the GUID and SID zero for
    // this attribute (extended_dn_store ignores distinguishedName values).
    add(kAttidDistinguishedName, {attributeDsNameBytes(object.id, QUuid())});
    if (!object.attributes.value(QStringLiteral("description")).isEmpty())
        add(kAttidDescription,
            {Ndr::utf16le(object.attributes.value(QStringLiteral("description")))});
    const QString upn = object.attributes.value(QStringLiteral("userPrincipalName"));
    if (!upn.isEmpty())
        add(kAttidUserPrincipalName, {Ndr::utf16le(upn)});
    bool uacOk = false;
    const quint32 uac =
        object.attributes.value(QStringLiteral("userAccountControl")).toUInt(&uacOk);
    if (uacOk) {
        QByteArray uacValue; // ATTRTYP 0x00090008: 4-byte little-endian integer
        putLe32(uacValue, uac);
        add(kAttidUserAccountControl, {uacValue});
    }
    if (!object.members.isEmpty()) {
        QList<QByteArray> members;
        for (const QString &memberDn : object.members) {
            QUuid memberGuid = objectGuidFor(memberDn);
            QString memberSid;
            for (const DirectoryObject &candidate : all) {
                if (candidate.id.compare(memberDn, Qt::CaseInsensitive) == 0) {
                    memberGuid = objectWireGuid(candidate);
                    memberSid = candidate.attributes.value(QStringLiteral("objectSid"));
                    break;
                }
            }
            members.append(attributeDsNameBytes(memberDn, memberGuid, memberSid));
        }
        add(kAttidMember, members);
    }
    // A tombstone is told apart by isDeleted alone: the store has already
    // stripped everything else a normal object serves.
    if (object.attributes.value(QStringLiteral("isDeleted"))
            .compare(QLatin1String("TRUE"), Qt::CaseInsensitive) == 0)
        add(kAttidIsDeleted, {QByteArray::fromHex("01000000")}); // BOOLEAN: four bytes
    // whenChanged and objectGUID are deliberately not attributes here: a
    // stock DC does not send them (they are not in replPropertyMetaData), and
    // Samba's replmd_replicated_apply_add adds both to the converted message
    // itself — whenChanged from the meta data time, objectGUID from the pName
    // GUID — so a second value fails the single-valued check with
    // "specified more than once" (Box B 8134275543). whenChanged travels in
    // pMetaDataExt and objectGUID in the DSNAME.
    // objectClass is the one replicated attribute whose values are not strings:
    // each is a drsuapi_DsObjectClassId, four bytes little-endian. A stock DC
    // writes the chain most specific first, so a user arrives as user,
    // organizationalPerson, person, top — this store keeps it the other way
    // round, and the wire gets the reverse.
    QList<QByteArray> objectClasses;
    const QStringList chain = classChain(object);
    for (auto it = chain.crbegin(); it != chain.crend(); ++it) {
        const quint32 classId = Drs::classIdForClass(*it);
        if (classId == 0)
            continue; // a class word the measured table does not carry
        QByteArray value;
        putLe32(value, classId);
        objectClasses.append(value);
    }
    add(kAttidObjectClass, objectClasses);
    add(kAttidCn, {Ndr::utf16le(object.name)});
    // instanceType is the object's own stored value. The fixed 4 served every
    // object, so an NC head arrived without IT_NC_HEAD (0x1) and dbcheck said
    // "wrong instanceType 4 on DC=..., should be 5" (Box B 8174271611).
    // 4 (IT_WRITE) is kept only for a store that has no value for the object.
    {
        bool instanceOk = false;
        const quint32 instanceType =
            object.attributes.value(QStringLiteral("instanceType")).toUInt(&instanceOk);
        QByteArray instanceValue;
        putLe32(instanceValue, instanceOk ? instanceType : 4u);
        add(kAttidInstanceType, {instanceValue});
    }

    // Everything else the store holds, named by the same table the reader names
    // attributes with. Without this a pull from this DC carried fifteen
    // attributes and a pull from a stock DC carried 190 — the store knew a
    // user's mail and its partner never heard it. Attributes named above are
    // written explicitly (their encodings are not the syntax's), store-internal
    // keys and secrets are never replicated, and a name this side cannot reduce
    // to an ATTID is left out rather than sent under a guessed type.
    static const QSet<QString> kNotReplicated = {
        QStringLiteral("objectclass"), QStringLiteral("member"),
        QStringLiteral("memberof"), QStringLiteral("distinguishedname"),
        QStringLiteral("name"), QStringLiteral("cn"),
        QStringLiteral("objectguid"), QStringLiteral("objectsid"),
        QStringLiteral("samaccountname"), QStringLiteral("userprincipalname"),
        QStringLiteral("useraccountcontrol"), QStringLiteral("description"),
        QStringLiteral("isdeleted"), QStringLiteral("whenchanged"),
        QStringLiteral("instancetype"),
        // The destination stamps its own sequence number on apply:
        // replmd_replicated_apply_add adds uSNChanged (and uSNCreated) itself,
        // so a second value fails the single-value check (Box B 8134454033).
        QStringLiteral("usnchanged"), QStringLiteral("usncreated"),
        // Password material and this store's own bookkeeping.
        QStringLiteral("unicodepwd"), QStringLiteral("supplementalcredentials"),
        QStringLiteral("nthash"), QStringLiteral("userpasswordhash"),
        QStringLiteral("userpasswordsalt"), QStringLiteral("passwordscheme"),
        QStringLiteral("userpasswordhistory"),
    };
    for (auto it = object.attributes.cbegin(); it != object.attributes.cend(); ++it) {
        if (it.value().isEmpty()
            || kNotReplicated.contains(it.key().toLower()))
            continue;
        const quint32 attid = Drs::attributeIdForName(it.key());
        if (attid == 0 || emitted.contains(attid))
            continue;
        add(attid, encodeAttributeValues(attid, it.value()));
    }
    return attrs;
}

Node attrBlockNode(const QList<AttrValue> &attrs, Referents &refs)
{
    Node block;
    // pAttr points at a conformant ATTR array: its max_count precedes the
    // array body (the inline attrCount in the ENTINF spine already mirrors
    // it), and each ATTR is the interleaved triple
    // (attrTyp, valCount, pAVal referent) — MS-DRSR 2.4.1 ATTR/ATTRBLOCK.
    block.spine.append(u32Piece(quint32(attrs.count())));
    for (const AttrValue &attr : attrs) {
        block.spine.append(u32Piece(attr.attid)); // ATTR.attrTyp
        block.spine.append(u32Piece(quint32(attr.values.count()))); // valCount
        // A stock DC leaves pAVal null when valCount is zero; a referent with
        // no array behind it would be read as a deferral that never comes.
        block.spine.append(u32Piece(attr.values.isEmpty() ? 0u : refs.take())); // pAVal
    }
    for (const AttrValue &attr : attrs) {
        if (attr.values.isEmpty())
            continue; // nothing was pointed at
        // ATTRVAL_ARRAY defer: max_count, then each (valLen, pVal) spine.
        Node values;
        values.spine.append(u32Piece(quint32(attr.values.count())));
        for (const QByteArray &value : attr.values) {
            values.spine.append(u32Piece(quint32(value.size())));
            values.spine.append(u32Piece(refs.take()));
        }
        for (const QByteArray &value : attr.values) {
            // PBYTE_ARRAY defer per value: max_count then the bytes.
            Node valueLeaf;
            valueLeaf.spine.append(u32Piece(quint32(value.size())));
            valueLeaf.spine.append(rawPiece(value));
            values.children.append(valueLeaf);
        }
        block.children.append(values);
    }
    return block;
}

// The USN a partner sees for an object: the store's uSNChanged when it has a
// real one, otherwise a stable value in the store's own USN space (see
// DrsServer::storeUsn). The reply's pMetaDataExt carries the same number.
quint64 storeUsnOf(const DirectoryObject &object)
{
    bool ok = false;
    const quint64 stored =
        object.attributes.value(QStringLiteral("uSNChanged")).toULongLong(&ok);
    if (ok && stored != 0)
        return stored;
    return 1u + quint64(qHash(object.id)) % 999u;
}

// REPLENTINFLIST.pMetaDataExt: drsuapi_DsReplicaMetaDataCtr behind a unique
// pointer. Samba's client refuses an object whose attribute block is not
// paired with one metadata record per attribute in the same order
// (source4/dsdb/repl/replicated_objects.c dsdb_convert_object_ex: WERR_FOOBAR
// when meta_data_ctr is NULL or its count differs), and refuses an all-zero
// originating GUID with WERR_DS_SRC_GUID_MISMATCH. The wire form measured on a
// Samba 4.24.7 reply (and read back by DrsWire::parseGetNCChangesReply): the
// array's own count, then the struct's count, then one 40-byte record per
// attribute — dwVersion, padding, the NTTIME_1sec stamp, the originating DSA
// GUID and its USN. NTTIME_1sec travels in seconds since 1601:
// ndr_push_NTTIME_1sec divides a NTTIME by 10^7 before pushing a hyper.
Node metaDataNode(quint32 count, const QDateTime &changed, const QUuid &invocation,
                  quint64 usn)
{
    Node meta;
    meta.spine.append(u32Piece(count)); // the conformant array's max count
    Node::Piece ctrCount = u32Piece(count);
    ctrCount.align = 8;
    meta.spine.append(ctrCount);        // drsuapi_DsReplicaMetaDataCtr.count
    const quint64 seconds = changed.isValid()
        ? quint64(changed.toSecsSinceEpoch() + 11644473600LL)
        : 0u;
    QByteArray record;
    putLe32(record, 1u);                            // dwVersion
    putLe32(record, 0u);                            // pad to the 8-aligned stamp
    putLe64(record, seconds);                       // originating_change_time
    record.append(guidBytes(invocation));           // originating_invocation_id
    putLe64(record, usn);                           // originating_usn
    for (quint32 i = 0; i < count; ++i) {
        Node::Piece entry;
        entry.align = 8;
        entry.bytes = record;
        meta.spine.append(entry);
    }
    return meta;
}

// One chain element plus, recursively, the rest of the list. Peer walk order
// of the deferrals: the next element first, then the DSNAME, then the
// attribute array, then the parent GUID, then the metadata array.
Node chainElement(int index, const QList<DirectoryObject> &batch,
                  const QList<DirectoryObject> &all, const QString &baseDn,
                  const QUuid &invocation, Referents &refs)
{
    const DirectoryObject object = batch.at(index);
    const QString dn = object.id;
    const QUuid guid = objectWireGuid(object);
    const QString sidText = object.attributes.value(QStringLiteral("objectSid"));
    const bool ncHead = dn.compare(baseDn, Qt::CaseInsensitive) == 0;
    const QList<AttrValue> attrs = attrValues(object, guid, all);

    Node element;
    // REPLENTINFLIST: pNextEntInf, ENTINF{pName, ulFlags, AttrBlock},
    // fIsNCPrefix, pParentGuid, pMetaDataExt.
    element.spine.append(u32Piece(index + 1 < batch.count() ? refs.take() : 0));
    element.spine.append(u32Piece(refs.take()));            // ENTINF.pName
    element.spine.append(u32Piece(0x00000001u));            // ENTINF_FROM_MASTER
    element.spine.append(u32Piece(quint32(attrs.count()))); // AttrBlock.attrCount
    element.spine.append(u32Piece(attrs.isEmpty() ? 0 : refs.take())); // pAttr
    element.spine.append(u32Piece(ncHead ? 1u : 0u));       // fIsNCPrefix
    element.spine.append(u32Piece(ncHead ? 0u : refs.take())); // pParentGuid
    // Always non-null: Samba's conversion dereferences meta_data_ctr even when
    // the attribute count is zero, so a count of zero is still a body.
    element.spine.append(u32Piece(refs.take()));            // pMetaDataExt

    if (index + 1 < batch.count())
        element.children.append(
            chainElement(index + 1, batch, all, baseDn, invocation, refs));
    element.children.append(dsNameNode(dn, guid, sidText));
    if (!attrs.isEmpty())
        element.children.append(attrBlockNode(attrs, refs));
    if (!ncHead) {
        // pParentGuid is the parent object's objectGUID, not a hash of its DN:
        // Samba's dsdb_replicated_objects_commit looks the parent up by GUID
        // on the destination and refuses the object with
        // WERR_DS_DRA_MISSING_PARENT when it is not found (Box B 8133908036:
        // CN=kadmin's parent CN=Users exists on MINERVA as c16652a7-..., while
        // the hash 2794cbfb-... matched nothing). Fall back to the derived
        // GUID only when the parent object is not in the store.
        const QString parentDn = dn.section(QLatin1Char(','), 1);
        QUuid parentGuid;
        for (const DirectoryObject &candidate : all) {
            if (candidate.id.compare(parentDn, Qt::CaseInsensitive) == 0) {
                parentGuid = objectWireGuid(candidate);
                break;
            }
        }
        if (parentGuid.isNull())
            parentGuid = objectGuidFor(parentDn);
        Node parent;
        parent.spine.append(guidPiece(parentGuid));
        element.children.append(parent);
    }
    QDateTime changed = QDateTime::fromString(
        object.attributes.value(QStringLiteral("whenChanged")), Qt::ISODate);
    if (!changed.isValid())
        changed = QDateTime::fromString(
            object.attributes.value(QStringLiteral("whenCreated")), Qt::ISODate);
    element.children.append(metaDataNode(quint32(attrs.count()), changed, invocation,
                                         storeUsnOf(object)));
    return element;
}

// UPTODATE_VECTOR_V2_EXT defer: the array's conformant count, then the struct
// on the eight-byte boundary its USN needs (the count leaves four bytes of
// pad), version, reserved, cursor count, reserved, then the cursors. One
// cursor: this DC's invocation id and the delivered USN (V2 cursors carry the
// 32-byte form).
Node uptodatenessNode(const QUuid &invocationId, quint64 usn)
{
    Node vector;
    // rgCursors is conformant, so its count precedes the struct (MS-RPCE
    // 14.3.7.2); the struct itself aligns to 8, which pads the four bytes
    // after the count.
    vector.spine.append(u32Piece(1u));  // array count (precedes the struct)
    Node::Piece version = u32Piece(2u); // dwVersion
    version.align = 8;
    vector.spine.append(version);
    vector.spine.append(u32Piece(0u));  // dwReserved1
    vector.spine.append(u32Piece(1u));  // cNumCursors
    vector.spine.append(u32Piece(0u));  // dwReserved2
    vector.spine.append(guidPiece(invocationId));
    vector.spine.append(u64Piece(usn));          // usnHighPropUpdate
    vector.spine.append(u64Piece(0u));           // timeLastSyncSuccess
    return vector;
}

// UPTODATE_VECTOR_V1_EXT: the shape a V5 request's reply carries — same head,
// cursors without timeLastSyncSuccess.
Node uptodatenessV1Node(const QUuid &invocationId, quint64 usn)
{
    Node vector;
    vector.spine.append(u32Piece(1u));  // array count (precedes the struct)
    Node::Piece version = u32Piece(1u); // dwVersion
    version.align = 8;
    vector.spine.append(version);
    vector.spine.append(u32Piece(0u));  // dwReserved1
    vector.spine.append(u32Piece(1u));  // cNumCursors
    vector.spine.append(u32Piece(0u));  // dwReserved2
    vector.spine.append(guidPiece(invocationId));
    vector.spine.append(u64Piece(usn));  // usnHighPropUpdate
    return vector;
}

// The prefix map a stock DC publishes on its schema container: 41 attribute
// prefixes plus the trailing schemaInfo entry, not the 19 MS-DRSR 5.12.2 makes
// mandatory. Entry id is the ATTID high word; the
// bytes are the DER OID of the prefix OID, all arcs included. The extra entries are
// what ids like 0x0023000A (msDFSR-ReplicationGroupType) and 0x00150003 (mail)
// reduce through; without them those attributes arrive unnamed. Measured from
// the schema container's prefixMap blob (BDSD, version 0, count, 12-byte
// descriptors, then the DER OIDs) on a stock Samba 4.24.7, whose own DsBind
// serves the same map.
namespace {
struct PrefixEntry {
    quint32 id;
    const char *prefix;
};
const PrefixEntry kPrefixEntries[] = {
        {0x00000000u, "2.5.4"},
        {0x00000001u, "2.5.6"},
        {0x00000002u, "1.2.840.113556.1.2"},
        {0x00000003u, "1.2.840.113556.1.3"},
        {0x00000004u, "2.16.840.1.101.2.2.1"},
        {0x00000005u, "2.16.840.1.101.2.2.3"},
        {0x00000006u, "2.16.840.1.101.2.1.5"},
        {0x00000007u, "2.16.840.1.101.2.1.4"},
        {0x00000008u, "2.5.5"},
        {0x00000009u, "1.2.840.113556.1.4"},
        {0x0000000Au, "1.2.840.113556.1.5"},
        {0x0000000Bu, "1.2.840.113556.1.4.260"},
        {0x0000000Cu, "1.2.840.113556.1.5.56"},
        {0x0000000Du, "1.2.840.113556.1.4.262"},
        {0x0000000Eu, "1.2.840.113556.1.5.57"},
        {0x0000000Fu, "1.2.840.113556.1.4.263"},
        {0x00000010u, "1.2.840.113556.1.5.58"},
        {0x00000011u, "1.2.840.113556.1.5.73"},
        {0x00000012u, "1.2.840.113556.1.4.305"},
        {0x00000013u, "0.9.2342.19200300.100"},
        {0x00000014u, "2.16.840.1.113730.3"},
        {0x00000015u, "0.9.2342.19200300.100.1"},
        {0x00000016u, "2.16.840.1.113730.3.1"},
        {0x00000017u, "1.2.840.113556.1.5.7000"},
        {0x00000018u, "2.5.21"},
        {0x00000019u, "2.5.18"},
        {0x0000001Au, "2.5.20"},
        {0x0000001Bu, "1.3.6.1.4.1.1466.101.119"},
        {0x0000001Cu, "2.16.840.1.113730.3.2"},
        {0x0000001Du, "1.3.6.1.4.1.250.1"},
        {0x0000001Eu, "1.2.840.113549.1.9"},
        {0x0000001Fu, "0.9.2342.19200300.100.4"},
        {0x00000020u, "1.2.840.113556.1.6.23"},
        {0x00000021u, "1.2.840.113556.1.6.18.1"},
        {0x00000022u, "1.2.840.113556.1.6.18.2"},
        {0x00000023u, "1.2.840.113556.1.6.13.3"},
        {0x00000024u, "1.2.840.113556.1.6.13.4"},
        {0x00000025u, "1.3.6.1.1.1.1"},
        {0x00000026u, "1.3.6.1.1.1.2"},
        {0x00000027u, "1.3.6.1.4.1.7165.4.1"},
        {0x00000028u, "1.3.6.1.4.1.7165.4.2"},
};
} // namespace

// The map's last entry is not an OID prefix: MS-DRSR's PrefixTableSrc ends with
// id 0 carrying the 21-byte schemaInfo blob (librpc/idl/drsblobs.idl
// schemaInfoBlob: marker 0xFF, a big-endian revision, the invocation GUID).
// Samba's prefix-map check requires it on every GetNCChanges reply
// (source4/dsdb/schema/schema_prefixmap.c). A source whose schema container has
// no schemaInfo attribute reports what Samba itself uses in that state
// (schema_init.c dsdb_schema_info_blob_new): revision 0, zero GUID.
QByteArray schemaInfoBlob()
{
    QByteArray blob;
    blob.append(char(0xFF));
    blob.append(4, '\0');  // revision 0, big-endian
    blob.append(16, '\0'); // invocation GUID, zero
    return blob;
}

QList<QPair<quint32, QByteArray>> prefixEntries()
{
    QList<QPair<quint32, QByteArray>> list;
    for (const PrefixEntry &entry : kPrefixEntries)
        list.append(qMakePair(entry.id, berOid(QString::fromLatin1(entry.prefix))));
    list.append(qMakePair(quint32(0u), schemaInfoBlob()));
    return list;
}

// MS-DRSR §5.12.2, the other direction of the same map: an ATTID's high word is
// the prefix-table index and its low word the last sub-identifier. Values of an
// OID-string attribute (oMSyntax 6, attributeSyntax 2.5.5.2 — attributeSyntax,
// attributeID and governsID among them) travel over DRSUAPI as that 32-bit
// ATTID and never as the dotted text the LDAP side serves, so a pull that read
// them as strings stored the four bytes as two characters: attributeSyntax
// 2.5.5.17 arrived as 11 00 08 00 and was served as two control characters.
// Measured on a Samba 4.24.7 pull: CN=Object-Sid carries 0x00080011, CN=Object-
// Guid 0x0008000A, CN=Attribute-Syntax itself 0x00080002.
QString prefixOidFromAttid(quint32 attid)
{
    const quint32 index = attid >> 16;
    quint32 last = attid & 0xffffu;
    // A sub-identifier of 16384 or more sets the top bit of the low word and
    // keeps the rest of the value in the low 14 bits.
    if (last >= 32768u)
        last = (last - 32768u) + 16384u;
    for (const PrefixEntry &entry : kPrefixEntries) {
        if (entry.id == index)
            return QStringLiteral("%1.%2")
                .arg(QString::fromLatin1(entry.prefix))
                .arg(last);
    }
    return QString();
}

quint32 prefixAttidFromOid(const QString &oid)
{
    const int dot = oid.lastIndexOf(QLatin1Char('.'));
    if (dot <= 0)
        return 0;
    const QString prefix = oid.left(dot);
    bool ok = false;
    quint32 last = oid.mid(dot + 1).toUInt(&ok);
    if (!ok)
        return 0;
    quint32 index = 0xffffffffu;
    for (const PrefixEntry &entry : kPrefixEntries) {
        if (prefix.compare(QLatin1String(entry.prefix), Qt::CaseInsensitive) == 0) {
            index = entry.id;
            break;
        }
    }
    if (index == 0xffffffffu)
        return 0; // a prefix outside the table has no ATTID
    if (last >= 16384u) {
        if (last >= 32768u)
            return 0;
        last = (last - 16384u) + 32768u;
    }
    return (index << 16) | last;
}

// The class half of the prefix map: the drsuapi_DsObjectClassId a class's
// governsID reduces to through the 41-entry map above, and the lDAPDisplayName
// the schema gives it. Measured from a stock Samba 4.24.7 schema partition
// (governsID + lDAPDisplayName over every classSchema entry, 269 classes); the
// ids agree with the ones drsuapi.idl names, top = 0x00010000,
// classSchema = 0x0003000D, attributeSchema = 0x0003000E.
namespace {
struct ClassIdEntry { quint32 id; const char *name; };
const ClassIdEntry kClassIds[] = {
        {0x001F000Eu, "rFC822LocalPart"}, // 0.9.2342.19200300.100.4.14
        {0x001F0011u, "domainRelatedObject"}, // 0.9.2342.19200300.100.4.17
        {0x001F0012u, "friendlyCountry"}, // 0.9.2342.19200300.100.4.18
        {0x001F0013u, "simpleSecurityObject"}, // 0.9.2342.19200300.100.4.19
        {0x001F0005u, "account"}, // 0.9.2342.19200300.100.4.5
        {0x001F0006u, "document"}, // 0.9.2342.19200300.100.4.6
        {0x001F0007u, "room"}, // 0.9.2342.19200300.100.4.7
        {0x001F0009u, "documentSeries"}, // 0.9.2342.19200300.100.4.9
        {0x0003000Bu, "crossRef"}, // 1.2.840.113556.1.3.11
        {0x0003000Du, "classSchema"}, // 1.2.840.113556.1.3.13
        {0x0003000Eu, "attributeSchema"}, // 1.2.840.113556.1.3.14
        {0x00030017u, "container"}, // 1.2.840.113556.1.3.23
        {0x0003001Eu, "computer"}, // 1.2.840.113556.1.3.30
        {0x0003002Eu, "mailRecipient"}, // 1.2.840.113556.1.3.46
        {0x0003003Au, "addressTemplate"}, // 1.2.840.113556.1.3.58
        {0x0003003Bu, "displayTemplate"}, // 1.2.840.113556.1.3.59
        {0x00030009u, "dMD"}, // 1.2.840.113556.1.3.9
        {0x00090851u, "msDNS-ServerSettings"}, // 1.2.840.113556.1.4.2129
        {0x00090871u, "msAuthz-CentralAccessPolicies"}, // 1.2.840.113556.1.4.2161
        {0x00090872u, "msAuthz-CentralAccessRules"}, // 1.2.840.113556.1.4.2162
        {0x00090873u, "msAuthz-CentralAccessRule"}, // 1.2.840.113556.1.4.2163
        {0x00090874u, "msAuthz-CentralAccessPolicy"}, // 1.2.840.113556.1.4.2164
        {0x000A0001u, "securityObject"}, // 1.2.840.113556.1.5.1
        {0x000A000Au, "classRegistration"}, // 1.2.840.113556.1.5.10
        {0x000A0066u, "nTFRSReplicaSet"}, // 1.2.840.113556.1.5.102
        {0x000A0068u, "meeting"}, // 1.2.840.113556.1.5.104
        {0x000A006Au, "queryPolicy"}, // 1.2.840.113556.1.5.106
        {0x000A006Bu, "sitesContainer"}, // 1.2.840.113556.1.5.107
        {0x000A000Bu, "comConnectionPoint"}, // 1.2.840.113556.1.5.11
        {0x000A0076u, "ipsecFilter"}, // 1.2.840.113556.1.5.118
        {0x000A0077u, "ipsecNegotiationPolicy"}, // 1.2.840.113556.1.5.119
        {0x000A000Cu, "configuration"}, // 1.2.840.113556.1.5.12
        {0x000A0078u, "ipsecISAKMPPolicy"}, // 1.2.840.113556.1.5.120
        {0x000A0079u, "ipsecNFA"}, // 1.2.840.113556.1.5.121
        {0x000A007Du, "addressBookContainer"}, // 1.2.840.113556.1.5.125
        {0x000A007Eu, "serviceConnectionPoint"}, // 1.2.840.113556.1.5.126
        {0x000A0081u, "rIDSet"}, // 1.2.840.113556.1.5.129
        {0x000A0082u, "indexServerCatalog"}, // 1.2.840.113556.1.5.130
        {0x000A0084u, "dHCPClass"}, // 1.2.840.113556.1.5.132
        {0x000A0088u, "rpcContainer"}, // 1.2.840.113556.1.5.136
        {0x000A0089u, "aCSPolicy"}, // 1.2.840.113556.1.5.137
        {0x000A008Au, "aCSSubnet"}, // 1.2.840.113556.1.5.138
        {0x000A008Bu, "lostAndFound"}, // 1.2.840.113556.1.5.139
        {0x000A000Eu, "connectionPoint"}, // 1.2.840.113556.1.5.14
        {0x000A008Cu, "interSiteTransportContainer"}, // 1.2.840.113556.1.5.140
        {0x000A008Du, "interSiteTransport"}, // 1.2.840.113556.1.5.141
        {0x000A0092u, "remoteStorageServicePoint"}, // 1.2.840.113556.1.5.146
        {0x000A0093u, "siteLink"}, // 1.2.840.113556.1.5.147
        {0x000A0094u, "siteLinkBridge"}, // 1.2.840.113556.1.5.148
        {0x000A000Fu, "contact"}, // 1.2.840.113556.1.5.15
        {0x000A0096u, "rRASAdministrationConnectionPoint"}, // 1.2.840.113556.1.5.150
        {0x000A0097u, "intellimirrorSCP"}, // 1.2.840.113556.1.5.151
        {0x000A0098u, "intellimirrorGroup"}, // 1.2.840.113556.1.5.152
        {0x000A0099u, "nTFRSMember"}, // 1.2.840.113556.1.5.153
        {0x000A009Au, "nTFRSSubscriptions"}, // 1.2.840.113556.1.5.154
        {0x000A009Bu, "nTFRSSubscriber"}, // 1.2.840.113556.1.5.155
        {0x000A009Cu, "rRASAdministrationDictionary"}, // 1.2.840.113556.1.5.156
        {0x000A009Du, "groupPolicyContainer"}, // 1.2.840.113556.1.5.157
        {0x000A00A1u, "mSMQQueue"}, // 1.2.840.113556.1.5.161
        {0x000A00A2u, "mSMQConfiguration"}, // 1.2.840.113556.1.5.162
        {0x000A00A3u, "mSMQEnterpriseSettings"}, // 1.2.840.113556.1.5.163
        {0x000A00A4u, "mSMQSiteLink"}, // 1.2.840.113556.1.5.164
        {0x000A00A5u, "mSMQSettings"}, // 1.2.840.113556.1.5.165
        {0x000A0011u, "server"}, // 1.2.840.113556.1.5.17
        {0x000A00AFu, "infrastructureUpdate"}, // 1.2.840.113556.1.5.175
        {0x000A00B0u, "msExchConfigurationContainer"}, // 1.2.840.113556.1.5.176
        {0x000A00B1u, "pKICertificateTemplate"}, // 1.2.840.113556.1.5.177
        {0x000A00B2u, "pKIEnrollmentService"}, // 1.2.840.113556.1.5.178
        {0x000A00B3u, "mSMQMigratedUser"}, // 1.2.840.113556.1.5.179
        {0x000A0012u, "domainPolicy"}, // 1.2.840.113556.1.5.18
        {0x000A00B7u, "dSUISettings"}, // 1.2.840.113556.1.5.183
        {0x000A00B8u, "mS-SQL-SQLServer"}, // 1.2.840.113556.1.5.184
        {0x000A00B9u, "mS-SQL-OLAPServer"}, // 1.2.840.113556.1.5.185
        {0x000A00BAu, "mS-SQL-SQLRepository"}, // 1.2.840.113556.1.5.186
        {0x000A00BBu, "mS-SQL-SQLPublication"}, // 1.2.840.113556.1.5.187
        {0x000A00BCu, "mS-SQL-SQLDatabase"}, // 1.2.840.113556.1.5.188
        {0x000A00BDu, "mS-SQL-OLAPDatabase"}, // 1.2.840.113556.1.5.189
        {0x000A00BEu, "mS-SQL-OLAPCube"}, // 1.2.840.113556.1.5.190
        {0x000A00BFu, "aCSResourceLimits"}, // 1.2.840.113556.1.5.191
        {0x000A00C1u, "msCOM-Partition"}, // 1.2.840.113556.1.5.193
        {0x000A00C2u, "msCOM-PartitionSet"}, // 1.2.840.113556.1.5.194
        {0x000A00C3u, "msPKI-Key-Recovery-Agent"}, // 1.2.840.113556.1.5.195
        {0x000A00C4u, "msPKI-Enterprise-Oid"}, // 1.2.840.113556.1.5.196
        {0x000A0002u, "samDomainBase"}, // 1.2.840.113556.1.5.2
        {0x000A0014u, "leaf"}, // 1.2.840.113556.1.5.20
        {0x000A00C8u, "msWMI-PolicyTemplate"}, // 1.2.840.113556.1.5.200
        {0x000A00C9u, "msWMI-SimplePolicyTemplate"}, // 1.2.840.113556.1.5.201
        {0x000A00CAu, "msWMI-MergeablePolicyTemplate"}, // 1.2.840.113556.1.5.202
        {0x000A00CBu, "msWMI-RangeParam"}, // 1.2.840.113556.1.5.203
        {0x000A00CCu, "msWMI-UnknownRangeParam"}, // 1.2.840.113556.1.5.204
        {0x000A00CDu, "msWMI-IntRangeParam"}, // 1.2.840.113556.1.5.205
        {0x000A00CEu, "msWMI-IntSetParam"}, // 1.2.840.113556.1.5.206
        {0x000A00CFu, "msWMI-UintRangeParam"}, // 1.2.840.113556.1.5.207
        {0x000A00D0u, "msWMI-UintSetParam"}, // 1.2.840.113556.1.5.208
        {0x000A00D1u, "msWMI-RealRangeParam"}, // 1.2.840.113556.1.5.209
        {0x000A00D2u, "msWMI-StringSetParam"}, // 1.2.840.113556.1.5.210
        {0x000A00D3u, "msWMI-PolicyType"}, // 1.2.840.113556.1.5.211
        {0x000A00D4u, "msWMI-ShadowObject"}, // 1.2.840.113556.1.5.212
        {0x000A00D5u, "msWMI-Som"}, // 1.2.840.113556.1.5.213
        {0x000A00D6u, "msWMI-Rule"}, // 1.2.840.113556.1.5.214
        {0x000A00D7u, "msWMI-WMIGPO"}, // 1.2.840.113556.1.5.215
        {0x000A00D8u, "applicationVersion"}, // 1.2.840.113556.1.5.216
        {0x000A00D9u, "msWMI-ObjectEncoding"}, // 1.2.840.113556.1.5.217
        {0x000A00DAu, "msMQ-Custom-Recipient"}, // 1.2.840.113556.1.5.218
        {0x000A00DBu, "msMQ-Group"}, // 1.2.840.113556.1.5.219
        {0x000A00DCu, "msDS-App-Configuration"}, // 1.2.840.113556.1.5.220
        {0x000A00DDu, "msTAPI-RtConference"}, // 1.2.840.113556.1.5.221
        {0x000A00DEu, "msTAPI-RtPerson"}, // 1.2.840.113556.1.5.222
        {0x000A00DFu, "msPKI-PrivateKeyRecoveryAgent"}, // 1.2.840.113556.1.5.223
        {0x000A0017u, "printQueue"}, // 1.2.840.113556.1.5.23
        {0x000A00EAu, "msDS-AzAdminManager"}, // 1.2.840.113556.1.5.234
        {0x000A00EBu, "msDS-AzApplication"}, // 1.2.840.113556.1.5.235
        {0x000A00ECu, "msDS-AzOperation"}, // 1.2.840.113556.1.5.236
        {0x000A00EDu, "msDS-AzScope"}, // 1.2.840.113556.1.5.237
        {0x000A00EEu, "msDS-AzTask"}, // 1.2.840.113556.1.5.238
        {0x000A00EFu, "msDS-AzRole"}, // 1.2.840.113556.1.5.239
        {0x000A0018u, "remoteMailRecipient"}, // 1.2.840.113556.1.5.24
        {0x000A00F0u, "msieee80211-Policy"}, // 1.2.840.113556.1.5.240
        {0x000A00F1u, "msDS-AppData"}, // 1.2.840.113556.1.5.241
        {0x000A00F2u, "msDS-QuotaContainer"}, // 1.2.840.113556.1.5.242
        {0x000A00F3u, "msDS-QuotaControl"}, // 1.2.840.113556.1.5.243
        {0x000A00FBu, "ms-net-ieee-80211-GroupPolicy"}, // 1.2.840.113556.1.5.251
        {0x000A00FCu, "ms-net-ieee-8023-GroupPolicy"}, // 1.2.840.113556.1.5.252
        {0x000A00FDu, "msFVE-RecoveryInformation"}, // 1.2.840.113556.1.5.253
        {0x000A00FEu, "nTDSDSARO"}, // 1.2.840.113556.1.5.254
        {0x000A00FFu, "msDS-PasswordSettings"}, // 1.2.840.113556.1.5.255
        {0x000A0100u, "msDS-PasswordSettingsContainer"}, // 1.2.840.113556.1.5.256
        {0x000A0101u, "msDFS-NamespaceAnchor"}, // 1.2.840.113556.1.5.257
        {0x000A0102u, "msDFS-Namespacev2"}, // 1.2.840.113556.1.5.258
        {0x000A0103u, "msDFS-Linkv2"}, // 1.2.840.113556.1.5.259
        {0x000A001Au, "rpcProfileElement"}, // 1.2.840.113556.1.5.26
        {0x000A0104u, "msDFS-DeletedLinkv2"}, // 1.2.840.113556.1.5.260
        {0x000A0106u, "msImaging-PSPs"}, // 1.2.840.113556.1.5.262
        {0x000A0107u, "msImaging-PostScanProcess"}, // 1.2.840.113556.1.5.263
        {0x000A0108u, "msDS-ManagedServiceAccount"}, // 1.2.840.113556.1.5.264
        {0x000A0109u, "msDS-OptionalFeature"}, // 1.2.840.113556.1.5.265
        {0x000A010Au, "msSPP-ActivationObjectsContainer"}, // 1.2.840.113556.1.5.266
        {0x000A010Bu, "msSPP-ActivationObject"}, // 1.2.840.113556.1.5.267
        {0x000A010Du, "msDS-ClaimTypePropertyBase"}, // 1.2.840.113556.1.5.269
        {0x000A001Bu, "rpcEntry"}, // 1.2.840.113556.1.5.27
        {0x000A010Eu, "msDS-ClaimTypes"}, // 1.2.840.113556.1.5.270
        {0x000A010Fu, "msDS-ResourceProperties"}, // 1.2.840.113556.1.5.271
        {0x000A0110u, "msDS-ClaimType"}, // 1.2.840.113556.1.5.272
        {0x000A0111u, "msDS-ResourceProperty"}, // 1.2.840.113556.1.5.273
        {0x000A0112u, "msDS-ResourcePropertyList"}, // 1.2.840.113556.1.5.274
        {0x000A0113u, "msTPM-InformationObject"}, // 1.2.840.113556.1.5.275
        {0x000A0114u, "msTPM-InformationObjectsContainer"}, // 1.2.840.113556.1.5.276
        {0x000A0115u, "msKds-ProvServerConfiguration"}, // 1.2.840.113556.1.5.277
        {0x000A0116u, "msKds-ProvRootKey"}, // 1.2.840.113556.1.5.278
        {0x000A0117u, "msDS-ValueType"}, // 1.2.840.113556.1.5.279
        {0x000A001Cu, "secret"}, // 1.2.840.113556.1.5.28
        {0x000A0118u, "msDS-ClaimsTransformationPolicyType"}, // 1.2.840.113556.1.5.280
        {0x000A0119u, "msDS-ClaimsTransformationPolicies"}, // 1.2.840.113556.1.5.281
        {0x000A011Au, "msDS-GroupManagedServiceAccount"}, // 1.2.840.113556.1.5.282
        {0x000A011Bu, "msDS-CloudExtensions"}, // 1.2.840.113556.1.5.283
        {0x000A011Cu, "msDS-DeviceRegistrationService"}, // 1.2.840.113556.1.5.284
        {0x000A011Eu, "msDS-Device"}, // 1.2.840.113556.1.5.286
        {0x000A011Fu, "msDS-DeviceRegistrationServiceContainer"}, // 1.2.840.113556.1.5.287
        {0x000A0121u, "msDS-DeviceContainer"}, // 1.2.840.113556.1.5.289
        {0x000A001Du, "serviceClass"}, // 1.2.840.113556.1.5.29
        {0x000A0123u, "msDS-AuthNPolicySilos"}, // 1.2.840.113556.1.5.291
        {0x000A0124u, "msDS-AuthNPolicySilo"}, // 1.2.840.113556.1.5.292
        {0x000A0125u, "msDS-AuthNPolicies"}, // 1.2.840.113556.1.5.293
        {0x000A0126u, "msDS-AuthNPolicy"}, // 1.2.840.113556.1.5.294
        {0x000A0129u, "msDS-KeyCredential"}, // 1.2.840.113556.1.5.297
        {0x000A012Au, "msDS-ShadowPrincipalContainer"}, // 1.2.840.113556.1.5.298
        {0x000A012Bu, "msDS-ShadowPrincipal"}, // 1.2.840.113556.1.5.299
        {0x000A0003u, "samDomain"}, // 1.2.840.113556.1.5.3
        {0x000A001Eu, "serviceInstance"}, // 1.2.840.113556.1.5.30
        {0x000A012Cu, "dnsZoneScopeContainer"}, // 1.2.840.113556.1.5.300
        {0x000A012Du, "dnsZoneScope"}, // 1.2.840.113556.1.5.301
        {0x000A001Fu, "site"}, // 1.2.840.113556.1.5.31
        {0x000A0021u, "storage"}, // 1.2.840.113556.1.5.33
        {0x000A0022u, "trustedDomain"}, // 1.2.840.113556.1.5.34
        {0x000A0024u, "volume"}, // 1.2.840.113556.1.5.36
        {0x000A0004u, "builtinDomain"}, // 1.2.840.113556.1.5.4
        {0x000A002Au, "dfsConfiguration"}, // 1.2.840.113556.1.5.42
        {0x000A002Bu, "fTDfs"}, // 1.2.840.113556.1.5.43
        {0x000A002Cu, "classStore"}, // 1.2.840.113556.1.5.44
        {0x000A0031u, "packageRegistration"}, // 1.2.840.113556.1.5.49
        {0x000A0005u, "samServer"}, // 1.2.840.113556.1.5.5
        {0x000A0034u, "fileLinkTracking"}, // 1.2.840.113556.1.5.52
        {0x000A0035u, "typeLibrary"}, // 1.2.840.113556.1.5.53
        {0x000A003Bu, "fileLinkTrackingEntry"}, // 1.2.840.113556.1.5.59
        {0x000A0006u, "securityPrincipal"}, // 1.2.840.113556.1.5.6
        {0x000A0042u, "domain"}, // 1.2.840.113556.1.5.66
        {0x000A0043u, "domainDNS"}, // 1.2.840.113556.1.5.67
        {0x000A0044u, "applicationSiteSettings"}, // 1.2.840.113556.1.5.68
        {0x000A0045u, "nTDSSiteSettings"}, // 1.2.840.113556.1.5.69
        {0x0017002Fu, "nTDSDSA"}, // 1.2.840.113556.1.5.7000.47
        {0x00170030u, "serversContainer"}, // 1.2.840.113556.1.5.7000.48
        {0x00170031u, "applicationSettings"}, // 1.2.840.113556.1.5.7000.49
        {0x00170035u, "crossRefContainer"}, // 1.2.840.113556.1.5.7000.53
        {0x00170038u, "ipsecBase"}, // 1.2.840.113556.1.5.7000.56
        {0x000A0047u, "nTDSConnection"}, // 1.2.840.113556.1.5.71
        {0x000A0048u, "nTDSService"}, // 1.2.840.113556.1.5.72
        {0x000A0049u, "rpcServerElement"}, // 1.2.840.113556.1.5.73
        {0x000A004Au, "categoryRegistration"}, // 1.2.840.113556.1.5.74
        {0x000A004Cu, "foreignSecurityPrincipal"}, // 1.2.840.113556.1.5.76
        {0x000A004Du, "controlAccessRight"}, // 1.2.840.113556.1.5.77
        {0x000A004Eu, "licensingSiteSettings"}, // 1.2.840.113556.1.5.78
        {0x000A0008u, "group"}, // 1.2.840.113556.1.5.8
        {0x000A0050u, "rpcGroup"}, // 1.2.840.113556.1.5.80
        {0x000A0051u, "rpcServer"}, // 1.2.840.113556.1.5.81
        {0x000A0052u, "rpcProfile"}, // 1.2.840.113556.1.5.82
        {0x000A0053u, "rIDManager"}, // 1.2.840.113556.1.5.83
        {0x000A0054u, "displaySpecifier"}, // 1.2.840.113556.1.5.84
        {0x000A0055u, "dnsZone"}, // 1.2.840.113556.1.5.85
        {0x000A0056u, "dnsNode"}, // 1.2.840.113556.1.5.86
        {0x000A0059u, "nTFRSSettings"}, // 1.2.840.113556.1.5.89
        {0x000A0009u, "user"}, // 1.2.840.113556.1.5.9
        {0x000A005Au, "linkTrackVolumeTable"}, // 1.2.840.113556.1.5.90
        {0x000A005Bu, "linkTrackObjectMoveTable"}, // 1.2.840.113556.1.5.91
        {0x000A005Cu, "linkTrackVolEntry"}, // 1.2.840.113556.1.5.92
        {0x000A005Du, "linkTrackOMTEntry"}, // 1.2.840.113556.1.5.93
        {0x000A005Eu, "serviceAdministrationPoint"}, // 1.2.840.113556.1.5.94
        {0x000A005Fu, "subnetContainer"}, // 1.2.840.113556.1.5.95
        {0x000A0060u, "subnet"}, // 1.2.840.113556.1.5.96
        {0x000A0061u, "physicalLocation"}, // 1.2.840.113556.1.5.97
        {0x000A0062u, "ipsecPolicy"}, // 1.2.840.113556.1.5.98
        {0x00240001u, "msDFSR-LocalSettings"}, // 1.2.840.113556.1.6.13.4.1
        {0x0024000Au, "msDFSR-Connection"}, // 1.2.840.113556.1.6.13.4.10
        {0x00240002u, "msDFSR-Subscriber"}, // 1.2.840.113556.1.6.13.4.2
        {0x00240003u, "msDFSR-Subscription"}, // 1.2.840.113556.1.6.13.4.3
        {0x00240004u, "msDFSR-GlobalSettings"}, // 1.2.840.113556.1.6.13.4.4
        {0x00240005u, "msDFSR-ReplicationGroup"}, // 1.2.840.113556.1.6.13.4.5
        {0x00240006u, "msDFSR-Content"}, // 1.2.840.113556.1.6.13.4.6
        {0x00240007u, "msDFSR-ContentSet"}, // 1.2.840.113556.1.6.13.4.7
        {0x00240008u, "msDFSR-Topology"}, // 1.2.840.113556.1.6.13.4.8
        {0x00240009u, "msDFSR-Member"}, // 1.2.840.113556.1.6.13.4.9
        {0x002200D3u, "msSFU30MailAliases"}, // 1.2.840.113556.1.6.18.2.211
        {0x002200D4u, "msSFU30NetId"}, // 1.2.840.113556.1.6.18.2.212
        {0x002200D7u, "msSFU30DomainInfo"}, // 1.2.840.113556.1.6.18.2.215
        {0x002200D8u, "msSFU30NetworkUser"}, // 1.2.840.113556.1.6.18.2.216
        {0x002200D9u, "msSFU30NISMapConfig"}, // 1.2.840.113556.1.6.18.2.217
        {0x00200002u, "msPrint-ConnectionPolicy"}, // 1.2.840.113556.1.6.23.2
        {0x00260000u, "posixAccount"}, // 1.3.6.1.1.1.2.0
        {0x00260001u, "shadowAccount"}, // 1.3.6.1.1.1.2.1
        {0x0026000Au, "nisObject"}, // 1.3.6.1.1.1.2.10
        {0x0026000Bu, "ieee802Device"}, // 1.3.6.1.1.1.2.11
        {0x0026000Cu, "bootableDevice"}, // 1.3.6.1.1.1.2.12
        {0x00260002u, "posixGroup"}, // 1.3.6.1.1.1.2.2
        {0x00260003u, "ipService"}, // 1.3.6.1.1.1.2.3
        {0x00260004u, "ipProtocol"}, // 1.3.6.1.1.1.2.4
        {0x00260005u, "oncRpc"}, // 1.3.6.1.1.1.2.5
        {0x00260006u, "ipHost"}, // 1.3.6.1.1.1.2.6
        {0x00260007u, "ipNetwork"}, // 1.3.6.1.1.1.2.7
        {0x00260008u, "nisNetgroup"}, // 1.3.6.1.1.1.2.8
        {0x00260009u, "nisMap"}, // 1.3.6.1.1.1.2.9
        {0x001B0002u, "dynamicObject"}, // 1.3.6.1.4.1.1466.101.119.2
        {0x001C0002u, "inetOrgPerson"}, // 2.16.840.1.113730.3.2.2
        {0x001A0001u, "subSchema"}, // 2.5.20.1
        {0x00010000u, "top"}, // 2.5.6.0
        {0x0001000Au, "residentialPerson"}, // 2.5.6.10
        {0x0001000Bu, "applicationProcess"}, // 2.5.6.11
        {0x0001000Cu, "applicationEntity"}, // 2.5.6.12
        {0x0001000Du, "dSA"}, // 2.5.6.13
        {0x0001000Eu, "device"}, // 2.5.6.14
        {0x00010010u, "certificationAuthority"}, // 2.5.6.16
        {0x00010011u, "groupOfUniqueNames"}, // 2.5.6.17
        {0x00010013u, "cRLDistributionPoint"}, // 2.5.6.19
        {0x00010002u, "country"}, // 2.5.6.2
        {0x00010003u, "locality"}, // 2.5.6.3
        {0x00010004u, "organization"}, // 2.5.6.4
        {0x00010005u, "organizationalUnit"}, // 2.5.6.5
        {0x00010006u, "person"}, // 2.5.6.6
        {0x00010007u, "organizationalPerson"}, // 2.5.6.7
        {0x00010008u, "organizationalRole"}, // 2.5.6.8
        {0x00010009u, "groupOfNames"}, // 2.5.6.9
};

#include "DrsAttributes.inc"

// The attribute table, indexed both ways once. Keyed by ATTID for the wire and
// by the lowered display name for anything that names an attribute.
const QHash<quint32, const AttributeIdEntry *> &attributesById()
{
    static const QHash<quint32, const AttributeIdEntry *> map = [] {
        QHash<quint32, const AttributeIdEntry *> built;
        for (const AttributeIdEntry &entry : kAttributeIds)
            built.insert(entry.id, &entry);
        return built;
    }();
    return map;
}

const QHash<QString, const AttributeIdEntry *> &attributesByName()
{
    static const QHash<QString, const AttributeIdEntry *> map = [] {
        QHash<QString, const AttributeIdEntry *> built;
        for (const AttributeIdEntry &entry : kAttributeIds)
            built.insert(QString::fromLatin1(entry.name).toLower(), &entry);
        return built;
    }();
    return map;
}
} // namespace

// PrefixTableSrc defer, over the 41-entry prefix map built above (the map a
// stock DC publishes, not the 19 MS-DRSR 5.12.2 makes mandatory). Entry id is
// the ATTID high word; the bytes are the partial binary OID (final
// sub-identifier stripped).
Node prefixTableNode(Referents &refs)
{
    const QList<QPair<quint32, QByteArray>> entries = prefixEntries();

    Node table;
    table.spine.append(u32Piece(quint32(entries.count()))); // array max_count
    // PrefixTableEntry is a struct: ndx, then OID_t {length, elements ref},
    // interleaved per entry (the inline pPrefixEntry referent id lives in the
    // reply arm's spine, not here).
    for (const auto &entry : entries) {
        table.spine.append(u32Piece(entry.first)); // PrefixTableEntry.ndx
        table.spine.append(u32Piece(quint32(entry.second.size()))); // OID_t.length
        table.spine.append(u32Piece(refs.take()));                  // elements
    }
    for (const auto &entry : entries) {
        // PBYTE_ARRAY defer per entry: max_count then the OID bytes.
        Node oid;
        oid.spine.append(u32Piece(quint32(entry.second.size())));
        oid.spine.append(rawPiece(entry.second));
        table.children.append(oid);
    }
    return table;
}

// One DSNAME, or the drsuapi_DsReplicaObjectIdentifier that stands in for one,
// out of the deferred region of a request. The name is a conformant array, so
// its size information precedes the whole struct (MS-RPCE 14.3.7.2): the
// maximum count, the struct's byte length, the SID length, the GUID, the fixed
// 28-byte SID slot, the character count, then the UTF-16 characters. A captured
// stock-client stub carries all seven, so a naming context may arrive with them.
bool readDsName(Ndr::Reader *reader, QString *dn, QUuid *guidOut,
                QByteArray *sidOut, quint32 *sidLenOut)
{
    quint32 preCount = 0;
    quint32 structLen = 0;
    quint32 sidLen = 0;
    quint32 nameLen = 0;
    QByteArray guid;
    QByteArray sid;
    if (!reader->u32(&preCount) || !reader->u32(&structLen) || !reader->u32(&sidLen)
        || !reader->bytes(16, &guid) || !reader->bytes(28, &sid)
        || !reader->u32(&nameLen))
        return false;
    *guidOut = guidFromBytes(guid);
    *sidOut = sid.left(int(qMin(sidLen, quint32(28))));
    *sidLenOut = sidLen;
    if (preCount > 4096)
        return false;
    QByteArray chars;
    if (!reader->bytes(int(preCount) * 2, &chars))
        return false;
    reader->align(4);
    *dn = QString::fromUtf16(reinterpret_cast<const char16_t *>(chars.constData()),
                             int(preCount));
    if (dn->endsWith(QLatin1Char('\0')))
        dn->chop(1);
    return true;
}

// A deferred `[charset(DOS),string] uint8 *` (the destination's DNS name in
// drsuapi_DsReplicaUpdateRefsRequest1): single-byte characters, the size and
// offset words, then the characters with their terminator. Both counts carry
// the terminator.
bool readDeferredByteString(Ndr::Reader *reader, QString *text)
{
    quint32 maxCount = 0;
    quint32 offset = 0;
    quint32 actual = 0;
    if (!reader->u32(&maxCount) || !reader->u32(&offset) || !reader->u32(&actual))
        return false;
    if (maxCount == 0 || maxCount > 8192 || actual == 0 || actual > maxCount)
        return false;
    QByteArray bytes;
    if (!reader->bytes(int(actual), &bytes))
        return false;
    reader->align(4);
    while (bytes.endsWith('\0'))
        bytes.chop(1);
    if (bytes.isEmpty())
        return false;
    *text = QString::fromLatin1(bytes);
    return true;
}

// A deferred LPWSTR body: MaximumCount, Offset, ActualCount, then the UTF-16
// characters with the terminator. The count carries the terminator because
// the peers count it too: secretsdump slices the last character off pName
// before parsing the GUID out of it.
Node lpwstrNode(const QString &text)
{
    QString withTerminator = text;
    withTerminator.append(QChar(u'\0'));
    const QByteArray chars = Ndr::utf16le(withTerminator);
    const quint32 count = quint32(chars.size() / 2);
    Node node;
    node.spine.append(u32Piece(count));
    node.spine.append(u32Piece(0u)); // Offset
    node.spine.append(u32Piece(count));
    node.spine.append(rawPiece(chars));
    return node;
}

// DS_NAME_FORMAT (MS-DRSR 2.4): the offered/desired vocabulary of
// DsCrackNames, including the two SANS_DOMAIN forms impacket adds.
constexpr quint32 kDsNameFqdn = 0x00000001u;
constexpr quint32 kDsNameNt4 = 0x00000002u;
constexpr quint32 kDsNameDisplay = 0x00000003u;
constexpr quint32 kDsNameUniqueId = 0x00000006u;
constexpr quint32 kDsNameCanonical = 0x00000007u;
constexpr quint32 kDsNameUpn = 0x00000008u;
constexpr quint32 kDsNameCanonicalEx = 0x00000009u;
constexpr quint32 kDsNameSid = 0x0000000bu;
constexpr quint32 kDsNameDnsDomain = 0x0000000cu;
constexpr quint32 kDsNameNt4SansDomain = 0xfffffff9u;
constexpr quint32 kDsNameNt4SansDomainEx = 0xfffffff0u;

// drsuapi_DsNameStatus: what one cracked name reports.
constexpr quint32 kDsStatusOk = 0u;
constexpr quint32 kDsStatusResolveError = 1u;
constexpr quint32 kDsStatusNotFound = 2u;
constexpr quint32 kDsStatusNoSyntacticalMapping = 6u;

// Split a DN at its unescaped commas (RFC 4514 quoting).
QStringList splitDn(const QString &dn)
{
    QStringList rdns;
    QString current;
    bool escaped = false;
    for (const QChar c : dn) {
        if (escaped) {
            current.append(c);
            escaped = false;
        } else if (c == QLatin1Char('\\')) {
            current.append(c);
            escaped = true;
        } else if (c == QLatin1Char(',')) {
            rdns.append(current);
            current.clear();
        } else {
            current.append(c);
        }
    }
    if (!current.isEmpty())
        rdns.append(current);
    return rdns;
}

QString rdnType(const QString &rdn)
{
    const int eq = rdn.indexOf(QLatin1Char('='));
    return (eq < 0 ? rdn : rdn.left(eq)).trimmed();
}

// The value side of one RDN with its escapes resolved.
QString rdnValue(const QString &rdn)
{
    const int eq = rdn.indexOf(QLatin1Char('='));
    const QString value = eq < 0 ? rdn : rdn.mid(eq + 1);
    QString out;
    for (int i = 0; i < value.size(); ++i) {
        if (value.at(i) != QLatin1Char('\\') || i + 1 >= value.size()) {
            out.append(value.at(i));
            continue;
        }
        if (i + 2 < value.size() && value.at(i + 1).isLetterOrNumber()) {
            bool ok = false;
            const int code = value.mid(i + 1, 2).toInt(&ok, 16);
            if (ok) {
                out.append(QChar(code));
                i += 2;
                continue;
            }
        }
        out.append(value.at(i + 1));
        ++i;
    }
    return out;
}

// The trailing DC= components (the DNS domain) split from the RDNs above.
void dnDomainAndPath(const QString &dn, QString *domain, QStringList *path)
{
    const QStringList rdns = splitDn(dn);
    int i = rdns.count();
    QStringList labels;
    while (i > 0
           && rdnType(rdns.at(i - 1)).compare(QLatin1String("DC"),
                                              Qt::CaseInsensitive) == 0) {
        labels.prepend(rdnValue(rdns.at(i - 1)));
        --i;
    }
    *domain = labels.join(QLatin1Char('.'));
    *path = rdns.mid(0, i);
}

// DS_CANONICAL_NAME: the DNS domain, then each remaining RDN value upward
// (corp.example.com/Users/Administrator).
QString dnToCanonical(const QString &dn)
{
    QString domain;
    QStringList path;
    dnDomainAndPath(dn, &domain, &path);
    QStringList segments;
    for (int i = path.count() - 1; i >= 0; --i)
        segments.append(rdnValue(path.at(i)));
    if (!domain.isEmpty())
        segments.prepend(domain);
    return segments.join(QLatin1Char('/'));
}

// DS_CANONICAL_NAME_EX: the domain in DC= form, then the typed RDNs downward.
QString dnToCanonicalEx(const QString &dn)
{
    QString domain;
    QStringList path;
    dnDomainAndPath(dn, &domain, &path);
    QStringList segments;
    if (!domain.isEmpty())
        for (const QString &label : domain.split(QLatin1Char('.')))
            segments.append(QStringLiteral("DC=") + label);
    for (const QString &rdn : path)
        segments.append(rdn);
    return segments.join(QLatin1Char('/'));
}

// The inverse: domain/segment/segment back into a DN. Segment types are not
// carried by the canonical form, so bare segments bind as CN=.
QString canonicalToDn(const QString &name)
{
    const int slash = name.indexOf(QLatin1Char('/'));
    QStringList rdns;
    if (slash < 0)
        return rdns.isEmpty() ? name : rdns.join(QLatin1Char(','));
    const QStringList segments = name.mid(slash + 1).split(QLatin1Char('/'));
    for (int i = segments.count() - 1; i >= 0; --i) {
        if (segments.at(i).isEmpty())
            continue;
        rdns.append(segments.at(i).indexOf(QLatin1Char('=')) < 0
            ? QStringLiteral("CN=") + segments.at(i) : segments.at(i));
    }
    const QString head = name.left(slash);
    if (head.indexOf(QLatin1Char('=')) >= 0) {
        // The canonical-ex head is already in DC= form.
        for (const QString &rdn : splitDn(head))
            rdns.append(rdn);
    } else {
        for (const QString &label : head.split(QLatin1Char('.')))
            if (!label.isEmpty())
                rdns.append(QStringLiteral("DC=") + label);
    }
    return rdns.join(QLatin1Char(','));
}

const DirectoryObject *findObjectByDn(const QList<DirectoryObject> &objects,
                                      const QString &dn)
{
    for (const DirectoryObject &object : objects)
        if (object.id.compare(dn, Qt::CaseInsensitive) == 0)
            return &object;
    return nullptr;
}

const DirectoryObject *findObjectBySam(const QList<DirectoryObject> &objects,
                                       const QString &account)
{
    for (const DirectoryObject &object : objects)
        if (object.attributes.value(QStringLiteral("sAMAccountName"))
                .compare(account, Qt::CaseInsensitive) == 0)
            return &object;
    return nullptr;
}

const DirectoryObject *findObjectByUpn(const QList<DirectoryObject> &objects,
                                       const QString &upn)
{
    for (const DirectoryObject &object : objects)
        if (object.attributes.value(QStringLiteral("userPrincipalName"))
                .compare(upn, Qt::CaseInsensitive) == 0)
            return &object;
    return nullptr;
}

// One name through the offered \u2192 desired translation (MS-DRSR 4.1.13).
// DCSync uses it to turn an account name into the GUID its GetNCChanges pNC
// addresses, and the console to print canonical forms.
struct CrackOutcome {
    quint32 status = kDsStatusOk;
    QString domain;
    QString name;
};

CrackOutcome crackName(const QList<DirectoryObject> &objects,
                       const Samr::Config &config, const QString &dnsDomain,
                       quint32 offered, quint32 desired, quint32 flags,
                       const QString &input)
{
    const bool syntacticOnly = (flags & 0x1u) != 0;
    CrackOutcome outcome;
    outcome.domain = dnsDomain;
    outcome.name = input;
    quint32 status = kDsStatusOk;
    const DirectoryObject *object = nullptr;
    QString dn;

    // Stage one: the offered format resolves to a directory object (or to
    // the domain itself).
    if (offered == kDsNameFqdn) {
        if (input.indexOf(QLatin1Char('=')) < 0) {
            status = kDsStatusResolveError;
        } else {
            QString domain;
            QStringList path;
            dnDomainAndPath(input, &domain, &path);
            if (!domain.isEmpty())
                outcome.domain = domain;
            dn = input;
            object = findObjectByDn(objects, input);
            if (!object && !syntacticOnly)
                status = kDsStatusNotFound;
        }
    } else if (offered == kDsNameCanonical || offered == kDsNameCanonicalEx) {
        if (input.indexOf(QLatin1Char('/')) < 0) {
            status = kDsStatusResolveError;
        } else {
            dn = canonicalToDn(input);
            QString domain;
            QStringList path;
            dnDomainAndPath(dn, &domain, &path);
            if (!domain.isEmpty())
                outcome.domain = domain;
            object = findObjectByDn(objects, dn);
            if (!object && !syntacticOnly)
                status = kDsStatusNotFound;
        }
    } else if (offered == kDsNameNt4 || offered == kDsNameNt4SansDomain
               || offered == kDsNameNt4SansDomainEx) {
        QString account = input;
        if (offered == kDsNameNt4) {
            int sep = input.indexOf(QLatin1Char('\\'));
            if (sep < 0)
                sep = input.indexOf(QLatin1Char('/'));
            if (sep >= 0)
                account = input.mid(sep + 1);
        }
        if (account.isEmpty()) {
            status = kDsStatusResolveError;
        } else {
            object = findObjectBySam(objects, account);
            if (!object)
                object = findObjectByDn(objects, account);
            if (!object)
                for (const DirectoryObject &candidate : objects)
                    if (candidate.name.compare(account, Qt::CaseInsensitive) == 0) {
                        object = &candidate;
                        break;
                    }
            if (object)
                dn = object->id;
            else if (!syntacticOnly)
                status = kDsStatusNotFound;
        }
    } else if (offered == kDsNameUpn) {
        object = findObjectByUpn(objects, input);
        if (!object && input.contains(QLatin1Char('@'))) {
            const QString account = input.left(input.indexOf(QLatin1Char('@')));
            object = findObjectBySam(objects, account);
        }
        if (object)
            dn = object->id;
        else if (!syntacticOnly)
            status = kDsStatusNotFound;
    } else if (offered == kDsNameDisplay) {
        for (const DirectoryObject &candidate : objects) {
            if (candidate.attributes.value(QStringLiteral("displayName"))
                    .compare(input, Qt::CaseInsensitive) == 0
                || candidate.name.compare(input, Qt::CaseInsensitive) == 0) {
                object = &candidate;
                break;
            }
        }
        if (!object)
            object = findObjectBySam(objects, input);
        if (object)
            dn = object->id;
        else if (!syntacticOnly)
            status = kDsStatusNotFound;
    } else if (offered == kDsNameUniqueId) {
        const QUuid guid(input);
        if (guid.isNull()) {
            status = kDsStatusResolveError;
        } else {
            for (const DirectoryObject &candidate : objects)
                if (objectWireGuid(candidate) == guid) {
                    object = &candidate;
                    break;
                }
            if (object)
                dn = object->id;
            else if (!syntacticOnly)
                status = kDsStatusNotFound;
        }
    } else if (offered == kDsNameSid) {
        const QByteArray sid = Ndr::sidFromString(input);
        if (sid.isEmpty()) {
            status = kDsStatusResolveError;
        } else {
            for (const DirectoryObject &candidate : objects) {
                const QByteArray candidateSid = Ndr::sidFromString(
                    candidate.attributes.value(QStringLiteral("objectSid")));
                if (!candidateSid.isEmpty() && candidateSid == sid) {
                    object = &candidate;
                    break;
                }
            }
            if (object)
                dn = object->id;
            else if (!syntacticOnly)
                status = kDsStatusNotFound;
        }
    } else if (offered == kDsNameDnsDomain) {
        outcome.domain = input;
    } else {
        // UNKNOWN, SPN and everything outside this server's vocabulary.
        status = kDsStatusNoSyntacticalMapping;
    }

    // Stage two: render the desired format from what stage one resolved.
    const QString resolvedDn = object ? object->id : dn;
    if (object && !resolvedDn.isEmpty()) {
        QString domain;
        QStringList path;
        dnDomainAndPath(resolvedDn, &domain, &path);
        if (!domain.isEmpty())
            outcome.domain = domain;
    }
    QString account;
    if (object) {
        account = object->attributes.value(QStringLiteral("sAMAccountName"));
        if (account.isEmpty())
            account = object->name;
    }
    switch (desired) {
    case kDsNameFqdn:
        if (!resolvedDn.isEmpty())
            outcome.name = resolvedDn;
        break;
    case kDsNameCanonical:
        if (!resolvedDn.isEmpty())
            outcome.name = dnToCanonical(resolvedDn);
        break;
    case kDsNameCanonicalEx:
        if (!resolvedDn.isEmpty())
            outcome.name = dnToCanonicalEx(resolvedDn);
        break;
    case kDsNameNt4:
    case kDsNameNt4SansDomain:
    case kDsNameNt4SansDomainEx:
        if (object)
            outcome.name = desired == kDsNameNt4
                ? config.netbios + QLatin1Char('\\') + account : account;
        break;
    case kDsNameUniqueId:
        if (object)
            outcome.name = objectWireGuid(*object).toString();
        break;
    case kDsNameUpn:
        if (object) {
            const QString upn =
                object->attributes.value(QStringLiteral("userPrincipalName"));
            outcome.name = upn.isEmpty()
                ? account + QLatin1Char('@') + outcome.domain : upn;
        }
        break;
    case kDsNameDisplay:
        if (object) {
            const QString display =
                object->attributes.value(QStringLiteral("displayName"));
            outcome.name = display.isEmpty() ? object->name : display;
        }
        break;
    case kDsNameDnsDomain:
        outcome.name = outcome.domain;
        break;
    case kDsNameSid:
        if (object) {
            const QString sid =
                object->attributes.value(QStringLiteral("objectSid"));
            if (!sid.isEmpty())
                outcome.name = sid;
        }
        break;
    default:
        break; // the offered name, echoed
    }
    outcome.status = status;
    return outcome;
}

} // namespace

// The batch selection and reply arm encode for DsGetNCChanges. Targeting:
// ulExtendedOp == EXOP_REPL_OBJ addresses one object by the GUID, SID or DN
// the request's pNC carries; a plain cycle pulls the NC above usnvecFrom in
// uSNChanged order, capped at cMaxObjects with fMoreData reporting the rest.
QByteArray DrsServer::drsGetNCChanges(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 version = 0;
    quint32 tag = 0;
    if (!reader.u32(&version) || !reader.u32(&tag))
        return QByteArray();
    if (version != 5 && version != 8 && version != 10)
        return stubReply(kWerrNotSupported);

    // The union arm is a struct whose hyper fields make it 8-aligned: the
    // arm body opens on an 8 boundary after the tag (MS-RPCE 14.2.11).
    reader.align(8);
    QByteArray destDsa;
    QByteArray sourceInvocation;
    quint32 ncReferent = 0;
    if (!reader.bytes(16, &destDsa) || !reader.bytes(16, &sourceInvocation)
        || !reader.u32(&ncReferent))
        return QByteArray();

    quint64 fromUsn[3] = {0, 0, 0};
    for (int i = 0; i < 3; ++i) {
        reader.align(8); // USN (LONGLONG) fields align to 8 (MS-RPCE 14.2)
        if (!reader.u64(&fromUsn[i]))
            return QByteArray();
    }
    quint32 utdReferent = 0;
    if (!reader.u32(&utdReferent))
        return QByteArray();

    quint32 flags = 0;
    quint32 maxObjects = 0;
    quint32 maxBytes = 0;
    quint32 extendedOp = 0;
    if (tag >= 5) {
        if (!reader.u32(&flags) || !reader.u32(&maxObjects) || !reader.u32(&maxBytes)
            || !reader.u32(&extendedOp))
            return QByteArray();
        quint64 fsmo = 0;
        reader.align(8);
        if (!reader.u64(&fsmo))
            return QByteArray();
    }
    if (tag >= 8) {
        quint32 partial = 0;
        quint32 partialEx = 0;
        quint32 prefixCount = 0;
        if (!reader.u32(&partial) || !reader.u32(&partialEx)
            || !reader.u32(&prefixCount) || !reader.u32(&partial))
            return QByteArray();
    }

    // Deferred region: pNC first (the pieces beyond it are not consumed).
    QString ncDn;
    QUuid ncGuid;
    QByteArray ncSidBytes;
    quint32 ncSidLen = 0;
    bool haveNc = false;
    if (tag == 10) {
        quint32 moreFlags = 0;
        if (!reader.u32(&moreFlags))
            return QByteArray();
    }
    if (ncReferent != 0) {
        haveNc = readDsName(&reader, &ncDn, &ncGuid, &ncSidBytes, &ncSidLen);
        if (!haveNc)
            return QByteArray();
    }

    const QList<DirectoryObject> all = directory();

    // The configuration and schema partitions are naming contexts of their own
    // in AD. Their objects hang off the same root DN, so a suffix test alone
    // would sweep them into the domain NC and replicate them as domain data.
    // Only the roots that are *not* the one asked for are foreign: a request
    // for the configuration NC has to be answered with it rather than emptied,
    // which is the difference between a second DC learning the topology and a
    // second DC that never receives a single configuration object.
    QStringList foreignNcs;
    for (const DirectoryObject &object : all) {
        if (!object.id.isEmpty())
            continue;
        for (const QString &key : {QStringLiteral("configurationNamingContext"),
                                   QStringLiteral("schemaNamingContext")}) {
            const QString root = object.attributes.value(key);
            if (root.isEmpty() || (!ncDn.isEmpty() && root.compare(ncDn, Qt::CaseInsensitive) == 0))
                continue;
            if (!foreignNcs.contains(root, Qt::CaseInsensitive))
                foreignNcs.append(root);
        }
    }
    // The two roots are published on the root DSE, but a store is not required
    // to carry that object for the tree to have the partitions in it: AD names
    // them by convention under the forest root, so they are also recognised by
    // name. Without this a partner that publishes no root DSE has its
    // configuration partition served as domain data to every domain cycle and
    // still never receives it as the NC it is.
    if (!baseDn().isEmpty()) {
        const QString configurationRoot = QStringLiteral("CN=Configuration,%1").arg(baseDn());
        const QString schemaRoot = QStringLiteral("CN=Schema,%1").arg(configurationRoot);
        for (const QString &root : {configurationRoot, schemaRoot}) {
            if (!ncDn.isEmpty() && root.compare(ncDn, Qt::CaseInsensitive) == 0)
                continue;
            if (foreignNcs.contains(root, Qt::CaseInsensitive))
                continue;
            for (const DirectoryObject &object : all) {
                if (!object.id.isEmpty()
                    && (object.id.compare(root, Qt::CaseInsensitive) == 0
                        || object.id.endsWith(QLatin1Char(',') + root, Qt::CaseInsensitive))) {
                    foreignNcs.append(root);
                    break;
                }
            }
        }
    }
    // Every naming context root other than the one asked for is foreign. The
    // root DSE lists them all in namingContexts, and each NC head says so in
    // instanceType (IT_NC_HEAD, 0x1; 0x4 is IT_WRITE and most objects carry
    // it — Samba 4.24.7 libds/common/flags.h:152-154). The DNS application partitions
    // (DomainDnsZones, ForestDnsZones) sit under the domain's root DN, so a
    // suffix test alone swept them into the domain NC reply and sent a
    // DomainDnsZones object whose parent the destination does not hold in the
    // domain partition; Samba refused the commit with
    // WERR_DS_DRA_MISSING_PARENT (Box B 8137152796). An ancestor of the
    // requested NC is never foreign: a schema or configuration cycle runs
    // through the domain's root DN.
    const QString servedNc = ncDn.isEmpty() ? QString(baseDn()) : ncDn;
    const auto isForeignRoot = [&ncDn, &servedNc](const QString &root) {
        if (root.isEmpty())
            return false;
        if (!ncDn.isEmpty() && root.compare(ncDn, Qt::CaseInsensitive) == 0)
            return false;
        if (!servedNc.isEmpty()
            && servedNc.endsWith(QLatin1Char(',') + root, Qt::CaseInsensitive))
            return false;
        return true;
    };
    for (const DirectoryObject &object : all) {
        if (!object.id.isEmpty()) {
            bool ok = false;
            const quint32 instanceType =
                object.attributes.value(QStringLiteral("instanceType")).toUInt(&ok);
            if (ok && (instanceType & 0x00000001u) != 0 && isForeignRoot(object.id)
                && !foreignNcs.contains(object.id, Qt::CaseInsensitive))
                foreignNcs.append(object.id);
            continue;
        }
        const QStringList roots = object.attributes.value(QStringLiteral("namingContexts"))
                                      .split(QLatin1Char(';'), Qt::SkipEmptyParts);
        for (const QString &part : roots) {
            const QString root = part.trimmed();
            if (isForeignRoot(root)
                && !foreignNcs.contains(root, Qt::CaseInsensitive))
                foreignNcs.append(root);
        }
    }

    // Target resolution: GUID first, then SID, then DN. An empty pNC or a
    // bare-NC DSNAME means the whole domain NC.
    const bool targeted = extendedOp == kExopReplObj
        && (!ncDn.isEmpty() || !ncGuid.isNull() || ncSidLen != 0);
    QList<QPair<quint64, DirectoryObject>> changed;
    if (targeted) {
        for (const DirectoryObject &object : all) {
            if (!ncGuid.isNull()) {
                if (objectWireGuid(object) != ncGuid)
                    continue;
            } else if (ncSidLen != 0) {
                const QByteArray objectSid =
                    Ndr::sidFromString(object.attributes.value(QLatin1String("objectSid")));
                if (objectSid.left(int(ncSidLen)) != ncSidBytes.left(int(ncSidLen)))
                    continue;
            } else if (!ncDn.isEmpty()
                       && object.id.compare(ncDn, Qt::CaseInsensitive) != 0) {
                continue;
            }
            changed.append(qMakePair(storeUsn(object), object));
        }
    } else {
        for (const DirectoryObject &object : all) {
            if (!ncDn.isEmpty() && object.id != ncDn
                && !object.id.endsWith(QLatin1Char(',') + ncDn, Qt::CaseInsensitive))
                continue;
            bool foreign = false;
            for (const QString &root : foreignNcs) {
                if (object.id.compare(root, Qt::CaseInsensitive) == 0
                    || object.id.endsWith(QLatin1Char(',') + root, Qt::CaseInsensitive)) {
                    foreign = true;
                    break;
                }
            }
            if (foreign)
                continue;
            const quint64 usn = storeUsn(object);
            if (usn > fromUsn[0])
                changed.append(qMakePair(usn, object));
        }
        std::sort(changed.begin(), changed.end(),
                  [](const QPair<quint64, DirectoryObject> &a,
                     const QPair<quint64, DirectoryObject> &b) {
                      return a.first < b.first;
                  });
    }

    // cMaxObjects cuts the cycle; fMoreData tells the partner to come back.
    const quint32 cap = maxObjects == 0 ? kDefaultBatchCap : maxObjects;
    bool capped = false;
    if (changed.count() > int(cap)) {
        capped = true;
        while (changed.count() > int(cap))
            changed.removeLast();
    }

    // The reply arm: V6 shape for V8/V10 requests, V1 for V5, spine then
    // deferred bodies (pNC, vector, prefix table, object chain).
    const quint32 outVersion = version >= 8 ? 6u : 1u;
    const quint32 ret = targeted ? kExtRetSuccess : kExtRetNone;
    const QUuid invocation = m_invocationId.isNull()
        ? Drs::invocationId(m_config.domainSid, dsaName())
        : m_invocationId;
    const QUuid sourceDsa = m_sourceDsaGuid.isNull()
        ? Drs::sourceDsaGuid(m_config.domainSid, dsaName())
        : m_sourceDsaGuid;
    const QString replyNcDn = servedNc;
    // What a stock DC reports in cNumNcSizeObjectsc: the objects of this NC,
    // not the whole store's.
    quint32 ncObjectCount = 0;
    for (const DirectoryObject &object : all) {
        if (object.id.isEmpty())
            continue;
        if (!replyNcDn.isEmpty() && object.id.compare(replyNcDn, Qt::CaseInsensitive) != 0
            && !object.id.endsWith(QLatin1Char(',') + replyNcDn, Qt::CaseInsensitive))
            continue;
        bool foreign = false;
        for (const QString &root : foreignNcs) {
            if (object.id.compare(root, Qt::CaseInsensitive) == 0
                || object.id.endsWith(QLatin1Char(',') + root, Qt::CaseInsensitive)) {
                foreign = true;
                break;
            }
        }
        if (!foreign)
            ++ncObjectCount;
    }

    // Renders the reply for the first `count` changes. storeUsn() keeps an
    // object with no real uSNChanged below the store's own USN space (writing
    // starts at 1001), so the highest value in the batch is always a safe
    // cursor: it can never sit above a change written later.
    const auto buildReply = [&](int count, bool moreData) -> QByteArray {
        QList<DirectoryObject> batch;
        for (int i = 0; i < count; ++i)
            batch.append(changed.at(i).second);
        const quint64 deliveredUsn =
            batch.isEmpty() ? fromUsn[0] : changed.at(count - 1).first;

        // The object chain is rendered first: cNumBytes reports the size of the
        // returned object data, and the chain goes out as the arm's last body.
        Referents refs;
        Node chain;
        quint32 numBytes = 0;
        if (!batch.isEmpty()) {
            // The chain is rooted at the NC the request named, not always at the
            // domain: a configuration-NC cycle lists configuration objects under
            // the configuration root.
            chain = chainElement(0, batch, all, replyNcDn, invocation, refs);
            QByteArray chainBytes;
            flatten(chain, chainBytes, 0);
            numBytes = quint32(chainBytes.size());
        }

        Node arm;
        arm.spine.append(guidPiece(sourceDsa)); // uuidDsaObjSrc
        arm.spine.append(guidPiece(invocation)); // uuidInvocIdSrc
        arm.spine.append(u32Piece(haveNc || targeted ? refs.take() : 0)); // pNC ref
        for (int i = 0; i < 3; ++i) // usnvecFrom echoes the request
            arm.spine.append(u64Piece(fromUsn[i]));
        arm.spine.append(u64Piece(deliveredUsn)); // usnvecTo.usnHighObjUpdate
        arm.spine.append(u64Piece(0));            // usnReserved
        arm.spine.append(u64Piece(deliveredUsn)); // usnHighPropUpdate
        arm.spine.append(u32Piece(refs.take())); // pUpToDateVecSrc
        arm.spine.append(u32Piece(kPrefixEntryCount)); // PrefixTableSrc.PrefixCount
        arm.spine.append(u32Piece(refs.take())); // pPrefixEntry
        arm.spine.append(u32Piece(ret));         // ulExtendedRet
        arm.spine.append(u32Piece(quint32(batch.count())));
        arm.spine.append(u32Piece(numBytes));    // cNumBytes
        arm.spine.append(u32Piece(batch.isEmpty() ? 0 : refs.take())); // pObjects
        arm.spine.append(u32Piece(moreData ? 1u : 0u));                // fMoreData
        if (outVersion == 6) {
            arm.spine.append(u32Piece(ncObjectCount));       // cNumNcSizeObjectsc
            arm.spine.append(u32Piece(0u));                   // cNumNcSizeValues
            arm.spine.append(u32Piece(0u));                   // cNumValues
            arm.spine.append(u32Piece(0u));                   // rgValues: none
            arm.spine.append(u32Piece(0u));                   // dwDRSError
        }

        if (haveNc)
            arm.children.append(dsNameNode(replyNcDn,
                                           objectGuidFor(replyNcDn),
                                           m_config.domainSid));
        arm.children.append(outVersion == 6
            ? uptodatenessNode(invocation, deliveredUsn)
            : uptodatenessV1Node(invocation, deliveredUsn));
        arm.children.append(prefixTableNode(refs));
        if (!batch.isEmpty())
            arm.children.append(chain);

        // The response: pdwOutVersion, the DRS_MSG_GETCHGREPLY union (tag, arm),
        // then the call's trailing ErrorCode.
        QByteArray armBytes;
        flatten(arm, armBytes, 0);
        Ndr::Writer writer;
        writer.u32(outVersion); // pdwOutVersion
        writer.u32(outVersion); // pmsgOut union tag
        writer.bytes(armBytes);
        writer.u32(kWerrOk);    // ErrorCode
        return writer.take();
    };

    QByteArray reply = buildReply(changed.count(), capped);
    // cMaxBytes (max_ndr_size) bounds the reply the partner can take: cut the
    // batch until the rendered reply fits and flag fMoreData so it comes back.
    // A capped reply that fits is left as it is.
    if (maxBytes != 0 && reply.size() > int(maxBytes) && !changed.isEmpty()) {
        int low = 0;
        int high = changed.count();
        while (low < high) {
            const int mid = (low + high + 1) / 2;
            if (buildReply(mid, true).size() <= int(maxBytes))
                low = mid;
            else
                high = mid - 1;
        }
        // At least one object is returned when the list is not empty, so the
        // partner's cursor always advances even if one object alone is over
        // the cap.
        const int fit = qMax(1, low);
        const bool more = fit < changed.count() || capped;
        reply = buildReply(fit, more);
    }
    return reply;
}

// DsBind (opnum 0): returns the handle every other call of the session
// carries, plus the extension words that shape the GetNCChanges conversation.
QByteArray DrsServer::drsBind(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    bool haveClientDsa = false;
    if (!reader.referent(&haveClientDsa))
        return QByteArray();
    if (haveClientDsa) {
        QByteArray clientDsa;
        if (!reader.bytes(16, &clientDsa))
            return QByteArray();
    }
    bool haveExt = false;
    if (!reader.referent(&haveExt))
        return QByteArray();
    if (haveExt) {
        quint32 cb = 0;
        if (!reader.u32(&cb))
            return QByteArray();
        quint32 rgbCount = 0;
        if (!reader.u32(&rgbCount))
            return QByteArray();
        if (rgbCount > 4096 || !reader.skip(int(rgbCount)))
            return QByteArray();
    }

    // DRS_EXTENSIONS_INT (MS-DRSR 5.39): the dwFlags word advertises exactly
    // the request/reply shapes this server serves, nothing else.
    QByteArray ext;
    putLe32(ext, 0x25100000u);   // GETCHGREQ V5/V8/V10, GETCHGREPLY V6
    for (int i = 0; i < 16; ++i) // SiteObjGuid
        ext.append(char(0));
    putLe32(ext, 0u);            // Pid
    putLe32(ext, 0u);            // dwReplEpoch
    putLe32(ext, 0u);            // dwFlagsExt
    for (int i = 0; i < 16; ++i) // ConfigObjGuid
        ext.append(char(0));
    putLe32(ext, 0u);            // dwExtCaps

    const QUuid handle = QUuid::createUuid();
    m_handles.insert(handle, QString());

    Ndr::Writer writer;
    writer.u32(0x00020000u);         // ppextServer referent: non-null
    writer.u32(quint32(ext.size())); // DRS_EXTENSIONS.cb
    writer.u32(quint32(ext.size())); // rgb max_count (conformant array)
    writer.bytes(ext);
    writer.bytes(guidBytes(handle)); // phDrs: 16-byte UUID + 4-byte pad
    writer.bytes(QByteArray(4, '\0'));
    writer.u32(kWerrOk);             // ErrorCode
    return writer.take();
}

// DsUnbind (opnum 1): retires the handle the stub carries.
QByteArray DrsServer::drsUnbind(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    const QUuid handle = guidFromBytes(handleBytes);
    const bool ok = m_handles.contains(handle);
    if (ok)
        m_handles.remove(handle);

    Ndr::Writer writer;
    writer.bytes(handleBytes); // phDrs echo
    writer.u32(ok ? kWerrOk : kWerrInvalidHandle);
    return writer.take();
}

// DsReplicaSync (opnum 2): a peer asking this DSA to pull now. The reply is
// only an acknowledgement, so acknowledging without pulling would be a lie a
// peer cannot see; the pull itself is served by DsGetNCChanges after the
// daemon drives its agent.
//
// The call names one naming context, but where the body carries that name has
// not been measured here yet — there is no captured stub for this opnum, and
// writing one from the IDL is how a reader ends up agreeing with itself. Only
// the handle is read, so the pull it triggers covers every naming context this
// DC replicates: a superset of the one named, with the USN cursors making the
// extra ones cost nothing. The signal carries no name for the same reason.
QByteArray DrsServer::drsReplicaSync(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);
    emit requestReceived(QStringLiteral("DsReplicaSync asks for a pull"));
    emit replicaSyncRequested();
    return stubReply(kWerrOk);
}

// A deferred `[string] WCHAR *` (MS-DRSR 4.1.28 source_dsa_address): the count
// with its terminator, then the characters. A peer marshalling it as a
// conformant varying array puts the offset word first instead; both are read,
// since that offset is always zero here and a real first character never is.
bool readDeferredString(Ndr::Reader *reader, QString *text)
{
    quint32 count = 0;
    if (!reader->u32(&count) || count == 0 || count > 8192)
        return false;
    quint32 word = 0;
    if (!reader->u32(&word))
        return false;
    QByteArray chars;
    if (word == 0) {
        quint32 actual = 0;
        if (!reader->u32(&actual) || actual == 0 || actual > count)
            return false;
        if (!reader->bytes(int(actual) * 2, &chars))
            return false;
    } else {
        // The word just read is the first two characters; the reader replaces
        // its output buffer, so it is written before the rest is appended.
        QByteArray rest;
        if (!reader->bytes(int(count) * 2 - 4, &rest))
            return false;
        putLe32(chars, word);
        chars.append(rest);
    }
    reader->align(4);
    QString value = QString::fromUtf16(reinterpret_cast<const char16_t *>(chars.constData()),
                                       int(chars.size() / 2));
    while (value.endsWith(QChar(u'\0')))
        value.chop(1);
    if (value.isEmpty())
        return false;
    *text = value;
    return true;
}

// DsReplicaAdd (opnum 5): register a replication source for a naming context.
// AD keeps the source in the NC's repsFrom and its DRA pulls from it; here the
// link is recorded and announced, so the daemon's agent takes it up rather than
// the call being acknowledged and forgotten.
QByteArray DrsServer::drsReplicaAdd(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 level = 0;
    if (!reader.u32(&level))
        return QByteArray();
    if (level != 1 && level != 2)
        return stubReply(kWerrNotSupported);

    quint32 ncReferent = 0;
    quint32 sourceReferent = 0;
    quint32 transportReferent = 0;
    quint32 addressReferent = 0;
    if (!reader.u32(&ncReferent))
        return QByteArray();
    if (level == 2 && (!reader.u32(&sourceReferent) || !reader.u32(&transportReferent)))
        return QByteArray();
    if (!reader.u32(&addressReferent))
        return QByteArray();
    QByteArray schedule;
    if (!reader.bytes(84, &schedule))
        return QByteArray();
    quint32 options = 0;
    if (!reader.u32(&options))
        return QByteArray();

    QString ncDn;
    QUuid ncGuid;
    QByteArray ncSid;
    quint32 ncSidLen = 0;
    if (ncReferent != 0 && !readDsName(&reader, &ncDn, &ncGuid, &ncSid, &ncSidLen))
        return stubReply(kWerrNotSupported);

    // Level 2 also defers the source DSA and transport DSNAMEs. The address is
    // what the pull uses, but the source DSA's GUID is what DsReplicaMod
    // addresses this link by, so it is kept instead of walked past.
    QUuid sourceDsa;
    QString sourceDsaDn;
    if (sourceReferent != 0) {
        QByteArray ignoredSid;
        quint32 ignoredSidLen = 0;
        if (!readDsName(&reader, &sourceDsaDn, &sourceDsa, &ignoredSid, &ignoredSidLen))
            return stubReply(kWerrNotSupported);
    }
    if (transportReferent != 0) {
        QString ignoredDn;
        QUuid ignoredGuid;
        QByteArray ignoredSid;
        quint32 ignoredSidLen = 0;
        if (!readDsName(&reader, &ignoredDn, &ignoredGuid, &ignoredSid, &ignoredSidLen))
            return stubReply(kWerrNotSupported);
    }

    QString address;
    if (addressReferent != 0 && !readDeferredString(&reader, &address))
        return stubReply(kWerrNotSupported);
    if (address.isEmpty())
        return stubReply(kWerrNotSupported);

    const QString nc = ncDn.isEmpty() ? baseDn() : ncDn;
    if (nc.compare(baseDn(), Qt::CaseInsensitive) != 0)
        return stubReply(kWerrNotSupported); // only this NC is served here

    addReplicaSource(ReplicaSource{nc, address, options, sourceDsa, sourceDsaDn, schedule});
    emit requestReceived(QStringLiteral("DsReplicaAdd(%1) for %2").arg(address, nc));
    return stubReply(kWerrOk);
}

void DrsServer::addReplicaSource(const ReplicaSource &source)
{
    for (const ReplicaSource &known : m_replicaSources) {
        if (known.address.compare(source.address, Qt::CaseInsensitive) == 0
            && known.ncDn.compare(source.ncDn, Qt::CaseInsensitive) == 0)
            return;
    }
    m_replicaSources.append(source);
    emit replicaSourceAdded(source.address, source.ncDn);
}

// The deferred `[string]` octet array DsReplicaDel carries (MS-DRSR 4.1.20,
// source_dsa_address): max count, offset, actual count, then UTF-8 bytes with
// their terminator. It is a byte string, not the wide string DsReplicaAdd
// takes, so it is decoded separately.
bool readDeferredUtf8(Ndr::Reader *reader, QString *text)
{
    quint32 maxCount = 0;
    quint32 offset = 0;
    quint32 actual = 0;
    if (!reader->u32(&maxCount) || !reader->u32(&offset) || !reader->u32(&actual))
        return false;
    if (maxCount == 0 || maxCount > 8192 || offset > maxCount || actual == 0 || actual > maxCount)
        return false;
    QByteArray bytes;
    if (!reader->bytes(int(actual), &bytes))
        return false;
    reader->align(4);
    const int end = bytes.indexOf('\0');
    const QString value = QString::fromUtf8(end >= 0 ? bytes.left(end) : bytes);
    if (value.isEmpty())
        return false;
    *text = value;
    return true;
}

// DsReplicaDel (opnum 6): retire a replication source by its address, the
// counterpart of DsReplicaAdd. AD matches the repsFrom value by serverAddress
// and reports ERROR_DS_DRA_NO_REPLICA when there is none; a request to expunge
// the whole NC (DRS_NO_SOURCE) is refused here rather than half-done, and the
// UpdateRefs notification AD then sends to the peer is not yet made.
QByteArray DrsServer::drsReplicaDel(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 level = 0;
    if (!reader.u32(&level))
        return QByteArray();
    if (level != 1)
        return stubReply(kWerrDrsInvalidParameter);
    quint32 ncReferent = 0;
    quint32 addressReferent = 0;
    quint32 options = 0;
    if (!reader.u32(&ncReferent) || !reader.u32(&addressReferent) || !reader.u32(&options))
        return QByteArray();
    if (ncReferent == 0 || addressReferent == 0)
        return stubReply(kWerrDrsInvalidParameter);
    if ((options & ~kReplicaDelOptions) != 0)
        return stubReply(kWerrDrsInvalidParameter);
    if ((options & kDrsNoSourceOption) != 0)
        return stubReply(kWerrNotSupported); // expunging an NC is not implemented

    QString ncDn;
    QUuid ncGuid;
    QByteArray ncSid;
    quint32 ncSidLen = 0;
    if (!readDsName(&reader, &ncDn, &ncGuid, &ncSid, &ncSidLen))
        return stubReply(kWerrDrsBadNc);
    if (ncDn.compare(baseDn(), Qt::CaseInsensitive) != 0)
        return stubReply(kWerrDrsBadNc);

    QString address;
    if (!readDeferredUtf8(&reader, &address))
        return stubReply(kWerrDrsInvalidParameter);

    for (int i = 0; i < m_replicaSources.size(); ++i) {
        const ReplicaSource &known = m_replicaSources.at(i);
        if (known.ncDn.compare(ncDn, Qt::CaseInsensitive) == 0
            && known.address.compare(address, Qt::CaseInsensitive) == 0) {
            m_replicaSources.removeAt(i);
            emit requestReceived(QStringLiteral("DsReplicaDel(%1) for %2").arg(address, ncDn));
            emit replicaSourceRemoved(address, ncDn);
            return stubReply(kWerrOk);
        }
    }
    return stubReply(kWerrDrsNoReplica);
}

// DsReplicaMod (opnum 7): change one property of a registered source rather
// than retiring and re-adding it. MS-DRSR keys the repsFrom value by the source
// DSA's GUID and reports ERROR_DS_DRA_NO_REPLICA when nothing matches; the
// modify_fields mask names what changes, so every field the caller did not ask
// for keeps its stored value. A source registered at level 1 of DsReplicaAdd
// has no GUID to match on, so an address match is accepted for it.
//
// DRS_UPDATE_SCHEDULE is recorded and reported, and it now gates the pull when
// the link carries DRSUAPI_DRS_PER_SYNC: ReplicationAgent decodes the
// REPLTIMES bits and the daemon arms its next cycle to the next allowed slot.
QByteArray DrsServer::drsReplicaMod(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 level = 0;
    if (!reader.u32(&level))
        return QByteArray();
    if (level != 1)
        return stubReply(kWerrDrsInvalidParameter);

    quint32 ncReferent = 0;
    QByteArray sourceGuidBytes;
    quint32 addressReferent = 0;
    QByteArray schedule;
    quint32 replicaFlags = 0;
    quint32 modifyFields = 0;
    quint32 options = 0;
    if (!reader.u32(&ncReferent) || !reader.bytes(16, &sourceGuidBytes)
        || !reader.u32(&addressReferent) || !reader.bytes(84, &schedule)
        || !reader.u32(&replicaFlags) || !reader.u32(&modifyFields)
        || !reader.u32(&options))
        return QByteArray();
    if (ncReferent == 0 || addressReferent == 0)
        return stubReply(kWerrDrsInvalidParameter);
    if ((modifyFields & ~kDrsUpdateAll) != 0 || modifyFields == 0)
        return stubReply(kWerrDrsInvalidParameter);
    // The trailing DRS_OPTIONS describes how the call is performed; this server
    // has no meaning for any bit there on this method, so it refuses rather
    // than accepting a request whose behaviour it would not honour.
    if (options != 0)
        return stubReply(kWerrNotSupported);

    QString ncDn;
    QUuid ncGuid;
    QByteArray ncSid;
    quint32 ncSidLen = 0;
    if (!readDsName(&reader, &ncDn, &ncGuid, &ncSid, &ncSidLen))
        return stubReply(kWerrDrsBadNc);
    if (ncDn.compare(baseDn(), Qt::CaseInsensitive) != 0)
        return stubReply(kWerrDrsBadNc);

    QString address;
    if (!readDeferredString(&reader, &address))
        return stubReply(kWerrDrsInvalidParameter);

    const QUuid sourceDsa = guidFromBytes(sourceGuidBytes);
    int index = -1;
    for (int i = 0; i < m_replicaSources.size() && index < 0; ++i) {
        const ReplicaSource &known = m_replicaSources.at(i);
        if (known.ncDn.compare(ncDn, Qt::CaseInsensitive) != 0)
            continue;
        // A request that names a source DSA must match it: the address is the
        // new value when DRS_UPDATE_ADDRESS is set, so it cannot identify the
        // link. Only a request with no GUID falls back to the address, which
        // is all a level-1 DsReplicaAdd leaves to match on.
        if (!sourceDsa.isNull()) {
            if (!known.sourceDsa.isNull() && known.sourceDsa == sourceDsa)
                index = i;
        } else if (known.address.compare(address, Qt::CaseInsensitive) == 0) {
            index = i;
        }
    }
    if (index < 0)
        return stubReply(kWerrDrsNoReplica);

    ReplicaSource &link = m_replicaSources[index];
    const QString previousAddress = link.address;
    if ((modifyFields & kDrsUpdateAddress) != 0)
        link.address = address;
    if ((modifyFields & kDrsUpdateFlags) != 0)
        link.options = replicaFlags;
    if ((modifyFields & kDrsUpdateSchedule) != 0)
        link.schedule = schedule;

    emit requestReceived(QStringLiteral("DsReplicaMod(%1) for %2").arg(link.address, ncDn));
    // Both addresses travel: the daemon only retargets its pull when the link
    // it is actually using changed, not when some other link was edited.
    emit replicaSourceModified(previousAddress, link.address, ncDn);
    return stubReply(kWerrOk);
}

// DsReplicaGetInfo (opnum 19): the read side of the topology calls. MS-DRSR
// answers NEIGHBORS out of drsuapi_DsReplicaNeighbourCtr, whose members are the
// naming context, the source DSA's DN and GUID, the address and the replica
// flags. That structure has no schedule member, so the schedule this server
// records is not part of this reply. No per-link sync history is kept either,
// which is why the USNs, timestamps and failure counters are zero: a zero here
// means unmeasured, not a successful sync at the epoch.
QByteArray DrsServer::drsReplicaGetInfo(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 level = 0;
    if (!reader.u32(&level))
        return QByteArray();
    if (level != 1 && level != 2)
        return stubReply(kWerrDrsInvalidParameter);

    quint32 requestReferent = 0;
    if (!reader.u32(&requestReferent) || requestReferent == 0)
        return stubReply(kWerrDrsInvalidParameter);

    quint32 infoType = 0;
    quint32 objectDnReferent = 0;
    QByteArray sourceGuidBytes;
    if (!reader.u32(&infoType) || !reader.u32(&objectDnReferent)
        || !reader.bytes(16, &sourceGuidBytes))
        return QByteArray();

    // Level 2 adds the metadata filters. They select nothing for NEIGHBORS, but
    // their bodies still sit on the wire after the fixed part.
    quint32 attributeReferent = 0;
    quint32 valueReferent = 0;
    if (level == 2) {
        quint32 flags = 0;
        quint32 enumerationContext = 0;
        if (!reader.u32(&flags) || !reader.u32(&attributeReferent)
            || !reader.u32(&valueReferent) || !reader.u32(&enumerationContext))
            return QByteArray();
    }

    QString objectDn;
    if (objectDnReferent != 0 && !readDeferredString(&reader, &objectDn))
        return stubReply(kWerrDrsInvalidParameter);
    for (const quint32 referent : {attributeReferent, valueReferent}) {
        if (referent == 0)
            continue;
        QString ignored;
        if (!readDeferredString(&reader, &ignored))
            return stubReply(kWerrDrsInvalidParameter);
    }

    // DRSUAPI_DS_REPLICA_INFO_NEIGHBORS is the only view this server holds; the
    // cursor, metadata and failure views are not tracked.
    if (infoType != 0u)
        return stubReply(kWerrNotSupported);
    if (!objectDn.isEmpty() && objectDn.compare(baseDn(), Qt::CaseInsensitive) != 0)
        return stubReply(kWerrDrsBadNc);

    const QUuid filter = guidFromBytes(sourceGuidBytes);
    QList<ReplicaSource> matches;
    for (const ReplicaSource &link : m_replicaSources) {
        if (link.ncDn.compare(baseDn(), Qt::CaseInsensitive) != 0)
            continue;
        if (!filter.isNull() && link.sourceDsa != filter)
            continue;
        matches.append(link);
    }

    // The naming context's own GUID is the store's when the object has one, the
    // same identity every other reply uses for that DN.
    QUuid ncGuid = objectGuidFor(baseDn());
    for (const DirectoryObject &object : directory()) {
        if (object.id.compare(baseDn(), Qt::CaseInsensitive) == 0) {
            ncGuid = objectWireGuid(object);
            break;
        }
    }

    Referents refs;
    Node ctr;
    ctr.spine.append(u32Piece(quint32(matches.size()))); // count
    ctr.spine.append(u32Piece(0u));                      // reserved
    ctr.spine.append(u32Piece(quint32(matches.size()))); // conformant max_count
    for (const ReplicaSource &link : matches) {
        const quint32 ncReferent = refs.take();
        const quint32 sourceDnReferent = link.sourceDsaDn.isEmpty() ? 0u : refs.take();
        const quint32 addressReferent = refs.take();
        ctr.spine.append(u32Piece(ncReferent));
        ctr.spine.append(u32Piece(sourceDnReferent));
        ctr.spine.append(u32Piece(addressReferent));
        ctr.spine.append(u32Piece(0u)); // transport_obj_dn: not tracked
        ctr.spine.append(u32Piece(link.options));
        ctr.spine.append(u32Piece(0u)); // reserved
        ctr.spine.append(guidPiece(ncGuid));
        ctr.spine.append(guidPiece(link.sourceDsa));
        ctr.spine.append(guidPiece(QUuid())); // source_dsa_invocation_id
        ctr.spine.append(guidPiece(QUuid())); // transport_obj_guid
        for (int i = 0; i < 4; ++i)
            ctr.spine.append(u64Piece(0u)); // two USNs and the two times
        ctr.spine.append(u32Piece(0u));     // result_last_attempt
        ctr.spine.append(u32Piece(0u));     // consecutive_sync_failures

        ctr.children.append(lpwstrNode(baseDn()));
        if (sourceDnReferent != 0)
            ctr.children.append(lpwstrNode(link.sourceDsaDn));
        ctr.children.append(lpwstrNode(link.address));
    }

    // The reply: the out info_type, then the union — its discriminant and the
    // counter pointer — and the deferred counter body, then the ErrorCode.
    Node arm;
    arm.spine.append(u32Piece(infoType));
    arm.spine.append(u32Piece(refs.take()));
    arm.children.append(ctr);
    QByteArray armBytes;
    flatten(arm, armBytes, 0);
    Ndr::Writer writer;
    writer.u32(infoType);
    writer.bytes(armBytes);
    writer.u32(kWerrOk);
    return writer.take();
}

// DsReplicaUpdateRefs (opnum 4): a DC announcing that it replicates a naming
// context from this one. AD keeps the announcement on the source DSA as
// repsTo, and it is the call a Samba join makes where this tree used to
// register a link with DsReplicaAdd — the reference implementation names the
// new DSA by its GUID CNAME under _msdcs and never by an address.
//
// Level 1 is what a join sends: the naming context, the destination DSA's GUID,
// the name that resolves to it, and the options word (DRS_ADD_REF |
// DRS_DEL_REF | DRS_WRIT_REP = 0x1c). Higher levels carry shapes nobody sends
// here, so they are refused rather than half-read. The body of the request is
// the one a measured stock-client stub carries, not the one this tree's client
// used to write: Samba puts three words between the level and the GUID and
// spells the naming context with its array header first.
QByteArray DrsServer::drsUpdateRefs(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 level = 0;
    if (!reader.u32(&level))
        return QByteArray();
    if (level != 1)
        return stubReply(kWerrDrsInvalidParameter);

    quint32 ncReferent = 0;
    quint32 nameReferent = 0;
    quint32 leading = 0;
    QByteArray destGuidBytes;
    quint32 options = 0;
    // Samba writes three words between the level and the GUID: a one, then two
    // 0xaef1aef1 filler words standing where the struct's two `[ref]` pointer
    // slots are (drsuapi_DsReplicaUpdateRefsRequest1). Its own reader steps over
    // them without interpreting them, so the values are not checked here: only
    // the positions are, and those come from a captured stub.
    if (!reader.u32(&ncReferent) || !reader.u32(&nameReferent) || !reader.u32(&leading)
        || !reader.bytes(16, &destGuidBytes) || !reader.u32(&options))
        return QByteArray();
    if (ncReferent == 0)
        return stubReply(kWerrDrsInvalidParameter);

    // The naming context's body is the identifier as Samba marshals it, which
    // carries its own array header before the GUID, SID slot and characters;
    // readDsName reads that shape.
    QString ncDn;
    QUuid ncGuid;
    QByteArray ncSid;
    quint32 ncSidLen = 0;
    if (!readDsName(&reader, &ncDn, &ncGuid, &ncSid, &ncSidLen) || ncDn.isEmpty())
        return stubReply(kWerrDrsInvalidParameter);

    // The deferred bodies follow in pointer order: the naming context first,
    // then the destination's name, which is a DOS string of single bytes.
    QString destName;
    if (nameReferent != 0 && !readDeferredByteString(&reader, &destName))
        return stubReply(kWerrDrsInvalidParameter);
    if (destName.isEmpty())
        return stubReply(kWerrDrsInvalidParameter);

    // Only the naming contexts this DC holds can name it as a source.
    const QString schema = QStringLiteral("CN=Schema,CN=Configuration,") + baseDn();
    const QString configuration = QStringLiteral("CN=Configuration,") + baseDn();
    if (ncDn.compare(baseDn(), Qt::CaseInsensitive) != 0
        && ncDn.compare(configuration, Qt::CaseInsensitive) != 0
        && ncDn.compare(schema, Qt::CaseInsensitive) != 0)
        return stubReply(kWerrDrsBadNc);

    ReplicaDestination destination;
    destination.ncDn = ncDn;
    destination.destDsa = guidFromBytes(destGuidBytes);
    destination.destDsaName = destName;
    destination.options = options;
    addReplicaDestination(destination);
    emit requestReceived(
        QStringLiteral("DsReplicaUpdateRefs(%1) replicates %2 from here")
            .arg(destName, ncDn));
    return stubReply(kWerrOk);
}

void DrsServer::addReplicaDestination(const ReplicaDestination &destination)
{
    for (const ReplicaDestination &known : m_replicaDestinations) {
        if (known.destDsa == destination.destDsa
            && known.ncDn.compare(destination.ncDn, Qt::CaseInsensitive) == 0) {
            // A repeat registration of the same pair refreshes the options
            // without announcing a destination that was already known.
            return;
        }
    }
    m_replicaDestinations.append(destination);
    emit replicaDestinationAdded(destination.ncDn, destination.destDsaName);
}

// DsGetDomainControllerInfo (opnum 16): this DC described at the requested
// info level (MS-DRSR 4.1.5). The DCSync flow reads level 2 for the DSA GUID
// it addresses GetNCChanges with.
QByteArray DrsServer::drsDomainControllerInfo(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 version = 0;
    quint32 tag = 0;
    if (!reader.u32(&version) || !reader.u32(&tag))
        return QByteArray();
    if (version != 1 || tag != 1)
        return stubReply(kWerrNotSupported);

    // V1: Domain (LPWSTR referent), then InfoLevel. The domain string body
    // is deferred past the arm; this is a single-DC directory, so the answer
    // does not depend on which domain name the caller spelled.
    quint32 domainReferent = 0;
    quint32 infoLevel = 0;
    if (!reader.u32(&domainReferent) || !reader.u32(&infoLevel))
        return QByteArray();

    const bool supported = infoLevel == 1 || infoLevel == 2 || infoLevel == 3
        || infoLevel == 0xffffffffu;
    const quint32 outVersion = supported ? infoLevel : 1u;

    Node arm;
    if (supported && infoLevel != 0xffffffffu) {
        const QString dnsDomain =
            m_dnsDomain.isEmpty() ? m_config.realm.toLower() : m_dnsDomain;
        const QString dcName = dsaName();
        const QString site = QStringLiteral("Default-First-Site-Name");
        const QString configDn = QStringLiteral("CN=Configuration,") + baseDn();
        const QString siteDn =
            QStringLiteral("CN=%1,CN=Sites,%2").arg(site, configDn);
        const QString serverDn =
            QStringLiteral("CN=%1,CN=Servers,%2").arg(dcName, siteDn);
        const QString ntdsDsaDn = QStringLiteral("CN=NTDS Settings,") + serverDn;
        const QString computerDn =
            QStringLiteral("CN=%1,OU=Domain Controllers,%2").arg(dcName, baseDn());
        const QUuid dsaGuid = m_sourceDsaGuid.isNull()
            ? Drs::sourceDsaGuid(m_config.domainSid, dsaName())
            : m_sourceDsaGuid;

        const QString hostName =
            dcName.toLower() + QLatin1Char('.') + dnsDomain;
        QStringList names{dcName, hostName, site};
        if (infoLevel >= 2)
            names << siteDn << computerDn << serverDn << ntdsDsaDn;
        else
            names << computerDn << serverDn;

        Referents refs;
        Node item;
        for (const QString &name : names)
            item.spine.append(u32Piece(refs.take())); // LPWSTR referents
        item.spine.append(u32Piece(1u));              // fIsPdc
        item.spine.append(u32Piece(1u));              // fDsEnabled
        if (infoLevel >= 2)
            item.spine.append(u32Piece(1u));          // fIsGc
        if (infoLevel == 3)
            item.spine.append(u32Piece(0u));          // fIsRodc
        if (infoLevel >= 2) {
            item.spine.append(guidPiece(objectGuidFor(siteDn)));
            item.spine.append(guidPiece(objectGuidFor(computerDn)));
            item.spine.append(guidPiece(objectGuidFor(serverDn)));
            // The NTDS Settings GUID is this DSA itself: the GUID a
            // partner's GetNCChanges addresses, so it agrees with the
            // uuidDsaObjSrc the replication replies stamp.
            item.spine.append(guidPiece(dsaGuid));
        }

        Node array;
        array.spine.append(u32Piece(1u)); // conformant max_count
        for (const Node::Piece &piece : item.spine)
            array.spine.append(piece);
        for (const QString &name : names)
            array.children.append(lpwstrNode(name));

        arm.spine.append(u32Piece(1u));          // cItems
        arm.spine.append(u32Piece(refs.take())); // rItems
        arm.children.append(array);
    } else {
        // The connection-info arm answers with no rows; an unknown level
        // gets the same shape with an error attached.
        arm.spine.append(u32Piece(0u)); // cItems
        arm.spine.append(u32Piece(0u)); // rItems: NULL
    }

    QByteArray armBytes;
    flatten(arm, armBytes, 0);
    Ndr::Writer writer;
    writer.u32(outVersion); // pdwOutVersion
    writer.u32(outVersion); // pmsgOut union tag
    writer.bytes(armBytes);
    writer.u32(supported ? kWerrOk : kWerrNotSupported);
    return writer.take();
}

// DsCrackNames (opnum 12): offered \u2192 desired name translation resolved in the
// same directory (MS-DRSR 4.1.13). The DCSync flow turns an account name
// into the GUID its GetNCChanges pNC addresses.
QByteArray DrsServer::drsCrackNames(const QByteArray &stub)
{
    Ndr::Reader reader(stub);
    QByteArray handleBytes;
    if (!reader.bytes(kDrsHandleSize, &handleBytes))
        return QByteArray();
    if (!m_handles.contains(guidFromBytes(handleBytes)))
        return stubReply(kWerrInvalidHandle);

    quint32 version = 0;
    quint32 tag = 0;
    if (!reader.u32(&version) || !reader.u32(&tag))
        return QByteArray();
    if (version != 1 || tag != 1)
        return stubReply(kWerrNotSupported);

    quint32 codePage = 0;
    quint32 localeId = 0;
    quint32 flags = 0;
    quint32 offered = 0;
    quint32 desired = 0;
    quint32 cNames = 0;
    quint32 namesReferent = 0;
    if (!reader.u32(&codePage) || !reader.u32(&localeId) || !reader.u32(&flags)
        || !reader.u32(&offered) || !reader.u32(&desired) || !reader.u32(&cNames)
        || !reader.u32(&namesReferent))
        return QByteArray();
    Q_UNUSED(codePage);
    Q_UNUSED(localeId);
    Q_UNUSED(cNames);

    // rpNames: a conformant array of LPWSTR referents, then the string
    // bodies in element order (the array's own max_count governs).
    QStringList names;
    if (namesReferent != 0) {
        quint32 maxCount = 0;
        if (!reader.u32(&maxCount) || maxCount > 4096)
            return QByteArray();
        QList<quint32> refs;
        for (quint32 i = 0; i < maxCount; ++i) {
            quint32 ref = 0;
            if (!reader.u32(&ref))
                return QByteArray();
            refs.append(ref);
        }
        for (quint32 ref : refs) {
            if (ref == 0) {
                names.append(QString());
                continue;
            }
            quint32 maximum = 0;
            quint32 offset = 0;
            quint32 actual = 0;
            if (!reader.u32(&maximum) || !reader.u32(&offset)
                || !reader.u32(&actual) || actual > 32768)
                return QByteArray();
            QByteArray chars;
            if (!reader.bytes(int(actual) * 2, &chars))
                return QByteArray();
            QString name = QString::fromUtf16(
                reinterpret_cast<const char16_t *>(chars.constData()), int(actual));
            while (name.endsWith(QChar(u'\0')))
                name.chop(1);
            names.append(name);
        }
    }

    const QList<DirectoryObject> objects = directory();
    const QString dnsDomain =
        m_dnsDomain.isEmpty() ? m_config.realm.toLower() : m_dnsDomain;

    Referents refs;
    Node array;
    // The rItems referent is a conformant array: its max_count precedes the
    // item structs (MS-RPCE 14.3.7.2).
    array.spine.append(u32Piece(quint32(names.count())));
    for (const QString &name : names) {
        const CrackOutcome cracked = crackName(objects, m_config, dnsDomain,
                                               offered, desired, flags, name);
        array.spine.append(u32Piece(cracked.status));
        array.spine.append(u32Piece(refs.take())); // pDomain
        array.spine.append(u32Piece(refs.take())); // pName
        array.children.append(lpwstrNode(cracked.domain));
        array.children.append(lpwstrNode(cracked.name));
    }

    Node result;
    result.spine.append(u32Piece(quint32(names.count()))); // cItems
    result.spine.append(u32Piece(names.isEmpty() ? 0 : refs.take())); // rItems
    if (!names.isEmpty())
        result.children.append(array);

    Node arm;
    arm.spine.append(u32Piece(refs.take())); // pResult
    arm.children.append(result);

    QByteArray armBytes;
    flatten(arm, armBytes, 0);
    Ndr::Writer writer;
    writer.u32(1); // pdwOutVersion
    writer.u32(1); // pmsgOut union tag
    writer.bytes(armBytes);
    writer.u32(kWerrOk);
    return writer.take();
}

namespace Drs {

QString classNameForClassId(quint32 classId)
{
    for (const auto &entry : kClassIds) {
        if (entry.id == classId)
            return QString::fromLatin1(entry.name);
    }
    return QString();
}

// The attribute half of the same reduction. A stock DC's schema partition is
// where the names and oMSyntax values come from; an id outside the table or a
// name the schema does not carry is unnamed, and says so rather than guessing.
QString attributeNameForId(quint32 attid)
{
    const auto it = attributesById().constFind(attid);
    return it == attributesById().constEnd() ? QString() : QString::fromLatin1(it.value()->name);
}

quint32 attributeIdForName(const QString &name)
{
    const auto it = attributesByName().constFind(name.toLower());
    return it == attributesByName().constEnd() ? 0u : it.value()->id;
}

quint8 attributeSyntaxForId(quint32 attid)
{
    const auto it = attributesById().constFind(attid);
    return it == attributesById().constEnd() ? quint8(0) : it.value()->syntax;
}

QList<QPair<quint32, QList<QByteArray>>> addEntryAttributes(const DirectoryObject &object)
{
    return addEntryAttributesBytes(object);
}

quint32 classIdForClass(const QString &className)
{
    for (const auto &entry : kClassIds) {
        if (className.compare(QLatin1String(entry.name), Qt::CaseInsensitive) == 0)
            return entry.id;
    }
    return 0;
}

Rpc::Interface interface()
{
    Rpc::Interface iface;
    // e3514235-4b06-11d1-ab04-00c04fc2dcd2, the DRSUAPI interface, 4.0 — the
    // abstract syntax the reference IDL registers (reference/specs/
    // samba-drsuapi.idl, librpc/idl/drsuapi.idl) and what impacket binds.
    iface.uuid = QByteArray::fromHex("35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2");
    iface.major = 4;
    iface.minor = 0;
    iface.name = QStringLiteral("DRSUAPI");
    // A connect-level DRSUAPI session is not served. Measured against Samba
    // 4.24.7: its server refuses a client that authenticates at level 2, while
    // its own drsuapi client asks for level 5 (packet integrity) and is served,
    // so the floor is per-call integrity rather than privacy — demanding privacy
    // would refuse the stock client. Every call this DC makes seals (DrsClient
    // default level 6), so nothing of ours is below it either.
    iface.minimumAuthLevel = 3;
    return iface;
}

QList<QPair<quint32, QByteArray>> prefixTable()
{
    return prefixEntries();
}

QByteArray partialBinaryOid(const char *oidText)
{
    return berOid(QString::fromLatin1(oidText));
}

QString oidFromAttid(quint32 attid)
{
    return prefixOidFromAttid(attid);
}

quint32 attidFromOid(const QString &oid)
{
    return prefixAttidFromOid(oid);
}

QList<QByteArray> attributeValueBytes(quint32 attid, const QString &text)
{
    return encodeAttributeValues(attid, text);
}

// Stable per-DC identity, derived from the domain SID and DC name so cursors
// and GUID checks survive a restart without a store write.
QUuid invocationId(const QString &domainSid, const QString &dcName)
{
    return monarchyGuidForSeed(QStringLiteral("monarchy-invocation/") + domainSid
                       + QLatin1Char('/') + dcName);
}

QUuid sourceDsaGuid(const QString &domainSid, const QString &dcName)
{
    return monarchyGuidForSeed(QStringLiteral("monarchy-dsa/") + domainSid
                       + QLatin1Char('/') + dcName);
}

QString packReplicaDestination(const ReplicaDestination &destination)
{
    QByteArray packed;
    putLe32(packed, destination.options);
    packed.append(guidBytes(destination.destDsa));
    packed.append(destination.ncDn.toUtf8());
    packed.append('\0');
    packed.append(destination.destDsaName.toUtf8());
    return QString::fromLatin1(packed.toHex());
}

bool unpackReplicaDestination(const QString &value, ReplicaDestination *destination)
{
    const QByteArray packed = QByteArray::fromHex(value.trimmed().toLatin1());
    if (!destination || packed.size() < 21)
        return false;
    destination->options = quint32(quint8(packed.at(0)))
        | (quint32(quint8(packed.at(1))) << 8) | (quint32(quint8(packed.at(2))) << 16)
        | (quint32(quint8(packed.at(3))) << 24);
    destination->destDsa = guidFromBytes(packed.mid(4, 16));
    const int ncEnd = packed.indexOf('\0', 20);
    if (ncEnd < 0)
        return false;
    destination->ncDn = QString::fromUtf8(packed.mid(20, ncEnd - 20));
    destination->destDsaName = QString::fromUtf8(packed.mid(ncEnd + 1));
    return !destination->ncDn.isEmpty() && !destination->destDsaName.isEmpty();
}

} // namespace Drs

DrsServer::DrsServer(QObject *parent) : QObject(parent)
{
    m_rpc = new RpcServer(this);
    m_rpc->setInterface(Drs::interface(), [this](const Rpc::Call &call) {
        return handleCall(call.opnum, call.stub);
    });
    connect(m_rpc, &RpcServer::requestReceived, this, &DrsServer::requestReceived);
}

void DrsServer::setConfig(const Samr::Config &config)
{
    m_config = config;
    if (m_dnsDomain.isEmpty())
        m_dnsDomain = config.realm.toLower();
}

void DrsServer::setDomainNames(const QString &netbios, const QString &serverName,
                               const QString &dnsDomain)
{
    m_config.netbios = netbios;
    m_serverName = serverName;
    m_dnsDomain = dnsDomain;
    // The NTLM CHALLENGE the bind answers with is built by the RPC layer from
    // these names: without them the target info carries no MsvAvDnsComputerName
    // and clients that derive an SPN from it (impacket) abort the handshake.
    m_rpc->setDomainNames(netbios, serverName, dnsDomain);
}

QString DrsServer::dsaName() const
{
    // Without a server name (a bare server in a test) the domain's NetBIOS name
    // is the only name there is; a running DC always sets one.
    return m_serverName.isEmpty() ? m_config.netbios : m_serverName;
}

void DrsServer::setObjectProvider(std::function<QList<DirectoryObject>()> provider)
{
    m_provider = provider;
}

void DrsServer::setAuthenticator(Rpc::Authenticator authenticator)
{
    m_rpc->setAuthenticator(authenticator);
}

void DrsServer::setKerberosAcceptor(Rpc::KerberosAcceptor acceptor,
                                    Rpc::KerberosFinisher finisher)
{
    m_rpc->setKerberosAcceptor(std::move(acceptor), std::move(finisher));
}

bool DrsServer::listen(quint16 port, const QHostAddress &address)
{
    return m_rpc->listen(port, address);
}

void DrsServer::close()
{
    m_rpc->close();
}

bool DrsServer::isListening() const
{
    return m_rpc->isListening();
}

quint16 DrsServer::serverPort() const
{
    return m_rpc->serverPort();
}

QList<DirectoryObject> DrsServer::directory() const
{
    return m_provider ? m_provider() : QList<DirectoryObject>();
}

quint64 DrsServer::storeUsn(const DirectoryObject &object) const
{
    // The store stamps uSNChanged on every write, which is what a replication
    // cursor has to follow — a tombstone is ordered by the USN its deletion was
    // stamped with. An object that arrives without the attribute gets a stable
    // value below the store's own USN space (writing starts at 1001), so it is
    // still delivered but can never push a partner's cursor past a change the
    // store writes later.
    return storeUsnOf(object);
}

QByteArray DrsServer::handleCall(quint16 opnum, const QByteArray &stub)
{
    if (!qEnvironmentVariableIsEmpty("MONARCHY_RPC_TRACE"))
        qWarning("DRS opnum %u stub %s", opnum, stub.toHex().constData());
    switch (opnum) {
    case 0:
        return drsBind(stub);
    case 1:
        return drsUnbind(stub);
    case 3:
        return drsGetNCChanges(stub);
    case 12:
        return drsCrackNames(stub);
    case 16:
        return drsDomainControllerInfo(stub);
    case 2:
        return drsReplicaSync(stub);
    case 4:
        return drsUpdateRefs(stub);
    case 5:
        return drsReplicaAdd(stub);
    case 6:
        return drsReplicaDel(stub);
    case 7:
        return drsReplicaMod(stub);
    case 19:
        return drsReplicaGetInfo(stub);
    default:
        // Only the calls this server implements are described; the rest are
        // refused rather than answered as if understood.
        return stubReply(kWerrNotSupported);
    }
}
