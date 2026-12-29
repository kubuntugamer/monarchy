// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// DRSUAPI (MS-DRSR) conformance, driven the way an independent client reads
// the wire: the bind's advertised extensions, a V8 GetNCChanges answered in
// V6 with its object chain walked field by field, the two lookups a
// DCSync-style client makes first (DsGetDomainControllerInfo level 2 and
// DsCrackNames FQDN -> canonical), and the refusals outside the implemented
// set. Every reply is parsed positionally from its bytes; nothing is taken
// on trust from the server's own structures.

#include <QtTest>

#include "Asn1.h"
#include "Drs.h"
#include "DrsClient.h"
#include "Gss.h"
#include "Krb5.h"
#include "LdapServer.h"
#include "Ndr.h"

namespace {

void appendLe16(QByteArray &out, quint16 value)
{
    out.append(char(value & 0xff));
    out.append(char((value >> 8) & 0xff));
}

void appendLe32(QByteArray &out, quint32 value)
{
    out.append(char(value & 0xff));
    out.append(char((value >> 8) & 0xff));
    out.append(char((value >> 16) & 0xff));
    out.append(char((value >> 24) & 0xff));
}

void appendLe64(QByteArray &out, quint64 value)
{
    appendLe32(out, quint32(value & 0xffffffffu));
    appendLe32(out, quint32(value >> 32));
}

quint32 readLe32(const QByteArray &data, int offset)
{
    if (offset < 0 || offset + 4 > data.size())
        return 0xdeadbeefu;
    return quint32(quint8(data.at(offset))) | (quint32(quint8(data.at(offset + 1))) << 8)
           | (quint32(quint8(data.at(offset + 2))) << 16)
           | (quint32(quint8(data.at(offset + 3))) << 24);
}

quint64 readLe64(const QByteArray &data, int offset)
{
    return quint64(readLe32(data, offset)) | (quint64(readLe32(data, offset + 4)) << 32);
}

// A DsReplicaAdd level-1 request arm built from the reference IDL (MS-DRSR
// 4.1.28, `drsuapi_DsReplicaAddRequest1`): the handle, the level, the two
// referents, the 84-byte schedule and the options word, with the pointed-to
// bodies deferred in referent order.
QByteArray replicaAddRequest(const QByteArray &handle, const QString &ncDn,
                             const QString &address)
{
    QByteArray out = handle;
    appendLe32(out, 1u);              // level
    appendLe32(out, 0x00020004u);     // naming_context referent
    appendLe32(out, 0x00020008u);     // source_dsa_address referent
    out.append(QByteArray(84, '\0')); // schedule[84]
    appendLe32(out, 0u);              // options

    // DSNAME: preCount, structLen, SidLen, GUID, the 28-byte SID slot, NameLen,
    // then the UTF-16 characters with their terminator.
    const quint32 units = quint32(ncDn.size() + 1);
    appendLe32(out, units);
    appendLe32(out, 0u);
    appendLe32(out, 0u);
    out.append(QByteArray(16 + 28, '\0'));
    appendLe32(out, units * 2);
    out.append(Ndr::utf16le(ncDn + QChar(u'\0')));
    while (out.size() % 4 != 0)
        out.append('\0');

    // The address as a [string]: the count with its terminator, then the
    // characters.
    const quint32 addressUnits = quint32(address.size() + 1);
    appendLe32(out, addressUnits);
    out.append(Ndr::utf16le(address + QChar(u'\0')));
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

// A DsReplicaGetInfo level-1 request (`drsuapi_DsReplicaGetInfoRequest1`): the
// handle, the level, the request referent, the info type, the object DN
// referent and the source DSA GUID, then the deferred DN string.
QByteArray replicaGetInfoRequest(const QByteArray &handle, quint32 infoType,
                                 const QString &objectDn, const QByteArray &sourceGuid)
{
    QByteArray out = handle;
    appendLe32(out, 1u);          // level
    appendLe32(out, 0x00020010u); // req referent
    appendLe32(out, infoType);
    appendLe32(out, objectDn.isEmpty() ? 0u : 0x00020011u);
    out.append(sourceGuid.leftJustified(16, '\0', true).left(16));
    if (!objectDn.isEmpty()) {
        const quint32 units = quint32(objectDn.size() + 1);
        appendLe32(out, units);
        appendLe32(out, 0u);
        appendLe32(out, units);
        out.append(Ndr::utf16le(objectDn + QChar(u'\0')));
        while (out.size() % 4 != 0)
            out.append('\0');
    }
    return out;
}

// A level-2 DsReplicaAdd arm (`drsuapi_DsReplicaAddRequest2`): the handle, the
// level, the NC, source-DSA and transport referents, the address referent, the
// schedule and the options, then the deferred bodies. The source DSA's DSNAME
// carries the GUID DsReplicaMod later addresses the link by.
QByteArray replicaAddRequest2(const QByteArray &handle, const QString &ncDn,
                              const QByteArray &sourceGuid, const QString &address)
{
    QByteArray out = handle;
    appendLe32(out, 2u);          // level
    appendLe32(out, 0x00020004u); // naming_context
    appendLe32(out, 0x00020005u); // source_dsa_dn
    appendLe32(out, 0u);          // transport_dn
    appendLe32(out, 0x00020008u); // source_dsa_address
    out.append(QByteArray(84, '\0'));
    appendLe32(out, 0u); // options

    const auto dsName = [&out](const QString &dn, const QByteArray &guid) {
        const quint32 units = quint32(dn.size() + 1);
        appendLe32(out, units);
        appendLe32(out, 0u);
        appendLe32(out, 0u);
        out.append(guid.leftJustified(16, '\0', true).left(16));
        out.append(QByteArray(28, '\0'));
        appendLe32(out, units * 2);
        out.append(Ndr::utf16le(dn + QChar(u'\0')));
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    dsName(ncDn, QByteArray(16, '\0'));
    dsName(QStringLiteral("CN=NTDS Settings,CN=CORPDC2,CN=Servers,CN=Default-First-Site-Name,"
                          "CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com"),
           sourceGuid);

    const quint32 units = quint32(address.size() + 1);
    appendLe32(out, units);
    out.append(Ndr::utf16le(address + QChar(u'\0')));
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

// A DsReplicaMod level-1 request arm (`drsuapi_DsReplicaModRequest1` in the
// reference IDL): the handle, level, the NC referent, the source DSA GUID, the
// address referent, the 84-byte schedule, the replica flags, the modify_fields
// mask and the call options, then the deferred DSNAME and wide address.
QByteArray replicaModRequest(const QByteArray &handle, const QString &ncDn,
                             const QByteArray &sourceGuid, const QString &address,
                             const QByteArray &schedule, quint32 replicaFlags,
                             quint32 modifyFields, quint32 options = 0)
{
    QByteArray out = handle;
    appendLe32(out, 1u);          // level
    appendLe32(out, 0x00020004u); // naming_context referent
    out.append(sourceGuid.leftJustified(16, '\0', true).left(16));
    appendLe32(out, 0x00020008u); // source_dsa_address referent
    out.append(schedule.leftJustified(84, '\0', true).left(84));
    appendLe32(out, replicaFlags);
    appendLe32(out, modifyFields);
    appendLe32(out, options);

    const quint32 units = quint32(ncDn.size() + 1);
    appendLe32(out, units);
    appendLe32(out, 0u);
    appendLe32(out, 0u);
    out.append(QByteArray(16 + 28, '\0'));
    appendLe32(out, units * 2);
    out.append(Ndr::utf16le(ncDn + QChar(u'\0')));
    while (out.size() % 4 != 0)
        out.append('\0');

    const quint32 addressUnits = quint32(address.size() + 1);
    appendLe32(out, addressUnits);
    out.append(Ndr::utf16le(address + QChar(u'\0')));
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

// A DsReplicaDel level-1 request arm (MS-DRSR 4.1.20): the handle, level, the
// two referents and the options, then the deferred DSNAME and the source
// address, which this method carries as a UTF-8 byte string rather than the
// wide string DsReplicaAdd takes.
QByteArray replicaDelRequest(const QByteArray &handle, const QString &ncDn,
                             const QString &address, quint32 options = 0)
{
    QByteArray out = handle;
    appendLe32(out, 1u);              // level
    appendLe32(out, 0x00020004u);     // naming_context referent
    appendLe32(out, 0x00020008u);     // source_dsa_address referent
    appendLe32(out, options);

    const quint32 units = quint32(ncDn.size() + 1);
    appendLe32(out, units);
    appendLe32(out, 0u);
    appendLe32(out, 0u);
    out.append(QByteArray(16 + 28, '\0'));
    appendLe32(out, units * 2);
    out.append(Ndr::utf16le(ncDn + QChar(u'\0')));
    while (out.size() % 4 != 0)
        out.append('\0');

    const QByteArray utf8 = (address + QChar(u'\0')).toUtf8();
    appendLe32(out, quint32(utf8.size())); // max count, terminator included
    appendLe32(out, 0u);                   // offset
    appendLe32(out, quint32(utf8.size())); // actual count
    out.append(utf8);
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

void padTo8(QByteArray &out)
{
    while (out.size() % 8 != 0)
        out.append('\0');
}

void appendGuid(QByteArray &out, const QUuid &guid)
{
    appendLe32(out, guid.data1);
    out.append(char(guid.data2 & 0xffu));
    out.append(char((guid.data2 >> 8) & 0xffu));
    out.append(char(guid.data3 & 0xffu));
    out.append(char((guid.data3 >> 8) & 0xffu));
    for (int i = 0; i < 8; ++i)
        out.append(char(guid.data4[i]));
}

QString readWideString(Ndr::Reader *reader)
{
    quint32 maximum = 0;
    quint32 offset = 0;
    quint32 actual = 0;
    reader->u32(&maximum);
    reader->u32(&offset);
    reader->u32(&actual);
    QByteArray chars;
    if (actual > 65536 || !reader->bytes(int(actual) * 2, &chars))
        return QString();
    QString text = QString::fromUtf16(reinterpret_cast<const char16_t *>(chars.constData()),
                                      int(actual));
    while (text.endsWith(QChar(u'\0')))
        text.chop(1);
    return text;
}

// One element of REPLENTINFLIST as the reply lays it out: the spine, then
// (deeper elements first) this element's DSNAME, attribute block and parent.
struct ChainEntry {
    QString dn;
    quint32 attrCount = 0;
    QByteArray attidsPacked;                    // le32 per ATTR, in wire order
    QHash<quint32, QByteArray> firstValue;      // attid -> first value bytes
    QHash<quint32, QList<QByteArray>> values;   // attid -> every value, in order
    // pMetaDataExt: one drsuapi_DsReplicaMetaData per attribute, in order.
    quint32 metaCount = 0;
    quint32 metaVersion = 0;
    quint64 metaChangeTime = 0;
    QByteArray metaInvocation;
    quint64 metaUsn = 0;
    QByteArray guid;       // ENTINF.pName identifier GUID
    QByteArray parentGuid; // pParentGuid body, empty on the NC head
};

bool walkDsName(Ndr::Reader *reader, QString *dn, QByteArray *guid = nullptr)
{
    quint32 count = 0;
    quint32 structLen = 0;
    quint32 sidLen = 0;
    quint32 nameLen = 0;
    QByteArray idGuid;
    if (!reader->u32(&count) || !reader->u32(&structLen) || !reader->u32(&sidLen)
        || !reader->bytes(16, &idGuid) || !reader->skip(28) || !reader->u32(&nameLen))
        return false;
    if (count > 4096)
        return false;
    QByteArray chars;
    if (!reader->bytes(int(count) * 2, &chars))
        return false;
    reader->align(4); // the next child opens on a boundary
    *dn = QString::fromUtf16(reinterpret_cast<const char16_t *>(chars.constData()),
                             int(count));
    if (dn->endsWith(QChar(u'\0')))
        dn->chop(1);
    if (guid)
        *guid = idGuid;
    return true;
}

bool walkAttrBlock(Ndr::Reader *reader, quint32 declaredCount, ChainEntry *entry)
{
    quint32 maxCount = 0;
    if (!reader->u32(&maxCount) || maxCount != declaredCount)
        return false;
    QVector<QPair<quint32, quint32>> attrs; // attid, valCount
    for (quint32 i = 0; i < maxCount; ++i) {
        quint32 attid = 0;
        quint32 valCount = 0;
        quint32 arrayRef = 0;
        if (!reader->u32(&attid) || !reader->u32(&valCount) || !reader->u32(&arrayRef))
            return false;
        if (arrayRef == 0)
            return false;
        attrs.append(qMakePair(attid, valCount));
        entry->attidsPacked.append(char(attid & 0xff));
        entry->attidsPacked.append(char((attid >> 8) & 0xff));
        entry->attidsPacked.append(char((attid >> 16) & 0xff));
        entry->attidsPacked.append(char((attid >> 24) & 0xff));
    }
    for (const auto &attr : attrs) {
        quint32 count = 0;
        if (!reader->u32(&count) || count != attr.second)
            return false;
        QVector<quint32> lengths;
        for (quint32 i = 0; i < count; ++i) {
            quint32 valueLength = 0;
            quint32 valueRef = 0;
            if (!reader->u32(&valueLength) || !reader->u32(&valueRef))
                return false;
            if (valueRef == 0)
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
            reader->align(4); // the next leaf opens on a boundary
            if (!entry->firstValue.contains(attr.first))
                entry->firstValue.insert(attr.first, value);
            entry->values[attr.first].append(value);
        }
    }
    return true;
}

bool walkChain(Ndr::Reader *reader, QList<ChainEntry> *entries)
{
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
    if (nameRef == 0 || attrCount != 0 && attrBlockRef == 0)
        return false;
    if (nextRef != 0 && !walkChain(reader, entries)) // deeper elements first
        return false;

    ChainEntry entry;
    if (!walkDsName(reader, &entry.dn, &entry.guid))
        return false;
    entry.attrCount = attrCount;
    if (attrCount != 0 && !walkAttrBlock(reader, attrCount, &entry))
        return false;
    if (isNcHead == 0) {
        if (!reader->bytes(16, &entry.parentGuid)) // the parent GUID body
            return false;
    }
    if (metaDataRef != 0) {
        quint32 arrayCount = 0;
        quint32 propCount = 0;
        if (!reader->u32(&arrayCount))
            return false;
        reader->align(8);
        if (!reader->u32(&propCount) || propCount != arrayCount)
            return false;
        reader->align(8);
        entry.metaCount = propCount;
        for (quint32 i = 0; i < propCount; ++i) {
            quint32 version = 0;
            quint64 usn = 0;
            QByteArray stamp;
            QByteArray invocation;
            if (!reader->u32(&version))
                return false;
            reader->align(8);
            if (!reader->bytes(8, &stamp) || !reader->bytes(16, &invocation))
                return false;
            reader->align(8);
            if (!reader->u64(&usn))
                return false;
            if (i == 0) {
                entry.metaVersion = version;
                entry.metaChangeTime = readLe64(stamp, 0);
                entry.metaInvocation = invocation;
                entry.metaUsn = usn;
            }
        }
    }
    entries->append(entry);
    return true;
}

// --- request builders ------------------------------------------------------

QByteArray bindRequest()
{
    QByteArray stub;
    appendLe32(stub, 0x00020000u);   // puuidClientDsa referent
    stub.append(QByteArray(16, '\x11'));
    appendLe32(stub, 0x00020001u);   // pextClient referent
    appendLe32(stub, 52);            // DRS_EXTENSIONS.cb
    appendLe32(stub, 52);            // rgb conformant count
    stub.append(QByteArray(52, '\0'));
    return stub;
}

QByteArray getNcChangesRequest(const QByteArray &handle, const QString &ncDn)
{
    QByteArray stub = handle; // DRS_HANDLE: 20 bytes flat
    appendLe32(stub, 8);      // dwInVersion
    appendLe32(stub, 8);      // pmsgIn tag
    padTo8(stub);             // the V8 arm carries hyper fields
    stub.append(QByteArray(16, '\0')); // uuidDsaObjDest
    stub.append(QByteArray(16, '\0')); // uuidInvocIdSrc
    appendLe32(stub, 0x00020000u);     // pNC referent
    for (int i = 0; i < 3; ++i) {      // usnvecFrom: three LONGLONGs
        padTo8(stub);
        appendLe64(stub, 0);
    }
    appendLe32(stub, 0);     // pUpToDateVecDest: NULL
    appendLe32(stub, 0);     // ulFlags
    appendLe32(stub, 1000);  // cMaxObjects
    appendLe32(stub, 0);     // cMaxBytes
    appendLe32(stub, 0);     // ulExtendedOp: a plain cycle
    padTo8(stub);
    appendLe64(stub, 0);     // liFsmoInfo
    appendLe32(stub, 0);     // pPartialAttrSet: NULL
    appendLe32(stub, 0);     // pPartialAttrSetEx1: NULL
    appendLe32(stub, 0);     // PrefixTableDest.PrefixCount
    appendLe32(stub, 0);     // pPrefixEntry: NULL

    // The deferred pNC DSNAME: conformant character count first, then the
    // struct (MS-RPCE 14.3.7.2).
    const QByteArray chars = Ndr::utf16le(ncDn + QChar(u'\0'));
    appendLe32(stub, quint32(chars.size() / 2));
    appendLe32(stub, 60 + quint32(chars.size())); // structLen
    appendLe32(stub, 0);                          // SidLen
    stub.append(QByteArray(16, '\0'));            // Guid
    stub.append(QByteArray(28, '\0'));            // Sid slot
    appendLe32(stub, quint32(chars.size() / 2));  // NameLen, characters
    stub.append(chars);
    return stub;
}

QByteArray domainControllerInfoRequest(const QByteArray &handle)
{
    QByteArray stub = handle;
    appendLe32(stub, 1);                  // dwInVersion
    appendLe32(stub, 1);                  // pmsgIn tag
    appendLe32(stub, 0x00020000u);        // Domain referent
    appendLe32(stub, 2);                  // InfoLevel 2
    // Deferred Domain string (WSTR): the body lands after both fields.
    const QByteArray chars = Ndr::utf16le(QStringLiteral("CORP.EXAMPLE.COM") + QChar(u'\0'));
    appendLe32(stub, quint32(chars.size() / 2));
    appendLe32(stub, 0);
    appendLe32(stub, quint32(chars.size() / 2));
    stub.append(chars);
    return stub;
}

QByteArray crackNamesRequest(const QByteArray &handle, const QString &name)
{
    QByteArray stub = handle;
    appendLe32(stub, 1);                  // dwInVersion
    appendLe32(stub, 1);                  // pmsgIn tag
    appendLe32(stub, 0);                  // CodePage
    appendLe32(stub, 0);                  // LocaleId
    appendLe32(stub, 0);                  // dwFlags
    appendLe32(stub, 1);                  // formatOffered: DS_FQDN_1779_NAME
    appendLe32(stub, 7);                  // formatDesired: DS_CANONICAL_NAME
    appendLe32(stub, 1);                  // cNames
    appendLe32(stub, 0x00020040u);        // rpNames referent
    appendLe32(stub, 1);                  // array max_count
    appendLe32(stub, 0x00020041u);        // element referent
    const QByteArray chars = Ndr::utf16le(name + QChar(u'\0'));
    appendLe32(stub, quint32(chars.size() / 2));
    appendLe32(stub, 0);
    appendLe32(stub, quint32(chars.size() / 2));
    stub.append(chars);
    return stub;
}

// A DsReplicaUpdateRefs level-1 request with the body a stock Samba client
// writes (drsuapi_DsReplicaUpdateRefsRequest1): the handle, the level, the three
// words Samba puts before the GUID, the destination DSA's GUID and the options
// word, then the two deferred bodies in pointer order — the naming context's
// identifier, whose array header precedes its GUID, SID slot and characters, and
// the destination's DNS name as a DOS string.
QByteArray updateRefsRequest(const QByteArray &handle, const QString &ncDn,
                             const QByteArray &destGuid, const QString &destName,
                             quint32 options)
{
    QByteArray out = handle;
    appendLe32(out, 1u); // level
    appendLe32(out, 1u);
    appendLe32(out, 0xaef1aef1u);
    appendLe32(out, 0xaef1aef1u);
    out.append(destGuid.leftJustified(16, '\0', true).left(16));
    appendLe32(out, options);

    const QByteArray chars = Ndr::utf16le(ncDn + QChar(u'\0'));
    const quint32 units = quint32(chars.size() / 2);
    appendLe32(out, units);              // maximum count, terminator included
    appendLe32(out, 2u * units + 56u);   // the identifier's byte size
    appendLe32(out, 0u);                 // the SID's length
    out.append(QByteArray(16 + 28, '\0')); // GUID and the SID slot
    appendLe32(out, units - 1);          // characters, terminator excluded
    out.append(chars);
    while (out.size() % 4 != 0)
        out.append('\0');

    const QByteArray bytes = destName.toLatin1() + '\0';
    appendLe32(out, quint32(bytes.size()));
    appendLe32(out, 0u);
    appendLe32(out, quint32(bytes.size()));
    out.append(bytes);
    while (out.size() % 4 != 0)
        out.append('\0');
    return out;
}

} // namespace

class DrsTest : public QObject
{
    Q_OBJECT

private:
    Samr::Config config() const
    {
        Samr::Config config;
        config.realm = QStringLiteral("CORP.EXAMPLE.COM");
        config.netbios = QStringLiteral("CORP");
        config.baseDn = QStringLiteral("DC=corp,DC=example,DC=com");
        config.domainSid = QStringLiteral("S-1-5-21-1-2-3");
        return config;
    }

    QList<DirectoryObject> fixture() const
    {
        DirectoryObject domain;
        domain.id = QStringLiteral("DC=corp,DC=example,DC=com");
        domain.name = QStringLiteral("corp.example.com");
        domain.type = QStringLiteral("Domain");

        DirectoryObject user;
        user.id = QStringLiteral("CN=Administrator,CN=Users,DC=corp,DC=example,DC=com");
        user.name = QStringLiteral("Administrator");
        user.type = QStringLiteral("User");
        user.attributes.insert(QStringLiteral("sAMAccountName"),
                               QStringLiteral("Administrator"));
        user.attributes.insert(QStringLiteral("objectSid"),
                               QStringLiteral("S-1-5-21-1-2-3-500"));
        user.attributes.insert(QStringLiteral("userPrincipalName"),
                               QStringLiteral("Administrator@corp.example.com"));
        user.attributes.insert(QStringLiteral("userAccountControl"),
                               QStringLiteral("512"));
        return {domain, user};
    }

    static QByteArray packed(quint32 value)
    {
        QByteArray out;
        appendLe32(out, value);
        return out;
    }

    static constexpr quint32 kMemberAttid = 0x0000001Fu; // member, 2.5.4.31

private slots:
    // The attribute table both DCs measure against: an ATTID names the schema
    // row it reduces from, the way back is case-insensitive, and the oMSyntax
    // is what decides how its bytes decode. Ids outside the table stay unnamed
    // rather than being guessed at.
    void attributeTableNamesTheSchemaRowBehindAnId()
    {
        QCOMPARE(Drs::attributeNameForId(0x00150003u), QStringLiteral("mail"));
        QCOMPARE(Drs::attributeNameForId(0x0000002Au), QStringLiteral("givenName"));
        QCOMPARE(Drs::attributeNameForId(0x00230010u), QStringLiteral("msDFSR-Flags"));
        QCOMPARE(Drs::attributeIdForName(QStringLiteral("givenName")), 0x0000002Au);
        QCOMPARE(Drs::attributeIdForName(QStringLiteral("GIVENNAME")), 0x0000002Au);
        QCOMPARE(Drs::attributeIdForName(QStringLiteral("mail")), 0x00150003u);
        QCOMPARE(int(Drs::attributeSyntaxForId(0x00000004u)), 64); // sn: Unicode
        QCOMPARE(int(Drs::attributeSyntaxForId(0x00020001u)), 2);  // instanceType
        QCOMPARE(int(Drs::attributeSyntaxForId(0x00230010u)), 2);  // msDFSR-Flags
        QVERIFY(Drs::attributeNameForId(0x00290001u).isEmpty());
        QVERIFY(Drs::attributeNameForId(0x00090003u) == QStringLiteral("replPropertyMetaData"));
    }

    // MS-DRSR assigns the replication lifecycle calls opnums 2 and 4; 21 and 22
    // are DsGetMemberships2 and DsReplicaVerifyObjects. Answering the wrong
    // numbers means a real client triggering replication is told the call is
    // unsupported.
    // A DSA published to another domain has to say which naming contexts it
    // masters, because that is what the partner's KCC reads before it will
    // schedule a pull: Samba 4.24.7's own NTDS Settings carries
    // msDS-hasMasterNCs (the newer name), hasMasterNCs and msDS-HasDomainNCs
    // beside each other, and an object published with only the old name is one
    // no partner ever builds a connection to.
    void aPublishedDsaStatesTheNamingContextsItMasters()
    {
        DirectoryObject ntds;
        ntds.id = QStringLiteral("CN=NTDS Settings,CN=TESTDC1,CN=Servers,"
                                 "CN=Default-First-Site-Name,CN=Sites,"
                                 "CN=Configuration,DC=sb,DC=test");
        ntds.attributes.insert(QStringLiteral("objectClass"),
                               QStringLiteral("top; nTDSDSA"));
        ntds.attributes.insert(QStringLiteral("cn"), QStringLiteral("NTDS Settings"));
        ntds.attributes.insert(QStringLiteral("options"), QStringLiteral("1"));
        ntds.attributes.insert(QStringLiteral("hasMasterNCs"),
                               QStringLiteral("DC=sb,DC=test; CN=Configuration,DC=sb,DC=test;"
                                              " CN=Schema,CN=Configuration,DC=sb,DC=test"));

        const QList<QPair<quint32, QList<QByteArray>>> attrs =
            Drs::addEntryAttributes(ntds);
        const auto valuesFor = [&attrs](const char *name) {
            QList<QByteArray> values;
            const quint32 attid = Drs::attributeIdForName(QString::fromLatin1(name));
            for (const auto &attribute : attrs) {
                if (attribute.first == attid)
                    values = attribute.second;
            }
            return values;
        };

        // The same list under the name the KCC looks for, every value of it.
        QCOMPARE(valuesFor("msDS-hasMasterNCs"), valuesFor("hasMasterNCs"));
        QCOMPARE(valuesFor("msDS-hasMasterNCs").size(), 3);
        // The domain NC is the suffix of this object's own DN, so a store that
        // never held the attribute still publishes the right one.
        const QList<QByteArray> domains = valuesFor("msDS-HasDomainNCs");
        QCOMPARE(domains.size(), 1);
        // In the encoding a DN carries, which is the same one the master list
        // gives its leading entry (the domain) — compared as those bytes rather
        // than as text, so the check is about which NC it names and not about
        // how a name is packed.
        QCOMPARE(domains.first(), valuesFor("msDS-hasMasterNCs").first());
        // A store that already holds the newer spelling is published as it is
        // rather than having the old one put back beside it.
        DirectoryObject explicitNcs = ntds;
        explicitNcs.attributes.insert(QStringLiteral("msDS-hasMasterNCs"),
                                      QStringLiteral("DC=sb,DC=test; CN=Configuration,DC=sb,DC=test"));
        const QList<QPair<quint32, QList<QByteArray>>> explicitAttrs =
            Drs::addEntryAttributes(explicitNcs);
        QList<QByteArray> explicitValues;
        for (const auto &attribute : explicitAttrs) {
            if (attribute.first == Drs::attributeIdForName(QStringLiteral("msDS-hasMasterNCs")))
                explicitValues = attribute.second;
        }
        QCOMPARE(explicitValues.size(), 2);
    }

    // What a Kerberos DRSUAPI bind looks like from the client's side, measured
    // with Samba's own DRSUAPI client (`samba-tool drs replicate --local`
    // against this endpoint). It binds SPNEGO, is answered in the DCE style,
    // sends a closing AP-REP, and then — because it offered Microsoft's
    // mechanism ahead of the IETF one — signs the mechanisms it offered and
    // expects the acceptor to sign them back. Each of those three legs was a
    // distinct failure before: `accept-incomplete` made the client restart the
    // mechanism with a fresh context (NT_STATUS_LOGON_FAILURE), a GSS-framed
    // mechToken was a decode error in a DCE-style initiator, and an unanswered
    // mechListMIC ended the bind with NT_STATUS_RPC_PROTOCOL_ERROR.
    // Over DRSUAPI an OID-string attribute (oMSyntax 6) carries a 32-bit ATTID
    // and never the dotted text the LDAP side serves: the high word is the
    // prefix-table index and the low word the last sub-identifier. Samba 4.24.7
    // sends attributeSyntax 2.5.5.17 for objectSid as 0x00080011; reading those
    // four bytes as UTF-16 stored two control characters, which is the `EQg=` and
    // `CA==` a partner measured on the schema. Both directions are pinned here
    // through the same table the pull and the DsAddEntry writer use.
    void oidAttributesTravelAsAttids()
    {
        QCOMPARE(Drs::oidFromAttid(0x00080011u), QStringLiteral("2.5.5.17"));
        QCOMPARE(Drs::oidFromAttid(0x0008000Au), QStringLiteral("2.5.5.10"));
        QCOMPARE(Drs::oidFromAttid(0x00080009u), QStringLiteral("2.5.5.9"));
        QCOMPARE(Drs::oidFromAttid(0x00080002u), QStringLiteral("2.5.5.2"));
        QCOMPARE(Drs::oidFromAttid(0x0009065Fu), QStringLiteral("1.2.840.113556.1.4.1631"));
        QVERIFY(Drs::oidFromAttid(0x00FF0001u).isEmpty()); // an index outside the table
        for (quint32 attid : {0x00080011u, 0x0008000Au, 0x00080009u, 0x00080002u,
                              0x0009065Fu, 0x00090290u})
            QCOMPARE(Drs::attidFromOid(Drs::oidFromAttid(attid)), attid);
        QCOMPARE(Drs::attidFromOid(QStringLiteral("1.2.840.113556.1.4.656")), 0x00090290u);
        QCOMPARE(Drs::attidFromOid(QStringLiteral("9.9.9")), 0u);

        // A pulled value decodes to the dotted OID...
        QCOMPARE(DrsWire::attributeValueText(0x00020020u, QByteArrayLiteral("\x11\x00\x08\x00")),
                 QStringLiteral("2.5.5.17"));
        // ...and the writer half encodes the dotted OID back to those same four
        // bytes, so a schema object this DC publishes carries the ATTID a stock
        // DC reads rather than UTF-16 text it would take for a string.
        QCOMPARE(Drs::attributeValueBytes(0x00020020u, QStringLiteral("2.5.5.17")),
                 (QList<QByteArray>() << QByteArrayLiteral("\x11\x00\x08\x00")));
        QCOMPARE(Drs::attributeValueBytes(0x00020020u, QStringLiteral("9.9.9")),
                 QList<QByteArray>());
    }

    // Every locally created object carries an nTSecurityDescriptor: the store
    // left the provisioner's and SAMR/LDAP adds without one, and Samba's
    // descriptor_prepare_commit refuses a commit whose just-added record has no
    // descriptor (Box B 8134865899: kadmin, CYBERDYNEDC1, Power Users,
    // kvlocal). It is one raw binary value kept in a UTF-16 string; syntax 66
    // puts it back on the wire whole and never splits it on ';'.
    void localObjectsCarryASecurityDescriptor()
    {
        LdapServer store;
        DirectoryObject domain;
        domain.id = QStringLiteral("DC=corp,DC=example,DC=com");
        domain.name = QStringLiteral("corp.example.com");
        domain.type = QStringLiteral("Domain");
        domain.attributes.insert(QStringLiteral("objectSid"), QStringLiteral("S-1-5-21-1-2-3"));
        store.addObject(domain);
        DirectoryObject user;
        user.id = QStringLiteral("CN=kadmin,CN=Users,DC=corp,DC=example,DC=com");
        user.name = QStringLiteral("kadmin");
        user.type = QStringLiteral("User");
        store.addObject(user);

        QString stored;
        for (const DirectoryObject &object : store.objects()) {
            if (object.id == user.id)
                stored = object.attributes.value(QStringLiteral("nTSecurityDescriptor"));
        }
        QVERIFY(!stored.isEmpty());
        const QList<QByteArray> wire = Drs::attributeValueBytes(0x00020119u, stored);
        QCOMPARE(wire.size(), 1);
        const QByteArray sd = wire.first();
        // Self-relative revision 1 with a DACL, owner and group Domain Admins
        // (S-1-5-21-1-2-3-512).
        QVERIFY(sd.size() >= 20);
        QCOMPARE(quint8(sd.at(0)), quint8(1));
        QCOMPARE(readLe32(sd, 4), quint32(20));
        QVERIFY(sd.contains(Ndr::sidFromString(QStringLiteral("S-1-5-21-1-2-3-512"))));

        // A descriptor that holds a ';' code unit (003B) stays one value.
        const QByteArray withSemicolon = QByteArray::fromHex("010004803b000100");
        const QString asStored = QString::fromUtf16(
            reinterpret_cast<const char16_t *>(withSemicolon.constData()),
            withSemicolon.size() / 2);
        QCOMPARE(Drs::attributeValueBytes(0x00020119u, asStored),
                 QList<QByteArray>() << withSemicolon);
    }

    void aKerberosBindCompletesTheDceExchange()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        const int etype = Krb5::kAes256;
        const QByteArray contextKey = Krb5::randomKey(etype);
        const quint32 acceptorSeq = 0x5a5a1234u;
        const QByteArray apRep = QByteArrayLiteral("\x6f\x0ban AP-REP!!");
        const QByteArray apReq = QByteArrayLiteral("\x6e\x03APR");
        server.setKerberosAcceptor(
            [&](const QByteArray &token, Rpc::KerberosContext *context, QString *) {
                if (token != apReq)
                    return false;
                context->user = QStringLiteral("MNDC9$");
                context->key = contextKey;
                context->etype = etype;
                context->recvSeq = 7; // where the initiator's tokens start
                context->sendSeq = acceptorSeq;
                context->replyToken = apRep;
                return true;
            },
            [](const QByteArray &token, const Rpc::KerberosContext &, QString *) {
                return token.left(1) == QByteArray(1, '\x6f');
            });

        // The offer: both Kerberos spellings, Microsoft's first, around one
        // AP-REQ.
        const QByteArray mechTypes =
            Asn1::sequence(Asn1::objectIdentifier(QStringLiteral("1.2.840.48018.1.2.2"))
                           + Asn1::objectIdentifier(QStringLiteral("1.2.840.113554.1.2.2")));
        QByteArray offerFields;
        offerFields.append(Asn1::tlv(0xA0, mechTypes));
        offerFields.append(Asn1::tlv(0xA2, Asn1::octets(0x04, apReq)));
        const QByteArray offer =
            Asn1::tlv(0x60, Asn1::objectIdentifier(QStringLiteral("1.2.840.113554.1.2.2"))
                                + Asn1::tlv(0xA0, Asn1::sequence(offerFields)));

        const auto contextPdu = [](quint8 type, const QByteArray &token) {
            QByteArray body;
            appendLe16(body, 4280);
            appendLe16(body, 4280);
            appendLe32(body, 1);                     // assoc_group
            body.append(char(0));                    // sec_addr_len
            body.append(QByteArray(3, '\0'));
            body.append(char(1));                    // one presentation context
            body.append(QByteArray(3, '\0'));
            appendLe16(body, 0);                     // context id
            body.append(char(1));                    // one transfer syntax
            body.append(char(0));
            body.append(Drs::interface().uuid);
            appendLe16(body, Drs::interface().major);
            appendLe16(body, Drs::interface().minor);
            body.append(Rpc::kNdrSyntaxUuid);
            appendLe16(body, 2);
            appendLe16(body, 0);
            while (body.size() % 4 != 0)
                body.append(char(0));

            QByteArray pdu;
            pdu.append(char(5));
            pdu.append(char(0));
            pdu.append(char(type));
            pdu.append(char(3));
            appendLe32(pdu, 0x00000010u);
            appendLe16(pdu, quint16(16 + body.size() + 8 + token.size()));
            appendLe16(pdu, quint16(token.size()));
            appendLe32(pdu, 1); // call id
            pdu.append(body);
            pdu.append(char(9)); // SPNEGO
            pdu.append(char(6)); // packet privacy, as `seal` asks
            pdu.append(char(0));
            pdu.append(char(0));
            appendLe32(pdu, 0);
            pdu.append(token);
            return pdu;
        };

        // Reads the NegTokenResp an answer's verifier carries.
        const auto answerFields = [](const QByteArray &reply, QByteArray *negState,
                                     QByteArray *mech, QByteArray *token,
                                     QByteArray *mic) {
            *negState = QByteArray();
            *mech = QByteArray();
            *token = QByteArray();
            *mic = QByteArray();
            const quint16 authLength = quint16(quint8(reply.at(10)) | (quint8(reply.at(11)) << 8));
            if (authLength == 0)
                return false;
            const QByteArray response = reply.right(authLength);
            Asn1::Element outer;
            if (!Asn1::parse(response, &outer) || outer.tag != 0xA1)
                return false;
            Asn1::Element sequence;
            if (!Asn1::parse(outer.value, &sequence) || sequence.tag != 0x30)
                return false;
            for (const Asn1::Element &field : sequence.children) {
                Asn1::Element inner;
                if (field.tag == 0xA0 && Asn1::parse(field.value, &inner))
                    *negState = inner.value;
                else if (field.tag == 0xA1 && Asn1::parse(field.value, &inner))
                    *mech = inner.value;
                else if (field.tag == 0xA2 && Asn1::parse(field.value, &inner))
                    *token = inner.value;
                else if (field.tag == 0xA3 && Asn1::parse(field.value, &inner))
                    *mic = inner.value;
            }
            return true;
        };

        std::unique_ptr<RpcServer::Channel> pipe(server.rpc()->newChannel());

        // The bind: complete, the mechanism the client listed first, and the
        // AP-REP the DCE-style initiator reads — not a GSS-framed one.
        const QByteArray ack = pipe->feed(contextPdu(11, offer));
        QCOMPARE(quint8(ack.at(2)), quint8(12));
        QByteArray negState;
        QByteArray mech;
        QByteArray mechToken;
        QByteArray mic;
        QVERIFY(answerFields(ack, &negState, &mech, &mechToken, &mic));
        QCOMPARE(negState, QByteArray(1, '\0'));
        QCOMPARE(mech, Gss::kMsKrb5MechOid);
        QCOMPARE(mechToken, apRep);
        QVERIFY(mic.isEmpty());

        // The closing AP-REP, and the answer that ends the context.
        const QByteArray done = pipe->feed(contextPdu(14, QByteArrayLiteral("\x6f\x02ok")));
        QCOMPARE(quint8(done.at(2)), quint8(15));
        QVERIFY(answerFields(done, &negState, &mech, &mechToken, &mic));
        QCOMPARE(negState, QByteArray(1, '\0'));
        QVERIFY(mechToken.isEmpty());

        // The mechListMIC the client signs over the mechanisms it offered, and
        // the acceptor's answer: the same bytes, the acceptor's key usage, and
        // the sequence number the AP-REP published.
        const QByteArray clientMic = Gss::cfxMic(mechTypes, 7, etype, contextKey, false);
        QVERIFY(!clientMic.isEmpty());
        QByteArray micFields;
        micFields.append(Asn1::tlv(0xA3, Asn1::octets(0x04, clientMic)));
        const QByteArray signedReply = pipe->feed(
            contextPdu(14, Asn1::tlv(0xA1, Asn1::sequence(micFields))));
        QCOMPARE(quint8(signedReply.at(2)), quint8(15));
        QVERIFY(answerFields(signedReply, &negState, &mech, &mechToken, &mic));
        QCOMPARE(negState, QByteArray(1, '\0'));
        QVERIFY(!mic.isEmpty());
        quint64 micSeq = 0;
        QVERIFY2(Gss::checkCfxMic(mic, mechTypes, etype, contextKey, true, &micSeq),
                 "the acceptor signs the mechanisms back under its own key usage");
        QCOMPARE(micSeq, quint64(acceptorSeq));

        // A MIC over other bytes is refused, not echoed.
        const QByteArray forged = Gss::cfxMic(QByteArrayLiteral("other mechanisms"), 7, etype,
                                              contextKey, false);
        QByteArray forgedFields;
        forgedFields.append(Asn1::tlv(0xA3, Asn1::octets(0x04, forged)));
        std::unique_ptr<RpcServer::Channel> second(server.rpc()->newChannel());
        QCOMPARE(quint8(second->feed(contextPdu(11, offer)).at(2)), quint8(12));
        second->feed(contextPdu(14, QByteArrayLiteral("\x6f\x02ok")));
        const QByteArray refused = second->feed(
            contextPdu(14, Asn1::tlv(0xA1, Asn1::sequence(forgedFields))));
        QCOMPARE(quint8(refused.at(2)), quint8(15));
        QCOMPARE(quint16(quint8(refused.at(10)) | (quint8(refused.at(11)) << 8)), quint16(0));
    }

    void replicaSyncAndUpdateRefsAnswerAtTheirSpecOpmums()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        const QByteArray bindReply = server.handleCall(0, bindRequest());
        const QByteArray handle = bindReply.mid(64, 20);

        // A notification is what starts a pull on the daemon's agent, so the
        // acknowledgement and the signal are measured together: an OK with no
        // signal is the peer being told it was served when nothing was asked.
        QSignalSpy pulls(&server, &DrsServer::replicaSyncRequested);
        const QByteArray sync = server.handleCall(2, handle);
        QCOMPARE(sync.size(), 4);
        QCOMPARE(readLe32(sync, 0), quint32(0));
        QCOMPARE(pulls.count(), 1);
        const QByteArray update = server.handleCall(
            4, updateRefsRequest(handle, QStringLiteral("DC=corp,DC=example,DC=com"),
                                 QByteArray(16, '\x11'),
                                 QStringLiteral("11111111111111111111111111111111._msdcs."
                                                "corp.example.com"),
                                 0x1cu));
        QCOMPARE(update.size(), 4);
        QCOMPARE(readLe32(update, 0), quint32(0));

        // A forged handle is still refused, so these are not unconditional —
        // and a refusal asks for no pull.
        QByteArray forged(20, '\x7f');
        QCOMPARE(readLe32(server.handleCall(2, forged), 0), quint32(0x000006f7));
        QCOMPARE(readLe32(server.handleCall(4, forged), 0), quint32(0x000006f7));
        QCOMPARE(pulls.count(), 1);

        // The numbers those methods actually own must not be answered here.
        QCOMPARE(readLe32(server.handleCall(21, handle), 0), quint32(0x57));
        QCOMPARE(readLe32(server.handleCall(22, handle), 0), quint32(0x57));
    }

    // DsReplicaAdd registers a source for this NC and announces it; a second
    // add of the same source is a no-op, and an NC or a handle this DC does not
    // serve is refused rather than recorded.
    void dsReplicaAddRegistersASource()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        QStringList announced;
        QObject::connect(&server, &DrsServer::replicaSourceAdded,
                         [&announced](const QString &address, const QString &) {
                             announced.append(address);
                         });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QString address = QStringLiteral("dc02.corp.example.com");
        const QByteArray request = replicaAddRequest(handle, ncDn, address);

        const QByteArray reply = server.handleCall(5, request);
        QCOMPARE(reply.size(), 4);
        QCOMPARE(readLe32(reply, 0), quint32(0));
        QCOMPARE(server.replicaSources().size(), 1);
        QCOMPARE(server.replicaSources().first().ncDn, ncDn);
        QCOMPARE(server.replicaSources().first().address, address);
        QCOMPARE(announced, QStringList{address});

        // The same source twice is one link, not two.
        QCOMPARE(readLe32(server.handleCall(5, request), 0), quint32(0));
        QCOMPARE(server.replicaSources().size(), 1);
        QCOMPARE(announced.size(), 1);

        // A naming context this DC does not serve is refused.
        const QString otherNc = QStringLiteral("DC=other,DC=example,DC=com");
        QCOMPARE(readLe32(server.handleCall(5, replicaAddRequest(handle, otherNc, address)), 0),
                 quint32(0x57));
        QCOMPARE(server.replicaSources().size(), 1);

        // A forged handle, an unknown level and a truncated arm are refused.
        QCOMPARE(readLe32(server.handleCall(5, QByteArray(20, '\x7f')), 0), quint32(0x000006f7));
        QCOMPARE(readLe32(server.handleCall(5, handle + QByteArray(24, '\0')), 0), quint32(0x57));
        QCOMPARE(readLe32(server.handleCall(5, handle + QByteArray(64, '\0')), 0), quint32(0x57));
    }

    // DsReplicaDel retires a source by address and announces it; a second
    // delete finds nothing and says so with ERROR_DS_DRA_NO_REPLICA rather than
    // pretending success.
    void dsReplicaDelRetiresASource()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        QStringList retired;
        QObject::connect(&server, &DrsServer::replicaSourceRemoved,
                         [&retired](const QString &address, const QString &) {
                             retired.append(address);
                         });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QString address = QStringLiteral("dc02.corp.example.com");
        QCOMPARE(readLe32(server.handleCall(5, replicaAddRequest(handle, ncDn, address)), 0),
                 quint32(0));

        QCOMPARE(readLe32(server.handleCall(6, replicaDelRequest(handle, ncDn, address)), 0),
                 quint32(0));
        QVERIFY(server.replicaSources().isEmpty());
        QCOMPARE(retired, QStringList{address});

        // Nothing matches now.
        QCOMPARE(readLe32(server.handleCall(6, replicaDelRequest(handle, ncDn, address)), 0),
                 quint32(0x00002104));

        // An empty address is rejected, an NC this DC does not hold is bad, and
        // a level this method does not have is rejected before anything else.
        QCOMPARE(readLe32(server.handleCall(6, replicaDelRequest(handle, ncDn, QString())), 0),
                 quint32(0x000020f5));
        QCOMPARE(readLe32(server.handleCall(
                              6, replicaDelRequest(handle,
                                                   QStringLiteral("DC=other,DC=example,DC=com"),
                                                   address)),
                          0),
                 quint32(0x000020f8));
        QCOMPARE(readLe32(server.handleCall(6, handle + QByteArray(20, '\0')), 0),
                 quint32(0x000020f5));

        // Expunging the whole NC (DRS_NO_SOURCE) is refused, not half-done.
        QCOMPARE(readLe32(server.handleCall(6, replicaDelRequest(handle, ncDn, address, 0x8000)), 0),
                 quint32(0x57));
        QCOMPARE(readLe32(server.handleCall(6, QByteArray(20, '\x7f')), 0), quint32(0x000006f7));
    }

    // DsReplicaUpdateRefs level 1 is the reverse registration: the calling DSA
    // names itself the destination of a naming context it replicates from this
    // one. It is the call a stock Samba join makes, so it must record what the
    // call carries rather than only answering success.
    void dsUpdateRefsRegistersADestination()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        QStringList announced;
        QObject::connect(&server, &DrsServer::replicaDestinationAdded,
                         [&announced](const QString &ncDn, const QString &name) {
                             announced.append(ncDn + QLatin1Char(' ') + name);
                         });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QByteArray guid = QByteArray::fromHex("00112233445566778899aabbccddeeff");
        const QString name = QStringLiteral(
            "00112233445566778899aabbccddeeff._msdcs.corp.example.com");
        const QByteArray request = updateRefsRequest(handle, ncDn, guid, name, 0x1cu);

        QCOMPARE(readLe32(server.handleCall(4, request), 0), quint32(0));
        QCOMPARE(server.replicaDestinations().size(), 1);
        const ReplicaDestination destination = server.replicaDestinations().first();
        QCOMPARE(destination.ncDn, ncDn);
        // A GUID sits on the wire with its first three fields little-endian,
        // which is what the server's decoder reads back.
        QCOMPARE(destination.destDsa,
                 QUuid(0x33221100u, 0x5544u, 0x7766u, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                       0xee, 0xff));
        QCOMPARE(destination.destDsaName, name);
        QCOMPARE(destination.options, quint32(0x1c));
        QCOMPARE(announced, QStringList{ncDn + QLatin1Char(' ') + name});

        // The same DSA registering the same naming context twice stays one
        // destination: a join repeats it, and a repeat is not news.
        QCOMPARE(readLe32(server.handleCall(4, request), 0), quint32(0));
        QCOMPARE(server.replicaDestinations().size(), 1);
        QCOMPARE(announced.size(), 1);

        // A naming context this DC does not hold is bad, a name is required,
        // and a level this method does not have is refused.
        QCOMPARE(readLe32(server.handleCall(
                              4, updateRefsRequest(handle,
                                                   QStringLiteral("DC=other,DC=example,DC=com"),
                                                   guid, name, 0x1cu)),
                          0),
                 quint32(0x000020f8));
        QCOMPARE(readLe32(server.handleCall(4, updateRefsRequest(handle, ncDn, guid, QString(),
                                                                0x1cu)),
                          0),
                 quint32(0x000020f5));
        QByteArray otherLevel = handle;
        appendLe32(otherLevel, 2u);
        appendLe32(otherLevel, 0u);
        QCOMPARE(readLe32(server.handleCall(4, otherLevel), 0), quint32(0x000020f5));
        QCOMPARE(readLe32(server.handleCall(4, QByteArray(20, '\x7f')), 0), quint32(0x000006f7));
        QCOMPARE(server.replicaDestinations().size(), 1);
    }

    // The stub a stock Samba 4.24.7 client sends for this call, captured byte
    // for byte by box B at a live DC of this tree (and accepted unchanged by a
    // Samba DC). Its offsets are the part that had to be believed over the IDL:
    // two 0xaef1aef1 filler words before the GUID, the identifier's array
    // header before its GUID, and the DOS-string name last. Reading the capture
    // is the only proof that the layout followed is the peer's.
    void theCapturedStockClientUpdateRefsIsReadAsWritten()
    {
        const QByteArray captured = QByteArray::fromHex(
            "2dac41d28292d143b735df99722d8ce6"
            "000000000100000001000000f1aef1ae"
            "f1aef1ae443322116655887799aabbcc"
            "ddeeff001c0000001400000060000000"
            "00000000000000000000000000000000"
            "00000000000000000000000000000000"
            "00000000000000000000000000000000"
            "13000000440043003d00630079006200"
            "65007200640079006e0065002c004400"
            "43003d006c0061006e0000003a000000"
            "000000003a0000003131323233333434"
            "2d353536362d373738382d393961612d"
            "6262636364646565666630302e5f6d73"
            "6463732e637962657264796e652e6c61"
            "6e0000008ae3137102f4367103401000"
            "00000000100000000300000000000400");
        QCOMPARE(captured.size(), 256);

        DrsServer server;
        Samr::Config cyberdyne = config();
        cyberdyne.baseDn = QStringLiteral("DC=cyberdyne,DC=lan");
        server.setConfig(cyberdyne);
        server.setObjectProvider([this]() { return fixture(); });

        // Only the bind handle differs between connections, so the capture is
        // replayed with this server's handle and nothing else changed.
        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        QCOMPARE(readLe32(server.handleCall(4, handle + captured.mid(20)), 0), quint32(0));

        QCOMPARE(server.replicaDestinations().size(), 1);
        const ReplicaDestination destination = server.replicaDestinations().first();
        QCOMPARE(destination.ncDn, QStringLiteral("DC=cyberdyne,DC=lan"));
        QCOMPARE(destination.destDsa,
                 QUuid::fromString(QStringLiteral("11223344-5566-7788-99aa-bbccddeeff00")));
        QCOMPARE(destination.destDsaName,
                 QStringLiteral("11223344-5566-7788-99aa-bbccddeeff00._msdcs.cyberdyne.lan"));
        QCOMPARE(destination.options, quint32(0x1c));
    }

    // The repsTo value this tree keeps for a destination survives a restart:
    // what packReplicaDestination writes is what unpackReplicaDestination reads,
    // and a value that is not one is refused rather than half-decoded.
    void replicaDestinationRoundTripsThroughItsStoredValue()
    {
        ReplicaDestination destination;
        destination.ncDn = QStringLiteral("CN=Configuration,DC=corp,DC=example,DC=com");
        destination.destDsa = QUuid::fromRfc4122(
            QByteArray::fromHex("00112233445566778899aabbccddeeff"));
        destination.destDsaName = QStringLiteral(
            "00112233445566778899aabbccddeeff._msdcs.corp.example.com");
        destination.options = 0x1cu;

        const QString packed = Drs::packReplicaDestination(destination);
        ReplicaDestination read;
        QVERIFY(Drs::unpackReplicaDestination(packed, &read));
        QCOMPARE(read.ncDn, destination.ncDn);
        QCOMPARE(read.destDsa, destination.destDsa);
        QCOMPARE(read.destDsaName, destination.destDsaName);
        QCOMPARE(read.options, destination.options);
        // The value carries no ';', so it survives the store's list separator.
        QCOMPARE(splitAttributeValues(joinAttributeValues({packed, packed})).size(), 2);

        QVERIFY(!Drs::unpackReplicaDestination(QStringLiteral("not hex"), &read));
        QVERIFY(!Drs::unpackReplicaDestination(QString(), &read));
    }

    // DsReplicaMod changes exactly the fields modify_fields names: the mask the
    // vendored IDL calls drsuapi_DrsUpdate (FLAGS 0x1, ADDRESS 0x2, SCHEDULE
    // 0x4). An unmatched link is ERROR_DS_DRA_NO_REPLICA, not success.
    void dsReplicaModChangesOnlyTheNamedFields()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        QStringList changed;
        QObject::connect(&server, &DrsServer::replicaSourceModified,
                         [&changed](const QString &previous, const QString &address,
                                    const QString &) {
                             changed.append(previous + QStringLiteral(" -> ") + address);
                         });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QString oldAddress = QStringLiteral("dc02.corp.example.com");
        const QString newAddress = QStringLiteral("dc03.corp.example.com");
        // Level 2 carries the source DSA, which is the GUID DsReplicaMod keys
        // the link by; a level-1 registration has none and needs the address.
        const QByteArray guid = QByteArray::fromHex("00112233445566778899aabbccddeeff");
        QCOMPARE(readLe32(server.handleCall(5, replicaAddRequest2(handle, ncDn, guid, oldAddress)),
                          0),
                 quint32(0));

        QByteArray schedule(84, '\0');
        schedule[0] = char(0xff);

        const QByteArray addressAndFlags =
            replicaModRequest(handle, ncDn, guid, newAddress, schedule, 0x00000004u, 0x1u | 0x2u);
        QCOMPARE(readLe32(server.handleCall(7, addressAndFlags), 0), quint32(0));
        QCOMPARE(server.replicaSources().size(), 1);
        QCOMPARE(server.replicaSources().first().address, newAddress);
        QCOMPARE(server.replicaSources().first().options, quint32(0x4));
        // The schedule was not named, so it keeps what Add registered.
        QCOMPARE(server.replicaSources().first().schedule, QByteArray(84, '\0'));
        QCOMPARE(changed,
                 QStringList{oldAddress + QStringLiteral(" -> ") + newAddress});

        // The schedule alone: address and flags stay where the last call put them.
        const QByteArray scheduleOnly =
            replicaModRequest(handle, ncDn, guid, newAddress, schedule, 0x9u, 0x4u);
        QCOMPARE(readLe32(server.handleCall(7, scheduleOnly), 0), quint32(0));
        QCOMPARE(server.replicaSources().first().schedule, schedule);
        QCOMPARE(server.replicaSources().first().options, quint32(0x4));
        QCOMPARE(server.replicaSources().first().address, newAddress);

        // A request with no GUID matches by address, which is all a level-1
        // registration leaves behind.
        QCOMPARE(readLe32(server.handleCall(7, replicaModRequest(handle, ncDn, QByteArray(16, '\0'),
                                                                 newAddress, schedule, 0x4u, 0x4u)),
                          0),
                 quint32(0));
        QCOMPARE(server.replicaSources().first().address, newAddress);

        // An address nothing registered, no bit at all, a bit outside the IDL's
        // set, another NC, call options and a forged handle are each refused.
        // A GUID that matches nothing is NO_REPLICA even though the address is
        // not stored either: the GUID names the link and the address is the
        // value the call would write into it.
        const QString missing = QStringLiteral("dc09.corp.example.com");
        const QByteArray unknownGuid = QByteArray::fromHex("ffeeddccbbaa99887766554433221100");
        QCOMPARE(readLe32(server.handleCall(
                              7, replicaModRequest(handle, ncDn, unknownGuid, newAddress, schedule,
                                                   0, 0x2u)),
                          0),
                 quint32(0x00002104));
        // Without a GUID the address has to match, so an unregistered one is
        // NO_REPLICA as well.
        QCOMPARE(readLe32(server.handleCall(
                              7, replicaModRequest(handle, ncDn, QByteArray(16, '\0'), missing,
                                                   schedule, 0, 0x2u)),
                          0),
                 quint32(0x00002104));
        QCOMPARE(readLe32(server.handleCall(
                              7, replicaModRequest(handle, ncDn, guid, newAddress, schedule, 0, 0x0u)),
                          0),
                 quint32(0x000020f5));
        QCOMPARE(readLe32(server.handleCall(
                              7, replicaModRequest(handle, ncDn, guid, newAddress, schedule, 0, 0x8u)),
                          0),
                 quint32(0x000020f5));
        QCOMPARE(readLe32(server.handleCall(
                              7, replicaModRequest(handle,
                                                   QStringLiteral("DC=other,DC=example,DC=com"),
                                                   guid, newAddress, schedule, 0, 0x2u)),
                          0),
                 quint32(0x000020f8));
        QCOMPARE(readLe32(server.handleCall(
                              7, replicaModRequest(handle, ncDn, guid, newAddress, schedule, 0,
                                                   0x2u, 0x1u)),
                          0),
                 quint32(0x57));
        QCOMPARE(readLe32(server.handleCall(7, QByteArray(20, '\x7f')), 0), quint32(0x000006f7));
        QCOMPARE(readLe32(server.handleCall(7, handle + QByteArray(20, '\0')), 0),
                 quint32(0x000020f5));
        QCOMPARE(server.replicaSources().first().address, newAddress);
    }

    // DsReplicaGetInfo reports the link DsReplicaAdd registered, in the
    // neighbour structure MS-DRSR defines: the naming context, the source DSA's
    // DN and GUID, the address and the replica flags. The structure has no
    // schedule member, so the recorded schedule stays internal.
    void dsReplicaGetInfoReturnsTheRegisteredLink()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QByteArray guid = QByteArray::fromHex("00112233445566778899aabbccddeeff");
        const QString address = QStringLiteral("dc02.corp.example.com");
        QCOMPARE(readLe32(server.handleCall(5, replicaAddRequest2(handle, ncDn, guid, address)),
                          0),
                 quint32(0));

        const QByteArray reply = server.handleCall(
            19, replicaGetInfoRequest(handle, 0u, ncDn, QByteArray(16, '\0')));
        QCOMPARE(readLe32(reply, 0), quint32(0));  // info_type echoed
        QCOMPARE(readLe32(reply, 4), quint32(0));  // union discriminant
        QVERIFY(readLe32(reply, 8) != 0u);         // counter referent
        QCOMPARE(readLe32(reply, 12), quint32(1)); // count
        QCOMPARE(readLe32(reply, 16), quint32(0)); // reserved
        QCOMPARE(readLe32(reply, 20), quint32(1)); // conformant max_count
        // The element opens on the 4-byte boundary after the counter head.
        QVERIFY(readLe32(reply, 24) != 0u);        // naming_context_dn
        QVERIFY(readLe32(reply, 28) != 0u);        // source_dsa_obj_dn
        QVERIFY(readLe32(reply, 32) != 0u);        // source_dsa_address
        QCOMPARE(readLe32(reply, 36), quint32(0)); // transport_obj_dn
        QCOMPARE(readLe32(reply, 40), quint32(0)); // replica_flags as registered
        QCOMPARE(reply.mid(64, 16), guid);         // source_dsa_obj_guid
        QCOMPARE(readLe32(reply, reply.size() - 4), quint32(0)); // ErrorCode

        // A GUID that matches no link is an empty counter, not an error.
        const QByteArray other =
            server.handleCall(19, replicaGetInfoRequest(
                                      handle, 0u, ncDn,
                                      QByteArray::fromHex("ffeeddccbbaa99887766554433221100")));
        QCOMPARE(readLe32(other, 12), quint32(0));
        QCOMPARE(readLe32(other, other.size() - 4), quint32(0));

        // Another naming context, a view this server does not hold, a bad level
        // and a forged handle are refused.
        QCOMPARE(readLe32(server.handleCall(
                              19, replicaGetInfoRequest(handle, 0u,
                                                        QStringLiteral("DC=other,DC=example,DC=com"),
                                                        QByteArray(16, '\0'))),
                          0),
                 quint32(0x000020f8));
        QCOMPARE(readLe32(server.handleCall(19, replicaGetInfoRequest(
                                                             handle, 1u, ncDn, QByteArray(16, '\0'))),
                          0),
                 quint32(0x57));
        QCOMPARE(readLe32(server.handleCall(19, handle + QByteArray(8, '\0')), 0),
                 quint32(0x000020f5));
        QCOMPARE(readLe32(server.handleCall(19, QByteArray(20, '\x7f')), 0), quint32(0x000006f7));
    }

    // A deletion is not an absence: the object leaves the live store but stays
    // as a tombstone, and the DRS chain has to carry it with isDeleted and
    // whenChanged so a partner applies the deletion instead of keeping a stale
    // copy. Driven through LdapServer::removeObject, the path LDAP and SAMR
    // deletions take.
    void deletedObjectsReplicateAsTombstones()
    {
        LdapServer store;
        DirectoryObject domain;
        domain.id = QStringLiteral("DC=corp,DC=example,DC=com");
        domain.name = QStringLiteral("corp.example.com");
        domain.type = QStringLiteral("Domain");
        store.addObject(domain);

        DirectoryObject user;
        user.id = QStringLiteral("CN=alice,CN=Users,DC=corp,DC=example,DC=com");
        user.name = QStringLiteral("alice");
        user.type = QStringLiteral("User");
        user.attributes.insert(QStringLiteral("sAMAccountName"), QStringLiteral("alice"));
        user.attributes.insert(QStringLiteral("description"), QStringLiteral("temporary"));
        user.attributes.insert(QStringLiteral("objectGUID"),
                               QStringLiteral("{0f8fad5b-d9cb-469f-a165-70867728950e}"));
        store.addObject(user);

        QVERIFY(store.removeObject(user.id));
        for (const DirectoryObject &object : store.objects()) {
            QVERIFY(object.id.compare(user.id, Qt::CaseInsensitive) != 0);
        }
        QCOMPARE(store.tombstones().size(), 1);
        const DirectoryObject tombstone = store.tombstones().first();
        QCOMPARE(tombstone.attributes.value(QStringLiteral("isDeleted")),
                 QStringLiteral("TRUE"));
        QVERIFY(tombstone.attributes.value(QStringLiteral("description")).isEmpty());
        QCOMPARE(tombstone.attributes.value(QStringLiteral("objectGUID")),
                 QStringLiteral("{0f8fad5b-d9cb-469f-a165-70867728950e}"));
        QVERIFY(tombstone.id.contains(QChar(u'\0') + QStringLiteral("ADEL:")));

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([&store]() {
            return store.objects() + store.tombstones();
        });

        const QByteArray bindReply = server.handleCall(0, bindRequest());
        const QByteArray handle = bindReply.mid(64, 20);
        const QByteArray reply = server.handleCall(
            3, getNcChangesRequest(handle, QStringLiteral("DC=corp,DC=example,DC=com")));
        QVERIFY(reply.size() > 256);
        QVERIFY(readLe32(reply, 112) >= 2); // the NC head and the tombstone

        Ndr::Reader reader(reply);
        QVERIFY(reader.skip(148));
        QString pNcDn;
        QVERIFY(walkDsName(&reader, &pNcDn));
        quint32 count = 0, version = 0, reserved1 = 0, cursors = 0, reserved2 = 0;
        QVERIFY(reader.u32(&count));
        QVERIFY(reader.u32(&version));
        QVERIFY(reader.u32(&reserved1));
        QVERIFY(reader.u32(&cursors));
        QVERIFY(reader.u32(&reserved2));
        QVERIFY(reader.skip(16)); // invocation id
        reader.align(8);
        quint64 usnHigh = 0, lastSync = 0;
        QVERIFY(reader.u64(&usnHigh));
        QVERIFY(reader.u64(&lastSync));
        QVERIFY(usnHigh > 0);

        // The prefix table, then the OID bodies, before the chain begins.
        quint32 prefixCount = 0;
        QVERIFY(reader.u32(&prefixCount));
        QCOMPARE(prefixCount, quint32(42));
        QVector<quint32> lengths;
        for (quint32 i = 0; i < prefixCount; ++i) {
            quint32 ndx = 0, length = 0, elementsRef = 0;
            QVERIFY(reader.u32(&ndx));
            QVERIFY(reader.u32(&length));
            QVERIFY(reader.u32(&elementsRef));
            lengths.append(length);
        }
        for (quint32 length : lengths) {
            quint32 maxCount = 0;
            QVERIFY(reader.u32(&maxCount));
            QCOMPARE(maxCount, length);
            QByteArray oid;
            QVERIFY(reader.bytes(int(length), &oid));
        }

        QList<ChainEntry> entries;
        QVERIFY(walkChain(&reader, &entries));
        const ChainEntry *tomb = nullptr;
        for (const ChainEntry &entry : entries) {
            if (entry.dn.contains(QChar(u'\0')))
                tomb = &entry;
        }
        QVERIFY(tomb != nullptr);
        // isDeleted: 1.2.840.113556.1.2.48, BOOLEAN, four bytes little-endian,
        // TRUE. Samba's BOOLEAN reader requires length 4. The id this used to
        // be pinned to, 1.2.840.113556.1.4.3, is replPropertyMetaData on a
        // stock DC, so a partner read the flag as somebody else's attribute.
        QCOMPARE(tomb->firstValue.value(0x00020030u), QByteArray::fromHex("01000000"));
        QVERIFY(!tomb->firstValue.contains(0x00090003u));
        // whenChanged and objectGUID are not attributes on the wire: Samba's
        // replmd_replicated_apply_add adds both itself (objectGUID from the
        // pName GUID, whenChanged from the meta data time), and a second value
        // fails its single-valued check (Box B 8134275543). whenChanged
        // travels in pMetaDataExt, objectGUID in pName — which still carries
        // the tombstone's own GUID.
        QVERIFY(!tomb->firstValue.contains(0x00020003u)); // whenChanged
        QVERIFY(!tomb->firstValue.contains(0x00090002u)); // objectGUID
        QCOMPARE(tomb->guid, QByteArray::fromHex("5bad8f0fcbd99f46a16570867728950e"));
        // The stripped account attributes stay stripped.
        QVERIFY(!tomb->firstValue.contains(0x000900DDu)); // sAMAccountName
        QVERIFY(!tomb->firstValue.contains(0x0000000Du)); // description
    }

    void drsBindAdvertisesTheReplyShapes()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        const QByteArray reply = server.handleCall(0, bindRequest());
        QCOMPARE(reply.size(), 88);
        QCOMPARE(readLe32(reply, 0), quint32(0x00020000)); // ppextServer referent
        QCOMPARE(readLe32(reply, 4), quint32(52));         // DRS_EXTENSIONS.cb
        QCOMPARE(readLe32(reply, 8), quint32(52));         // rgb conformant count
        // dwFlags: GETCHGREQ V5/V8/V10, GETCHGREPLY V6 — the shapes served.
        QCOMPARE(readLe32(reply, 12), quint32(0x25100000));
        // The handle: 16-byte key plus the 4-byte pad. Any byte of a GUID may
        // legitimately be zero; what the client needs is a non-null handle.
        QVERIFY(reply.mid(64, 16) != QByteArray(16, '\0'));
        QCOMPARE(readLe32(reply, 84), quint32(0)); // ErrorCode
    }

    void getNCChangesServesTheObjectChain()
    {
        // The account carries a BOOLEAN attribute: Samba's reader needs four
        // bytes little-endian (schema_syntax.c dsdb_syntax_BOOL_drsuapi_to_ldb:
        // length must be 4), and a one-byte 01 failed box B's kadmin
        // conversion (8111815201).
        QList<DirectoryObject> objects = fixture();
        objects[1].attributes.insert(QStringLiteral("showInAdvancedViewOnly"),
                                     QStringLiteral("TRUE"));
        // The account's objectGUID travels in pName, not in the attribute
        // list: Samba adds objectGUID itself during the apply and rejects a
        // second value (Box B 8134275543).
        objects[1].attributes.insert(QStringLiteral("objectGUID"),
                                     QStringLiteral("{0f8fad5b-d9cb-469f-a165-70867728950e}"));
        // The store's sequence numbers stay off the wire: Samba's apply adds
        // uSNChanged and uSNCreated itself, so a second value fails the
        // single-value check (Box B 8134454033).
        objects[1].attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("5555"));
        objects[1].attributes.insert(QStringLiteral("uSNCreated"), QStringLiteral("5554"));
        // The parent container exists in the store with its own objectGUID.
        // pParentGuid must carry that GUID, not a hash of the parent DN: Samba
        // looks the parent up by GUID on the destination and fails the commit
        // with WERR_DS_DRA_MISSING_PARENT otherwise (Box B 8133908036).
        DirectoryObject users;
        users.id = QStringLiteral("CN=Users,DC=corp,DC=example,DC=com");
        users.name = QStringLiteral("Users");
        users.type = QStringLiteral("Container");
        users.attributes.insert(QStringLiteral("objectGUID"),
                                QStringLiteral("{c16652a7-0be2-42ce-83e1-3cd3484148fb}"));
        objects.append(users);
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([objects]() { return objects; });

        const QByteArray bindReply = server.handleCall(0, bindRequest());
        const QByteArray handle = bindReply.mid(64, 20);
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QByteArray reply = server.handleCall(3, getNcChangesRequest(handle, ncDn));
        QVERIFY(reply.size() > 256);

        // The V6 arm's fixed header.
        QCOMPARE(readLe32(reply, 0), quint32(6)); // pdwOutVersion
        QCOMPARE(readLe32(reply, 4), quint32(6)); // pmsgOut tag
        QVERIFY(readLe32(reply, 40) != 0);        // pNC referent
        QCOMPARE(readLe64(reply, 48), quint64(0)); // usnvecFrom echoes the request
        QCOMPARE(readLe64(reply, 56), quint64(0));
        QCOMPARE(readLe64(reply, 64), quint64(0));
        QVERIFY(readLe32(reply, 96) != 0);        // pUpToDateVecSrc referent
        QCOMPARE(readLe32(reply, 100), quint32(42)); // PrefixTableSrc.PrefixCount
        QVERIFY(readLe32(reply, 104) != 0);        // pPrefixEntry referent
        QCOMPARE(readLe32(reply, 108), quint32(0)); // ulExtendedRet: no extended op
        QCOMPARE(readLe32(reply, 112), quint32(3)); // cNumObjects
        QVERIFY(readLe32(reply, 116) != 0);        // cNumBytes
        QVERIFY(readLe32(reply, 120) != 0);        // pObjects referent
        QCOMPARE(readLe32(reply, 124), quint32(0)); // fMoreData
        QCOMPARE(readLe32(reply, 128), quint32(3)); // cNumNcSizeObjectsc

        // The deferred region, walked in the order the peer reads it.
        Ndr::Reader reader(reply);
        QVERIFY(reader.skip(148)); // past the fixed header and the V6 tail

        QString pNcDn;
        QVERIFY(walkDsName(&reader, &pNcDn));
        QCOMPARE(pNcDn, ncDn); // pNC echoes the request

        // UPTODATE_VECTOR_V2_EXT: conformant count, four head words, cursor.
        quint32 count = 0, version = 0, reserved1 = 0, cursors = 0, reserved2 = 0;
        QVERIFY(reader.u32(&count));
        QVERIFY(reader.u32(&version));
        QVERIFY(reader.u32(&reserved1));
        QVERIFY(reader.u32(&cursors));
        QVERIFY(reader.u32(&reserved2));
        QCOMPARE(count, quint32(1));
        QCOMPARE(version, quint32(2));
        QCOMPARE(cursors, quint32(1));
        QVERIFY(reader.skip(16)); // invocation id
        reader.align(8);
        quint64 usnHigh = 0;
        quint64 lastSync = 0;
        QVERIFY(reader.u64(&usnHigh));
        QVERIFY(reader.u64(&lastSync));
        QVERIFY(usnHigh > 0);

        // The prefix table: 42 interleaved entries, then the OID bodies. The
        // map a stock DC publishes carries the nine ids between 0x0B and 0x12
        // (an OID that continues past a mandatory prefix) and 0x1B..0x28, which
        // is what makes ids like 0x0023000A and 0x00150003 reduce at all.
        quint32 prefixCount = 0;
        QVERIFY(reader.u32(&prefixCount));
        QCOMPARE(prefixCount, quint32(42));
        QVector<quint32> lengths;
        static const quint32 kExpectedNdx[42] = {
            0x00000000u, 0x00000001u, 0x00000002u, 0x00000003u, 0x00000004u,
            0x00000005u, 0x00000006u, 0x00000007u, 0x00000008u, 0x00000009u,
            0x0000000au, 0x0000000bu, 0x0000000cu, 0x0000000du, 0x0000000eu,
            0x0000000fu, 0x00000010u, 0x00000011u, 0x00000012u, 0x00000013u,
            0x00000014u, 0x00000015u, 0x00000016u, 0x00000017u, 0x00000018u,
            0x00000019u, 0x0000001au, 0x0000001bu, 0x0000001cu, 0x0000001du,
            0x0000001eu, 0x0000001fu, 0x00000020u, 0x00000021u, 0x00000022u,
            0x00000023u, 0x00000024u, 0x00000025u, 0x00000026u, 0x00000027u,
            0x00000028u, 0x00000000u };
        for (int i = 0; i < 42; ++i) {
            quint32 ndx = 0, length = 0, elementsRef = 0;
            QVERIFY(reader.u32(&ndx));
            QVERIFY(reader.u32(&length));
            QVERIFY(reader.u32(&elementsRef));
            QCOMPARE(ndx, kExpectedNdx[i]); // the prefix map a stock DC serves
            QVERIFY(elementsRef != 0);
            lengths.append(length);
        }
        QVector<QByteArray> oids;
        for (quint32 length : lengths) {
            quint32 maxCount = 0;
            QVERIFY(reader.u32(&maxCount));
            QCOMPARE(maxCount, length);
            QByteArray oid;
            QVERIFY(reader.bytes(int(length), &oid));
            oids.append(oid);
        }
        const QByteArray lastOid = oids.last();
        // Every prefix carries its full DER OID, last arc included, the bytes a
        // stock Samba DC serves (source4/torture/drs/unit/prefixmap_tests.c and
        // ber_write_OID_String): id 0x00 2.5.4, id 0x09 1.2.840.113556.1.4,
        // id 0x0B 1.2.840.113556.1.4.260, id 0x13, id 0x17, id 0x28.
        QCOMPARE(oids.at(0), QByteArray::fromHex("5504"));
        QCOMPARE(oids.at(9), QByteArray::fromHex("2a864886f7140104"));
        QCOMPARE(oids.at(11), QByteArray::fromHex("2a864886f71401048204"));
        QCOMPARE(oids.at(19), QByteArray::fromHex("0992268993f22c64"));
        QCOMPARE(oids.at(20), QByteArray::fromHex("6086480186f84203"));
        QCOMPARE(oids.at(23), QByteArray::fromHex("2a864886f7140105b658"));
        QCOMPARE(oids.at(40), QByteArray::fromHex("2b06010401b77d0402"));
        // The trailing entry is the schemaInfo blob: 21 bytes, marker 0xFF,
        // revision 0 and the zero GUID (the state of a schema with no
        // schemaInfo attribute, which is what this DC's schema container is).
        QCOMPARE(lengths.last(), quint32(21));
        QCOMPARE(lastOid, QByteArray(1, '\xFF') + QByteArray(20, '\0'));

        // The chain: every object, deep element first, with its attributes.
        QList<ChainEntry> entries;
        QVERIFY(walkChain(&reader, &entries));
        QCOMPARE(entries.size(), 3);

        QCOMPARE(readLe32(reply, reply.size() - 4), quint32(0)); // ErrorCode

        const ChainEntry *domain = nullptr;
        const ChainEntry *user = nullptr;
        for (const ChainEntry &entry : entries) {
            if (entry.dn == QStringLiteral("DC=corp,DC=example,DC=com"))
                domain = &entry;
            if (entry.dn == QStringLiteral(
                    "CN=Administrator,CN=Users,DC=corp,DC=example,DC=com"))
                user = &entry;
        }
        const ChainEntry *container = nullptr;
        for (const ChainEntry &entry : entries) {
            if (entry.dn == QStringLiteral("CN=Users,DC=corp,DC=example,DC=com"))
                container = &entry;
        }
        QVERIFY(domain);
        QVERIFY(user);
        QVERIFY(container);
        // The NC head has no parent GUID; the container's parent is the domain
        // (derived GUID, no stored objectGUID); the account's parent is the
        // container, whose stored objectGUID travels as pParentGuid.
        QVERIFY(domain->parentGuid.isEmpty());
        QCOMPARE(user->parentGuid,
                 QByteArray::fromHex("a75266c1e20bce4283e13cd3484148fb"));

        // The domain NC head serves name, DN, objectClass, cn and instanceType —
        // five attributes, in that order. objectGUID is not one of them.
        QCOMPARE(domain->attrCount, quint32(5));
        QCOMPARE(domain->attidsPacked,
                 packed(0x00090001u) + packed(0x00000031u) + packed(0x00000000u)
                     + packed(0x00000003u) + packed(0x00020001u));

        // The account: ten attributes in the served order, with their values.
        QCOMPARE(user->attrCount, quint32(10));
        QCOMPARE(user->attidsPacked,
                 packed(0x000900DDu) // sAMAccountName
                     + packed(0x00090092u) // objectSid
                     + packed(0x00090001u) // name
                     + packed(0x00000031u) // distinguishedName
                     + packed(0x00090290u) // userPrincipalName
                     + packed(0x00090008u) // userAccountControl
                     + packed(0x00000000u) // objectClass
                     + packed(0x00000003u) // cn
                     + packed(0x00020001u) // instanceType
                     + packed(0x000200A9u)); // showInAdvancedViewOnly
        QCOMPARE(user->firstValue.value(0x000200A9u), QByteArray::fromHex("01000000"));
        QCOMPARE(user->firstValue.value(0x000900DDu),
                 Ndr::utf16le(QStringLiteral("Administrator")));
        QCOMPARE(user->firstValue.value(0x00090092u),
                 Ndr::sidFromString(QStringLiteral("S-1-5-21-1-2-3-500")));
        QCOMPARE(user->firstValue.value(0x00090008u), packed(512));
        // objectClass is not a string list: each value is a
        // drsuapi_DsObjectClassId, and the chain travels most specific first
        // (a stock 4.24.7 DC serves a user as user, organizationalPerson,
        // person, top). A partner types the object by the first entry.
        QCOMPARE(user->values.value(0x00000000u).size(), 4);
        QCOMPARE(user->values.value(0x00000000u).value(0), packed(0x000A0009u));
        QCOMPARE(user->values.value(0x00000000u).value(1), packed(0x00010007u));
        QCOMPARE(user->values.value(0x00000000u).value(2), packed(0x00010006u));
        QCOMPARE(user->values.value(0x00000000u).value(3), packed(0x00010000u));
        // distinguishedName is a DN-syntax value: a
        // drsuapi_DsReplicaObjectIdentifier3, not a bare UTF-16 string. Samba's
        // dsdb_syntax_one_DN_drsuapi_to_ldb pulls that NDR struct; a bare
        // string made it read the DN characters as __ndr_size_dn (Box B
        // 8111360917: Pull bytes 13107430, WERR_INSUFFICIENT_BUFFER). A stock
        // DC leaves the GUID and SID zero for distinguishedName, so the blob
        // is: total length, SidLen 0, 16 zero GUID octets, 28 zero SID octets,
        // character count, then UTF-16 with terminator.
        {
            const QByteArray dnChars = Ndr::utf16le(user->dn + QChar(u'\0'));
            QByteArray expectedDn;
            appendLe32(expectedDn, quint32(4 + 4 + 16 + 28 + 4 + dnChars.size()));
            appendLe32(expectedDn, 0u);
            expectedDn.append(QByteArray(16 + 28, '\0'));
            appendLe32(expectedDn, quint32(user->dn.size()));
            expectedDn.append(dnChars);
            const QByteArray servedDn = user->firstValue.value(0x00000031u);
            QCOMPARE(servedDn.size(), 56 + dnChars.size());
            QCOMPARE(servedDn, expectedDn);
        }
        QCOMPARE(user->firstValue.value(0x00090001u),
                 Ndr::utf16le(QStringLiteral("Administrator")));
        QCOMPARE(user->firstValue.value(0x00020001u), packed(4));
        // The account's identity is on the wire once, in pName's GUID.
        QVERIFY(!user->firstValue.contains(0x00090002u));
        QCOMPARE(user->guid, QByteArray::fromHex("5bad8f0fcbd99f46a16570867728950e"));
        // The destination derives the sequence numbers itself.
        QVERIFY(!user->firstValue.contains(0x00020078u)); // uSNChanged
        QVERIFY(!user->firstValue.contains(0x00020013u)); // uSNCreated
    }

    // instanceType travels as the object's own stored value, not the fixed 4:
    // an NC head served as 4 made dbcheck report "wrong instanceType 4 on
    // DC=..., should be 5" after the Samba pull (Box B 8174271611). A member
    // value carries the target's SID component beside its GUID, otherwise Samba
    // stores "<GUID=...>;DN" and dbcheck reports a missing DN SID component.
    void servesStoredInstanceTypeAndMemberSid()
    {
        const QString ncDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QString userDn = QStringLiteral("CN=Administrator,CN=Users,%1").arg(ncDn);
        QList<DirectoryObject> objects = fixture();
        objects[0].attributes.insert(QStringLiteral("instanceType"), QStringLiteral("5"));
        objects[1].attributes.insert(QStringLiteral("objectGUID"),
                                     QStringLiteral("{0f8fad5b-d9cb-469f-a165-70867728950e}"));
        DirectoryObject group;
        group.id = QStringLiteral("CN=Domain Admins,CN=Users,%1").arg(ncDn);
        group.name = QStringLiteral("Domain Admins");
        group.type = QStringLiteral("Group");
        group.attributes.insert(QStringLiteral("objectClass"), QStringLiteral("top;group"));
        group.attributes.insert(QStringLiteral("instanceType"), QStringLiteral("4"));
        group.members = {userDn};
        objects.append(group);

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([objects]() { return objects; });
        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QByteArray reply = server.handleCall(3, getNcChangesRequest(handle, ncDn));

        Ndr::Reader reader(reply);
        QVERIFY(reader.skip(148));
        QString pNcDn;
        QVERIFY(walkDsName(&reader, &pNcDn));
        quint32 ignored = 0;
        for (int i = 0; i < 5; ++i)
            QVERIFY(reader.u32(&ignored));
        QVERIFY(reader.skip(16));
        reader.align(8);
        quint64 high = 0, last = 0;
        QVERIFY(reader.u64(&high));
        QVERIFY(reader.u64(&last));
        quint32 prefixCount = 0;
        QVERIFY(reader.u32(&prefixCount));
        QVector<quint32> lengths;
        for (quint32 i = 0; i < prefixCount; ++i) {
            quint32 ndx = 0, length = 0, ref = 0;
            QVERIFY(reader.u32(&ndx));
            QVERIFY(reader.u32(&length));
            QVERIFY(reader.u32(&ref));
            lengths.append(length);
        }
        for (quint32 length : lengths) {
            quint32 maxCount = 0;
            QVERIFY(reader.u32(&maxCount));
            QByteArray oid;
            QVERIFY(reader.bytes(int(length), &oid));
        }
        QList<ChainEntry> entries;
        QVERIFY(walkChain(&reader, &entries));

        const ChainEntry *domain = nullptr;
        const ChainEntry *user = nullptr;
        const ChainEntry *groupEntry = nullptr;
        for (const ChainEntry &entry : entries) {
            if (entry.dn == ncDn)
                domain = &entry;
            else if (entry.dn == userDn)
                user = &entry;
            else if (entry.dn == group.id)
                groupEntry = &entry;
        }
        QVERIFY(domain && user && groupEntry);
        QCOMPARE(domain->firstValue.value(0x00020001u), packed(5));
        QCOMPARE(user->firstValue.value(0x00020001u), packed(4)); // absent in the store
        QCOMPARE(groupEntry->firstValue.value(0x00020001u), packed(4));

        const QByteArray sid = Ndr::sidFromString(QStringLiteral("S-1-5-21-1-2-3-500"));
        QByteArray sidSlot = sid;
        while (sidSlot.size() < 28)
            sidSlot.append('\0');
        const QByteArray chars = Ndr::utf16le(userDn + QChar(u'\0'));
        QByteArray expected;
        appendLe32(expected, quint32(4 + 4 + 16 + 28 + 4 + chars.size()));
        appendLe32(expected, quint32(sid.size()));
        expected.append(user->guid);
        expected.append(sidSlot);
        appendLe32(expected, quint32(userDn.size()));
        expected.append(chars);
        QCOMPARE(groupEntry->firstValue.value(kMemberAttid), expected);
    }

    // Samba's object conversion refuses an object whose attribute block is not
    // paired with one DsReplicaMetaData per attribute in the same order
    // (WERR_FOOBAR from dsdb_convert_object_ex when meta_data_ctr is NULL or
    // its count differs), and refuses an all-zero originating GUID with
    // WERR_DS_SRC_GUID_MISMATCH. The reply now carries pMetaDataExt on every
    // element: the attribute count, the reply's invocation GUID, each object's
    // whenChanged in seconds since 1601 (NTTIME_1sec) and its USN.
    void getNCChangesReplyCarriesMetaDataPerAttribute()
    {
        DirectoryObject domain;
        domain.id = QStringLiteral("DC=corp,DC=example,DC=com");
        domain.name = QStringLiteral("corp.example.com");
        domain.type = QStringLiteral("Domain");
        domain.attributes.insert(QStringLiteral("whenChanged"),
                                 QStringLiteral("2026-01-02T03:04:05Z"));
        domain.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("4321"));

        DirectoryObject user;
        user.id = QStringLiteral("CN=Administrator,CN=Users,DC=corp,DC=example,DC=com");
        user.name = QStringLiteral("Administrator");
        user.type = QStringLiteral("User");
        user.attributes.insert(QStringLiteral("sAMAccountName"),
                               QStringLiteral("Administrator"));
        user.attributes.insert(QStringLiteral("objectSid"),
                               QStringLiteral("S-1-5-21-1-2-3-500"));
        user.attributes.insert(QStringLiteral("whenChanged"),
                               QStringLiteral("2026-03-04T05:06:07Z"));
        user.attributes.insert(QStringLiteral("uSNChanged"), QStringLiteral("5555"));

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([&domain, &user]() { return QList<DirectoryObject>{domain, user}; });

        const QByteArray bindReply = server.handleCall(0, bindRequest());
        const QByteArray handle = bindReply.mid(64, 20);
        const QByteArray reply = server.handleCall(
            3, getNcChangesRequest(handle, QStringLiteral("DC=corp,DC=example,DC=com")));

        Ndr::Reader reader(reply);
        QVERIFY(reader.skip(148));
        QString pNcDn;
        QVERIFY(walkDsName(&reader, &pNcDn));
        quint32 ignored = 0;
        for (int i = 0; i < 5; ++i)
            QVERIFY(reader.u32(&ignored));
        QVERIFY(reader.skip(16));
        reader.align(8);
        quint64 high = 0, last = 0;
        QVERIFY(reader.u64(&high));
        QVERIFY(reader.u64(&last));
        quint32 prefixCount = 0;
        QVERIFY(reader.u32(&prefixCount));
        QVector<quint32> lengths;
        for (quint32 i = 0; i < prefixCount; ++i) {
            quint32 ndx = 0, length = 0, ref = 0;
            QVERIFY(reader.u32(&ndx));
            QVERIFY(reader.u32(&length));
            QVERIFY(reader.u32(&ref));
            lengths.append(length);
        }
        for (quint32 length : lengths) {
            quint32 maxCount = 0;
            QVERIFY(reader.u32(&maxCount));
            QByteArray oid;
            QVERIFY(reader.bytes(int(length), &oid));
        }
        QList<ChainEntry> entries;
        QVERIFY(walkChain(&reader, &entries));
        QCOMPARE(entries.size(), 2);

        const QByteArray invocation = reply.mid(24, 16); // uuidInvocIdSrc
        QVERIFY(invocation != QByteArray(16, '\0'));
        const auto secondsSince1601 = [](const char *iso) {
            return quint64(QDateTime::fromString(QString::fromLatin1(iso), Qt::ISODate)
                               .toSecsSinceEpoch()
                           + 11644473600LL);
        };
        for (const ChainEntry &entry : entries) {
            QCOMPARE(entry.metaCount, entry.attrCount);
            QCOMPARE(entry.metaVersion, quint32(1));
            QCOMPARE(entry.metaInvocation, invocation);
            if (entry.dn.startsWith(QStringLiteral("DC="))) {
                QCOMPARE(entry.metaChangeTime, secondsSince1601("2026-01-02T03:04:05Z"));
                QCOMPARE(entry.metaUsn, quint64(4321));
            } else {
                QCOMPARE(entry.metaChangeTime, secondsSince1601("2026-03-04T05:06:07Z"));
                QCOMPARE(entry.metaUsn, quint64(5555));
            }
        }
    }

    // A DC holds the forest's configuration and schema partitions as naming
    // contexts of their own, and a partner's DRA asks for them by name. Both
    // hang off the domain's root DN, so the suffix test that finds them also
    // finds them when the domain NC was asked for — which is why a cycle has to
    // be told which root it is answering for. Getting this wrong is silent: a
    // configuration cycle comes back empty and the partner keeps a directory
    // with no servers, sites or connections in it.
    void aConfigurationCycleServesTheConfigurationPartition()
    {
        DrsServer server;
        server.setConfig(config());
        const QString configDn = QStringLiteral("CN=Configuration,DC=corp,DC=example,DC=com");
        const QString schemaDn = QStringLiteral("CN=Schema,%1").arg(configDn);
        server.setObjectProvider([this, configDn, schemaDn]() {
            QList<DirectoryObject> objects = fixture();
            // The two roots are published on the root DSE — the store's
            // id-less object — which is where the server reads them from.
            DirectoryObject rootDse;
            rootDse.attributes.insert(QStringLiteral("configurationNamingContext"), configDn);
            rootDse.attributes.insert(QStringLiteral("schemaNamingContext"), schemaDn);
            objects.append(rootDse);
            DirectoryObject configuration;
            configuration.id = configDn;
            configuration.name = QStringLiteral("Configuration");
            configuration.type = QStringLiteral("Container");
            configuration.attributes.insert(QStringLiteral("objectGUID"),
                                            QStringLiteral("0f0f0f0f-1111-2222-3333-444444444444"));
            DirectoryObject sites;
            sites.id = QStringLiteral("CN=Sites,%1").arg(configDn);
            sites.name = QStringLiteral("Sites");
            sites.type = QStringLiteral("Container");
            objects.append(configuration);
            objects.append(sites);
            return objects;
        });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);

        const QByteArray reply = server.handleCall(3, getNcChangesRequest(handle, configDn));
        QCOMPARE(readLe32(reply, 112), quint32(2)); // cNumObjects: the root and Sites
        Ndr::Reader reader(reply);
        QVERIFY(reader.skip(148));
        QString pNcDn;
        QVERIFY(walkDsName(&reader, &pNcDn));
        QCOMPARE(pNcDn, configDn); // the reply names the NC it answered for

        // Walk past the uptodate vector and the prefix table to the chain.
        quint32 ignored = 0;
        for (int i = 0; i < 5; ++i)
            QVERIFY(reader.u32(&ignored));
        QVERIFY(reader.skip(16));
        reader.align(8);
        quint64 high = 0, last = 0;
        QVERIFY(reader.u64(&high));
        QVERIFY(reader.u64(&last));
        quint32 prefixCount = 0;
        QVERIFY(reader.u32(&prefixCount));
        QVector<quint32> lengths;
        for (quint32 i = 0; i < prefixCount; ++i) {
            quint32 ndx = 0, length = 0, ref = 0;
            QVERIFY(reader.u32(&ndx));
            QVERIFY(reader.u32(&length));
            QVERIFY(reader.u32(&ref));
            lengths.append(length);
        }
        for (quint32 length : lengths) {
            quint32 maxCount = 0;
            QVERIFY(reader.u32(&maxCount));
            QByteArray oid;
            QVERIFY(reader.bytes(int(length), &oid));
        }
        QList<ChainEntry> entries;
        QVERIFY(walkChain(&reader, &entries));
        QStringList dns;
        for (const ChainEntry &entry : entries)
            dns.append(entry.dn);
        QCOMPARE(dns.size(), 2);
        QVERIFY(dns.contains(configDn));
        QVERIFY(dns.contains(QStringLiteral("CN=Sites,%1").arg(configDn)));
        // The domain's own objects stay out of a configuration cycle.
        for (const QString &dn : dns) {
            QVERIFY(!dn.contains(QStringLiteral("CN=Users")));
            QVERIFY(dn != QStringLiteral("DC=corp,DC=example,DC=com"));
        }

        // And a domain cycle still does not sweep the configuration in: the two
        // domain objects, not the two configuration ones as well.
        const QByteArray domainReply = server.handleCall(
            3, getNcChangesRequest(handle, QStringLiteral("DC=corp,DC=example,DC=com")));
        QCOMPARE(readLe32(domainReply, 112), quint32(2));
    }

    // The DNS application partitions (DomainDnsZones, ForestDnsZones) hang off
    // the domain's root DN, and the root DSE lists them in namingContexts. A
    // domain cycle must leave them out: their objects' parents live in their
    // own NC, so the destination refused the commit with
    // WERR_DS_DRA_MISSING_PARENT (Box B 8137152796). Each partition is served
    // only on its own cycle.
    void aDomainCycleLeavesOutTheDnsApplicationPartitions()
    {
        const QString domainDn = QStringLiteral("DC=corp,DC=example,DC=com");
        const QString configDn = QStringLiteral("CN=Configuration,%1").arg(domainDn);
        const QString schemaDn = QStringLiteral("CN=Schema,%1").arg(configDn);
        const QString dnsDn = QStringLiteral("DC=DomainDnsZones,%1").arg(domainDn);
        const QString forestDnsDn = QStringLiteral("DC=ForestDnsZones,%1").arg(domainDn);

        QList<DirectoryObject> objects = fixture();
        DirectoryObject rootDse;
        // The store keeps multi-valued attributes '; '-joined, as the LDAP
        // root DSE serves them.
        rootDse.attributes.insert(QStringLiteral("namingContexts"),
                                  QStringList{domainDn, configDn, schemaDn, dnsDn, forestDnsDn}
                                      .join(QStringLiteral("; ")));
        rootDse.attributes.insert(QStringLiteral("configurationNamingContext"), configDn);
        rootDse.attributes.insert(QStringLiteral("schemaNamingContext"), schemaDn);
        objects.append(rootDse);

        objects[0].attributes.insert(QStringLiteral("instanceType"), QStringLiteral("5"));
        // An ordinary object carries instanceType 4 (IT_WRITE), not 0x1
        // (IT_NC_HEAD): it belongs to the domain NC and must still be served
        // (Box B 8137826009).
        objects[1].attributes.insert(QStringLiteral("instanceType"), QStringLiteral("4"));
        DirectoryObject domainDns;
        domainDns.id = dnsDn;
        domainDns.name = QStringLiteral("DomainDnsZones");
        domainDns.type = QStringLiteral("Container");
        domainDns.attributes.insert(QStringLiteral("instanceType"), QStringLiteral("13"));
        DirectoryObject domainDnsDeleted;
        domainDnsDeleted.id = QStringLiteral("CN=Deleted Objects,%1").arg(dnsDn);
        domainDnsDeleted.name = QStringLiteral("Deleted Objects");
        domainDnsDeleted.type = QStringLiteral("Container");
        DirectoryObject forestDns;
        forestDns.id = forestDnsDn;
        forestDns.name = QStringLiteral("ForestDnsZones");
        forestDns.type = QStringLiteral("Container");
        forestDns.attributes.insert(QStringLiteral("instanceType"), QStringLiteral("13"));
        objects.append(domainDns);
        objects.append(domainDnsDeleted);
        objects.append(forestDns);

        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([objects]() { return objects; });
        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);

        const auto chainDns = [&server, &handle](const QString &ncDn) {
            const QByteArray reply = server.handleCall(3, getNcChangesRequest(handle, ncDn));
            Ndr::Reader reader(reply);
            reader.skip(148);
            QString pNcDn;
            walkDsName(&reader, &pNcDn);
            quint32 ignored = 0;
            for (int i = 0; i < 5; ++i)
                reader.u32(&ignored);
            reader.skip(16);
            reader.align(8);
            quint64 high = 0, last = 0;
            reader.u64(&high);
            reader.u64(&last);
            quint32 prefixCount = 0;
            reader.u32(&prefixCount);
            QVector<quint32> lengths;
            for (quint32 i = 0; i < prefixCount; ++i) {
                quint32 ndx = 0, length = 0, ref = 0;
                reader.u32(&ndx);
                reader.u32(&length);
                reader.u32(&ref);
                lengths.append(length);
            }
            for (quint32 length : lengths) {
                quint32 maxCount = 0;
                reader.u32(&maxCount);
                QByteArray oid;
                reader.bytes(int(length), &oid);
            }
            QList<ChainEntry> entries;
            walkChain(&reader, &entries);
            QStringList dns;
            for (const ChainEntry &entry : entries)
                dns.append(entry.dn);
            return dns;
        };

        const QByteArray domainReply = server.handleCall(3, getNcChangesRequest(handle, domainDn));
        QCOMPARE(readLe32(domainReply, 112), quint32(2)); // cNumObjects: domain and user
        QCOMPARE(readLe32(domainReply, 128), quint32(2)); // cNumNcSizeObjectsc: this NC only
        const QStringList domainDns_ = chainDns(domainDn);
        QCOMPARE(domainDns_.size(), 2);
        for (const QString &dn : domainDns_) {
            QVERIFY(!dn.contains(QStringLiteral("DnsZones"), Qt::CaseInsensitive));
        }

        // The application partition is served on its own cycle, with both of
        // its objects and nothing from the domain partition.
        const QStringList served = chainDns(dnsDn);
        QCOMPARE(served.size(), 2);
        QVERIFY(served.contains(dnsDn));
        QVERIFY(served.contains(QStringLiteral("CN=Deleted Objects,%1").arg(dnsDn)));
    }

    void domainControllerInfoDescribesThisDc()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        const QByteArray bindReply = server.handleCall(0, bindRequest());
        const QByteArray handle = bindReply.mid(64, 20);
        const QByteArray reply =
            server.handleCall(16, domainControllerInfoRequest(handle));

        Ndr::Reader reader(reply);
        quint32 version = 0, tag = 0, items = 0, itemsRef = 0;
        QVERIFY(reader.u32(&version));
        QVERIFY(reader.u32(&tag));
        QVERIFY(reader.u32(&items));
        QVERIFY(reader.u32(&itemsRef));
        QCOMPARE(version, quint32(2));
        QCOMPARE(tag, quint32(2));
        QCOMPARE(items, quint32(1));
        QVERIFY(itemsRef != 0);

        quint32 maxCount = 0;
        QVERIFY(reader.u32(&maxCount));
        QCOMPARE(maxCount, quint32(1));

        // DS_DOMAIN_CONTROLLER_INFO_2W: seven string referents, three flags.
        QStringList referents;
        for (int i = 0; i < 7; ++i) {
            quint32 ref = 0;
            QVERIFY(reader.u32(&ref));
            QVERIFY(ref != 0);
            referents.append(QString::number(ref));
        }
        for (int i = 0; i < 3; ++i) {
            quint32 flag = 0;
            QVERIFY(reader.u32(&flag));
            QCOMPARE(flag, quint32(1)); // fIsPdc, fDsEnabled, fIsGc
        }

        // Four GUIDs: the site, the computer object, the server object and
        // this DSA's own NTDS Settings GUID — the one a client comes here for.
        reader.skip(48);
        QByteArray ntdsGuid;
        QVERIFY(reader.bytes(16, &ntdsGuid));
        const QUuid expected = Drs::sourceDsaGuid(config().domainSid,
                                                  config().netbios);
        QByteArray expectedBytes;
        appendGuid(expectedBytes, expected);
        QCOMPARE(ntdsGuid, expectedBytes);

        // The seven strings, in field order.
        QCOMPARE(readWideString(&reader), QStringLiteral("CORP"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("corp.corp.example.com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("Default-First-Site-Name"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=Default-First-Site-Name,CN=Sites,"
                                "CN=Configuration,DC=corp,DC=example,DC=com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=CORP,OU=Domain Controllers,"
                                "DC=corp,DC=example,DC=com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=CORP,CN=Servers,CN=Default-First-Site-Name,"
                                "CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=NTDS Settings,CN=CORP,CN=Servers,"
                                "CN=Default-First-Site-Name,CN=Sites,"
                                "CN=Configuration,DC=corp,DC=example,DC=com"));

        QCOMPARE(readLe32(reply, reply.size() - 4), quint32(0)); // ErrorCode
    }

    // A second DC has a name of its own, and its DSA's identity follows that
    // name rather than the domain's NetBIOS name: two DCs of one domain that
    // derived the same GUID from it would look like one DSA to a partner.
    void domainControllerInfoNamesTheDcItRunsOn()
    {
        DrsServer server;
        server.setConfig(config());
        server.setDomainNames(QStringLiteral("CORP"), QStringLiteral("DC2"),
                              QStringLiteral("corp.example.com"));
        server.setObjectProvider([this]() { return fixture(); });

        const QByteArray handle = server.handleCall(0, bindRequest()).mid(64, 20);
        const QByteArray reply =
            server.handleCall(16, domainControllerInfoRequest(handle));

        Ndr::Reader reader(reply);
        quint32 version = 0, tag = 0, items = 0, itemsRef = 0;
        QVERIFY(reader.u32(&version));
        QVERIFY(reader.u32(&tag));
        QVERIFY(reader.u32(&items));
        QVERIFY(reader.u32(&itemsRef));
        QCOMPARE(version, quint32(2));
        QCOMPARE(tag, quint32(2));
        QCOMPARE(items, quint32(1));
        QVERIFY(itemsRef != 0);

        quint32 maxCount = 0;
        QVERIFY(reader.u32(&maxCount));
        QCOMPARE(maxCount, quint32(1));
        for (int i = 0; i < 7; ++i) {
            quint32 ref = 0;
            QVERIFY(reader.u32(&ref));
            QVERIFY(ref != 0);
        }
        for (int i = 0; i < 3; ++i) {
            quint32 flag = 0;
            QVERIFY(reader.u32(&flag));
            QCOMPARE(flag, quint32(1));
        }

        reader.skip(48); // the site, computer and server object GUIDs
        QByteArray ntdsGuid;
        QVERIFY(reader.bytes(16, &ntdsGuid));
        QByteArray expectedBytes;
        appendGuid(expectedBytes,
                   Drs::sourceDsaGuid(config().domainSid, QStringLiteral("DC2")));
        QCOMPARE(ntdsGuid, expectedBytes);
        // The domain's own name is not this DSA's identity.
        QVERIFY(ntdsGuid != [this]() {
            QByteArray other;
            appendGuid(other, Drs::sourceDsaGuid(config().domainSid, config().netbios));
            return other;
        }());

        // NetBIOS name, DNS host name, site, then the four object DNs, all
        // naming this DC.
        QCOMPARE(readWideString(&reader), QStringLiteral("DC2"));
        QCOMPARE(readWideString(&reader), QStringLiteral("dc2.corp.example.com"));
        QCOMPARE(readWideString(&reader), QStringLiteral("Default-First-Site-Name"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=Default-First-Site-Name,CN=Sites,"
                                "CN=Configuration,DC=corp,DC=example,DC=com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=DC2,OU=Domain Controllers,"
                                "DC=corp,DC=example,DC=com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=DC2,CN=Servers,CN=Default-First-Site-Name,"
                                "CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("CN=NTDS Settings,CN=DC2,CN=Servers,"
                                "CN=Default-First-Site-Name,CN=Sites,"
                                "CN=Configuration,DC=corp,DC=example,DC=com"));
    }

    void crackNamesTranslatesFqdnToCanonical()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        const QByteArray bindReply = server.handleCall(0, bindRequest());
        const QByteArray handle = bindReply.mid(64, 20);
        const QByteArray reply = server.handleCall(
            12, crackNamesRequest(handle,
                                  QStringLiteral("CN=Administrator,CN=Users,"
                                                 "DC=corp,DC=example,DC=com")));

        Ndr::Reader reader(reply);
        quint32 version = 0, tag = 0, resultRef = 0, items = 0, itemsRef = 0;
        QVERIFY(reader.u32(&version));
        QVERIFY(reader.u32(&tag));
        QVERIFY(reader.u32(&resultRef));
        QVERIFY(reader.u32(&items));
        QVERIFY(reader.u32(&itemsRef));
        QCOMPARE(version, quint32(1));
        QCOMPARE(tag, quint32(1));
        QVERIFY(resultRef != 0);
        QCOMPARE(items, quint32(1));
        QVERIFY(itemsRef != 0);

        quint32 maxCount = 0;
        QVERIFY(reader.u32(&maxCount));
        QCOMPARE(maxCount, quint32(1));
        quint32 status = 0, domainRef = 0, nameRef = 0;
        QVERIFY(reader.u32(&status));
        QVERIFY(reader.u32(&domainRef));
        QVERIFY(reader.u32(&nameRef));
        QCOMPARE(status, quint32(0)); // DRSUAPI_DS_NAME_STATUS_OK
        QVERIFY(domainRef != 0);
        QVERIFY(nameRef != 0);

        QCOMPARE(readWideString(&reader), QStringLiteral("corp.example.com"));
        QCOMPARE(readWideString(&reader),
                 QStringLiteral("corp.example.com/Users/Administrator"));
        QCOMPARE(readLe32(reply, reply.size() - 4), quint32(0)); // ErrorCode
    }

    void refusesCallsOutsideTheImplementedSet()
    {
        DrsServer server;
        server.setConfig(config());
        server.setObjectProvider([this]() { return fixture(); });

        // An unimplemented opnum answers ERROR_INVALID_PARAMETER, not a
        // reply that pretends to be understood.
        const QByteArray unsupported = server.handleCall(8, QByteArray());
        QCOMPARE(unsupported.size(), 4);
        QCOMPARE(readLe32(unsupported, 0), quint32(0x57));

        // A GetNCChanges on a handle that was never bound is refused.
        QByteArray forgedHandle(20, '\x7f');
        const QByteArray invalid = server.handleCall(3, forgedHandle);
        QCOMPARE(invalid.size(), 4);
        QCOMPARE(readLe32(invalid, 0), quint32(0x000006f7)); // ERROR_INVALID_HANDLE
    }
};

#include "test_drs.moc"
QTEST_GUILESS_MAIN(DrsTest)
