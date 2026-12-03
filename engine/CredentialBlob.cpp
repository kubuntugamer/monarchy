// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "CredentialBlob.h"

#include <QCryptographicHash>
#include <QList>
#include <QString>
#include <QStringList>

#include "Des.h"

namespace CredentialBlob {

namespace {

quint16 readLe16(const QByteArray &bytes, int offset)
{
    if (offset < 0 || offset + 2 > bytes.size())
        return 0;
    return quint16(quint8(bytes.at(offset)))
           | (quint16(quint8(bytes.at(offset + 1))) << 8);
}

quint32 readLe32(const QByteArray &bytes, int offset)
{
    if (offset < 0 || offset + 4 > bytes.size())
        return 0;
    return quint32(quint8(bytes.at(offset)))
           | (quint32(quint8(bytes.at(offset + 1))) << 8)
           | (quint32(quint8(bytes.at(offset + 2))) << 16)
           | (quint32(quint8(bytes.at(offset + 3))) << 24);
}

bool slice(const QByteArray &bytes, int offset, int length, QByteArray *out)
{
    if (!out || offset < 0 || length < 0 || offset + length > bytes.size())
        return false;
    *out = bytes.mid(offset, length);
    return true;
}

// USER_PROPERTIES as a stock DC writes it and as Samba 4.24 writes it: three
// double words, 96 bytes a reader ignores, then the 0x0050 signature and the
// number of named packages. The length field is what a reader is meant to
// trust, and it is the only bound used here.
constexpr int kPropertiesHeader = 112;
constexpr int kSignatureOffset = 108;
constexpr int kCountOffset = 110;
constexpr quint16 kPropertiesSignature = 0x0050;
// USER_PROPERTY: the name's length in bytes (with its terminator), the value's
// length, a reserved word, then the name and the value, with no padding
// between one property and the next.
constexpr int kPropertyHeader = 6;
// KERB_STORED_CREDENTIAL_NEW (package_PrimaryKerberosBlob revision 4): the
// version and flags, four counts, the salt's length, its size and the offset of
// its bytes, then the default iteration count.
constexpr int kStoredCredentialNewHeader = 24;
// package_PrimaryKerberosKey4: two reserved words, a reserved double word, the
// iteration count, the etype, the byte count and the offset of the bytes.
constexpr int kKeyDataNew = 24;

constexpr quint32 kKeyTypeRc4Hmac = 3;
constexpr quint32 kKeyTypeAes128 = 17;
constexpr quint32 kKeyTypeAes256 = 18;

// RC4 (SCHNEIER 17.1) over one buffer: the secret attributes are sealed with a
// fresh key per value, so the keystream does not continue past the value.
QByteArray rc4(const QByteArray &key, const QByteArray &data)
{
    if (key.isEmpty())
        return QByteArray();
    unsigned char state[256];
    for (int i = 0; i < 256; ++i)
        state[i] = static_cast<unsigned char>(i);
    int j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + state[i] + static_cast<unsigned char>(key.at(i % key.size()))) & 0xff;
        const unsigned char swap = state[i];
        state[i] = state[j];
        state[j] = swap;
    }
    QByteArray out(data.size(), '\0');
    int i = 0;
    j = 0;
    for (int k = 0; k < data.size(); ++k) {
        i = (i + 1) & 0xff;
        j = (j + state[i]) & 0xff;
        const unsigned char swap = state[i];
        state[i] = state[j];
        state[j] = swap;
        const unsigned char byte = static_cast<unsigned char>(
            state[(state[i] + state[j]) & 0xff] ^ static_cast<unsigned char>(data.at(k)));
        out[k] = char(byte);
    }
    return out;
}

// CRC-32 as ISO/IEC 13239 gives it and zlib computes it: reflected, polynomial
// 0xEDB88320, initial and final value all ones.
quint32 crc32Of(const QByteArray &data)
{
    quint32 crc = 0xffffffffu;
    for (const char byte : data) {
        crc ^= quint8(byte);
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return crc ^ 0xffffffffu;
}

struct Package {
    QString name;
    QByteArray value;
};

// A package's value is written hex-encoded — ASCII digits, two per byte — for
// the packages that hold a structure, while the list of package names is
// written as its own UTF-16 text. Reading a value that is not entirely hex as
// it stands is what tells the two apart without a table of names to keep.
QByteArray decodedValue(const QByteArray &value)
{
    if (value.isEmpty() || value.size() % 2 != 0)
        return value;
    for (const char ch : value) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
            return value;
    }
    return QByteArray::fromHex(value);
}

// The named packages in the blob. A package whose declared lengths run past the
// blob ends the list: nothing after it can be trusted to start where it says.
QList<Package> packages(const QByteArray &blob, QString *error)
{
    QList<Package> found;
    if (blob.size() < kPropertiesHeader) {
        if (error)
            *error = QStringLiteral("blob is %1 bytes, shorter than the %2-byte header")
                         .arg(blob.size())
                         .arg(kPropertiesHeader);
        return found;
    }
    if (readLe16(blob, kSignatureOffset) != kPropertiesSignature) {
        if (error)
            *error = QStringLiteral("blob carries 0x%1 where the 0x0050 signature belongs")
                         .arg(readLe16(blob, kSignatureOffset), 4, 16, QLatin1Char('0'));
        return found;
    }
    int limit = blob.size();
    const quint32 declared = readLe32(blob, 4);
    if (declared >= quint32(kPropertiesHeader) && declared <= quint32(blob.size()))
        limit = int(declared);
    const quint32 count = readLe16(blob, kCountOffset);

    int offset = kPropertiesHeader;
    for (quint32 i = 0; i < count; ++i) {
        if (offset + kPropertyHeader > limit)
            break;
        const quint32 nameLength = readLe16(blob, offset);
        const quint32 valueLength = readLe16(blob, offset + 2);
        const int nameOffset = offset + kPropertyHeader;
        const int valueOffset = nameOffset + int(nameLength);
        const int entryEnd = valueOffset + int(valueLength);
        if (nameLength > quint32(limit) || valueLength > quint32(limit)
            || entryEnd > limit || valueOffset < nameOffset)
            break;
        QByteArray nameBytes;
        slice(blob, nameOffset, int(nameLength), &nameBytes);
        // The name includes its UTF-16 terminator; dropping it here is what
        // makes the comparison below a name comparison and not a prefix one.
        while (nameBytes.size() >= 2 && nameBytes.endsWith(QByteArray("\0\0", 2)))
            nameBytes.chop(2);
        Package package;
        package.name = QString::fromUtf16(
            reinterpret_cast<const char16_t *>(nameBytes.constData()), nameBytes.size() / 2);
        QByteArray raw;
        slice(blob, valueOffset, int(valueLength), &raw);
        package.value = decodedValue(raw);
        found.append(package);
        offset = entryEnd;
    }
    return found;
}

// KERB_STORED_CREDENTIAL_NEW, the package AES-capable senders write. Every key
// names its etype and the offset of its bytes in this same value, so the arrays
// are walked rather than assumed: the counts are what the sender wrote.
bool storedCredentialNew(const QByteArray &value, Keys *out, QString *error)
{
    if (value.size() < kStoredCredentialNewHeader) {
        if (error)
            *error = QStringLiteral("Kerberos-Newer-Keys is %1 bytes, shorter than its header")
                         .arg(value.size());
        return false;
    }
    const quint16 credentialCount = readLe16(value, 4);
    const quint16 serviceCount = readLe16(value, 6);
    const quint16 oldCount = readLe16(value, 8);
    const quint16 olderCount = readLe16(value, 10);
    const quint32 saltLength = readLe16(value, 12);
    const quint32 saltOffset = readLe32(value, 16);
    if (saltLength > 0 && saltOffset > 0) {
        QByteArray saltBytes;
        if (slice(value, int(saltOffset), int(saltLength), &saltBytes)) {
            // The sender spells the salt as UTF-16, as it does the package
            // names; the store keeps it as text, which is what the KDC derives
            // from when it keys an account here.
            if (saltBytes.size() % 2 != 0)
                saltBytes.chop(1);
            out->salt = QString::fromUtf16(reinterpret_cast<const char16_t *>(saltBytes.constData()),
                                           saltBytes.size() / 2);
        }
    }

    int offset = kStoredCredentialNewHeader;
    const int total = credentialCount + serviceCount + oldCount + olderCount;
    for (int i = 0; i < total; ++i) {
        if (offset + kKeyDataNew > value.size())
            break;
        const quint32 keyType = readLe32(value, offset + 12);
        const quint32 keyLength = readLe32(value, offset + 16);
        const quint32 keyOffset = readLe32(value, offset + 20);
        QByteArray key;
        const bool read = slice(value, int(keyOffset), int(keyLength), &key);
        if (read) {
            switch (keyType) {
            case kKeyTypeRc4Hmac:
                if (out->ntHash.isEmpty() && key.size() == 16)
                    out->ntHash = key;
                break;
            case kKeyTypeAes128:
                if (out->aes128.isEmpty() && key.size() == 16)
                    out->aes128 = key;
                break;
            case kKeyTypeAes256:
                if (out->aes256.isEmpty() && key.size() == 32)
                    out->aes256 = key;
                break;
            default:
                // DES and the RC4 forms this store does not key from are left
                // alone; storing an etype the KDC cannot issue from would only
                // make a later lookup harder to explain.
                break;
            }
        }
        offset += kKeyDataNew;
    }
    if (!out->any()) {
        if (error)
            *error = QStringLiteral("Kerberos-Newer-Keys names %1 credentials, none of "
                                    "which is an RC4, AES128 or AES256 key")
                         .arg(total);
        return false;
    }
    return true;
}

} // namespace

QByteArray decryptSecretAttribute(const QByteArray &value, const QByteArray &sessionKey)
{
    constexpr int kSaltSize = 16;
    constexpr int kCrcSize = 4;
    if (sessionKey.isEmpty() || value.size() <= kSaltSize + kCrcSize)
        return QByteArray();
    const QByteArray salt = value.left(kSaltSize);
    const QByteArray key = QCryptographicHash::hash(sessionKey + salt, QCryptographicHash::Md5);
    const QByteArray plain = rc4(key, value.mid(kSaltSize));
    if (plain.size() <= kCrcSize)
        return QByteArray();
    const QByteArray payload = plain.mid(kCrcSize);
    // The checksum covers the plaintext and travels inside the ciphertext, so a
    // wrong session key — or a value that is not a secret at all — is caught
    // here instead of being stored as a key that authenticates nothing.
    if (readLe32(plain, 0) != crc32Of(payload))
        return QByteArray();
    return payload;
}

QByteArray ntHashFromUnicodePwd(const QByteArray &value, quint32 rid)
{
    // Samba's sam_rid_crypt: the RID's four bytes, little-endian, repeated
    // across fourteen octets, of which the first seven key one half of the hash
    // and the last seven the other. A user with the RID the sender used is the
    // only one who can unwrap it, so a zero RID names no hash at all.
    if (value.size() != 16 || rid == 0)
        return QByteArray();
    QByteArray ride(14, '\0');
    for (int i = 0; i < ride.size(); ++i)
        ride[i] = char((rid >> (8 * (i % 4))) & 0xff);
    const QByteArray first = Des::keyFromPassword(ride.left(7));
    const QByteArray second = Des::keyFromPassword(ride.mid(7, 7));
    if (first.size() != 8 || second.size() != 8)
        return QByteArray();
    return Des::decryptBlock(first, value.left(8)) + Des::decryptBlock(second, value.mid(8, 8));
}

QByteArray unicodePwdNtHash(const QByteArray &value, const QByteArray &sessionKey, quint32 rid)
{
    return ntHashFromUnicodePwd(decryptSecretAttribute(value, sessionKey), rid);
}

bool supplementalCredentials(const QByteArray &blob, Keys *out, QString *error)
{
    if (!out)
        return false;
    *out = Keys();
    QString localError;
    const QList<Package> found = packages(blob, &localError);
    QStringList names;
    for (const Package &package : found) {
        if (package.name.compare(QLatin1String("Primary:Kerberos-Newer-Keys"),
                                 Qt::CaseInsensitive) == 0)
            return storedCredentialNew(package.value, out, error);
        names.append(package.name);
    }
    if (error)
        *error = localError.isEmpty()
                     ? QStringLiteral("no Primary:Kerberos-Newer-Keys package (the blob names: %1)")
                           .arg(names.isEmpty() ? QStringLiteral("none") : names.join(QLatin1String(", ")))
                     : localError;
    return false;
}

} // namespace CredentialBlob
