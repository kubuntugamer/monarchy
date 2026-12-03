// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// A pulled account arrives with its password as material, not as cleartext:
// unicodePwd is the NT one-way function under the account RID's DES
// obfuscation, and supplementalCredentials is a USER_PROPERTIES list of named
// packages, the AES keys living in "Primary:Kerberos-Newer-Keys". The shapes
// here are the ones a Samba 4.24 DC was measured sending, built byte for byte,
// because a decoder that reads past an offset yields a key that looks plausible
// and authenticates nothing.

#include <QtTest>

#include <QPair>

#include "CredentialBlob.h"

namespace {

void appendLe16(QByteArray *bytes, quint16 value)
{
    bytes->append(char(value & 0xff));
    bytes->append(char((value >> 8) & 0xff));
}

void appendLe32(QByteArray *bytes, quint32 value)
{
    bytes->append(char(value & 0xff));
    bytes->append(char((value >> 8) & 0xff));
    bytes->append(char((value >> 16) & 0xff));
    bytes->append(char((value >> 24) & 0xff));
}

void setLe16(QByteArray *bytes, int offset, quint16 value)
{
    for (int i = 0; i < 2; ++i)
        (*bytes)[offset + i] = char((value >> (8 * i)) & 0xff);
}

void setLe32(QByteArray *bytes, int offset, quint32 value)
{
    for (int i = 0; i < 4; ++i)
        (*bytes)[offset + i] = char((value >> (8 * i)) & 0xff);
}

QByteArray utf16z(const QString &text)
{
    QByteArray bytes;
    for (const QChar unit : text) {
        appendLe16(&bytes, unit.unicode());
    }
    appendLe16(&bytes, 0);
    return bytes;
}

// package_PrimaryKerberosKey4: two reserved words, a reserved double word, the
// iteration count, then etype, byte count and the offset of the bytes inside
// the package.
void appendKeyData(QByteArray *bytes, quint32 etype, quint32 length, quint32 offset,
                   quint32 iteration = 4096)
{
    appendLe16(bytes, 0);
    appendLe16(bytes, 0);
    appendLe32(bytes, 0);
    appendLe32(bytes, iteration);
    appendLe32(bytes, etype);
    appendLe32(bytes, length);
    appendLe32(bytes, offset);
}

// A package_PrimaryKerberosBlob revision 4 holding an RC4 key, an AES128 and an
// AES256 key and the salt they were derived with. The salt and the keys follow
// the arrays, and every entry names the offset of its own bytes.
QByteArray newerKeysValue(const QByteArray &ntHash, const QByteArray &aes128,
                          const QByteArray &aes256, const QString &salt)
{
    // The salt is written as UTF-16, the way the sender spells an account's
    // salt, and its length and size are in bytes.
    QByteArray saltBytes;
    for (const QChar unit : salt) {
        appendLe16(&saltBytes, unit.unicode());
    }
    constexpr int kHeader = 24;
    constexpr int kKeyData = 24;
    const int saltOffset = kHeader + 3 * kKeyData;
    const int rc4Offset = saltOffset + saltBytes.size();
    const int aes128Offset = rc4Offset + ntHash.size();
    const int aes256Offset = aes128Offset + aes128.size();

    QByteArray bytes;
    appendLe16(&bytes, 4); // version
    appendLe16(&bytes, 0); // flags
    appendLe16(&bytes, 3); // num_keys
    appendLe16(&bytes, 0); // num_service_keys
    appendLe16(&bytes, 0); // num_old_keys
    appendLe16(&bytes, 0); // num_older_keys
    appendLe16(&bytes, saltBytes.size());
    appendLe16(&bytes, saltBytes.size());
    appendLe32(&bytes, saltOffset);
    appendLe32(&bytes, 4096); // default iteration count
    appendKeyData(&bytes, 3, ntHash.size(), rc4Offset);
    appendKeyData(&bytes, 17, aes128.size(), aes128Offset);
    appendKeyData(&bytes, 18, aes256.size(), aes256Offset);
    bytes.append(saltBytes);
    bytes.append(ntHash);
    bytes.append(aes128);
    bytes.append(aes256);
    return bytes;
}

// One USER_PROPERTY entry. The name and the value are written one after the
// other with no padding, which is what the sender was measured doing.
void appendPackage(QByteArray *bytes, const QString &name, const QByteArray &value)
{
    const QByteArray nameBytes = utf16z(name);
    appendLe16(bytes, nameBytes.size());
    appendLe16(bytes, value.size());
    appendLe16(bytes, 1);
    bytes->append(nameBytes);
    bytes->append(value);
}

// The whole USER_PROPERTIES blob: three double words, 96 bytes a reader
// ignores, the 0x0050 signature and the count, then the properties. The values
// that hold a structure travel hex-encoded, which is how the sender writes
// them.
QByteArray properties(const QList<QPair<QString, QByteArray>> &packages)
{
    QByteArray bytes(112, '\0');
    for (const auto &package : packages)
        appendPackage(&bytes, package.first, package.second);
    setLe32(&bytes, 4, quint32(bytes.size())); // the total the reader trusts
    setLe16(&bytes, 108, 0x0050);
    setLe16(&bytes, 110, quint16(packages.size()));
    return bytes;
}

const QByteArray kRc4 = QByteArray::fromHex("00112233445566778899aabbccddeeff");
const QByteArray kAes128 = QByteArray::fromHex("0102030405060708090a0b0c0d0e0f10");
const QByteArray kAes256 =
    QByteArray::fromHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");

} // namespace

class CredentialBlobTest : public QObject
{
    Q_OBJECT

private slots:
    void theHashUnwrapsUnderTheAccountsOwnRid();
    void aValueTheRidDoesNotUnwrapYieldsNothing();
    void theNewerKeysPackageYieldsTheKeysAndTheirSalt();
    void aBlobWithoutTheNewerKeysPackageYieldsNothing();
    void aValueThatPointsPastItselfYieldsNothing();
};

void CredentialBlobTest::theHashUnwrapsUnderTheAccountsOwnRid()
{
    // Measured: one password, three accounts, three unicodePwd values, and one
    // hash underneath all of them. Two accounts with the same password do not
    // replicate the same ciphertext, because the RID keys the obfuscation.
    const QByteArray administrator =
        QByteArray::fromHex("8a0dccf1bfb01ee23e1b9785e00df68f");
    const QByteArray hashprobe = QByteArray::fromHex("5e20b81087aa1c72f166b948d5bba30f");
    const QByteArray expected = QByteArray::fromHex("2dbce2b1a526122de548d7e7d7a2c8d5");
    QCOMPARE(CredentialBlob::ntHashFromUnicodePwd(administrator, 500u), expected);
    QCOMPARE(CredentialBlob::ntHashFromUnicodePwd(hashprobe, 1109u), expected);
    // The same value under the wrong RID is a different hash, so a store that
    // guessed at the RID would key the account from something that never
    // authenticated anyone.
    QVERIFY(CredentialBlob::ntHashFromUnicodePwd(hashprobe, 500u) != expected);
}

void CredentialBlobTest::aValueTheRidDoesNotUnwrapYieldsNothing()
{
    // A user with RID 0 does not exist, and a value that is not sixteen octets
    // is not a hash under this encoding: both yield nothing rather than a
    // secret that fails every logon.
    QVERIFY(CredentialBlob::ntHashFromUnicodePwd(kRc4, 0u).isEmpty());
    QVERIFY(CredentialBlob::ntHashFromUnicodePwd(QByteArray("\"Pa55word!\"", 11), 500u).isEmpty());
    QVERIFY(CredentialBlob::ntHashFromUnicodePwd(QByteArray(), 500u).isEmpty());
}

void CredentialBlobTest::theNewerKeysPackageYieldsTheKeysAndTheirSalt()
{
    const QByteArray blob = properties({
        {QStringLiteral("Primary:WDigest"), QByteArray(20, '0')},
        {QStringLiteral("Primary:Kerberos-Newer-Keys"),
         newerKeysValue(kRc4, kAes128, kAes256, QStringLiteral("SB.TESTkrbtgt")).toHex()},
    });
    CredentialBlob::Keys keys;
    QString error;
    QVERIFY2(CredentialBlob::supplementalCredentials(blob, &keys, &error), qPrintable(error));
    QCOMPARE(keys.ntHash, kRc4);
    QCOMPARE(keys.aes128, kAes128);
    QCOMPARE(keys.aes256, kAes256);
    QCOMPARE(keys.salt, QStringLiteral("SB.TESTkrbtgt"));
    QVERIFY(keys.any());
}

void CredentialBlobTest::aBlobWithoutTheNewerKeysPackageYieldsNothing()
{
    // A package list that names only WDigest is not an error in the blob's
    // framing, but it carries no Kerberos key: the decoder says which packages
    // it did find rather than reporting an empty success.
    const QByteArray blob = properties({
        {QStringLiteral("Primary:WDigest"), QByteArray(20, '0')},
        {QStringLiteral("Packages"), utf16z(QStringLiteral("WDigest"))},
    });
    CredentialBlob::Keys keys;
    QString error;
    QVERIFY(!CredentialBlob::supplementalCredentials(blob, &keys, &error));
    QVERIFY(!keys.any());
    QVERIFY2(error.contains(QLatin1String("Primary:WDigest")), qPrintable(error));
    QVERIFY2(error.contains(QLatin1String("Primary:Kerberos-Newer-Keys")), qPrintable(error));
}

void CredentialBlobTest::aValueThatPointsPastItselfYieldsNothing()
{
    // The key's offset is what says where its bytes are; a value that claims to
    // be longer than the blob must not read the neighbouring package's bytes
    // and hand them back as a key.
    QByteArray value = newerKeysValue(kRc4, kAes128, kAes256, QStringLiteral("salt"));
    // The second entry is AES128; its byte count is the field after its etype,
    // and points past the end of the value.
    setLe32(&value, 24 + 24 + 16, 4096);
    const QByteArray blob = properties({
        {QStringLiteral("Primary:Kerberos-Newer-Keys"), value.toHex()},
    });
    CredentialBlob::Keys keys;
    QString error;
    QVERIFY(CredentialBlob::supplementalCredentials(blob, &keys, &error));
    // The other two keys still decode; the one that points outside does not.
    QCOMPARE(keys.ntHash, kRc4);
    QVERIFY(keys.aes128.isEmpty());
    QCOMPARE(keys.aes256, kAes256);

    // And a blob shorter than its own key array is refused outright.
    const QByteArray shortBlob = properties({
        {QStringLiteral("Primary:Kerberos-Newer-Keys"), value.left(20).toHex()},
    });
    CredentialBlob::Keys none;
    QVERIFY(!CredentialBlob::supplementalCredentials(shortBlob, &none, &error));
    QVERIFY(!none.any());

    // A blob that does not carry the 0x0050 signature is not a package list at
    // all, and is named as such rather than reported as an empty one.
    QByteArray unsignedBlob = blob;
    setLe16(&unsignedBlob, 108, 0);
    QVERIFY(!CredentialBlob::supplementalCredentials(unsignedBlob, &none, &error));
    QVERIFY2(error.contains(QLatin1String("0x0050")), qPrintable(error));
}

QTEST_MAIN(CredentialBlobTest)
#include "test_credentialblob.moc"
