// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CREDENTIALBLOB_H
#define CREDENTIALBLOB_H

#include <QByteArray>
#include <QString>

// DRS replicates a password as the material a SAM store keeps, never as the
// cleartext it was made from: unicodePwd carries the NT one-way function and
// supplementalCredentials carries the Kerberos keys, packed in the
// USER_PROPERTIES blob (MS-SAMR 2.2.10.1). A DC that pulls an account and
// stores neither keeps keys of its own making, and then a ticket the peer's KDC
// sealed can be neither opened here nor have its PAC signature checked.
namespace CredentialBlob {

struct Keys {
    QByteArray ntHash; // sixteen octets: the RC4-HMAC long-term key
    QByteArray aes128;
    QByteArray aes256;
    QString salt; // the salt the sender derived the keys with, as it spells it

    bool any() const { return !ntHash.isEmpty() || !aes128.isEmpty() || !aes256.isEmpty(); }
};

// MS-DRSR 4.1.10.5.11: a secret attribute is individually encrypted inside the
// DRS reply, on top of the transport's own sealing. The value is a sixteen-byte
// random salt, then RC4 under MD5(RPC session key || salt) of a four-byte CRC32
// of the plaintext followed by the plaintext. A value whose checksum does not
// match is not the secret it claims to be, and yields nothing.
QByteArray decryptSecretAttribute(const QByteArray &value, const QByteArray &sessionKey);

// The NT one-way function a replicated unicodePwd carries, given the value the
// enclosing DRS sealing has already been removed from. A sender obfuscates it a
// second time under the account's RID (Samba's sam_rid_crypt): two DES keys
// built from the RID bytes repeated across fourteen octets, one per half of the
// hash. The RID is per account, so a hash copied from one account to another
// would not unwrap; only a sixteen-octet value under a non-zero RID is read.
QByteArray ntHashFromUnicodePwd(const QByteArray &value, quint32 rid);

// The Kerberos keys inside a replicated supplementalCredentials value. The blob
// is a named list of packages; the one that carries AES keys is
// "Primary:Kerberos-Newer-Keys" (KERB_STORED_CREDENTIAL_NEW, MS-KILE 2.2.2.3),
// whose entries name their etype and point into the blob for the bytes.
// `error` names what was missing when it returns false.
bool supplementalCredentials(const QByteArray &blob, Keys *out, QString *error);

// The clear form of a replicated unicodePwd: the value decrypted (with the RPC
// session key the enclosing reply was sealed under), then unwrapped from the
// RID's DES obfuscation. Both layers are what a stock DC writes.
QByteArray unicodePwdNtHash(const QByteArray &value, const QByteArray &sessionKey,
                            quint32 rid);

} // namespace CredentialBlob

#endif // CREDENTIALBLOB_H
