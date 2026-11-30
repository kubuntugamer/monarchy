// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef LDAPCLIENT_H
#define LDAPCLIENT_H

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QSslSocket>
#include <QString>
#include <QStringList>

// Real LDAP v3 (RFC 4511) wire client. Speaks BER over TCP to any LDAP server,
// including Monarchy's own DC. Synchronous/blocking: create one per worker thread
// or per operation; never share across threads.
class LdapClient
{
public:
    struct Entry {
        QString dn;
        QMap<QString, QStringList> attrs;
    };

    LdapClient() = default;
    ~LdapClient();

    LdapClient(const LdapClient &) = delete;
    LdapClient &operator=(const LdapClient &) = delete;

    bool open(const QString &host, quint16 port, QString *error, int timeoutMs = 5000);
    // StartTLS (RFC 4511 §4.14): a server that refuses a simple bind on a clear
    // connection — as Samba and AD both do — answers only once the socket is
    // encrypted. The certificate is requested but not verified: a DC trusts a
    // peer by its own PKI, and neither side of this exchange has the other's
    // root installed. Nothing below the TLS layer is sent before it is up.
    bool startTls(QString *error, int timeoutMs = 5000);
    bool bind(const QString &dn, const QString &password, QString *error);
    QList<Entry> search(const QString &base, int scope, const QString &filter,
                        const QStringList &attributes, QString *error);
    bool add(const QString &dn, const QMap<QString, QStringList> &attrs, QString *error);
    bool modify(const QString &dn, const QMap<QString, QStringList> &replace, QString *error);
    // The same two operations for values that are octets, not text: a password
    // is UTF-16LE and a SID or GUID is binary, and neither survives a round
    // trip through a QString.
    bool add(const QString &dn, const QMap<QString, QList<QByteArray>> &attrs, QString *error);
    bool modify(const QString &dn, const QMap<QString, QList<QByteArray>> &replace,
                QString *error);
    bool del(const QString &dn, QString *error);
    void close(); // unbind + disconnect

    bool isOpen() const { return m_socket.state() == QAbstractSocket::ConnectedState; }
    // Result code of the last search's SearchResultDone (0 on success), so a
    // caller can tell "nothing matched" from "refused" without parsing text.
    int lastResultCode() const { return m_lastResultCode; }

private:
    bool sendMessage(const QByteArray &message);
    bool readMessage(QByteArray *frame, int timeoutMs, QString *error);
    bool waitResult(quint8 expectTag, int *resultCode, int timeoutMs, QString *error);

    QSslSocket m_socket;
    QByteArray m_buffer;
    int m_nextId = 1;
    int m_lastResultCode = 0;
};

#endif // LDAPCLIENT_H
