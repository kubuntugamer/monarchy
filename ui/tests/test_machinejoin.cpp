// SPDX-FileCopyrightText: 2026 Monarchy contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// The join half of promotion: the two pieces of an account that the partner's
// KDC reads back — the secret, in the encoding the wire spells it, and the
// service principal name it looks a ticket request up by. Both are shapes a
// peer measures, so they are pinned here rather than left to the rig.

#include <QtTest>

#include "MachineJoin.h"

class MachineJoinTest : public QObject
{
    Q_OBJECT

private slots:
    void thePasswordIsQuotedAndUtf16le();
    void theDrsServicePrincipalIsTheThreePartName();
};

void MachineJoinTest::thePasswordIsQuotedAndUtf16le()
{
    const QString password = QStringLiteral("Aa1!Pa55");
    const QByteArray value = MachineJoin::unicodePwdValue(password);
    // Two quotes and the password, two bytes per character: a server that reads
    // this as UTF-8 sees a run of UTF-16 code units, which is what the old
    // one-character-off secret came from.
    QCOMPARE(value.size(), (password.size() + 2) * 2);
    QCOMPARE(value.at(0), '"');
    QCOMPARE(value.at(1), '\0');
    QCOMPARE(value.at(value.size() - 2), '"');
    QCOMPARE(value.at(value.size() - 1), '\0');
    // ASCII in UTF-16LE: the low byte is the character and every high byte is
    // zero, which is what tells a server the value is UTF-16 rather than UTF-8.
    for (int i = 0; i < password.size(); ++i) {
        QCOMPARE(value.at(2 + 2 * i), password.at(i).toLatin1());
        QCOMPARE(value.at(3 + 2 * i), '\0');
    }
}

void MachineJoinTest::theDrsServicePrincipalIsTheThreePartName()
{
    const QUuid guid = QUuid::fromString(QStringLiteral("85e0ff95-2eca-4c90-b59d-900600609758"));
    // Byte for byte the name 4.24.7 registers on its own DC's account: guid
    // lower case without braces, the domain appended as a third part.
    QCOMPARE(MachineJoin::drsServicePrincipalName(guid, QStringLiteral("SB.TEST")),
             QStringLiteral("E3514235-4B06-11D1-AB04-00C04FC2DCD2/"
                            "85e0ff95-2eca-4c90-b59d-900600609758/sb.test"));
    // No two-part form is registered: its own account carries one name, and a
    // client asks for the one with the domain on it.
    QVERIFY(!MachineJoin::drsServicePrincipalName(guid, QStringLiteral("sb.test"))
                 .endsWith(QStringLiteral("/85e0ff95-2eca-4c90-b59d-900600609758")));
    // Nothing to register without an identity.
    QVERIFY(MachineJoin::drsServicePrincipalName(QUuid(), QStringLiteral("sb.test")).isEmpty());
    QVERIFY(MachineJoin::drsServicePrincipalName(guid, QString()).isEmpty());
}

QTEST_MAIN(MachineJoinTest)
#include "test_machinejoin.moc"
