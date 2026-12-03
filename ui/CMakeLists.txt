# SPDX-FileCopyrightText: 2026 Monarchy contributors
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.16)

option(MONARCHY_WITH_LDAP "Build with OpenLDAP backend support" OFF)
option(MONARCHY_WITH_SAMBA "Build with Samba backend support" OFF)
project(monarchy-ui VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(Qt6 6.5 REQUIRED COMPONENTS Widgets Core Gui PrintSupport Concurrent Network)

add_library(monarchy-ui-core STATIC
    src/objecticons.h
    src/objecticons.cpp
    src/resultsmodel.h
    src/resultsmodel.cpp
    src/consoleview.h
    src/consoleview.cpp
    src/propertysheet.h
    src/propertysheet.cpp
    ../backend/ConnectionService.h
    ../backend/ConnectionService.cpp
    ../backend/DirectoryService.h
    ../backend/DirectoryService.cpp
    ../backend/LdapClient.h
    ../backend/LdapClient.cpp
    ../backend/AdminService.h
    ../backend/AdminService.cpp
    ../engine/LdapServer.h
    ../engine/LdapServer.cpp
    ../engine/DcService.h
    ../engine/DcService.cpp
    ../engine/DnsServer.h
    ../engine/DnsServer.cpp
    ../engine/Provisioner.h
    ../engine/Provisioner.cpp
    ../engine/Ntlm.h
    ../engine/Ntlm.cpp
    ../engine/NtlmClient.cpp
    ../engine/ReplicaTopology.h
    ../engine/ReplicaTopology.cpp
    ../engine/TrustPassword.h
    ../engine/TrustPassword.cpp
    ../engine/ReplicationAgent.h
    ../engine/ReplicationAgent.cpp
    ../engine/Aes.h
    ../engine/Aes.cpp
    ../engine/Des.h
    ../engine/Des.cpp
    ../engine/Asn1.h
    ../engine/Asn1.cpp
    ../engine/Gss.h
    ../engine/Gss.cpp
    ../engine/Krb5.h
    ../engine/Krb5.cpp
    ../engine/Pac.h
    ../engine/Pac.cpp
    ../engine/Kdc.h
    ../engine/Kdc.cpp
    ../engine/Kpasswd.h
    ../engine/Kpasswd.cpp
    ../engine/LogonHours.h
    ../engine/LogonHours.cpp
    ../engine/WorkstationRestriction.h
    ../engine/WorkstationRestriction.cpp
    ../engine/PasswordAge.h
    ../engine/PasswordAge.cpp
    ../engine/SmbPaths.h
    ../engine/Ndr.h
    ../engine/Ndr.cpp
    ../engine/Rpc.h
    ../engine/Rpc.cpp
    ../engine/Samr.h
    ../engine/Samr.cpp
    ../engine/Rap.h
    ../engine/Rap.cpp
    ../engine/Lsad.h
    ../engine/Lsad.cpp
    ../engine/Netlogon.h
    ../engine/Netlogon.cpp
    ../engine/Schannel.h
    ../engine/Schannel.cpp
    ../engine/Epm.h
    ../engine/Epm.cpp
    ../engine/Srvsvc.h
    ../engine/Srvsvc.cpp
    ../engine/Browser.cpp
    ../engine/PasswordSettings.cpp
    ../engine/Smb1.h
    ../engine/Smb1.cpp
    ../engine/Smb2.h
    ../engine/Smb2.cpp
    ../engine/Smb3Crypto.cpp
    ../engine/MachineJoin.h
    ../engine/MachineJoin.cpp
    ../engine/CredentialBlob.h
    ../engine/CredentialBlob.cpp
    ../engine/Drs.h
    ../engine/Drs.cpp
    ../engine/DrsClient.h
    ../engine/DrsClient.cpp
)

target_include_directories(monarchy-ui-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../backend
    ${CMAKE_CURRENT_SOURCE_DIR}/../engine
)

target_compile_definitions(monarchy-ui-core PUBLIC
    $<$<BOOL:${MONARCHY_WITH_LDAP}>:MONARCHY_WITH_LDAP>
    $<$<BOOL:${MONARCHY_WITH_SAMBA}>:MONARCHY_WITH_SAMBA>
)

if(MONARCHY_WITH_LDAP)
    # The runtime libraries are not enough: ldap.h and lber.h come from the -dev
    # package, and a bare find_library failure sends a contributor looking for a
    # library that is already installed.
    find_library(LDAP_LIBRARY ldap)
    find_library(LBER_LIBRARY lber)
    if(NOT LDAP_LIBRARY OR NOT LBER_LIBRARY)
        message(FATAL_ERROR
            "MONARCHY_WITH_LDAP=ON needs the OpenLDAP development files, which "
            "provide ldap.h and lber.h. Install libldap2-dev (Debian/Ubuntu), "
            "openldap-devel (Fedora) or openldap-dev (Alpine) and configure again.")
    endif()
    find_library(SASL2_LIBRARY sasl2)
    target_link_libraries(monarchy-ui-core PUBLIC ${LDAP_LIBRARY} ${LBER_LIBRARY})
    if(SASL2_LIBRARY)
        target_link_libraries(monarchy-ui-core PUBLIC ${SASL2_LIBRARY})
    endif()
endif()

target_link_libraries(monarchy-ui-core PUBLIC
    Qt6::Widgets
    Qt6::Core
    Qt6::Gui
    Qt6::PrintSupport
    Qt6::Concurrent
    Qt6::Network
)

add_executable(monarchy-ui
    src/main.cpp
    src/mainwindow.h
    src/mainwindow.cpp
    resources/resources.qrc
)

target_link_libraries(monarchy-ui PRIVATE monarchy-ui-core)

# Headless domain controller: the engine without the console. See dcd_main.
add_executable(monarchy-dcd ../engine/dcd_main.cpp)
target_link_libraries(monarchy-dcd PRIVATE monarchy-ui-core)

# Development probe for the RPC interface (SAMR); not shipped.
add_executable(monarchy-rpc-probe ../engine/samr_probe_main.cpp)
target_link_libraries(monarchy-rpc-probe PRIVATE monarchy-ui-core)

# Development probe for the Netlogon endpoint (MS-NRPC); not shipped.
add_executable(monarchy-netlogon-probe ../engine/netlogon_probe_main.cpp)
target_link_libraries(monarchy-netlogon-probe PRIVATE monarchy-ui-core)

# Development probe for the replication endpoint (MS-DRSR); not shipped.
add_executable(monarchy-drs-probe ../engine/drs_probe_main.cpp)
target_link_libraries(monarchy-drs-probe PRIVATE monarchy-ui-core)

# Throwaway diagnostics for the cross-process RPC stall; not shipped. They
# live in /tmp on the developer machine, so they only exist conditionally.
if(EXISTS /tmp/rpcinline_test.cpp)
    add_executable(monarchy-rpc-inline-test /tmp/rpcinline_test.cpp)
    target_link_libraries(monarchy-rpc-inline-test PRIVATE monarchy-ui-core)
endif()
if(EXISTS /tmp/rpcserve_only.cpp)
    add_executable(monarchy-rpc-serve-only /tmp/rpcserve_only.cpp)
    target_link_libraries(monarchy-rpc-serve-only PRIVATE monarchy-ui-core)
endif()

# Provisions a domain from Monarchy's own code; no Samba or external server.
add_executable(monarchy-provision ../engine/provision_main.cpp)
target_link_libraries(monarchy-provision PRIVATE monarchy-ui-core)

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 6.5 REQUIRED COMPONENTS Test)

    # The sample directory is fixture data, not part of the product: the console
    # shows what a server answers, never an invented one. Only the suites that
    # need deterministic objects link this.
    add_library(monarchy-test-fixtures STATIC
        ../backend/SampleData.h
        ../backend/SampleData.cpp
    )
    target_link_libraries(monarchy-test-fixtures PUBLIC monarchy-ui-core)

    add_executable(monarchy-ui-tests
        tests/test_consoleview.cpp
    )

    target_link_libraries(monarchy-ui-tests PRIVATE
        monarchy-ui-core
        monarchy-test-fixtures
        Qt6::Test
    )

    add_test(NAME monarchy-ui-tests COMMAND monarchy-ui-tests)
    set_tests_properties(monarchy-ui-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_executable(monarchy-backend-tests
        tests/test_backend.cpp
    )

    target_link_libraries(monarchy-backend-tests PRIVATE
        monarchy-ui-core
        monarchy-test-fixtures
        Qt6::Test
    )

    add_test(NAME monarchy-backend-tests COMMAND monarchy-backend-tests)
    set_tests_properties(monarchy-backend-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The console window itself. mainwindow.cpp is part of the shipped
    # executable rather than the core library, so the harness compiles it again
    # and drives the window through the constructor that takes a connection
    # profile — no saved settings, no developer's DC.
    add_executable(monarchy-mainwindow-tests
        tests/test_mainwindow.cpp
        src/mainwindow.h
        src/mainwindow.cpp
    )

    target_link_libraries(monarchy-mainwindow-tests PRIVATE
        monarchy-ui-core
        monarchy-test-fixtures
        Qt6::Test
    )

    add_test(NAME monarchy-mainwindow-tests COMMAND monarchy-mainwindow-tests)
    set_tests_properties(monarchy-mainwindow-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The daemon's own claim: every port the provisioned dc.conf declares is a
    # listener. A listener that failed used to be visible only in the daemon's
    # log, which is how a domain came to advertise locators to a dead port.
    add_executable(monarchy-dcservice-tests
        tests/test_dcservice.cpp
    )

    target_link_libraries(monarchy-dcservice-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    # The forwarders test drives `record_dc_conf_forwarders()` out of the install
    # script rather than a copy of it, so it needs the script's real path.
    target_compile_definitions(monarchy-dcservice-tests PRIVATE
        MONARCHY_SCRIPT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../scripts"
    )

    add_test(NAME monarchy-dcservice-tests COMMAND monarchy-dcservice-tests)
    set_tests_properties(monarchy-dcservice-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # A registered replication partner is a connection object in the directory,
    # so these cases drive the round trip through LdapServer: what is asserted
    # is what a directory search would find after a restart.
    add_executable(monarchy-replicatopology-tests
        tests/test_replicatopology.cpp
    )

    target_link_libraries(monarchy-replicatopology-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-replicatopology-tests COMMAND monarchy-replicatopology-tests)
    set_tests_properties(monarchy-replicatopology-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_executable(monarchy-dns-tests
        tests/test_dns.cpp
    )

    target_link_libraries(monarchy-dns-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-dns-tests COMMAND monarchy-dns-tests)
    set_tests_properties(monarchy-dns-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_executable(monarchy-ntlm-tests
        tests/test_ntlm.cpp
    )

    target_link_libraries(monarchy-ntlm-tests PRIVATE
        monarchy-ui-core
        monarchy-test-fixtures
        Qt6::Test
    )

    add_test(NAME monarchy-ntlm-tests COMMAND monarchy-ntlm-tests)
    set_tests_properties(monarchy-ntlm-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # Kerberos: the KDC is exercised directly, and — when MIT krb5 is available
    # on the build machine — with a real kinit/GSSAPI client over LDAP.
    find_path(KRB5_INCLUDE_DIR krb5.h)
    find_library(KRB5_LIBRARY krb5)
    find_library(K5CRYPTO_LIBRARY k5crypto)
    find_library(GSSAPI_KRB5_LIBRARY gssapi_krb5)

    add_executable(monarchy-kerberos-tests
        tests/test_kerberos.cpp
    )

    target_link_libraries(monarchy-kerberos-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    if(KRB5_INCLUDE_DIR AND KRB5_LIBRARY AND GSSAPI_KRB5_LIBRARY)
        target_include_directories(monarchy-kerberos-tests PRIVATE ${KRB5_INCLUDE_DIR})
        target_link_libraries(monarchy-kerberos-tests PRIVATE ${KRB5_LIBRARY} ${GSSAPI_KRB5_LIBRARY})
        if(K5CRYPTO_LIBRARY)
            target_link_libraries(monarchy-kerberos-tests PRIVATE ${K5CRYPTO_LIBRARY})
        endif()
        target_compile_definitions(monarchy-kerberos-tests PRIVATE MONARCHY_WITH_KRB5)
        message(STATUS "Kerberos interop test enabled (MIT krb5 found)")
    else()
        message(STATUS "Kerberos interop test runs without a third-party client (MIT krb5 not found)")
    endif()

    add_test(NAME monarchy-kerberos-tests COMMAND monarchy-kerberos-tests)
    set_tests_properties(monarchy-kerberos-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # kpasswd (RFC 3244): the change/set password service on 464, driven by
    # MIT's krb5_change_password / krb5_set_password — the same client a user's
    # `kpasswd` runs. Without MIT krb5 the case is skipped rather than faked.
    add_executable(monarchy-kpasswd-tests
        tests/test_kpasswd.cpp
    )

    target_link_libraries(monarchy-kpasswd-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    if(KRB5_INCLUDE_DIR AND KRB5_LIBRARY)
        target_include_directories(monarchy-kpasswd-tests PRIVATE ${KRB5_INCLUDE_DIR})
        target_link_libraries(monarchy-kpasswd-tests PRIVATE ${KRB5_LIBRARY})
        target_compile_definitions(monarchy-kpasswd-tests PRIVATE MONARCHY_WITH_KRB5)
    endif()

    add_test(NAME monarchy-kpasswd-tests COMMAND monarchy-kpasswd-tests)
    set_tests_properties(monarchy-kpasswd-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # Netlogon secure-channel negotiation against independent crypto vectors.
    add_executable(monarchy-netlogon-tests
        tests/test_netlogon.cpp
    )

    target_link_libraries(monarchy-netlogon-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-netlogon-tests COMMAND monarchy-netlogon-tests)
    set_tests_properties(monarchy-netlogon-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # DRSR marshalling and the replication interface over DCE/RPC.
    add_executable(monarchy-drs-tests
        tests/test_drs.cpp
    )

    target_link_libraries(monarchy-drs-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-drs-tests COMMAND monarchy-drs-tests)
    set_tests_properties(monarchy-drs-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The srvsvc share enumeration, pinned against Samba's own NDR encoding.
    add_executable(monarchy-srvsvc-tests
        tests/test_srvsvc.cpp
    )

    target_link_libraries(monarchy-srvsvc-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-srvsvc-tests COMMAND monarchy-srvsvc-tests)
    set_tests_properties(monarchy-srvsvc-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The browser endpoint a 2000 member's logon enumerates through.
    add_executable(monarchy-browser-tests
        tests/test_browser.cpp
    )

    target_link_libraries(monarchy-browser-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-browser-tests COMMAND monarchy-browser-tests)
    set_tests_properties(monarchy-browser-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The policy that governs an account, fine-grained policies included.
    add_executable(monarchy-passwordsettings-tests
        tests/test_passwordsettings.cpp
    )

    target_link_libraries(monarchy-passwordsettings-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-passwordsettings-tests COMMAND monarchy-passwordsettings-tests)
    set_tests_properties(monarchy-passwordsettings-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # NDR marshalling and the SAMR interface over DCE/RPC.
    add_executable(monarchy-samr-tests
        tests/test_samr.cpp
    )

    target_link_libraries(monarchy-samr-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-samr-tests COMMAND monarchy-samr-tests)
    set_tests_properties(monarchy-samr-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # LSAD: the policy response encoding, byte for byte.
    add_executable(monarchy-lsad-tests
        tests/test_lsad.cpp
    )

    target_link_libraries(monarchy-lsad-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-lsad-tests COMMAND monarchy-lsad-tests)
    set_tests_properties(monarchy-lsad-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The endpoint mapper: the tower encoding C706 appendix L defines and the
    # reply layout ept_lookup returns.
    add_executable(monarchy-epm-tests
        tests/test_epm.cpp
    )

    target_link_libraries(monarchy-epm-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-epm-tests COMMAND monarchy-epm-tests)
    set_tests_properties(monarchy-epm-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # SMB2 session setup and named-pipe I/O.
    add_executable(monarchy-smb-tests
        tests/test_smb2.cpp
    )

    # SMB1 is the dialect Windows 2000 speaks, so its disk shares are proven
    # separately: tree connect, open by a case-insensitive path, read, refuse
    # writes and traversal.
    add_executable(monarchy-smb1-tests
        tests/test_smb1.cpp
    )

    target_link_libraries(monarchy-smb1-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    target_link_libraries(monarchy-smb-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    # The account-time policy: the 21-byte UTC week the logon paths consult.
    add_executable(monarchy-logonhours-tests
        tests/test_logonhours.cpp
    )

    target_link_libraries(monarchy-logonhours-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
        Qt6::Core
    )

    add_test(NAME monarchy-logonhours-tests COMMAND monarchy-logonhours-tests)
    set_tests_properties(monarchy-logonhours-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The account-workstation policy: the userWorkstations list a logon is
    # checked against.
    add_executable(monarchy-workstation-tests
        tests/test_workstation.cpp
    )

    target_link_libraries(monarchy-workstation-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
        Qt6::Core
    )

    add_test(NAME monarchy-workstation-tests COMMAND monarchy-workstation-tests)
    set_tests_properties(monarchy-workstation-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_executable(monarchy-replication-tests
        tests/test_replication.cpp
    )

    target_link_libraries(monarchy-replication-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
        Qt6::Core
    )

    add_test(NAME monarchy-replication-tests COMMAND monarchy-replication-tests)
    set_tests_properties(monarchy-replication-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # The outbound DRS client: the marshal layer against server-built replies,
    # and a whole cycle over loopback into a second store.
    add_executable(monarchy-drsclient-tests
        tests/test_drsclient.cpp
    )

    target_link_libraries(monarchy-drsclient-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
        Qt6::Core
    )

    add_executable(monarchy-machinejoin-tests
        tests/test_machinejoin.cpp
    )

    target_link_libraries(monarchy-machinejoin-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
        Qt6::Core
    )

    add_executable(monarchy-credentialblob-tests
        tests/test_credentialblob.cpp
    )

    target_link_libraries(monarchy-credentialblob-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
        Qt6::Core
    )

    add_test(NAME monarchy-credentialblob-tests COMMAND monarchy-credentialblob-tests)
    set_tests_properties(monarchy-credentialblob-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_test(NAME monarchy-machinejoin-tests COMMAND monarchy-machinejoin-tests)
    set_tests_properties(monarchy-machinejoin-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_test(NAME monarchy-drsclient-tests COMMAND monarchy-drsclient-tests)
    set_tests_properties(monarchy-drsclient-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_test(NAME monarchy-smb-tests COMMAND monarchy-smb-tests)
    add_test(NAME monarchy-smb1-tests COMMAND monarchy-smb1-tests)
    set_tests_properties(monarchy-smb1-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )
    set_tests_properties(monarchy-smb-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # LDAP request controls: paged results (RFC 2696) and critical-extension
    # handling, exercised over a real socket.
    add_executable(monarchy-ldap-tests
        tests/test_ldap.cpp
        tests/ldap_wire_helpers.h
    )

    target_link_libraries(monarchy-ldap-tests PRIVATE
        monarchy-ui-core
        monarchy-test-fixtures
        Qt6::Test
    )

    add_test(NAME monarchy-ldap-tests COMMAND monarchy-ldap-tests)
    set_tests_properties(monarchy-ldap-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    # StartTLS: the LDAP server's TLS upgrade, with a provisioned certificate and
    # openssl's own client as an independent checker.
    add_executable(monarchy-tls-tests
        tests/test_tls.cpp
    )

    target_link_libraries(monarchy-tls-tests PRIVATE
        monarchy-ui-core
        monarchy-test-fixtures
        Qt6::Test
    )

    add_test(NAME monarchy-tls-tests COMMAND monarchy-tls-tests)
    set_tests_properties(monarchy-tls-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )

    add_executable(monarchy-provision-tests
        tests/test_provisioner.cpp
    )

    target_link_libraries(monarchy-provision-tests PRIVATE
        monarchy-ui-core
        Qt6::Test
    )

    add_test(NAME monarchy-provision-tests COMMAND monarchy-provision-tests)
    set_tests_properties(monarchy-provision-tests PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
    )
endif()

install(TARGETS monarchy-ui monarchy-dcd monarchy-provision DESTINATION bin)
