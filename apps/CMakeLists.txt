# OpenSSL CLI application (libapps + openssl executable).

# Generate apps/include/app_conf.h natively via CMake
set(_app_proto_opts CMP DTLS DTLS1 DTLS1_METHOD DTLS1_2 DTLS1_2_METHOD DTLS1_3 HTTP KTLS OCSP QUIC SCTP SRP SRTP TLS TLS1 TLS1_METHOD TLS1_1 TLS1_1_METHOD TLS1_2 TLS1_2_METHOD TLS1_3 TLS_DEPRECATED_EC)
set(_app_alg_opts ARGON2 ARIA ASCON128 BF BLAKE2 BROTLI CAMELLIA CAST CHACHA CMAC CMS COMP DES DH DSA EC EC2M ECX GOST HMAC_DRBG_KDF IDEA IKEV2KDF KBKDF KRB5KDF KT LMS MD2 MD4 MD5 MDC2 ML_DSA ML_KEM OCB POLY1305 PSK PVKKDF RC2 RC4 RC5 RMD160 SCRYPT SEED SIPHASH SIV SLH_DSA SM2 SM3 SM4 SNMPKDF SRTPKDF SSHKDF SSKDF TURBOSHAKE WHIRLPOOL X942KDF X963KDF ZLIB ZSTD)
set(OPENSSL_DISABLED_PROTOCOLS_ITEMS "")
set(OPENSSL_DISABLED_ALGORITHMS_ITEMS "")
set(OPENSSL_DISABLED_FEATURES_ITEMS "")
foreach(_p IN LISTS _app_proto_opts)
    if(NOT OPENSSL_ENABLE_${_p})
        string(REPLACE "_" "-" _lbl "${_p}")
        string(APPEND OPENSSL_DISABLED_PROTOCOLS_ITEMS ",\n    \"${_lbl}\"")
    endif()
endforeach()
foreach(_a IN LISTS _app_alg_opts)
    if(NOT OPENSSL_ENABLE_${_a})
        string(REPLACE "_" "-" _lbl "${_a}")
        string(APPEND OPENSSL_DISABLED_ALGORITHMS_ITEMS ",\n    \"${_lbl}\"")
    endif()
endforeach()
foreach(_f IN LISTS OPENSSL_DISABLED_FEATURES)
    if(NOT _f IN_LIST _app_proto_opts AND NOT _f IN_LIST _app_alg_opts)
        string(REPLACE "_" "-" _lbl "${_f}")
        string(APPEND OPENSSL_DISABLED_FEATURES_ITEMS ",\n    \"${_lbl}\"")
    endif()
endforeach()
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/include")
configure_file(
    "${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/app_conf.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/app_conf.h"
    @ONLY
)

# ============================================================================
# 1. libapps static helper library
# ============================================================================
set(_ossl_libapps_sources
    lib/app_libctx.c
    lib/app_params.c
    lib/app_provider.c
    lib/app_rand.c
    lib/app_x509.c
    lib/apps.c
    lib/apps_opt_printf.c
    lib/apps_ui.c
    lib/columns.c
    lib/fmt.c
    lib/http_server.c
    lib/log.c
    lib/names.c
    lib/opt.c
    lib/s_cb.c
    lib/s_socket.c
)
if(OPENSSL_ENABLE_SRP)
    list(APPEND _ossl_libapps_sources lib/tlssrp_depr.c)
endif()
if(WIN32)
    list(APPEND _ossl_libapps_sources lib/win32_init.c)
endif()
if(OPENSSL_IS_VMS)
    list(APPEND _ossl_libapps_sources lib/vms_decc_argv.c lib/vms_term_sock.c)
endif()

add_library(libapps STATIC ${_ossl_libapps_sources})
add_dependencies(libapps openssl_generated)
set_target_properties(libapps PROPERTIES
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
target_include_directories(libapps
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_BINARY_DIR}"
    PRIVATE
        ${OPENSSL_INTERNAL_INCLUDE_DIRS}
)
target_compile_definitions(libapps PRIVATE ${OPENSSL_GLOBAL_DEFINES})
target_compile_options(libapps PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
target_link_libraries(libapps PUBLIC ${OPENSSL_PLATFORM_LIBS} PRIVATE OpenSSL::SSL OpenSSL::Crypto)

# ============================================================================
# 2. openssl CLI sources + generated progs.h / progs.c (via ossl_progsgen)
# ============================================================================
set(_ossl_app_sources
    asn1parse.c
    ca.c
    ciphers.c
    configutl.c
    crl.c
    crl2pkcs7.c
    dgst.c
    enc.c
    errstr.c
    fipsinstall.c
    genpkey.c
    info.c
    kdf.c
    list.c
    mac.c
    nseq.c
    openssl.c
    passwd.c
    pkcs12.c
    pkcs7.c
    pkcs8.c
    pkey.c
    pkeyparam.c
    pkeyutl.c
    prime.c
    rand.c
    rehash.c
    req.c
    s_client.c
    s_server.c
    s_time.c
    sess_id.c
    skeyutl.c
    smime.c
    speed.c
    spkac.c
    storeutl.c
    verify.c
    version.c
    x509.c
)

if(OPENSSL_ENABLE_EC)
    list(APPEND _ossl_app_sources ec.c ecparam.c)
endif()
if(OPENSSL_ENABLE_ECH)
    list(APPEND _ossl_app_sources ech.c)
endif()
if(OPENSSL_ENABLE_OCSP)
    list(APPEND _ossl_app_sources ocsp.c)
endif()
if(OPENSSL_ENABLE_SRP)
    list(APPEND _ossl_app_sources srp.c)
endif()
if(OPENSSL_ENABLE_TS)
    list(APPEND _ossl_app_sources ts.c)
endif()
if(OPENSSL_ENABLE_DH)
    list(APPEND _ossl_app_sources dhparam.c)
endif()
if(OPENSSL_ENABLE_DSA)
    list(APPEND _ossl_app_sources dsa.c dsaparam.c gendsa.c)
endif()
list(APPEND _ossl_app_sources rsa.c genrsa.c)
if(OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000)
    list(APPEND _ossl_app_sources rsautl.c)
endif()
if(OPENSSL_ENABLE_CMS)
    list(APPEND _ossl_app_sources cms.c)
endif()
if(OPENSSL_ENABLE_CMP)
    list(APPEND _ossl_app_sources cmp.c lib/cmp_mock_srv.c)
endif()

set(_ossl_app_abs_sources "")
foreach(_f IN LISTS _ossl_app_sources)
    list(APPEND _ossl_app_abs_sources "${CMAKE_CURRENT_SOURCE_DIR}/${_f}")
endforeach()

set(_progs_h "${CMAKE_CURRENT_BINARY_DIR}/progs.h")
set(_progs_c "${CMAKE_CURRENT_BINARY_DIR}/progs.c")

add_custom_command(
    OUTPUT "${_progs_h}"
    COMMAND ${OPENSSL_TOOL_PROGSGEN} -H "${_progs_h}" ${_ossl_app_abs_sources}
    DEPENDS ${OPENSSL_TOOL_PROGSGEN_DEP} "${PROJECT_BINARY_DIR}/cmake_disabled_features.txt" ${_ossl_app_abs_sources}
    COMMENT "Generating apps/progs.h"
    VERBATIM
)
add_custom_command(
    OUTPUT "${_progs_c}"
    COMMAND ${OPENSSL_TOOL_PROGSGEN} -C "${_progs_c}" ${_ossl_app_abs_sources}
    DEPENDS ${OPENSSL_TOOL_PROGSGEN_DEP} "${_progs_h}" "${PROJECT_BINARY_DIR}/cmake_disabled_features.txt" ${_ossl_app_abs_sources}
    COMMENT "Generating apps/progs.c"
    VERBATIM
)
add_custom_target(openssl_apps_progs DEPENDS "${_progs_h}")

set(_ossl_app_init_sources "")
if(OPENSSL_IS_VMS)
    list(APPEND _ossl_app_init_sources vms_decc_init.c)
endif()

add_executable(openssl
    ${_ossl_app_sources}
    ${_ossl_app_init_sources}
    "${_progs_c}"
    "${_progs_h}"
)
add_dependencies(openssl openssl_generated)
set_target_properties(openssl PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
)
target_include_directories(openssl PRIVATE
    ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_BINARY_DIR}/include"
    "${CMAKE_CURRENT_BINARY_DIR}"
)
target_compile_definitions(openssl PRIVATE ${OPENSSL_GLOBAL_DEFINES})
target_compile_options(openssl PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
target_link_libraries(openssl PRIVATE libapps OpenSSL::SSL OpenSSL::Crypto)
if(OPENSSL_ENABLE_UPLINK)
    target_link_libraries(openssl PRIVATE OpenSSL::applink)
endif()
openssl_add_windows_rc(openssl "OpenSSL command line application" "openssl" "openssl.exe" "VFT_APP")

if(OPENSSL_INSTALL)
    install(TARGETS openssl RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
endif()
