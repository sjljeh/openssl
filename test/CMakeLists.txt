# OpenSSL Test Suite (libtestutil, loadable test providers, test binaries, and CTest).
# Zero Perl required to build or run tests via CTest.

# ============================================================================
# 1. Generated test configuration files (replaces .cnf.in Perl templates)
# ============================================================================
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/tmp_sslapi")

# ============================================================================
# 2. libtestutil static library
# ============================================================================
set(_ossl_testutil_sources
    testutil/apps_shims.c
    testutil/basic_output.c
    testutil/cb.c
    testutil/compare.c
    testutil/driver.c
    testutil/fake_random.c
    testutil/format_output.c
    testutil/helper.c
    testutil/load.c
    testutil/main.c
    testutil/options.c
    testutil/output.c
    testutil/provider.c
    testutil/random.c
    testutil/stanza.c
    testutil/test_cleanup.c
    testutil/test_options.c
    testutil/tests.c
    testutil/testutil_init.c
    mfail/mfail.c
    "${PROJECT_SOURCE_DIR}/apps/lib/opt.c"
)
if(WIN32)
    list(APPEND _ossl_testutil_sources "${PROJECT_SOURCE_DIR}/apps/lib/win32_init.c")
endif()
if(OPENSSL_IS_VMS)
    list(APPEND _ossl_testutil_sources "${PROJECT_SOURCE_DIR}/apps/lib/vms_decc_argv.c")
endif()

add_library(libtestutil STATIC ${_ossl_testutil_sources})
add_dependencies(libtestutil openssl_generated)
target_include_directories(libtestutil
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/helpers"
        "${CMAKE_CURRENT_SOURCE_DIR}/mfail"
        "${PROJECT_SOURCE_DIR}/apps/include"
    PRIVATE
        ${OPENSSL_INTERNAL_INCLUDE_DIRS}
)
target_compile_definitions(libtestutil PRIVATE ${OPENSSL_GLOBAL_DEFINES})
target_compile_options(libtestutil PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
# Do NOT link OpenSSL::Crypto here: each test links either OpenSSL::Crypto (shared)
# or OpenSSL::CryptoInternal (static) explicitly so static tests never double-link both.
target_link_libraries(libtestutil PUBLIC ${OPENSSL_PLATFORM_LIBS})

# ============================================================================
# 3. Loadable test provider DSO modules (p_test, p_ossltest, p_minimal, fake-cipher)
# ============================================================================
if(OPENSSL_ENABLE_MODULE)
    add_library(p_test MODULE p_test.c)
    add_dependencies(p_test openssl_generated)
    set_target_properties(p_test PROPERTIES OUTPUT_NAME "p_test")
    openssl_configure_provider_module(p_test "${PROJECT_SOURCE_DIR}/util/providers.num" "p_test" "${CMAKE_CURRENT_BINARY_DIR}")
    target_include_directories(p_test PRIVATE ${OPENSSL_INTERNAL_INCLUDE_DIRS} "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_definitions(p_test PRIVATE ${OPENSSL_LIB_DEFINES})
    target_compile_options(p_test PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

    add_library(p_minimal MODULE p_minimal.c)
    add_dependencies(p_minimal openssl_generated)
    set_target_properties(p_minimal PROPERTIES OUTPUT_NAME "p_minimal")
    openssl_configure_provider_module(p_minimal "${PROJECT_SOURCE_DIR}/util/providers.num" "p_minimal" "${CMAKE_CURRENT_BINARY_DIR}")
    target_include_directories(p_minimal PRIVATE ${OPENSSL_INTERNAL_INCLUDE_DIRS} "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_definitions(p_minimal PRIVATE ${OPENSSL_LIB_DEFINES})
    target_compile_options(p_minimal PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

    add_library(p_ossltest MODULE
        p_ossltest.c
        "${PROJECT_SOURCE_DIR}/providers/prov_running.c"
    )
    add_dependencies(p_ossltest openssl_generated)
    set_target_properties(p_ossltest PROPERTIES OUTPUT_NAME "p_ossltest")
    openssl_configure_provider_module(p_ossltest "${PROJECT_SOURCE_DIR}/util/providers.num" "p_ossltest" "${CMAKE_CURRENT_BINARY_DIR}")
    target_include_directories(p_ossltest PRIVATE
        ${OPENSSL_INTERNAL_INCLUDE_DIRS}
        "${PROJECT_SOURCE_DIR}/providers/implementations"
        "${PROJECT_BINARY_DIR}/providers/implementations"
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_compile_definitions(p_ossltest PRIVATE ${OPENSSL_LIB_DEFINES} ${OPENSSL_ASM_DEFINES})
    target_compile_options(p_ossltest PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
    target_link_libraries(p_ossltest PRIVATE openssl_prov_default_lib openssl_prov_common_lib OpenSSL::Crypto ${OPENSSL_PLATFORM_LIBS})

    add_library(fake-cipher MODULE fake_cipherprov.c)
    add_dependencies(fake-cipher openssl_generated)
    set_target_properties(fake-cipher PROPERTIES OUTPUT_NAME "fake-cipher")
    openssl_configure_provider_module(fake-cipher "${PROJECT_SOURCE_DIR}/util/providers.num" "fake-cipher" "${CMAKE_CURRENT_BINARY_DIR}")
    target_include_directories(fake-cipher PRIVATE ${OPENSSL_INTERNAL_INCLUDE_DIRS} "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_definitions(fake-cipher PRIVATE ${OPENSSL_LIB_DEFINES} FAKE_CIPHER_AS_MODULE)
    target_compile_options(fake-cipher PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
    target_link_libraries(fake-cipher PRIVATE OpenSSL::Crypto ${OPENSSL_PLATFORM_LIBS})

    # Generate multi-config-safe provider test configs pointing directly at $<TARGET_FILE:p_test>
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/pathed.cnf" CONTENT
"# Generated by CMake
config_diagnostics = 1
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
legacy  = legacy_sect
test    = test_sect
[test_sect]
module = $<TARGET_FILE:p_test>
activate = false
[default_sect]
activate = true
[legacy_sect]
activate = false
")
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/nocache-and-default.cnf" CONTENT
"# Generated by CMake
config_diagnostics = 1
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
test    = test_sect
default = default_sect
[test_sect]
module = $<TARGET_FILE:p_test>
activate = true
[default_sect]
activate = true
")
endif()

file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/provider_internal_test.cnf"
"# Generated by CMake
config_diagnostics = 1
openssl_conf = openssl_init
[openssl_init]
providers = providers
[providers]
p_test_configured = p_test_configured
[p_test_configured]
module = p_test${OPENSSL_DSO_EXTENSION}
activate = 1
greeting = Hello OpenSSL, greetings from Test Provider
")

# ============================================================================
# 4. Helper function to declare OpenSSL test executables cleanly
# ============================================================================
function(openssl_add_test _name)
    cmake_parse_arguments(ARG "NO_TESTUTIL;USE_STATIC_CRYPTO;USE_STATIC_SSL;USE_SSL;USE_CRYPTO;APPLINK;STATIC_LEGACY" "" "SOURCES;DEFINES" ${ARGN})
    set(_srcs "")
    foreach(_s IN LISTS ARG_SOURCES)
        if(_s MATCHES "^test/")
            string(SUBSTRING "${_s}" 5 -1 _rel)
            list(APPEND _srcs "${CMAKE_CURRENT_SOURCE_DIR}/${_rel}")
        elseif(IS_ABSOLUTE "${_s}")
            list(APPEND _srcs "${_s}")
        else()
            list(APPEND _srcs "${PROJECT_SOURCE_DIR}/${_s}")
        endif()
    endforeach()

    add_executable(${_name} ${_srcs})
    add_dependencies(${_name} openssl_generated)
    set_target_properties(${_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    )
    target_include_directories(${_name} PRIVATE
        ${OPENSSL_INTERNAL_INCLUDE_DIRS}
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/helpers"
        "${PROJECT_SOURCE_DIR}/apps/include"
        "${PROJECT_BINARY_DIR}/apps"
        "${PROJECT_SOURCE_DIR}/ssl"
        "${PROJECT_SOURCE_DIR}/crypto/evp"
        "${PROJECT_BINARY_DIR}/crypto/bn"
        "${PROJECT_SOURCE_DIR}/crypto/ec"
        "${PROJECT_SOURCE_DIR}/crypto/ec/curve448"
        "${PROJECT_SOURCE_DIR}/crypto/rsa"
    )
    target_compile_definitions(${_name} PRIVATE ${OPENSSL_GLOBAL_DEFINES} ${ARG_DEFINES})
    target_compile_options(${_name} PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

    if(NOT ARG_NO_TESTUTIL)
        target_link_libraries(${_name} PRIVATE libtestutil)
    endif()
    # When OPENSSL_ENABLE_MODULE=OFF, static legacy is already embedded in crypto_static
    if(ARG_STATIC_LEGACY AND OPENSSL_ENABLE_LEGACY)
        if(OPENSSL_ENABLE_MODULE AND TARGET openssl_prov_legacy_static)
            target_link_libraries(${_name} PRIVATE openssl_prov_legacy_static openssl_prov_common_lib)
        endif()
        target_compile_definitions(${_name} PRIVATE STATIC_LEGACY)
    endif()
    # USE_STATIC_SSL implies USE_STATIC_CRYPTO so no test ever links both static and shared libcrypto
    if(ARG_USE_STATIC_SSL)
        set(ARG_USE_STATIC_CRYPTO TRUE)
        target_link_libraries(${_name} PRIVATE OpenSSL::SSLInternal)
    elseif(ARG_USE_SSL)
        target_link_libraries(${_name} PRIVATE OpenSSL::SSL)
    endif()
    if(ARG_USE_STATIC_CRYPTO)
        target_link_libraries(${_name} PRIVATE OpenSSL::CryptoInternal)
    elseif(ARG_USE_CRYPTO)
        target_link_libraries(${_name} PRIVATE OpenSSL::Crypto)
    endif()
    if(ARG_APPLINK AND OPENSSL_ENABLE_UPLINK AND NOT ARG_USE_STATIC_CRYPTO)
        target_link_libraries(${_name} PRIVATE OpenSSL::applink)
    endif()
    target_link_libraries(${_name} PRIVATE ${OPENSSL_PLATFORM_LIBS})
endfunction()

# ============================================================================
# 5. All OpenSSL test executables
# ============================================================================
openssl_add_test(aborttest NO_TESTUTIL USE_CRYPTO SOURCES test/aborttest.c)
openssl_add_test(aesgcmtest USE_CRYPTO SOURCES test/aesgcmtest.c)
openssl_add_test(aeswrap_test USE_STATIC_CRYPTO SOURCES test/aeswrap_test.c)
openssl_add_test(algorithmid_test USE_STATIC_CRYPTO SOURCES test/algorithmid_test.c)
openssl_add_test(asn1_decode_test USE_CRYPTO SOURCES test/asn1_decode_test.c)
openssl_add_test(asn1_dsa_internal_test USE_STATIC_CRYPTO SOURCES test/asn1_dsa_internal_test.c)
openssl_add_test(asn1_encode_test USE_CRYPTO SOURCES test/asn1_encode_test.c)
openssl_add_test(asn1_internal_test USE_STATIC_CRYPTO SOURCES test/asn1_internal_test.c)
openssl_add_test(asn1_stable_parse_test USE_CRYPTO SOURCES test/asn1_stable_parse_test.c)
openssl_add_test(asn1_string_poison_test USE_CRYPTO SOURCES test/asn1_string_poison_test.c)
openssl_add_test(asn1_string_table_test USE_CRYPTO SOURCES test/asn1_string_table_test.c)
openssl_add_test(asn1_string_test USE_CRYPTO SOURCES test/asn1_string_test.c)
openssl_add_test(asn1_time_test USE_STATIC_CRYPTO SOURCES test/asn1_time_test.c)
openssl_add_test(asprintf_test USE_STATIC_CRYPTO SOURCES test/asprintf_test.c)
if(OPENSSL_ENABLE_ASYNC)
    if(OPENSSL_ENABLE_TLS)
        openssl_add_test(asynciotest USE_SSL USE_CRYPTO SOURCES test/asynciotest.c test/helpers/ssltestlib.c)
    endif()
    openssl_add_test(asynctest NO_TESTUTIL USE_CRYPTO SOURCES test/asynctest.c)
endif()
if(OPENSSL_ENABLE_DTLS)
    openssl_add_test(bad_dtls_test USE_SSL USE_CRYPTO SOURCES test/bad_dtls_test.c)
endif()
if(OPENSSL_ASM_ACTIVE AND OPENSSL_ARCH STREQUAL "x86_64")
    openssl_add_test(base64_dec_avx2_test USE_STATIC_CRYPTO SOURCES test/base64_dec_avx2_test.c DEFINES OPENSSL_CPUID_OBJ)
endif()
openssl_add_test(base64_simdutf_test USE_CRYPTO SOURCES test/base64_simdutf_test.c)
if(OPENSSL_ENABLE_BF)
    openssl_add_test(bftest USE_CRYPTO SOURCES test/bftest.c)
endif()
if(OPENSSL_ENABLE_SOCK)
    openssl_add_test(bio_addr_test USE_CRYPTO SOURCES test/bio_addr_test.c)
endif()
openssl_add_test(bio_base64_test USE_CRYPTO SOURCES test/bio_base64_test.c)
openssl_add_test(bio_callback_test USE_CRYPTO SOURCES test/bio_callback_test.c)
openssl_add_test(bio_core_test USE_CRYPTO SOURCES test/bio_core_test.c)
if(OPENSSL_ENABLE_DGRAM)
    openssl_add_test(bio_dgram_test USE_CRYPTO SOURCES test/bio_dgram_test.c)
endif()
openssl_add_test(bio_enc_test USE_CRYPTO SOURCES test/bio_enc_test.c)
openssl_add_test(bio_eof_test USE_CRYPTO SOURCES test/bio_eof_test.c)
openssl_add_test(bio_memleak_test USE_CRYPTO SOURCES test/bio_memleak_test.c)
openssl_add_test(bio_meth_test USE_CRYPTO SOURCES test/bio_meth_test.c)
openssl_add_test(bio_ndef_test USE_CRYPTO SOURCES test/bio_ndef_test.c)
openssl_add_test(bio_prefix_text USE_CRYPTO SOURCES test/bio_prefix_text.c)
openssl_add_test(bio_pw_callback_test USE_CRYPTO SOURCES test/bio_pw_callback_test.c)
openssl_add_test(bio_readbuffer_test USE_CRYPTO SOURCES test/bio_readbuffer_test.c)
if(OPENSSL_ENABLE_TFO)
    openssl_add_test(bio_tfo_test USE_CRYPTO SOURCES test/bio_tfo_test.c)
endif()
openssl_add_test(bn_internal_test USE_STATIC_CRYPTO SOURCES test/bn_internal_test.c)
openssl_add_test(bntest USE_CRYPTO SOURCES test/bntest.c)
if(WIN32)
    openssl_add_test(build_wincrypt_test NO_TESTUTIL USE_SSL USE_CRYPTO SOURCES test/build_wincrypt_test.c)
endif()
openssl_add_test(byteorder_test USE_CRYPTO SOURCES test/byteorder_test.c)
if(TARGET openssl_apps_progs)
    openssl_add_test(ca_internals_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES apps/ca.c apps/lib/app_libctx.c apps/lib/app_provider.c apps/lib/app_rand.c apps/lib/app_x509.c apps/lib/apps.c apps/lib/apps_ui.c apps/lib/fmt.c test/ca_internals_test.c)
    add_dependencies(ca_internals_test openssl_apps_progs)
endif()
if(OPENSSL_ENABLE_CAST)
    openssl_add_test(casttest USE_CRYPTO SOURCES test/casttest.c)
endif()
if(OPENSSL_ENABLE_CHACHA)
    openssl_add_test(chacha_internal_test USE_STATIC_CRYPTO SOURCES test/chacha_internal_test.c)
endif()
openssl_add_test(cipher_dupctx_test USE_CRYPTO SOURCES test/cipher_dupctx_test.c)
openssl_add_test(cipher_overhead_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/cipher_overhead_test.c)
openssl_add_test(cipherbytes_test USE_SSL USE_CRYPTO SOURCES test/cipherbytes_test.c)
openssl_add_test(cipherlist_test USE_SSL USE_CRYPTO SOURCES test/cipherlist_test.c)
openssl_add_test(ciphername_test USE_SSL USE_CRYPTO SOURCES test/ciphername_test.c)
openssl_add_test(clienthellotest USE_SSL USE_CRYPTO SOURCES test/clienthellotest.c)
if(OPENSSL_ENABLE_CMAC)
    openssl_add_test(cmactest USE_STATIC_CRYPTO SOURCES test/cmactest.c)
endif()
if(OPENSSL_ENABLE_CMP)
    openssl_add_test(cmp_asn_test USE_STATIC_CRYPTO SOURCES test/cmp_asn_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_client_test USE_STATIC_CRYPTO SOURCES apps/lib/cmp_mock_srv.c test/cmp_client_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_ctx_test USE_STATIC_CRYPTO SOURCES test/cmp_ctx_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_extracerts_dos_test USE_STATIC_CRYPTO SOURCES test/cmp_extracerts_dos_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_hdr_test USE_STATIC_CRYPTO SOURCES test/cmp_hdr_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_msg_test USE_STATIC_CRYPTO SOURCES test/cmp_msg_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_protect_test USE_STATIC_CRYPTO SOURCES test/cmp_protect_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_server_test USE_CRYPTO SOURCES test/cmp_server_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_status_test USE_STATIC_CRYPTO SOURCES test/cmp_status_test.c test/helpers/cmp_testlib.c)
    openssl_add_test(cmp_vfy_test USE_STATIC_CRYPTO SOURCES test/cmp_vfy_test.c test/helpers/cmp_testlib.c)
endif()
if(OPENSSL_ENABLE_CMS)
    openssl_add_test(cmsapitest USE_CRYPTO SOURCES test/cmsapitest.c)
endif()
openssl_add_test(conf_include_test USE_CRYPTO SOURCES test/conf_include_test.c)
openssl_add_test(conf_parse_list_test USE_CRYPTO SOURCES test/conf_parse_list_test.c)
openssl_add_test(confdump NO_TESTUTIL USE_CRYPTO SOURCES test/confdump.c)
openssl_add_test(constant_time_test USE_CRYPTO SOURCES test/constant_time_test.c)
openssl_add_test(context_internal_test USE_CRYPTO SOURCES test/context_internal_test.c)
openssl_add_test(crltest USE_CRYPTO SOURCES test/crltest.c)
openssl_add_test(crypto_memcmp_test USE_CRYPTO SOURCES test/crypto_memcmp_test.c)
if(OPENSSL_ENABLE_CT)
    openssl_add_test(ct_test USE_CRYPTO SOURCES test/ct_test.c)
endif()
openssl_add_test(ct_validation_helpers_test USE_CRYPTO SOURCES test/ct_validation_helpers_test.c)
openssl_add_test(ctype_internal_test USE_STATIC_CRYPTO SOURCES test/ctype_internal_test.c)
if(OPENSSL_ENABLE_ECX)
    openssl_add_test(curve25519_internal_test USE_STATIC_CRYPTO SOURCES test/curve25519_internal_test.c)
    openssl_add_test(curve448_internal_test USE_STATIC_CRYPTO SOURCES test/curve448_internal_test.c)
endif()
openssl_add_test(d2i_test USE_CRYPTO SOURCES test/d2i_test.c)
openssl_add_test(danetest USE_SSL USE_CRYPTO SOURCES test/danetest.c)
openssl_add_test(decoder_propq_test USE_CRYPTO SOURCES test/decoder_propq_test.c)
openssl_add_test(defltfips_test USE_CRYPTO SOURCES test/defltfips_test.c)
if(OPENSSL_ENABLE_DES)
    openssl_add_test(destest USE_STATIC_CRYPTO SOURCES test/destest.c)
endif()
if(OPENSSL_ENABLE_DH)
    openssl_add_test(dhtest USE_STATIC_CRYPTO SOURCES test/dhtest.c)
endif()
openssl_add_test(drbgtest USE_CRYPTO SOURCES test/drbgtest.c)
if(OPENSSL_ENABLE_DSA)
    openssl_add_test(dsa_no_digest_size_test USE_STATIC_CRYPTO SOURCES test/dsa_no_digest_size_test.c test/helpers/predefined_dsaparams.c)
endif()
if(OPENSSL_ENABLE_DSA)
    openssl_add_test(dsatest USE_STATIC_CRYPTO SOURCES test/dsatest.c)
endif()
if(OPENSSL_ENABLE_DTLS)
    openssl_add_test(dtls_ccs_reorder_test USE_SSL USE_CRYPTO SOURCES test/dtls_ccs_reorder_test.c test/helpers/ssltestlib.c)
    openssl_add_test(dtls_mtu_test USE_SSL USE_CRYPTO SOURCES test/dtls_mtu_test.c test/helpers/ssltestlib.c)
    if(OPENSSL_ENABLE_THREADS)
        openssl_add_test(dtls_multithread_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/dtls_multithread_test.c test/helpers/ssltestlib.c)
    endif()
    if(OPENSSL_ENABLE_PSK)
        openssl_add_test(dtls12psk_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/dtls12psk.c test/helpers/ssltestlib.c)
    endif()
    if(OPENSSL_ENABLE_DTLS1_3)
        openssl_add_test(dtls13_internal_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/dtls13_internal_test.c test/helpers/ssltestlib.c)
    endif()
    openssl_add_test(dtlsssllistenertest USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/dtlsssllistenertest.c test/helpers/ssltestlib.c)
    openssl_add_test(dtlstest USE_SSL USE_CRYPTO SOURCES test/dtlstest.c test/helpers/ssltestlib.c)
    openssl_add_test(dtlsv1listentest USE_SSL USE_CRYPTO SOURCES test/dtlsv1listentest.c test/helpers/ssltestlib.c)
endif()
if(OPENSSL_ENABLE_EC)
    openssl_add_test(ec_internal_test USE_STATIC_CRYPTO SOURCES test/ec_internal_test.c)
    openssl_add_test(ecdsatest USE_STATIC_CRYPTO SOURCES test/ecdsatest.c)
    openssl_add_test(ecparam_test USE_CRYPTO SOURCES test/ecparam_test.c)
    openssl_add_test(ecstresstest USE_CRYPTO SOURCES test/ecstresstest.c)
    openssl_add_test(ectest USE_STATIC_CRYPTO SOURCES test/ectest.c)
    openssl_add_test(genec_test USE_CRYPTO SOURCES test/genec_test.c)
endif()
if(OPENSSL_ENABLE_ECH)
    openssl_add_test(ech_corrupt_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/ech_corrupt_test.c test/helpers/ssltestlib.c)
    openssl_add_test(ech_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/ech_test.c test/helpers/ssltestlib.c)
endif()
openssl_add_test(endecode_api_test USE_CRYPTO APPLINK SOURCES test/endecode_api_test.c)
openssl_add_test(endecode_test USE_STATIC_CRYPTO STATIC_LEGACY SOURCES test/endecode_test.c test/helpers/predefined_dhparams.c)
openssl_add_test(endecoder_legacy_test USE_STATIC_CRYPTO SOURCES test/endecoder_legacy_test.c)
openssl_add_test(engine_stubs_test USE_CRYPTO SOURCES test/engine_stubs_test.c)
openssl_add_test(err_internal_test USE_STATIC_CRYPTO SOURCES test/err_internal_test.c)
openssl_add_test(errtest USE_CRYPTO SOURCES test/errtest.c)
openssl_add_test(evp_aead_test USE_STATIC_CRYPTO SOURCES test/evp_aead_test.c)
openssl_add_test(evp_byname_test USE_CRYPTO SOURCES test/evp_byname_test.c)
openssl_add_test(evp_extra_test USE_STATIC_CRYPTO STATIC_LEGACY SOURCES test/evp_extra_test.c test/fake_pipelineprov.c test/fake_rsaprov.c test/helpers/predefined_dhparams.c test/helpers/predefined_dsaparams.c)
openssl_add_test(evp_extra_test2 USE_CRYPTO APPLINK SOURCES test/evp_extra_test2.c test/tls-provider.c)
openssl_add_test(evp_fetch_prov_test USE_CRYPTO SOURCES test/evp_fetch_prov_test.c test/fake_cipherprov.c)
openssl_add_test(evp_kdf_test USE_CRYPTO SOURCES test/evp_kdf_test.c test/fake_blake2bprov.c)
openssl_add_test(evp_libctx_test USE_STATIC_CRYPTO SOURCES test/evp_libctx_test.c)
openssl_add_test(evp_pkey_ctx_new_from_name NO_TESTUTIL USE_CRYPTO SOURCES test/evp_pkey_ctx_new_from_name.c)
openssl_add_test(evp_pkey_dhkem_test USE_CRYPTO SOURCES test/evp_pkey_dhkem_test.c)
openssl_add_test(evp_pkey_dparams_test USE_CRYPTO SOURCES test/evp_pkey_dparams_test.c)
openssl_add_test(evp_pkey_provided_test USE_STATIC_CRYPTO SOURCES test/evp_pkey_provided_test.c)
openssl_add_test(evp_skey_test USE_CRYPTO SOURCES test/evp_skey_test.c test/fake_cipherprov.c)
openssl_add_test(evp_test USE_CRYPTO SOURCES test/evp_test.c)
openssl_add_test(evp_xof_test USE_CRYPTO SOURCES test/evp_xof_test.c)
openssl_add_test(exdatatest USE_CRYPTO SOURCES test/exdatatest.c)
openssl_add_test(exptest USE_CRYPTO SOURCES test/exptest.c)
openssl_add_test(ext_internal_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/ext_internal_test.c)
openssl_add_test(fatalerrtest USE_SSL USE_CRYPTO SOURCES test/fatalerrtest.c test/helpers/ssltestlib.c)
openssl_add_test(ffc_internal_test USE_STATIC_CRYPTO SOURCES test/ffc_internal_test.c)
openssl_add_test(fips_version_test USE_CRYPTO SOURCES test/fips_version_test.c)
openssl_add_test(gmdifftest USE_CRYPTO SOURCES test/gmdifftest.c)
openssl_add_test(hexstr_test USE_STATIC_CRYPTO SOURCES test/hexstr_test.c)
openssl_add_test(hmactest USE_STATIC_CRYPTO SOURCES test/hmactest.c)
openssl_add_test(hpke_test USE_CRYPTO SOURCES test/hpke_test.c)
openssl_add_test(htable_test USE_STATIC_CRYPTO SOURCES test/htable_test.c)
if(OPENSSL_ENABLE_HTTP)
    openssl_add_test(http_test USE_CRYPTO SOURCES test/http_test.c)
endif()
if(OPENSSL_ENABLE_IDEA)
    openssl_add_test(ideatest USE_STATIC_CRYPTO SOURCES test/ideatest.c)
endif()
openssl_add_test(igetest USE_CRYPTO SOURCES test/igetest.c)
if(OPENSSL_ENABLE_QUIC)
    openssl_add_test(json_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/noisydgrambio.c test/helpers/pktsplitbio.c test/helpers/quictestlib.c test/helpers/ssltestlib.c test/json_test.c)
endif()
openssl_add_test(keymgmt_internal_test USE_STATIC_CRYPTO SOURCES test/keymgmt_internal_test.c)
openssl_add_test(lhash_test USE_STATIC_CRYPTO SOURCES test/lhash_test.c)
openssl_add_test(libctx_config_test USE_SSL USE_CRYPTO SOURCES test/libctx_config_test.c)
openssl_add_test(list_test USE_CRYPTO SOURCES test/list_test.c)
openssl_add_test(localetest USE_CRYPTO SOURCES test/localetest.c)
if(OPENSSL_ENABLE_MDC2)
    openssl_add_test(mdc2_internal_test USE_STATIC_CRYPTO SOURCES test/mdc2_internal_test.c)
    openssl_add_test(mdc2test USE_CRYPTO SOURCES test/mdc2test.c)
endif()
openssl_add_test(mem_alloc_custom_fns_test USE_CRYPTO SOURCES test/mem_alloc_custom_fns_test.c)
openssl_add_test(mem_alloc_test USE_CRYPTO SOURCES test/mem_alloc_test.c)
openssl_add_test(membio_test USE_CRYPTO SOURCES test/membio_test.c)
openssl_add_test(memleaktest USE_CRYPTO SOURCES test/memleaktest.c)
if(OPENSSL_ENABLE_ML_DSA)
    openssl_add_test(ml_dsa_internal_test USE_STATIC_CRYPTO SOURCES test/ml_dsa_internal_test.c)
    openssl_add_test(ml_dsa_test USE_STATIC_CRYPTO SOURCES test/ml_dsa_test.c)
endif()
if(OPENSSL_ENABLE_ML_KEM)
    openssl_add_test(ml_kem_evp_extra_test USE_STATIC_CRYPTO SOURCES test/ml_kem_evp_extra_test.c)
    openssl_add_test(ml_kem_internal_test USE_STATIC_CRYPTO SOURCES test/ml_kem_internal_test.c)
endif()
openssl_add_test(modes_internal_test USE_STATIC_CRYPTO SOURCES test/modes_internal_test.c)
if(BUILD_SHARED_LIBS AND OPENSSL_ENABLE_MODULE)
    openssl_add_test(moduleloadtest NO_TESTUTIL SOURCES test/moduleloadtest.c test/simpledynamic.c)
endif()
openssl_add_test(namemap_internal_test USE_STATIC_CRYPTO SOURCES test/namemap_internal_test.c)
openssl_add_test(nocache_fetch_test USE_STATIC_CRYPTO SOURCES test/nocache_fetch_test.c)
openssl_add_test(nodefltctxtest USE_CRYPTO SOURCES test/nodefltctxtest.c)
if(OPENSSL_ENABLE_OCSP)
    openssl_add_test(ocspapitest USE_CRYPTO SOURCES test/ocspapitest.c)
    openssl_add_test(ocsptest USE_CRYPTO SOURCES test/ocsptest.c)
endif()
openssl_add_test(ossl_rbtree_test USE_STATIC_CRYPTO SOURCES test/ossl_rbtree_test.c)
openssl_add_test(ossl_store_test USE_CRYPTO SOURCES test/fake_storeprov.c test/ossl_store_test.c)
openssl_add_test(packettest USE_CRYPTO SOURCES crypto/quic_vlint.c test/packettest.c)
openssl_add_test(pairwise_fail_test USE_CRYPTO SOURCES test/pairwise_fail_test.c)
openssl_add_test(param_build_test USE_CRYPTO SOURCES test/param_build_test.c)
openssl_add_test(params_api_test USE_CRYPTO SOURCES test/params_api_test.c)
openssl_add_test(params_conversion_test USE_CRYPTO SOURCES test/params_conversion_test.c)
openssl_add_test(params_test USE_CRYPTO SOURCES test/params_test.c)
openssl_add_test(pbelutest USE_CRYPTO SOURCES test/pbelutest.c)
openssl_add_test(pbetest USE_CRYPTO SOURCES test/pbetest.c)
openssl_add_test(pem_read_depr_test USE_CRYPTO SOURCES test/pem_read_depr_test.c)
openssl_add_test(pemtest USE_CRYPTO SOURCES test/pemtest.c)
openssl_add_test(pkcs12_api_test USE_CRYPTO SOURCES test/helpers/pkcs12.c test/pkcs12_api_test.c)
openssl_add_test(pkcs12_format_test USE_CRYPTO SOURCES test/helpers/pkcs12.c test/pkcs12_format_test.c)
openssl_add_test(pkcs7_test USE_CRYPTO SOURCES test/pkcs7_test.c)
openssl_add_test(pkey_meth_kdf_test USE_CRYPTO SOURCES test/pkey_meth_kdf_test.c)
if(OPENSSL_ENABLE_POLY1305)
    openssl_add_test(poly1305_internal_test USE_STATIC_CRYPTO SOURCES test/poly1305_internal_test.c)
endif()
if(OPENSSL_ENABLE_SLH_DSA AND OPENSSL_ENABLE_EC AND OPENSSL_ENABLE_ECX)
    openssl_add_test(pqc_hybrid_slhdsa_sntrup761_test USE_SSL USE_CRYPTO SOURCES test/pqc_hybrid_slhdsa_sntrup761_test.c)
endif()
openssl_add_test(priority_queue_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/priority_queue_test.c)
openssl_add_test(property_test USE_STATIC_CRYPTO SOURCES test/property_test.c)
openssl_add_test(prov_config_test USE_CRYPTO SOURCES test/prov_config_test.c)
openssl_add_test(provfetchtest USE_CRYPTO SOURCES test/provfetchtest.c)
openssl_add_test(provider_default_search_path_test USE_CRYPTO SOURCES test/provider_default_search_path_test.c)
openssl_add_test(provider_fallback_test USE_CRYPTO SOURCES test/provider_fallback_test.c)
openssl_add_test(provider_internal_test USE_STATIC_CRYPTO SOURCES test/p_test.c test/provider_internal_test.c DEFINES PROVIDER_INIT_FUNCTION_NAME=p_test_init)
openssl_add_test(provider_pkey_test USE_CRYPTO SOURCES test/fake_rsaprov.c test/provider_pkey_test.c)
openssl_add_test(provider_status_test USE_CRYPTO SOURCES test/provider_status_test.c)
openssl_add_test(provider_test USE_CRYPTO SOURCES test/p_test.c test/provider_test.c DEFINES PROVIDER_INIT_FUNCTION_NAME=p_test_init)
openssl_add_test(punycode_test USE_STATIC_CRYPTO SOURCES test/punycode_test.c)
openssl_add_test(queue_test USE_CRYPTO SOURCES test/queue_test.c)
if(OPENSSL_ENABLE_QUIC)
    openssl_add_test(quic_ackm_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/cc_dummy.c test/quic_ackm_test.c)
    openssl_add_test(quic_cc_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_cc_test.c)
    openssl_add_test(quic_cfq_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_cfq_test.c)
    openssl_add_test(quic_client_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_client_test.c)
    openssl_add_test(quic_fc_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_fc_test.c)
    openssl_add_test(quic_fifd_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/cc_dummy.c test/quic_fifd_test.c)
    openssl_add_test(quic_lcidm_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_lcidm_test.c)
    openssl_add_test(quic_memfail_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_memfail_test.c)
    openssl_add_test(quic_newcid_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/noisydgrambio.c test/helpers/pktsplitbio.c test/helpers/quictestlib.c test/helpers/ssltestlib.c test/quic_newcid_test.c)
    if(OPENSSL_ENABLE_QLOG)
        openssl_add_test(quic_qlog_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_qlog_test.c)
    endif()
    openssl_add_test(quic_radix_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/noisydgrambio.c test/helpers/pktsplitbio.c test/helpers/quictestlib.c test/helpers/ssltestlib.c test/radix/quic_radix.c)
    openssl_add_test(quic_rcidm_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_rcidm_test.c)
    openssl_add_test(quic_record_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_record_test.c)
    openssl_add_test(quic_srt_gen_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/noisydgrambio.c test/helpers/pktsplitbio.c test/helpers/quictestlib.c test/helpers/ssltestlib.c test/quic_srt_gen_test.c)
    openssl_add_test(quic_srtm_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_srtm_test.c)
    openssl_add_test(quic_stream_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_stream_test.c)
    openssl_add_test(quic_tserver_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_tserver_test.c)
    openssl_add_test(quic_txp_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/cc_dummy.c test/quic_txp_test.c)
    openssl_add_test(quic_txpim_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_txpim_test.c)
    openssl_add_test(quic_wire_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/quic_wire_test.c)
    openssl_add_test(quicapitest USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/noisydgrambio.c test/helpers/pktsplitbio.c test/helpers/quictestlib.c test/helpers/ssltestlib.c test/quicapitest.c)
    openssl_add_test(quicfaultstest USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/noisydgrambio.c test/helpers/pktsplitbio.c test/helpers/quictestlib.c test/helpers/ssltestlib.c test/quicfaultstest.c)
endif()
openssl_add_test(rand_status_test USE_CRYPTO SOURCES test/rand_status_test.c)
openssl_add_test(rand_test USE_STATIC_CRYPTO SOURCES test/rand_test.c)
if(OPENSSL_ENABLE_RC2)
    openssl_add_test(rc2test USE_STATIC_CRYPTO SOURCES test/rc2test.c)
endif()
if(OPENSSL_ENABLE_RC4)
    openssl_add_test(rc4test USE_STATIC_CRYPTO SOURCES test/rc4test.c)
endif()
if(OPENSSL_ENABLE_RC5)
    openssl_add_test(rc5test USE_CRYPTO SOURCES test/rc5test.c)
endif()
openssl_add_test(rdcpu_sanitytest USE_CRYPTO SOURCES test/rdcpu_sanitytest.c)
if(OPENSSL_ENABLE_TLS)
    openssl_add_test(recordlentest USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/recordlentest.c)
endif()
openssl_add_test(rio_notifier_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/rio_notifier_test.c)
openssl_add_test(rio_poll_builder_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/rio_poll_builder_test.c)
openssl_add_test(rpktest USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/rpktest.c)
openssl_add_test(rsa_complex NO_TESTUTIL SOURCES test/rsa_complex.c)
openssl_add_test(rsa_mp_test USE_STATIC_CRYPTO SOURCES test/rsa_mp_test.c)
openssl_add_test(rsa_sp800_56b_test USE_STATIC_CRYPTO SOURCES test/rsa_sp800_56b_test.c)
openssl_add_test(rsa_test USE_STATIC_CRYPTO SOURCES test/rsa_test.c)
openssl_add_test(rsa_x931_test USE_STATIC_CRYPTO SOURCES test/rsa_x931_test.c)
openssl_add_test(safe_math_test USE_CRYPTO SOURCES test/safe_math_test.c)
openssl_add_test(safe_math_test_no_builtin USE_CRYPTO SOURCES test/safe_math_test.c DEFINES OPENSSL_NO_BUILTIN_OVERFLOW_CHECKING)
openssl_add_test(sanitytest USE_STATIC_CRYPTO SOURCES test/sanitytest.c)
if(OPENSSL_ENABLE_SECURE_MEMORY)
    openssl_add_test(secmemtest USE_CRYPTO SOURCES test/secmemtest.c)
endif()
if(OPENSSL_ENABLE_TLS)
    openssl_add_test(servername_test USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/servername_test.c)
endif()
openssl_add_test(sha_test USE_CRYPTO SOURCES test/sha_test.c)
openssl_add_test(sha3_x4_internal_test USE_STATIC_CRYPTO SOURCES test/sha3_x4_internal_test.c)
if(BUILD_SHARED_LIBS)
    openssl_add_test(shlibloadtest NO_TESTUTIL SOURCES test/shlibloadtest.c test/simpledynamic.c)
endif()
if(OPENSSL_ENABLE_SIPHASH)
    openssl_add_test(siphash_internal_test USE_STATIC_CRYPTO SOURCES test/siphash_internal_test.c)
endif()
if(OPENSSL_ENABLE_SLH_DSA)
    openssl_add_test(slh_dsa_test USE_STATIC_CRYPTO SOURCES test/slh_dsa_test.c)
endif()
if(OPENSSL_ENABLE_SM2)
    openssl_add_test(sm2_internal_test USE_STATIC_CRYPTO SOURCES test/sm2_internal_test.c)
endif()
if(OPENSSL_ENABLE_SM3)
    openssl_add_test(sm3_internal_test USE_STATIC_CRYPTO SOURCES test/sm3_internal_test.c)
endif()
if(OPENSSL_ENABLE_SM4)
    openssl_add_test(sm4_internal_test USE_STATIC_CRYPTO SOURCES test/sm4_internal_test.c)
endif()
openssl_add_test(sparse_array_test USE_STATIC_CRYPTO SOURCES test/sparse_array_test.c)
if(OPENSSL_ENABLE_SRP)
    openssl_add_test(srptest USE_CRYPTO SOURCES test/srptest.c)
endif()
if(OPENSSL_ENABLE_TLS)
    openssl_add_test(ssl_cert_table_internal_test USE_CRYPTO SOURCES test/ssl_cert_table_internal_test.c)
    openssl_add_test(ssl_ctx_test USE_SSL USE_CRYPTO SOURCES test/ssl_ctx_test.c)
    openssl_add_test(ssl_handshake_rtt_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/ssltestlib.c test/ssl_handshake_rtt_test.c)
    openssl_add_test(ssl_old_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/predefined_dhparams.c test/ssl_old_test.c)
    openssl_add_test(ssl_test USE_SSL USE_CRYPTO SOURCES test/helpers/handshake.c test/helpers/handshake_srp.c test/helpers/ssl_test_ctx.c test/ssl_test.c)
    openssl_add_test(ssl_test_ctx_test USE_SSL USE_CRYPTO SOURCES test/helpers/ssl_test_ctx.c test/ssl_test_ctx_test.c)
    openssl_add_test(sslapitest USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/ssltestlib.c test/filterprov.c test/sslapitest.c test/tls-provider.c)
    openssl_add_test(sslbuffertest USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/sslbuffertest.c)
    openssl_add_test(sslcorrupttest USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/sslcorrupttest.c)
    openssl_add_test(statem_clnt_construct_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/statem_clnt_construct_test.c)
    openssl_add_test(tls_groups_list_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/tls_groups_list_test.c)
    if(OPENSSL_ENABLE_TLS1_2 AND OPENSSL_ENABLE_PSK)
        openssl_add_test(tls12psk_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/ssltestlib.c test/tls12psk.c)
    endif()
endif()
openssl_add_test(stack_test USE_CRYPTO SOURCES test/stack_test.c)
openssl_add_test(strtoultest USE_STATIC_CRYPTO SOURCES test/strtoultest.c)
openssl_add_test(sysdefaulttest USE_SSL USE_CRYPTO SOURCES test/sysdefaulttest.c)
openssl_add_test(test_test USE_CRYPTO SOURCES test/test_test.c)
if(OPENSSL_ENABLE_THREAD_POOL)
    openssl_add_test(threadpool_test USE_STATIC_CRYPTO SOURCES test/threadpool_test.c)
endif()
if(OPENSSL_ENABLE_THREADS)
    openssl_add_test(threadstest USE_STATIC_CRYPTO SOURCES test/threadstest.c)
    openssl_add_test(threadstest_fips USE_CRYPTO SOURCES test/threadstest_fips.c)
endif()
openssl_add_test(time_offset_test USE_CRYPTO SOURCES test/time_offset_test.c)
openssl_add_test(time_test USE_CRYPTO SOURCES test/time_test.c)
if(BUILD_SHARED_LIBS)
    openssl_add_test(timing_load_creds NO_TESTUTIL USE_CRYPTO SOURCES test/timing_load_creds.c)
endif()
openssl_add_test(timing_namemap_x509store NO_TESTUTIL USE_STATIC_CRYPTO SOURCES test/timing_namemap_x509store.c)
if(OPENSSL_ENABLE_TLS1_3)
    openssl_add_test(tls13ccstest USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/tls13ccstest.c)
    openssl_add_test(tls13encryptiontest USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/tls13encryptiontest.c)
    openssl_add_test(tls13groupselection_test USE_SSL USE_CRYPTO SOURCES test/helpers/ssltestlib.c test/tls13groupselection_test.c)
    if(BUILD_SHARED_LIBS)
        openssl_add_test(tls13secretstest USE_SSL USE_CRYPTO SOURCES crypto/packet.c crypto/quic_vlint.c ssl/d1_transcript.c ssl/tls13_enc.c test/tls13secretstest.c DEFINES OPENSSL_NO_KTLS)
    endif()
    openssl_add_test(tls13ticket_test USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/helpers/ssltestlib.c test/tls13tickettest.c)
endif()
openssl_add_test(trace_api_test USE_CRYPTO SOURCES test/trace_api_test.c)
openssl_add_test(uitest USE_SSL USE_CRYPTO SOURCES apps/lib/apps_ui.c test/uitest.c)
openssl_add_test(upcallstest USE_CRYPTO SOURCES test/upcallstest.c)
openssl_add_test(user_property_test USE_CRYPTO SOURCES test/user_property_test.c)
openssl_add_test(v3ext USE_CRYPTO SOURCES test/v3ext.c)
openssl_add_test(v3nametest USE_CRYPTO SOURCES test/v3nametest.c)
openssl_add_test(verify_extra_test USE_CRYPTO SOURCES test/verify_extra_test.c)
openssl_add_test(versions NO_TESTUTIL USE_CRYPTO SOURCES test/versions.c)
openssl_add_test(wpackettest USE_STATIC_SSL USE_STATIC_CRYPTO SOURCES test/wpackettest.c)
openssl_add_test(x509_acert_test USE_CRYPTO SOURCES test/x509_acert_test.c)
openssl_add_test(x509_check_cert_pkey_test USE_CRYPTO SOURCES test/x509_check_cert_pkey_test.c)
openssl_add_test(x509_dup_cert_test USE_CRYPTO SOURCES test/x509_dup_cert_test.c)
openssl_add_test(x509_internal_test USE_STATIC_CRYPTO SOURCES test/x509_internal_test.c)
openssl_add_test(x509_load_cert_file_test USE_CRYPTO SOURCES test/x509_load_cert_file_test.c)
openssl_add_test(x509_req_dup_test USE_CRYPTO SOURCES test/x509_req_dup_test.c)
openssl_add_test(x509_req_test USE_CRYPTO SOURCES test/x509_req_test.c)
openssl_add_test(x509_test USE_CRYPTO SOURCES test/x509_test.c)
openssl_add_test(x509_time_test USE_CRYPTO SOURCES test/x509_time_test.c)
openssl_add_test(x509aux USE_CRYPTO SOURCES test/x509aux.c)

# Conditional test defines when modules or legacy are disabled
if(NOT OPENSSL_ENABLE_LEGACY OR NOT OPENSSL_ENABLE_DSO)
    if(TARGET evp_test)
        target_compile_definitions(evp_test PRIVATE NO_LEGACY_MODULE)
    endif()
endif()
if(NOT OPENSSL_ENABLE_MODULE OR NOT OPENSSL_ENABLE_DSO)
    foreach(_t IN ITEMS provider_test prov_config_test libctx_config_test provider_internal_test)
        if(TARGET ${_t})
            target_compile_definitions(${_t} PRIVATE NO_PROVIDER_MODULE)
        endif()
    endforeach()
endif()

# ============================================================================
# 6. CTest Registration (Zero-Perl native CTest runner, multi-config safe!)
# ============================================================================
if(TARGET legacy)
    set(_ossl_ctest_modules_dir "$<TARGET_FILE_DIR:legacy>")
else()
    set(_ossl_ctest_modules_dir "${PROJECT_BINARY_DIR}/providers")
endif()
set(_ossl_ctest_env
    "SRCTOP=${PROJECT_SOURCE_DIR}"
    "BLDTOP=${PROJECT_BINARY_DIR}"
    "OPENSSL_MODULES=${_ossl_ctest_modules_dir}"
    "OPENSSL_CONF=${PROJECT_SOURCE_DIR}/apps/openssl.cnf"
    "OPENSSL_CONF_INCLUDE=${CMAKE_CURRENT_BINARY_DIR}"
    "CTLOG_FILE=${CMAKE_CURRENT_SOURCE_DIR}/ct/log_list.cnf"
)
set(_ossl_ctest_env_mod "")
if(WIN32)
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.22")
        list(APPEND _ossl_ctest_env_mod "PATH=path_list_prepend:$<TARGET_FILE_DIR:OpenSSL::Crypto>")
    else()
        string(REPLACE ";" "\\;" _escaped_path "$ENV{PATH}")
        list(APPEND _ossl_ctest_env "PATH=$<TARGET_FILE_DIR:OpenSSL::Crypto>\\;${_escaped_path}")
    endif()
endif()

function(openssl_register_ctest _test_name _target)
    if(NOT TARGET ${_target})
        return()
    endif()
    add_test(NAME ${_test_name} COMMAND $<TARGET_FILE:${_target}> ${ARGN}
             WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(${_test_name} PROPERTIES ENVIRONMENT "${_ossl_ctest_env}")
    if(_ossl_ctest_env_mod)
        set_tests_properties(${_test_name} PROPERTIES ENVIRONMENT_MODIFICATION "${_ossl_ctest_env_mod}")
    endif()
endfunction()

# Core PQC & Hybrid PQC tests (including our sntrup761 + composite SLH-DSA suite)
openssl_register_ctest(pqc_hybrid_slhdsa_sntrup761 pqc_hybrid_slhdsa_sntrup761_test)
openssl_register_ctest(slh_dsa slh_dsa_test)
openssl_register_ctest(ml_dsa_internal ml_dsa_internal_test)
openssl_register_ctest(ml_kem_internal ml_kem_internal_test)

# Standalone self-contained C tests (0 CLI arguments)
set(_ossl_standalone_ctests
    aesgcmtest
    asn1_decode_test
    asn1_dsa_internal_test
    asn1_encode_test
    asn1_internal_test
    asn1_string_table_test
    asn1_time_test
    asynctest
    bftest
    bio_addr_test
    bio_callback_test
    bio_core_test
    bio_dgram_test
    bio_enc_test
    bio_meth_test
    bn_internal_test
    byteorder_test
    casttest
    chacha_internal_test
    cipher_overhead_test
    cipherbytes_test
    cipherlist_test
    ciphername_test
    cmp_asn_test
    cmp_ctx_test
    cmp_hdr_test
    cmp_status_test
    constant_time_test
    context_internal_test
    crltest
    ctype_internal_test
    curve448_internal_test
    defltfips_test
    destest
    dhtest
    drbgtest
    dsa_no_digest_size_test
    dsatest
    ec_internal_test
    ecdsatest
    ectest
    errtest
    evp_extra_test
    evp_extra_test2
    evp_kdf_test
    evp_libctx_test
    evp_pkey_ctx_new_from_name
    evp_pkey_dparams_test
    evp_xof_test
    exdatatest
    exptest
    ext_internal_test
    ffc_internal_test
    gmdifftest
    hexstr_test
    hmactest
    hpke_test
    htable_test
    ideatest
    igetest
    json_test
    lhash_test
    localetest
    mdc2_internal_test
    mdc2test
    modes_internal_test
    namemap_internal_test
    ossl_rbtree_test
    packettest
    param_build_test
    params_api_test
    params_test
    pbelutest
    pkcs12_format_test
    pkey_meth_kdf_test
    poly1305_internal_test
    priority_queue_test
    property_test
    provider_fallback_test
    quic_ackm_test
    quic_cc_test
    quic_cfq_test
    quic_fc_test
    quic_fifd_test
    quic_lcidm_test
    quic_rcidm_test
    quic_record_test
    quic_srt_gen_test
    quic_srtm_test
    quic_stream_test
    quic_txp_test
    quic_txpim_test
    quic_wire_test
    rand_status_test
    rc2test
    rc4test
    rdcpu_sanitytest
    rsa_complex
    rsa_mp_test
    rsa_sp800_56b_test
    rsa_test
    safe_math_test
    safe_math_test_no_builtin
    sanitytest
    secmemtest
    sha_test
    siphash_internal_test
    sm2_internal_test
    sm3_internal_test
    sm4_internal_test
    sparse_array_test
    srptest
    stack_test
    strtoultest
    test_test
    threadpool_test
    time_offset_test
    tls13encryptiontest
    tls13secretstest
    trace_api_test
    upcallstest
    user_property_test
    v3nametest
    versions
    wpackettest
    x509_internal_test
    x509_time_test
)

foreach(_t IN LISTS _ossl_standalone_ctests)
    openssl_register_ctest(${_t} ${_t})
endforeach()

# Data-driven C tests with exact arguments & environments (faithful to test/recipes/*.t)
openssl_register_ctest(algorithmid_test algorithmid_test
    -x509
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/ee-cert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/ca-cert.pem"
)
openssl_register_ctest(bio_pw_callback_test bio_pw_callback_test
    -keyfile "${CMAKE_CURRENT_SOURCE_DIR}/recipes/61-test_bio_pw_callback_data/private_key.pem"
)
openssl_register_ctest(bio_readbuffer_test bio_readbuffer_test
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/leaf.pem"
)
openssl_register_ctest(endecode_test endecode_test
    -rsa "${CMAKE_CURRENT_SOURCE_DIR}/certs/ee-key.pem"
    -pss "${CMAKE_CURRENT_SOURCE_DIR}/certs/ca-pss-key.pem"
    -config "${CMAKE_CURRENT_SOURCE_DIR}/default.cnf"
    -provider default
)
openssl_register_ctest(evp_pkey_provided_test evp_pkey_provided_test
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_pkey_provided"
)
openssl_register_ctest(evp_skey_test evp_skey_test
    -config "${CMAKE_CURRENT_SOURCE_DIR}/default.cnf"
)
openssl_register_ctest(keymgmt_internal_test keymgmt_internal_test
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/ee-cert.pem"
)
openssl_register_ctest(memleaktest memleaktest freeit)
openssl_register_ctest(params_conversion_test params_conversion_test
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/04-test_params_conversion_data/native_types.txt"
)
openssl_register_ctest(pem_read_depr_test pem_read_depr_test
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/04-test_pem_read_depr_data"
)
openssl_register_ctest(pemtest pemtest
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/cert-key-cert.pem"
)
set(_evp_cipher_vectors
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evpciph_aes_common.txt"
)
if(OPENSSL_ENABLE_SIV)
    list(APPEND _evp_cipher_vectors "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evpciph_aes_gcm_siv.txt")
endif()
if(OPENSSL_ENABLE_CHACHA)
    list(APPEND _evp_cipher_vectors "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evpciph_chacha.txt")
endif()
openssl_register_ctest(evp_test_ciphers evp_test ${_evp_cipher_vectors})

set(_evp_digest_vectors
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evpmd_sha.txt"
)
if(OPENSSL_ENABLE_BLAKE2)
    list(APPEND _evp_digest_vectors "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evpmd_blake.txt")
endif()
openssl_register_ctest(evp_test_digests evp_test ${_evp_digest_vectors})

set(_evp_pqc_vectors "")
if(OPENSSL_ENABLE_ML_DSA)
    list(APPEND _evp_pqc_vectors
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_ml_dsa_keygen.txt"
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_ml_dsa_siggen.txt"
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_ml_dsa_sigver.txt"
    )
endif()
if(OPENSSL_ENABLE_ML_KEM)
    list(APPEND _evp_pqc_vectors
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_ml_kem_keygen.txt"
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_ml_kem_encap_decap.txt"
    )
    if(OPENSSL_ENABLE_ECX)
        list(APPEND _evp_pqc_vectors
            "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_mlx_kem_ecx.txt"
        )
    endif()
endif()
if(OPENSSL_ENABLE_SLH_DSA)
    list(APPEND _evp_pqc_vectors
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_slh_dsa_keygen.txt"
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_slh_dsa_siggen.txt"
        "${CMAKE_CURRENT_SOURCE_DIR}/recipes/30-test_evp_data/evppkey_slh_dsa_sigver.txt"
    )
endif()
if(_evp_pqc_vectors)
    openssl_register_ctest(evp_test_pqc evp_test ${_evp_pqc_vectors})
endif()
openssl_register_ctest(provider_status_default provider_status_test -provider_name default)
openssl_register_ctest(provider_status_base provider_status_test -provider_name base)
openssl_register_ctest(provider_status_null provider_status_test -provider_name null)
openssl_register_ctest(quic_radix_test quic_radix_test
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/servercert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/serverkey.pem"
)
openssl_register_ctest(rand_test rand_test
    "${CMAKE_CURRENT_SOURCE_DIR}/default.cnf"
    "${CMAKE_CURRENT_SOURCE_DIR}/rand_strict.cnf"
)
openssl_register_ctest(threadstest threadstest
    -config "${CMAKE_CURRENT_SOURCE_DIR}/default.cnf"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/90-test_threads_data"
)
openssl_register_ctest(x509_acert_test x509_acert_test
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/acert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/acert_ietf.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/acert_bc1.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/acert_bc2.pem"
)
openssl_register_ctest(sslapitest sslapitest
    "${CMAKE_CURRENT_SOURCE_DIR}/certs"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/90-test_sslapi_data/passwd.txt"
    "${CMAKE_CURRENT_BINARY_DIR}/tmp_sslapi/session.tmp"
    "default"
    "${CMAKE_CURRENT_SOURCE_DIR}/default.cnf"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/90-test_sslapi_data/dhparams.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/90-test_sslapi_data"
)
openssl_register_ctest(ech_test ech_test
    "${CMAKE_CURRENT_SOURCE_DIR}/certs"
)
set(_cmsapi_args
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/servercert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/serverkey.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/80-test_cmsapi_data/encryptedData.der"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/80-test_cmsapi_data/encDataWithTooLongIV.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/80-test_cmsapi_data/cms_pwri_kek_oob.der"
    "${CMAKE_CURRENT_SOURCE_DIR}/recipes/80-test_cmsapi_data/cms_pwri_kek_NoIV.der"
    "${CMAKE_CURRENT_SOURCE_DIR}/smime-certs/smec1.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/alt1-cert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/alt1-key.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/certs/root-cert.pem"
)
if(OPENSSL_ENABLE_ECX)
    list(APPEND _cmsapi_args
        "${CMAKE_CURRENT_SOURCE_DIR}/certs/server-ed448-cert.pem"
        "${CMAKE_CURRENT_SOURCE_DIR}/certs/server-ed448-key.pem"
    )
endif()
openssl_register_ctest(cmsapitest cmsapitest ${_cmsapi_args})
openssl_register_ctest(provider_test provider_test)
if(TARGET provider_internal_test AND TARGET p_test)
    add_test(NAME provider_internal_test
             COMMAND $<TARGET_FILE:provider_internal_test>
             WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    set(_prov_int_env ${_ossl_ctest_env})
    list(FILTER _prov_int_env EXCLUDE REGEX "^(OPENSSL_CONF|OPENSSL_MODULES)=")
    list(APPEND _prov_int_env
        "OPENSSL_CONF=${CMAKE_CURRENT_BINARY_DIR}/provider_internal_test.cnf"
        "OPENSSL_MODULES=$<TARGET_FILE_DIR:p_test>"
    )
    set_tests_properties(provider_internal_test PROPERTIES ENVIRONMENT "${_prov_int_env}")
    if(_ossl_ctest_env_mod)
        set_tests_properties(provider_internal_test PROPERTIES ENVIRONMENT_MODIFICATION "${_ossl_ctest_env_mod}")
    endif()
endif()
if(TARGET sysdefaulttest)
    add_test(NAME sysdefaulttest
             COMMAND $<TARGET_FILE:sysdefaulttest>
             WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    set(_sysdef_env ${_ossl_ctest_env})
    list(FILTER _sysdef_env EXCLUDE REGEX "^OPENSSL_CONF=")
    list(APPEND _sysdef_env "OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/recipes/90-test_sysdefault_data/sysdefault.cnf")
    set_tests_properties(sysdefaulttest PROPERTIES ENVIRONMENT "${_sysdef_env}")
    if(_ossl_ctest_env_mod)
        set_tests_properties(sysdefaulttest PROPERTIES ENVIRONMENT_MODIFICATION "${_ossl_ctest_env_mod}")
    endif()
endif()
openssl_register_ctest(base64_dec_avx2 base64_dec_avx2_test)

