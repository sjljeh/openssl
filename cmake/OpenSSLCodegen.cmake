# OpenSSL code generation via pure-C99 host tools and native CMake configure_file().
# Zero Perl required at configure, build, install, or test time.

set(OPENSSL_HOST_TOOLS_DIR "" CACHE PATH "Path to pre-built host tools directory when cross-compiling")

if(CMAKE_CROSSCOMPILING AND NOT OPENSSL_HOST_TOOLS_DIR)
    message(FATAL_ERROR
        "Cross-compiling OpenSSL requires pre-built host codegen tools. "
        "Build cmake/tools/ for the host first and pass -DOPENSSL_HOST_TOOLS_DIR=<dir>.")
endif()

if(OPENSSL_HOST_TOOLS_DIR)
    find_program(OPENSSL_TOOL_STACKHASH NAMES ossl_stackhash PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_TABLEGEN  NAMES ossl_tablegen  PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_OBJGEN    NAMES ossl_objgen    PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_ERRGEN    NAMES ossl_errgen    PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_DERGEN    NAMES ossl_dergen    PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_PARAMGEN  NAMES ossl_paramgen  PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_PROGSGEN  NAMES ossl_progsgen  PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_program(OPENSSL_TOOL_DEFGEN    NAMES ossl_defgen    PATHS "${OPENSSL_HOST_TOOLS_DIR}" PATH_SUFFIXES Release Debug NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    set(OPENSSL_TOOL_STACKHASH_DEP "")
    set(OPENSSL_TOOL_TABLEGEN_DEP  "")
    set(OPENSSL_TOOL_OBJGEN_DEP    "")
    set(OPENSSL_TOOL_ERRGEN_DEP    "")
    set(OPENSSL_TOOL_DERGEN_DEP    "")
    set(OPENSSL_TOOL_PARAMGEN_DEP  "")
    set(OPENSSL_TOOL_PROGSGEN_DEP  "")
    set(OPENSSL_TOOL_DEFGEN_DEP    "")
else()
    add_subdirectory("${PROJECT_SOURCE_DIR}/cmake/tools" "${PROJECT_BINARY_DIR}/host-tools")
    set(OPENSSL_TOOL_STACKHASH $<TARGET_FILE:ossl_stackhash>)
    set(OPENSSL_TOOL_TABLEGEN  $<TARGET_FILE:ossl_tablegen>)
    set(OPENSSL_TOOL_OBJGEN    $<TARGET_FILE:ossl_objgen>)
    set(OPENSSL_TOOL_ERRGEN    $<TARGET_FILE:ossl_errgen>)
    set(OPENSSL_TOOL_DERGEN    $<TARGET_FILE:ossl_dergen>)
    set(OPENSSL_TOOL_PARAMGEN  $<TARGET_FILE:ossl_paramgen>)
    set(OPENSSL_TOOL_PROGSGEN  $<TARGET_FILE:ossl_progsgen>)
    set(OPENSSL_TOOL_DEFGEN    $<TARGET_FILE:ossl_defgen>)
    set(OPENSSL_TOOL_STACKHASH_DEP ossl_stackhash)
    set(OPENSSL_TOOL_TABLEGEN_DEP  ossl_tablegen)
    set(OPENSSL_TOOL_OBJGEN_DEP    ossl_objgen)
    set(OPENSSL_TOOL_ERRGEN_DEP    ossl_errgen)
    set(OPENSSL_TOOL_DERGEN_DEP    ossl_dergen)
    set(OPENSSL_TOOL_PARAMGEN_DEP  ossl_paramgen)
    set(OPENSSL_TOOL_PROGSGEN_DEP  ossl_progsgen)
    set(OPENSSL_TOOL_DEFGEN_DEP    ossl_defgen)
endif()

# ============================================================================
# 1. Native CMake configured headers (configuration.h, opensslv.h, dso_conf.h,
#    fipskey.h, buildinf.h) and disabled feature list for ossl_defgen
# ============================================================================
openssl_collect_disabled_features(_ossl_feature_macros _ossl_defgen_disabled)
set(OPENSSL_DISABLED_FEATURES ${_ossl_defgen_disabled})

set(OPENSSL_SYS_DEFINES_BLOCK "")
foreach(_d IN LISTS OPENSSL_SYS_DEFINES)
    string(APPEND OPENSSL_SYS_DEFINES_BLOCK "# ifndef ${_d}\n#  define ${_d} 1\n# endif\n")
endforeach()

set(OPENSSL_FEATURE_DEFINES_BLOCK "")
foreach(_m IN LISTS _ossl_feature_macros)
    string(APPEND OPENSSL_FEATURE_DEFINES_BLOCK "# ifndef ${_m}\n#  define ${_m}\n# endif\n")
endforeach()

# Write disabled features list (1 per line) for ossl_defgen without unnecessary mtime churn
string(JOIN "\n" _disabled_txt ${_ossl_defgen_disabled})
set(_disabled_content "${_disabled_txt}\n")
set(_disabled_file "${PROJECT_BINARY_DIR}/cmake_disabled_features.txt")
set(_old_disabled "")
if(EXISTS "${_disabled_file}")
    file(READ "${_disabled_file}" _old_disabled)
endif()
if(NOT _old_disabled STREQUAL _disabled_content)
    file(WRITE "${_disabled_file}" "${_disabled_content}")
endif()

# Format FIPSKEY hex bytes into 0xAA, 0xBB, ...
set(OPENSSL_FIPSKEY "${OPENSSL_FIPS_KEY}")
string(LENGTH "${OPENSSL_FIPSKEY}" _fkey_len)
set(_fkey_elems "")
set(_fkey_idx 0)
while(_fkey_idx LESS _fkey_len)
    string(SUBSTRING "${OPENSSL_FIPSKEY}" ${_fkey_idx} 2 _hex_byte)
    list(APPEND _fkey_elems "0x${_hex_byte}")
    math(EXPR _fkey_idx "${_fkey_idx} + 2")
endwhile()
string(JOIN ", " OPENSSL_FIPSKEY_ELEMENTS ${_fkey_elems})

# Build timestamp and compiler flags char array for crypto/buildinf.h.
# Cache the timestamp unless SOURCE_DATE_EPOCH is set so incremental reconfigures
# do not churn crypto/buildinf.h mtimes and trigger unnecessary relinks.
if(DEFINED ENV{SOURCE_DATE_EPOCH})
    string(TIMESTAMP OPENSSL_BUILD_DATE "%a %b %d %H:%M:%S %Y UTC" UTC)
elseif(NOT DEFINED _OPENSSL_CACHED_BUILD_DATE)
    string(TIMESTAMP _ossl_now "%a %b %d %H:%M:%S %Y UTC" UTC)
    set(_OPENSSL_CACHED_BUILD_DATE "${_ossl_now}" CACHE INTERNAL "Cached OpenSSL build timestamp")
    set(OPENSSL_BUILD_DATE "${_OPENSSL_CACHED_BUILD_DATE}")
else()
    set(OPENSSL_BUILD_DATE "${_OPENSSL_CACHED_BUILD_DATE}")
endif()

if(OPENSSL_ENABLE_BUILDINFO_CFLAGS)
    set(_cflags_str "compiler: ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} ${CMAKE_C_FLAGS}")
else()
    set(_cflags_str "compiler: information not available from this build")
endif()
string(REPLACE "\r" " " _cflags_str "${_cflags_str}")
string(REPLACE "\n" " " _cflags_str "${_cflags_str}")
string(REGEX REPLACE "(.)" "'\\1', " OPENSSL_COMPILER_FLAGS_CHARS "${_cflags_str}")
string(REPLACE "'\\'" "'\\\\'" OPENSSL_COMPILER_FLAGS_CHARS "${OPENSSL_COMPILER_FLAGS_CHARS}")
string(REPLACE "'''" "'\\''" OPENSSL_COMPILER_FLAGS_CHARS "${OPENSSL_COMPILER_FLAGS_CHARS}")

file(MAKE_DIRECTORY
    "${PROJECT_BINARY_DIR}/include/openssl"
    "${PROJECT_BINARY_DIR}/include/crypto"
    "${PROJECT_BINARY_DIR}/include/internal"
    "${PROJECT_BINARY_DIR}/crypto/asn1"
    "${PROJECT_BINARY_DIR}/crypto/bn"
    "${PROJECT_BINARY_DIR}/crypto/conf"
    "${PROJECT_BINARY_DIR}/crypto/objects"
    "${PROJECT_BINARY_DIR}/providers/common/der"
    "${PROJECT_BINARY_DIR}/providers/common/include/prov"
    "${PROJECT_BINARY_DIR}/providers/fips"
)

configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/configuration.h.in"
               "${PROJECT_BINARY_DIR}/include/openssl/configuration.h" @ONLY)
configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/opensslv.h.in"
               "${PROJECT_BINARY_DIR}/include/openssl/opensslv.h" @ONLY)
configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/dso_conf.h.in"
               "${PROJECT_BINARY_DIR}/include/crypto/dso_conf.h" @ONLY)
configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/fipskey.h.in"
               "${PROJECT_BINARY_DIR}/include/openssl/fipskey.h" @ONLY)
configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/buildinf.h.in"
               "${PROJECT_BINARY_DIR}/crypto/buildinf.h" @ONLY)

set(OPENSSL_GENERATED_PUBLIC_HEADERS
    "${PROJECT_BINARY_DIR}/include/openssl/configuration.h"
    "${PROJECT_BINARY_DIR}/include/openssl/opensslv.h"
    "${PROJECT_BINARY_DIR}/include/openssl/fipskey.h"
)
set(OPENSSL_ALL_GENERATED_FILES "")

# ============================================================================
# 2. Public stack/lhash headers (include/openssl/*.h.in -> *.h)
# ============================================================================
set(_ossl_stackhash_headers
    asn1.h
    asn1t.h
    bio.h
    cmp.h
    cms.h
    comp.h
    conf.h
    crmf.h
    crypto.h
    ct.h
    err.h
    ess.h
    evp.h
    lhash.h
    ocsp.h
    pkcs12.h
    pkcs7.h
    safestack.h
    srp.h
    ssl.h
    ui.h
    x509.h
    x509_acert.h
    x509_vfy.h
    x509v3.h
)

foreach(_hdr IN LISTS _ossl_stackhash_headers)
    set(_in  "${PROJECT_SOURCE_DIR}/include/openssl/${_hdr}.in")
    set(_out "${PROJECT_BINARY_DIR}/include/openssl/${_hdr}")
    add_custom_command(
        OUTPUT "${_out}"
        COMMAND ${OPENSSL_TOOL_STACKHASH} "${_in}" "${_out}"
        DEPENDS ${OPENSSL_TOOL_STACKHASH_DEP} "${_in}"
        COMMENT "Generating include/openssl/${_hdr}"
        VERBATIM
    )
    list(APPEND OPENSSL_GENERATED_PUBLIC_HEADERS "${_out}")
    list(APPEND OPENSSL_ALL_GENERATED_FILES "${_out}")
endforeach()

# ============================================================================
# 3. Static lookup tables (charmap.h, bn_prime.h, conf_def.h)
# ============================================================================
add_custom_command(
    OUTPUT "${PROJECT_BINARY_DIR}/crypto/asn1/charmap.h"
    COMMAND ${OPENSSL_TOOL_TABLEGEN} charmap "${PROJECT_BINARY_DIR}/crypto/asn1/charmap.h"
    DEPENDS ${OPENSSL_TOOL_TABLEGEN_DEP}
    COMMENT "Generating crypto/asn1/charmap.h"
    VERBATIM
)
add_custom_command(
    OUTPUT "${PROJECT_BINARY_DIR}/crypto/bn/bn_prime.h"
    COMMAND ${OPENSSL_TOOL_TABLEGEN} bn_prime "${PROJECT_BINARY_DIR}/crypto/bn/bn_prime.h"
    DEPENDS ${OPENSSL_TOOL_TABLEGEN_DEP}
    COMMENT "Generating crypto/bn/bn_prime.h"
    VERBATIM
)
add_custom_command(
    OUTPUT "${PROJECT_BINARY_DIR}/crypto/conf/conf_def.h"
    COMMAND ${OPENSSL_TOOL_TABLEGEN} conf_def "${PROJECT_BINARY_DIR}/crypto/conf/conf_def.h"
    DEPENDS ${OPENSSL_TOOL_TABLEGEN_DEP}
    COMMENT "Generating crypto/conf/conf_def.h"
    VERBATIM
)
list(APPEND OPENSSL_ALL_GENERATED_FILES
    "${PROJECT_BINARY_DIR}/crypto/asn1/charmap.h"
    "${PROJECT_BINARY_DIR}/crypto/bn/bn_prime.h"
    "${PROJECT_BINARY_DIR}/crypto/conf/conf_def.h"
)

# ============================================================================
# 4. Object Identifiers (obj_mac.h, obj_dat.h, obj_xref.h)
# ============================================================================
add_custom_command(
    OUTPUT "${PROJECT_BINARY_DIR}/include/openssl/obj_mac.h"
    COMMAND ${OPENSSL_TOOL_OBJGEN} mac
            "${PROJECT_SOURCE_DIR}/crypto/objects/objects.txt"
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_mac.num"
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_compat.h"
            "${PROJECT_BINARY_DIR}/include/openssl/obj_mac.h"
    DEPENDS ${OPENSSL_TOOL_OBJGEN_DEP}
            "${PROJECT_SOURCE_DIR}/crypto/objects/objects.txt"
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_mac.num"
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_compat.h"
    COMMENT "Generating include/openssl/obj_mac.h"
    VERBATIM
)
add_custom_command(
    OUTPUT "${PROJECT_BINARY_DIR}/crypto/objects/obj_dat.h"
    COMMAND ${OPENSSL_TOOL_OBJGEN} dat
            "${PROJECT_BINARY_DIR}/include/openssl/obj_mac.h"
            "${PROJECT_BINARY_DIR}/crypto/objects/obj_dat.h"
    DEPENDS ${OPENSSL_TOOL_OBJGEN_DEP}
            "${PROJECT_BINARY_DIR}/include/openssl/obj_mac.h"
    COMMENT "Generating crypto/objects/obj_dat.h"
    VERBATIM
)
add_custom_command(
    OUTPUT "${PROJECT_BINARY_DIR}/crypto/objects/obj_xref.h"
    COMMAND ${OPENSSL_TOOL_OBJGEN} xref
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_mac.num"
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_xref.txt"
            "${PROJECT_BINARY_DIR}/crypto/objects/obj_xref.h"
    DEPENDS ${OPENSSL_TOOL_OBJGEN_DEP}
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_mac.num"
            "${PROJECT_SOURCE_DIR}/crypto/objects/obj_xref.txt"
    COMMENT "Generating crypto/objects/obj_xref.h"
    VERBATIM
)
list(APPEND OPENSSL_GENERATED_PUBLIC_HEADERS "${PROJECT_BINARY_DIR}/include/openssl/obj_mac.h")
list(APPEND OPENSSL_ALL_GENERATED_FILES
    "${PROJECT_BINARY_DIR}/include/openssl/obj_mac.h"
    "${PROJECT_BINARY_DIR}/crypto/objects/obj_dat.h"
    "${PROJECT_BINARY_DIR}/crypto/objects/obj_xref.h"
)

# ============================================================================
# 5. Error headers and error string tables (crypto/err/openssl.ec + openssl.txt)
# ============================================================================
set(_ossl_err_pub_headers
    include/openssl/asn1err.h
    include/openssl/asyncerr.h
    include/openssl/bioerr.h
    include/openssl/bnerr.h
    include/openssl/buffererr.h
    include/openssl/cmperr.h
    include/openssl/cmserr.h
    include/openssl/comperr.h
    include/openssl/conferr.h
    include/openssl/crmferr.h
    include/openssl/cryptoerr.h
    include/openssl/cterr.h
    include/openssl/decodererr.h
    include/openssl/dherr.h
    include/openssl/dsaerr.h
    include/openssl/ecerr.h
    include/openssl/encodererr.h
    include/openssl/esserr.h
    include/openssl/evperr.h
    include/openssl/httperr.h
    include/openssl/objectserr.h
    include/openssl/ocsperr.h
    include/openssl/pemerr.h
    include/openssl/pkcs12err.h
    include/openssl/pkcs7err.h
    include/openssl/proverr.h
    include/openssl/randerr.h
    include/openssl/rsaerr.h
    include/openssl/sslerr.h
    include/openssl/storeerr.h
    include/openssl/tserr.h
    include/openssl/uierr.h
    include/openssl/x509err.h
    include/openssl/x509v3err.h
)

set(_ossl_err_priv_headers
    include/crypto/asn1err.h
    include/crypto/asyncerr.h
    include/crypto/bioerr.h
    include/crypto/bnerr.h
    include/crypto/buffererr.h
    include/crypto/cmperr.h
    include/crypto/cmserr.h
    include/crypto/comperr.h
    include/crypto/conferr.h
    include/crypto/crmferr.h
    include/crypto/cryptoerr.h
    include/crypto/cterr.h
    include/crypto/decodererr.h
    include/crypto/dherr.h
    include/crypto/dsaerr.h
    include/crypto/ecerr.h
    include/crypto/encodererr.h
    include/crypto/esserr.h
    include/crypto/evperr.h
    include/crypto/httperr.h
    include/crypto/objectserr.h
    include/crypto/ocsperr.h
    include/crypto/pemerr.h
    include/crypto/pkcs12err.h
    include/crypto/pkcs7err.h
    include/crypto/randerr.h
    include/crypto/rsaerr.h
    include/crypto/sm2err.h
    include/crypto/storeerr.h
    include/crypto/tserr.h
    include/crypto/uierr.h
    include/crypto/x509err.h
    include/crypto/x509v3err.h
    include/internal/dsoerr.h
    include/internal/propertyerr.h
    crypto/sslerr.h
    providers/common/include/prov/proverr.h
)

set(_ossl_err_c_files
    crypto/asn1/asn1_err.c
    crypto/async/async_err.c
    crypto/bio/bio_err.c
    crypto/bn/bn_err.c
    crypto/buffer/buf_err.c
    crypto/cmp/cmp_err.c
    crypto/cms/cms_err.c
    crypto/comp/comp_err.c
    crypto/conf/conf_err.c
    crypto/crmf/crmf_err.c
    crypto/cpt_err.c
    crypto/ct/ct_err.c
    crypto/encode_decode/decoder_err.c
    crypto/dh/dh_err.c
    crypto/dsa/dsa_err.c
    crypto/dso/dso_err.c
    crypto/ec/ec_err.c
    crypto/encode_decode/encoder_err.c
    crypto/ess/ess_err.c
    crypto/evp/evp_err.c
    crypto/http/http_err.c
    crypto/objects/obj_err.c
    crypto/ocsp/ocsp_err.c
    crypto/pem/pem_err.c
    crypto/pkcs12/pk12err.c
    crypto/pkcs7/pkcs7err.c
    crypto/property/property_err.c
    crypto/rand/rand_err.c
    crypto/rsa/rsa_err.c
    crypto/sm2/sm2_err.c
    crypto/ssl_err.c
    crypto/store/store_err.c
    crypto/ts/ts_err.c
    crypto/ui/ui_err.c
    crypto/x509/x509_err.c
    crypto/x509/v3err.c
    providers/common/provider_err.c
)

foreach(_rel IN LISTS _ossl_err_pub_headers _ossl_err_priv_headers _ossl_err_c_files)
    set(_out "${PROJECT_BINARY_DIR}/${_rel}")
    get_filename_component(_dir "${_out}" DIRECTORY)
    file(MAKE_DIRECTORY "${_dir}")
    add_custom_command(
        OUTPUT "${_out}"
        COMMAND ${OPENSSL_TOOL_ERRGEN}
                "${PROJECT_SOURCE_DIR}/crypto/err/openssl.ec"
                "${PROJECT_SOURCE_DIR}/crypto/err/openssl.txt"
                --emit "${_rel}" "${_out}"
        DEPENDS ${OPENSSL_TOOL_ERRGEN_DEP}
                "${PROJECT_SOURCE_DIR}/crypto/err/openssl.ec"
                "${PROJECT_SOURCE_DIR}/crypto/err/openssl.txt"
        COMMENT "Generating ${_rel}"
        VERBATIM
    )
    list(APPEND OPENSSL_ALL_GENERATED_FILES "${_out}")
endforeach()

foreach(_rel IN LISTS _ossl_err_pub_headers)
    list(APPEND OPENSSL_GENERATED_PUBLIC_HEADERS "${PROJECT_BINARY_DIR}/${_rel}")
endforeach()

# ============================================================================
# 6. Precompiled DER OID headers and C files (providers/common/der/)
# ============================================================================
set(_ossl_der_modules
    digests
    dsa
    ec
    ecx
    hkdf
    ml_dsa
    rsa
    slh_dsa
    slh_dsa_hybrid
    sm2
    wrap
)

file(GLOB _ossl_der_asn1_deps "${PROJECT_SOURCE_DIR}/providers/common/der/*.asn1")
foreach(_mod IN LISTS _ossl_der_modules)
    set(_h_in  "${PROJECT_SOURCE_DIR}/providers/common/include/prov/der_${_mod}.h.in")
    set(_h_out "${PROJECT_BINARY_DIR}/providers/common/include/prov/der_${_mod}.h")
    set(_c_in  "${PROJECT_SOURCE_DIR}/providers/common/der/der_${_mod}_gen.c.in")
    set(_c_out "${PROJECT_BINARY_DIR}/providers/common/der/der_${_mod}_gen.c")

    add_custom_command(
        OUTPUT "${_h_out}"
        COMMAND ${OPENSSL_TOOL_DERGEN} "${PROJECT_SOURCE_DIR}" "${_h_in}" "${_h_out}"
        DEPENDS ${OPENSSL_TOOL_DERGEN_DEP} "${_h_in}" ${_ossl_der_asn1_deps}
        COMMENT "Generating providers/common/include/prov/der_${_mod}.h"
        VERBATIM
    )
    add_custom_command(
        OUTPUT "${_c_out}"
        COMMAND ${OPENSSL_TOOL_DERGEN} "${PROJECT_SOURCE_DIR}" "${_c_in}" "${_c_out}"
        DEPENDS ${OPENSSL_TOOL_DERGEN_DEP} "${_c_in}" ${_ossl_der_asn1_deps}
        COMMENT "Generating providers/common/der/der_${_mod}_gen.c"
        VERBATIM
    )
    list(APPEND OPENSSL_ALL_GENERATED_FILES "${_h_out}" "${_c_out}")
endforeach()

# ============================================================================
# 7. Parameter names & trie decoders (core_names.{h,c}, {ec,rsa}_params.h,
#    fipsparams.inc, and all *.inc decoder files)
# ============================================================================
set(_ossl_param_templates
    include/openssl/core_names.h
    crypto/core_names.c
    include/crypto/ec_params.h
    include/crypto/rsa_params.h
    crypto/evp/evp_enc.inc
    ssl/t1_lib.inc
    ssl/record/methods/tls_common.inc
    providers/fips/fipsparams.inc
    providers/implementations/asymciphers/rsa_enc.inc
    providers/implementations/asymciphers/sm2_enc.inc
    providers/implementations/ciphers/cipher_aes_cbc_hmac_sha.inc
    providers/implementations/ciphers/cipher_aes_cbc_hmac_sha_etm.inc
    providers/implementations/ciphers/cipher_aes_gcm_siv.inc
    providers/implementations/ciphers/cipher_aes_ocb.inc
    providers/implementations/ciphers/cipher_aes_siv.inc
    providers/implementations/ciphers/cipher_aes_wrp.inc
    providers/implementations/ciphers/cipher_aes_xts.inc
    providers/implementations/ciphers/cipher_ascon_aead128.inc
    providers/implementations/ciphers/cipher_chacha20.inc
    providers/implementations/ciphers/cipher_chacha20_poly1305.inc
    providers/implementations/ciphers/cipher_cts.inc
    providers/implementations/ciphers/cipher_des.inc
    providers/implementations/ciphers/cipher_null.inc
    providers/implementations/ciphers/cipher_rc2.inc
    providers/implementations/ciphers/cipher_rc4_hmac_md5.inc
    providers/implementations/ciphers/cipher_rc5.inc
    providers/implementations/ciphers/cipher_sm4_xts.inc
    providers/implementations/ciphers/cipher_tdes.inc
    providers/implementations/ciphers/ciphercommon.inc
    providers/implementations/ciphers/ciphercommon_ccm.inc
    providers/implementations/ciphers/ciphercommon_gcm.inc
    providers/implementations/digests/blake2_prov.inc
    providers/implementations/digests/cshake_prov.inc
    providers/implementations/digests/digestcommon.inc
    providers/implementations/digests/kt_prov.inc
    providers/implementations/digests/mdc2_prov.inc
    providers/implementations/digests/ml_dsa_mu_prov.inc
    providers/implementations/digests/sha2_prov.inc
    providers/implementations/digests/sha3_prov.inc
    providers/implementations/digests/turboshake_prov.inc
    providers/implementations/encode_decode/decode_der2key.inc
    providers/implementations/encode_decode/decode_epki2pki.inc
    providers/implementations/encode_decode/decode_pem2der.inc
    providers/implementations/encode_decode/decode_pvk2key.inc
    providers/implementations/encode_decode/decode_spki2typespki.inc
    providers/implementations/encode_decode/encode_key2any.inc
    providers/implementations/encode_decode/encode_key2ms.inc
    providers/implementations/exchange/dh_exch.inc
    providers/implementations/exchange/ecdh_exch.inc
    providers/implementations/exchange/ecx_exch.inc
    providers/implementations/include/prov/blake2_params.inc
    providers/implementations/kdfs/argon2.inc
    providers/implementations/kdfs/hkdf.inc
    providers/implementations/kdfs/hmacdrbg_kdf.inc
    providers/implementations/kdfs/ikev2kdf.inc
    providers/implementations/kdfs/kbkdf.inc
    providers/implementations/kdfs/krb5kdf.inc
    providers/implementations/kdfs/pbkdf1.inc
    providers/implementations/kdfs/pbkdf2.inc
    providers/implementations/kdfs/pkcs12kdf.inc
    providers/implementations/kdfs/pvkkdf.inc
    providers/implementations/kdfs/scrypt.inc
    providers/implementations/kdfs/snmpkdf.inc
    providers/implementations/kdfs/srtpkdf.inc
    providers/implementations/kdfs/sshkdf.inc
    providers/implementations/kdfs/sskdf.inc
    providers/implementations/kdfs/tls1_prf.inc
    providers/implementations/kdfs/x942kdf.inc
    providers/implementations/kdfs/x963kdf.inc
    providers/implementations/kem/ec_kem.inc
    providers/implementations/kem/ecx_kem.inc
    providers/implementations/kem/ml_kem_kem.inc
    providers/implementations/kem/mlx_kem.inc
    providers/implementations/kem/rsa_kem.inc
    providers/implementations/kem/sntrup761_kem.inc
    providers/implementations/keymgmt/dh_kmgmt.inc
    providers/implementations/keymgmt/dsa_kmgmt.inc
    providers/implementations/keymgmt/ecx_kmgmt.inc
    providers/implementations/keymgmt/keymgmtcommon.inc
    providers/implementations/keymgmt/lms_kmgmt.inc
    providers/implementations/keymgmt/mac_legacy_kmgmt.inc
    providers/implementations/keymgmt/ml_dsa_kmgmt.inc
    providers/implementations/keymgmt/ml_kem_kmgmt.inc
    providers/implementations/keymgmt/mlx_kmgmt.inc
    providers/implementations/keymgmt/slh_dsa_hybrid_kmgmt.inc
    providers/implementations/keymgmt/slh_dsa_kmgmt.inc
    providers/implementations/keymgmt/sntrup761_kmgmt.inc
    providers/implementations/keymgmt/template_kmgmt.inc
    providers/implementations/macs/cmac_prov.inc
    providers/implementations/macs/gmac_prov.inc
    providers/implementations/macs/hmac_prov.inc
    providers/implementations/macs/kmac_prov.inc
    providers/implementations/macs/poly1305_prov.inc
    providers/implementations/macs/siphash_prov.inc
    providers/implementations/rands/drbg_ctr.inc
    providers/implementations/rands/drbg_hash.inc
    providers/implementations/rands/drbg_hmac.inc
    providers/implementations/rands/fips_crng_test.inc
    providers/implementations/rands/seed_src.inc
    providers/implementations/rands/seed_src_jitter.inc
    providers/implementations/rands/test_rng.inc
    providers/implementations/signature/dsa_sig.inc
    providers/implementations/signature/ecdsa_sig.inc
    providers/implementations/signature/eddsa_sig.inc
    providers/implementations/signature/lms_signature.inc
    providers/implementations/signature/mac_legacy_sig.inc
    providers/implementations/signature/ml_dsa_sig.inc
    providers/implementations/signature/rsa_sig.inc
    providers/implementations/signature/slh_dsa_hybrid_sig.inc
    providers/implementations/signature/slh_dsa_sig.inc
    providers/implementations/signature/sm2_sig.inc
    providers/implementations/skeymgmt/generic.inc
    providers/implementations/storemgmt/file_store.inc
    providers/implementations/storemgmt/file_store_any2obj.inc
    providers/implementations/storemgmt/winstore_store.inc
)

set(_paramnames_pm "${PROJECT_SOURCE_DIR}/util/perl/OpenSSL/paramnames.pm")
foreach(_rel IN LISTS _ossl_param_templates)
    set(_in  "${PROJECT_SOURCE_DIR}/${_rel}.in")
    set(_out "${PROJECT_BINARY_DIR}/${_rel}")
    get_filename_component(_dir "${_out}" DIRECTORY)
    file(MAKE_DIRECTORY "${_dir}")
    add_custom_command(
        OUTPUT "${_out}"
        COMMAND ${OPENSSL_TOOL_PARAMGEN} "${_paramnames_pm}" "${_in}" "${_out}"
        DEPENDS ${OPENSSL_TOOL_PARAMGEN_DEP} "${_paramnames_pm}" "${_in}"
        COMMENT "Generating ${_rel}"
        VERBATIM
    )
    list(APPEND OPENSSL_ALL_GENERATED_FILES "${_out}")
endforeach()

list(APPEND OPENSSL_GENERATED_PUBLIC_HEADERS "${PROJECT_BINARY_DIR}/include/openssl/core_names.h")

add_custom_target(openssl_generated ALL DEPENDS ${OPENSSL_ALL_GENERATED_FILES})
