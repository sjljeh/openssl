# OpenSSL Providers: libcommon, libdefault, liblegacy, and loadable legacy/fips modules.

# ============================================================================
# 1. Common provider objects (shared by default, base, null, legacy)
# ============================================================================
set(_ossl_prov_common_sources
    common/provider_ctx.c
    "${PROJECT_BINARY_DIR}/providers/common/provider_err.c"
    implementations/ciphers/ciphercommon_block.c
    implementations/ciphers/ciphercommon_ccm_hw.c
    implementations/ciphers/ciphercommon_gcm_hw.c
    implementations/ciphers/ciphercommon_hw.c
    "${PROJECT_BINARY_DIR}/providers/common/der/der_digests_gen.c"
    "${PROJECT_BINARY_DIR}/providers/common/der/der_hkdf_gen.c"
    "${PROJECT_BINARY_DIR}/providers/common/der/der_rsa_gen.c"
    "${PROJECT_BINARY_DIR}/providers/common/der/der_wrap_gen.c"
    common/der/der_rsa_key.c
)

if(OPENSSL_ENABLE_DSA)
    list(APPEND _ossl_prov_common_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_dsa_gen.c"
        common/der/der_dsa_key.c
        common/der/der_dsa_sig.c
    )
endif()
if(OPENSSL_ENABLE_EC)
    list(APPEND _ossl_prov_common_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_ec_gen.c"
        common/der/der_ec_key.c
        common/der/der_ec_sig.c
    )
endif()
if(OPENSSL_ENABLE_ECX)
    list(APPEND _ossl_prov_common_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_ecx_gen.c"
        common/der/der_ecx_key.c
    )
endif()
if(OPENSSL_ENABLE_ML_DSA)
    list(APPEND _ossl_prov_common_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_ml_dsa_gen.c"
        common/der/der_ml_dsa_key.c
    )
endif()
if(OPENSSL_ENABLE_SLH_DSA)
    list(APPEND _ossl_prov_common_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_slh_dsa_gen.c"
        common/der/der_slh_dsa_key.c
    )
endif()

add_library(openssl_prov_common OBJECT ${_ossl_prov_common_sources})
add_dependencies(openssl_prov_common openssl_generated)
target_include_directories(openssl_prov_common PRIVATE ${OPENSSL_INTERNAL_INCLUDE_DIRS})
target_compile_definitions(openssl_prov_common PRIVATE ${OPENSSL_LIB_DEFINES} ${OPENSSL_ASM_DEFINES})
target_compile_options(openssl_prov_common PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

# Static archive wrapper so modules (like legacy) only pull referenced objects
add_library(openssl_prov_common_lib STATIC $<TARGET_OBJECTS:openssl_prov_common>)
add_dependencies(openssl_prov_common_lib openssl_generated)

# ============================================================================
# 2. Default / Base / Null built-in provider objects (folded into libcrypto)
# ============================================================================
set(_ossl_prov_default_sources
    baseprov.c
    defltprov.c
    nullprov.c
    prov_running.c
    common/bio_prov.c
    common/capabilities.c
    common/digest_to_nid.c
    common/provider_seeding.c
    common/provider_util.c
    common/securitycheck.c
    common/securitycheck_default.c
    common/der/der_rsa_sig.c
    "${PROJECT_SOURCE_DIR}/ssl/record/methods/ssl3_cbc.c"

    # Asymmetric ciphers
    implementations/asymciphers/rsa_enc.c

    # Ciphers (AES, CTS, NULL, common)
    implementations/ciphers/ciphercommon.c
    implementations/ciphers/ciphercommon_ccm.c
    implementations/ciphers/ciphercommon_gcm.c
    implementations/ciphers/cipher_aes.c
    implementations/ciphers/cipher_aes_hw.c
    implementations/ciphers/cipher_aes_hw_aesni.c
    implementations/ciphers/cipher_aes_hw_armv8.c
    implementations/ciphers/cipher_aes_hw_rv32i.c
    implementations/ciphers/cipher_aes_hw_rv64i.c
    implementations/ciphers/cipher_aes_hw_s390x.c
    implementations/ciphers/cipher_aes_hw_t4.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha1_hw.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha256_hw.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha_etm.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha1_etm_hw.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha256_etm_hw.c
    implementations/ciphers/cipher_aes_cbc_hmac_sha512_etm_hw.c
    implementations/ciphers/cipher_aes_ccm.c
    implementations/ciphers/cipher_aes_ccm_hw.c
    implementations/ciphers/cipher_aes_gcm.c
    implementations/ciphers/cipher_aes_gcm_hw.c
    implementations/ciphers/cipher_aes_gcm_hw_ppc.c
    implementations/ciphers/cipher_aes_gcm_siv.c
    implementations/ciphers/cipher_aes_gcm_siv_hw.c
    implementations/ciphers/cipher_aes_gcm_siv_polyval.c
    implementations/ciphers/cipher_aes_wrp.c
    implementations/ciphers/cipher_aes_xts.c
    implementations/ciphers/cipher_aes_xts_fips.c
    implementations/ciphers/cipher_aes_xts_hw.c
    implementations/ciphers/cipher_cts.c
    implementations/ciphers/cipher_null.c

    # Digests (SHA2, SHA3, CSHAKE, NULL)
    implementations/digests/digestcommon.c
    implementations/digests/cshake_prov.c
    implementations/digests/null_prov.c
    implementations/digests/sha2_prov.c
    implementations/digests/sha3_prov.c

    # Encoders / Decoders
    implementations/encode_decode/decode_der2key.c
    implementations/encode_decode/decode_epki2pki.c
    implementations/encode_decode/decode_msblob2key.c
    implementations/encode_decode/decode_pem2der.c
    implementations/encode_decode/decode_pvk2key.c
    implementations/encode_decode/decode_spki2typespki.c
    implementations/encode_decode/encode_key2any.c
    implementations/encode_decode/encode_key2blob.c
    implementations/encode_decode/encode_key2ms.c
    implementations/encode_decode/encode_key2text.c
    implementations/encode_decode/endecoder_common.c

    # Key Exchange
    implementations/exchange/kdf_exch.c

    # KDFs
    implementations/kdfs/hkdf.c
    implementations/kdfs/pbkdf2.c
    implementations/kdfs/pkcs12kdf.c
    implementations/kdfs/tls1_prf.c

    # KEMs (RSA + sntrup761 / X25519SNTRUP761)
    implementations/kem/kem_util.c
    implementations/kem/rsa_kem.c
    implementations/kem/sntrup761_kem.c

    # Key Management (RSA + legacy KDF/MAC + sntrup761 / X25519SNTRUP761)
    implementations/keymgmt/kdf_legacy_kmgmt.c
    implementations/keymgmt/mac_legacy_kmgmt.c
    implementations/keymgmt/rsa_kmgmt.c
    implementations/keymgmt/sntrup761_kmgmt.c

    # MACs
    implementations/macs/gmac_prov.c
    implementations/macs/hmac_prov.c
    implementations/macs/kmac_prov.c

    # Random / DRBG / Seeding
    implementations/rands/drbg.c
    implementations/rands/drbg_ctr.c
    implementations/rands/drbg_hash.c
    implementations/rands/drbg_hmac.c
    implementations/rands/seed_src.c
    implementations/rands/seed_src_jitter.c
    implementations/rands/test_rng.c
    implementations/rands/seeding/rand_tsc.c
    implementations/rands/seeding/rand_unix.c
    implementations/rands/seeding/rand_win.c

    # Signatures
    implementations/signature/mac_legacy_sig.c
    implementations/signature/rsa_sig.c

    # Symmetric Key Management
    implementations/skeymgmt/aes_skmgmt.c
    implementations/skeymgmt/generic.c

    # Store Management
    implementations/storemgmt/file_store.c
    implementations/storemgmt/file_store_any2obj.c
)

# Arch-specific seeding source
if(OPENSSL_ARCH STREQUAL "aarch64" AND OPENSSL_ASM_ACTIVE)
    list(APPEND _ossl_prov_default_sources implementations/rands/seeding/rand_cpu_arm64.c)
else()
    list(APPEND _ossl_prov_default_sources implementations/rands/seeding/rand_cpu_x86.c)
endif()
if(OPENSSL_IS_VMS)
    list(APPEND _ossl_prov_default_sources implementations/rands/seeding/rand_vms.c)
endif()
if(OPENSSL_ENABLE_WINSTORE)
    list(APPEND _ossl_prov_default_sources implementations/storemgmt/winstore_store.c)
endif()

# Feature-gated default provider implementations
if(OPENSSL_ENABLE_OCB)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_aes_ocb.c
        implementations/ciphers/cipher_aes_ocb_hw.c
    )
endif()
if(OPENSSL_ENABLE_SIV)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_aes_siv.c
        implementations/ciphers/cipher_aes_siv_hw.c
    )
endif()
if(OPENSSL_ENABLE_ARIA)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_aria.c
        implementations/ciphers/cipher_aria_hw.c
        implementations/ciphers/cipher_aria_ccm.c
        implementations/ciphers/cipher_aria_ccm_hw.c
        implementations/ciphers/cipher_aria_gcm.c
        implementations/ciphers/cipher_aria_gcm_hw.c
    )
endif()
if(OPENSSL_ENABLE_ASCON128)
    list(APPEND _ossl_prov_default_sources implementations/ciphers/cipher_ascon_aead128.c)
endif()
if(OPENSSL_ENABLE_CAMELLIA)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_camellia.c
        implementations/ciphers/cipher_camellia_hw.c
    )
endif()
if(OPENSSL_ENABLE_CHACHA)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_chacha20.c
        implementations/ciphers/cipher_chacha20_hw.c
    )
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND _ossl_prov_default_sources
            implementations/ciphers/cipher_chacha20_poly1305.c
            implementations/ciphers/cipher_chacha20_poly1305_hw.c
        )
    endif()
endif()
if(OPENSSL_ENABLE_SM4)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_sm4.c
        implementations/ciphers/cipher_sm4_hw.c
        implementations/ciphers/cipher_sm4_ccm.c
        implementations/ciphers/cipher_sm4_ccm_hw.c
        implementations/ciphers/cipher_sm4_gcm.c
        implementations/ciphers/cipher_sm4_gcm_hw.c
        implementations/ciphers/cipher_sm4_xts.c
        implementations/ciphers/cipher_sm4_xts_hw.c
    )
endif()
if(OPENSSL_ENABLE_DES)
    list(APPEND _ossl_prov_default_sources
        implementations/ciphers/cipher_tdes.c
        implementations/ciphers/cipher_tdes_common.c
        implementations/ciphers/cipher_tdes_default.c
        implementations/ciphers/cipher_tdes_default_hw.c
        implementations/ciphers/cipher_tdes_hw.c
        implementations/ciphers/cipher_tdes_wrap.c
        implementations/ciphers/cipher_tdes_wrap_hw.c
    )
endif()
if(OPENSSL_ENABLE_BLAKE2)
    list(APPEND _ossl_prov_default_sources
        implementations/digests/blake2_prov.c
        implementations/digests/blake2b_prov.c
        implementations/digests/blake2s_prov.c
        implementations/macs/blake2b_mac.c
        implementations/macs/blake2s_mac.c
    )
endif()
if(OPENSSL_ENABLE_TURBOSHAKE)
    list(APPEND _ossl_prov_default_sources implementations/digests/turboshake_prov.c)
endif()
if(OPENSSL_ENABLE_KT)
    list(APPEND _ossl_prov_default_sources implementations/digests/kt_prov.c)
endif()
if(OPENSSL_ENABLE_MD5)
    list(APPEND _ossl_prov_default_sources
        implementations/digests/md5_prov.c
        implementations/digests/md5_sha1_prov.c
    )
endif()
if(OPENSSL_ENABLE_SM3)
    list(APPEND _ossl_prov_default_sources implementations/digests/sm3_prov.c)
endif()
if(OPENSSL_ENABLE_RMD160)
    list(APPEND _ossl_prov_default_sources implementations/digests/ripemd_prov.c)
endif()
if(OPENSSL_ENABLE_CMAC)
    list(APPEND _ossl_prov_default_sources implementations/macs/cmac_prov.c)
endif()
if(OPENSSL_ENABLE_POLY1305)
    list(APPEND _ossl_prov_default_sources implementations/macs/poly1305_prov.c)
endif()
if(OPENSSL_ENABLE_SIPHASH)
    list(APPEND _ossl_prov_default_sources implementations/macs/siphash_prov.c)
endif()
if(OPENSSL_ENABLE_ARGON2)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/argon2.c)
endif()
if(OPENSSL_ENABLE_HMAC_DRBG_KDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/hmacdrbg_kdf.c)
endif()
if(OPENSSL_ENABLE_IKEV2KDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/ikev2kdf.c)
endif()
if(OPENSSL_ENABLE_KBKDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/kbkdf.c)
endif()
if(OPENSSL_ENABLE_KRB5KDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/krb5kdf.c)
endif()
if(OPENSSL_ENABLE_SCRYPT)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/scrypt.c)
endif()
if(OPENSSL_ENABLE_SNMPKDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/snmpkdf.c)
endif()
if(OPENSSL_ENABLE_SRTPKDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/srtpkdf.c)
endif()
if(OPENSSL_ENABLE_SSHKDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/sshkdf.c)
endif()
if(OPENSSL_ENABLE_SSKDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/sskdf.c)
endif()
if(OPENSSL_ENABLE_X942KDF)
    list(APPEND _ossl_prov_default_sources implementations/kdfs/x942kdf.c)
endif()
if(OPENSSL_ENABLE_DH)
    list(APPEND _ossl_prov_default_sources
        implementations/exchange/dh_exch.c
        implementations/keymgmt/dh_kmgmt.c
    )
endif()
if(OPENSSL_ENABLE_DSA)
    list(APPEND _ossl_prov_default_sources
        implementations/keymgmt/dsa_kmgmt.c
        implementations/signature/dsa_sig.c
    )
endif()
if(OPENSSL_ENABLE_EC)
    list(APPEND _ossl_prov_default_sources
        implementations/exchange/ecdh_exch.c
        implementations/kem/ec_kem.c
        implementations/keymgmt/ec_kmgmt.c
        implementations/signature/ecdsa_sig.c
    )
endif()
if(OPENSSL_ENABLE_ECX)
    list(APPEND _ossl_prov_default_sources
        implementations/exchange/ecx_exch.c
        implementations/kem/ecx_kem.c
        implementations/keymgmt/ecx_kmgmt.c
        implementations/signature/eddsa_sig.c
    )
endif()
if(OPENSSL_ENABLE_SM2)
    list(APPEND _ossl_prov_default_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_sm2_gen.c"
        common/der/der_sm2_key.c
        common/der/der_sm2_sig.c
        implementations/asymciphers/sm2_enc.c
        implementations/signature/sm2_sig.c
    )
endif()
if(OPENSSL_ENABLE_ML_DSA OR OPENSSL_ENABLE_ML_KEM)
    list(APPEND _ossl_prov_default_sources implementations/encode_decode/ml_common_codecs.c)
endif()
if(OPENSSL_ENABLE_ML_DSA)
    list(APPEND _ossl_prov_default_sources
        implementations/digests/ml_dsa_mu_prov.c
        implementations/encode_decode/ml_dsa_codecs.c
        implementations/keymgmt/ml_dsa_kmgmt.c
        implementations/signature/ml_dsa_sig.c
    )
endif()
if(OPENSSL_ENABLE_ML_KEM)
    list(APPEND _ossl_prov_default_sources
        implementations/encode_decode/ml_kem_codecs.c
        implementations/kem/ml_kem_kem.c
        implementations/keymgmt/ml_kem_kmgmt.c
    )
    if(OPENSSL_ENABLE_EC OR OPENSSL_ENABLE_ECX)
        list(APPEND _ossl_prov_default_sources
            implementations/kem/mlx_kem.c
            implementations/keymgmt/mlx_kmgmt.c
        )
    endif()
endif()
if(OPENSSL_ENABLE_SLH_DSA)
    list(APPEND _ossl_prov_default_sources
        implementations/keymgmt/slh_dsa_kmgmt.c
        implementations/signature/slh_dsa_sig.c
    )
endif()
if(OPENSSL_ENABLE_SLH_DSA_HYBRID)
    list(APPEND _ossl_prov_default_sources
        "${PROJECT_BINARY_DIR}/providers/common/der/der_slh_dsa_hybrid_gen.c"
        common/der/der_slh_dsa_hybrid_key.c
        implementations/keymgmt/slh_dsa_hybrid_kmgmt.c
        implementations/signature/slh_dsa_hybrid_sig.c
    )
endif()
if(OPENSSL_ENABLE_LMS)
    list(APPEND _ossl_prov_default_sources
        implementations/encode_decode/decode_lmsxdr2key.c
        implementations/encode_decode/lms_codecs.c
        implementations/keymgmt/lms_kmgmt.c
        implementations/signature/lms_signature.c
    )
endif()

add_library(openssl_prov_default OBJECT ${_ossl_prov_default_sources})
add_dependencies(openssl_prov_default openssl_generated)
target_include_directories(openssl_prov_default PRIVATE
    ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    "${PROJECT_BINARY_DIR}/providers/implementations/ciphers"
    "${PROJECT_SOURCE_DIR}/providers/implementations/ciphers"
    "${PROJECT_BINARY_DIR}/providers/implementations/digests"
    "${PROJECT_SOURCE_DIR}/providers/implementations/digests"
    "${PROJECT_BINARY_DIR}/providers/implementations/encode_decode"
    "${PROJECT_BINARY_DIR}/providers/implementations/exchange"
    "${PROJECT_BINARY_DIR}/providers/implementations/kdfs"
    "${PROJECT_BINARY_DIR}/providers/implementations/kem"
    "${PROJECT_BINARY_DIR}/providers/implementations/keymgmt"
    "${PROJECT_BINARY_DIR}/providers/implementations/macs"
    "${PROJECT_BINARY_DIR}/providers/implementations/rands"
    "${PROJECT_BINARY_DIR}/providers/implementations/signature"
    "${PROJECT_BINARY_DIR}/providers/implementations/skeymgmt"
    "${PROJECT_BINARY_DIR}/providers/implementations/storemgmt"
    "${PROJECT_SOURCE_DIR}/crypto/ec/curve448"
    "${PROJECT_SOURCE_DIR}/crypto/modes"
)
target_compile_definitions(openssl_prov_default PRIVATE ${OPENSSL_LIB_DEFINES} ${OPENSSL_ASM_DEFINES})
target_compile_options(openssl_prov_default PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

# Static archive wrapper for test modules (e.g. p_ossltest) that pull selected objects
add_library(openssl_prov_default_lib STATIC $<TARGET_OBJECTS:openssl_prov_default>)
add_dependencies(openssl_prov_default_lib openssl_generated)

# ============================================================================
# 3. Legacy provider objects + loadable legacy DSO module
# ============================================================================
if(OPENSSL_ENABLE_LEGACY)
    set(_ossl_prov_legacy_alg_sources
        implementations/kdfs/pbkdf1.c
    )
    if(OPENSSL_ENABLE_BF)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_blowfish.c
            implementations/ciphers/cipher_blowfish_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_CAST)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_cast5.c
            implementations/ciphers/cipher_cast5_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_DES)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_des.c
            implementations/ciphers/cipher_des_hw.c
            implementations/ciphers/cipher_desx.c
            implementations/ciphers/cipher_desx_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_IDEA)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_idea.c
            implementations/ciphers/cipher_idea_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_RC2)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_rc2.c
            implementations/ciphers/cipher_rc2_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_RC4)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_rc4.c
            implementations/ciphers/cipher_rc4_hw.c
        )
        if(OPENSSL_ENABLE_MD5)
            list(APPEND _ossl_prov_legacy_alg_sources
                implementations/ciphers/cipher_rc4_hmac_md5.c
                implementations/ciphers/cipher_rc4_hmac_md5_hw.c
            )
        endif()
    endif()
    if(OPENSSL_ENABLE_RC5)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_rc5.c
            implementations/ciphers/cipher_rc5_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_SEED)
        list(APPEND _ossl_prov_legacy_alg_sources
            implementations/ciphers/cipher_seed.c
            implementations/ciphers/cipher_seed_hw.c
        )
    endif()
    if(OPENSSL_ENABLE_MD2)
        list(APPEND _ossl_prov_legacy_alg_sources implementations/digests/md2_prov.c)
    endif()
    if(OPENSSL_ENABLE_MD4)
        list(APPEND _ossl_prov_legacy_alg_sources implementations/digests/md4_prov.c)
    endif()
    if(OPENSSL_ENABLE_MDC2)
        list(APPEND _ossl_prov_legacy_alg_sources implementations/digests/mdc2_prov.c)
    endif()
    if(OPENSSL_ENABLE_WHIRLPOOL)
        list(APPEND _ossl_prov_legacy_alg_sources implementations/digests/wp_prov.c)
    endif()
    if(OPENSSL_ENABLE_PVKKDF)
        list(APPEND _ossl_prov_legacy_alg_sources implementations/kdfs/pvkkdf.c)
    endif()

    add_library(openssl_prov_legacy_algs OBJECT ${_ossl_prov_legacy_alg_sources})
    add_dependencies(openssl_prov_legacy_algs openssl_generated)
    target_include_directories(openssl_prov_legacy_algs PRIVATE
        ${OPENSSL_INTERNAL_INCLUDE_DIRS}
        "${PROJECT_BINARY_DIR}/providers/implementations/ciphers"
        "${PROJECT_BINARY_DIR}/providers/implementations/digests"
        "${PROJECT_BINARY_DIR}/providers/implementations/kdfs"
    )
    target_compile_definitions(openssl_prov_legacy_algs PRIVATE ${OPENSSL_LIB_DEFINES})
    target_compile_options(openssl_prov_legacy_algs PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

    # Static legacy helper (used by internal tests that need STATIC_LEGACY)
    add_library(openssl_prov_legacy_static STATIC
        legacyprov.c
        $<TARGET_OBJECTS:openssl_prov_legacy_algs>
    )
    add_dependencies(openssl_prov_legacy_static openssl_generated)
    target_include_directories(openssl_prov_legacy_static PRIVATE ${OPENSSL_INTERNAL_INCLUDE_DIRS})
    target_compile_definitions(openssl_prov_legacy_static PRIVATE ${OPENSSL_LIB_DEFINES} STATIC_LEGACY)
    target_compile_options(openssl_prov_legacy_static PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

    if(OPENSSL_ENABLE_MODULE)
        set(_legacy_dso_extra
            legacyprov.c
            prov_running.c
            common/provider_util.c
            implementations/ciphers/ciphercommon.c
            implementations/digests/digestcommon.c
            implementations/skeymgmt/generic.c
        )
        if(OPENSSL_ENABLE_DES)
            list(APPEND _legacy_dso_extra implementations/ciphers/cipher_tdes_common.c)
        endif()
        if(OPENSSL_ENABLE_RMD160)
            list(APPEND _legacy_dso_extra implementations/digests/ripemd_prov.c)
        endif()
        if(BUILD_SHARED_LIBS)
            if(OPENSSL_ENABLE_DES)
                list(APPEND _legacy_dso_extra
                    "${PROJECT_SOURCE_DIR}/crypto/des/des_enc.c"
                    "${PROJECT_SOURCE_DIR}/crypto/des/fcrypt_b.c"
                )
            endif()
            if(OPENSSL_ENABLE_MD5)
                list(APPEND _legacy_dso_extra
                    "${PROJECT_SOURCE_DIR}/crypto/md5/md5_dgst.c"
                    "${PROJECT_SOURCE_DIR}/crypto/md5/md5_one.c"
                )
            endif()
            # When deprecated-3.0 symbols are omitted from libcrypto's export table,
            # fold the portable C legacy algorithm cores directly into the legacy DSO.
            if(NOT (OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000))
                if(OPENSSL_ENABLE_BF)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/bf/bf_cfb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/bf/bf_ecb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/bf/bf_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/bf/bf_ofb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/bf/bf_skey.c"
                    )
                endif()
                if(OPENSSL_ENABLE_CAST)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/cast/c_cfb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/cast/c_ecb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/cast/c_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/cast/c_ofb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/cast/c_skey.c"
                    )
                endif()
                if(OPENSSL_ENABLE_DES)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/des/cbc_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/cfb64ede.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/cfb64enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/cfb_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/ecb3_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/ecb_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/ofb64ede.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/ofb64enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/ofb_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/set_key.c"
                        "${PROJECT_SOURCE_DIR}/crypto/des/xcbc_enc.c"
                    )
                endif()
                if(OPENSSL_ENABLE_IDEA)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/idea/i_cbc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/idea/i_cfb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/idea/i_ecb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/idea/i_ofb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/idea/i_skey.c"
                    )
                endif()
                if(OPENSSL_ENABLE_MD2)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/md2/md2_dgst.c"
                        "${PROJECT_SOURCE_DIR}/crypto/md2/md2_one.c"
                    )
                endif()
                if(OPENSSL_ENABLE_MD4)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/md4/md4_dgst.c"
                        "${PROJECT_SOURCE_DIR}/crypto/md4/md4_one.c"
                    )
                endif()
                if(OPENSSL_ENABLE_MDC2)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/mdc2/mdc2dgst.c"
                        "${PROJECT_SOURCE_DIR}/crypto/mdc2/mdc2_one.c"
                    )
                endif()
                if(OPENSSL_ENABLE_RC2)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/rc2/rc2_cbc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc2/rc2_ecb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc2/rc2_skey.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc2/rc2cfb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc2/rc2ofb64.c"
                    )
                endif()
                if(OPENSSL_ENABLE_RC4)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/rc4/rc4_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc4/rc4_skey.c"
                    )
                endif()
                if(OPENSSL_ENABLE_RC5)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/rc5/rc5_ecb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc5/rc5_enc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc5/rc5_skey.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc5/rc5cfb64.c"
                        "${PROJECT_SOURCE_DIR}/crypto/rc5/rc5ofb64.c"
                    )
                endif()
                if(OPENSSL_ENABLE_RMD160)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/ripemd/rmd_dgst.c"
                        "${PROJECT_SOURCE_DIR}/crypto/ripemd/rmd_one.c"
                    )
                endif()
                if(OPENSSL_ENABLE_SEED)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/seed/seed.c"
                        "${PROJECT_SOURCE_DIR}/crypto/seed/seed_cbc.c"
                        "${PROJECT_SOURCE_DIR}/crypto/seed/seed_cfb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/seed/seed_ecb.c"
                        "${PROJECT_SOURCE_DIR}/crypto/seed/seed_ofb.c"
                    )
                endif()
                if(OPENSSL_ENABLE_WHIRLPOOL)
                    list(APPEND _legacy_dso_extra
                        "${PROJECT_SOURCE_DIR}/crypto/whrlpool/wp_block.c"
                        "${PROJECT_SOURCE_DIR}/crypto/whrlpool/wp_dgst.c"
                    )
                endif()
            endif()
        endif()

        add_library(legacy MODULE
            ${_legacy_dso_extra}
            $<TARGET_OBJECTS:openssl_prov_legacy_algs>
        )
        add_dependencies(legacy openssl_generated)
        set_target_properties(legacy PROPERTIES OUTPUT_NAME "legacy")
        openssl_configure_provider_module(legacy "${PROJECT_SOURCE_DIR}/util/providers.num" "legacy" "${PROJECT_BINARY_DIR}/providers")
        target_include_directories(legacy PRIVATE
            ${OPENSSL_INTERNAL_INCLUDE_DIRS}
            "${PROJECT_BINARY_DIR}/providers/implementations/ciphers"
            "${PROJECT_BINARY_DIR}/providers/implementations/digests"
            "${PROJECT_BINARY_DIR}/providers/implementations/skeymgmt"
        )
        target_compile_definitions(legacy PRIVATE ${OPENSSL_LIB_DEFINES})
        target_compile_options(legacy PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
        if(BUILD_SHARED_LIBS)
            target_link_libraries(legacy PRIVATE openssl_prov_common_lib crypto_shared ${OPENSSL_PLATFORM_LIBS})
        else()
            target_link_libraries(legacy PRIVATE openssl_prov_common_lib crypto_static ${OPENSSL_PLATFORM_LIBS})
        endif()
        openssl_add_windows_rc(legacy "OpenSSL legacy provider" "legacy" "legacy.dll" "VFT_DLL")
        if(OPENSSL_INSTALL)
            install(TARGETS legacy LIBRARY DESTINATION "${OPENSSL_INSTALL_MODULESDIR}"
                                   RUNTIME DESTINATION "${OPENSSL_INSTALL_MODULESDIR}")
        endif()
    endif()
endif()
