# OpenSSL libcrypto (core cryptography, PKI/X.509, CMS, PQC + sntrup761 & composite SLH-DSA hybrids).

set(_ossl_crypto_sources
    "${PROJECT_BINARY_DIR}/crypto/core_names.c"
    "${PROJECT_BINARY_DIR}/crypto/cpt_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ssl_err.c"
    "${PROJECT_BINARY_DIR}/crypto/asn1/asn1_err.c"
    "${PROJECT_BINARY_DIR}/crypto/async/async_err.c"
    "${PROJECT_BINARY_DIR}/crypto/bio/bio_err.c"
    "${PROJECT_BINARY_DIR}/crypto/bn/bn_err.c"
    "${PROJECT_BINARY_DIR}/crypto/buffer/buf_err.c"
    "${PROJECT_BINARY_DIR}/crypto/cmp/cmp_err.c"
    "${PROJECT_BINARY_DIR}/crypto/cms/cms_err.c"
    "${PROJECT_BINARY_DIR}/crypto/comp/comp_err.c"
    "${PROJECT_BINARY_DIR}/crypto/conf/conf_err.c"
    "${PROJECT_BINARY_DIR}/crypto/crmf/crmf_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ct/ct_err.c"
    "${PROJECT_BINARY_DIR}/crypto/dh/dh_err.c"
    "${PROJECT_BINARY_DIR}/crypto/dsa/dsa_err.c"
    "${PROJECT_BINARY_DIR}/crypto/dso/dso_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ec/ec_err.c"
    "${PROJECT_BINARY_DIR}/crypto/encode_decode/decoder_err.c"
    "${PROJECT_BINARY_DIR}/crypto/encode_decode/encoder_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ess/ess_err.c"
    "${PROJECT_BINARY_DIR}/crypto/evp/evp_err.c"
    "${PROJECT_BINARY_DIR}/crypto/http/http_err.c"
    "${PROJECT_BINARY_DIR}/crypto/objects/obj_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ocsp/ocsp_err.c"
    "${PROJECT_BINARY_DIR}/crypto/pem/pem_err.c"
    "${PROJECT_BINARY_DIR}/crypto/pkcs12/pk12err.c"
    "${PROJECT_BINARY_DIR}/crypto/pkcs7/pkcs7err.c"
    "${PROJECT_BINARY_DIR}/crypto/property/property_err.c"
    "${PROJECT_BINARY_DIR}/crypto/rand/rand_err.c"
    "${PROJECT_BINARY_DIR}/crypto/rsa/rsa_err.c"
    "${PROJECT_BINARY_DIR}/crypto/sm2/sm2_err.c"
    "${PROJECT_BINARY_DIR}/crypto/store/store_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ts/ts_err.c"
    "${PROJECT_BINARY_DIR}/crypto/ui/ui_err.c"
    "${PROJECT_BINARY_DIR}/crypto/x509/x509_err.c"
    "${PROJECT_BINARY_DIR}/crypto/x509/v3err.c"
    aes/aes_cfb.c
    aes/aes_ecb.c
    aes/aes_misc.c
    aes/aes_ofb.c
    aes/aes_vaes512_intrinsics.c
    aes/aes_wrap.c
    aligned_alloc.c
    array_alloc.c
    asn1_dsa.c
    asn1/a_bitstr.c
    asn1/a_d2i_fp.c
    asn1/a_digest.c
    asn1/a_dup.c
    asn1/a_gentm.c
    asn1/a_i2d_fp.c
    asn1/a_int.c
    asn1/a_mbstr.c
    asn1/a_object.c
    asn1/a_octet.c
    asn1/a_print.c
    asn1/a_sign.c
    asn1/a_strex.c
    asn1/a_strnid.c
    asn1/a_time_posix.c
    asn1/a_time.c
    asn1/a_type.c
    asn1/a_utctm.c
    asn1/a_utf8.c
    asn1/a_verify.c
    asn1/ameth_lib.c
    asn1/asn_mime.c
    asn1/asn_moid.c
    asn1/asn_mstbl.c
    asn1/asn_pack.c
    asn1/asn1_gen.c
    asn1/asn1_item_list.c
    asn1/asn1_lib.c
    asn1/asn1_parse.c
    asn1/bio_asn1.c
    asn1/bio_ndef.c
    asn1/d2i_param.c
    asn1/d2i_pr.c
    asn1/d2i_pu.c
    asn1/evp_asn1.c
    asn1/f_int.c
    asn1/f_string.c
    asn1/i2d_evp.c
    asn1/n_pkey.c
    asn1/nsseq.c
    asn1/p5_pbe.c
    asn1/p5_pbev2.c
    asn1/p5_scrypt.c
    asn1/p8_pkey.c
    asn1/t_bitst.c
    asn1/t_pkey.c
    asn1/t_spki.c
    asn1/tasn_dec.c
    asn1/tasn_enc.c
    asn1/tasn_fre.c
    asn1/tasn_new.c
    asn1/tasn_prn.c
    asn1/tasn_scn.c
    asn1/tasn_typ.c
    asn1/tasn_utl.c
    asn1/x_algor.c
    asn1/x_bignum.c
    asn1/x_info.c
    asn1/x_int64.c
    asn1/x_pkey.c
    asn1/x_sig.c
    asn1/x_spki.c
    asn1/x_val.c
    asprintf.c
    async/arch/async_null.c
    async/arch/async_posix.c
    async/arch/async_win.c
    async/async_wait.c
    async/async.c
    bio/bf_buff.c
    bio/bf_lbuf.c
    bio/bf_nbio.c
    bio/bf_null.c
    bio/bf_prefix.c
    bio/bf_readbuff.c
    bio/bio_addr.c
    bio/bio_cb.c
    bio/bio_lib.c
    bio/bio_meth.c
    bio/bio_print.c
    bio/bio_sock.c
    bio/bio_sock2.c
    bio/bss_acpt.c
    bio/bss_bio.c
    bio/bss_conn.c
    bio/bss_core.c
    bio/bss_dgram_pair.c
    bio/bss_dgram.c
    bio/bss_log.c
    bio/bss_mem.c
    bio/bss_null.c
    bio/bss_sock.c
    bio/ossl_core_bio.c
    bn/bn_add.c
    bn/bn_blind.c
    bn/bn_const.c
    bn/bn_conv.c
    bn/bn_ctx.c
    bn/bn_dh.c
    bn/bn_div.c
    bn/bn_exp.c
    bn/bn_exp2.c
    bn/bn_gcd.c
    bn/bn_gf2m.c
    bn/bn_intern.c
    bn/bn_kron.c
    bn/bn_lib.c
    bn/bn_mod.c
    bn/bn_mont.c
    bn/bn_mpi.c
    bn/bn_mul.c
    bn/bn_nist.c
    bn/bn_prime.c
    bn/bn_print.c
    bn/bn_rand.c
    bn/bn_recp.c
    bn/bn_rsa_fips186_5.c
    bn/bn_shift.c
    bn/bn_sqr.c
    bn/bn_sqrt.c
    bn/bn_srp.c
    bn/bn_word.c
    bsearch.c
    buffer/buffer.c
    comp_methods.c
    conf/conf_api.c
    conf/conf_def.c
    conf/conf_lib.c
    conf/conf_mall.c
    conf/conf_mod.c
    conf/conf_sap.c
    conf/conf_ssl.c
    context.c
    core_algorithm.c
    core_fetch.c
    core_namemap.c
    cpuid.c
    cryptlib.c
    ctype.c
    cversion.c
    defaults.c
    der_writer.c
    deterministic_nonce.c
    dso/dso_dl.c
    dso/dso_dlfcn.c
    dso/dso_lib.c
    dso/dso_openssl.c
    dso/dso_vms.c
    dso/dso_win32.c
    ebcdic.c
    encode_decode/decoder_lib.c
    encode_decode/decoder_meth.c
    encode_decode/decoder_pkey.c
    encode_decode/encoder_lib.c
    encode_decode/encoder_meth.c
    encode_decode/encoder_pkey.c
    err/err_all_legacy.c
    err/err_all.c
    err/err_blocks.c
    err/err_mark.c
    err/err_prn.c
    err/err_save.c
    err/err.c
    ess/ess_asn1.c
    ess/ess_lib.c
    evp/asymcipher.c
    evp/bio_b64.c
    evp/bio_enc.c
    evp/bio_md.c
    evp/c_allc.c
    evp/c_alld.c
    evp/ctrl_params_translate.c
    evp/dec_b64_avx2.c
    evp/dh_ctrl.c
    evp/dh_support.c
    evp/digest.c
    evp/dsa_ctrl.c
    evp/e_aes_cbc_hmac_sha1.c
    evp/e_aes_cbc_hmac_sha256.c
    evp/e_aes.c
    evp/e_aria.c
    evp/e_bf.c
    evp/e_cast.c
    evp/e_chacha20_poly1305.c
    evp/e_des.c
    evp/e_des3.c
    evp/e_idea.c
    evp/e_null.c
    evp/e_rc2.c
    evp/e_rc4_hmac_md5.c
    evp/e_rc4.c
    evp/e_rc5.c
    evp/e_sm4.c
    evp/e_xcbc_d.c
    evp/ec_ctrl.c
    evp/ec_support.c
    evp/enc_b64_avx2.c
    evp/enc_b64_scalar.c
    evp/encode.c
    evp/evp_cnf.c
    evp/evp_enc.c
    evp/evp_fetch.c
    evp/evp_key.c
    evp/evp_lib.c
    evp/evp_pbe.c
    evp/evp_pkey_type.c
    evp/evp_pkey.c
    evp/evp_rand.c
    evp/evp_utils.c
    evp/exchange.c
    evp/kdf_lib.c
    evp/kdf_meth.c
    evp/kem.c
    evp/keymgmt_lib.c
    evp/keymgmt_meth.c
    evp/legacy_sha.c
    evp/m_null.c
    evp/m_sigver.c
    evp/mac_lib.c
    evp/mac_meth.c
    evp/names.c
    evp/p_legacy.c
    evp/p_lib.c
    evp/p_open.c
    evp/p_seal.c
    evp/p_sign.c
    evp/p_verify.c
    evp/p5_crpt.c
    evp/p5_crpt2.c
    evp/pbe_scrypt.c
    evp/pmeth_check.c
    evp/pmeth_gn.c
    evp/pmeth_lib.c
    evp/s_lib.c
    evp/signature.c
    evp/skeymgmt_meth.c
    ex_data.c
    ffc/ffc_backend.c
    ffc/ffc_dh.c
    ffc/ffc_key_generate.c
    ffc/ffc_key_validate.c
    ffc/ffc_params_generate.c
    ffc/ffc_params_validate.c
    ffc/ffc_params.c
    getenv.c
    hashtable/hashfunc.c
    hmac/hmac.c
    hpke/hpke_util.c
    hpke/hpke.c
    http/http_lib.c
    indicator_core.c
    info.c
    init.c
    initthread.c
    kdf/kdf_err.c
    lhash/lh_stats.c
    mem_sec.c
    mem.c
    modes/cbc128.c
    modes/ccm128.c
    modes/cfb128.c
    modes/ctr128.c
    modes/cts128.c
    modes/gcm128.c
    modes/ocb128.c
    modes/ofb128.c
    modes/siv128.c
    modes/wrap128.c
    modes/xts128.c
    modes/xts128gb.c
    o_dir.c
    o_fopen.c
    o_init.c
    o_str.c
    objects/o_names.c
    objects/obj_dat.c
    objects/obj_lib.c
    objects/obj_xref.c
    packet.c
    param_build_set.c
    param_build.c
    params_dup.c
    params_from_text.c
    params.c
    passphrase.c
    pem/pem_all.c
    pem/pem_info.c
    pem/pem_lib.c
    pem/pem_oth.c
    pem/pem_pk8.c
    pem/pem_pkey.c
    pem/pem_sign.c
    pem/pem_x509.c
    pem/pem_xaux.c
    pem/pvkfmt.c
    pkcs12/p12_add.c
    pkcs12/p12_asn.c
    pkcs12/p12_attr.c
    pkcs12/p12_crpt.c
    pkcs12/p12_crt.c
    pkcs12/p12_decr.c
    pkcs12/p12_init.c
    pkcs12/p12_key.c
    pkcs12/p12_kiss.c
    pkcs12/p12_mutl.c
    pkcs12/p12_npas.c
    pkcs12/p12_p8d.c
    pkcs12/p12_p8e.c
    pkcs12/p12_sbag.c
    pkcs12/p12_utl.c
    pkcs7/bio_pk7.c
    pkcs7/pk7_asn1.c
    pkcs7/pk7_attr.c
    pkcs7/pk7_doit.c
    pkcs7/pk7_lib.c
    pkcs7/pk7_mime.c
    pkcs7/pk7_smime.c
    property/defn_cache.c
    property/property_parse.c
    property/property_query.c
    property/property_string.c
    property/property.c
    provider_child.c
    provider_conf.c
    provider_core.c
    provider_predefined.c
    provider.c
    punycode.c
    quic_vlint.c
    rand/prov_seed.c
    rand/rand_deprecated.c
    rand/rand_hash_salt.c
    rand/rand_lib.c
    rand/rand_pool.c
    rand/rand_uniform.c
    rand/randfile.c
    rbtree/rbtree.c
    rcu/ptr.c
    rsa/rsa_ameth.c
    rsa/rsa_asn1.c
    rsa/rsa_backend.c
    rsa/rsa_chk.c
    rsa/rsa_crpt.c
    rsa/rsa_gen.c
    rsa/rsa_lib.c
    rsa/rsa_meth.c
    rsa/rsa_mp_names.c
    rsa/rsa_mp.c
    rsa/rsa_none.c
    rsa/rsa_oaep.c
    rsa/rsa_ossl.c
    rsa/rsa_pk1.c
    rsa/rsa_prn.c
    rsa/rsa_pss.c
    rsa/rsa_saos.c
    rsa/rsa_schemes.c
    rsa/rsa_sign.c
    rsa/rsa_sp800_56b_check.c
    rsa/rsa_sp800_56b_gen.c
    rsa/rsa_x931.c
    self_test_core.c
    sha/sha1_one.c
    sha/sha1dgst.c
    sha/sha256.c
    sha/sha3_encode.c
    sha/sha3.c
    sha/sha512.c
    siphash/siphash.c
    sleep.c
    sntrup761/sntrup761_optblocker.c
    sntrup761/sntrup761.c
    sparse_array.c
    stack/stack.c
    store/store_lib.c
    store/store_meth.c
    store/store_result.c
    store/store_strings.c
    thread/api.c
    thread/arch.c
    thread/arch/thread_none.c
    thread/arch/thread_posix.c
    thread/arch/thread_win.c
    thread/internal.c
    threads_common.c
    threads_lib.c
    threads_none.c
    threads_pthread.c
    threads_win.c
    time.c
    trace.c
    txt_db/txt_db.c
    ui/ui_lib.c
    ui/ui_null.c
    ui/ui_openssl.c
    ui/ui_util.c
    uid.c
    x509/by_dir.c
    x509/by_file.c
    x509/by_store.c
    x509/pcy_cache.c
    x509/pcy_data.c
    x509/pcy_lib.c
    x509/pcy_map.c
    x509/pcy_node.c
    x509/pcy_tree.c
    x509/t_acert.c
    x509/t_crl.c
    x509/t_req.c
    x509/t_x509.c
    x509/v3_aaa.c
    x509/v3_ac_tgt.c
    x509/v3_addr.c
    x509/v3_admis.c
    x509/v3_akeya.c
    x509/v3_akid.c
    x509/v3_asid.c
    x509/v3_attrdesc.c
    x509/v3_attrmap.c
    x509/v3_audit_id.c
    x509/v3_authattid.c
    x509/v3_battcons.c
    x509/v3_bcons.c
    x509/v3_bitst.c
    x509/v3_conf.c
    x509/v3_cpols.c
    x509/v3_crld.c
    x509/v3_enum.c
    x509/v3_extku.c
    x509/v3_genn.c
    x509/v3_group_ac.c
    x509/v3_ia5.c
    x509/v3_ind_iss.c
    x509/v3_info.c
    x509/v3_int.c
    x509/v3_iobo.c
    x509/v3_ist.c
    x509/v3_lib.c
    x509/v3_ncons.c
    x509/v3_no_ass.c
    x509/v3_no_rev_avail.c
    x509/v3_pci.c
    x509/v3_pcia.c
    x509/v3_pcons.c
    x509/v3_pku.c
    x509/v3_pmaps.c
    x509/v3_prn.c
    x509/v3_purp.c
    x509/v3_rolespec.c
    x509/v3_san.c
    x509/v3_sda.c
    x509/v3_single_use.c
    x509/v3_skid.c
    x509/v3_soa_id.c
    x509/v3_sxnet.c
    x509/v3_timespec.c
    x509/v3_tlsf.c
    x509/v3_usernotice.c
    x509/v3_utf8.c
    x509/v3_utl.c
    x509/x_all.c
    x509/x_attrib.c
    x509/x_crl.c
    x509/x_exten.c
    x509/x_ietfatt.c
    x509/x_name.c
    x509/x_pubkey.c
    x509/x_req.c
    x509/x_x509.c
    x509/x_x509a.c
    x509/x509_acert.c
    x509/x509_att.c
    x509/x509_cmp.c
    x509/x509_d2.c
    x509/x509_def.c
    x509/x509_ext.c
    x509/x509_lu.c
    x509/x509_meth.c
    x509/x509_obj.c
    x509/x509_r2x.c
    x509/x509_req.c
    x509/x509_set.c
    x509/x509_trust.c
    x509/x509_txt.c
    x509/x509_v3.c
    x509/x509_vfy.c
    x509/x509_vpm.c
    x509/x509aset.c
    x509/x509cset.c
    x509/x509name.c
    x509/x509rset.c
    x509/x509spki.c
)

if(OPENSSL_ENABLE_ARIA)
    list(APPEND _ossl_crypto_sources
        aria/aria.c
    )
endif()
if(OPENSSL_ENABLE_ASCON128)
    list(APPEND _ossl_crypto_sources
        ascon/ascon_aead128.c
    )
endif()
if(OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000)
    list(APPEND _ossl_crypto_sources
        aes/aes_ige.c
        asn1/x_long.c
        bn/bn_depr.c
        bn/bn_x931p.c
        evp/e_old.c
        evp/p_dec.c
        evp/p_enc.c
        rand/rand_meth.c
        rsa/rsa_depr.c
        rsa/rsa_x931g.c
        store/store_init.c
        store/store_register.c
        x509/x509type.c
    )
endif()
if(OPENSSL_ENABLE_HTTP)
    list(APPEND _ossl_crypto_sources http/http_client.c)
endif()
if(OPENSSL_ENABLE_BLAKE2)
    list(APPEND _ossl_crypto_sources evp/legacy_blake2.c)
endif()
if(OPENSSL_ENABLE_MD4)
    list(APPEND _ossl_crypto_sources evp/legacy_md4.c)
endif()
if(OPENSSL_ENABLE_MD5)
    list(APPEND _ossl_crypto_sources evp/legacy_md5.c evp/legacy_md5_sha1.c)
endif()
if(OPENSSL_ENABLE_MDC2)
    list(APPEND _ossl_crypto_sources evp/legacy_mdc2.c)
endif()
if(OPENSSL_ENABLE_RMD160)
    list(APPEND _ossl_crypto_sources evp/legacy_ripemd.c)
endif()
if(OPENSSL_ENABLE_WHIRLPOOL)
    list(APPEND _ossl_crypto_sources evp/legacy_wp.c)
endif()
if(OPENSSL_ENABLE_BF)
    list(APPEND _ossl_crypto_sources
        bf/bf_cfb64.c
        bf/bf_ecb.c
        bf/bf_ofb64.c
        bf/bf_skey.c
    )
    if(NOT (OPENSSL_ASM_ACTIVE AND OPENSSL_ARCH STREQUAL "x86"))
        list(APPEND _ossl_crypto_sources bf/bf_enc.c)
    endif()
endif()
if(OPENSSL_ENABLE_CAMELLIA)
    list(APPEND _ossl_crypto_sources
        camellia/cmll_cfb.c
        camellia/cmll_ctr.c
        camellia/cmll_ecb.c
        camellia/cmll_ofb.c
        evp/e_camellia.c
    )
endif()
if(OPENSSL_ENABLE_CAST)
    list(APPEND _ossl_crypto_sources
        cast/c_cfb64.c
        cast/c_ecb.c
        cast/c_ofb64.c
        cast/c_skey.c
    )
    if(NOT OPENSSL_X86_CAST_ASM)
        list(APPEND _ossl_crypto_sources cast/c_enc.c)
    endif()
endif()
if(OPENSSL_ENABLE_CMAC)
    list(APPEND _ossl_crypto_sources
        cmac/cmac.c
    )
endif()
if(OPENSSL_ENABLE_CMP)
    list(APPEND _ossl_crypto_sources
        cmp/cmp_asn.c
        cmp/cmp_client.c
        cmp/cmp_ctx.c
        cmp/cmp_genm.c
        cmp/cmp_hdr.c
        cmp/cmp_msg.c
        cmp/cmp_protect.c
        cmp/cmp_server.c
        cmp/cmp_status.c
        cmp/cmp_util.c
        cmp/cmp_vfy.c
    )
    if(OPENSSL_ENABLE_HTTP)
        list(APPEND _ossl_crypto_sources cmp/cmp_http.c)
    endif()
endif()
if(OPENSSL_ENABLE_CMS)
    list(APPEND _ossl_crypto_sources
        cms/cms_asn1.c
        cms/cms_att.c
        cms/cms_cd.c
        cms/cms_dd.c
        cms/cms_dh.c
        cms/cms_ec.c
        cms/cms_enc.c
        cms/cms_env.c
        cms/cms_ess.c
        cms/cms_io.c
        cms/cms_kari.c
        cms/cms_kem.c
        cms/cms_kemri.c
        cms/cms_lib.c
        cms/cms_pwri.c
        cms/cms_rsa.c
        cms/cms_sd.c
        cms/cms_smime.c
    )
endif()
if(OPENSSL_ENABLE_COMP)
    list(APPEND _ossl_crypto_sources
        comp/c_brotli.c
        comp/c_zlib.c
        comp/c_zstd.c
        comp/comp_lib.c
    )
endif()
if(OPENSSL_ENABLE_CRMF)
    list(APPEND _ossl_crypto_sources
        crmf/crmf_asn.c
        crmf/crmf_lib.c
        crmf/crmf_pbm.c
    )
endif()
if(OPENSSL_ENABLE_CT)
    list(APPEND _ossl_crypto_sources
        ct/ct_b64.c
        ct/ct_log.c
        ct/ct_oct.c
        ct/ct_policy.c
        ct/ct_prn.c
        ct/ct_sct_ctx.c
        ct/ct_sct.c
        ct/ct_vfy.c
        ct/ct_x509v3.c
    )
endif()
if(OPENSSL_ENABLE_DES)
    list(APPEND _ossl_crypto_sources
        des/cbc_cksm.c
        des/cbc_enc.c
        des/cfb_enc.c
        des/cfb64ede.c
        des/cfb64enc.c
        des/ecb_enc.c
        des/ecb3_enc.c
        des/fcrypt.c
        des/ofb_enc.c
        des/ofb64ede.c
        des/ofb64enc.c
        des/pcbc_enc.c
        des/qud_cksm.c
        des/rand_key.c
        des/set_key.c
        des/str2key.c
        des/xcbc_enc.c
    )
    if(NOT (OPENSSL_ASM_ACTIVE AND OPENSSL_ARCH STREQUAL "x86"))
        list(APPEND _ossl_crypto_sources des/des_enc.c des/fcrypt_b.c)
    endif()
endif()
if(OPENSSL_ENABLE_DH)
    list(APPEND _ossl_crypto_sources
        dh/dh_ameth.c
        dh/dh_asn1.c
        dh/dh_backend.c
        dh/dh_check.c
        dh/dh_gen.c
        dh/dh_group_params.c
        dh/dh_kdf.c
        dh/dh_key.c
        dh/dh_lib.c
        dh/dh_meth.c
        dh/dh_prn.c
        dh/dh_rfc5114.c
    )
    if(OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000)
        list(APPEND _ossl_crypto_sources dh/dh_depr.c)
    endif()
endif()
if(OPENSSL_ENABLE_DSA)
    list(APPEND _ossl_crypto_sources
        dsa/dsa_ameth.c
        dsa/dsa_asn1.c
        dsa/dsa_backend.c
        dsa/dsa_check.c
        dsa/dsa_gen.c
        dsa/dsa_key.c
        dsa/dsa_lib.c
        dsa/dsa_meth.c
        dsa/dsa_ossl.c
        dsa/dsa_prn.c
        dsa/dsa_sign.c
        dsa/dsa_vrf.c
    )
    if(OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000)
        list(APPEND _ossl_crypto_sources dsa/dsa_depr.c)
    endif()
endif()
if(OPENSSL_ENABLE_EC)
    list(APPEND _ossl_crypto_sources
        ec/ec_ameth.c
        ec/ec_asn1.c
        ec/ec_backend.c
        ec/ec_check.c
        ec/ec_curve.c
        ec/ec_cvt.c
        ec/ec_deprecated.c
        ec/ec_key.c
        ec/ec_kmeth.c
        ec/ec_lib.c
        ec/ec_mult.c
        ec/ec_oct.c
        ec/ec_print.c
        ec/ec2_oct.c
        ec/ec2_smpl.c
        ec/ecdh_kdf.c
        ec/ecdh_ossl.c
        ec/ecdsa_ossl.c
        ec/ecdsa_sign.c
        ec/ecdsa_vrf.c
        ec/eck_prn.c
        ec/ecp_mont.c
        ec/ecp_nist.c
        ec/ecp_oct.c
        ec/ecp_smpl.c
    )
endif()
if(OPENSSL_ENABLE_ECX)
    list(APPEND _ossl_crypto_sources
        ec/curve25519.c
        ec/curve448/arch_32/f_impl32.c
        ec/curve448/arch_64/f_impl64.c
        ec/curve448/curve448_tables.c
        ec/curve448/curve448.c
        ec/curve448/eddsa.c
        ec/curve448/f_generic.c
        ec/curve448/scalar.c
        ec/ecx_backend.c
        ec/ecx_key.c
        ec/ecx_meth.c
    )
endif()
if(OPENSSL_ENABLE_IDEA)
    list(APPEND _ossl_crypto_sources
        idea/i_cbc.c
        idea/i_cfb64.c
        idea/i_ecb.c
        idea/i_ofb64.c
        idea/i_skey.c
    )
endif()
if(OPENSSL_ENABLE_LMS)
    list(APPEND _ossl_crypto_sources
        lms/lm_ots_params.c
        lms/lm_ots_verify.c
        lms/lms_key.c
        lms/lms_params.c
        lms/lms_pubkey_decode.c
        lms/lms_sig_decoder.c
        lms/lms_sig.c
        lms/lms_verify.c
    )
endif()
if(OPENSSL_ENABLE_MD2)
    list(APPEND _ossl_crypto_sources
        md2/md2_dgst.c
        md2/md2_one.c
    )
endif()
if(OPENSSL_ENABLE_MD4)
    list(APPEND _ossl_crypto_sources
        md4/md4_dgst.c
        md4/md4_one.c
    )
endif()
if(OPENSSL_ENABLE_MD5)
    list(APPEND _ossl_crypto_sources
        md5/md5_dgst.c
        md5/md5_one.c
        md5/md5_sha1.c
    )
endif()
if(OPENSSL_ENABLE_MDC2)
    list(APPEND _ossl_crypto_sources
        mdc2/mdc2_one.c
        mdc2/mdc2dgst.c
    )
endif()
if(OPENSSL_ENABLE_ML_DSA)
    list(APPEND _ossl_crypto_sources
        ml_dsa/ml_dsa_encoders.c
        ml_dsa/ml_dsa_key_compress.c
        ml_dsa/ml_dsa_key.c
        ml_dsa/ml_dsa_matrix.c
        ml_dsa/ml_dsa_ntt.c
        ml_dsa/ml_dsa_params.c
        ml_dsa/ml_dsa_sample.c
        ml_dsa/ml_dsa_sign.c
    )
endif()
if(OPENSSL_ENABLE_ML_KEM)
    list(APPEND _ossl_crypto_sources
        ml_kem/ml_kem.c
    )
endif()
if(OPENSSL_ENABLE_OCSP)
    list(APPEND _ossl_crypto_sources
        ocsp/ocsp_asn.c
        ocsp/ocsp_cl.c
        ocsp/ocsp_ext.c
        ocsp/ocsp_http.c
        ocsp/ocsp_lib.c
        ocsp/ocsp_prn.c
        ocsp/ocsp_srv.c
        ocsp/ocsp_vfy.c
        ocsp/v3_ocsp.c
    )
endif()
if(OPENSSL_ENABLE_POLY1305)
    list(APPEND _ossl_crypto_sources
        poly1305/poly1305.c
    )
endif()
if(OPENSSL_ENABLE_RC2)
    list(APPEND _ossl_crypto_sources
        rc2/rc2_cbc.c
        rc2/rc2_ecb.c
        rc2/rc2_skey.c
        rc2/rc2cfb64.c
        rc2/rc2ofb64.c
    )
endif()
if(OPENSSL_ENABLE_RC5)
    list(APPEND _ossl_crypto_sources
        rc5/rc5_ecb.c
        rc5/rc5_skey.c
        rc5/rc5cfb64.c
        rc5/rc5ofb64.c
    )
    if(NOT (OPENSSL_ASM_ACTIVE AND OPENSSL_ARCH STREQUAL "x86"))
        list(APPEND _ossl_crypto_sources rc5/rc5_enc.c)
    endif()
endif()
if(OPENSSL_ENABLE_RMD160)
    list(APPEND _ossl_crypto_sources
        ripemd/rmd_dgst.c
        ripemd/rmd_one.c
    )
endif()
if(OPENSSL_ENABLE_SEED)
    list(APPEND _ossl_crypto_sources
        evp/e_seed.c
        seed/seed_cbc.c
        seed/seed_cfb.c
        seed/seed_ecb.c
        seed/seed_ofb.c
        seed/seed.c
    )
endif()
if(OPENSSL_ENABLE_SLH_DSA)
    list(APPEND _ossl_crypto_sources
        slh_dsa/slh_adrs.c
        slh_dsa/slh_dsa_hash_ctx.c
        slh_dsa/slh_dsa_key.c
        slh_dsa/slh_dsa.c
        slh_dsa/slh_fors.c
        slh_dsa/slh_hash.c
        slh_dsa/slh_hypertree.c
        slh_dsa/slh_params.c
        slh_dsa/slh_wots.c
        slh_dsa/slh_xmss.c
    )
endif()
if(OPENSSL_ENABLE_SM2)
    list(APPEND _ossl_crypto_sources
        sm2/sm2_crypt.c
        sm2/sm2_key.c
        sm2/sm2_sign.c
    )
endif()
if(OPENSSL_ENABLE_SM3)
    list(APPEND _ossl_crypto_sources
        sm3/legacy_sm3.c
        sm3/sm3.c
    )
endif()
if(OPENSSL_ENABLE_SM4)
    list(APPEND _ossl_crypto_sources
        sm4/sm4.c
    )
endif()
if(OPENSSL_ENABLE_SRP)
    list(APPEND _ossl_crypto_sources
        srp/srp_lib.c
        srp/srp_vfy.c
    )
endif()
if(OPENSSL_ENABLE_TS)
    list(APPEND _ossl_crypto_sources
        ts/ts_asn1.c
        ts/ts_conf.c
        ts/ts_lib.c
        ts/ts_req_print.c
        ts/ts_req_utils.c
        ts/ts_rsp_print.c
        ts/ts_rsp_sign.c
        ts/ts_rsp_utils.c
        ts/ts_rsp_verify.c
        ts/ts_verify_ctx.c
    )
endif()
if(OPENSSL_ENABLE_WHIRLPOOL)
    list(APPEND _ossl_crypto_sources
        whrlpool/wp_dgst.c
    )
endif()

# Feature-specific single-file additions
if(OPENSSL_ENABLE_MD2)
    list(APPEND _ossl_crypto_sources evp/legacy_md2.c)
endif()
if(OPENSSL_ENABLE_EGD)
    list(APPEND _ossl_crypto_sources rand/rand_egd.c)
endif()
if(OPENSSL_ENABLE_EC AND OPENSSL_ENABLE_EC_NISTP_64_GCC_128)
    list(APPEND _ossl_crypto_sources
        ec/ecp_nistp224.c
        ec/ecp_nistp256.c
        ec/ecp_nistp384.c
        ec/ecp_nistp521.c
        ec/ecp_nistputil.c
    )
endif()
if(OPENSSL_ENABLE_SLH_DSA_HYBRID)
    list(APPEND _ossl_crypto_sources slh_dsa/slh_dsa_hybrid.c)
endif()
if(OPENSSL_ENABLE_FIPS OR OPENSSL_ENABLE_ACVP_TESTS)
    list(APPEND _ossl_crypto_sources rsa/rsa_acvp_test_params.c)
endif()

# ============================================================================
# Assembly vs portable C fallback selection
# ============================================================================
if(OPENSSL_ASM_ACTIVE)
    list(APPEND _ossl_crypto_sources ${OPENSSL_ASM_SOURCES})
    foreach(_c IN LISTS OPENSSL_ASM_C_SOURCES)
        list(APPEND _ossl_crypto_sources "${PROJECT_SOURCE_DIR}/${_c}")
    endforeach()

    # Architectures that do NOT replace certain algorithms with asm still need C versions
    if(OPENSSL_ENABLE_CAMELLIA AND NOT (OPENSSL_ARCH STREQUAL "x86_64" OR OPENSSL_ARCH STREQUAL "x86"))
        list(APPEND _ossl_crypto_sources camellia/camellia.c camellia/cmll_cbc.c camellia/cmll_misc.c)
    endif()
    if(OPENSSL_ENABLE_RC4 AND NOT (OPENSSL_ARCH STREQUAL "x86_64" OR OPENSSL_ARCH STREQUAL "x86" OR OPENSSL_ARCH STREQUAL "s390x"))
        list(APPEND _ossl_crypto_sources rc4/rc4_enc.c rc4/rc4_skey.c)
    endif()
    if(OPENSSL_ENABLE_WHIRLPOOL AND NOT (OPENSSL_ARCH STREQUAL "x86_64" OR OPENSSL_ARCH STREQUAL "x86"))
        list(APPEND _ossl_crypto_sources whrlpool/wp_block.c)
    endif()
    if(NOT (OPENSSL_ARCH STREQUAL "x86_64" OR OPENSSL_ARCH STREQUAL "aarch64" OR OPENSSL_ARCH STREQUAL "armv4" OR OPENSSL_ARCH STREQUAL "ppc64le" OR OPENSSL_ARCH STREQUAL "s390x"))
        list(APPEND _ossl_crypto_sources sha/keccak1600.c)
    endif()
else()
    # Full portable C implementations (OpenVMS, SPARC, MIPS, AIX, or -DOPENSSL_ENABLE_ASM=OFF)
    list(APPEND _ossl_crypto_sources
        mem_clr.c
        aes/aes_core.c
        aes/aes_cbc.c
        bn/bn_asm.c
        sha/keccak1600.c
    )
    if(OPENSSL_ENABLE_CAMELLIA)
        list(APPEND _ossl_crypto_sources camellia/camellia.c camellia/cmll_cbc.c camellia/cmll_misc.c)
    endif()
    if(OPENSSL_ENABLE_CHACHA)
        list(APPEND _ossl_crypto_sources chacha/chacha_enc.c)
    endif()
    if(OPENSSL_ENABLE_RC4)
        list(APPEND _ossl_crypto_sources rc4/rc4_enc.c rc4/rc4_skey.c)
    endif()
    if(OPENSSL_ENABLE_WHIRLPOOL)
        list(APPEND _ossl_crypto_sources whrlpool/wp_block.c)
    endif()
endif()

# ============================================================================
# Compile libcrypto objects once.
# The 4 files that inspect OPENSSL_USE_APPLINK (bio_dump, bss_fd, bss_file,
# lhash) are compiled separately into crypto_shared (with OPENSSL_USE_APPLINK)
# and crypto_static (without OPENSSL_USE_APPLINK) so static Windows consumers
# never invoke OPENSSL_Uplink() or require applink.c.
# ============================================================================
set(_ossl_applink_sensitive_sources
    bio/bio_dump.c
    bio/bss_fd.c
    bio/bss_file.c
    lhash/lhash.c
)
if(NOT OPENSSL_ENABLE_UPLINK)
    list(APPEND _ossl_crypto_sources ${_ossl_applink_sensitive_sources})
endif()

if(OPENSSL_ASM_SOURCES)
    set_source_files_properties(${OPENSSL_ASM_SOURCES} PROPERTIES GENERATED TRUE)
endif()
if(OPENSSL_ASM_UPLINK_SOURCES)
    set_source_files_properties(${OPENSSL_ASM_UPLINK_SOURCES} PROPERTIES GENERATED TRUE)
endif()

add_library(crypto_objects OBJECT ${_ossl_crypto_sources})
add_dependencies(crypto_objects openssl_generated)
if(TARGET openssl_asm_generated)
    add_dependencies(crypto_objects openssl_asm_generated)
endif()
target_include_directories(crypto_objects PRIVATE
    ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    "${PROJECT_BINARY_DIR}/crypto/asn1"
    "${PROJECT_BINARY_DIR}/crypto/bn"
    "${PROJECT_BINARY_DIR}/crypto/conf"
    "${PROJECT_BINARY_DIR}/crypto/evp"
    "${PROJECT_BINARY_DIR}/crypto/objects"
    "${PROJECT_SOURCE_DIR}/crypto/ec/curve448"
    "${PROJECT_SOURCE_DIR}/crypto/ec/curve448/arch_32"
    "${PROJECT_SOURCE_DIR}/crypto/ec/curve448/arch_64"
    "${PROJECT_SOURCE_DIR}/crypto/modes"
    "${PROJECT_SOURCE_DIR}/crypto/async/arch"
)
target_compile_definitions(crypto_objects PRIVATE ${OPENSSL_LIB_DEFINES} ${OPENSSL_ASM_DEFINES})
if(OPENSSL_ENABLE_LEGACY AND NOT OPENSSL_ENABLE_MODULE)
    target_compile_definitions(crypto_objects PRIVATE STATIC_LEGACY)
endif()
target_compile_options(crypto_objects PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

# Objects embedded in every libcrypto (shared & static)
set(_ossl_crypto_embedded_objs
    $<TARGET_OBJECTS:crypto_objects>
    $<TARGET_OBJECTS:openssl_prov_default>
    $<TARGET_OBJECTS:openssl_prov_common>
)
set(_ossl_crypto_static_legacy_defs "")
if(OPENSSL_ENABLE_LEGACY AND NOT OPENSSL_ENABLE_MODULE)
    list(APPEND _ossl_crypto_embedded_objs
        $<TARGET_OBJECTS:openssl_prov_legacy_algs>
        "${PROJECT_SOURCE_DIR}/providers/legacyprov.c"
    )
    list(APPEND _ossl_crypto_static_legacy_defs STATIC_LEGACY)
endif()

# ============================================================================
# Shared libcrypto
# ============================================================================
if(BUILD_SHARED_LIBS)
    set(_crypto_shared_extra "")
    if(WIN32 OR CYGWIN)
        list(APPEND _crypto_shared_extra dllmain.c)
    endif()
    if(OPENSSL_ENABLE_UPLINK)
        list(APPEND _crypto_shared_extra
            ${_ossl_applink_sensitive_sources}
            "${PROJECT_SOURCE_DIR}/ms/uplink.c"
            ${OPENSSL_ASM_UPLINK_SOURCES}
        )
    endif()

    add_library(crypto_shared SHARED
        ${_ossl_crypto_embedded_objs}
        ${_crypto_shared_extra}
    )
    add_dependencies(crypto_shared openssl_generated)
    if(TARGET openssl_asm_generated)
        add_dependencies(crypto_shared openssl_asm_generated)
    endif()
    set_target_properties(crypto_shared PROPERTIES
        EXPORT_NAME Crypto
        PREFIX "${OPENSSL_CRYPTO_SHARED_PREFIX}"
        OUTPUT_NAME "${OPENSSL_CRYPTO_SHARED_NAME}"
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
        LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
        ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    )
    if(OPENSSL_USE_SOVERSION AND NOT ANDROID)
        set_target_properties(crypto_shared PROPERTIES
            VERSION "${OPENSSL_SHLIB_VERSION}"
            SOVERSION "${OPENSSL_SHLIB_VERSION}"
        )
    endif()
    if(DEFINED OPENSSL_CRYPTO_IMPORT_NAME)
        set_target_properties(crypto_shared PROPERTIES ARCHIVE_OUTPUT_NAME "${OPENSSL_CRYPTO_IMPORT_NAME}")
    endif()
    if(ANDROID)
        set_target_properties(crypto_shared PROPERTIES NO_SONAME ON)
    endif()
    target_include_directories(crypto_shared
        PUBLIC
            $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
            $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE
            ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    )
    target_compile_definitions(crypto_shared PRIVATE ${OPENSSL_LIB_DEFINES} ${OPENSSL_ASM_DEFINES} ${_ossl_crypto_static_legacy_defs})
    if(OPENSSL_ENABLE_UPLINK)
        target_compile_definitions(crypto_shared PRIVATE OPENSSL_USE_APPLINK)
    endif()
    target_compile_options(crypto_shared PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
    target_link_libraries(crypto_shared PRIVATE ${OPENSSL_PLATFORM_LIBS})
    target_link_options(crypto_shared PRIVATE ${OPENSSL_SHARED_LINK_OPTIONS})
    openssl_apply_symbol_exports(crypto_shared "${PROJECT_SOURCE_DIR}/util/libcrypto.num" "${OPENSSL_CRYPTO_SHARED_NAME}" FALSE)
    openssl_add_windows_rc(crypto_shared "OpenSSL cryptography library" "${OPENSSL_CRYPTO_SHARED_NAME}" "${OPENSSL_CRYPTO_SHARED_NAME}.dll" "VFT_DLL")

    if(OPENSSL_INSTALL)
        install(TARGETS crypto_shared
                EXPORT OpenSSLSharedTargets
                RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
                LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
                ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    endif()
endif()

# ============================================================================
# Static libcrypto
# ============================================================================
if(OPENSSL_NEED_STATIC_LIBS)
    set(_crypto_static_extra "")
    if(OPENSSL_ENABLE_UPLINK)
        # Compile the 4 applink-sensitive files WITHOUT OPENSSL_USE_APPLINK for static builds
        list(APPEND _crypto_static_extra ${_ossl_applink_sensitive_sources})
    endif()

    add_library(crypto_static STATIC
        ${_ossl_crypto_embedded_objs}
        ${_crypto_static_extra}
    )
    add_dependencies(crypto_static openssl_generated)
    set_target_properties(crypto_static PROPERTIES
        EXPORT_NAME Crypto
        OUTPUT_NAME "${OPENSSL_CRYPTO_STATIC_NAME}"
        ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    )
    if(MSVC)
        set_target_properties(crypto_static PROPERTIES PREFIX "")
    endif()
    target_include_directories(crypto_static
        PUBLIC
            $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
            $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE
            ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    )
    target_compile_definitions(crypto_static PRIVATE ${OPENSSL_LIB_DEFINES} ${OPENSSL_ASM_DEFINES} ${_ossl_crypto_static_legacy_defs})
    target_compile_options(crypto_static PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
    target_link_libraries(crypto_static PUBLIC ${OPENSSL_PLATFORM_LIBS})

    if(OPENSSL_INSTALL AND (OPENSSL_BUILD_STATIC OR NOT BUILD_SHARED_LIBS))
        install(TARGETS crypto_static
                EXPORT OpenSSLStaticTargets
                ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    endif()
endif()

# ============================================================================
# Windows OpenSSL::applink INTERFACE target (FindOpenSSL.html compatible)
# ============================================================================
if(OPENSSL_ENABLE_UPLINK)
    add_library(openssl_applink INTERFACE)
    set_target_properties(openssl_applink PROPERTIES EXPORT_NAME applink)
    target_sources(openssl_applink INTERFACE
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/ms/applink.c>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/openssl/applink.c>
    )
    add_library(OpenSSL::applink ALIAS openssl_applink)
    if(OPENSSL_INSTALL)
        install(TARGETS openssl_applink EXPORT OpenSSLApplinkTargets)
    endif()
endif()

# Canonical in-tree alias (FindOpenSSL / FetchContent / add_subdirectory compatible)
if(OPENSSL_USE_STATIC_LIBS AND TARGET crypto_static)
    add_library(OpenSSL::Crypto ALIAS crypto_static)
elseif(BUILD_SHARED_LIBS)
    add_library(OpenSSL::Crypto ALIAS crypto_shared)
else()
    add_library(OpenSSL::Crypto ALIAS crypto_static)
endif()
if(TARGET crypto_static)
    add_library(OpenSSL::CryptoInternal ALIAS crypto_static)
endif()

