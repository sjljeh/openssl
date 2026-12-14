/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/core_names.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "testutil.h"
#include "sntrup761_openssh_kat.h"

/* =========================================================================
 * 1. Standalone SNTRUP761 KEM tests
 * ========================================================================= */

static int test_sntrup761_standalone(void)
{
    int ret = 0;
    EVP_PKEY *pkey = NULL, *pub_only = NULL, *priv_imp = NULL;
    EVP_PKEY_CTX *kctx = NULL, *fctx = NULL;
    unsigned char pub[1158], priv[1763];
    unsigned char ct[1039], ss_enc[32], ss_dec[32], ss_bad[32];
    size_t publen = sizeof(pub), privlen = sizeof(priv);
    size_t ctlen = sizeof(ct), ss_enc_len = sizeof(ss_enc), ss_dec_len = sizeof(ss_dec);
    OSSL_PARAM params[3];

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, "SNTRUP761")))
        goto err;

    /* Export raw public & private keys */
    if (!TEST_true(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                                   pub, sizeof(pub), &publen))
        || !TEST_size_t_eq(publen, 1158)
        || !TEST_true(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                                      priv, sizeof(priv), &privlen))
        || !TEST_size_t_eq(privlen, 1763))
        goto err;

    /* Import public-only key */
    if (!TEST_ptr(fctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
        || !TEST_int_gt(EVP_PKEY_fromdata_init(fctx), 0))
        goto err;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, publen);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_gt(EVP_PKEY_fromdata(fctx, &pub_only,
                                       OSSL_KEYMGMT_SELECT_PUBLIC_KEY, params), 0))
        goto err;
    EVP_PKEY_CTX_free(fctx);
    fctx = NULL;

    /* Encapsulate with public-only key */
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, pub_only, NULL))
        || !TEST_int_gt(EVP_PKEY_encapsulate_init(kctx, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_encapsulate(kctx, ct, &ctlen, ss_enc, &ss_enc_len), 0)
        || !TEST_size_t_eq(ctlen, 1039)
        || !TEST_size_t_eq(ss_enc_len, 32))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* Import private-only key and decapsulate */
    if (!TEST_ptr(fctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
        || !TEST_int_gt(EVP_PKEY_fromdata_init(fctx), 0))
        goto err;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, privlen);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_gt(EVP_PKEY_fromdata(fctx, &priv_imp,
                                       OSSL_KEYMGMT_SELECT_PRIVATE_KEY, params), 0))
        goto err;
    EVP_PKEY_CTX_free(fctx);
    fctx = NULL;

    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv_imp, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(kctx, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_dec, &ss_dec_len, ct, ctlen), 0)
        || !TEST_size_t_eq(ss_dec_len, 32)
        || !TEST_mem_eq(ss_enc, ss_enc_len, ss_dec, ss_dec_len))
        goto err;

    /* Implicit rejection: tampering ciphertext yields deterministic different key */
    ct[0] ^= 0x01;
    ss_dec_len = sizeof(ss_bad);
    if (!TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_bad, &ss_dec_len, ct, ctlen), 0)
        || !TEST_mem_ne(ss_enc, 32, ss_bad, 32))
        goto err;
    {
        unsigned char ss_bad2[32];
        size_t ss_bad2_len = sizeof(ss_bad2);
        if (!TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_bad2, &ss_bad2_len, ct, ctlen), 0)
            || !TEST_mem_eq(ss_bad, 32, ss_bad2, 32))
            goto err;
    }

    /* Key validation (EVP_PKEY_check / public_check / param_check) */
    {
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        if (!TEST_ptr(vctx)
            || !TEST_int_eq(EVP_PKEY_check(vctx), 1)
            || !TEST_int_eq(EVP_PKEY_public_check(vctx), 1)
            || !TEST_int_eq(EVP_PKEY_param_check(vctx), 1)) {
            EVP_PKEY_CTX_free(vctx);
            goto err;
        }
        EVP_PKEY_CTX_free(vctx);
    }

    /* EVP_PKEY_dup on SNTRUP761 key */
    {
        EVP_PKEY *dup = EVP_PKEY_dup(pkey);
        if (!TEST_ptr(dup) || !TEST_int_eq(EVP_PKEY_eq(pkey, dup), 1)) {
            EVP_PKEY_free(dup);
            goto err;
        }
        EVP_PKEY_free(dup);
    }

    /*
     * Modifying rho changes implicit-rejection secret on tampered ct while
     * leaving public key identical (EVP_PKEY_eq compares public keys when both
     * keys have public material, per OpenSSL convention).
     */
    {
        unsigned char priv_rho[1763], ss_rho[32];
        size_t ss_rho_len = sizeof(ss_rho);
        EVP_PKEY *k_rho = NULL;
        EVP_PKEY_CTX *rctx = NULL, *dkctx = NULL;

        memcpy(priv_rho, priv, sizeof(priv_rho));
        priv_rho[382 + 1158] ^= 0x01; /* flip byte in rho */
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                      priv_rho, sizeof(priv_rho));
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(rctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
            || !TEST_int_gt(EVP_PKEY_fromdata_init(rctx), 0)
            || !TEST_int_gt(EVP_PKEY_fromdata(rctx, &k_rho,
                                              OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                              params), 0)
            || !TEST_int_eq(EVP_PKEY_eq(pkey, k_rho), 1)
            || !TEST_ptr(dkctx = EVP_PKEY_CTX_new_from_pkey(NULL, k_rho, NULL))
            || !TEST_int_gt(EVP_PKEY_decapsulate_init(dkctx, NULL), 0)
            || !TEST_int_gt(EVP_PKEY_decapsulate(dkctx, ss_rho, &ss_rho_len,
                                                 ct, ctlen), 0)
            || !TEST_mem_ne(ss_bad, 32, ss_rho, 32)) {
            EVP_PKEY_CTX_free(dkctx);
            EVP_PKEY_CTX_free(rctx);
            EVP_PKEY_free(k_rho);
            goto err;
        }
        EVP_PKEY_CTX_free(dkctx);
        EVP_PKEY_CTX_free(rctx);
        EVP_PKEY_free(k_rho);
    }

    /* Wrong ciphertext length MUST fail */
    ss_dec_len = sizeof(ss_bad);
    if (!TEST_int_le(EVP_PKEY_decapsulate(kctx, ss_bad, &ss_dec_len, ct, ctlen - 1), 0))
        goto err;
    ERR_clear_error();

    /* Non-canonical dibit 0b11 in f MUST fail import */
    {
        unsigned char priv_bad[1763];
        EVP_PKEY *bad_key = NULL;

        memcpy(priv_bad, priv, sizeof(priv_bad));
        priv_bad[0] |= 0x03; /* invalid dibit 0b11 */
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                      priv_bad, sizeof(priv_bad));
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(fctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
            || !TEST_int_gt(EVP_PKEY_fromdata_init(fctx), 0)
            || !TEST_int_le(EVP_PKEY_fromdata(fctx, &bad_key,
                                              OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                              params), 0)) {
            EVP_PKEY_free(bad_key);
            goto err;
        }
        ERR_clear_error();
        EVP_PKEY_CTX_free(fctx);
        fctx = NULL;
    }

    /* Pairwise check catches corrupted pk even with valid H(4||pk) cache */
    {
        unsigned char priv_badpk[1763], h_in[1 + 1158], h_out[64];
        size_t mdlen = 0;
        EVP_PKEY *badpk_key = NULL;
        EVP_PKEY_CTX *vctx = NULL;

        memcpy(priv_badpk, priv, sizeof(priv_badpk));
        priv_badpk[382] ^= 0x01; /* corrupt embedded pk */
        h_in[0] = 4;
        memcpy(h_in + 1, priv_badpk + 382, 1158);
        if (!TEST_true(EVP_Q_digest(NULL, "SHA512", NULL, h_in, sizeof(h_in),
                                    h_out, &mdlen)))
            goto err;
        memcpy(priv_badpk + 382 + 1158 + 191, h_out, 32);
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                      priv_badpk,
                                                      sizeof(priv_badpk));
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(fctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
            || !TEST_int_gt(EVP_PKEY_fromdata_init(fctx), 0)
            || !TEST_int_gt(EVP_PKEY_fromdata(fctx, &badpk_key,
                                              OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                              params), 0)
            || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(NULL, badpk_key, NULL))
            || !TEST_int_ne(EVP_PKEY_check(vctx), 1)) {
            EVP_PKEY_CTX_free(vctx);
            EVP_PKEY_free(badpk_key);
            goto err;
        }
        ERR_clear_error();
        EVP_PKEY_CTX_free(vctx);
        EVP_PKEY_free(badpk_key);
        EVP_PKEY_CTX_free(fctx);
        fctx = NULL;
    }

    /* Corrupted internal cache H(4 || pk) in secret key MUST fail import */
    priv[1762] ^= 0x80;
    if (!TEST_ptr(fctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
        || !TEST_int_gt(EVP_PKEY_fromdata_init(fctx), 0))
        goto err;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, privlen);
    params[1] = OSSL_PARAM_construct_end();
    {
        EVP_PKEY *bad_key = NULL;
        if (!TEST_int_le(EVP_PKEY_fromdata(fctx, &bad_key,
                                           OSSL_KEYMGMT_SELECT_PRIVATE_KEY, params), 0)) {
            EVP_PKEY_free(bad_key);
            goto err;
        }
        ERR_clear_error();
    }

    ret = 1;
err:
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_CTX_free(fctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pub_only);
    EVP_PKEY_free(priv_imp);
    return ret;
}

static int test_sntrup761_openssh_kat(void)
{
    int ret = 0;
    EVP_PKEY *sk = NULL;
    EVP_PKEY_CTX *fctx = NULL, *kctx = NULL, *kctx_dup = NULL, *vctx = NULL;
    OSSL_PARAM params[2];
    unsigned char pub[1158], ct_bad[1039], ss[32], ss_rej[32];
    size_t publen = sizeof(pub), sslen = sizeof(ss);

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PRIV_KEY, (void *)openssh_sntrup761_sk,
        sizeof(openssh_sntrup761_sk));
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(fctx = EVP_PKEY_CTX_new_from_name(NULL, "SNTRUP761", NULL))
        || !TEST_int_gt(EVP_PKEY_fromdata_init(fctx), 0)
        || !TEST_int_gt(EVP_PKEY_fromdata(fctx, &sk,
                                          OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                          params), 0))
        goto err;

    /* Full pairwise algebraic check on OpenSSH-generated key */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL))
        || !TEST_int_eq(EVP_PKEY_check(vctx), 1))
        goto err;

    if (!TEST_true(EVP_PKEY_get_octet_string_param(sk, OSSL_PKEY_PARAM_PUB_KEY,
                                                   pub, sizeof(pub), &publen))
        || !TEST_mem_eq(pub, publen, openssh_sntrup761_pk,
                        sizeof(openssh_sntrup761_pk)))
        goto err;

    /* Cross-impl decapsulation matches OpenSSH byte-for-byte */
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(kctx, NULL), 0)
        || !TEST_ptr(kctx_dup = EVP_PKEY_CTX_dup(kctx))
        || !TEST_int_gt(EVP_PKEY_decapsulate(kctx_dup, ss, &sslen,
                                             openssh_sntrup761_ct,
                                             sizeof(openssh_sntrup761_ct)), 0)
        || !TEST_mem_eq(ss, sslen, openssh_sntrup761_ss,
                        sizeof(openssh_sntrup761_ss)))
        goto err;

    /* Cross-impl implicit rejection matches OpenSSH byte-for-byte */
    memcpy(ct_bad, openssh_sntrup761_ct, sizeof(ct_bad));
    ct_bad[0] ^= 0x80;
    sslen = sizeof(ss_rej);
    if (!TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_rej, &sslen,
                                          ct_bad, sizeof(ct_bad)), 0)
        || !TEST_mem_eq(ss_rej, sslen, openssh_sntrup761_ss_rej,
                        sizeof(openssh_sntrup761_ss_rej)))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_CTX_free(kctx_dup);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_CTX_free(fctx);
    EVP_PKEY_free(sk);
    return ret;
}

/* =========================================================================
 * 2. Hybrid X25519SNTRUP761 KEM tests (TLS mode + RFC 9941 SSH mode)
 * ========================================================================= */

static int test_x25519sntrup761_kem(void)
{
    int ret = 0;
    EVP_PKEY *pkey = NULL, *peer = NULL;
    EVP_PKEY_CTX *kctx = NULL;
    unsigned char pub[1190], ct[1071];
    unsigned char ss_enc[64], ss_dec[64], ss_bad[64];
    unsigned char ss_ssh_enc[64], ss_ssh_dec[64];
    size_t publen = sizeof(pub), ctlen = sizeof(ct);
    size_t ss_enc_len = sizeof(ss_enc), ss_dec_len = sizeof(ss_dec);
    OSSL_PARAM ssh_params[2];

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, "X25519SNTRUP761")))
        goto err;

    /* Test TLS-style encoded public key get/set */
    if (!TEST_true(EVP_PKEY_get_octet_string_param(
            pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub, sizeof(pub), &publen))
        || !TEST_size_t_eq(publen, 1190))
        goto err;

    if (!TEST_ptr(peer = EVP_PKEY_new())
        || !TEST_int_gt(EVP_PKEY_copy_parameters(peer, pkey), 0)
        || !TEST_int_gt(EVP_PKEY_set1_encoded_public_key(peer, pub, publen), 0))
        goto err;

    /* Default TLS mode: raw 64-byte concatenation sntrup761_ss || x25519_ss */
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL))
        || !TEST_int_gt(EVP_PKEY_encapsulate_init(kctx, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_encapsulate(kctx, ct, &ctlen, ss_enc, &ss_enc_len), 0)
        || !TEST_size_t_eq(ctlen, 1071)
        || !TEST_size_t_eq(ss_enc_len, 64))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(kctx, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_dec, &ss_dec_len, ct, ctlen), 0)
        || !TEST_size_t_eq(ss_dec_len, 64)
        || !TEST_mem_eq(ss_enc, 64, ss_dec, 64))
        goto err;

    /* Tampering sntrup761 part changes first 32 bytes via implicit rejection */
    ct[10] ^= 0x40;
    ss_dec_len = sizeof(ss_bad);
    if (!TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_bad, &ss_dec_len, ct, ctlen), 0)
        || !TEST_mem_ne(ss_enc, 32, ss_bad, 32)
        || !TEST_mem_eq(ss_enc + 32, 32, ss_bad + 32, 32))
        goto err;
    ct[10] ^= 0x40;

    /* All-zero and order-1 X25519 low-order peer shares MUST fail decap (RFC 7748) */
    memset(ct + 1039, 0, 32);
    ss_dec_len = sizeof(ss_bad);
    if (!TEST_int_le(EVP_PKEY_decapsulate(kctx, ss_bad, &ss_dec_len, ct, ctlen), 0))
        goto err;
    ERR_clear_error();
    ct[1039] = 0x01; /* u = 1 is order-4 low-order point */
    ss_dec_len = sizeof(ss_bad);
    if (!TEST_int_le(EVP_PKEY_decapsulate(kctx, ss_bad, &ss_dec_len, ct, ctlen), 0))
        goto err;
    ERR_clear_error();
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* Low-order X25519 peer public key MUST fail encap too (RFC 7748) */
    {
        unsigned char bad_pub[1190];
        EVP_PKEY *bad_peer = NULL;
        EVP_PKEY_CTX *ekctx = NULL;
        unsigned char bad_ct[1071], bad_ss[64];
        size_t bad_ctlen = sizeof(bad_ct), bad_sslen = sizeof(bad_ss);

        memcpy(bad_pub, pub, sizeof(bad_pub));
        memset(bad_pub + 1158, 0, 32);
        if (!TEST_ptr(bad_peer = EVP_PKEY_new())
            || !TEST_int_gt(EVP_PKEY_copy_parameters(bad_peer, pkey), 0)
            || !TEST_int_gt(EVP_PKEY_set1_encoded_public_key(bad_peer, bad_pub,
                                                             sizeof(bad_pub)), 0)
            || !TEST_ptr(ekctx = EVP_PKEY_CTX_new_from_pkey(NULL, bad_peer, NULL))
            || !TEST_int_gt(EVP_PKEY_encapsulate_init(ekctx, NULL), 0)
            || !TEST_int_le(EVP_PKEY_encapsulate(ekctx, bad_ct, &bad_ctlen,
                                                 bad_ss, &bad_sslen), 0)) {
            EVP_PKEY_CTX_free(ekctx);
            EVP_PKEY_free(bad_peer);
            goto err;
        }
        ERR_clear_error();
        EVP_PKEY_CTX_free(ekctx);
        EVP_PKEY_free(bad_peer);
    }

    /* Key validation + EVP_PKEY_dup on X25519SNTRUP761 */
    {
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        EVP_PKEY *dup = EVP_PKEY_dup(pkey);
        if (!TEST_ptr(vctx) || !TEST_ptr(dup)
            || !TEST_int_eq(EVP_PKEY_check(vctx), 1)
            || !TEST_int_eq(EVP_PKEY_eq(pkey, dup), 1)) {
            EVP_PKEY_CTX_free(vctx);
            EVP_PKEY_free(dup);
            goto err;
        }
        EVP_PKEY_CTX_free(vctx);
        EVP_PKEY_free(dup);
    }

    /* Invalid OSSL_KEM_PARAM_OPERATION MUST fail */
    {
        OSSL_PARAM bad_op[2];
        bad_op[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION,
                                                     "BOGUS-MODE", 0);
        bad_op[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL))
            || !TEST_int_le(EVP_PKEY_encapsulate_init(kctx, bad_op), 0))
            goto err;
        ERR_clear_error();
        EVP_PKEY_CTX_free(kctx);
        kctx = NULL;
    }

    /* RFC 9941 mode: SHA-512(sntrup761_ss || x25519_ss) */
    ssh_params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION,
                                                     "RFC9941", 0);
    ssh_params[1] = OSSL_PARAM_construct_end();
    ctlen = sizeof(ct);
    ss_enc_len = sizeof(ss_ssh_enc);
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL))
        || !TEST_int_gt(EVP_PKEY_encapsulate_init(kctx, ssh_params), 0)
        || !TEST_int_gt(EVP_PKEY_encapsulate(kctx, ct, &ctlen,
                                             ss_ssh_enc, &ss_enc_len), 0)
        || !TEST_size_t_eq(ss_enc_len, 64))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    ss_dec_len = sizeof(ss_ssh_dec);
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(kctx, ssh_params), 0)
        || !TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_ssh_dec, &ss_dec_len,
                                             ct, ctlen), 0)
        || !TEST_size_t_eq(ss_dec_len, 64)
        || !TEST_mem_eq(ss_ssh_enc, 64, ss_ssh_dec, 64))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* Verify RFC 9941 output == SHA-512(TLS mode output) on exact same ciphertext */
    {
        unsigned char ss_raw[64], ss_hashed[64];
        size_t ss_raw_len = sizeof(ss_raw), mdlen = 0;

        if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL))
            || !TEST_int_gt(EVP_PKEY_decapsulate_init(kctx, NULL), 0)
            || !TEST_int_gt(EVP_PKEY_decapsulate(kctx, ss_raw, &ss_raw_len,
                                                 ct, ctlen), 0)
            || !TEST_true(EVP_Q_digest(NULL, "SHA512", NULL, ss_raw, ss_raw_len,
                                       ss_hashed, &mdlen))
            || !TEST_mem_eq(ss_hashed, mdlen, ss_ssh_dec, 64))
            goto err;
        EVP_PKEY_CTX_free(kctx);
        kctx = NULL;
    }

    /* Verify RFC 9941 Appendix A SHA-512 combiner test vector */
    {
        static const unsigned char rfc9941_concat[64] = {
            0x2c, 0x0c, 0x5a, 0x36, 0xe6, 0x77, 0x70, 0xb4,
            0xd8, 0xab, 0x38, 0x9a, 0x92, 0x96, 0x3a, 0xcd,
            0x10, 0x82, 0x38, 0x36, 0x40, 0xbe, 0x2d, 0x66,
            0x08, 0x02, 0xb8, 0x17, 0xcf, 0xeb, 0xb9, 0xbe,
            0x9b, 0x73, 0x7d, 0x41, 0xd6, 0xcf, 0xbb, 0x12,
            0x56, 0xc5, 0x8c, 0xad, 0x0a, 0x6a, 0xe2, 0xc9,
            0xbf, 0x84, 0xa9, 0x0a, 0x72, 0x91, 0xeb, 0x52,
            0xe4, 0xc1, 0x81, 0xc8, 0xd2, 0x44, 0x7b, 0x56
        };
        static const unsigned char rfc9941_expected[64] = {
            0x42, 0x54, 0x58, 0x44, 0x6f, 0x22, 0x75, 0x63,
            0x04, 0xde, 0xd7, 0x5a, 0x1f, 0x23, 0xfe, 0xf9,
            0xb1, 0x8b, 0x36, 0xeb, 0xe0, 0xe6, 0xe2, 0x60,
            0xc3, 0x00, 0x12, 0x63, 0xb0, 0x18, 0x3f, 0x42,
            0x49, 0x07, 0xe6, 0xd8, 0x22, 0xb3, 0xb7, 0x6c,
            0x6c, 0x38, 0x37, 0xb5, 0xb4, 0x1f, 0xb0, 0xd0,
            0x76, 0x35, 0xc7, 0x57, 0xe6, 0x5e, 0xfb, 0xef,
            0xcb, 0x5b, 0xc3, 0x8a, 0x1a, 0x15, 0xa9, 0x6d
        };
        unsigned char digest[64];
        size_t mdlen = 0;
        if (!TEST_true(EVP_Q_digest(NULL, "SHA512", NULL, rfc9941_concat,
                                    sizeof(rfc9941_concat), digest, &mdlen))
            || !TEST_mem_eq(digest, mdlen, rfc9941_expected, 64))
            goto err;
    }

    ret = 1;
err:
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    return ret;
}

/* =========================================================================
 * 3. Composite Hybrid SLH-DSA Sign/Verify, Codecs, X.509, and CMS tests
 * ========================================================================= */

static const struct {
    const char *alg;
    const char *tls_sigalg;
    size_t slh_sig_len;
    int is_ed25519;
} hybrid_slh_algs[] = {
    { "SLH-DSA-SHA2-128s-Ed25519", "slhdsa_sha2_128s_ed25519", 7856, 1 },
    { "SLH-DSA-SHA2-128f-Ed25519", "slhdsa_sha2_128f_ed25519", 17088, 1 },
    { "SLH-DSA-SHA2-128s-ECDSA-P256", "slhdsa_sha2_128s_ecdsa_p256", 7856, 0 },
    { "SLH-DSA-SHA2-128f-ECDSA-P256", "slhdsa_sha2_128f_ecdsa_p256", 17088, 0 },
    { "SLH-DSA-SHAKE-128s-Ed25519", "slhdsa_shake_128s_ed25519", 7856, 1 },
    { "SLH-DSA-SHA2-192s-ECDSA-P384", "slhdsa_sha2_192s_ecdsa_p384", 16224, 0 }
};

static X509 *make_cert(EVP_PKEY *subject_key, EVP_PKEY *issuer_key,
                       const char *cn, int is_ca, X509 *issuer_cert)
{
    X509 *cert = NULL;
    X509_NAME *name = NULL;

    cert = X509_new();
    if (cert == NULL)
        return NULL;
    if (!X509_set_version(cert, X509_VERSION_3)
        || !ASN1_INTEGER_set(X509_get_serialNumber(cert), is_ca ? 1 : 2)
        || X509_gmtime_adj(X509_getm_notBefore(cert), -60) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(cert), 3600) == NULL
        || !X509_set_pubkey(cert, subject_key))
        goto err;

    name = X509_get_subject_name(cert);
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    (const unsigned char *)cn, -1, -1, 0))
        goto err;

    if (!X509_set_issuer_name(cert,
                              issuer_cert != NULL
                                  ? X509_get_subject_name(issuer_cert)
                                  : name))
        goto err;

    if (is_ca) {
        X509V3_CTX v3ctx;
        X509_EXTENSION *ext;

        X509V3_set_ctx_nodb(&v3ctx);
        X509V3_set_ctx(&v3ctx, cert, cert, NULL, NULL, 0);
        ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints,
                                  "critical,CA:TRUE");
        if (ext == NULL || !X509_add_ext(cert, ext, -1)) {
            X509_EXTENSION_free(ext);
            goto err;
        }
        X509_EXTENSION_free(ext);
    }

    if (X509_sign(cert, issuer_key, NULL) <= 0)
        goto err;
    return cert;
err:
    X509_free(cert);
    return NULL;
}

static int test_slh_dsa_hybrid_alg(int idx)
{
    const char *alg = hybrid_slh_algs[idx].alg;
    size_t slh_sig_len = hybrid_slh_algs[idx].slh_sig_len;
    int ret = 0;
    EVP_PKEY *pkey = NULL, *pem_priv = NULL, *pem_pub = NULL;
    EVP_MD_CTX *mctx = NULL;
    BIO *bio = NULL, *text_bio = NULL;
    X509 *cert = NULL, *cert_rt = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned char *sig = NULL, *sig_extra = NULL;
    size_t siglen = 0;
    static const unsigned char msg[] = "Hybrid SLH-DSA + Classical test message";
    static const unsigned char ctx_str[] = "app-context-v1";
    static const unsigned char wrong_ctx[] = "app-context-v2";
    OSSL_PARAM sig_params[2];

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg)))
        goto err;

    /* 1. PEM PKCS#8 PrivateKeyInfo + SPKI + Text round-trip */
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL))
        || !TEST_ptr(pem_priv = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL))
        || !TEST_int_eq(EVP_PKEY_eq(pkey, pem_priv), 1))
        goto err;
    BIO_free(bio);
    bio = NULL;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PUBKEY(bio, pkey))
        || !TEST_ptr(pem_pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL))
        || !TEST_int_eq(EVP_PKEY_eq(pkey, pem_pub), 1))
        goto err;
    BIO_free(bio);
    bio = NULL;

    if (!TEST_ptr(text_bio = BIO_new(BIO_s_mem()))
        || !TEST_int_gt(EVP_PKEY_print_public(text_bio, pem_pub, 0, NULL), 0))
        goto err;
    BIO_free(text_bio);
    text_bio = NULL;

    /* 2. Sign & Verify with context string */
    sig_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str, sizeof(ctx_str) - 1);
    sig_params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(mctx = EVP_MD_CTX_new())
        || !TEST_int_gt(EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL,
                                              pem_priv, sig_params), 0)
        || !TEST_int_gt(EVP_DigestSign(mctx, NULL, &siglen, msg, sizeof(msg) - 1), 0)
        || !TEST_ptr(sig = OPENSSL_malloc(siglen))
        || !TEST_int_gt(EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg) - 1), 0))
        goto err;
    EVP_MD_CTX_free(mctx);
    mctx = NULL;

    /* Valid verify */
    if (!TEST_ptr(mctx = EVP_MD_CTX_new())
        || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL,
                                                pem_pub, sig_params), 0)
        || !TEST_int_eq(EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg) - 1), 1))
        goto err;

    /* Negative: bit-flip in SLH-DSA signature part MUST fail */
    sig[0] ^= 0x01;
    if (!TEST_int_ne(EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg) - 1), 1))
        goto err;
    sig[0] ^= 0x01;
    ERR_clear_error();

    /* Negative: bit-flip in classical signature part MUST fail */
    sig[siglen - 1] ^= 0x01;
    if (!TEST_int_ne(EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg) - 1), 1))
        goto err;
    sig[siglen - 1] ^= 0x01;
    ERR_clear_error();

    /* Negative: trailing garbage byte MUST fail (tests both Ed25519 exact len & ECDSA DER) */
    if (!TEST_ptr(sig_extra = OPENSSL_malloc(siglen + 1)))
        goto err;
    memcpy(sig_extra, sig, siglen);
    sig_extra[siglen] = 0x00;
    if (!TEST_int_ne(EVP_DigestVerify(mctx, sig_extra, siglen + 1,
                                      msg, sizeof(msg) - 1), 1))
        goto err;
    ERR_clear_error();

    /* Negative: wrong context string MUST fail */
    EVP_MD_CTX_free(mctx);
    mctx = NULL;
    sig_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)wrong_ctx, sizeof(wrong_ctx) - 1);
    if (!TEST_ptr(mctx = EVP_MD_CTX_new())
        || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL,
                                                pem_pub, sig_params), 0)
        || !TEST_int_ne(EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg) - 1), 1))
        goto err;
    ERR_clear_error();
    EVP_MD_CTX_free(mctx);
    mctx = NULL;

    /* Sanity check signature length matches slh_sig_len + trad_sig */
    if (!TEST_size_t_gt(siglen, slh_sig_len))
        goto err;

    /* 3. X.509 self-signed certificate round-trip & verify */
    if (!TEST_ptr(cert = make_cert(pkey, pkey, alg, 1, NULL)))
        goto err;
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_X509(bio, cert))
        || !TEST_ptr(cert_rt = PEM_read_bio_X509(bio, NULL, NULL, NULL))
        || !TEST_int_eq(X509_verify(cert_rt, pem_pub), 1))
        goto err;
    BIO_free(bio);
    bio = NULL;

    /* 4. CMS SignedData sign + verify (for fast variants to keep test fast) */
    if (idx == 1 || idx == 3) {
        BIO *in = BIO_new_mem_buf(msg, (int)(sizeof(msg) - 1));
        BIO *out = BIO_new(BIO_s_mem());
        X509_STORE *store = X509_STORE_new();

        if (!TEST_ptr(in) || !TEST_ptr(out) || !TEST_ptr(store)
            || !TEST_true(X509_STORE_add_cert(store, cert_rt))
            || !TEST_ptr(cms = CMS_sign(cert_rt, pkey, NULL, in, CMS_BINARY))
            || !TEST_int_eq(CMS_verify(cms, NULL, store, NULL, out, CMS_BINARY), 1)) {
            BIO_free(in);
            BIO_free(out);
            X509_STORE_free(store);
            goto err;
        }
        BIO_free(in);
        BIO_free(out);
        X509_STORE_free(store);
        CMS_ContentInfo_free(cms);
        cms = NULL;
    }

    ret = 1;
err:
    CMS_ContentInfo_free(cms);
    X509_free(cert);
    X509_free(cert_rt);
    OPENSSL_free(sig);
    OPENSSL_free(sig_extra);
    EVP_MD_CTX_free(mctx);
    BIO_free(bio);
    BIO_free(text_bio);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pem_priv);
    EVP_PKEY_free(pem_pub);
    return ret;
}

/* =========================================================================
 * 4. Full TLS 1.3 End-to-End Handshake:
 *    X25519SNTRUP761 Key Exchange + Hybrid SLH-DSA X.509 Cert & CertVerify
 * ========================================================================= */

static int run_tls13_handshake_test(const char *alg, const char *tls_sigalg)
{
    int ret = 0;
    EVP_PKEY *ca_key = NULL, *srv_key = NULL;
    X509 *ca_cert = NULL, *srv_cert = NULL;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    BIO *sbio = NULL, *cbio = NULL;
    X509_STORE *store = NULL;
    int sret = 0, cret = 0, loops = 0;
    const char *req = "Hello Post-Quantum World (SLH-DSA + sntrup761)!";
    char buf[128];
    int n;

    if (!TEST_ptr(ca_key = EVP_PKEY_Q_keygen(NULL, NULL, alg))
        || !TEST_ptr(srv_key = EVP_PKEY_Q_keygen(NULL, NULL, alg))
        || !TEST_ptr(ca_cert = make_cert(ca_key, ca_key, "Hybrid-CA", 1, NULL))
        || !TEST_ptr(srv_cert = make_cert(srv_key, ca_key, "localhost", 0, ca_cert)))
        goto err;

    if (!TEST_ptr(sctx = SSL_CTX_new(TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set1_groups_list(sctx, "X25519SNTRUP761"))
        || !TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519SNTRUP761"))
        || !TEST_true(SSL_CTX_set1_sigalgs_list(sctx, tls_sigalg))
        || !TEST_true(SSL_CTX_set1_sigalgs_list(cctx, tls_sigalg))
        || !TEST_true(SSL_CTX_use_certificate(sctx, srv_cert))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, srv_key))
        || !TEST_true(SSL_CTX_check_private_key(sctx)))
        goto err;

    store = SSL_CTX_get_cert_store(cctx);
    if (!TEST_ptr(store)
        || !TEST_true(X509_STORE_add_cert(store, ca_cert)))
        goto err;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_ptr(server = SSL_new(sctx))
        || !TEST_ptr(client = SSL_new(cctx))
        || !TEST_true(BIO_new_bio_pair(&sbio, 0, &cbio, 0)))
        goto err;
    SSL_set_bio(server, sbio, sbio);
    SSL_set_bio(client, cbio, cbio);
    sbio = cbio = NULL; /* owned by SSL objects */

    while ((sret <= 0 || cret <= 0) && loops++ < 50) {
        if (cret <= 0) {
            cret = SSL_connect(client);
            if (cret <= 0) {
                int e = SSL_get_error(client, cret);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    TEST_error("SSL_connect failed with error %d", e);
                    goto err;
                }
            }
        }
        if (sret <= 0) {
            sret = SSL_accept(server);
            if (sret <= 0) {
                int e = SSL_get_error(server, sret);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    TEST_error("SSL_accept failed with error %d", e);
                    goto err;
                }
            }
        }
    }

    if (!TEST_int_eq(cret, 1) || !TEST_int_eq(sret, 1))
        goto err;

    /* Verify negotiated group is X25519SNTRUP761 */
    if (!TEST_str_eq(SSL_get0_group_name(client), "X25519SNTRUP761")
        || !TEST_str_eq(SSL_get0_group_name(server), "X25519SNTRUP761"))
        goto err;

    /* Verify peer signature scheme matches our composite SLH-DSA */
    {
        const char *peer_sig = NULL;
        if (!TEST_true(SSL_get0_peer_signature_name(client, &peer_sig))
            || !TEST_str_eq(peer_sig, tls_sigalg))
            goto err;
    }

    /* Exchange application data */
    memset(buf, 0, sizeof(buf));
    if (!TEST_int_eq(SSL_write(client, req, (int)strlen(req)), (int)strlen(req))
        || !TEST_int_eq(n = SSL_read(server, buf, sizeof(buf) - 1), (int)strlen(req))
        || !TEST_str_eq(buf, req))
        goto err;

    ret = 1;
err:
    BIO_free(sbio);
    BIO_free(cbio);
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    X509_free(srv_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);
    return ret;
}

static int test_tls13_x25519sntrup761_ed25519(void)
{
    return run_tls13_handshake_test("SLH-DSA-SHA2-128f-Ed25519",
                                    "slhdsa_sha2_128f_ed25519");
}

static int test_tls13_x25519sntrup761_ecdsa_p256(void)
{
    return run_tls13_handshake_test("SLH-DSA-SHA2-128f-ECDSA-P256",
                                    "slhdsa_sha2_128f_ecdsa_p256");
}

static int test_tls13_x25519sntrup761_ecdsa_p384(void)
{
    return run_tls13_handshake_test("SLH-DSA-SHA2-192s-ECDSA-P384",
                                    "slhdsa_sha2_192s_ecdsa_p384");
}

/* =========================================================================
 * 5. Composite SLH-DSA Security Properties, RFC 10073 M', Determinism,
 *    and Malformed ASN.1 / ECDSA / TLS Negative Tests
 * ========================================================================= */

static int test_slh_dsa_hybrid_security_properties(void)
{
    int ret = 0;
    EVP_PKEY *ed_hyb = NULL, *ec_hyb = NULL, *ed_pub = NULL, *ec_pub = NULL;
    EVP_PKEY *slh_only = NULL, *trad_only = NULL;
    EVP_MD_CTX *mctx = NULL, *mctx2 = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    BIO *bio = NULL;
    unsigned char pub[128], priv[256];
    size_t publen = sizeof(pub), privlen = sizeof(priv);
    unsigned char *sig1 = NULL, *sig2 = NULL;
    size_t sig1_len = 0, sig2_len = 0;
    static const unsigned char msg[] = "RFC 10073 Non-Separability & Determinism";
    static const unsigned char ctx_str[] = "ctx-test";
    unsigned char ctx255[255], ctx256[256];
    OSSL_PARAM params[3];
    int det = 1;

    memset(ctx255, 0x42, sizeof(ctx255));
    memset(ctx256, 0x43, sizeof(ctx256));

    if (!TEST_ptr(ed_hyb = EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-128f-Ed25519"))
        || !TEST_ptr(ec_hyb = EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-128f-ECDSA-P256")))
        goto err;

    /* 1. EVP_PKEY_check / public_check / param_check */
    if (!TEST_ptr(pctx = EVP_PKEY_CTX_new_from_pkey(NULL, ec_hyb, NULL))
        || !TEST_int_eq(EVP_PKEY_check(pctx), 1)
        || !TEST_int_eq(EVP_PKEY_public_check(pctx), 1)
        || !TEST_int_eq(EVP_PKEY_param_check(pctx), 1))
        goto err;
    EVP_PKEY_CTX_free(pctx);
    pctx = NULL;

    /* 2. EncryptedPrivateKeyInfo PEM round-trip */
    {
        EVP_PKEY *epki_rt = NULL;
        if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
            || !TEST_true(PEM_write_bio_PKCS8PrivateKey(bio, ec_hyb,
                                                        EVP_aes_256_cbc(),
                                                        "testpass", 8,
                                                        NULL, NULL))
            || !TEST_ptr(epki_rt = PEM_read_bio_PrivateKey(bio, NULL, NULL,
                                                           (void *)"testpass"))
            || !TEST_int_eq(EVP_PKEY_eq(ec_hyb, epki_rt), 1)) {
            EVP_PKEY_free(epki_rt);
            goto err;
        }
        EVP_PKEY_free(epki_rt);
        BIO_free(bio);
        bio = NULL;
    }

    /* Extract public-only keys */
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PUBKEY(bio, ed_hyb))
        || !TEST_ptr(ed_pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL)))
        goto err;
    BIO_free(bio);
    bio = NULL;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PUBKEY(bio, ec_hyb))
        || !TEST_ptr(ec_pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL)))
        goto err;
    BIO_free(bio);
    bio = NULL;

    /* 3. Negative: signing with public-only key MUST fail at init */
    if (!TEST_ptr(mctx = EVP_MD_CTX_new())
        || !TEST_int_le(EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL,
                                              ed_pub, NULL), 0))
        goto err;
    ERR_clear_error();
    EVP_MD_CTX_reset(mctx);

    /* 4. Negative: explicit digest MUST fail */
    if (!TEST_int_le(EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, NULL,
                                           ed_hyb, NULL), 0))
        goto err;
    ERR_clear_error();
    EVP_MD_CTX_reset(mctx);

    /* 5. Context boundaries: 256-byte context MUST fail; 255-byte + empty msg MUST pass */
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx256, sizeof(ctx256));
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_le(EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL,
                                           ed_hyb, params), 0))
        goto err;
    ERR_clear_error();
    EVP_MD_CTX_reset(mctx);

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx255, sizeof(ctx255));
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_gt(EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL,
                                           ed_hyb, params), 0)
        || !TEST_int_gt(EVP_DigestSign(mctx, NULL, &sig1_len, NULL, 0), 0)
        || !TEST_ptr(sig1 = OPENSSL_malloc(sig1_len))
        || !TEST_int_gt(EVP_DigestSign(mctx, sig1, &sig1_len, NULL, 0), 0))
        goto err;
    EVP_MD_CTX_free(mctx);
    mctx = NULL;

    if (!TEST_ptr(mctx = EVP_MD_CTX_new())
        || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL, NULL, NULL,
                                                ed_pub, params), 0)
        || !TEST_ptr(mctx2 = EVP_MD_CTX_new())
        || !TEST_true(EVP_MD_CTX_copy_ex(mctx2, mctx))
        || !TEST_int_eq(EVP_DigestVerify(mctx2, sig1, sig1_len, NULL, 0), 1))
        goto err;
    OPENSSL_free(sig1);
    sig1 = NULL;
    EVP_MD_CTX_free(mctx2);
    mctx2 = NULL;
    EVP_MD_CTX_free(mctx);
    mctx = NULL;

    /* 6. Deterministic signing produces identical signatures for BOTH Ed25519 & ECDSA */
    {
        EVP_PKEY *pair[2];
        int k;

        pair[0] = ed_hyb;
        pair[1] = ec_hyb;
        for (k = 0; k < 2; ++k) {
            params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,
                                                 &det);
            params[1] = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx_str,
                sizeof(ctx_str) - 1);
            params[2] = OSSL_PARAM_construct_end();

            if (!TEST_ptr(mctx = EVP_MD_CTX_new())
                || !TEST_int_gt(EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL,
                                                      pair[k], params), 0)
                || !TEST_int_gt(EVP_DigestSign(mctx, NULL, &sig1_len, msg,
                                               sizeof(msg) - 1), 0)
                || !TEST_ptr(sig1 = OPENSSL_malloc(sig1_len))
                || !TEST_int_gt(EVP_DigestSign(mctx, sig1, &sig1_len, msg,
                                               sizeof(msg) - 1), 0))
                goto err;
            EVP_MD_CTX_free(mctx);
            mctx = NULL;

            if (!TEST_ptr(mctx = EVP_MD_CTX_new())
                || !TEST_int_gt(EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL,
                                                      pair[k], params), 0)
                || !TEST_int_gt(EVP_DigestSign(mctx, NULL, &sig2_len, msg,
                                               sizeof(msg) - 1), 0)
                || !TEST_ptr(sig2 = OPENSSL_malloc(sig2_len))
                || !TEST_int_gt(EVP_DigestSign(mctx, sig2, &sig2_len, msg,
                                               sizeof(msg) - 1), 0)
                || !TEST_mem_eq(sig1, sig1_len, sig2, sig2_len))
                goto err;
            EVP_MD_CTX_free(mctx);
            mctx = NULL;

            /* 7. Independent RFC 10073 M' verification & non-separability (on Ed25519) */
            if (k == 0) {
                static const char prefix[] = "CompositeAlgorithmSignatures2025";
                static const char label[] = "COMPSIG-SLHDSA-SHA2-128f-Ed25519-SHA512";
                unsigned char mprime[256];
                size_t mprime_len = 0, ph_len = 0;
                OSSL_PARAM kp[2];

                publen = sizeof(pub);
                if (!TEST_true(EVP_PKEY_get_octet_string_param(
                        ed_hyb, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &publen))
                    || !TEST_size_t_eq(publen, 64))
                    goto err;

                /* Build M' = Prefix || Label || len(ctx) || ctx || SHA512(msg) */
                memcpy(mprime, prefix, 32);
                mprime_len += 32;
                memcpy(mprime + mprime_len, label, strlen(label));
                mprime_len += strlen(label);
                mprime[mprime_len++] = (unsigned char)(sizeof(ctx_str) - 1);
                memcpy(mprime + mprime_len, ctx_str, sizeof(ctx_str) - 1);
                mprime_len += sizeof(ctx_str) - 1;
                if (!TEST_true(EVP_Q_digest(NULL, "SHA512", NULL, msg,
                                            sizeof(msg) - 1,
                                            mprime + mprime_len, &ph_len))
                    || !TEST_size_t_eq(ph_len, 64))
                    goto err;
                mprime_len += ph_len;

                /* Import standalone SLH-DSA-SHA2-128f pubkey */
                kp[0] = OSSL_PARAM_construct_octet_string(
                    OSSL_PKEY_PARAM_PUB_KEY, pub, 32);
                kp[1] = OSSL_PARAM_construct_end();
                if (!TEST_ptr(pctx = EVP_PKEY_CTX_new_from_name(
                        NULL, "SLH-DSA-SHA2-128f", NULL))
                    || !TEST_int_gt(EVP_PKEY_fromdata_init(pctx), 0)
                    || !TEST_int_gt(EVP_PKEY_fromdata(pctx, &slh_only,
                                                      OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                                                      kp), 0))
                    goto err;
                EVP_PKEY_CTX_free(pctx);
                pctx = NULL;

                /* Non-separability: standalone SLH-DSA verify on raw msg MUST FAIL */
                if (!TEST_ptr(mctx = EVP_MD_CTX_new())
                    || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL,
                                                            NULL, NULL, slh_only,
                                                            NULL), 0)
                    || !TEST_int_ne(EVP_DigestVerify(mctx, sig1, 17088, msg,
                                                     sizeof(msg) - 1), 1))
                    goto err;
                ERR_clear_error();
                EVP_MD_CTX_free(mctx);
                mctx = NULL;

                /* RFC 10073 compliance: standalone SLH-DSA on M' with ctx=Label MUST PASS */
                kp[0] = OSSL_PARAM_construct_octet_string(
                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)label,
                    strlen(label));
                kp[1] = OSSL_PARAM_construct_end();
                if (!TEST_ptr(mctx = EVP_MD_CTX_new())
                    || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL,
                                                            NULL, NULL, slh_only,
                                                            kp), 0)
                    || !TEST_int_eq(EVP_DigestVerify(mctx, sig1, 17088, mprime,
                                                     mprime_len), 1))
                    goto err;
                EVP_MD_CTX_free(mctx);
                mctx = NULL;

                /* Import standalone Ed25519 pubkey */
                if (!TEST_ptr(trad_only = EVP_PKEY_new_raw_public_key_ex(
                        NULL, "ED25519", NULL, pub + 32, 32)))
                    goto err;

                /* Non-separability: standalone Ed25519 verify on raw msg MUST FAIL */
                if (!TEST_ptr(mctx = EVP_MD_CTX_new())
                    || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL,
                                                            NULL, NULL, trad_only,
                                                            NULL), 0)
                    || !TEST_int_ne(EVP_DigestVerify(mctx, sig1 + 17088, 64,
                                                     msg, sizeof(msg) - 1), 1))
                    goto err;
                ERR_clear_error();
                EVP_MD_CTX_free(mctx);
                mctx = NULL;

                /* RFC 10073 compliance: standalone Ed25519 verify on M' MUST PASS */
                if (!TEST_ptr(mctx = EVP_MD_CTX_new())
                    || !TEST_int_gt(EVP_DigestVerifyInit_ex(mctx, NULL, NULL,
                                                            NULL, NULL, trad_only,
                                                            NULL), 0)
                    || !TEST_int_eq(EVP_DigestVerify(mctx, sig1 + 17088, 64,
                                                     mprime, mprime_len), 1))
                    goto err;
                EVP_MD_CTX_free(mctx);
                mctx = NULL;
                EVP_PKEY_free(slh_only);
                slh_only = NULL;
                EVP_PKEY_free(trad_only);
                trad_only = NULL;
            }

            OPENSSL_free(sig1);
            OPENSSL_free(sig2);
            sig1 = sig2 = NULL;
        }
    }

    /* 8. Malformed ASN.1 / ECDSA negative tests */
    {
        unsigned char *der = NULL;
        int der_len = 0;
        const unsigned char *p;
        EVP_PKEY *bad = NULL;

        /* 8a. PKCS#8 with trailing byte inside privateKey OCTET STRING MUST fail */
        {
            PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(ed_hyb);
            const X509_ALGOR *calg = NULL;
            const unsigned char *pk_bytes = NULL;
            unsigned char *pk_extra = NULL;
            int pk_len = 0;

            if (!TEST_ptr(p8)
                || !TEST_true(PKCS8_pkey_get0(NULL, &pk_bytes, &pk_len, &calg, p8))
                || !TEST_ptr(pk_extra = OPENSSL_malloc((size_t)pk_len + 1))) {
                PKCS8_PRIV_KEY_INFO_free(p8);
                goto err;
            }
            memcpy(pk_extra, pk_bytes, (size_t)pk_len);
            pk_extra[pk_len] = 0x00;
            if (!TEST_true(PKCS8_pkey_set0(p8, OBJ_dup(calg->algorithm), 0,
                                           V_ASN1_UNDEF, NULL,
                                           pk_extra, pk_len + 1))) {
                OPENSSL_free(pk_extra);
                PKCS8_PRIV_KEY_INFO_free(p8);
                goto err;
            }
            der_len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
            PKCS8_PRIV_KEY_INFO_free(p8);
            if (!TEST_int_gt(der_len, 0))
                goto err;
            p = der;
            if (!TEST_ptr_null(bad = d2i_AutoPrivateKey(NULL, &p, der_len))) {
                EVP_PKEY_free(bad);
                OPENSSL_free(der);
                goto err;
            }
            ERR_clear_error();
            OPENSSL_free(der);
            der = NULL;
        }

        /* 8b. PKCS#8 with non-absent NULL AlgorithmIdentifier params MUST fail */
        {
            PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(ed_hyb);
            const X509_ALGOR *calg = NULL;
            X509_ALGOR *malg = NULL;
            const unsigned char *pk_bytes = NULL;
            int pk_len = 0;

            if (!TEST_ptr(p8)
                || !TEST_true(PKCS8_pkey_get0(NULL, &pk_bytes, &pk_len, &calg, p8))) {
                PKCS8_PRIV_KEY_INFO_free(p8);
                goto err;
            }
            malg = (X509_ALGOR *)calg;
            if (!TEST_true(X509_ALGOR_set0(malg, OBJ_dup(calg->algorithm),
                                           V_ASN1_NULL, NULL))) {
                PKCS8_PRIV_KEY_INFO_free(p8);
                goto err;
            }
            der_len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
            PKCS8_PRIV_KEY_INFO_free(p8);
            if (!TEST_int_gt(der_len, 0))
                goto err;
            p = der;
            if (!TEST_ptr_null(bad = d2i_AutoPrivateKey(NULL, &p, der_len))) {
                EVP_PKEY_free(bad);
                OPENSSL_free(der);
                goto err;
            }
            ERR_clear_error();
            OPENSSL_free(der);
            der = NULL;
        }

        /* 8c. SPKI with non-zero BIT STRING unused bits MUST fail */
        der_len = i2d_PUBKEY(ed_hyb, &der);
        if (!TEST_int_gt(der_len, 0))
            goto err;
        /* Locate BIT STRING tag (0x03) + length (0x41) + unused bits (0x00) */
        {
            int idx_bs = -1, j;
            for (j = 0; j + 2 < der_len; ++j) {
                if (der[j] == 0x03 && der[j + 1] == 0x41 && der[j + 2] == 0x00) {
                    idx_bs = j + 2;
                    break;
                }
            }
            if (!TEST_int_ge(idx_bs, 0)) {
                OPENSSL_free(der);
                goto err;
            }
            der[idx_bs] = 0x01; /* non-zero unused bits */
            p = der;
            if (!TEST_ptr_null(bad = d2i_PUBKEY(NULL, &p, der_len))) {
                EVP_PKEY_free(bad);
                OPENSSL_free(der);
                goto err;
            }
            ERR_clear_error();
            OPENSSL_free(der);
            der = NULL;
        }

        /* 8d. Compressed ECDSA public key (0x02) MUST fail import */
        publen = sizeof(pub);
        if (!TEST_true(EVP_PKEY_get_octet_string_param(
                ec_hyb, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &publen))
            || !TEST_size_t_eq(publen, 32 + 65))
            goto err;
        pub[32] = 0x02;
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                      pub, publen);
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(pctx = EVP_PKEY_CTX_new_from_name(
                NULL, "SLH-DSA-SHA2-128f-ECDSA-P256", NULL))
            || !TEST_int_gt(EVP_PKEY_fromdata_init(pctx), 0)
            || !TEST_int_le(EVP_PKEY_fromdata(pctx, &bad,
                                              OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                                              params), 0)) {
            EVP_PKEY_free(bad);
            goto err;
        }
        ERR_clear_error();
        EVP_PKEY_CTX_free(pctx);
        pctx = NULL;

        /* 8e. ECPrivateKey with forbidden [1] publicKey MUST fail import */
        {
            EVP_PKEY *raw_ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
            OSSL_ENCODER_CTX *ectx = NULL;
            unsigned char *ec_der = NULL;
            size_t ec_der_len = 0;

            privlen = sizeof(priv);
            if (!TEST_ptr(raw_ec)
                || !TEST_true(EVP_PKEY_get_octet_string_param(
                    ec_hyb, OSSL_PKEY_PARAM_PRIV_KEY, priv, sizeof(priv), &privlen))
                || !TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(
                    raw_ec,
                    OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                        | OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                        | OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                    "DER", "EC", NULL))
                || !TEST_true(OSSL_ENCODER_to_data(ectx, &ec_der, &ec_der_len))
                || !TEST_size_t_le(64 + ec_der_len, sizeof(priv))) {
                OSSL_ENCODER_CTX_free(ectx);
                OPENSSL_free(ec_der);
                EVP_PKEY_free(raw_ec);
                goto err;
            }
            OSSL_ENCODER_CTX_free(ectx);
            EVP_PKEY_free(raw_ec);
            memcpy(priv + 64, ec_der, ec_der_len);
            OPENSSL_free(ec_der);

            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_PKEY_PARAM_PRIV_KEY, priv, 64 + ec_der_len);
            params[1] = OSSL_PARAM_construct_end();
            if (!TEST_ptr(pctx = EVP_PKEY_CTX_new_from_name(
                    NULL, "SLH-DSA-SHA2-128f-ECDSA-P256", NULL))
                || !TEST_int_gt(EVP_PKEY_fromdata_init(pctx), 0)
                || !TEST_int_le(EVP_PKEY_fromdata(pctx, &bad,
                                                  OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                                  params), 0)) {
                EVP_PKEY_free(bad);
                goto err;
            }
            ERR_clear_error();
            EVP_PKEY_CTX_free(pctx);
            pctx = NULL;
        }

        /* 8f. Wrong curve (secp384r1 inside P-256 composite key) MUST fail */
        {
            EVP_PKEY *p384_ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "secp384r1");
            OSSL_ENCODER_CTX *ectx = NULL;
            unsigned char *ec_der = NULL;
            size_t ec_der_len = 0;
            int inc_pub = 0;
            OSSL_PARAM setp[2];

            setp[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC,
                                               &inc_pub);
            setp[1] = OSSL_PARAM_construct_end();
            if (!TEST_ptr(p384_ec)
                || !TEST_true(EVP_PKEY_set_params(p384_ec, setp))
                || !TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(
                    p384_ec,
                    OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                        | OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                    "DER", "EC", NULL))
                || !TEST_true(OSSL_ENCODER_to_data(ectx, &ec_der, &ec_der_len))
                || !TEST_size_t_le(64 + ec_der_len, sizeof(priv))) {
                OSSL_ENCODER_CTX_free(ectx);
                OPENSSL_free(ec_der);
                EVP_PKEY_free(p384_ec);
                goto err;
            }
            OSSL_ENCODER_CTX_free(ectx);
            EVP_PKEY_free(p384_ec);
            memcpy(priv + 64, ec_der, ec_der_len);
            OPENSSL_free(ec_der);

            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_PKEY_PARAM_PRIV_KEY, priv, 64 + ec_der_len);
            params[1] = OSSL_PARAM_construct_end();
            if (!TEST_ptr(pctx = EVP_PKEY_CTX_new_from_name(
                    NULL, "SLH-DSA-SHA2-128f-ECDSA-P256", NULL))
                || !TEST_int_gt(EVP_PKEY_fromdata_init(pctx), 0)
                || !TEST_int_le(EVP_PKEY_fromdata(pctx, &bad,
                                                  OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                                                  params), 0)) {
                EVP_PKEY_free(bad);
                goto err;
            }
            ERR_clear_error();
            EVP_PKEY_CTX_free(pctx);
            pctx = NULL;
        }
    }

    ret = 1;
err:
    OPENSSL_free(sig1);
    OPENSSL_free(sig2);
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx2);
    EVP_MD_CTX_free(mctx);
    BIO_free(bio);
    EVP_PKEY_free(slh_only);
    EVP_PKEY_free(trad_only);
    EVP_PKEY_free(ed_pub);
    EVP_PKEY_free(ec_pub);
    EVP_PKEY_free(ed_hyb);
    EVP_PKEY_free(ec_hyb);
    return ret;
}

static int test_tls13_untrusted_ca_fails(void)
{
    int ret = 0;
    EVP_PKEY *ca_key = NULL, *srv_key = NULL;
    X509 *ca_cert = NULL, *srv_cert = NULL;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    BIO *sbio = NULL, *cbio = NULL;
    int sret = 0, cret = 0, loops = 0, failed = 0;

    if (!TEST_ptr(ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-128f-Ed25519"))
        || !TEST_ptr(srv_key = EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-128f-Ed25519"))
        || !TEST_ptr(ca_cert = make_cert(ca_key, ca_key, "Untrusted-CA", 1, NULL))
        || !TEST_ptr(srv_cert = make_cert(srv_key, ca_key, "localhost", 0, ca_cert)))
        goto err;

    if (!TEST_ptr(sctx = SSL_CTX_new(TLS_server_method()))
        || !TEST_ptr(cctx = SSL_CTX_new(TLS_client_method()))
        || !TEST_true(SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_set1_groups_list(sctx, "X25519SNTRUP761"))
        || !TEST_true(SSL_CTX_set1_groups_list(cctx, "X25519SNTRUP761"))
        || !TEST_true(SSL_CTX_set1_sigalgs_list(sctx, "slhdsa_sha2_128f_ed25519"))
        || !TEST_true(SSL_CTX_set1_sigalgs_list(cctx, "slhdsa_sha2_128f_ed25519"))
        || !TEST_true(SSL_CTX_use_certificate(sctx, srv_cert))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, srv_key)))
        goto err;

    /* Deliberately DO NOT add ca_cert to client's trust store */
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_ptr(server = SSL_new(sctx))
        || !TEST_ptr(client = SSL_new(cctx))
        || !TEST_true(BIO_new_bio_pair(&sbio, 0, &cbio, 0)))
        goto err;
    SSL_set_bio(server, sbio, sbio);
    SSL_set_bio(client, cbio, cbio);
    sbio = cbio = NULL;

    while ((sret <= 0 || cret <= 0) && loops++ < 50) {
        if (cret <= 0) {
            cret = SSL_connect(client);
            if (cret <= 0) {
                int e = SSL_get_error(client, cret);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    failed = 1;
                    break;
                }
            }
        }
        if (sret <= 0) {
            sret = SSL_accept(server);
            if (sret <= 0) {
                int e = SSL_get_error(server, sret);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    failed = 1;
                    break;
                }
            }
        }
    }

    ERR_clear_error();
    if (!TEST_true(failed) || !TEST_int_ne(cret, 1))
        goto err;

    ret = 1;
err:
    BIO_free(sbio);
    BIO_free(cbio);
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    X509_free(srv_cert);
    X509_free(ca_cert);
    EVP_PKEY_free(srv_key);
    EVP_PKEY_free(ca_key);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_sntrup761_standalone);
    ADD_TEST(test_sntrup761_openssh_kat);
    ADD_TEST(test_x25519sntrup761_kem);
    ADD_ALL_TESTS(test_slh_dsa_hybrid_alg, OSSL_NELEM(hybrid_slh_algs));
    ADD_TEST(test_slh_dsa_hybrid_security_properties);
    ADD_TEST(test_tls13_x25519sntrup761_ed25519);
    ADD_TEST(test_tls13_x25519sntrup761_ecdsa_p256);
    ADD_TEST(test_tls13_x25519sntrup761_ecdsa_p384);
    ADD_TEST(test_tls13_untrusted_ca_fails);
    return 1;
}
