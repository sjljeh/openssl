/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#ifndef OPENSSL_NO_EC
# include <openssl/ecdsa.h>
#endif
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include <openssl/rand.h>
#include "internal/nelem.h"
#include "crypto/slh_dsa.h"
#include "crypto/slh_dsa_hybrid.h"

#define ED25519_KEY_BYTES 32
#define ED25519_SIG_BYTES 64
#define ECDSA_P256_PUB_BYTES 65
#define ECDSA_P384_PUB_BYTES 97
#define ECDSA_P256_MAX_SIG_BYTES 72
#define ECDSA_P384_MAX_SIG_BYTES 104

static const SLH_DSA_HYBRID_PARAMS slh_dsa_hybrid_params_tbl[] = {
#ifndef OPENSSL_NO_ECX
    {
        "SLH-DSA-SHA2-128s-Ed25519",
        NID_SLH_DSA_SHA2_128s_Ed25519,
        "SLH-DSA-SHA2-128s", 32, 64, 7856,
        SLH_HYB_TRAD_ED25519, "ED25519", NULL, NULL,
        ED25519_KEY_BYTES, ED25519_SIG_BYTES,
        "SHA512", 64,
        "COMPSIG-SLHDSA-SHA2-128s-Ed25519-SHA512",
        128, 1
    },
    {
        "SLH-DSA-SHA2-128f-Ed25519",
        NID_SLH_DSA_SHA2_128f_Ed25519,
        "SLH-DSA-SHA2-128f", 32, 64, 17088,
        SLH_HYB_TRAD_ED25519, "ED25519", NULL, NULL,
        ED25519_KEY_BYTES, ED25519_SIG_BYTES,
        "SHA512", 64,
        "COMPSIG-SLHDSA-SHA2-128f-Ed25519-SHA512",
        128, 1
    },
    {
        "SLH-DSA-SHAKE-128s-Ed25519",
        NID_SLH_DSA_SHAKE_128s_Ed25519,
        "SLH-DSA-SHAKE-128s", 32, 64, 7856,
        SLH_HYB_TRAD_ED25519, "ED25519", NULL, NULL,
        ED25519_KEY_BYTES, ED25519_SIG_BYTES,
        "SHA512", 64,
        "COMPSIG-SLHDSA-SHAKE-128s-Ed25519-SHA512",
        128, 1
    },
#endif
#ifndef OPENSSL_NO_EC
    {
        "SLH-DSA-SHA2-128s-ECDSA-P256",
        NID_SLH_DSA_SHA2_128s_ECDSA_P256,
        "SLH-DSA-SHA2-128s", 32, 64, 7856,
        SLH_HYB_TRAD_ECDSA_P256, "EC", "prime256v1", "SHA256",
        ECDSA_P256_PUB_BYTES, ECDSA_P256_MAX_SIG_BYTES,
        "SHA256", 32,
        "COMPSIG-SLHDSA-SHA2-128s-ECDSA-P256-SHA256",
        128, 1
    },
    {
        "SLH-DSA-SHA2-128f-ECDSA-P256",
        NID_SLH_DSA_SHA2_128f_ECDSA_P256,
        "SLH-DSA-SHA2-128f", 32, 64, 17088,
        SLH_HYB_TRAD_ECDSA_P256, "EC", "prime256v1", "SHA256",
        ECDSA_P256_PUB_BYTES, ECDSA_P256_MAX_SIG_BYTES,
        "SHA256", 32,
        "COMPSIG-SLHDSA-SHA2-128f-ECDSA-P256-SHA256",
        128, 1
    },
    {
        "SLH-DSA-SHA2-192s-ECDSA-P384",
        NID_SLH_DSA_SHA2_192s_ECDSA_P384,
        "SLH-DSA-SHA2-192s", 48, 96, 16224,
        SLH_HYB_TRAD_ECDSA_P384, "EC", "secp384r1", "SHA384",
        ECDSA_P384_PUB_BYTES, ECDSA_P384_MAX_SIG_BYTES,
        "SHA512", 64,
        "COMPSIG-SLHDSA-SHA2-192s-ECDSA-P384-SHA512",
        192, 3
    },
#endif
};

const SLH_DSA_HYBRID_PARAMS *ossl_slh_dsa_hybrid_params_get(const char *alg)
{
    size_t i;

    if (alg == NULL)
        return NULL;
    for (i = 0; i < OSSL_NELEM(slh_dsa_hybrid_params_tbl); ++i) {
        if (OPENSSL_strcasecmp(alg, slh_dsa_hybrid_params_tbl[i].alg_name) == 0)
            return &slh_dsa_hybrid_params_tbl[i];
    }
    return NULL;
}

const SLH_DSA_HYBRID_PARAMS *ossl_slh_dsa_hybrid_params_get_by_nid(int nid)
{
    size_t i;

    for (i = 0; i < OSSL_NELEM(slh_dsa_hybrid_params_tbl); ++i) {
        if (slh_dsa_hybrid_params_tbl[i].nid == nid)
            return &slh_dsa_hybrid_params_tbl[i];
    }
    return NULL;
}

SLH_DSA_HYBRID_KEY *ossl_slh_dsa_hybrid_key_new(OSSL_LIB_CTX *libctx,
                                                const char *propq,
                                                const char *alg)
{
    const SLH_DSA_HYBRID_PARAMS *params;
    SLH_DSA_HYBRID_KEY *key;

    params = ossl_slh_dsa_hybrid_params_get(alg);
    if (params == NULL)
        return NULL;

    key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;

    key->libctx = libctx;
    key->params = params;
    if (propq != NULL) {
        key->propq = OPENSSL_strdup(propq);
        if (key->propq == NULL) {
            OPENSSL_free(key);
            return NULL;
        }
    }
    return key;
}

void ossl_slh_dsa_hybrid_key_free(SLH_DSA_HYBRID_KEY *key)
{
    if (key == NULL)
        return;
    OPENSSL_free(key->propq);
    ossl_slh_dsa_key_free(key->slh_key);
    EVP_PKEY_free(key->trad_key);
    OPENSSL_free(key);
}

SLH_DSA_HYBRID_KEY *ossl_slh_dsa_hybrid_key_dup(const SLH_DSA_HYBRID_KEY *src,
                                                int selection)
{
    SLH_DSA_HYBRID_KEY *dst;

    if (src == NULL || src->params == NULL)
        return NULL;
    dst = ossl_slh_dsa_hybrid_key_new(src->libctx, src->propq,
                                      src->params->alg_name);
    if (dst == NULL)
        return NULL;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0 || !src->has_pub)
        return dst;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && src->has_priv) {
        dst->slh_key = ossl_slh_dsa_key_dup(src->slh_key,
                                            OSSL_KEYMGMT_SELECT_KEYPAIR);
        dst->trad_key = EVP_PKEY_dup(src->trad_key);
        if (dst->slh_key == NULL || dst->trad_key == NULL)
            goto err;
        dst->has_pub = 1;
        dst->has_priv = 1;
    } else if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        uint8_t *pub = NULL;
        size_t pub_len = 0;

        if (!ossl_slh_dsa_hybrid_serialize_pub(src, &pub, &pub_len))
            goto err;
        if (!ossl_slh_dsa_hybrid_set_pub(dst, pub, pub_len)) {
            OPENSSL_free(pub);
            goto err;
        }
        OPENSSL_free(pub);
    }
    return dst;
err:
    ossl_slh_dsa_hybrid_key_free(dst);
    return NULL;
}

int ossl_slh_dsa_hybrid_key_keygen(SLH_DSA_HYBRID_KEY *key)
{
    SLH_DSA_KEY *slh_key = NULL;
    SLH_DSA_HASH_CTX *hctx = NULL;
    EVP_PKEY *trad_key = NULL;
    int ret = 0;

    if (key == NULL || key->params == NULL)
        return 0;

    slh_key = ossl_slh_dsa_key_new(key->libctx, key->propq,
                                   key->params->slh_alg);
    if (slh_key == NULL)
        goto err;
    hctx = ossl_slh_dsa_hash_ctx_new(slh_key);
    if (hctx == NULL)
        goto err;
    if (!ossl_slh_dsa_generate_key(hctx, slh_key, key->libctx, NULL, 0))
        goto err;

    if (key->params->trad_type == SLH_HYB_TRAD_ED25519) {
        trad_key = EVP_PKEY_Q_keygen(key->libctx, key->propq, "ED25519");
    } else {
        trad_key = EVP_PKEY_Q_keygen(key->libctx, key->propq, "EC",
                                     key->params->trad_group);
    }
    if (trad_key == NULL)
        goto err;

    ossl_slh_dsa_key_free(key->slh_key);
    EVP_PKEY_free(key->trad_key);
    key->slh_key = slh_key;
    key->trad_key = trad_key;
    key->has_pub = 1;
    key->has_priv = 1;
    slh_key = NULL;
    trad_key = NULL;
    ret = 1;
err:
    ossl_slh_dsa_hash_ctx_free(hctx);
    ossl_slh_dsa_key_free(slh_key);
    EVP_PKEY_free(trad_key);
    return ret;
}

int ossl_slh_dsa_hybrid_key_has(const SLH_DSA_HYBRID_KEY *key, int selection)
{
    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && !key->has_priv)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && !key->has_pub)
        return 0;
    return 1;
}

int ossl_slh_dsa_hybrid_key_equal(const SLH_DSA_HYBRID_KEY *a,
                                  const SLH_DSA_HYBRID_KEY *b, int selection)
{
    if (a == NULL || b == NULL || a->params != b->params)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if (a->has_pub != b->has_pub)
        return 0;
    if (!a->has_pub)
        return 1;
    if (!ossl_slh_dsa_key_equal(a->slh_key, b->slh_key, selection))
        return 0;
    return EVP_PKEY_eq(a->trad_key, b->trad_key) == 1;
}

int ossl_slh_dsa_hybrid_key_validate(const SLH_DSA_HYBRID_KEY *key,
                                     int selection)
{
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if (!ossl_slh_dsa_hybrid_key_has(key, selection))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (!ossl_slh_dsa_key_pairwise_check(key->slh_key))
            return 0;
    }
    pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->trad_key, key->propq);
    if (pctx == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        ok = EVP_PKEY_check(pctx) == 1;
    else
        ok = EVP_PKEY_public_check(pctx) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static int load_trad_pub(OSSL_LIB_CTX *libctx, const char *propq,
                         const SLH_DSA_HYBRID_PARAMS *params,
                         const uint8_t *trad_pub, size_t trad_pub_len,
                         EVP_PKEY **out)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM parr[3];
    size_t n = 0;
    int ret = 0;

    if (trad_pub_len != params->trad_pub_len)
        return 0;

    /* RFC 10073 Section 4: ECDSA public key MUST be uncompressed X9.62 (0x04) */
    if (params->trad_type != SLH_HYB_TRAD_ED25519 && trad_pub[0] != 0x04)
        return 0;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, params->trad_alg, propq);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0)
        goto err;

    if (params->trad_group != NULL)
        parr[n++] = OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_GROUP_NAME, (char *)params->trad_group, 0);
    parr[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, (void *)trad_pub, trad_pub_len);
    parr[n] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_fromdata(ctx, &pkey,
                          OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                          parr) <= 0)
        goto err;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    /* Validate the classical public key (on-curve check for ECDSA) */
    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, propq);
    if (ctx == NULL || EVP_PKEY_public_check(ctx) != 1)
        goto err;

    *out = pkey;
    pkey = NULL;
    ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

static int load_trad_priv(OSSL_LIB_CTX *libctx, const char *propq,
                          const SLH_DSA_HYBRID_PARAMS *params,
                          const uint8_t *trad_priv, size_t trad_priv_len,
                          EVP_PKEY **out)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int ret = 0;

    if (params->trad_type == SLH_HYB_TRAD_ED25519) {
        OSSL_PARAM parr[2];

        if (trad_priv_len != ED25519_KEY_BYTES)
            return 0;
        ctx = EVP_PKEY_CTX_new_from_name(libctx, "ED25519", propq);
        if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0)
            goto err;
        parr[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, (void *)trad_priv, trad_priv_len);
        parr[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(ctx, &pkey, OSSL_KEYMGMT_SELECT_PRIVATE_KEY, parr) <= 0)
            goto err;
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;
    } else {
#ifndef OPENSSL_NO_EC
        /* RFC 10073 Section 4: DER-encoded RFC 5915 ECPrivateKey */
        OSSL_DECODER_CTX *dctx = NULL;
        const unsigned char *pdata = trad_priv;
        size_t pdata_len = trad_priv_len;
        char group_buf[64];
        size_t group_len = 0;
        int inc_pub = 1;
        int explicit_params = 1;

        if (trad_priv_len == 0 || trad_priv_len > 256)
            return 0;
        dctx = OSSL_DECODER_CTX_new_for_pkey(
            &pkey, "DER", "EC", "EC",
            OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS | OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
            libctx, propq);
        if (dctx == NULL
            || !OSSL_DECODER_from_data(dctx, &pdata, &pdata_len)
            || pdata_len != 0
            || pkey == NULL) {
            OSSL_DECODER_CTX_free(dctx);
            goto err;
        }
        OSSL_DECODER_CTX_free(dctx);

        /* Enforce RFC 10073 Section 4: named curve only, no [1] publicKey */
        if (!EVP_PKEY_get_int_param(pkey, OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC,
                                    &inc_pub)
            || inc_pub != 0)
            goto err;
        if (!EVP_PKEY_get_int_param(pkey,
                                    OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS,
                                    &explicit_params)
            || explicit_params != 0)
            goto err;

        /* Enforce exact expected curve */
        if (!EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                            group_buf, sizeof(group_buf),
                                            &group_len)
            || OPENSSL_strcasecmp(group_buf, params->trad_group) != 0)
            goto err;
#else
        goto err;
#endif
    }

    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, propq);
    if (ctx == NULL || EVP_PKEY_check(ctx) != 1)
        goto err;

    *out = pkey;
    pkey = NULL;
    ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

int ossl_slh_dsa_hybrid_set_pub(SLH_DSA_HYBRID_KEY *key,
                                const uint8_t *pub, size_t pub_len)
{
    SLH_DSA_KEY *slh_key = NULL;
    EVP_PKEY *trad_key = NULL;
    const SLH_DSA_HYBRID_PARAMS *p;

    if (key == NULL || key->params == NULL || pub == NULL)
        return 0;
    p = key->params;
    if (pub_len != p->slh_pub_len + p->trad_pub_len)
        return 0;

    slh_key = ossl_slh_dsa_key_new(key->libctx, key->propq, p->slh_alg);
    if (slh_key == NULL
        || !ossl_slh_dsa_set_pub(slh_key, pub, p->slh_pub_len))
        goto err;

    if (!load_trad_pub(key->libctx, key->propq, p,
                       pub + p->slh_pub_len, p->trad_pub_len, &trad_key))
        goto err;

    /* If private key already loaded, ensure public key matches */
    if (key->has_priv) {
        if (!ossl_slh_dsa_key_equal(key->slh_key, slh_key,
                                    OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
            || EVP_PKEY_eq(key->trad_key, trad_key) != 1)
            goto err;
        ossl_slh_dsa_key_free(slh_key);
        EVP_PKEY_free(trad_key);
        return 1;
    }

    ossl_slh_dsa_key_free(key->slh_key);
    EVP_PKEY_free(key->trad_key);
    key->slh_key = slh_key;
    key->trad_key = trad_key;
    key->has_pub = 1;
    return 1;
err:
    ossl_slh_dsa_key_free(slh_key);
    EVP_PKEY_free(trad_key);
    return 0;
}

int ossl_slh_dsa_hybrid_set_priv(SLH_DSA_HYBRID_KEY *key,
                                 const uint8_t *priv, size_t priv_len)
{
    SLH_DSA_KEY *slh_key = NULL;
    EVP_PKEY *trad_key = NULL;
    const SLH_DSA_HYBRID_PARAMS *p;

    if (key == NULL || key->params == NULL || priv == NULL)
        return 0;
    p = key->params;
    if (priv_len <= p->slh_priv_len)
        return 0;

    slh_key = ossl_slh_dsa_key_new(key->libctx, key->propq, p->slh_alg);
    if (slh_key == NULL
        || !ossl_slh_dsa_set_priv(slh_key, priv, p->slh_priv_len))
        goto err;
    if (!ossl_slh_dsa_key_pairwise_check(slh_key))
        goto err;

    if (!load_trad_priv(key->libctx, key->propq, p,
                        priv + p->slh_priv_len, priv_len - p->slh_priv_len,
                        &trad_key))
        goto err;

    /* If public key already set, ensure private matches public */
    if (key->has_pub) {
        if (!ossl_slh_dsa_key_equal(key->slh_key, slh_key,
                                    OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
            || EVP_PKEY_eq(key->trad_key, trad_key) != 1)
            goto err;
    }

    ossl_slh_dsa_key_free(key->slh_key);
    EVP_PKEY_free(key->trad_key);
    key->slh_key = slh_key;
    key->trad_key = trad_key;
    key->has_pub = 1;
    key->has_priv = 1;
    return 1;
err:
    ossl_slh_dsa_key_free(slh_key);
    EVP_PKEY_free(trad_key);
    return 0;
}

int ossl_slh_dsa_hybrid_serialize_pub(const SLH_DSA_HYBRID_KEY *key,
                                      uint8_t **out, size_t *out_len)
{
    const SLH_DSA_HYBRID_PARAMS *p;
    const uint8_t *slh_pub;
    uint8_t *buf = NULL;
    size_t total_len, trad_len;

    if (key == NULL || !key->has_pub || out == NULL || out_len == NULL)
        return 0;
    p = key->params;
    slh_pub = ossl_slh_dsa_key_get_pub(key->slh_key);
    if (slh_pub == NULL || ossl_slh_dsa_key_get_pub_len(key->slh_key) != p->slh_pub_len)
        return 0;

    total_len = p->slh_pub_len + p->trad_pub_len;
    buf = OPENSSL_malloc(total_len);
    if (buf == NULL)
        return 0;

    memcpy(buf, slh_pub, p->slh_pub_len);
    trad_len = p->trad_pub_len;
    if (!EVP_PKEY_get_octet_string_param(
            key->trad_key,
            p->trad_type == SLH_HYB_TRAD_ED25519
                ? OSSL_PKEY_PARAM_PUB_KEY
                : OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
            buf + p->slh_pub_len, p->trad_pub_len, &trad_len)
        || trad_len != p->trad_pub_len
        || (p->trad_type != SLH_HYB_TRAD_ED25519 && buf[p->slh_pub_len] != 0x04)) {
        OPENSSL_free(buf);
        return 0;
    }

    *out = buf;
    *out_len = total_len;
    return 1;
}

int ossl_slh_dsa_hybrid_serialize_priv(const SLH_DSA_HYBRID_KEY *key,
                                       uint8_t **out, size_t *out_len)
{
    const SLH_DSA_HYBRID_PARAMS *p;
    const uint8_t *slh_priv;
    uint8_t *buf = NULL;
    size_t total_len = 0;

    if (key == NULL || !key->has_priv || out == NULL || out_len == NULL)
        return 0;
    p = key->params;
    slh_priv = ossl_slh_dsa_key_get_priv(key->slh_key);
    if (slh_priv == NULL || ossl_slh_dsa_key_get_priv_len(key->slh_key) != p->slh_priv_len)
        return 0;

    if (p->trad_type == SLH_HYB_TRAD_ED25519) {
        size_t trad_len = ED25519_KEY_BYTES;

        total_len = p->slh_priv_len + ED25519_KEY_BYTES;
        buf = OPENSSL_secure_malloc(total_len);
        if (buf == NULL)
            return 0;
        memcpy(buf, slh_priv, p->slh_priv_len);
        if (!EVP_PKEY_get_octet_string_param(key->trad_key,
                                             OSSL_PKEY_PARAM_PRIV_KEY,
                                             buf + p->slh_priv_len,
                                             ED25519_KEY_BYTES, &trad_len)
            || trad_len != ED25519_KEY_BYTES) {
            OPENSSL_secure_clear_free(buf, total_len);
            return 0;
        }
    } else {
#ifndef OPENSSL_NO_EC
        /* RFC 10073 Section 4: ECPrivateKey DER with NamedCurve, without publicKey */
        EVP_PKEY *dup_ec = NULL;
        OSSL_ENCODER_CTX *ectx = NULL;
        unsigned char *ec_der = NULL;
        size_t ec_der_len = 0;
        int inc_pub = 0;
        OSSL_PARAM setp[2];

        dup_ec = EVP_PKEY_dup(key->trad_key);
        if (dup_ec == NULL)
            return 0;
        setp[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, &inc_pub);
        setp[1] = OSSL_PARAM_construct_end();
        if (!EVP_PKEY_set_params(dup_ec, setp)) {
            EVP_PKEY_free(dup_ec);
            return 0;
        }
        ectx = OSSL_ENCODER_CTX_new_for_pkey(
            dup_ec,
            OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS | OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
            "DER", "EC", key->propq);
        if (ectx == NULL || !OSSL_ENCODER_to_data(ectx, &ec_der, &ec_der_len)
            || ec_der == NULL || ec_der_len == 0) {
            OSSL_ENCODER_CTX_free(ectx);
            EVP_PKEY_free(dup_ec);
            OPENSSL_clear_free(ec_der, ec_der_len);
            return 0;
        }
        OSSL_ENCODER_CTX_free(ectx);
        EVP_PKEY_free(dup_ec);

        total_len = p->slh_priv_len + ec_der_len;
        buf = OPENSSL_secure_malloc(total_len);
        if (buf == NULL) {
            OPENSSL_clear_free(ec_der, ec_der_len);
            return 0;
        }
        memcpy(buf, slh_priv, p->slh_priv_len);
        memcpy(buf + p->slh_priv_len, ec_der, ec_der_len);
        OPENSSL_clear_free(ec_der, ec_der_len);
#else
        return 0;
#endif
    }

    *out = buf;
    *out_len = total_len;
    return 1;
}

size_t ossl_slh_dsa_hybrid_key_get_pub_len(const SLH_DSA_HYBRID_KEY *key)
{
    if (key == NULL || key->params == NULL)
        return 0;
    return key->params->slh_pub_len + key->params->trad_pub_len;
}

size_t ossl_slh_dsa_hybrid_key_get_max_sig_len(const SLH_DSA_HYBRID_KEY *key)
{
    if (key == NULL || key->params == NULL)
        return 0;
    return key->params->slh_sig_len + key->params->trad_max_sig_len;
}

int ossl_slh_dsa_hybrid_key_get_nid(const SLH_DSA_HYBRID_KEY *key)
{
    return (key != NULL && key->params != NULL) ? key->params->nid : NID_undef;
}

const char *ossl_slh_dsa_hybrid_key_get_name(const SLH_DSA_HYBRID_KEY *key)
{
    return (key != NULL && key->params != NULL) ? key->params->alg_name : NULL;
}

/*
 * RFC 10073 Section 2.2:
 *   M' := Prefix || Label || len(ctx) || ctx || PH(M)
 */
static int build_mprime(const SLH_DSA_HYBRID_KEY *key,
                        const char *propq,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        uint8_t *mprime, size_t *mprime_len)
{
    const SLH_DSA_HYBRID_PARAMS *p = key->params;
    const char *eff_propq = propq != NULL ? propq : key->propq;
    size_t label_len = strlen(p->label);
    size_t ph_len = 0;
    size_t off = 0;

    if (ctx_len > SLH_DSA_HYBRID_MAX_CTX_LEN
        || (ctx_len > 0 && ctx == NULL)
        || label_len > SLH_DSA_HYBRID_MAX_LABEL_LEN
        || (msg_len > 0 && msg == NULL))
        return 0;

    memcpy(mprime + off, SLH_DSA_HYBRID_PREFIX, SLH_DSA_HYBRID_PREFIX_LEN);
    off += SLH_DSA_HYBRID_PREFIX_LEN;
    memcpy(mprime + off, p->label, label_len);
    off += label_len;
    mprime[off++] = (uint8_t)ctx_len;
    if (ctx_len > 0) {
        memcpy(mprime + off, ctx, ctx_len);
        off += ctx_len;
    }

    if (!EVP_Q_digest(key->libctx, p->ph_md_name, eff_propq,
                      msg != NULL ? msg : (const uint8_t *)"", msg_len,
                      mprime + off, &ph_len)
        || ph_len != p->ph_len)
        return 0;

    off += ph_len;
    *mprime_len = off;
    return 1;
}

int ossl_slh_dsa_hybrid_sign(const SLH_DSA_HYBRID_KEY *key,
                             SLH_DSA_HASH_CTX *slh_hctx,
                             const char *propq,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len,
                             int deterministic,
                             uint8_t *sig, size_t *siglen, size_t sigsize)
{
    const SLH_DSA_HYBRID_PARAMS *p;
    const char *eff_propq;
    uint8_t mprime[SLH_DSA_HYBRID_MAX_MPRIME_LEN];
    size_t mprime_len = 0;
    uint8_t add_rand[SLH_DSA_MAX_N];
    uint8_t *opt_rand = NULL;
    size_t slh_len = 0, trad_len = 0, max_sig_len;
    EVP_MD_CTX *mdctx = NULL;
    OSSL_PARAM ec_params[2];
    const OSSL_PARAM *trad_params = NULL;
    unsigned int nonce_type = 1; /* RFC 6979 deterministic ECDSA */
    int ret = 0;

    if (key == NULL || !key->has_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if (slh_hctx == NULL || siglen == NULL)
        return 0;
    p = key->params;
    eff_propq = propq != NULL ? propq : key->propq;
    max_sig_len = p->slh_sig_len + p->trad_max_sig_len;

    if (sig == NULL) {
        *siglen = max_sig_len;
        return 1;
    }
    if (sigsize < max_sig_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }

    if (!build_mprime(key, eff_propq, msg, msg_len, ctx, ctx_len,
                      mprime, &mprime_len))
        goto err;

    /* 1. Pure SLH-DSA signature over M' with FIPS 205 ctx = Label */
    if (!deterministic) {
        size_t n = ossl_slh_dsa_key_get_n(key->slh_key);
        if (RAND_priv_bytes_ex(key->libctx, add_rand, n, 0) <= 0)
            goto err;
        opt_rand = add_rand;
    }
    if (!ossl_slh_dsa_sign(slh_hctx, mprime, mprime_len,
                           (const uint8_t *)p->label, strlen(p->label),
                           opt_rand, 1 /* pure */,
                           sig, &slh_len, p->slh_sig_len)
        || slh_len != p->slh_sig_len)
        goto err;

    /* 2. Classical signature over M' */
    if (deterministic && p->trad_type != SLH_HYB_TRAD_ED25519) {
        ec_params[0] = OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE,
                                                 &nonce_type);
        ec_params[1] = OSSL_PARAM_construct_end();
        trad_params = ec_params;
    }
    mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL)
        goto err;
    trad_len = sigsize - slh_len;
    if (EVP_DigestSignInit_ex(mdctx, NULL, p->trad_md_name, key->libctx,
                              eff_propq, key->trad_key, trad_params) <= 0
        || EVP_DigestSign(mdctx, sig + slh_len, &trad_len,
                          mprime, mprime_len) <= 0)
        goto err;

    if (p->trad_type == SLH_HYB_TRAD_ED25519) {
        if (trad_len != ED25519_SIG_BYTES)
            goto err;
    } else {
        if (trad_len == 0 || trad_len > p->trad_max_sig_len)
            goto err;
    }

    *siglen = slh_len + trad_len;
    ret = 1;
err:
    OPENSSL_cleanse(add_rand, sizeof(add_rand));
    OPENSSL_cleanse(mprime, sizeof(mprime));
    EVP_MD_CTX_free(mdctx);
    if (!ret && sig != NULL)
        OPENSSL_cleanse(sig, max_sig_len);
    return ret;
}

int ossl_slh_dsa_hybrid_verify(const SLH_DSA_HYBRID_KEY *key,
                               SLH_DSA_HASH_CTX *slh_hctx,
                               const char *propq,
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *sig, size_t siglen)
{
    const SLH_DSA_HYBRID_PARAMS *p;
    const char *eff_propq;
    uint8_t mprime[SLH_DSA_HYBRID_MAX_MPRIME_LEN];
    size_t mprime_len = 0;
    const uint8_t *trad_sig;
    size_t trad_len;
    EVP_MD_CTX *mdctx = NULL;
    int slh_ok = 0, trad_ok = 0;

    if (key == NULL || !key->has_pub || slh_hctx == NULL || sig == NULL)
        return 0;
    p = key->params;
    eff_propq = propq != NULL ? propq : key->propq;

    if (siglen <= p->slh_sig_len)
        return 0;
    trad_sig = sig + p->slh_sig_len;
    trad_len = siglen - p->slh_sig_len;

    if (p->trad_type == SLH_HYB_TRAD_ED25519) {
        if (trad_len != ED25519_SIG_BYTES)
            return 0;
    } else {
#ifndef OPENSSL_NO_EC
        /* Strict DER ECDSA_SIG validation (no trailing bytes, valid length) */
        const unsigned char *dp = trad_sig;
        ECDSA_SIG *ecsig;

        if (trad_len > p->trad_max_sig_len)
            return 0;
        ecsig = d2i_ECDSA_SIG(NULL, &dp, (long)trad_len);
        if (ecsig == NULL || dp != trad_sig + trad_len) {
            ECDSA_SIG_free(ecsig);
            return 0;
        }
        ECDSA_SIG_free(ecsig);
#else
        return 0;
#endif
    }

    if (!build_mprime(key, eff_propq, msg, msg_len, ctx, ctx_len,
                      mprime, &mprime_len))
        goto err;

    /* 1. Verify Pure SLH-DSA signature with ctx = Label */
    slh_ok = ossl_slh_dsa_verify(slh_hctx, mprime, mprime_len,
                                 (const uint8_t *)p->label, strlen(p->label),
                                 1 /* pure */, sig, p->slh_sig_len);
    if (slh_ok != 1)
        goto err;

    /* 2. Verify Classical signature over M' */
    mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL)
        goto err;
    if (EVP_DigestVerifyInit_ex(mdctx, NULL, p->trad_md_name, key->libctx,
                                eff_propq, key->trad_key, NULL) <= 0)
        goto err;
    trad_ok = EVP_DigestVerify(mdctx, trad_sig, trad_len,
                               mprime, mprime_len) == 1;

err:
    OPENSSL_cleanse(mprime, sizeof(mprime));
    EVP_MD_CTX_free(mdctx);
    return (slh_ok == 1 && trad_ok == 1) ? 1 : 0;
}
