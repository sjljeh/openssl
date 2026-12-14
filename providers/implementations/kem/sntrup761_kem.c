/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "prov/implementations.h"
#include "prov/names.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "prov/sntrup761_kem.h"
#include "providers/implementations/kem/sntrup761_kem.inc"

#define X25519_KEY_BYTES 32

/* Hybrid combiner mode */
#define SNTRUP_HYBRID_MODE_TLS     0 /* RFC 9954/10024: ss_pq || ss_x25519 (64 B) */
#define SNTRUP_HYBRID_MODE_RFC9941 1 /* RFC 9941 SSH:   SHA-512(ss_pq || ss_x25519) (64 B) */

/* =========================================================================
 * Standalone SNTRUP761 KEM
 * ========================================================================= */

typedef struct {
    OSSL_LIB_CTX *libctx;
    SNTRUP761_KEY *key;
    int op;
} PROV_SNTRUP761_KEM_CTX;

static void *sntrup761_kem_newctx(void *provctx)
{
    PROV_SNTRUP761_KEM_CTX *ctx;

    if (!ossl_prov_is_running())
        return NULL;
    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;
    ctx->libctx = PROV_LIBCTX_OF(provctx);
    return ctx;
}

static void sntrup761_kem_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static void *sntrup761_kem_dupctx(void *vctx)
{
    PROV_SNTRUP761_KEM_CTX *src = vctx;

    if (!ossl_prov_is_running() || src == NULL)
        return NULL;
    return OPENSSL_memdup(src, sizeof(*src));
}

static int sntrup761_kem_encapsulate_init(void *vctx, void *vkey,
                                          ossl_unused const OSSL_PARAM params[])
{
    PROV_SNTRUP761_KEM_CTX *ctx = vctx;
    SNTRUP761_KEY *key = vkey;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    if (!ossl_sntrup761_key_has_pub(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    ctx->key = key;
    ctx->op = EVP_PKEY_OP_ENCAPSULATE;
    return 1;
}

static int sntrup761_kem_decapsulate_init(void *vctx, void *vkey,
                                          ossl_unused const OSSL_PARAM params[])
{
    PROV_SNTRUP761_KEM_CTX *ctx = vctx;
    SNTRUP761_KEY *key = vkey;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    if (!ossl_sntrup761_key_has_priv(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    ctx->key = key;
    ctx->op = EVP_PKEY_OP_DECAPSULATE;
    return 1;
}

static int sntrup761_kem_encapsulate(void *vctx, unsigned char *ctext,
                                     size_t *clen, unsigned char *shsec,
                                     size_t *slen)
{
    PROV_SNTRUP761_KEM_CTX *ctx = vctx;

    if (!ossl_prov_is_running())
        return 0;
    if (ctx == NULL || !ossl_sntrup761_key_has_pub(ctx->key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if (ctext == NULL) {
        if (clen == NULL && slen == NULL)
            return 0;
        if (clen != NULL)
            *clen = SNTRUP761_CIPHERTEXTBYTES;
        if (slen != NULL)
            *slen = SNTRUP761_SHAREDSECRETBYTES;
        return 1;
    }
    if (shsec == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NULL_OUTPUT_BUFFER);
        return 0;
    }
    if (clen == NULL || slen == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NULL_LENGTH_POINTER);
        return 0;
    }
    if (*clen < SNTRUP761_CIPHERTEXTBYTES || *slen < SNTRUP761_SHAREDSECRETBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    if (!ossl_sntrup761_enc(ctx->libctx, ctx->key->propq, ctext, shsec,
                           ctx->key->pub))
        return 0;

    *clen = SNTRUP761_CIPHERTEXTBYTES;
    *slen = SNTRUP761_SHAREDSECRETBYTES;
    return 1;
}

static int sntrup761_kem_decapsulate(void *vctx, unsigned char *shsec,
                                     size_t *slen, const unsigned char *ctext,
                                     size_t clen)
{
    PROV_SNTRUP761_KEM_CTX *ctx = vctx;

    if (!ossl_prov_is_running())
        return 0;
    if (ctx == NULL || !ossl_sntrup761_key_has_priv(ctx->key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if (shsec == NULL) {
        if (slen == NULL)
            return 0;
        *slen = SNTRUP761_SHAREDSECRETBYTES;
        return 1;
    }
    if (ctext == NULL || clen != SNTRUP761_CIPHERTEXTBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_CIPHERTEXT_SIZE);
        return 0;
    }
    if (slen != NULL && *slen < SNTRUP761_SHAREDSECRETBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    if (!ossl_sntrup761_dec(ctx->libctx, ctx->key->propq, shsec, ctext,
                           ctx->key->priv))
        return 0;
    if (slen != NULL)
        *slen = SNTRUP761_SHAREDSECRETBYTES;
    return 1;
}

const OSSL_DISPATCH ossl_sntrup761_asym_kem_functions[] = {
    { OSSL_FUNC_KEM_NEWCTX, (OSSL_FUNC)sntrup761_kem_newctx },
    { OSSL_FUNC_KEM_FREECTX, (OSSL_FUNC)sntrup761_kem_freectx },
    { OSSL_FUNC_KEM_DUPCTX, (OSSL_FUNC)sntrup761_kem_dupctx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (OSSL_FUNC)sntrup761_kem_encapsulate_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (OSSL_FUNC)sntrup761_kem_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (OSSL_FUNC)sntrup761_kem_decapsulate_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (OSSL_FUNC)sntrup761_kem_decapsulate },
    OSSL_DISPATCH_END
};

/* =========================================================================
 * Hybrid X25519SNTRUP761 KEM (sntrup761 || X25519)
 * ========================================================================= */

#if !defined(OPENSSL_NO_ECX)

typedef struct {
    OSSL_LIB_CTX *libctx;
    X25519SNTRUP761_KEY *key;
    int op;
    int mode;
} PROV_X25519SNTRUP761_KEM_CTX;

static void *x25519sntrup761_kem_newctx(void *provctx)
{
    PROV_X25519SNTRUP761_KEM_CTX *ctx;

    if (!ossl_prov_is_running())
        return NULL;
    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;
    ctx->libctx = PROV_LIBCTX_OF(provctx);
    ctx->mode = SNTRUP_HYBRID_MODE_TLS;
    return ctx;
}

static void x25519sntrup761_kem_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static void *x25519sntrup761_kem_dupctx(void *vctx)
{
    PROV_X25519SNTRUP761_KEM_CTX *src = vctx;

    if (!ossl_prov_is_running() || src == NULL)
        return NULL;
    return OPENSSL_memdup(src, sizeof(*src));
}

static const OSSL_PARAM *x25519sntrup761_kem_settable_ctx_params(
    ossl_unused void *vctx, ossl_unused void *provctx)
{
    return sntrup761_kem_set_ctx_params_list;
}

static int x25519sntrup761_kem_set_ctx_params(void *vctx,
                                              const OSSL_PARAM params[])
{
    PROV_X25519SNTRUP761_KEM_CTX *ctx = vctx;
    struct sntrup761_kem_set_ctx_params_st p;

    if (ctx == NULL || !sntrup761_kem_set_ctx_params_decoder(params, &p))
        return 0;

    if (p.op != NULL) {
        const char *opname = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p.op, &opname) || opname == NULL)
            return 0;
        if (OPENSSL_strcasecmp(opname, "TLS") == 0
            || OPENSSL_strcasecmp(opname, "RAW") == 0) {
            ctx->mode = SNTRUP_HYBRID_MODE_TLS;
        } else if (OPENSSL_strcasecmp(opname, "RFC9941") == 0
                   || OPENSSL_strcasecmp(opname, "SSH-SHA512") == 0) {
            ctx->mode = SNTRUP_HYBRID_MODE_RFC9941;
        } else {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_MODE);
            return 0;
        }
    }
    return 1;
}

static int x25519sntrup761_kem_encapsulate_init(void *vctx, void *vkey,
                                                const OSSL_PARAM params[])
{
    PROV_X25519SNTRUP761_KEM_CTX *ctx = vctx;
    X25519SNTRUP761_KEY *key = vkey;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    if (!x25519sntrup761_have_pubkey(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    ctx->key = key;
    ctx->op = EVP_PKEY_OP_ENCAPSULATE;
    ctx->mode = SNTRUP_HYBRID_MODE_TLS;
    return x25519sntrup761_kem_set_ctx_params(ctx, params);
}

static int x25519sntrup761_kem_decapsulate_init(void *vctx, void *vkey,
                                                const OSSL_PARAM params[])
{
    PROV_X25519SNTRUP761_KEM_CTX *ctx = vctx;
    X25519SNTRUP761_KEY *key = vkey;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    if (!x25519sntrup761_have_prvkey(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    ctx->key = key;
    ctx->op = EVP_PKEY_OP_DECAPSULATE;
    ctx->mode = SNTRUP_HYBRID_MODE_TLS;
    return x25519sntrup761_kem_set_ctx_params(ctx, params);
}

static int x25519sntrup761_finalize_ss(OSSL_LIB_CTX *libctx, const char *propq,
                                       int mode, uint8_t *shsec,
                                       const uint8_t raw_ss[X25519SNTRUP761_SHAREDSECRETBYTES])
{
    if (mode == SNTRUP_HYBRID_MODE_RFC9941) {
        size_t mdlen = 0;
        return EVP_Q_digest(libctx, "SHA512", propq, raw_ss,
                            X25519SNTRUP761_SHAREDSECRETBYTES, shsec, &mdlen)
            && mdlen == X25519SNTRUP761_SHAREDSECRETBYTES;
    }
    memcpy(shsec, raw_ss, X25519SNTRUP761_SHAREDSECRETBYTES);
    return 1;
}

static int x25519sntrup761_kem_encapsulate(void *vctx, unsigned char *ctext,
                                           size_t *clen, unsigned char *shsec,
                                           size_t *slen)
{
    PROV_X25519SNTRUP761_KEM_CTX *kctx = vctx;
    X25519SNTRUP761_KEY *key = kctx != NULL ? kctx->key : NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *xkey = NULL;
    uint8_t raw_ss[X25519SNTRUP761_SHAREDSECRETBYTES];
    size_t xpub_len = X25519_KEY_BYTES;
    size_t xss_len = X25519_KEY_BYTES;
    int ret = 0;

    if (!ossl_prov_is_running())
        return 0;
    if (!x25519sntrup761_have_pubkey(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    if (ctext == NULL) {
        if (clen == NULL && slen == NULL)
            return 0;
        if (clen != NULL)
            *clen = X25519SNTRUP761_CIPHERTEXTBYTES;
        if (slen != NULL)
            *slen = X25519SNTRUP761_SHAREDSECRETBYTES;
        return 1;
    }
    if (shsec == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NULL_OUTPUT_BUFFER);
        return 0;
    }
    if (clen == NULL || slen == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NULL_LENGTH_POINTER);
        return 0;
    }
    if (*clen < X25519SNTRUP761_CIPHERTEXTBYTES
        || *slen < X25519SNTRUP761_SHAREDSECRETBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }

    /* 1. sntrup761 encapsulation: ct[0..1038], raw_ss[0..31] */
    if (!ossl_sntrup761_enc(key->libctx, key->propq, ctext, raw_ss,
                           key->skey->pub))
        goto end;

    /* 2. Ephemeral X25519 keygen: ct[1039..1070] */
    ctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->xkey, key->propq);
    if (ctx == NULL
        || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_keygen(ctx, &xkey) <= 0
        || EVP_PKEY_get_octet_string_param(xkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                           ctext + SNTRUP761_CIPHERTEXTBYTES,
                                           X25519_KEY_BYTES, &xpub_len) <= 0
        || xpub_len != X25519_KEY_BYTES)
        goto end;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    /* 3. X25519 ECDH derive (OpenSSL rejects all-zero output per RFC 7748): raw_ss[32..63] */
    ctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, xkey, key->propq);
    if (ctx == NULL
        || EVP_PKEY_derive_init(ctx) <= 0
        || EVP_PKEY_derive_set_peer(ctx, key->xkey) <= 0
        || EVP_PKEY_derive(ctx, raw_ss + SNTRUP761_SHAREDSECRETBYTES, &xss_len) <= 0
        || xss_len != X25519_KEY_BYTES)
        goto end;

    if (!x25519sntrup761_finalize_ss(key->libctx, key->propq, kctx->mode,
                                     shsec, raw_ss))
        goto end;

    *clen = X25519SNTRUP761_CIPHERTEXTBYTES;
    *slen = X25519SNTRUP761_SHAREDSECRETBYTES;
    ret = 1;
end:
    OPENSSL_cleanse(raw_ss, sizeof(raw_ss));
    if (ret == 0) {
        OPENSSL_cleanse(shsec, X25519SNTRUP761_SHAREDSECRETBYTES);
        OPENSSL_cleanse(ctext, X25519SNTRUP761_CIPHERTEXTBYTES);
    }
    EVP_PKEY_free(xkey);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int x25519sntrup761_kem_decapsulate(void *vctx, unsigned char *shsec,
                                           size_t *slen,
                                           const unsigned char *ctext,
                                           size_t clen)
{
    PROV_X25519SNTRUP761_KEM_CTX *kctx = vctx;
    X25519SNTRUP761_KEY *key = kctx != NULL ? kctx->key : NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *xpeer = NULL;
    uint8_t raw_ss[X25519SNTRUP761_SHAREDSECRETBYTES];
    size_t xss_len = X25519_KEY_BYTES;
    int ret = 0;

    if (!ossl_prov_is_running())
        return 0;
    if (!x25519sntrup761_have_prvkey(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    if (shsec == NULL) {
        if (slen == NULL)
            return 0;
        *slen = X25519SNTRUP761_SHAREDSECRETBYTES;
        return 1;
    }
    if (ctext == NULL || clen != X25519SNTRUP761_CIPHERTEXTBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_CIPHERTEXT_SIZE);
        return 0;
    }
    if (slen != NULL && *slen < X25519SNTRUP761_SHAREDSECRETBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }

    /* 1. sntrup761 decapsulation (implicit rejection on tampered ct): raw_ss[0..31] */
    if (!ossl_sntrup761_dec(key->libctx, key->propq, raw_ss, ctext,
                           key->skey->priv))
        goto end;

    /* 2. X25519 ECDH derive (rejects all-zero shared secret): raw_ss[32..63] */
    ctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->xkey, key->propq);
    if (ctx == NULL
        || (xpeer = EVP_PKEY_new()) == NULL
        || EVP_PKEY_copy_parameters(xpeer, key->xkey) <= 0
        || EVP_PKEY_set1_encoded_public_key(xpeer,
                                            ctext + SNTRUP761_CIPHERTEXTBYTES,
                                            X25519_KEY_BYTES) <= 0
        || EVP_PKEY_derive_init(ctx) <= 0
        || EVP_PKEY_derive_set_peer(ctx, xpeer) <= 0
        || EVP_PKEY_derive(ctx, raw_ss + SNTRUP761_SHAREDSECRETBYTES, &xss_len) <= 0
        || xss_len != X25519_KEY_BYTES)
        goto end;

    if (!x25519sntrup761_finalize_ss(key->libctx, key->propq, kctx->mode,
                                     shsec, raw_ss))
        goto end;

    if (slen != NULL)
        *slen = X25519SNTRUP761_SHAREDSECRETBYTES;
    ret = 1;
end:
    OPENSSL_cleanse(raw_ss, sizeof(raw_ss));
    if (ret == 0)
        OPENSSL_cleanse(shsec, X25519SNTRUP761_SHAREDSECRETBYTES);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(xpeer);
    return ret;
}

const OSSL_DISPATCH ossl_x25519sntrup761_asym_kem_functions[] = {
    { OSSL_FUNC_KEM_NEWCTX, (OSSL_FUNC)x25519sntrup761_kem_newctx },
    { OSSL_FUNC_KEM_FREECTX, (OSSL_FUNC)x25519sntrup761_kem_freectx },
    { OSSL_FUNC_KEM_DUPCTX, (OSSL_FUNC)x25519sntrup761_kem_dupctx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (OSSL_FUNC)x25519sntrup761_kem_encapsulate_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (OSSL_FUNC)x25519sntrup761_kem_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (OSSL_FUNC)x25519sntrup761_kem_decapsulate_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (OSSL_FUNC)x25519sntrup761_kem_decapsulate },
    { OSSL_FUNC_KEM_SET_CTX_PARAMS, (OSSL_FUNC)x25519sntrup761_kem_set_ctx_params },
    { OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS, (OSSL_FUNC)x25519sntrup761_kem_settable_ctx_params },
    OSSL_DISPATCH_END
};

#endif /* !defined(OPENSSL_NO_ECX) */
