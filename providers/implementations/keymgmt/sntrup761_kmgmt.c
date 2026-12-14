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
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "internal/param_build_set.h"
#include "prov/implementations.h"
#include "prov/names.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "prov/sntrup761_kem.h"
#include "providers/implementations/keymgmt/sntrup761_kmgmt.inc"

#define X25519_KEY_BYTES 32

static const int minimal_selection = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
    | OSSL_KEYMGMT_SELECT_PRIVATE_KEY;

typedef struct sntrup761_gen_ctx_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    int selection;
} PROV_SNTRUP761_GEN_CTX;

/* =========================================================================
 * Standalone SNTRUP761 Key Management
 * ========================================================================= */

static void *sntrup761_kmgmt_new(void *provctx)
{
    if (!ossl_prov_is_running())
        return NULL;
    return ossl_sntrup761_key_new(PROV_LIBCTX_OF(provctx), NULL);
}

static void sntrup761_kmgmt_free(void *vkey)
{
    ossl_sntrup761_key_free(vkey);
}

static int sntrup761_kmgmt_has(const void *vkey, int selection)
{
    const SNTRUP761_KEY *key = vkey;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && !ossl_sntrup761_key_has_priv(key))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
        && !ossl_sntrup761_key_has_pub(key))
        return 0;
    return 1;
}

static int sntrup761_kmgmt_match(const void *vkey1, const void *vkey2,
                                 int selection)
{
    if (!ossl_prov_is_running())
        return 0;
    return ossl_sntrup761_key_equal(vkey1, vkey2, selection);
}

static int sntrup761_kmgmt_validate(const void *vkey, int selection,
                                    ossl_unused int check_type)
{
    if (!ossl_prov_is_running())
        return 0;
    return ossl_sntrup761_key_validate(vkey, selection);
}

static const OSSL_PARAM *sntrup761_kmgmt_imexport_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)
        return sntrup761_import_export_list;
    return NULL;
}

static int sntrup761_kmgmt_import(void *vkey, int selection,
                                  const OSSL_PARAM params[])
{
    SNTRUP761_KEY *key = vkey;
    SNTRUP761_KEY *tmp = NULL;
    struct sntrup761_import_export_st p;
    const void *pub = NULL, *priv = NULL;
    size_t publen = 0, privlen = 0;
    int include_pub, include_private;
    int ret = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    if (ossl_sntrup761_key_has_pub(key) || ossl_sntrup761_key_has_priv(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_IMMUTABLE_ONCE_SET);
        return 0;
    }
    if (!sntrup761_import_export_decoder(params, &p))
        return 0;

    include_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    include_private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    if (include_pub && p.pubkey != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.pubkey, &pub, &publen))
            return 0;
        if (publen != SNTRUP761_PUBLICKEYBYTES) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    }
    if (include_private && p.privkey != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.privkey, &priv, &privlen))
            return 0;
        if (privlen != SNTRUP761_SECRETKEYBYTES) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    }

    if (publen == 0 && privlen == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    /* Stage into temporary key so partial failures leave key untouched */
    tmp = ossl_sntrup761_key_new(key->libctx, key->propq);
    if (tmp == NULL)
        return 0;
    if (publen != 0 && !ossl_sntrup761_key_set_pub(tmp, pub, publen)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        goto err;
    }
    if (privlen != 0 && !ossl_sntrup761_key_set_priv(tmp, priv, privlen)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        goto err;
    }

    key->pub = tmp->pub;
    key->priv = tmp->priv;
    tmp->pub = NULL;
    tmp->priv = NULL;
    ret = 1;
err:
    ossl_sntrup761_key_free(tmp);
    return ret;
}

static int sntrup761_kmgmt_export(void *vkey, int selection,
                                  OSSL_CALLBACK *param_cb, void *cbarg)
{
    SNTRUP761_KEY *key = vkey;
    OSSL_PARAM_BLD *tmpl = NULL;
    OSSL_PARAM *params = NULL;
    int include_pub, include_priv;
    int ret = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    include_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
        && ossl_sntrup761_key_has_pub(key);
    include_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && ossl_sntrup761_key_has_priv(key);
    if (!include_pub && !include_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL)
        goto err;

    if (include_pub
        && !ossl_param_build_set_octet_string(tmpl, NULL, OSSL_PKEY_PARAM_PUB_KEY,
                                              key->pub, SNTRUP761_PUBLICKEYBYTES))
        goto err;

    if (include_priv
        && !ossl_param_build_set_octet_string(tmpl, NULL, OSSL_PKEY_PARAM_PRIV_KEY,
                                              key->priv, SNTRUP761_SECRETKEYBYTES))
        goto err;

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL)
        goto err;

    ret = param_cb(params, cbarg);
    OSSL_PARAM_clear_free(params);
err:
    OSSL_PARAM_BLD_free(tmpl);
    return ret;
}

static const OSSL_PARAM *sntrup761_kmgmt_gettable_params(void *provctx)
{
    return sntrup761_get_params_list;
}

static int sntrup761_kmgmt_get_params(void *vkey, OSSL_PARAM params[])
{
    SNTRUP761_KEY *key = vkey;
    struct sntrup761_get_params_st p;

    if (key == NULL || !sntrup761_get_params_decoder(params, &p))
        return 0;
    if (p.bits != NULL && !OSSL_PARAM_set_int(p.bits, SNTRUP761_PUBLICKEYBYTES * 8))
        return 0;
    if (p.secbits != NULL && !OSSL_PARAM_set_int(p.secbits, SNTRUP761_SECBITS))
        return 0;
    if (p.seccat != NULL && !OSSL_PARAM_set_int(p.seccat, SNTRUP761_SECCAT))
        return 0;
    if (p.maxsize != NULL && !OSSL_PARAM_set_size_t(p.maxsize, SNTRUP761_CIPHERTEXTBYTES))
        return 0;

    if (ossl_sntrup761_key_has_pub(key)) {
        if (p.encpub != NULL
            && !OSSL_PARAM_set_octet_string(p.encpub, key->pub,
                                            SNTRUP761_PUBLICKEYBYTES))
            return 0;
        if (p.pub != NULL
            && !OSSL_PARAM_set_octet_string(p.pub, key->pub,
                                            SNTRUP761_PUBLICKEYBYTES))
            return 0;
    }
    if (ossl_sntrup761_key_has_priv(key)) {
        if (p.priv != NULL
            && !OSSL_PARAM_set_octet_string(p.priv, key->priv,
                                            SNTRUP761_SECRETKEYBYTES))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM *sntrup761_kmgmt_settable_params(void *provctx)
{
    return sntrup761_set_params_list;
}

static int sntrup761_kmgmt_set_params(void *vkey, const OSSL_PARAM params[])
{
    SNTRUP761_KEY *key = vkey;
    struct sntrup761_set_params_st p;
    const void *pub = NULL;
    size_t publen = 0;

    if (key == NULL || !sntrup761_set_params_decoder(params, &p))
        return 0;
    if (p.propq == NULL && p.pub == NULL)
        return 1;
    if (ossl_sntrup761_key_has_pub(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_IMMUTABLE_ONCE_SET);
        return 0;
    }
    if (p.propq != NULL) {
        char *propq = NULL;
        if (!OSSL_PARAM_get_utf8_string(p.propq, &propq, 0))
            return 0;
        OPENSSL_free(key->propq);
        key->propq = propq;
    }
    if (p.pub != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.pub, &pub, &publen))
            return 0;
        if (!ossl_sntrup761_key_set_pub(key, pub, publen)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
            return 0;
        }
    }
    return 1;
}

static int sntrup761_gen_set_params(void *vgctx, const OSSL_PARAM params[])
{
    PROV_SNTRUP761_GEN_CTX *gctx = vgctx;
    struct sntrup761_gen_set_params_st p;

    if (gctx == NULL || !sntrup761_gen_set_params_decoder(params, &p))
        return 0;
    if (p.propq != NULL) {
        char *propq = NULL;
        if (!OSSL_PARAM_get_utf8_string(p.propq, &propq, 0))
            return 0;
        OPENSSL_free(gctx->propq);
        gctx->propq = propq;
    }
    return 1;
}

static const OSSL_PARAM *sntrup761_gen_settable_params(ossl_unused void *vgctx,
                                                       ossl_unused void *provctx)
{
    return sntrup761_gen_set_params_list;
}

static void sntrup761_gen_cleanup(void *vgctx)
{
    PROV_SNTRUP761_GEN_CTX *gctx = vgctx;

    if (gctx == NULL)
        return;
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

static void *sntrup761_gen_init(void *provctx, int selection,
                                const OSSL_PARAM params[])
{
    PROV_SNTRUP761_GEN_CTX *gctx;

    if (!ossl_prov_is_running() || (selection & minimal_selection) == 0)
        return NULL;
    gctx = OPENSSL_zalloc(sizeof(*gctx));
    if (gctx == NULL)
        return NULL;
    gctx->libctx = PROV_LIBCTX_OF(provctx);
    gctx->selection = selection;
    if (!sntrup761_gen_set_params(gctx, params)) {
        sntrup761_gen_cleanup(gctx);
        return NULL;
    }
    return gctx;
}

static void *sntrup761_gen(void *vgctx, OSSL_CALLBACK *osslcb, void *cbarg)
{
    PROV_SNTRUP761_GEN_CTX *gctx = vgctx;
    SNTRUP761_KEY *key;

    if (gctx == NULL
        || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        return NULL;
    key = ossl_sntrup761_key_new(gctx->libctx, gctx->propq);
    if (key == NULL)
        return NULL;
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;
    if (!ossl_sntrup761_key_keygen(key)) {
        ossl_sntrup761_key_free(key);
        return NULL;
    }
    return key;
}

static void *sntrup761_kmgmt_dup(const void *vkey, int selection)
{
    if (!ossl_prov_is_running())
        return NULL;
    return ossl_sntrup761_key_dup(vkey, selection);
}

const OSSL_DISPATCH ossl_sntrup761_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)sntrup761_kmgmt_new },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)sntrup761_kmgmt_free },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)sntrup761_kmgmt_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)sntrup761_kmgmt_gettable_params },
    { OSSL_FUNC_KEYMGMT_SET_PARAMS, (OSSL_FUNC)sntrup761_kmgmt_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (OSSL_FUNC)sntrup761_kmgmt_settable_params },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)sntrup761_kmgmt_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)sntrup761_kmgmt_match },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)sntrup761_kmgmt_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)sntrup761_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)sntrup761_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)sntrup761_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)sntrup761_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)sntrup761_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)sntrup761_kmgmt_dup },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)sntrup761_kmgmt_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)sntrup761_kmgmt_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)sntrup761_kmgmt_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)sntrup761_kmgmt_imexport_types },
    OSSL_DISPATCH_END
};

/* =========================================================================
 * Hybrid X25519SNTRUP761 Key Management (sntrup761 || X25519)
 * ========================================================================= */

#if !defined(OPENSSL_NO_ECX)

static void x25519sntrup761_key_free(void *vkey)
{
    X25519SNTRUP761_KEY *key = vkey;

    if (key == NULL)
        return;
    OPENSSL_free(key->propq);
    ossl_sntrup761_key_free(key->skey);
    EVP_PKEY_free(key->xkey);
    OPENSSL_free(key);
}

static X25519SNTRUP761_KEY *x25519sntrup761_key_new(OSSL_LIB_CTX *libctx,
                                                    const char *propq)
{
    X25519SNTRUP761_KEY *key;

    if (!ossl_prov_is_running())
        return NULL;
    key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;
    key->libctx = libctx;
    if (propq != NULL) {
        key->propq = OPENSSL_strdup(propq);
        if (key->propq == NULL) {
            OPENSSL_free(key);
            return NULL;
        }
    }
    key->state = X25519SNTRUP761_HAVE_NOKEYS;
    return key;
}

static void *x25519sntrup761_kmgmt_new(void *provctx)
{
    return x25519sntrup761_key_new(PROV_LIBCTX_OF(provctx), NULL);
}

static int x25519sntrup761_kmgmt_has(const void *vkey, int selection)
{
    const X25519SNTRUP761_KEY *key = vkey;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    switch (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
    case 0:
        return 1;
    case OSSL_KEYMGMT_SELECT_PUBLIC_KEY:
        return x25519sntrup761_have_pubkey(key);
    default:
        return x25519sntrup761_have_prvkey(key);
    }
}

static int x25519sntrup761_kmgmt_match(const void *vkey1, const void *vkey2,
                                       int selection)
{
    const X25519SNTRUP761_KEY *key1 = vkey1;
    const X25519SNTRUP761_KEY *key2 = vkey2;
    int have_pub1 = x25519sntrup761_have_pubkey(key1);
    int have_pub2 = x25519sntrup761_have_pubkey(key2);

    if (!ossl_prov_is_running() || key1 == NULL || key2 == NULL)
        return 0;
    if (!(selection & OSSL_KEYMGMT_SELECT_KEYPAIR))
        return 1;
    if (have_pub1 ^ have_pub2)
        return 0;
    if (!have_pub1)
        return 1;

    return ossl_sntrup761_key_equal(key1->skey, key2->skey, selection)
        && EVP_PKEY_eq(key1->xkey, key2->xkey) == 1;
}

static int x25519sntrup761_kmgmt_validate(const void *vkey, int selection,
                                          ossl_unused int check_type)
{
    const X25519SNTRUP761_KEY *key = vkey;
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if (!x25519sntrup761_kmgmt_has(key, selection))
        return 0;
    if (!ossl_sntrup761_key_validate(key->skey, selection))
        return 0;

    pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->xkey, key->propq);
    if (pctx == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        ok = EVP_PKEY_check(pctx) == 1;
    else
        ok = EVP_PKEY_public_check(pctx) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static int x25519sntrup761_load_keys(X25519SNTRUP761_KEY *key,
                                     const uint8_t *pubenc, size_t publen,
                                     const uint8_t *prvenc, size_t prvlen)
{
    SNTRUP761_KEY *skey = NULL;
    EVP_PKEY *xkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int new_state;
    int ret = 0;

    skey = ossl_sntrup761_key_new(key->libctx, key->propq);
    if (skey == NULL)
        goto err;

    ctx = EVP_PKEY_CTX_new_from_name(key->libctx, "X25519", key->propq);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0)
        goto err;

    if (prvlen != 0) {
        if (publen != 0) {
            if (!ossl_sntrup761_key_set_pub(skey, pubenc, SNTRUP761_PUBLICKEYBYTES))
                goto err;
        }
        if (!ossl_sntrup761_key_set_priv(skey, prvenc, SNTRUP761_SECRETKEYBYTES))
            goto err;

        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY,
            (void *)(prvenc + SNTRUP761_SECRETKEYBYTES),
            X25519_KEY_BYTES);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(ctx, &xkey, minimal_selection, params) <= 0)
            goto err;

        /* If caller also supplied public key, verify X25519 pubkey matches */
        if (publen != 0) {
            uint8_t derived_xpub[X25519_KEY_BYTES];
            size_t derived_len = sizeof(derived_xpub);
            if (!EVP_PKEY_get_octet_string_param(xkey, OSSL_PKEY_PARAM_PUB_KEY,
                                                 derived_xpub, sizeof(derived_xpub),
                                                 &derived_len)
                || derived_len != X25519_KEY_BYTES
                || CRYPTO_memcmp(derived_xpub,
                                 pubenc + SNTRUP761_PUBLICKEYBYTES,
                                 X25519_KEY_BYTES) != 0)
                goto err;
        }
        new_state = X25519SNTRUP761_HAVE_PRVKEY;
    } else if (publen != 0) {
        if (!ossl_sntrup761_key_set_pub(skey, pubenc, SNTRUP761_PUBLICKEYBYTES))
            goto err;

        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY,
            (void *)(pubenc + SNTRUP761_PUBLICKEYBYTES),
            X25519_KEY_BYTES);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(ctx, &xkey,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                  | OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                              params) <= 0)
            goto err;
        new_state = X25519SNTRUP761_HAVE_PUBKEY;
    } else {
        goto err;
    }

    key->skey = skey;
    key->xkey = xkey;
    key->state = new_state;
    skey = NULL;
    xkey = NULL;
    ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    ossl_sntrup761_key_free(skey);
    EVP_PKEY_free(xkey);
    return ret;
}

static int x25519sntrup761_extract_pub(const X25519SNTRUP761_KEY *key,
                                       uint8_t *out)
{
    size_t xlen = X25519_KEY_BYTES;

    if (!x25519sntrup761_have_pubkey(key)
        || !ossl_sntrup761_key_has_pub(key->skey)
        || key->xkey == NULL)
        return 0;

    memcpy(out, key->skey->pub, SNTRUP761_PUBLICKEYBYTES);
    if (!EVP_PKEY_get_octet_string_param(key->xkey,
                                         OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         out + SNTRUP761_PUBLICKEYBYTES,
                                         X25519_KEY_BYTES, &xlen)
        || xlen != X25519_KEY_BYTES) {
        OPENSSL_cleanse(out, X25519SNTRUP761_PUBLICKEYBYTES);
        return 0;
    }
    return 1;
}

static int x25519sntrup761_extract_priv(const X25519SNTRUP761_KEY *key,
                                        uint8_t *out)
{
    size_t xlen = X25519_KEY_BYTES;

    if (!x25519sntrup761_have_prvkey(key)
        || !ossl_sntrup761_key_has_priv(key->skey)
        || key->xkey == NULL)
        return 0;

    memcpy(out, key->skey->priv, SNTRUP761_SECRETKEYBYTES);
    if (!EVP_PKEY_get_octet_string_param(key->xkey,
                                         OSSL_PKEY_PARAM_PRIV_KEY,
                                         out + SNTRUP761_SECRETKEYBYTES,
                                         X25519_KEY_BYTES, &xlen)
        || xlen != X25519_KEY_BYTES) {
        OPENSSL_cleanse(out, X25519SNTRUP761_SECRETKEYBYTES);
        return 0;
    }
    return 1;
}

static int x25519sntrup761_kmgmt_import(void *vkey, int selection,
                                        const OSSL_PARAM params[])
{
    X25519SNTRUP761_KEY *key = vkey;
    struct sntrup761_import_export_st p;
    const void *pubenc = NULL, *prvenc = NULL;
    size_t publen = 0, prvlen = 0;
    int include_pub, include_private;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    if (x25519sntrup761_have_pubkey(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_IMMUTABLE_ONCE_SET);
        return 0;
    }
    if (!sntrup761_import_export_decoder(params, &p))
        return 0;

    include_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    include_private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    if (include_pub && p.pubkey != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.pubkey, &pubenc, &publen))
            return 0;
        if (publen != X25519SNTRUP761_PUBLICKEYBYTES) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    }
    if (include_private && p.privkey != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.privkey, &prvenc, &prvlen))
            return 0;
        if (prvlen != X25519SNTRUP761_SECRETKEYBYTES) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    }

    if (publen == 0 && prvlen == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    return x25519sntrup761_load_keys(key, pubenc, publen, prvenc, prvlen);
}

static int x25519sntrup761_kmgmt_export(void *vkey, int selection,
                                        OSSL_CALLBACK *param_cb, void *cbarg)
{
    X25519SNTRUP761_KEY *key = vkey;
    OSSL_PARAM_BLD *tmpl = NULL;
    OSSL_PARAM *params = NULL;
    uint8_t *pubenc = NULL, *prvenc = NULL;
    int include_pub, include_priv;
    int ret = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    include_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
        && x25519sntrup761_have_pubkey(key);
    include_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && x25519sntrup761_have_prvkey(key);
    if (!include_pub && !include_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL)
        goto err;

    if (include_pub) {
        pubenc = OPENSSL_malloc(X25519SNTRUP761_PUBLICKEYBYTES);
        if (pubenc == NULL || !x25519sntrup761_extract_pub(key, pubenc)
            || !ossl_param_build_set_octet_string(
                tmpl, NULL, OSSL_PKEY_PARAM_PUB_KEY, pubenc,
                X25519SNTRUP761_PUBLICKEYBYTES))
            goto err;
    }

    if (include_priv) {
        prvenc = OPENSSL_secure_zalloc(X25519SNTRUP761_SECRETKEYBYTES);
        if (prvenc == NULL || !x25519sntrup761_extract_priv(key, prvenc)
            || !ossl_param_build_set_octet_string(
                tmpl, NULL, OSSL_PKEY_PARAM_PRIV_KEY, prvenc,
                X25519SNTRUP761_SECRETKEYBYTES))
            goto err;
    }

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL)
        goto err;
    ret = param_cb(params, cbarg);
    OSSL_PARAM_clear_free(params);
err:
    OSSL_PARAM_BLD_free(tmpl);
    OPENSSL_secure_clear_free(prvenc, X25519SNTRUP761_SECRETKEYBYTES);
    OPENSSL_clear_free(pubenc, X25519SNTRUP761_PUBLICKEYBYTES);
    return ret;
}

static int x25519sntrup761_kmgmt_get_params(void *vkey, OSSL_PARAM params[])
{
    X25519SNTRUP761_KEY *key = vkey;
    struct sntrup761_get_params_st p;

    if (key == NULL || !sntrup761_get_params_decoder(params, &p))
        return 0;
    if (p.bits != NULL
        && !OSSL_PARAM_set_int(p.bits, X25519SNTRUP761_PUBLICKEYBYTES * 8))
        return 0;
    if (p.secbits != NULL && !OSSL_PARAM_set_int(p.secbits, SNTRUP761_SECBITS))
        return 0;
    if (p.seccat != NULL && !OSSL_PARAM_set_int(p.seccat, SNTRUP761_SECCAT))
        return 0;
    if (p.maxsize != NULL
        && !OSSL_PARAM_set_size_t(p.maxsize, X25519SNTRUP761_CIPHERTEXTBYTES))
        return 0;

    if (!x25519sntrup761_have_pubkey(key))
        return 1;

    if (p.encpub != NULL) {
        if (p.encpub->data_type != OSSL_PARAM_OCTET_STRING)
            return 0;
        p.encpub->return_size = X25519SNTRUP761_PUBLICKEYBYTES;
        if (p.encpub->data != NULL) {
            if (p.encpub->data_size < X25519SNTRUP761_PUBLICKEYBYTES) {
                ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
                return 0;
            }
            if (!x25519sntrup761_extract_pub(key, p.encpub->data))
                return 0;
        }
    }
    if (p.pub != NULL) {
        if (p.pub->data_type != OSSL_PARAM_OCTET_STRING)
            return 0;
        p.pub->return_size = X25519SNTRUP761_PUBLICKEYBYTES;
        if (p.pub->data != NULL) {
            if (p.pub->data_size < X25519SNTRUP761_PUBLICKEYBYTES) {
                ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
                return 0;
            }
            if (!x25519sntrup761_extract_pub(key, p.pub->data))
                return 0;
        }
    }
    if (p.priv != NULL && x25519sntrup761_have_prvkey(key)) {
        if (p.priv->data_type != OSSL_PARAM_OCTET_STRING)
            return 0;
        p.priv->return_size = X25519SNTRUP761_SECRETKEYBYTES;
        if (p.priv->data != NULL) {
            if (p.priv->data_size < X25519SNTRUP761_SECRETKEYBYTES) {
                ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
                return 0;
            }
            if (!x25519sntrup761_extract_priv(key, p.priv->data))
                return 0;
        }
    }
    return 1;
}

static int x25519sntrup761_kmgmt_set_params(void *vkey,
                                            const OSSL_PARAM params[])
{
    X25519SNTRUP761_KEY *key = vkey;
    struct sntrup761_set_params_st p;
    const void *pubenc = NULL;
    size_t publen = 0;

    if (key == NULL || !sntrup761_set_params_decoder(params, &p))
        return 0;
    if (p.propq == NULL && p.pub == NULL)
        return 1;
    if (x25519sntrup761_have_pubkey(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_IMMUTABLE_ONCE_SET);
        return 0;
    }
    if (p.propq != NULL) {
        char *propq = NULL;
        if (!OSSL_PARAM_get_utf8_string(p.propq, &propq, 0))
            return 0;
        OPENSSL_free(key->propq);
        key->propq = propq;
    }
    if (p.pub == NULL)
        return 1;
    if (!OSSL_PARAM_get_octet_string_ptr(p.pub, &pubenc, &publen))
        return 0;
    if (publen != X25519SNTRUP761_PUBLICKEYBYTES) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return 0;
    }
    return x25519sntrup761_load_keys(key, pubenc, publen, NULL, 0);
}

static void *x25519sntrup761_gen(void *vgctx, OSSL_CALLBACK *osslcb,
                                 void *cbarg)
{
    PROV_SNTRUP761_GEN_CTX *gctx = vgctx;
    X25519SNTRUP761_KEY *key;

    if (gctx == NULL
        || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        return NULL;

    key = x25519sntrup761_key_new(gctx->libctx, gctx->propq);
    if (key == NULL)
        return NULL;
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;

    key->skey = ossl_sntrup761_key_new(key->libctx, key->propq);
    if (key->skey == NULL || !ossl_sntrup761_key_keygen(key->skey))
        goto err;
    key->xkey = EVP_PKEY_Q_keygen(key->libctx, key->propq, "X25519");
    if (key->xkey == NULL)
        goto err;
    key->state = X25519SNTRUP761_HAVE_PRVKEY;
    return key;
err:
    x25519sntrup761_key_free(key);
    return NULL;
}

static void *x25519sntrup761_kmgmt_dup(const void *vkey, int selection)
{
    const X25519SNTRUP761_KEY *key = vkey;
    X25519SNTRUP761_KEY *ret;

    if (!ossl_prov_is_running() || key == NULL)
        return NULL;
    ret = x25519sntrup761_key_new(key->libctx, key->propq);
    if (ret == NULL)
        return NULL;
    if (key->skey == NULL) {
        if (key->xkey == NULL)
            return ret;
        x25519sntrup761_key_free(ret);
        return NULL;
    }
    switch (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
    case 0:
        ret->state = X25519SNTRUP761_HAVE_NOKEYS;
        return ret;
    case OSSL_KEYMGMT_SELECT_PUBLIC_KEY:
        {
            uint8_t pubenc[X25519SNTRUP761_PUBLICKEYBYTES];
            if (!x25519sntrup761_extract_pub(key, pubenc))
                break;
            if (x25519sntrup761_load_keys(ret, pubenc, sizeof(pubenc), NULL, 0))
                return ret;
            break;
        }
    case OSSL_KEYMGMT_SELECT_KEYPAIR:
        ret->skey = ossl_sntrup761_key_dup(key->skey, selection);
        ret->xkey = EVP_PKEY_dup(key->xkey);
        if (ret->skey != NULL && ret->xkey != NULL) {
            ret->state = key->state;
            return ret;
        }
        break;
    default:
        ERR_raise_data(ERR_LIB_PROV, PROV_R_UNSUPPORTED_SELECTION,
                       "duplication of partial key material not supported");
        break;
    }
    x25519sntrup761_key_free(ret);
    return NULL;
}

const OSSL_DISPATCH ossl_x25519sntrup761_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)x25519sntrup761_kmgmt_new },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)x25519sntrup761_key_free },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)x25519sntrup761_kmgmt_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)sntrup761_kmgmt_gettable_params },
    { OSSL_FUNC_KEYMGMT_SET_PARAMS, (OSSL_FUNC)x25519sntrup761_kmgmt_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (OSSL_FUNC)sntrup761_kmgmt_settable_params },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)x25519sntrup761_kmgmt_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)x25519sntrup761_kmgmt_match },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)x25519sntrup761_kmgmt_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)sntrup761_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)sntrup761_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)sntrup761_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)x25519sntrup761_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)sntrup761_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)x25519sntrup761_kmgmt_dup },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)x25519sntrup761_kmgmt_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)sntrup761_kmgmt_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)x25519sntrup761_kmgmt_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)sntrup761_kmgmt_imexport_types },
    OSSL_DISPATCH_END
};

#endif /* !defined(OPENSSL_NO_ECX) */
