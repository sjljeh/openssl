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
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/proverr.h>
#include "crypto/slh_dsa_hybrid.h"
#include "internal/param_build_set.h"
#include "prov/implementations.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "providers/implementations/keymgmt/slh_dsa_hybrid_kmgmt.inc"

#if !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_ECX)

#define SLH_DSA_HYBRID_POSSIBLE_SELECTIONS (OSSL_KEYMGMT_SELECT_KEYPAIR)

struct slh_dsa_hybrid_gen_ctx {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const char *alg;
};

static void *slh_dsa_hybrid_new_key(void *provctx, const char *alg)
{
    if (!ossl_prov_is_running())
        return NULL;
    return ossl_slh_dsa_hybrid_key_new(PROV_LIBCTX_OF(provctx), NULL, alg);
}

static void slh_dsa_hybrid_free_key(void *keydata)
{
    ossl_slh_dsa_hybrid_key_free((SLH_DSA_HYBRID_KEY *)keydata);
}

static void *slh_dsa_hybrid_dup_key(const void *keydata_from, int selection)
{
    if (!ossl_prov_is_running())
        return NULL;
    return ossl_slh_dsa_hybrid_key_dup(keydata_from, selection);
}

static int slh_dsa_hybrid_has(const void *keydata, int selection)
{
    const SLH_DSA_HYBRID_KEY *key = keydata;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & SLH_DSA_HYBRID_POSSIBLE_SELECTIONS) == 0)
        return 1;
    return ossl_slh_dsa_hybrid_key_has(key, selection);
}

static int slh_dsa_hybrid_match(const void *keydata1, const void *keydata2,
                                int selection)
{
    if (!ossl_prov_is_running())
        return 0;
    return ossl_slh_dsa_hybrid_key_equal(keydata1, keydata2, selection);
}

static int slh_dsa_hybrid_validate(const void *keydata, int selection,
                                   ossl_unused int check_type)
{
    if (!ossl_prov_is_running())
        return 0;
    return ossl_slh_dsa_hybrid_key_validate(keydata, selection);
}

static void *slh_dsa_hybrid_load(const void *reference, size_t reference_sz)
{
    SLH_DSA_HYBRID_KEY *key = NULL;

    if (ossl_prov_is_running() && reference_sz == sizeof(key)) {
        key = *(SLH_DSA_HYBRID_KEY **)reference;
        *(SLH_DSA_HYBRID_KEY **)reference = NULL;
        return key;
    }
    return NULL;
}

static const OSSL_PARAM *slh_dsa_hybrid_imexport_types(int selection)
{
    if ((selection & SLH_DSA_HYBRID_POSSIBLE_SELECTIONS) == 0)
        return NULL;
    return slh_dsa_hybrid_import_list;
}

static int slh_dsa_hybrid_import(void *keydata, int selection,
                                 const OSSL_PARAM params[])
{
    SLH_DSA_HYBRID_KEY *key = keydata;
    SLH_DSA_HYBRID_KEY *tmp = NULL;
    struct slh_dsa_hybrid_import_st p;
    const void *pub = NULL, *priv = NULL;
    size_t pub_len = 0, priv_len = 0;
    int include_pub, include_priv;
    int ret = 0;

    if (!ossl_prov_is_running() || key == NULL
        || !slh_dsa_hybrid_import_decoder(params, &p))
        return 0;

    if (key->has_pub || key->has_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_KEY_IMMUTABLE_ONCE_SET);
        return 0;
    }
    if ((selection & SLH_DSA_HYBRID_POSSIBLE_SELECTIONS) == 0)
        return 0;

    include_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    include_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    if (include_pub && p.pub != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.pub, &pub, &pub_len))
            return 0;
        if (pub_len == 0) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    }
    if (include_priv && p.priv != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p.priv, &priv, &priv_len))
            return 0;
        if (priv_len == 0) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return 0;
        }
    }

    if (pub_len == 0 && priv_len == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    /* Stage into temporary key so partial failures leave key untouched */
    tmp = ossl_slh_dsa_hybrid_key_new(key->libctx, key->propq,
                                      key->params->alg_name);
    if (tmp == NULL)
        return 0;
    if (pub_len != 0 && !ossl_slh_dsa_hybrid_set_pub(tmp, pub, pub_len)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        goto err;
    }
    if (priv_len != 0 && !ossl_slh_dsa_hybrid_set_priv(tmp, priv, priv_len)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        goto err;
    }

    key->slh_key = tmp->slh_key;
    key->trad_key = tmp->trad_key;
    key->has_pub = tmp->has_pub;
    key->has_priv = tmp->has_priv;
    tmp->slh_key = NULL;
    tmp->trad_key = NULL;
    ret = 1;
err:
    ossl_slh_dsa_hybrid_key_free(tmp);
    return ret;
}

static int slh_dsa_hybrid_export(void *keydata, int selection,
                                 OSSL_CALLBACK *param_cb, void *cbarg)
{
    SLH_DSA_HYBRID_KEY *key = keydata;
    OSSL_PARAM_BLD *tmpl = NULL;
    OSSL_PARAM *params = NULL;
    uint8_t *pub = NULL, *priv = NULL;
    size_t pub_len = 0, priv_len = 0;
    int include_pub, include_priv;
    int ret = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & SLH_DSA_HYBRID_POSSIBLE_SELECTIONS) == 0)
        return 0;
    include_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->has_pub;
    include_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_priv;
    if (!include_pub && !include_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL)
        return 0;

    if (include_priv) {
        if (!ossl_slh_dsa_hybrid_serialize_priv(key, &priv, &priv_len)
            || !ossl_param_build_set_octet_string(tmpl, NULL,
                                                  OSSL_PKEY_PARAM_PRIV_KEY,
                                                  priv, priv_len))
            goto err;
    }

    if (include_pub) {
        if (!ossl_slh_dsa_hybrid_serialize_pub(key, &pub, &pub_len)
            || !ossl_param_build_set_octet_string(tmpl, NULL,
                                                  OSSL_PKEY_PARAM_PUB_KEY,
                                                  pub, pub_len))
            goto err;
    }

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL)
        goto err;

    ret = param_cb(params, cbarg);
    OSSL_PARAM_clear_free(params);
err:
    OSSL_PARAM_BLD_free(tmpl);
    OPENSSL_secure_clear_free(priv, priv_len);
    OPENSSL_free(pub);
    return ret;
}

static const OSSL_PARAM *slh_dsa_hybrid_gettable_params(ossl_unused void *provctx)
{
    return slh_dsa_hybrid_get_params_list;
}

static int slh_dsa_hybrid_get_params(void *keydata, OSSL_PARAM params[])
{
    SLH_DSA_HYBRID_KEY *key = keydata;
    struct slh_dsa_hybrid_get_params_st p;

    if (key == NULL || !slh_dsa_hybrid_get_params_decoder(params, &p))
        return 0;

    if (p.bits != NULL
        && !OSSL_PARAM_set_size_t(p.bits,
                                  8 * ossl_slh_dsa_hybrid_key_get_pub_len(key)))
        return 0;
    if (p.secbits != NULL
        && !OSSL_PARAM_set_size_t(p.secbits, key->params->sec_bits))
        return 0;
    if (p.maxsize != NULL
        && !OSSL_PARAM_set_size_t(p.maxsize,
                                  ossl_slh_dsa_hybrid_key_get_max_sig_len(key)))
        return 0;
    if (p.seccat != NULL
        && !OSSL_PARAM_set_int(p.seccat, key->params->sec_cat))
        return 0;

    if (p.pub != NULL && key->has_pub) {
        uint8_t *pub = NULL;
        size_t pub_len = 0;
        int ok;

        if (!ossl_slh_dsa_hybrid_serialize_pub(key, &pub, &pub_len))
            return 0;
        ok = OSSL_PARAM_set_octet_string(p.pub, pub, pub_len);
        OPENSSL_free(pub);
        if (!ok)
            return 0;
    }
    if (p.priv != NULL && key->has_priv) {
        uint8_t *priv = NULL;
        size_t priv_len = 0;
        int ok;

        if (!ossl_slh_dsa_hybrid_serialize_priv(key, &priv, &priv_len))
            return 0;
        ok = OSSL_PARAM_set_octet_string(p.priv, priv, priv_len);
        OPENSSL_secure_clear_free(priv, priv_len);
        if (!ok)
            return 0;
    }

    /* Empty mandatory digest allows X509_sign(..., NULL) / CMS / TLS 1.3 */
    if (p.mandgst != NULL && !OSSL_PARAM_set_utf8_string(p.mandgst, ""))
        return 0;

    return 1;
}

static const OSSL_PARAM *slh_dsa_hybrid_gen_settable_params(
    ossl_unused void *vgctx, ossl_unused void *provctx)
{
    return slh_dsa_hybrid_gen_set_params_list;
}

static int slh_dsa_hybrid_gen_set_params(void *vgctx, const OSSL_PARAM params[])
{
    struct slh_dsa_hybrid_gen_ctx *gctx = vgctx;
    struct slh_dsa_hybrid_gen_set_params_st p;

    if (gctx == NULL || !slh_dsa_hybrid_gen_set_params_decoder(params, &p))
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

static void slh_dsa_hybrid_gen_cleanup(void *vgctx)
{
    struct slh_dsa_hybrid_gen_ctx *gctx = vgctx;

    if (gctx == NULL)
        return;
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

static void *slh_dsa_hybrid_gen_init(void *provctx, int selection,
                                     const OSSL_PARAM params[], const char *alg)
{
    struct slh_dsa_hybrid_gen_ctx *gctx;

    if (!ossl_prov_is_running()
        || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;

    gctx = OPENSSL_zalloc(sizeof(*gctx));
    if (gctx == NULL)
        return NULL;
    gctx->libctx = PROV_LIBCTX_OF(provctx);
    gctx->alg = alg;
    if (!slh_dsa_hybrid_gen_set_params(gctx, params)) {
        slh_dsa_hybrid_gen_cleanup(gctx);
        return NULL;
    }
    return gctx;
}

static void *slh_dsa_hybrid_gen(void *vgctx, ossl_unused OSSL_CALLBACK *cb,
                                ossl_unused void *cbarg)
{
    struct slh_dsa_hybrid_gen_ctx *gctx = vgctx;
    SLH_DSA_HYBRID_KEY *key;

    if (gctx == NULL)
        return NULL;
    key = ossl_slh_dsa_hybrid_key_new(gctx->libctx, gctx->propq, gctx->alg);
    if (key == NULL)
        return NULL;
    if (!ossl_slh_dsa_hybrid_key_keygen(key)) {
        ossl_slh_dsa_hybrid_key_free(key);
        return NULL;
    }
    return key;
}

#define MAKE_HYBRID_KEYMGMT_FUNCTIONS(alg, fn)                                            \
    static OSSL_FUNC_keymgmt_new_fn slh_dsa_hybrid_##fn##_new_key;                        \
    static OSSL_FUNC_keymgmt_gen_init_fn slh_dsa_hybrid_##fn##_gen_init;                  \
    static void *slh_dsa_hybrid_##fn##_new_key(void *provctx)                             \
    {                                                                                     \
        return slh_dsa_hybrid_new_key(provctx, alg);                                      \
    }                                                                                     \
    static void *slh_dsa_hybrid_##fn##_gen_init(void *provctx, int selection,             \
                                                const OSSL_PARAM params[])                \
    {                                                                                     \
        return slh_dsa_hybrid_gen_init(provctx, selection, params, alg);                  \
    }                                                                                     \
    const OSSL_DISPATCH ossl_slh_dsa_hybrid_##fn##_keymgmt_functions[] = {                \
        { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)slh_dsa_hybrid_##fn##_new_key },              \
        { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)slh_dsa_hybrid_free_key },                   \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)slh_dsa_hybrid_get_params },           \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)slh_dsa_hybrid_gettable_params }, \
        { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)slh_dsa_hybrid_has },                         \
        { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)slh_dsa_hybrid_match },                     \
        { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)slh_dsa_hybrid_validate },               \
        { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)slh_dsa_hybrid_import },                   \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)slh_dsa_hybrid_imexport_types },     \
        { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)slh_dsa_hybrid_export },                   \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)slh_dsa_hybrid_imexport_types },     \
        { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)slh_dsa_hybrid_load },                       \
        { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)slh_dsa_hybrid_##fn##_gen_init },        \
        { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)slh_dsa_hybrid_gen_set_params },   \
        { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                          \
          (OSSL_FUNC)slh_dsa_hybrid_gen_settable_params },                                \
        { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)slh_dsa_hybrid_gen },                         \
        { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)slh_dsa_hybrid_gen_cleanup },         \
        { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)slh_dsa_hybrid_dup_key },                     \
        OSSL_DISPATCH_END                                                                 \
    }

#if !defined(OPENSSL_NO_ECX)
MAKE_HYBRID_KEYMGMT_FUNCTIONS("SLH-DSA-SHA2-128s-Ed25519", sha2_128s_ed25519);
MAKE_HYBRID_KEYMGMT_FUNCTIONS("SLH-DSA-SHA2-128f-Ed25519", sha2_128f_ed25519);
MAKE_HYBRID_KEYMGMT_FUNCTIONS("SLH-DSA-SHAKE-128s-Ed25519", shake_128s_ed25519);
#endif
#if !defined(OPENSSL_NO_EC)
MAKE_HYBRID_KEYMGMT_FUNCTIONS("SLH-DSA-SHA2-128s-ECDSA-P256", sha2_128s_ecdsa_p256);
MAKE_HYBRID_KEYMGMT_FUNCTIONS("SLH-DSA-SHA2-128f-ECDSA-P256", sha2_128f_ecdsa_p256);
MAKE_HYBRID_KEYMGMT_FUNCTIONS("SLH-DSA-SHA2-192s-ECDSA-P384", sha2_192s_ecdsa_p384);
#endif
#endif /* !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_ECX) */
