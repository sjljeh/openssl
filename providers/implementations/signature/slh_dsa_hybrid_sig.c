/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include "crypto/slh_dsa_hybrid.h"
#include "internal/packet.h"
#include "internal/sizes.h"
#include "prov/der_slh_dsa_hybrid.h"
#include "prov/implementations.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "providers/implementations/signature/slh_dsa_hybrid_sig.inc"

#if !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_ECX)

typedef struct {
    SLH_DSA_HYBRID_KEY *key; /* owned by caller / EVP_PKEY */
    SLH_DSA_HASH_CTX *slh_hctx;
    uint8_t context_string[SLH_DSA_HYBRID_MAX_CTX_LEN];
    size_t context_string_len;
    int deterministic;
    OSSL_LIB_CTX *libctx;
    char *propq;
    const char *alg;
    uint8_t aid_buf[OSSL_MAX_ALGORITHM_ID_SIZE];
    size_t aid_len;
} PROV_SLH_DSA_HYBRID_CTX;

static void slh_dsa_hybrid_freectx(void *vctx)
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    ossl_slh_dsa_hash_ctx_free(ctx->slh_hctx);
    OPENSSL_free(ctx->propq);
    OPENSSL_free(ctx);
}

static void *slh_dsa_hybrid_newctx(void *provctx, const char *alg,
                                   const char *propq)
{
    PROV_SLH_DSA_HYBRID_CTX *ctx;

    if (!ossl_prov_is_running())
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->libctx = PROV_LIBCTX_OF(provctx);
    ctx->alg = alg;
    if (propq != NULL && (ctx->propq = OPENSSL_strdup(propq)) == NULL) {
        slh_dsa_hybrid_freectx(ctx);
        return NULL;
    }
    return ctx;
}

static void *slh_dsa_hybrid_dupctx(void *vctx)
{
    PROV_SLH_DSA_HYBRID_CTX *src = vctx;
    PROV_SLH_DSA_HYBRID_CTX *ret;

    if (!ossl_prov_is_running() || src == NULL)
        return NULL;

    ret = OPENSSL_memdup(src, sizeof(*src));
    if (ret == NULL)
        return NULL;
    ret->propq = NULL;
    ret->slh_hctx = NULL;
    if (src->propq != NULL && (ret->propq = OPENSSL_strdup(src->propq)) == NULL)
        goto err;
    if (src->slh_hctx != NULL) {
        ret->slh_hctx = ossl_slh_dsa_hash_ctx_dup(src->slh_hctx);
        if (ret->slh_hctx == NULL)
            goto err;
    }
    return ret;
err:
    slh_dsa_hybrid_freectx(ret);
    return NULL;
}

static void slh_dsa_hybrid_set_alg_id_buffer(PROV_SLH_DSA_HYBRID_CTX *ctx)
{
    int ret;
    WPACKET pkt;
    uint8_t *aid = NULL;

    ctx->aid_len = 0;
    ret = WPACKET_init_der(&pkt, ctx->aid_buf, sizeof(ctx->aid_buf));
    ret = ret && ossl_DER_w_algorithmIdentifier_SLH_DSA_HYBRID(&pkt, -1, ctx->key);
    if (ret && WPACKET_finish(&pkt)) {
        WPACKET_get_total_written(&pkt, &ctx->aid_len);
        aid = WPACKET_get_curr(&pkt);
    }
    WPACKET_cleanup(&pkt);
    if (aid != NULL && ctx->aid_len != 0)
        memmove(ctx->aid_buf, aid, ctx->aid_len);
}

static int slh_dsa_hybrid_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;
    struct slh_dsa_hybrid_set_ctx_params_st p;

    if (ctx == NULL || !slh_dsa_hybrid_set_ctx_params_decoder(params, &p))
        return 0;

    if (p.context != NULL) {
        void *vp = ctx->context_string;
        if (!OSSL_PARAM_get_octet_string(p.context, &vp,
                                         sizeof(ctx->context_string),
                                         &ctx->context_string_len)) {
            ctx->context_string_len = 0;
            return 0;
        }
    }
    if (p.det != NULL && !OSSL_PARAM_get_int(p.det, &ctx->deterministic))
        return 0;

    return 1;
}

static const OSSL_PARAM *slh_dsa_hybrid_settable_ctx_params(
    ossl_unused void *vctx, ossl_unused void *provctx)
{
    return slh_dsa_hybrid_set_ctx_params_list;
}

static const OSSL_PARAM *slh_dsa_hybrid_gettable_ctx_params(
    ossl_unused void *vctx, ossl_unused void *provctx)
{
    return slh_dsa_hybrid_get_ctx_params_list;
}

static int slh_dsa_hybrid_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;
    struct slh_dsa_hybrid_get_ctx_params_st p;

    if (ctx == NULL || !slh_dsa_hybrid_get_ctx_params_decoder(params, &p))
        return 0;

    if (p.algid != NULL
        && !OSSL_PARAM_set_octet_string(p.algid,
                                        ctx->aid_len == 0 ? NULL : ctx->aid_buf,
                                        ctx->aid_len))
        return 0;
    return 1;
}

static int slh_dsa_hybrid_signverify_msg_init(void *vctx, void *vkey,
                                              const OSSL_PARAM params[],
                                              int is_sign)
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;
    SLH_DSA_HYBRID_KEY *key = vkey;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    if (key == NULL && ctx->key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NO_KEY_SET);
        return 0;
    }

    if (key != NULL) {
        const char *kname = ossl_slh_dsa_hybrid_key_get_name(key);
        SLH_DSA_HASH_CTX *new_hctx;

        if (kname == NULL || OPENSSL_strcasecmp(kname, ctx->alg) != 0
            || key->slh_key == NULL)
            return 0;
        if (is_sign ? !key->has_priv : !key->has_pub) {
            ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
            return 0;
        }
        new_hctx = ossl_slh_dsa_hash_ctx_new(key->slh_key);
        if (new_hctx == NULL)
            return 0;
        ossl_slh_dsa_hash_ctx_free(ctx->slh_hctx);
        ctx->slh_hctx = new_hctx;
        ctx->key = key;
        ctx->context_string_len = 0;
        ctx->deterministic = 0;
    } else if (is_sign ? !ctx->key->has_priv : !ctx->key->has_pub) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    slh_dsa_hybrid_set_alg_id_buffer(ctx);
    return slh_dsa_hybrid_set_ctx_params(ctx, params);
}

static int slh_dsa_hybrid_sign_msg_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
    return slh_dsa_hybrid_signverify_msg_init(vctx, vkey, params, 1);
}

static int slh_dsa_hybrid_verify_msg_init(void *vctx, void *vkey,
                                          const OSSL_PARAM params[])
{
    return slh_dsa_hybrid_signverify_msg_init(vctx, vkey, params, 0);
}

static int slh_dsa_hybrid_digest_signverify_init(void *vctx, const char *mdname,
                                                 void *vkey,
                                                 const OSSL_PARAM params[],
                                                 int is_sign)
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;

    if (!ossl_prov_is_running())
        return 0;
    if (mdname != NULL && mdname[0] != '\0') {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "Explicit digest not supported for composite SLH-DSA operations");
        return 0;
    }
    if (vkey == NULL && ctx != NULL && ctx->key != NULL) {
        if (is_sign ? !ctx->key->has_priv : !ctx->key->has_pub) {
            ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
            return 0;
        }
        return slh_dsa_hybrid_set_ctx_params(ctx, params);
    }

    return slh_dsa_hybrid_signverify_msg_init(vctx, vkey, params, is_sign);
}

static int slh_dsa_hybrid_digest_sign_init(void *vctx, const char *mdname,
                                           void *vkey,
                                           const OSSL_PARAM params[])
{
    return slh_dsa_hybrid_digest_signverify_init(vctx, mdname, vkey, params, 1);
}

static int slh_dsa_hybrid_digest_verify_init(void *vctx, const char *mdname,
                                             void *vkey,
                                             const OSSL_PARAM params[])
{
    return slh_dsa_hybrid_digest_signverify_init(vctx, mdname, vkey, params, 0);
}

static int slh_dsa_hybrid_sign(void *vctx, unsigned char *sig, size_t *siglen,
                               size_t sigsize, const unsigned char *msg,
                               size_t msg_len)
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    return ossl_slh_dsa_hybrid_sign(ctx->key, ctx->slh_hctx, ctx->propq,
                                    msg, msg_len,
                                    ctx->context_string, ctx->context_string_len,
                                    ctx->deterministic, sig, siglen, sigsize);
}

static int slh_dsa_hybrid_digest_sign(void *vctx, uint8_t *sig, size_t *siglen,
                                      size_t sigsize, const uint8_t *tbs,
                                      size_t tbslen)
{
    return slh_dsa_hybrid_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}

static int slh_dsa_hybrid_verify(void *vctx, const uint8_t *sig, size_t siglen,
                                 const uint8_t *msg, size_t msg_len)
{
    PROV_SLH_DSA_HYBRID_CTX *ctx = vctx;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    return ossl_slh_dsa_hybrid_verify(ctx->key, ctx->slh_hctx, ctx->propq,
                                      msg, msg_len,
                                      ctx->context_string, ctx->context_string_len,
                                      sig, siglen);
}

static int slh_dsa_hybrid_digest_verify(void *vctx, const uint8_t *sig,
                                        size_t siglen, const uint8_t *tbs,
                                        size_t tbslen)
{
    return slh_dsa_hybrid_verify(vctx, sig, siglen, tbs, tbslen);
}

#define MAKE_HYBRID_SIG_FUNCTIONS(alg, fn)                                                  \
    static OSSL_FUNC_signature_newctx_fn slh_dsa_hybrid_##fn##_newctx;                      \
    static void *slh_dsa_hybrid_##fn##_newctx(void *provctx, const char *propq)             \
    {                                                                                       \
        return slh_dsa_hybrid_newctx(provctx, alg, propq);                                  \
    }                                                                                       \
    const OSSL_DISPATCH ossl_slh_dsa_hybrid_##fn##_signature_functions[] = {                \
        { OSSL_FUNC_SIGNATURE_NEWCTX, (OSSL_FUNC)slh_dsa_hybrid_##fn##_newctx },            \
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (OSSL_FUNC)slh_dsa_hybrid_sign_msg_init }, \
        { OSSL_FUNC_SIGNATURE_SIGN, (OSSL_FUNC)slh_dsa_hybrid_sign },                       \
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,                                          \
          (OSSL_FUNC)slh_dsa_hybrid_verify_msg_init },                                      \
        { OSSL_FUNC_SIGNATURE_VERIFY, (OSSL_FUNC)slh_dsa_hybrid_verify },                   \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,                                             \
          (OSSL_FUNC)slh_dsa_hybrid_digest_sign_init },                                     \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (OSSL_FUNC)slh_dsa_hybrid_digest_sign },         \
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,                                           \
          (OSSL_FUNC)slh_dsa_hybrid_digest_verify_init },                                   \
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (OSSL_FUNC)slh_dsa_hybrid_digest_verify },     \
        { OSSL_FUNC_SIGNATURE_FREECTX, (OSSL_FUNC)slh_dsa_hybrid_freectx },                 \
        { OSSL_FUNC_SIGNATURE_DUPCTX, (OSSL_FUNC)slh_dsa_hybrid_dupctx },                   \
        { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (OSSL_FUNC)slh_dsa_hybrid_set_ctx_params },   \
        { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,                                          \
          (OSSL_FUNC)slh_dsa_hybrid_settable_ctx_params },                                  \
        { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (OSSL_FUNC)slh_dsa_hybrid_get_ctx_params },   \
        { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,                                          \
          (OSSL_FUNC)slh_dsa_hybrid_gettable_ctx_params },                                  \
        OSSL_DISPATCH_END                                                                   \
    }

#if !defined(OPENSSL_NO_ECX)
MAKE_HYBRID_SIG_FUNCTIONS("SLH-DSA-SHA2-128s-Ed25519", sha2_128s_ed25519);
MAKE_HYBRID_SIG_FUNCTIONS("SLH-DSA-SHA2-128f-Ed25519", sha2_128f_ed25519);
MAKE_HYBRID_SIG_FUNCTIONS("SLH-DSA-SHAKE-128s-Ed25519", shake_128s_ed25519);
#endif
#if !defined(OPENSSL_NO_EC)
MAKE_HYBRID_SIG_FUNCTIONS("SLH-DSA-SHA2-128s-ECDSA-P256", sha2_128s_ecdsa_p256);
MAKE_HYBRID_SIG_FUNCTIONS("SLH-DSA-SHA2-128f-ECDSA-P256", sha2_128f_ecdsa_p256);
MAKE_HYBRID_SIG_FUNCTIONS("SLH-DSA-SHA2-192s-ECDSA-P384", sha2_192s_ecdsa_p384);
#endif
#endif /* !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_ECX) */
