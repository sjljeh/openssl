/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_SLH_DSA_HYBRID_H
#define OSSL_CRYPTO_SLH_DSA_HYBRID_H
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>
#include "crypto/slh_dsa.h"

/*
 * Composite PQ/T Hybrid SLH-DSA Signature Construction
 * Follows RFC 10073 (Composite ML-DSA) combiner & serialization design:
 *   M' := Prefix || Label || len(ctx) || ctx || PH(M)
 *   Prefix = "CompositeAlgorithmSignatures2025" (32 bytes)
 *   slhSig = SLH-DSA.Sign(slhSK, M', ctx=Label)
 *   tradSig = Trad.Sign(tradSK, M')
 *   Signature = slhSig || tradSig
 *   PublicKey = slhPK || tradPK
 *   PrivateKey = slhSK || tradSK
 */

#define SLH_DSA_HYBRID_PREFIX "CompositeAlgorithmSignatures2025"
#define SLH_DSA_HYBRID_PREFIX_LEN 32
#define SLH_DSA_HYBRID_MAX_CTX_LEN 255
#define SLH_DSA_HYBRID_MAX_LABEL_LEN 64
#define SLH_DSA_HYBRID_MAX_PH_LEN 64
#define SLH_DSA_HYBRID_MAX_MPRIME_LEN \
    (SLH_DSA_HYBRID_PREFIX_LEN + SLH_DSA_HYBRID_MAX_LABEL_LEN + 1 \
     + SLH_DSA_HYBRID_MAX_CTX_LEN + SLH_DSA_HYBRID_MAX_PH_LEN)

typedef enum {
    SLH_HYB_TRAD_ED25519 = 1,
    SLH_HYB_TRAD_ECDSA_P256 = 2,
    SLH_HYB_TRAD_ECDSA_P384 = 3
} SLH_HYB_TRAD_TYPE;

typedef struct slh_dsa_hybrid_params_st {
    const char *alg_name;       /* e.g., "SLH-DSA-SHA2-128s-Ed25519" */
    int nid;                    /* OpenSSL NID */
    const char *slh_alg;        /* e.g., "SLH-DSA-SHA2-128s" */
    size_t slh_pub_len;         /* 32 or 48 */
    size_t slh_priv_len;        /* 64 or 96 */
    size_t slh_sig_len;         /* 7856, 17088, 16224 */
    SLH_HYB_TRAD_TYPE trad_type;
    const char *trad_alg;       /* "ED25519" or "EC" */
    const char *trad_group;     /* NULL for Ed25519, "prime256v1" or "secp384r1" */
    const char *trad_md_name;   /* NULL for Ed25519, "SHA256" or "SHA384" */
    size_t trad_pub_len;        /* 32 (Ed25519), 65 (P-256), 97 (P-384) */
    size_t trad_max_sig_len;    /* 64 (Ed25519), 72 (P-256), 104 (P-384) */
    const char *ph_md_name;     /* "SHA512" or "SHA256" */
    size_t ph_len;              /* 64 or 32 */
    const char *label;          /* RFC 10073 domain separation label */
    size_t sec_bits;            /* 128 or 192 */
    int sec_cat;                /* 1 or 3 */
} SLH_DSA_HYBRID_PARAMS;

typedef struct slh_dsa_hybrid_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const SLH_DSA_HYBRID_PARAMS *params;
    SLH_DSA_KEY *slh_key;
    EVP_PKEY *trad_key;
    int has_pub;
    int has_priv;
} SLH_DSA_HYBRID_KEY;

const SLH_DSA_HYBRID_PARAMS *ossl_slh_dsa_hybrid_params_get(const char *alg);
const SLH_DSA_HYBRID_PARAMS *ossl_slh_dsa_hybrid_params_get_by_nid(int nid);

SLH_DSA_HYBRID_KEY *ossl_slh_dsa_hybrid_key_new(OSSL_LIB_CTX *libctx,
                                                const char *propq,
                                                const char *alg);
void ossl_slh_dsa_hybrid_key_free(SLH_DSA_HYBRID_KEY *key);
SLH_DSA_HYBRID_KEY *ossl_slh_dsa_hybrid_key_dup(const SLH_DSA_HYBRID_KEY *src,
                                                int selection);
int ossl_slh_dsa_hybrid_key_keygen(SLH_DSA_HYBRID_KEY *key);
int ossl_slh_dsa_hybrid_key_has(const SLH_DSA_HYBRID_KEY *key, int selection);
int ossl_slh_dsa_hybrid_key_equal(const SLH_DSA_HYBRID_KEY *a,
                                  const SLH_DSA_HYBRID_KEY *b, int selection);
int ossl_slh_dsa_hybrid_key_validate(const SLH_DSA_HYBRID_KEY *key, int selection);

/* Serialization / Deserialization (RFC 10073 Section 4 format) */
int ossl_slh_dsa_hybrid_set_pub(SLH_DSA_HYBRID_KEY *key,
                                const uint8_t *pub, size_t pub_len);
int ossl_slh_dsa_hybrid_set_priv(SLH_DSA_HYBRID_KEY *key,
                                 const uint8_t *priv, size_t priv_len);
int ossl_slh_dsa_hybrid_serialize_pub(const SLH_DSA_HYBRID_KEY *key,
                                      uint8_t **out, size_t *out_len);
int ossl_slh_dsa_hybrid_serialize_priv(const SLH_DSA_HYBRID_KEY *key,
                                       uint8_t **out, size_t *out_len);

size_t ossl_slh_dsa_hybrid_key_get_pub_len(const SLH_DSA_HYBRID_KEY *key);
size_t ossl_slh_dsa_hybrid_key_get_max_sig_len(const SLH_DSA_HYBRID_KEY *key);
int ossl_slh_dsa_hybrid_key_get_nid(const SLH_DSA_HYBRID_KEY *key);
const char *ossl_slh_dsa_hybrid_key_get_name(const SLH_DSA_HYBRID_KEY *key);

/* Hybrid signing and verification */
int ossl_slh_dsa_hybrid_sign(const SLH_DSA_HYBRID_KEY *key,
                             SLH_DSA_HASH_CTX *slh_hctx,
                             const char *propq,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len,
                             int deterministic,
                             uint8_t *sig, size_t *siglen, size_t sigsize);
int ossl_slh_dsa_hybrid_verify(const SLH_DSA_HYBRID_KEY *key,
                               SLH_DSA_HASH_CTX *slh_hctx,
                               const char *propq,
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *sig, size_t siglen);

#endif /* OSSL_CRYPTO_SLH_DSA_HYBRID_H */
