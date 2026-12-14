/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_SNTRUP761_H
#define OSSL_CRYPTO_SNTRUP761_H
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <openssl/types.h>

#define SNTRUP761_PUBLICKEYBYTES    1158
#define SNTRUP761_SECRETKEYBYTES    1763
#define SNTRUP761_CIPHERTEXTBYTES   1039
#define SNTRUP761_SHAREDSECRETBYTES 32
#define SNTRUP761_SECBITS           192
#define SNTRUP761_SECCAT            3

/* Hybrid X25519 + sntrup761 sizes (matches RFC 9941 wire order: sntrup761 || X25519) */
#define X25519SNTRUP761_PUBLICKEYBYTES    (SNTRUP761_PUBLICKEYBYTES + 32)
#define X25519SNTRUP761_SECRETKEYBYTES    (SNTRUP761_SECRETKEYBYTES + 32)
#define X25519SNTRUP761_CIPHERTEXTBYTES   (SNTRUP761_CIPHERTEXTBYTES + 32)
#define X25519SNTRUP761_SHAREDSECRETBYTES (SNTRUP761_SHAREDSECRETBYTES + 32)

typedef struct sntrup761_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    uint8_t *pub;   /* SNTRUP761_PUBLICKEYBYTES when present */
    uint8_t *priv;  /* SNTRUP761_SECRETKEYBYTES when present */
} SNTRUP761_KEY;

/* Low-level constant-time sntrup761 KEM primitives */
int ossl_sntrup761_keypair(OSSL_LIB_CTX *libctx, const char *propq,
                           uint8_t *pk, uint8_t *sk);
int ossl_sntrup761_enc(OSSL_LIB_CTX *libctx, const char *propq,
                       uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int ossl_sntrup761_dec(OSSL_LIB_CTX *libctx, const char *propq,
                       uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* Key object lifecycle */
SNTRUP761_KEY *ossl_sntrup761_key_new(OSSL_LIB_CTX *libctx, const char *propq);
void ossl_sntrup761_key_free(SNTRUP761_KEY *key);
SNTRUP761_KEY *ossl_sntrup761_key_dup(const SNTRUP761_KEY *src, int selection);
int ossl_sntrup761_key_keygen(SNTRUP761_KEY *key);
int ossl_sntrup761_key_set_pub(SNTRUP761_KEY *key, const uint8_t *pub, size_t len);
int ossl_sntrup761_key_set_priv(SNTRUP761_KEY *key, const uint8_t *priv, size_t len);
int ossl_sntrup761_key_has_pub(const SNTRUP761_KEY *key);
int ossl_sntrup761_key_has_priv(const SNTRUP761_KEY *key);
int ossl_sntrup761_key_equal(const SNTRUP761_KEY *a, const SNTRUP761_KEY *b,
                             int selection);
int ossl_sntrup761_key_validate(const SNTRUP761_KEY *key, int selection);

/* Constant-time optimization blockers (defined in sntrup761_optblocker.c) */
extern volatile int16_t ossl_sntrup761_int16_optblocker;
extern volatile int32_t ossl_sntrup761_int32_optblocker;
extern volatile int64_t ossl_sntrup761_int64_optblocker;

#endif /* OSSL_CRYPTO_SNTRUP761_H */
