/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_SNTRUP761_KEM_H
#define OSSL_PROV_SNTRUP761_KEM_H
#pragma once

#include <openssl/evp.h>
#include "crypto/sntrup761.h"

typedef struct x25519sntrup761_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    SNTRUP761_KEY *skey;
    EVP_PKEY *xkey;
    unsigned int state;
} X25519SNTRUP761_KEY;

#define X25519SNTRUP761_HAVE_NOKEYS 0
#define X25519SNTRUP761_HAVE_PUBKEY 1
#define X25519SNTRUP761_HAVE_PRVKEY 2

#define x25519sntrup761_have_pubkey(key) ((key) != NULL && (key)->state > 0)
#define x25519sntrup761_have_prvkey(key) ((key) != NULL && (key)->state > 1)

#endif /* OSSL_PROV_SNTRUP761_KEM_H */
