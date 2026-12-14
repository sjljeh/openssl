/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "crypto/sntrup761.h"

/*
 * Kept in a separate translation unit so compilers (including MSVC with
 * whole-program optimizations) cannot constant-fold away constant-time
 * arithmetic masks in sntrup761.c.
 */
volatile int16_t ossl_sntrup761_int16_optblocker = 0;
volatile int32_t ossl_sntrup761_int32_optblocker = 0;
volatile int64_t ossl_sntrup761_int64_optblocker = 0;
