/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include "internal/packet.h"
#include "prov/der_slh_dsa_hybrid.h"

#define CASE_OID(nid, name)                \
    case nid:                              \
        alg = ossl_der_oid_##name;         \
        len = sizeof(ossl_der_oid_##name); \
        break

int ossl_DER_w_algorithmIdentifier_SLH_DSA_HYBRID(WPACKET *pkt, int tag,
                                                  const SLH_DSA_HYBRID_KEY *key)
{
    const uint8_t *alg;
    size_t len;
    int nid = ossl_slh_dsa_hybrid_key_get_nid(key);

    switch (nid) {
        CASE_OID(NID_SLH_DSA_SHA2_128s_Ed25519, id_SLH_DSA_SHA2_128s_Ed25519);
        CASE_OID(NID_SLH_DSA_SHA2_128f_Ed25519, id_SLH_DSA_SHA2_128f_Ed25519);
        CASE_OID(NID_SLH_DSA_SHA2_128s_ECDSA_P256, id_SLH_DSA_SHA2_128s_ECDSA_P256);
        CASE_OID(NID_SLH_DSA_SHA2_128f_ECDSA_P256, id_SLH_DSA_SHA2_128f_ECDSA_P256);
        CASE_OID(NID_SLH_DSA_SHAKE_128s_Ed25519, id_SLH_DSA_SHAKE_128s_Ed25519);
        CASE_OID(NID_SLH_DSA_SHA2_192s_ECDSA_P384, id_SLH_DSA_SHA2_192s_ECDSA_P384);
    default:
        return 0;
    }
    return ossl_DER_w_begin_sequence(pkt, tag)
        /* RFC 10073 Section 5.3: parameters MUST be absent */
        && ossl_DER_w_precompiled(pkt, -1, alg, len)
        && ossl_DER_w_end_sequence(pkt, tag);
}
