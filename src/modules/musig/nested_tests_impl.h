/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_MUSIG_NESTED_TESTS_IMPL_H
#define SECP256K1_MODULE_MUSIG_NESTED_TESTS_IMPL_H

#include <stdlib.h>
#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_extrakeys.h"
#include "../../../include/secp256k1_musig.h"
#include "../../../include/secp256k1_musig_nested.h"

#include "nested.h"
#include "session.h"
#include "keyagg.h"
#include "../../scalar.h"
#include "../../util.h"
#include "../../unit_test.h"

/* Simple 2-of-2 (inner) inside 2-of-2 (outer) nested MuSig2 test */
static void nested_musig_simple_test(void) {
    /* Inner group: Alice and Bob */
    unsigned char sk_inner[2][32];
    secp256k1_keypair keypair_inner[2];
    secp256k1_pubkey pk_inner[2];
    const secp256k1_pubkey *pk_inner_ptr[2];

    /* Outer group: Inner group aggregate + Carol */
    unsigned char sk_carol[32];
    secp256k1_keypair keypair_carol;
    secp256k1_pubkey pk_carol;
    secp256k1_pubkey inner_agg_pk_full;
    const secp256k1_pubkey *pk_outer_ptr[2];

    /* Nested cache for inner group */
    secp256k1_nested_musig_keyagg_cache nested_cache;
    secp256k1_xonly_pubkey inner_agg_pk;

    /* Outer key aggregation */
    secp256k1_musig_keyagg_cache outer_cache;
    secp256k1_xonly_pubkey outer_agg_pk;

    /* Nonces */
    unsigned char session_secrand[3][32];
    secp256k1_musig_secnonce secnonce_inner[2];
    secp256k1_musig_pubnonce pubnonce_inner[2];
    const secp256k1_musig_pubnonce *pubnonce_inner_ptr[2];
    secp256k1_musig_pubnonce inner_agg_pubnonce;

    secp256k1_musig_secnonce secnonce_carol;
    secp256k1_musig_pubnonce pubnonce_carol;
    const secp256k1_musig_pubnonce *pubnonce_outer_ptr[2];
    secp256k1_musig_aggnonce outer_aggnonce;

    /* Sessions */
    secp256k1_musig_session session_inner;
    secp256k1_musig_session session_carol;

    /* Partial signatures */
    secp256k1_musig_partial_sig partial_sig_inner[2];
    const secp256k1_musig_partial_sig *partial_sig_inner_ptr[2];
    secp256k1_musig_partial_sig inner_agg_partial_sig;
    secp256k1_musig_partial_sig partial_sig_carol;
    const secp256k1_musig_partial_sig *partial_sig_outer_ptr[2];

    unsigned char msg[32];
    unsigned char final_sig[64];
    int i;

    testrand256(msg);

    /* Generate inner group keys */
    for (i = 0; i < 2; i++) {
        testrand256(sk_inner[i]);
        CHECK(secp256k1_keypair_create(CTX, &keypair_inner[i], sk_inner[i]));
        CHECK(secp256k1_keypair_pub(CTX, &pk_inner[i], &keypair_inner[i]));
        pk_inner_ptr[i] = &pk_inner[i];
    }

    /* Generate Carol's key */
    testrand256(sk_carol);
    CHECK(secp256k1_keypair_create(CTX, &keypair_carol, sk_carol));
    CHECK(secp256k1_keypair_pub(CTX, &pk_carol, &keypair_carol));

    /* Step 1: Inner key aggregation */
    CHECK(secp256k1_nested_musig_pubkey_agg(CTX, &inner_agg_pk, &nested_cache, pk_inner_ptr, 2) == 1);
    CHECK(secp256k1_nested_musig_pubkey_get(CTX, &inner_agg_pk_full, &nested_cache) == 1);

    /* Step 2: Outer key aggregation */
    pk_outer_ptr[0] = &inner_agg_pk_full;
    pk_outer_ptr[1] = &pk_carol;
    CHECK(secp256k1_musig_pubkey_agg(CTX, &outer_agg_pk, &outer_cache, pk_outer_ptr, 2) == 1);

    /* Step 3: Bind inner group to outer */
    CHECK(secp256k1_nested_musig_bind_to_outer(CTX, &nested_cache, &outer_cache) == 1);

    /* Step 4: Generate nonces */
    for (i = 0; i < 2; i++) {
        testrand256(session_secrand[i]);
        CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_inner[i], &pubnonce_inner[i],
                                        session_secrand[i], sk_inner[i], &pk_inner[i],
                                        msg, NULL, NULL) == 1);
        pubnonce_inner_ptr[i] = &pubnonce_inner[i];
        partial_sig_inner_ptr[i] = &partial_sig_inner[i];
    }

    testrand256(session_secrand[2]);
    CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_carol, &pubnonce_carol,
                                    session_secrand[2], sk_carol, &pk_carol,
                                    msg, &outer_cache, NULL) == 1);

    /* Step 5: Aggregate inner nonces */
    CHECK(secp256k1_nested_musig_nonce_agg(CTX, &inner_agg_pubnonce, pubnonce_inner_ptr, 2) == 1);

    /* Step 6: Aggregate outer nonces */
    pubnonce_outer_ptr[0] = &inner_agg_pubnonce;
    pubnonce_outer_ptr[1] = &pubnonce_carol;
    CHECK(secp256k1_musig_nonce_agg(CTX, &outer_aggnonce, pubnonce_outer_ptr, 2) == 1);

    /* Step 7: Process nonces */
    CHECK(secp256k1_nested_musig_nonce_process(CTX, &session_inner, &outer_aggnonce, msg, &nested_cache) == 1);
    CHECK(secp256k1_musig_nonce_process(CTX, &session_carol, &outer_aggnonce, msg, &outer_cache) == 1);

    /* Step 8: Create partial signatures */
    for (i = 0; i < 2; i++) {
        CHECK(secp256k1_nested_musig_partial_sign(CTX, &partial_sig_inner[i], &secnonce_inner[i],
                                                   &keypair_inner[i], &nested_cache, &session_inner) == 1);
    }
    CHECK(secp256k1_musig_partial_sign(CTX, &partial_sig_carol, &secnonce_carol,
                                       &keypair_carol, &outer_cache, &session_carol) == 1);

    /* Step 9: Verify inner partial signatures */
    for (i = 0; i < 2; i++) {
        CHECK(secp256k1_nested_musig_partial_sig_verify(CTX, &partial_sig_inner[i],
                                                         &pubnonce_inner[i], &pk_inner[i],
                                                         &nested_cache, &session_inner) == 1);
    }

    /* Step 10: Aggregate inner partial signatures */
    CHECK(secp256k1_nested_musig_partial_sig_agg(CTX, &inner_agg_partial_sig, &session_inner,
                                                  partial_sig_inner_ptr, 2) == 1);

    /* Step 11: Aggregate outer partial signatures */
    partial_sig_outer_ptr[0] = &inner_agg_partial_sig;
    partial_sig_outer_ptr[1] = &partial_sig_carol;
    CHECK(secp256k1_musig_partial_sig_agg(CTX, final_sig, &session_carol, partial_sig_outer_ptr, 2) == 1);

    /* Step 12: Verify final signature */
    CHECK(secp256k1_schnorrsig_verify(CTX, final_sig, msg, sizeof(msg), &outer_agg_pk) == 1);
}

/* Test nested MuSig2 with inner tweaking */
static void nested_musig_inner_tweak_test(void) {
    unsigned char sk_inner[2][32];
    secp256k1_keypair keypair_inner[2];
    secp256k1_pubkey pk_inner[2];
    const secp256k1_pubkey *pk_inner_ptr[2];

    unsigned char sk_carol[32];
    secp256k1_keypair keypair_carol;
    secp256k1_pubkey pk_carol;
    secp256k1_pubkey inner_agg_pk_full;
    const secp256k1_pubkey *pk_outer_ptr[2];

    secp256k1_nested_musig_keyagg_cache nested_cache;
    secp256k1_xonly_pubkey inner_agg_pk;
    unsigned char inner_tweak[32];

    secp256k1_musig_keyagg_cache outer_cache;
    secp256k1_xonly_pubkey outer_agg_pk;

    unsigned char session_secrand[3][32];
    secp256k1_musig_secnonce secnonce_inner[2];
    secp256k1_musig_pubnonce pubnonce_inner[2];
    const secp256k1_musig_pubnonce *pubnonce_inner_ptr[2];
    secp256k1_musig_pubnonce inner_agg_pubnonce;

    secp256k1_musig_secnonce secnonce_carol;
    secp256k1_musig_pubnonce pubnonce_carol;
    const secp256k1_musig_pubnonce *pubnonce_outer_ptr[2];
    secp256k1_musig_aggnonce outer_aggnonce;

    secp256k1_musig_session session_inner;
    secp256k1_musig_session session_carol;

    secp256k1_musig_partial_sig partial_sig_inner[2];
    const secp256k1_musig_partial_sig *partial_sig_inner_ptr[2];
    secp256k1_musig_partial_sig inner_agg_partial_sig;
    secp256k1_musig_partial_sig partial_sig_carol;
    const secp256k1_musig_partial_sig *partial_sig_outer_ptr[2];

    unsigned char msg[32];
    unsigned char final_sig[64];
    int i;

    testrand256(msg);
    testrand256(inner_tweak);

    /* Generate keys */
    for (i = 0; i < 2; i++) {
        testrand256(sk_inner[i]);
        CHECK(secp256k1_keypair_create(CTX, &keypair_inner[i], sk_inner[i]));
        CHECK(secp256k1_keypair_pub(CTX, &pk_inner[i], &keypair_inner[i]));
        pk_inner_ptr[i] = &pk_inner[i];
    }

    testrand256(sk_carol);
    CHECK(secp256k1_keypair_create(CTX, &keypair_carol, sk_carol));
    CHECK(secp256k1_keypair_pub(CTX, &pk_carol, &keypair_carol));

    /* Inner key aggregation with tweak */
    CHECK(secp256k1_nested_musig_pubkey_agg(CTX, &inner_agg_pk, &nested_cache, pk_inner_ptr, 2) == 1);
    CHECK(secp256k1_nested_musig_pubkey_xonly_tweak_add(CTX, NULL, &nested_cache, inner_tweak) == 1);
    CHECK(secp256k1_nested_musig_pubkey_get(CTX, &inner_agg_pk_full, &nested_cache) == 1);

    /* Outer key aggregation */
    pk_outer_ptr[0] = &inner_agg_pk_full;
    pk_outer_ptr[1] = &pk_carol;
    CHECK(secp256k1_musig_pubkey_agg(CTX, &outer_agg_pk, &outer_cache, pk_outer_ptr, 2) == 1);

    /* Bind and complete signing */
    CHECK(secp256k1_nested_musig_bind_to_outer(CTX, &nested_cache, &outer_cache) == 1);

    for (i = 0; i < 2; i++) {
        testrand256(session_secrand[i]);
        CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_inner[i], &pubnonce_inner[i],
                                        session_secrand[i], sk_inner[i], &pk_inner[i],
                                        msg, NULL, NULL) == 1);
        pubnonce_inner_ptr[i] = &pubnonce_inner[i];
        partial_sig_inner_ptr[i] = &partial_sig_inner[i];
    }

    testrand256(session_secrand[2]);
    CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_carol, &pubnonce_carol,
                                    session_secrand[2], sk_carol, &pk_carol,
                                    msg, &outer_cache, NULL) == 1);

    CHECK(secp256k1_nested_musig_nonce_agg(CTX, &inner_agg_pubnonce, pubnonce_inner_ptr, 2) == 1);

    pubnonce_outer_ptr[0] = &inner_agg_pubnonce;
    pubnonce_outer_ptr[1] = &pubnonce_carol;
    CHECK(secp256k1_musig_nonce_agg(CTX, &outer_aggnonce, pubnonce_outer_ptr, 2) == 1);

    CHECK(secp256k1_nested_musig_nonce_process(CTX, &session_inner, &outer_aggnonce, msg, &nested_cache) == 1);
    CHECK(secp256k1_musig_nonce_process(CTX, &session_carol, &outer_aggnonce, msg, &outer_cache) == 1);

    for (i = 0; i < 2; i++) {
        CHECK(secp256k1_nested_musig_partial_sign(CTX, &partial_sig_inner[i], &secnonce_inner[i],
                                                   &keypair_inner[i], &nested_cache, &session_inner) == 1);
    }
    CHECK(secp256k1_musig_partial_sign(CTX, &partial_sig_carol, &secnonce_carol,
                                       &keypair_carol, &outer_cache, &session_carol) == 1);

    CHECK(secp256k1_nested_musig_partial_sig_agg(CTX, &inner_agg_partial_sig, &session_inner,
                                                  partial_sig_inner_ptr, 2) == 1);

    partial_sig_outer_ptr[0] = &inner_agg_partial_sig;
    partial_sig_outer_ptr[1] = &partial_sig_carol;
    CHECK(secp256k1_musig_partial_sig_agg(CTX, final_sig, &session_carol, partial_sig_outer_ptr, 2) == 1);

    CHECK(secp256k1_schnorrsig_verify(CTX, final_sig, msg, sizeof(msg), &outer_agg_pk) == 1);
}

/* Test nested MuSig2 with outer tweaking */
static void nested_musig_outer_tweak_test(void) {
    unsigned char sk_inner[2][32];
    secp256k1_keypair keypair_inner[2];
    secp256k1_pubkey pk_inner[2];
    const secp256k1_pubkey *pk_inner_ptr[2];

    unsigned char sk_carol[32];
    secp256k1_keypair keypair_carol;
    secp256k1_pubkey pk_carol;
    secp256k1_pubkey inner_agg_pk_full;
    const secp256k1_pubkey *pk_outer_ptr[2];

    secp256k1_nested_musig_keyagg_cache nested_cache;
    secp256k1_xonly_pubkey inner_agg_pk;
    unsigned char outer_tweak[32];

    secp256k1_musig_keyagg_cache outer_cache;
    secp256k1_xonly_pubkey outer_agg_pk;

    unsigned char session_secrand[3][32];
    secp256k1_musig_secnonce secnonce_inner[2];
    secp256k1_musig_pubnonce pubnonce_inner[2];
    const secp256k1_musig_pubnonce *pubnonce_inner_ptr[2];
    secp256k1_musig_pubnonce inner_agg_pubnonce;

    secp256k1_musig_secnonce secnonce_carol;
    secp256k1_musig_pubnonce pubnonce_carol;
    const secp256k1_musig_pubnonce *pubnonce_outer_ptr[2];
    secp256k1_musig_aggnonce outer_aggnonce;

    secp256k1_musig_session session_inner;
    secp256k1_musig_session session_carol;

    secp256k1_musig_partial_sig partial_sig_inner[2];
    const secp256k1_musig_partial_sig *partial_sig_inner_ptr[2];
    secp256k1_musig_partial_sig inner_agg_partial_sig;
    secp256k1_musig_partial_sig partial_sig_carol;
    const secp256k1_musig_partial_sig *partial_sig_outer_ptr[2];

    unsigned char msg[32];
    unsigned char final_sig[64];
    int i;

    testrand256(msg);
    testrand256(outer_tweak);

    /* Generate keys */
    for (i = 0; i < 2; i++) {
        testrand256(sk_inner[i]);
        CHECK(secp256k1_keypair_create(CTX, &keypair_inner[i], sk_inner[i]));
        CHECK(secp256k1_keypair_pub(CTX, &pk_inner[i], &keypair_inner[i]));
        pk_inner_ptr[i] = &pk_inner[i];
    }

    testrand256(sk_carol);
    CHECK(secp256k1_keypair_create(CTX, &keypair_carol, sk_carol));
    CHECK(secp256k1_keypair_pub(CTX, &pk_carol, &keypair_carol));

    /* Inner key aggregation */
    CHECK(secp256k1_nested_musig_pubkey_agg(CTX, &inner_agg_pk, &nested_cache, pk_inner_ptr, 2) == 1);
    CHECK(secp256k1_nested_musig_pubkey_get(CTX, &inner_agg_pk_full, &nested_cache) == 1);

    /* Outer key aggregation with tweak */
    pk_outer_ptr[0] = &inner_agg_pk_full;
    pk_outer_ptr[1] = &pk_carol;
    CHECK(secp256k1_musig_pubkey_agg(CTX, &outer_agg_pk, &outer_cache, pk_outer_ptr, 2) == 1);
    CHECK(secp256k1_musig_pubkey_xonly_tweak_add(CTX, NULL, &outer_cache, outer_tweak) == 1);

    /* Bind to outer - this copies the tweaked outer_pk and outer_tweak from outer_cache */
    CHECK(secp256k1_nested_musig_bind_to_outer(CTX, &nested_cache, &outer_cache) == 1);
    /* No need to call nested_musig_outer_xonly_tweak_add - bind_to_outer already
     * copies the tweak state from outer_cache. */

    for (i = 0; i < 2; i++) {
        testrand256(session_secrand[i]);
        CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_inner[i], &pubnonce_inner[i],
                                        session_secrand[i], sk_inner[i], &pk_inner[i],
                                        msg, NULL, NULL) == 1);
        pubnonce_inner_ptr[i] = &pubnonce_inner[i];
        partial_sig_inner_ptr[i] = &partial_sig_inner[i];
    }

    testrand256(session_secrand[2]);
    CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_carol, &pubnonce_carol,
                                    session_secrand[2], sk_carol, &pk_carol,
                                    msg, &outer_cache, NULL) == 1);

    CHECK(secp256k1_nested_musig_nonce_agg(CTX, &inner_agg_pubnonce, pubnonce_inner_ptr, 2) == 1);

    pubnonce_outer_ptr[0] = &inner_agg_pubnonce;
    pubnonce_outer_ptr[1] = &pubnonce_carol;
    CHECK(secp256k1_musig_nonce_agg(CTX, &outer_aggnonce, pubnonce_outer_ptr, 2) == 1);

    CHECK(secp256k1_nested_musig_nonce_process(CTX, &session_inner, &outer_aggnonce, msg, &nested_cache) == 1);
    CHECK(secp256k1_musig_nonce_process(CTX, &session_carol, &outer_aggnonce, msg, &outer_cache) == 1);

    for (i = 0; i < 2; i++) {
        CHECK(secp256k1_nested_musig_partial_sign(CTX, &partial_sig_inner[i], &secnonce_inner[i],
                                                   &keypair_inner[i], &nested_cache, &session_inner) == 1);
    }
    CHECK(secp256k1_musig_partial_sign(CTX, &partial_sig_carol, &secnonce_carol,
                                       &keypair_carol, &outer_cache, &session_carol) == 1);

    CHECK(secp256k1_nested_musig_partial_sig_agg(CTX, &inner_agg_partial_sig, &session_inner,
                                                  partial_sig_inner_ptr, 2) == 1);

    partial_sig_outer_ptr[0] = &inner_agg_partial_sig;
    partial_sig_outer_ptr[1] = &partial_sig_carol;
    CHECK(secp256k1_musig_partial_sig_agg(CTX, final_sig, &session_carol, partial_sig_outer_ptr, 2) == 1);

    /* Get the tweaked outer key for verification */
    {
        secp256k1_pubkey tweaked_outer_pk;
        secp256k1_xonly_pubkey tweaked_outer_xonly;
        CHECK(secp256k1_musig_pubkey_get(CTX, &tweaked_outer_pk, &outer_cache) == 1);
        CHECK(secp256k1_xonly_pubkey_from_pubkey(CTX, &tweaked_outer_xonly, NULL, &tweaked_outer_pk) == 1);
        CHECK(secp256k1_schnorrsig_verify(CTX, final_sig, msg, sizeof(msg), &tweaked_outer_xonly) == 1);
    }
}

/* Run nested MuSig2 simple test multiple times to hit different parity combinations */
static void nested_musig_randomized_test(void) {
    int i;
    for (i = 0; i < 10; i++) {
        nested_musig_simple_test();
    }
}

/* Test single inner signer (degenerate case) */
static void nested_musig_single_inner_test(void) {
    unsigned char sk_inner[32];
    secp256k1_keypair keypair_inner;
    secp256k1_pubkey pk_inner;
    const secp256k1_pubkey *pk_inner_ptr[1];

    unsigned char sk_carol[32];
    secp256k1_keypair keypair_carol;
    secp256k1_pubkey pk_carol;
    secp256k1_pubkey inner_agg_pk_full;
    const secp256k1_pubkey *pk_outer_ptr[2];

    secp256k1_nested_musig_keyagg_cache nested_cache;
    secp256k1_xonly_pubkey inner_agg_pk;

    secp256k1_musig_keyagg_cache outer_cache;
    secp256k1_xonly_pubkey outer_agg_pk;

    unsigned char session_secrand[2][32];
    secp256k1_musig_secnonce secnonce_inner;
    secp256k1_musig_pubnonce pubnonce_inner;
    const secp256k1_musig_pubnonce *pubnonce_inner_ptr[1];
    secp256k1_musig_pubnonce inner_agg_pubnonce;

    secp256k1_musig_secnonce secnonce_carol;
    secp256k1_musig_pubnonce pubnonce_carol;
    const secp256k1_musig_pubnonce *pubnonce_outer_ptr[2];
    secp256k1_musig_aggnonce outer_aggnonce;

    secp256k1_musig_session session_inner;
    secp256k1_musig_session session_carol;

    secp256k1_musig_partial_sig partial_sig_inner;
    const secp256k1_musig_partial_sig *partial_sig_inner_ptr[1];
    secp256k1_musig_partial_sig inner_agg_partial_sig;
    secp256k1_musig_partial_sig partial_sig_carol;
    const secp256k1_musig_partial_sig *partial_sig_outer_ptr[2];

    unsigned char msg[32];
    unsigned char final_sig[64];

    testrand256(msg);

    /* Generate keys */
    testrand256(sk_inner);
    CHECK(secp256k1_keypair_create(CTX, &keypair_inner, sk_inner));
    CHECK(secp256k1_keypair_pub(CTX, &pk_inner, &keypair_inner));
    pk_inner_ptr[0] = &pk_inner;

    testrand256(sk_carol);
    CHECK(secp256k1_keypair_create(CTX, &keypair_carol, sk_carol));
    CHECK(secp256k1_keypair_pub(CTX, &pk_carol, &keypair_carol));

    /* Inner key aggregation with single key */
    CHECK(secp256k1_nested_musig_pubkey_agg(CTX, &inner_agg_pk, &nested_cache, pk_inner_ptr, 1) == 1);
    CHECK(secp256k1_nested_musig_pubkey_get(CTX, &inner_agg_pk_full, &nested_cache) == 1);

    /* Outer key aggregation */
    pk_outer_ptr[0] = &inner_agg_pk_full;
    pk_outer_ptr[1] = &pk_carol;
    CHECK(secp256k1_musig_pubkey_agg(CTX, &outer_agg_pk, &outer_cache, pk_outer_ptr, 2) == 1);

    CHECK(secp256k1_nested_musig_bind_to_outer(CTX, &nested_cache, &outer_cache) == 1);

    testrand256(session_secrand[0]);
    CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_inner, &pubnonce_inner,
                                    session_secrand[0], sk_inner, &pk_inner,
                                    msg, NULL, NULL) == 1);
    pubnonce_inner_ptr[0] = &pubnonce_inner;

    testrand256(session_secrand[1]);
    CHECK(secp256k1_musig_nonce_gen(CTX, &secnonce_carol, &pubnonce_carol,
                                    session_secrand[1], sk_carol, &pk_carol,
                                    msg, &outer_cache, NULL) == 1);

    CHECK(secp256k1_nested_musig_nonce_agg(CTX, &inner_agg_pubnonce, pubnonce_inner_ptr, 1) == 1);

    pubnonce_outer_ptr[0] = &inner_agg_pubnonce;
    pubnonce_outer_ptr[1] = &pubnonce_carol;
    CHECK(secp256k1_musig_nonce_agg(CTX, &outer_aggnonce, pubnonce_outer_ptr, 2) == 1);

    CHECK(secp256k1_nested_musig_nonce_process(CTX, &session_inner, &outer_aggnonce, msg, &nested_cache) == 1);
    CHECK(secp256k1_musig_nonce_process(CTX, &session_carol, &outer_aggnonce, msg, &outer_cache) == 1);

    CHECK(secp256k1_nested_musig_partial_sign(CTX, &partial_sig_inner, &secnonce_inner,
                                               &keypair_inner, &nested_cache, &session_inner) == 1);
    CHECK(secp256k1_musig_partial_sign(CTX, &partial_sig_carol, &secnonce_carol,
                                       &keypair_carol, &outer_cache, &session_carol) == 1);

    partial_sig_inner_ptr[0] = &partial_sig_inner;
    CHECK(secp256k1_nested_musig_partial_sig_agg(CTX, &inner_agg_partial_sig, &session_inner,
                                                  partial_sig_inner_ptr, 1) == 1);

    partial_sig_outer_ptr[0] = &inner_agg_partial_sig;
    partial_sig_outer_ptr[1] = &partial_sig_carol;
    CHECK(secp256k1_musig_partial_sig_agg(CTX, final_sig, &session_carol, partial_sig_outer_ptr, 2) == 1);

    CHECK(secp256k1_schnorrsig_verify(CTX, final_sig, msg, sizeof(msg), &outer_agg_pk) == 1);
}

static void run_nested_musig_tests(void) {
    nested_musig_simple_test();
    nested_musig_inner_tweak_test();
    nested_musig_outer_tweak_test();
    nested_musig_randomized_test();
    nested_musig_single_inner_test();
}

#endif /* SECP256K1_MODULE_MUSIG_NESTED_TESTS_IMPL_H */
