/*************************************************************************
 * To the extent possible under law, the author(s) have dedicated all    *
 * copyright and related and neighboring rights to the software in this  *
 * file to the public domain worldwide. This software is distributed     *
 * without any warranty. For the CC0 Public Domain Dedication, see       *
 * EXAMPLES_COPYING or https://creativecommons.org/publicdomain/zero/1.0 *
 *************************************************************************/

/** This file demonstrates how to use the nested MuSig module to create a
 *  signature where an inner 2-of-2 group participates as a single key in
 *  an outer 2-of-2 MuSig2 scheme.
 *
 *  WARNING: This module is EXPERIMENTAL. Nested MuSig2 has NOT been formally
 *  analyzed for security. Use at your own risk for experimental purposes only.
 */

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_musig.h>
#include <secp256k1_musig_nested.h>
#include <secp256k1_schnorrsig.h>

#include "examples_util.h"

/* Number of signers in the inner group (Alice and Bob) */
#define N_INNER_SIGNERS 2

/* Create a key pair and store it */
static int create_keypair(const secp256k1_context* ctx, secp256k1_keypair *keypair, secp256k1_pubkey *pubkey) {
    unsigned char seckey[32];

    if (!fill_random(seckey, sizeof(seckey))) {
        printf("Failed to generate randomness\n");
        return 0;
    }
    if (!secp256k1_keypair_create(ctx, keypair, seckey)) {
        return 0;
    }
    if (!secp256k1_keypair_pub(ctx, pubkey, keypair)) {
        return 0;
    }

    secure_erase(seckey, sizeof(seckey));
    return 1;
}

int main(void) {
    secp256k1_context* ctx;
    int i;

    /* Inner group: Alice and Bob */
    secp256k1_keypair inner_keypairs[N_INNER_SIGNERS];
    secp256k1_pubkey inner_pubkeys[N_INNER_SIGNERS];
    const secp256k1_pubkey *inner_pubkeys_ptr[N_INNER_SIGNERS];
    secp256k1_musig_secnonce inner_secnonces[N_INNER_SIGNERS];
    secp256k1_musig_pubnonce inner_pubnonces[N_INNER_SIGNERS];
    const secp256k1_musig_pubnonce *inner_pubnonces_ptr[N_INNER_SIGNERS];
    secp256k1_musig_partial_sig inner_partial_sigs[N_INNER_SIGNERS];
    const secp256k1_musig_partial_sig *inner_partial_sigs_ptr[N_INNER_SIGNERS];

    /* Outer participant: Carol */
    secp256k1_keypair carol_keypair;
    secp256k1_pubkey carol_pubkey;
    secp256k1_musig_secnonce carol_secnonce;
    secp256k1_musig_pubnonce carol_pubnonce;
    secp256k1_musig_partial_sig carol_partial_sig;

    /* Nested key aggregation */
    secp256k1_nested_musig_keyagg_cache nested_cache;
    secp256k1_xonly_pubkey inner_agg_pk;
    secp256k1_pubkey inner_agg_pk_full;

    /* Outer key aggregation */
    secp256k1_musig_keyagg_cache outer_cache;
    secp256k1_xonly_pubkey outer_agg_pk;
    const secp256k1_pubkey *outer_pubkeys_ptr[2];

    /* Nonce aggregation */
    secp256k1_musig_pubnonce inner_agg_pubnonce;
    const secp256k1_musig_pubnonce *outer_pubnonces_ptr[2];
    secp256k1_musig_aggnonce outer_aggnonce;

    /* Sessions */
    secp256k1_musig_session inner_session;
    secp256k1_musig_session carol_session;

    /* Partial signature aggregation */
    secp256k1_musig_partial_sig inner_agg_partial_sig;
    const secp256k1_musig_partial_sig *outer_partial_sigs_ptr[2];

    unsigned char msg[32] = "this_could_be_the_hash_of_a_msg";
    unsigned char sig[64];

    /* Create a secp256k1 context */
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);

    printf("=== Nested MuSig2 Example ===\n");
    printf("Inner group: Alice + Bob (2-of-2)\n");
    printf("Outer group: InnerGroup + Carol (2-of-2)\n\n");

    /* ===== Setup Phase ===== */

    /* Create key pairs for inner signers (Alice and Bob) */
    printf("Creating inner key pairs...");
    fflush(stdout);
    for (i = 0; i < N_INNER_SIGNERS; i++) {
        if (!create_keypair(ctx, &inner_keypairs[i], &inner_pubkeys[i])) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        inner_pubkeys_ptr[i] = &inner_pubkeys[i];
    }
    printf("ok\n");

    /* Create key pair for Carol */
    printf("Creating Carol's key pair...");
    fflush(stdout);
    if (!create_keypair(ctx, &carol_keypair, &carol_pubkey)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Inner key aggregation */
    printf("Aggregating inner keys...");
    fflush(stdout);
    if (!secp256k1_nested_musig_pubkey_agg(ctx, &inner_agg_pk, &nested_cache, inner_pubkeys_ptr, N_INNER_SIGNERS)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    if (!secp256k1_nested_musig_pubkey_get(ctx, &inner_agg_pk_full, &nested_cache)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Outer key aggregation */
    printf("Aggregating outer keys...");
    fflush(stdout);
    outer_pubkeys_ptr[0] = &inner_agg_pk_full;
    outer_pubkeys_ptr[1] = &carol_pubkey;
    if (!secp256k1_musig_pubkey_agg(ctx, &outer_agg_pk, &outer_cache, outer_pubkeys_ptr, 2)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Bind inner group to outer aggregation */
    printf("Binding inner to outer...");
    fflush(stdout);
    if (!secp256k1_nested_musig_bind_to_outer(ctx, &nested_cache, &outer_cache)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* ===== Signing Phase ===== */

    /* Round 1: Nonce generation */
    printf("Generating nonces...");
    fflush(stdout);
    for (i = 0; i < N_INNER_SIGNERS; i++) {
        unsigned char session_secrand[32];
        unsigned char seckey[32];
        if (!fill_random(session_secrand, sizeof(session_secrand))) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        if (!secp256k1_keypair_sec(ctx, seckey, &inner_keypairs[i])) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        if (!secp256k1_musig_nonce_gen(ctx, &inner_secnonces[i], &inner_pubnonces[i],
                                        session_secrand, seckey, &inner_pubkeys[i],
                                        msg, NULL, NULL)) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        inner_pubnonces_ptr[i] = &inner_pubnonces[i];
        inner_partial_sigs_ptr[i] = &inner_partial_sigs[i];
        secure_erase(seckey, sizeof(seckey));
    }
    {
        unsigned char session_secrand[32];
        unsigned char seckey[32];
        if (!fill_random(session_secrand, sizeof(session_secrand))) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        if (!secp256k1_keypair_sec(ctx, seckey, &carol_keypair)) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        if (!secp256k1_musig_nonce_gen(ctx, &carol_secnonce, &carol_pubnonce,
                                        session_secrand, seckey, &carol_pubkey,
                                        msg, &outer_cache, NULL)) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        secure_erase(seckey, sizeof(seckey));
    }
    printf("ok\n");

    /* Inner nonce aggregation */
    printf("Aggregating inner nonces...");
    fflush(stdout);
    if (!secp256k1_nested_musig_nonce_agg(ctx, &inner_agg_pubnonce, inner_pubnonces_ptr, N_INNER_SIGNERS)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Outer nonce aggregation */
    printf("Aggregating outer nonces...");
    fflush(stdout);
    outer_pubnonces_ptr[0] = &inner_agg_pubnonce;
    outer_pubnonces_ptr[1] = &carol_pubnonce;
    if (!secp256k1_musig_nonce_agg(ctx, &outer_aggnonce, outer_pubnonces_ptr, 2)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Round 2: Process nonces and create partial signatures */
    printf("Processing nonces...");
    fflush(stdout);
    if (!secp256k1_nested_musig_nonce_process(ctx, &inner_session, &outer_aggnonce, msg, &nested_cache)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    if (!secp256k1_musig_nonce_process(ctx, &carol_session, &outer_aggnonce, msg, &outer_cache)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    printf("Creating partial signatures...");
    fflush(stdout);
    /* Inner signers create partial signatures */
    for (i = 0; i < N_INNER_SIGNERS; i++) {
        if (!secp256k1_nested_musig_partial_sign(ctx, &inner_partial_sigs[i],
                                                   &inner_secnonces[i],
                                                   &inner_keypairs[i],
                                                   &nested_cache, &inner_session)) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
    }
    /* Carol creates her partial signature */
    if (!secp256k1_musig_partial_sign(ctx, &carol_partial_sig,
                                       &carol_secnonce, &carol_keypair,
                                       &outer_cache, &carol_session)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Verify inner partial signatures (optional but recommended) */
    printf("Verifying inner partial sigs...");
    fflush(stdout);
    for (i = 0; i < N_INNER_SIGNERS; i++) {
        if (!secp256k1_nested_musig_partial_sig_verify(ctx, &inner_partial_sigs[i],
                                                         &inner_pubnonces[i],
                                                         &inner_pubkeys[i],
                                                         &nested_cache, &inner_session)) {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
    }
    printf("ok\n");

    /* Aggregate inner partial signatures */
    printf("Aggregating inner sigs...");
    fflush(stdout);
    if (!secp256k1_nested_musig_partial_sig_agg(ctx, &inner_agg_partial_sig,
                                                  &inner_session,
                                                  inner_partial_sigs_ptr, N_INNER_SIGNERS)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Final signature aggregation */
    printf("Creating final signature...");
    fflush(stdout);
    outer_partial_sigs_ptr[0] = &inner_agg_partial_sig;
    outer_partial_sigs_ptr[1] = &carol_partial_sig;
    if (!secp256k1_musig_partial_sig_agg(ctx, sig, &carol_session, outer_partial_sigs_ptr, 2)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    /* Verify the final signature */
    printf("Verifying final signature...");
    fflush(stdout);
    if (!secp256k1_schnorrsig_verify(ctx, sig, msg, sizeof(msg), &outer_agg_pk)) {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("ok\n");

    printf("\nSuccess! The nested MuSig2 signature is valid.\n");

    /* Clean up */
    for (i = 0; i < N_INNER_SIGNERS; i++) {
        secure_erase(&inner_keypairs[i], sizeof(inner_keypairs[i]));
    }
    secure_erase(&carol_keypair, sizeof(carol_keypair));
    secp256k1_context_destroy(ctx);

    return EXIT_SUCCESS;
}
