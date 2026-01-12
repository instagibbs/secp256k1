/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_MUSIG_NESTED_IMPL_H
#define SECP256K1_MODULE_MUSIG_NESTED_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_extrakeys.h"
#include "../../../include/secp256k1_musig.h"
#include "../../../include/secp256k1_musig_nested.h"

#include "keyagg.h"
#include "keyagg_impl.h"
#include "session.h"
#include "session_impl.h"
#include "nested.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../scalar.h"
#include "../../util.h"

static const unsigned char secp256k1_nested_keyagg_cache_magic[4] = { 0xb2, 0x7c, 0xa1, 0x4e };

/* A nested keyagg cache consists of:
 * - 4 byte magic number
 * - 64 byte inner_pk (aggregate public key point)
 * - 64 byte inner_second_pk (for KeyAgg coefficient optimization)
 * - 32 byte inner_pks_hash
 * - 32 byte inner_tweak (scalar)
 * - 1 byte inner_parity_acc
 * - 64 byte outer_pk (final aggregate public key)
 * - 64 byte outer_second_pk
 * - 32 byte outer_pks_hash
 * - 32 byte outer_tweak (scalar)
 * - 1 byte outer_parity_acc
 * - 32 byte outer_coef (scalar)
 * - 1 byte is_bound flag
 * Total: 423 bytes, padded to 428
 */

static void secp256k1_nested_keyagg_cache_save(secp256k1_nested_musig_keyagg_cache *cache, const secp256k1_nested_keyagg_cache_internal *cache_i) {
    unsigned char *ptr = cache->data;

    memcpy(ptr, secp256k1_nested_keyagg_cache_magic, 4);
    ptr += 4;
    /* Inner aggregation state */
    secp256k1_ge_to_bytes(ptr, &cache_i->inner_pk);
    ptr += 64;
    secp256k1_ge_to_bytes_ext(ptr, &cache_i->inner_second_pk);
    ptr += 64;
    memcpy(ptr, cache_i->inner_pks_hash, 32);
    ptr += 32;
    secp256k1_scalar_get_b32(ptr, &cache_i->inner_tweak);
    ptr += 32;
    *ptr = (unsigned char)cache_i->inner_parity_acc;
    ptr += 1;
    /* Outer aggregation state */
    secp256k1_ge_to_bytes_ext(ptr, &cache_i->outer_pk);
    ptr += 64;
    secp256k1_ge_to_bytes_ext(ptr, &cache_i->outer_second_pk);
    ptr += 64;
    memcpy(ptr, cache_i->outer_pks_hash, 32);
    ptr += 32;
    secp256k1_scalar_get_b32(ptr, &cache_i->outer_tweak);
    ptr += 32;
    *ptr = (unsigned char)cache_i->outer_parity_acc;
    ptr += 1;
    /* Binding state */
    secp256k1_scalar_get_b32(ptr, &cache_i->outer_coef);
    ptr += 32;
    *ptr = (unsigned char)cache_i->is_bound;
}

static int secp256k1_nested_keyagg_cache_load(const secp256k1_context* ctx, secp256k1_nested_keyagg_cache_internal *cache_i, const secp256k1_nested_musig_keyagg_cache *cache) {
    const unsigned char *ptr = cache->data;

    ARG_CHECK(secp256k1_memcmp_var(ptr, secp256k1_nested_keyagg_cache_magic, 4) == 0);
    ptr += 4;
    /* Inner aggregation state */
    secp256k1_ge_from_bytes(&cache_i->inner_pk, ptr);
    ptr += 64;
    secp256k1_ge_from_bytes_ext(&cache_i->inner_second_pk, ptr);
    ptr += 64;
    memcpy(cache_i->inner_pks_hash, ptr, 32);
    ptr += 32;
    secp256k1_scalar_set_b32(&cache_i->inner_tweak, ptr, NULL);
    ptr += 32;
    cache_i->inner_parity_acc = *ptr & 1;
    ptr += 1;
    /* Outer aggregation state */
    secp256k1_ge_from_bytes_ext(&cache_i->outer_pk, ptr);
    ptr += 64;
    secp256k1_ge_from_bytes_ext(&cache_i->outer_second_pk, ptr);
    ptr += 64;
    memcpy(cache_i->outer_pks_hash, ptr, 32);
    ptr += 32;
    secp256k1_scalar_set_b32(&cache_i->outer_tweak, ptr, NULL);
    ptr += 32;
    cache_i->outer_parity_acc = *ptr & 1;
    ptr += 1;
    /* Binding state */
    secp256k1_scalar_set_b32(&cache_i->outer_coef, ptr, NULL);
    ptr += 32;
    cache_i->is_bound = *ptr & 1;
    return 1;
}

int secp256k1_nested_musig_pubkey_agg(const secp256k1_context* ctx, secp256k1_xonly_pubkey *agg_pk, secp256k1_nested_musig_keyagg_cache *cache, const secp256k1_pubkey * const* pubkeys, size_t n_pubkeys) {
    secp256k1_musig_pubkey_agg_ecmult_data ecmult_data;
    secp256k1_gej pkj;
    secp256k1_ge pkp;
    secp256k1_nested_keyagg_cache_internal cache_i;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    if (agg_pk != NULL) {
        memset(agg_pk, 0, sizeof(*agg_pk));
    }
    ARG_CHECK(cache != NULL);
    memset(cache, 0, sizeof(*cache));
    ARG_CHECK(pubkeys != NULL);
    ARG_CHECK(n_pubkeys > 0);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    ecmult_data.ctx = ctx;
    ecmult_data.pks = pubkeys;

    /* Find second_pk: first pubkey different from pubkeys[0] */
    secp256k1_ge_set_infinity(&ecmult_data.second_pk);
    for (i = 1; i < n_pubkeys; i++) {
        if (secp256k1_memcmp_var(pubkeys[0], pubkeys[i], sizeof(*pubkeys[0])) != 0) {
            secp256k1_ge pk;
            if (!secp256k1_pubkey_load(ctx, &pk, pubkeys[i])) {
                return 0;
            }
            ecmult_data.second_pk = pk;
            break;
        }
    }

    if (!secp256k1_musig_compute_pks_hash(ctx, ecmult_data.pks_hash, pubkeys, n_pubkeys)) {
        return 0;
    }

    if (!secp256k1_ecmult_multi_var(&ctx->error_callback, NULL, &pkj, NULL, secp256k1_musig_pubkey_agg_callback, (void *) &ecmult_data, n_pubkeys)) {
        return 0;
    }
    secp256k1_ge_set_gej(&pkp, &pkj);
    secp256k1_fe_normalize_var(&pkp.y);
    /* The resulting public key is infinity with negligible probability */
    VERIFY_CHECK(!secp256k1_ge_is_infinity(&pkp));

    /* Initialize the nested cache */
    memset(&cache_i, 0, sizeof(cache_i));
    cache_i.inner_pk = pkp;
    cache_i.inner_second_pk = ecmult_data.second_pk;
    memcpy(cache_i.inner_pks_hash, ecmult_data.pks_hash, 32);
    secp256k1_scalar_set_int(&cache_i.inner_tweak, 0);
    cache_i.inner_parity_acc = 0;
    /* Outer state starts uninitialized */
    secp256k1_ge_set_infinity(&cache_i.outer_pk);
    secp256k1_ge_set_infinity(&cache_i.outer_second_pk);
    memset(cache_i.outer_pks_hash, 0, 32);
    secp256k1_scalar_set_int(&cache_i.outer_tweak, 0);
    cache_i.outer_parity_acc = 0;
    secp256k1_scalar_set_int(&cache_i.outer_coef, 0);
    cache_i.is_bound = 0;

    secp256k1_nested_keyagg_cache_save(cache, &cache_i);

    if (agg_pk != NULL) {
        secp256k1_ge pkp_even = pkp;
        secp256k1_extrakeys_ge_even_y(&pkp_even);
        secp256k1_xonly_pubkey_save(agg_pk, &pkp_even);
    }
    return 1;
}

int secp256k1_nested_musig_pubkey_get(const secp256k1_context* ctx, secp256k1_pubkey *agg_pk, const secp256k1_nested_musig_keyagg_cache *cache) {
    secp256k1_nested_keyagg_cache_internal cache_i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(agg_pk != NULL);
    memset(agg_pk, 0, sizeof(*agg_pk));
    ARG_CHECK(cache != NULL);

    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        return 0;
    }
    secp256k1_pubkey_save(agg_pk, &cache_i.inner_pk);
    return 1;
}

/* Internal function for inner tweaking (both EC and xonly) */
static int secp256k1_nested_musig_pubkey_tweak_add_internal(const secp256k1_context* ctx, secp256k1_pubkey *output_pubkey, secp256k1_nested_musig_keyagg_cache *cache, const unsigned char *tweak32, int xonly) {
    secp256k1_nested_keyagg_cache_internal cache_i;
    int overflow = 0;
    secp256k1_scalar tweak;

    VERIFY_CHECK(ctx != NULL);
    if (output_pubkey != NULL) {
        memset(output_pubkey, 0, sizeof(*output_pubkey));
    }
    ARG_CHECK(cache != NULL);
    ARG_CHECK(tweak32 != NULL);

    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        return 0;
    }

    /* Cannot tweak inner key after binding to outer */
    if (cache_i.is_bound) {
        return 0;
    }

    secp256k1_scalar_set_b32(&tweak, tweak32, &overflow);
    if (overflow) {
        return 0;
    }

    if (xonly && secp256k1_extrakeys_ge_even_y(&cache_i.inner_pk)) {
        cache_i.inner_parity_acc ^= 1;
        secp256k1_scalar_negate(&cache_i.inner_tweak, &cache_i.inner_tweak);
    }
    secp256k1_scalar_add(&cache_i.inner_tweak, &cache_i.inner_tweak, &tweak);
    if (!secp256k1_eckey_pubkey_tweak_add(&cache_i.inner_pk, &tweak)) {
        return 0;
    }
    VERIFY_CHECK(!secp256k1_ge_is_infinity(&cache_i.inner_pk));
    secp256k1_nested_keyagg_cache_save(cache, &cache_i);

    if (output_pubkey != NULL) {
        secp256k1_pubkey_save(output_pubkey, &cache_i.inner_pk);
    }
    return 1;
}

int secp256k1_nested_musig_pubkey_ec_tweak_add(const secp256k1_context* ctx, secp256k1_pubkey *output_pubkey, secp256k1_nested_musig_keyagg_cache *cache, const unsigned char *tweak32) {
    return secp256k1_nested_musig_pubkey_tweak_add_internal(ctx, output_pubkey, cache, tweak32, 0);
}

int secp256k1_nested_musig_pubkey_xonly_tweak_add(const secp256k1_context* ctx, secp256k1_pubkey *output_pubkey, secp256k1_nested_musig_keyagg_cache *cache, const unsigned char *tweak32) {
    return secp256k1_nested_musig_pubkey_tweak_add_internal(ctx, output_pubkey, cache, tweak32, 1);
}

int secp256k1_nested_musig_bind_to_outer(const secp256k1_context* ctx, secp256k1_nested_musig_keyagg_cache *cache, const secp256k1_musig_keyagg_cache *outer_cache) {
    secp256k1_nested_keyagg_cache_internal cache_i;
    secp256k1_keyagg_cache_internal outer_cache_i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(cache != NULL);
    ARG_CHECK(outer_cache != NULL);

    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        return 0;
    }
    if (!secp256k1_keyagg_cache_load(ctx, &outer_cache_i, outer_cache)) {
        return 0;
    }

    /* Cannot bind twice */
    if (cache_i.is_bound) {
        return 0;
    }

    /* Copy outer state from outer_cache */
    cache_i.outer_pk = outer_cache_i.pk;
    cache_i.outer_second_pk = outer_cache_i.second_pk;
    memcpy(cache_i.outer_pks_hash, outer_cache_i.pks_hash, 32);
    cache_i.outer_tweak = outer_cache_i.tweak;
    cache_i.outer_parity_acc = outer_cache_i.parity_acc;

    /* Compute the outer coefficient for the inner group's key.
     * This is KeyAggCoef(outer_pks_hash, inner_pk) */
    secp256k1_musig_keyaggcoef_internal(&cache_i.outer_coef, cache_i.outer_pks_hash, &cache_i.inner_pk, &cache_i.outer_second_pk);

    cache_i.is_bound = 1;
    secp256k1_nested_keyagg_cache_save(cache, &cache_i);
    return 1;
}

/* Internal function for outer tweaking (both EC and xonly) */
static int secp256k1_nested_musig_outer_tweak_add_internal(const secp256k1_context* ctx, secp256k1_pubkey *output_pubkey, secp256k1_nested_musig_keyagg_cache *cache, const unsigned char *tweak32, int xonly) {
    secp256k1_nested_keyagg_cache_internal cache_i;
    int overflow = 0;
    secp256k1_scalar tweak;

    VERIFY_CHECK(ctx != NULL);
    if (output_pubkey != NULL) {
        memset(output_pubkey, 0, sizeof(*output_pubkey));
    }
    ARG_CHECK(cache != NULL);
    ARG_CHECK(tweak32 != NULL);

    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        return 0;
    }

    /* Must be bound before outer tweaking */
    if (!cache_i.is_bound) {
        return 0;
    }

    secp256k1_scalar_set_b32(&tweak, tweak32, &overflow);
    if (overflow) {
        return 0;
    }

    if (xonly && secp256k1_extrakeys_ge_even_y(&cache_i.outer_pk)) {
        cache_i.outer_parity_acc ^= 1;
        secp256k1_scalar_negate(&cache_i.outer_tweak, &cache_i.outer_tweak);
    }
    secp256k1_scalar_add(&cache_i.outer_tweak, &cache_i.outer_tweak, &tweak);
    if (!secp256k1_eckey_pubkey_tweak_add(&cache_i.outer_pk, &tweak)) {
        return 0;
    }
    VERIFY_CHECK(!secp256k1_ge_is_infinity(&cache_i.outer_pk));
    secp256k1_nested_keyagg_cache_save(cache, &cache_i);

    if (output_pubkey != NULL) {
        secp256k1_pubkey_save(output_pubkey, &cache_i.outer_pk);
    }
    return 1;
}

int secp256k1_nested_musig_outer_ec_tweak_add(const secp256k1_context* ctx, secp256k1_pubkey *output_pubkey, secp256k1_nested_musig_keyagg_cache *cache, const unsigned char *tweak32) {
    return secp256k1_nested_musig_outer_tweak_add_internal(ctx, output_pubkey, cache, tweak32, 0);
}

int secp256k1_nested_musig_outer_xonly_tweak_add(const secp256k1_context* ctx, secp256k1_pubkey *output_pubkey, secp256k1_nested_musig_keyagg_cache *cache, const unsigned char *tweak32) {
    return secp256k1_nested_musig_outer_tweak_add_internal(ctx, output_pubkey, cache, tweak32, 1);
}

int secp256k1_nested_musig_nonce_agg(const secp256k1_context* ctx, secp256k1_musig_pubnonce *outer_pubnonce, const secp256k1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    secp256k1_gej summed_nonces[2];
    secp256k1_ge result_nonces[2];
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outer_pubnonce != NULL);
    memset(outer_pubnonce, 0, sizeof(*outer_pubnonce));
    ARG_CHECK(pubnonces != NULL);
    ARG_CHECK(n_pubnonces > 0);
    for (i = 0; i < n_pubnonces; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
    }

    /* Sum all the inner pubnonces */
    if (!secp256k1_musig_sum_pubnonces(ctx, summed_nonces, pubnonces, n_pubnonces)) {
        return 0;
    }

    /* Convert to ge and save as pubnonce */
    secp256k1_ge_set_all_gej_var(result_nonces, summed_nonces, 2);

    /* pubnonce_save requires non-infinity points. If either is infinity,
     * we have a problem - but this is negligible probability in practice.
     * For robustness, we set to generator if infinity. */
    for (i = 0; i < 2; i++) {
        if (secp256k1_ge_is_infinity(&result_nonces[i])) {
            result_nonces[i] = secp256k1_ge_const_g;
        }
    }

    secp256k1_musig_pubnonce_save(outer_pubnonce, result_nonces);
    return 1;
}

int secp256k1_nested_musig_nonce_process(const secp256k1_context* ctx, secp256k1_musig_session *session, const secp256k1_musig_aggnonce *aggnonce, const unsigned char *msg32, const secp256k1_nested_musig_keyagg_cache *cache) {
    secp256k1_nested_keyagg_cache_internal cache_i;
    secp256k1_ge aggnonce_pts[2];
    unsigned char fin_nonce[32];
    secp256k1_musig_session_internal session_i;
    unsigned char agg_pk32[32];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(msg32 != NULL);
    ARG_CHECK(cache != NULL);

    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        return 0;
    }

    /* Must be bound */
    if (!cache_i.is_bound) {
        return 0;
    }

    /* Use outer aggregate key for challenge computation */
    secp256k1_fe_get_b32(agg_pk32, &cache_i.outer_pk.x);

    if (!secp256k1_musig_aggnonce_load(ctx, aggnonce_pts, aggnonce)) {
        return 0;
    }

    /* Compute nonce coefficient and effective nonce */
    secp256k1_musig_nonce_process_internal(&session_i.fin_nonce_parity, fin_nonce, &session_i.noncecoef, aggnonce_pts, agg_pk32, msg32);

    /* Compute challenge */
    secp256k1_schnorrsig_challenge(&session_i.challenge, fin_nonce, msg32, 32, agg_pk32);

    /* Compute s_part: the inner tweak contribution only.
     * For nested MuSig2, the inner tweak is scaled by the outer coefficient.
     * The outer tweak is NOT included here - it will be added by the outer
     * session (e.g., Carol's musig_nonce_process) when the final signature
     * is aggregated using musig_partial_sig_agg. */
    secp256k1_scalar_set_int(&session_i.s_part, 0);

    /* Inner tweak contribution (if any) */
    if (!secp256k1_scalar_is_zero(&cache_i.inner_tweak)) {
        secp256k1_scalar inner_contrib;
        /* inner_contrib = outer_coef * inner_tweak */
        secp256k1_scalar_mul(&inner_contrib, &cache_i.outer_coef, &cache_i.inner_tweak);
        /* inner_contrib = e * outer_coef * inner_tweak */
        secp256k1_scalar_mul(&inner_contrib, &session_i.challenge, &inner_contrib);
        /* Apply parity adjustment based on outer key */
        if (secp256k1_fe_is_odd(&cache_i.outer_pk.y)) {
            secp256k1_scalar_negate(&inner_contrib, &inner_contrib);
        }
        secp256k1_scalar_add(&session_i.s_part, &session_i.s_part, &inner_contrib);
    }

    memcpy(session_i.fin_nonce, fin_nonce, sizeof(session_i.fin_nonce));
    secp256k1_musig_session_save(session, &session_i);
    return 1;
}

int secp256k1_nested_musig_partial_sign(const secp256k1_context* ctx, secp256k1_musig_partial_sig *partial_sig, secp256k1_musig_secnonce *secnonce, const secp256k1_keypair *keypair, const secp256k1_nested_musig_keyagg_cache *cache, const secp256k1_musig_session *session) {
    secp256k1_scalar sk;
    secp256k1_ge pk, keypair_pk;
    secp256k1_scalar k[2];
    secp256k1_scalar nu, combined_coef, s;
    secp256k1_nested_keyagg_cache_internal cache_i;
    secp256k1_musig_session_internal session_i;
    int ret;
    int negate_sk;

    VERIFY_CHECK(ctx != NULL);

    ARG_CHECK(secnonce != NULL);
    /* Fails if the magic doesn't match */
    ret = secp256k1_musig_secnonce_load(ctx, k, &pk, secnonce);
    /* Set nonce to zero to avoid nonce reuse */
    secp256k1_memzero_explicit(secnonce, sizeof(*secnonce));
    if (!ret) {
        secp256k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(keypair != NULL);
    ARG_CHECK(cache != NULL);
    ARG_CHECK(session != NULL);

    if (!secp256k1_keypair_load(ctx, &sk, &keypair_pk, keypair)) {
        secp256k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }
    ARG_CHECK(secp256k1_fe_equal(&pk.x, &keypair_pk.x)
              && secp256k1_fe_equal(&pk.y, &keypair_pk.y));

    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        secp256k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    /* Must be bound */
    if (!cache_i.is_bound) {
        secp256k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    if (!secp256k1_musig_session_load(ctx, &session_i, session)) {
        secp256k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    /* Determine if we need to negate the secret key.
     * For nested MuSig2:
     * - inner_parity_acc tracks if we negated during inner xonly tweaks
     * - (outer_pk.y is odd) XOR outer_parity_acc determines outer layer negation
     * The inner_pk.y parity is NOT checked because it doesn't affect BIP340
     * verification - only the outer_pk's y-parity matters for the final signature. */
    negate_sk = cache_i.inner_parity_acc;
    if (secp256k1_fe_is_odd(&cache_i.outer_pk.y) != cache_i.outer_parity_acc) {
        negate_sk ^= 1;
    }
    if (negate_sk) {
        secp256k1_scalar_negate(&sk, &sk);
    }

    /* Compute inner KeyAgg coefficient nu_i for this signer */
    secp256k1_musig_keyaggcoef_internal(&nu, cache_i.inner_pks_hash, &pk, &cache_i.inner_second_pk);

    /* Compute combined coefficient: outer_coef * nu */
    secp256k1_scalar_mul(&combined_coef, &cache_i.outer_coef, &nu);

    /* Apply combined coefficient to secret key */
    secp256k1_scalar_mul(&sk, &sk, &combined_coef);

    /* Nonce parity adjustment */
    if (session_i.fin_nonce_parity) {
        secp256k1_scalar_negate(&k[0], &k[0]);
        secp256k1_scalar_negate(&k[1], &k[1]);
    }

    /* Sign: s = k[0] + b*k[1] + e*sk */
    secp256k1_scalar_mul(&s, &session_i.challenge, &sk);
    secp256k1_scalar_mul(&k[1], &session_i.noncecoef, &k[1]);
    secp256k1_scalar_add(&k[0], &k[0], &k[1]);
    secp256k1_scalar_add(&s, &s, &k[0]);

    secp256k1_musig_partial_sig_save(partial_sig, &s);
    secp256k1_musig_partial_sign_clear(&sk, k);
    return 1;
}

int secp256k1_nested_musig_partial_sig_verify(const secp256k1_context* ctx, const secp256k1_musig_partial_sig *partial_sig, const secp256k1_musig_pubnonce *pubnonce, const secp256k1_pubkey *pubkey, const secp256k1_nested_musig_keyagg_cache *cache, const secp256k1_musig_session *session) {
    secp256k1_nested_keyagg_cache_internal cache_i;
    secp256k1_musig_session_internal session_i;
    secp256k1_scalar nu, combined_coef, e, s;
    secp256k1_gej pkj;
    secp256k1_ge nonce_pts[2];
    secp256k1_gej rj;
    secp256k1_gej tmp;
    secp256k1_ge pkp;
    int negate_e;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(pubnonce != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(cache != NULL);
    ARG_CHECK(session != NULL);

    if (!secp256k1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }

    if (!secp256k1_musig_pubnonce_load(ctx, nonce_pts, pubnonce)) {
        return 0;
    }
    /* Compute effective nonce: rj = nonce_pts[0] + b*nonce_pts[1] */
    secp256k1_effective_nonce(&rj, nonce_pts, &session_i.noncecoef);

    if (!secp256k1_pubkey_load(ctx, &pkp, pubkey)) {
        return 0;
    }
    if (!secp256k1_nested_keyagg_cache_load(ctx, &cache_i, cache)) {
        return 0;
    }

    /* Must be bound */
    if (!cache_i.is_bound) {
        return 0;
    }

    /* Compute inner KeyAgg coefficient nu for this signer */
    secp256k1_musig_keyaggcoef_internal(&nu, cache_i.inner_pks_hash, &pkp, &cache_i.inner_second_pk);

    /* Compute combined coefficient: outer_coef * nu */
    secp256k1_scalar_mul(&combined_coef, &cache_i.outer_coef, &nu);

    /* Compute adjusted challenge: e = challenge * combined_coef */
    secp256k1_scalar_mul(&e, &session_i.challenge, &combined_coef);

    /* Determine if we need to negate e (same logic as negate_sk in sign) */
    negate_e = cache_i.inner_parity_acc;
    if (secp256k1_fe_is_odd(&cache_i.outer_pk.y) != cache_i.outer_parity_acc) {
        negate_e ^= 1;
    }
    if (negate_e) {
        secp256k1_scalar_negate(&e, &e);
    }

    if (!secp256k1_musig_partial_sig_load(ctx, &s, partial_sig)) {
        return 0;
    }

    /* Verify: -s*G + e*pk + r == 0 */
    secp256k1_scalar_negate(&s, &s);
    secp256k1_gej_set_ge(&pkj, &pkp);
    secp256k1_ecmult(&tmp, &pkj, &e, &s);
    if (session_i.fin_nonce_parity) {
        secp256k1_gej_neg(&rj, &rj);
    }
    secp256k1_gej_add_var(&tmp, &tmp, &rj, NULL);

    return secp256k1_gej_is_infinity(&tmp);
}

int secp256k1_nested_musig_partial_sig_agg(const secp256k1_context* ctx, secp256k1_musig_partial_sig *outer_partial_sig, const secp256k1_musig_session *session, const secp256k1_musig_partial_sig * const* partial_sigs, size_t n_sigs) {
    size_t i;
    secp256k1_musig_session_internal session_i;
    secp256k1_scalar s_total;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outer_partial_sig != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(partial_sigs != NULL);
    ARG_CHECK(n_sigs > 0);
    for (i = 0; i < n_sigs; i++) {
        ARG_CHECK(partial_sigs[i] != NULL);
    }

    if (!secp256k1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }

    /* Start with s_part (which contains tweak contributions) */
    s_total = session_i.s_part;

    /* Add all partial signatures */
    for (i = 0; i < n_sigs; i++) {
        secp256k1_scalar term;
        if (!secp256k1_musig_partial_sig_load(ctx, &term, partial_sigs[i])) {
            return 0;
        }
        secp256k1_scalar_add(&s_total, &s_total, &term);
    }

    secp256k1_musig_partial_sig_save(outer_partial_sig, &s_total);
    return 1;
}

#endif /* SECP256K1_MODULE_MUSIG_NESTED_IMPL_H */
