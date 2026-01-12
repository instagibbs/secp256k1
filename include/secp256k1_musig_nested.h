/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MUSIG_NESTED_H
#define SECP256K1_MUSIG_NESTED_H

#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_musig.h"

#ifdef __cplusplus
extern "C" {
#endif

/** WARNING: This module is EXPERIMENTAL.
 *
 *  Nested MuSig2 has NOT been formally analyzed for security.
 *  The composition of multi-signature schemes is an active research area.
 *  Use at your own risk for experimental and educational purposes only.
 *
 *  This module implements a nested MuSig2 scheme where an inner n-of-n group
 *  can participate as a single key in an outer m-of-m MuSig2 scheme. The final
 *  output is a standard BIP340 Schnorr signature.
 *
 *  Known considerations:
 *  - Nonce reuse at ANY level will leak the inner signer's secret key
 *  - The construction relies on algebraic properties that are believed
 *    but not proven to compose securely
 *  - This API should NOT be used in production systems
 *
 *  Example usage can be found in examples/musig_nested.c
 */

/** Opaque data structure that caches information about nested key aggregation.
 *
 *  This structure stores both inner and outer aggregation state, including the
 *  binding coefficient that connects the inner group to the outer scheme.
 *
 *  Guaranteed to be 428 bytes in size. No serialization and parsing functions.
 */
typedef struct secp256k1_nested_musig_keyagg_cache {
    unsigned char data[428];
} secp256k1_nested_musig_keyagg_cache;

/** Computes an inner aggregate public key for use in a nested MuSig2 scheme.
 *
 *  This function aggregates the public keys of inner group participants and
 *  initializes the nested keyagg cache. The resulting aggregate key can then
 *  be used as one of the participants in an outer MuSig2 aggregation.
 *
 *  Different orders of `pubkeys` result in different aggregate keys.
 *  Before aggregating, the pubkeys can be sorted with `secp256k1_ec_pubkey_sort`.
 *
 *  Returns: 0 if the arguments are invalid, 1 otherwise
 *  Args:        ctx: pointer to a context object
 *  Out:      agg_pk: the MuSig-aggregated x-only public key. If you do not need it,
 *                    this arg can be NULL.
 *             cache: pointer to a nested_musig_keyagg_cache struct that will be
 *                    initialized. Required for subsequent nested signing operations.
 *  In:      pubkeys: input array of pointers to public keys to aggregate. The order
 *                    is important; a different order will result in a different
 *                    aggregate public key.
 *         n_pubkeys: length of pubkeys array. Must be greater than 0.
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_pubkey_agg(
    const secp256k1_context *ctx,
    secp256k1_xonly_pubkey *agg_pk,
    secp256k1_nested_musig_keyagg_cache *cache,
    const secp256k1_pubkey * const *pubkeys,
    size_t n_pubkeys
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Obtain the inner aggregate public key from a nested keyagg_cache.
 *
 *  This returns the full (non-xonly) public key, which is needed when
 *  including the inner group's key in an outer MuSig2 aggregation.
 *
 *  Returns: 0 if the arguments are invalid, 1 otherwise
 *  Args:        ctx: pointer to a context object
 *  Out:      agg_pk: the inner MuSig-aggregated public key.
 *  In:        cache: pointer to a nested_musig_keyagg_cache struct initialized by
 *                    `nested_musig_pubkey_agg`
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_pubkey_get(
    const secp256k1_context *ctx,
    secp256k1_pubkey *agg_pk,
    const secp256k1_nested_musig_keyagg_cache *cache
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Apply plain "EC" tweaking to the inner aggregate public key.
 *
 *  This is useful for deriving child keys from an aggregate public key via
 *  BIP 32. Must be called BEFORE binding to outer (secp256k1_nested_musig_bind_to_outer).
 *
 *  Returns: 0 if the arguments are invalid or the tweak is invalid, 1 otherwise
 *  Args:            ctx: pointer to a context object
 *  Out:   output_pubkey: pointer to a public key to store the result. If you
 *                        do not need it, this arg can be NULL.
 *  In/Out:        cache: pointer to a nested_musig_keyagg_cache struct
 *  In:          tweak32: pointer to a 32-byte tweak
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_pubkey_ec_tweak_add(
    const secp256k1_context *ctx,
    secp256k1_pubkey *output_pubkey,
    secp256k1_nested_musig_keyagg_cache *cache,
    const unsigned char *tweak32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Apply x-only tweaking to the inner aggregate public key.
 *
 *  This is useful for creating Taproot outputs where the tweak is a TapTweak hash.
 *  Must be called BEFORE binding to outer (secp256k1_nested_musig_bind_to_outer).
 *
 *  Returns: 0 if the arguments are invalid or the tweak is invalid, 1 otherwise
 *  Args:            ctx: pointer to a context object
 *  Out:   output_pubkey: pointer to a public key to store the result. If you
 *                        do not need it, this arg can be NULL.
 *  In/Out:        cache: pointer to a nested_musig_keyagg_cache struct
 *  In:          tweak32: pointer to a 32-byte tweak
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_pubkey_xonly_tweak_add(
    const secp256k1_context *ctx,
    secp256k1_pubkey *output_pubkey,
    secp256k1_nested_musig_keyagg_cache *cache,
    const unsigned char *tweak32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Bind the inner group to an outer MuSig2 aggregation.
 *
 *  This function computes the outer coefficient for the inner group based on
 *  the outer key aggregation. After calling this function, the nested cache
 *  can be used for signing.
 *
 *  The inner group's aggregate key (possibly tweaked) must be one of the keys
 *  that was used in the outer aggregation.
 *
 *  Returns: 0 if the arguments are invalid or the inner key is not part of
 *           the outer aggregation, 1 otherwise
 *  Args:            ctx: pointer to a context object
 *  In/Out:        cache: pointer to the nested_musig_keyagg_cache to bind
 *  In:     outer_cache: pointer to the outer group's musig_keyagg_cache
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_bind_to_outer(
    const secp256k1_context *ctx,
    secp256k1_nested_musig_keyagg_cache *cache,
    const secp256k1_musig_keyagg_cache *outer_cache
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Apply plain "EC" tweaking to the outer aggregate public key.
 *
 *  Must be called AFTER binding (secp256k1_nested_musig_bind_to_outer).
 *  The same tweak must also be applied to the outer_cache that was used for binding.
 *
 *  Returns: 0 if the arguments are invalid, not bound, or tweak is invalid, 1 otherwise
 *  Args:            ctx: pointer to a context object
 *  Out:   output_pubkey: pointer to a public key to store the result. If you
 *                        do not need it, this arg can be NULL.
 *  In/Out:        cache: pointer to a nested_musig_keyagg_cache struct (must be bound)
 *  In:          tweak32: pointer to a 32-byte tweak
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_outer_ec_tweak_add(
    const secp256k1_context *ctx,
    secp256k1_pubkey *output_pubkey,
    secp256k1_nested_musig_keyagg_cache *cache,
    const unsigned char *tweak32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Apply x-only tweaking to the outer aggregate public key.
 *
 *  Must be called AFTER binding (secp256k1_nested_musig_bind_to_outer).
 *  The same tweak must also be applied to the outer_cache that was used for binding.
 *
 *  Returns: 0 if the arguments are invalid, not bound, or tweak is invalid, 1 otherwise
 *  Args:            ctx: pointer to a context object
 *  Out:   output_pubkey: pointer to a public key to store the result. If you
 *                        do not need it, this arg can be NULL.
 *  In/Out:        cache: pointer to a nested_musig_keyagg_cache struct (must be bound)
 *  In:          tweak32: pointer to a 32-byte tweak
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_outer_xonly_tweak_add(
    const secp256k1_context *ctx,
    secp256k1_pubkey *output_pubkey,
    secp256k1_nested_musig_keyagg_cache *cache,
    const unsigned char *tweak32
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

/** Aggregates the nonces of inner group signers into a single pubnonce.
 *
 *  The inner group aggregates their pubnonces to produce what appears as a
 *  single participant's pubnonce in the outer scheme. The output pubnonce
 *  can be serialized using secp256k1_musig_pubnonce_serialize and sent to
 *  the outer coordinator.
 *
 *  Returns: 0 if the arguments are invalid, 1 otherwise
 *  Args:           ctx: pointer to a context object
 *  Out: outer_pubnonce: pointer to a pubnonce object for use in outer scheme
 *  In:       pubnonces: array of pointers to public nonces from inner signers
 *          n_pubnonces: number of elements in the pubnonces array. Must be > 0.
 */
SECP256K1_API int secp256k1_nested_musig_nonce_agg(
    const secp256k1_context *ctx,
    secp256k1_musig_pubnonce *outer_pubnonce,
    const secp256k1_musig_pubnonce * const *pubnonces,
    size_t n_pubnonces
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3);

/** Process the outer aggregate nonce for nested signing.
 *
 *  Takes the outer group's aggregate nonce and creates a session for the
 *  inner group signers. All inner signers must use the same session parameters.
 *
 *  Returns: 0 if the arguments are invalid or cache is not bound, 1 otherwise
 *  Args:          ctx: pointer to a context object
 *  Out:       session: pointer to a struct to store the session
 *  In:       aggnonce: pointer to the outer group's aggregate nonce
 *              msg32:  the 32-byte message to sign
 *              cache:  pointer to the nested_musig_keyagg_cache (must be bound)
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_nonce_process(
    const secp256k1_context *ctx,
    secp256k1_musig_session *session,
    const secp256k1_musig_aggnonce *aggnonce,
    const unsigned char *msg32,
    const secp256k1_nested_musig_keyagg_cache *cache
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5);

/** Produces a partial signature as a nested (inner) signer.
 *
 *  The partial signature incorporates both the inner coefficient and outer
 *  coefficient, allowing it to be combined with other inner signers' partial
 *  signatures and then used in the outer aggregation.
 *
 *  This function overwrites the given secnonce with zeros and will abort if
 *  given a secnonce that is all zeros. Remember that nonce reuse will leak
 *  the secret key!
 *
 *  Returns: 0 if the arguments are invalid or the provided secnonce has already
 *           been used for signing, 1 otherwise
 *  Args:         ctx: pointer to a context object
 *  Out:  partial_sig: pointer to struct to store the partial signature
 *  In/Out:  secnonce: pointer to the secnonce struct created by musig_nonce_gen
 *  In:       keypair: pointer to keypair to sign the message with
 *              cache: pointer to the nested_musig_keyagg_cache (must be bound)
 *            session: pointer to the session created by nested_musig_nonce_process
 */
SECP256K1_API int secp256k1_nested_musig_partial_sign(
    const secp256k1_context *ctx,
    secp256k1_musig_partial_sig *partial_sig,
    secp256k1_musig_secnonce *secnonce,
    const secp256k1_keypair *keypair,
    const secp256k1_nested_musig_keyagg_cache *cache,
    const secp256k1_musig_session *session
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** Verifies an inner signer's partial signature.
 *
 *  The verification accounts for both the inner and outer coefficients.
 *  This is optional but useful for identifying which inner signer produced
 *  an invalid partial signature.
 *
 *  Returns: 0 if the arguments are invalid or the partial signature does not
 *           verify, 1 otherwise
 *  Args         ctx: pointer to a context object
 *  In:  partial_sig: pointer to partial signature to verify
 *          pubnonce: public nonce of the inner signer
 *            pubkey: public key of the inner signer
 *             cache: pointer to the nested_musig_keyagg_cache (must be bound)
 *           session: pointer to the session created by nested_musig_nonce_process
 */
SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_nested_musig_partial_sig_verify(
    const secp256k1_context *ctx,
    const secp256k1_musig_partial_sig *partial_sig,
    const secp256k1_musig_pubnonce *pubnonce,
    const secp256k1_pubkey *pubkey,
    const secp256k1_nested_musig_keyagg_cache *cache,
    const secp256k1_musig_session *session
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4) SECP256K1_ARG_NONNULL(5) SECP256K1_ARG_NONNULL(6);

/** Aggregates inner signers' partial signatures for use in outer scheme.
 *
 *  Combines the inner group's partial signatures into a single partial
 *  signature that can be used in the outer musig_partial_sig_agg call.
 *  The output partial signature includes the tweak contributions.
 *
 *  The output can be serialized using secp256k1_musig_partial_sig_serialize.
 *
 *  Returns: 0 if the arguments are invalid, 1 otherwise
 *  Args:              ctx: pointer to a context object
 *  Out: outer_partial_sig: single partial signature for outer aggregation
 *  In:            session: pointer to the session from nested_musig_nonce_process
 *            partial_sigs: array of pointers to partial signatures from inner signers
 *                  n_sigs: number of elements in the partial_sigs array. Must be > 0.
 */
SECP256K1_API int secp256k1_nested_musig_partial_sig_agg(
    const secp256k1_context *ctx,
    secp256k1_musig_partial_sig *outer_partial_sig,
    const secp256k1_musig_session *session,
    const secp256k1_musig_partial_sig * const *partial_sigs,
    size_t n_sigs
) SECP256K1_ARG_NONNULL(1) SECP256K1_ARG_NONNULL(2) SECP256K1_ARG_NONNULL(3) SECP256K1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_MUSIG_NESTED_H */
