/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_MUSIG_NESTED_H
#define SECP256K1_MODULE_MUSIG_NESTED_H

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_musig.h"
#include "../../../include/secp256k1_musig_nested.h"

#include "../../group.h"
#include "../../scalar.h"

/* Internal structure for nested MuSig2 key aggregation cache.
 *
 * This stores both inner and outer aggregation state, plus the binding
 * coefficient that connects the inner group to the outer scheme.
 *
 * Layout (428 bytes total):
 * - 4 bytes: magic number
 * - Inner aggregation state:
 *   - 64 bytes: inner_pk (aggregate public key point)
 *   - 64 bytes: inner_second_pk (for KeyAgg coefficient optimization)
 *   - 32 bytes: inner_pks_hash
 *   - 32 bytes: inner_tweak (scalar)
 *   - 1 byte: inner_parity_acc
 * - Outer aggregation state:
 *   - 64 bytes: outer_pk (final aggregate public key)
 *   - 64 bytes: outer_second_pk
 *   - 32 bytes: outer_pks_hash
 *   - 32 bytes: outer_tweak (scalar)
 *   - 1 byte: outer_parity_acc
 * - Binding state:
 *   - 32 bytes: outer_coef (scalar)
 *   - 1 byte: is_bound flag
 * - 5 bytes: padding/reserved
 */
typedef struct {
    /* Inner aggregation state */
    secp256k1_ge inner_pk;              /* Inner aggregate key (possibly tweaked) */
    secp256k1_ge inner_second_pk;       /* For inner KeyAgg coefficient optimization */
    unsigned char inner_pks_hash[32];   /* Hash of inner public keys */
    secp256k1_scalar inner_tweak;       /* Inner tweak accumulator */
    int inner_parity_acc;               /* Inner parity: 0 or 1 */

    /* Outer aggregation state (populated after binding) */
    secp256k1_ge outer_pk;              /* Final outer aggregate key */
    secp256k1_ge outer_second_pk;       /* For outer KeyAgg coefficient optimization */
    unsigned char outer_pks_hash[32];   /* Hash of outer public keys */
    secp256k1_scalar outer_tweak;       /* Outer tweak accumulator */
    int outer_parity_acc;               /* Outer parity: 0 or 1 */

    /* Binding state */
    secp256k1_scalar outer_coef;        /* mu_j: outer coefficient for inner group */
    int is_bound;                       /* 1 after bind_to_outer called */
} secp256k1_nested_keyagg_cache_internal;

/* Load a nested keyagg cache internal structure from an opaque cache.
 * Returns 1 on success, 0 if the cache has invalid magic bytes. */
static int secp256k1_nested_keyagg_cache_load(const secp256k1_context* ctx, secp256k1_nested_keyagg_cache_internal *cache_i, const secp256k1_nested_musig_keyagg_cache *cache);

/* Save a nested keyagg cache internal structure to an opaque cache. */
static void secp256k1_nested_keyagg_cache_save(secp256k1_nested_musig_keyagg_cache *cache, const secp256k1_nested_keyagg_cache_internal *cache_i);

#endif /* SECP256K1_MODULE_MUSIG_NESTED_H */
