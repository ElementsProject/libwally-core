#include "internal.h"

#include <include/wally_descriptor.h>
#include <include/wally_elements.h>
#include <include/wally_musig.h>
#include <include/wally_script.h>
#include <include/wally_psbt.h>
#include <include/wally_psbt_members.h>

#include <limits.h>
#include "psbt_io.h"
#include "script_int.h"
#include "script.h"
#include "pullpush.h"
#include "tx_io.h"
#include "descriptor_int.h"
#include "miniscript_decode.h"
#include "miniscript_satisfy.h"

/* TODO:
 * - When signing, validate the existing signatures and refuse to sign if
 *   any are incorrect. This prevents others pretending to sign and then
 *   gaining our signature without having provided theirs.
 * - Signing of multisig inputs is not implemented.
 * - Change detection is not implemented, something like:
 *   wally_psbt_is_related_output(psbt, index, ext_key, written) could
 *   identify whether the given output pays to an address from ext_key.
 * - (V2) If we support adding/moving PSBT inputs, check lock time consistency
 *   when we do so.
 */

/* Max allowed item count for each internal map when parsing */
#define PSBT_MAX_MAP_ITEMS 1000u
#define PSBT_MAX_FIELD_TYPE 0x02000000u /* Bitcoin Core's MAX_SIZE */

/* All allowed flags for wally_psbt_get_id() */
#define PSBT_ID_ALL_FLAGS (WALLY_PSBT_ID_AS_V2 | WALLY_PSBT_ID_USE_LOCKTIME)

/* All allowed flags for wally_psbt_from_[bytes|base64]() */
#define PSBT_ALL_PARSE_FLAGS (WALLY_PSBT_PARSE_FLAG_STRICT | \
    WALLY_PSBT_PARSE_FLAG_LOOSE | \
    WALLY_PSBT_PARSE_FLAG_COMPLETE)

static const uint8_t PSBT_MAGIC[5] = {'p', 's', 'b', 't', 0xff};
static const uint8_t PSET_MAGIC[5] = {'p', 's', 'e', 't', 0xff};

/* BIP-371 does not limit the number of tapleaf hashes per key. Limit
 * to 512 hashes until a need is demonstrated for a larger limit */
#define PSBT_TAPLEAF_HASHES_MAX_LEN (512u * SHA256_LEN)

#ifdef BUILD_ELEMENTS
/* The PSET key prefix is the same as the first 4 PSET magic bytes */
#define PSET_PREFIX_LEN 4u

static bool is_pset_key(const unsigned char *key, size_t key_len)
{
    return key_len == PSET_PREFIX_LEN && !memcmp(key, PSET_MAGIC, key_len);
}

static int scalar_verify(const unsigned char *key, size_t key_len,
                         const unsigned char *val, size_t val_len)
{
    return !val && !val_len ? wally_ec_scalar_verify(key, key_len) : WALLY_EINVAL;
}

static bool utxo_has_explicit_value(const struct wally_tx_output *utxo)
{
    return utxo && utxo->value && utxo->value_len && utxo->value[0] == 1u;
}

static bool utxo_has_explicit_asset(const struct wally_tx_output *utxo)
{
    return utxo && utxo->asset && utxo->asset_len && utxo->asset[0] == 1u;
}

/* True unless both are given and differ in script, asset or value.
 * Only Elements outputs are compared: the callers find the spent output
 * from the input alone, which only works for v2 (and so all PSETs). */
static bool pset_utxos_match(const struct wally_tx_output *witness,
                             const struct wally_tx_output *spent)
{
    return !witness || !spent ||
           !((witness->features | spent->features) & WALLY_TX_IS_ELEMENTS) ||
           (witness->script_len == spent->script_len &&
            witness->asset_len == spent->asset_len &&
            witness->value_len == spent->value_len &&
            (!spent->script_len || !memcmp(witness->script, spent->script, spent->script_len)) &&
            (!spent->asset_len || !memcmp(witness->asset, spent->asset, spent->asset_len)) &&
            (!spent->value_len || !memcmp(witness->value, spent->value, spent->value_len)));
}
#endif /* BUILD_ELEMENTS */

static int tx_clone_alloc(const struct wally_tx *src, struct wally_tx **dst) {
    return wally_tx_clone_alloc(src, 0, dst);
}

static bool is_matching_txid(const struct wally_tx *tx,
                             const unsigned char *txhash, size_t txhash_len)
{
    unsigned char computed[WALLY_TXHASH_LEN];
    return tx && txhash && txhash_len == WALLY_TXHASH_LEN &&
           wally_tx_get_txid(tx, computed, sizeof(computed)) == WALLY_OK &&
           !memcmp(computed, txhash, txhash_len);
}

static bool psbt_is_valid(const struct wally_psbt *psbt)
{
    if (!psbt)
        return false;
    if (psbt->version == PSBT_0) {
        /* v0 may have a tx; number of PSBT in/outputs must match */
        if ((psbt->tx ? psbt->tx->num_inputs  : 0) != psbt->num_inputs ||
            (psbt->tx ? psbt->tx->num_outputs  : 0) != psbt->num_outputs)
            return false;
    } else {
        /* v2 must not have a tx */
        if (psbt->version != PSBT_2 || psbt->tx)
            return false;
    }
    return true;
}

static bool psbt_can_modify(const struct wally_psbt *psbt, uint32_t flags)
{
    return psbt && (psbt->version == PSBT_0 || ((psbt->tx_modifiable_flags & flags) == flags));
}

static struct wally_psbt_input *psbt_get_input(const struct wally_psbt *psbt, size_t index)
{
    if (!psbt || index >= psbt->num_inputs ||
        (psbt->version == PSBT_0 && (!psbt->tx || index >= psbt->tx->num_inputs)))
        return NULL;
    return &psbt->inputs[index];
 }

static struct wally_psbt_output *psbt_get_output(const struct wally_psbt *psbt, size_t index)
{
    if (!psbt || index >= psbt->num_outputs ||
        (psbt->version == PSBT_0 && (!psbt->tx || index >= psbt->tx->num_outputs)))
        return NULL;
    return &psbt->outputs[index];
}

/* Get the witness or non-witness utxo from an input.
 * If psbt is NULL then the PSBT must be version 2.
 */
static const struct wally_tx_output *utxo_from_input(
    const struct wally_psbt *psbt,
    const struct wally_psbt_input *input,
    bool use_non_witness_only)
{
    if (input) {
        if (input->witness_utxo && !use_non_witness_only)
            return input->witness_utxo;
        if (input->utxo) {
            if (psbt && psbt->tx && psbt->num_inputs == psbt->tx->num_inputs) {
                /* V0: Get the UTXO output index from the global tx */
                size_t input_index = input - psbt->inputs;
                uint32_t output_index = psbt->tx->inputs[input_index].index;
                if (output_index < input->utxo->num_outputs)
                    return &input->utxo->outputs[output_index];
            }
            if ((!psbt || psbt->version == PSBT_2)) {
                if (input->index < input->utxo->num_outputs &&
                    !mem_is_zero(input->txhash, WALLY_TXHASH_LEN))
                    return &input->utxo->outputs[input->index];
            }
        }
    }
    return NULL;
}

static int get_signing_script(const struct wally_psbt *psbt, size_t index,
                              const unsigned char **script, size_t *script_len);

struct wally_psbt_input *psbt_get_input_signature_type(const struct wally_psbt *psbt,
                                                       size_t index, uint32_t *value_out)
{
    struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    const struct wally_tx_output *utxo = utxo_from_input(psbt, inp, false);
    const unsigned char *script;
    size_t script_len;

    if (value_out)
        *value_out = 0;
    if (!utxo || !value_out)
        return NULL;

    if (get_signing_script(psbt, index, &script, &script_len) != WALLY_OK)
        return NULL;

    if (scriptpubkey_is_p2tr(script, script_len)) {
        *value_out = WALLY_SIGTYPE_SW_V1;
        return inp;
    } else if (scriptpubkey_is_p2wpkh(script, script_len) ||
               scriptpubkey_is_p2wsh(script, script_len)) {
        *value_out = WALLY_SIGTYPE_SW_V0;
        return inp;
    }

    /* Otherwise, follow core and use whether a witness utxo is present */
    if (inp->witness_utxo)
        *value_out = WALLY_SIGTYPE_SW_V0;
    else if (inp->utxo)
        *value_out = WALLY_SIGTYPE_PRE_SW;
    else
        return NULL;
    return inp;
}

int wally_psbt_get_input_signature_type(const struct wally_psbt *psbt,
                                        size_t index, uint32_t *value_out)
{
    struct wally_psbt_input *inp = psbt_get_input_signature_type(psbt, index, value_out);
    return inp ? WALLY_OK : WALLY_EINVAL;
}

/* Set a struct member on a parent struct */
#define SET_STRUCT(PARENT, NAME, STRUCT_TYPE, CLONE_FN, FREE_FN) \
    int PARENT ## _set_ ## NAME(struct PARENT *parent, const struct STRUCT_TYPE *p) { \
        int ret = WALLY_OK; \
        struct STRUCT_TYPE *new_p = NULL; \
        if (!parent) return WALLY_EINVAL; \
        if (p && (ret = CLONE_FN(p, &new_p)) != WALLY_OK) return ret; \
        FREE_FN(parent->NAME); \
        parent->NAME = new_p; \
        return ret; \
    }
#ifdef BUILD_ELEMENTS
#define SET_STRUCT_PSET(PARENT, NAME, STRUCT_TYPE, CLONE_FN, FREE_FN) SET_STRUCT(PARENT, NAME, STRUCT_TYPE, CLONE_FN, FREE_FN)
#else
#define SET_STRUCT_PSET(PARENT, NAME, STRUCT_TYPE, CLONE_FN, FREE_FN) \
    int PARENT ## _set_ ## NAME(struct PARENT *parent, const struct STRUCT_TYPE *p) { \
        return WALLY_ERROR; \
    }
#endif /* BUILD_ELEMENTS */

/* Set/find in and add a map value member on a parent struct */
#define SET_MAP(PARENT, NAME, ADD_POST) \
    int PARENT ## _set_ ## NAME ## s(struct PARENT *parent, const struct wally_map *map_in) { \
        if (!parent) return WALLY_EINVAL; \
        return wally_map_assign(&parent->NAME ## s, map_in); \
    } \
    int PARENT ## _find_ ## NAME(const struct PARENT *parent, \
                                 const unsigned char *key, size_t key_len, \
                                 size_t *written) { \
        if (written) *written = 0; \
        if (!parent) return WALLY_EINVAL; \
        return wally_map_find(&parent->NAME ## s, key, key_len, written); \
    } \
    int PARENT ## _add_ ## NAME ## ADD_POST(struct PARENT *parent, \
                                            const unsigned char *key, size_t key_len, \
                                            const unsigned char *value, size_t value_len) { \
        if (!parent) return WALLY_EINVAL; \
        return wally_map_add(&parent->NAME ## s, key, key_len, value, value_len); \
    }

/* Add a keypath to parent structs keypaths member */
#define ADD_KEYPATH(PARENT) \
    int PARENT ## _keypath_add(struct PARENT *parent, \
                               const unsigned char *pub_key, size_t pub_key_len, \
                               const unsigned char *fingerprint, size_t fingerprint_len, \
                               const uint32_t *child_path, size_t child_path_len) { \
        if (!parent) return WALLY_EINVAL; \
        return wally_map_keypath_add(&parent->keypaths, pub_key, pub_key_len, \
                                     fingerprint, fingerprint_len, \
                                     child_path, child_path_len); \
    }

static int map_leaf_hashes_verify(const unsigned char *key, size_t key_len,
                                  const unsigned char *val, size_t val_len);

/* Add a taproot keypath to parent structs keypaths member */
#define ADD_TAP_KEYPATH(PARENT) \
    int PARENT ## _taproot_keypath_add(struct PARENT *parent, \
                                       const unsigned char *pub_key, size_t pub_key_len, \
                                       const unsigned char *tapleaf_hashes, size_t tapleaf_hashes_len, \
                                       const unsigned char *fingerprint, size_t fingerprint_len, \
                                       const uint32_t *child_path, size_t child_path_len) { \
        int ret; \
        if (!parent) return WALLY_EINVAL; \
        ret = map_leaf_hashes_verify(pub_key, pub_key_len, tapleaf_hashes, tapleaf_hashes_len); \
        if (ret == WALLY_OK) \
            ret = wally_map_keypath_add(&parent->taproot_leaf_paths, \
                                         pub_key, pub_key_len, \
                                         fingerprint, fingerprint_len, \
                                         child_path, child_path_len); \
        if (ret == WALLY_OK) \
            ret = wally_map_merkle_path_add(&parent->taproot_leaf_hashes, \
                                            pub_key, pub_key_len, \
                                            tapleaf_hashes, tapleaf_hashes_len); \
        return ret; \
    }

static int map_field_get_len(const struct wally_map *map_in,
                             uint32_t type, size_t *written)
{
    size_t index;
    int ret;

    if (written)
        *written = 0;
    if (!map_in || !written)
        return WALLY_EINVAL;
    ret = wally_map_find_integer(map_in, type, &index);
    if (ret == WALLY_OK && index)
        *written = map_in->items[index - 1].value_len; /* Found */
    return ret;
}

static int map_field_get(const struct wally_map *map_in, uint32_t type,
                         unsigned char *bytes_out, size_t len,
                         size_t *written)
{
    size_t index;
    int ret;

    if (written)
        *written = 0;
    if (!map_in || BYTES_INVALID(bytes_out, len) || !written)
        return WALLY_EINVAL;
    ret = wally_map_find_integer(map_in, type, &index);
    if (ret == WALLY_OK && index) {
        /* Found */
        const struct wally_map_item *item = map_in->items + index - 1;
        *written = item->value_len;
        if (bytes_out && item->value_len && len >= item->value_len)
            memcpy(bytes_out, item->value, item->value_len);
    }
    return ret;
}

static int map_field_set(struct wally_map *map_in, uint32_t type,
                         const unsigned char *val, size_t val_len)
{
    if (!map_in || BYTES_INVALID(val, val_len))
        return WALLY_EINVAL;

    if (!val)
        return wally_map_remove_integer(map_in, type);
    return wally_map_replace_integer(map_in, type, val, val_len);
}

/* Methods for a binary buffer field from a PSBT input/output */
#define MAP_INNER_FIELD(typ, name, FT, mapname, ...) \
    int wally_psbt_ ## typ ## _get_ ## name ## _len(const struct wally_psbt_ ## typ *p, \
                                                    size_t * written) { \
        return map_field_get_len(p ? &p->mapname : NULL, FT, written); \
    } \
    int wally_psbt_ ## typ ## _get_ ## name(const struct wally_psbt_ ## typ *p, \
                                            unsigned char *bytes_out, size_t len, size_t * written) { \
        return map_field_get(p ? &p->mapname : NULL, FT, bytes_out, len, written); \
    } \
    int wally_psbt_ ## typ ## _clear_ ## name(struct wally_psbt_ ## typ *p) { \
        int ret = wally_map_remove_integer(p ? &p->mapname : NULL, FT); \
        __VA_ARGS__ \
        return ret; \
    } \
    int wally_psbt_ ## typ ## _set_ ## name(struct wally_psbt_ ## typ *p, \
                                            const unsigned char *value, size_t value_len) { \
        if (!value && !value_len) \
            return wally_psbt_ ## typ ## _clear_ ## name(p); \
        return map_field_set(p ? &p->mapname : NULL, FT, value, value_len); \
    }

#ifdef BUILD_ELEMENTS
#define MAP_INNER_FIELD_PSET(typ, name, FT, ...) MAP_INNER_FIELD(typ, name, FT, pset_fields, __VA_ARGS__)
#else
#define MAP_INNER_FIELD_PSET(typ, name, FT, ...) \
    int wally_psbt_ ## typ ## _get_ ## name ## _len(const struct wally_psbt_ ## typ *p, \
                                                    size_t * written) { \
        if (written) *written = 0; \
        return WALLY_ERROR; \
    } \
    int wally_psbt_ ## typ ## _get_ ## name(const struct wally_psbt_ ## typ *p, \
                                            unsigned char *bytes_out, size_t len, size_t * written) { \
        if (written) *written = 0; \
        return WALLY_ERROR; \
    } \
    int wally_psbt_ ## typ ## _clear_ ## name(struct wally_psbt_ ## typ *p) { \
        return WALLY_ERROR; \
    } \
    int wally_psbt_ ## typ ## _set_ ## name(struct wally_psbt_ ## typ *p, \
                                            const unsigned char *value, size_t value_len) { \
        return WALLY_ERROR; \
    }
#endif /* BUILD_ELEMENTS */

int wally_psbt_input_is_finalized(const struct wally_psbt_input *input,
                                  size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    if (input->final_witness ||
        wally_map_get_integer(&input->psbt_fields, PSBT_IN_FINAL_SCRIPTSIG))
        *written = 1;
    return WALLY_OK;
}

#ifdef BUILD_ELEMENTS
static bool pset_check_explicit_proven(const struct wally_psbt_input *in,
                                       const struct wally_tx_output *utxo,
                                       uint32_t flags);
#endif

int wally_psbt_input_set_utxo(struct wally_psbt_input *input, const struct wally_tx *utxo)
{
    int ret = WALLY_OK;
    struct wally_tx *new_utxo = NULL;
    if (!input)
        return WALLY_EINVAL;
    if (utxo && (input->index >= utxo->num_outputs ||
                 (!mem_is_zero(input->txhash, WALLY_TXHASH_LEN) &&
                  !is_matching_txid(utxo, input->txhash, sizeof(input->txhash)))))
        return WALLY_EINVAL; /* Does not match previous txid/output index */
#ifdef BUILD_ELEMENTS
    /* As for the witness utxo setter, check the output the input spends.
     * The output index is known to be valid from the check above. */
    if (utxo && (!pset_utxos_match(input->witness_utxo, &utxo->outputs[input->index]) ||
                 !pset_check_explicit_proven(input, &utxo->outputs[input->index], 0)))
        return WALLY_EINVAL;
#endif
    if (utxo && (ret = tx_clone_alloc(utxo, &new_utxo)) != WALLY_OK)
        return ret;
    wally_tx_free(input->utxo);
    input->utxo = new_utxo;
    return ret;
}

int wally_psbt_input_set_witness_utxo(struct wally_psbt_input *input, const struct wally_tx_output *utxo)
{
    int ret = WALLY_OK;
    struct wally_tx_output *new_utxo = NULL;
    if (!input)
        return WALLY_EINVAL;
#ifdef BUILD_ELEMENTS
    if (input->has_amount && utxo_has_explicit_value(utxo))
        return WALLY_EINVAL; /* UTXO value is already explicit */
    if (!pset_utxos_match(utxo, utxo_from_input(NULL, input, true)))
        return WALLY_EINVAL; /* Does not match the non-witness utxo */
    if (utxo && !pset_check_explicit_proven(input, utxo, 0))
        return WALLY_EINVAL; /* Reject invalid proof if present */
#endif
    if (utxo && (ret = wally_tx_output_clone_alloc(utxo, &new_utxo)) != WALLY_OK)
        return ret;
    wally_tx_output_free(input->witness_utxo);
    input->witness_utxo = new_utxo;
    return ret;
}

int wally_psbt_input_set_witness_utxo_from_tx(struct wally_psbt_input *input,
                                              const struct wally_tx *utxo, uint32_t index)
{
    if (!utxo || index >= utxo->num_outputs)
        return WALLY_EINVAL;
    return wally_psbt_input_set_witness_utxo(input, utxo->outputs + index);
}
MAP_INNER_FIELD(input, redeem_script, PSBT_IN_REDEEM_SCRIPT, psbt_fields,)
MAP_INNER_FIELD(input, witness_script, PSBT_IN_WITNESS_SCRIPT, psbt_fields,)
MAP_INNER_FIELD(input, final_scriptsig, PSBT_IN_FINAL_SCRIPTSIG, psbt_fields,)
MAP_INNER_FIELD(input, taproot_signature, PSBT_IN_TAP_KEY_SIG, psbt_fields,)
MAP_INNER_FIELD(input, taproot_internal_key, PSBT_IN_TAP_INTERNAL_KEY, psbt_fields,)
SET_STRUCT(wally_psbt_input, final_witness, wally_tx_witness_stack,
           wally_tx_witness_stack_clone_alloc, wally_tx_witness_stack_free)
SET_MAP(wally_psbt_input, keypath,)
ADD_KEYPATH(wally_psbt_input)
ADD_TAP_KEYPATH(wally_psbt_input)
SET_MAP(wally_psbt_input, musig2_pubkey,)
int wally_psbt_input_add_musig2_participant_pubkeys(struct wally_psbt_input *input,
                                                    const unsigned char *agg_pubkey,
                                                    size_t agg_pubkey_len,
                                                    const unsigned char *participants,
                                                    size_t participants_len)
{
    if (!input || !agg_pubkey || agg_pubkey_len != EC_PUBLIC_KEY_LEN ||
        !participants || participants_len < EC_PUBLIC_KEY_LEN * 2 ||
        participants_len % EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    return wally_map_replace(&input->musig2_pubkeys,
                             agg_pubkey, agg_pubkey_len,
                             participants, participants_len);
}
static void musig2_composite_key_build(const unsigned char *participant,
                                       const unsigned char *agg_pubkey,
                                       const unsigned char *leaf_hash,
                                       unsigned char *key_out, size_t *key_len_out)
{
    size_t key_len = EC_PUBLIC_KEY_LEN * 2 + (leaf_hash ? SHA256_LEN : 0);
    memcpy(key_out, participant, EC_PUBLIC_KEY_LEN);
    memcpy(key_out + EC_PUBLIC_KEY_LEN, agg_pubkey, EC_PUBLIC_KEY_LEN);
    if (leaf_hash)
        memcpy(key_out + EC_PUBLIC_KEY_LEN * 2, leaf_hash, SHA256_LEN);
    *key_len_out = key_len;
}

/* Add/replace (value non-NULL) or find (written non-NULL) an entry in a
 * MuSig2 map keyed by participant + aggregate key (+ optional leaf hash) */
static int musig2_map_add_or_find(const struct wally_map *map_in,
                                  const unsigned char *participant,
                                  size_t participant_len,
                                  const unsigned char *agg_pubkey,
                                  size_t agg_pubkey_len,
                                  const unsigned char *leaf_hash,
                                  size_t leaf_hash_len,
                                  const unsigned char *value, size_t value_len,
                                  size_t *written)
{
    unsigned char key[EC_PUBLIC_KEY_LEN * 2 + SHA256_LEN];
    size_t key_len;

    if (written)
        *written = 0;
    if (!participant || participant_len != EC_PUBLIC_KEY_LEN ||
        !agg_pubkey || agg_pubkey_len != EC_PUBLIC_KEY_LEN ||
        (leaf_hash && leaf_hash_len != SHA256_LEN) ||
        (!leaf_hash && leaf_hash_len != 0))
        return WALLY_EINVAL;

    musig2_composite_key_build(participant, agg_pubkey, leaf_hash, key, &key_len);
    if (written)
        return wally_map_find(map_in, key, key_len, written);
    return wally_map_replace((struct wally_map *)map_in, key, key_len, value, value_len);
}

int wally_psbt_input_add_musig2_pubnonce(struct wally_psbt_input *input,
                                         const unsigned char *participant,
                                         size_t participant_len,
                                         const unsigned char *agg_pubkey,
                                         size_t agg_pubkey_len,
                                         const unsigned char *leaf_hash,
                                         size_t leaf_hash_len,
                                         const unsigned char *pubnonce,
                                         size_t pubnonce_len)
{
    if (!input || !pubnonce || pubnonce_len != WALLY_MUSIG_PUBNONCE_LEN)
        return WALLY_EINVAL;
    return musig2_map_add_or_find(&input->musig2_pubnonces,
                                  participant, participant_len,
                                  agg_pubkey, agg_pubkey_len,
                                  leaf_hash, leaf_hash_len,
                                  pubnonce, pubnonce_len, NULL);
}

int wally_psbt_input_find_musig2_pubnonce(const struct wally_psbt_input *input,
                                          const unsigned char *participant,
                                          size_t participant_len,
                                          const unsigned char *agg_pubkey,
                                          size_t agg_pubkey_len,
                                          const unsigned char *leaf_hash,
                                          size_t leaf_hash_len,
                                          size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    return musig2_map_add_or_find(&input->musig2_pubnonces,
                                  participant, participant_len,
                                  agg_pubkey, agg_pubkey_len,
                                  leaf_hash, leaf_hash_len,
                                  NULL, 0, written);
}

int wally_psbt_input_get_musig2_pubnonce_size(const struct wally_psbt_input *input,
                                               size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    *written = input->musig2_pubnonces.num_items;
    return WALLY_OK;
}

int wally_psbt_input_add_musig2_partial_sig(struct wally_psbt_input *input,
                                            const unsigned char *participant,
                                            size_t participant_len,
                                            const unsigned char *agg_pubkey,
                                            size_t agg_pubkey_len,
                                            const unsigned char *leaf_hash,
                                            size_t leaf_hash_len,
                                            const unsigned char *partial_sig,
                                            size_t partial_sig_len)
{
    if (!input || !partial_sig || partial_sig_len != WALLY_MUSIG_PARTIAL_SIG_LEN)
        return WALLY_EINVAL;
    return musig2_map_add_or_find(&input->musig2_partial_sigs,
                                  participant, participant_len,
                                  agg_pubkey, agg_pubkey_len,
                                  leaf_hash, leaf_hash_len,
                                  partial_sig, partial_sig_len, NULL);
}

int wally_psbt_input_find_musig2_partial_sig(const struct wally_psbt_input *input,
                                             const unsigned char *participant,
                                             size_t participant_len,
                                             const unsigned char *agg_pubkey,
                                             size_t agg_pubkey_len,
                                             const unsigned char *leaf_hash,
                                             size_t leaf_hash_len,
                                             size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    return musig2_map_add_or_find(&input->musig2_partial_sigs,
                                  participant, participant_len,
                                  agg_pubkey, agg_pubkey_len,
                                  leaf_hash, leaf_hash_len,
                                  NULL, 0, written);
}

int wally_psbt_input_get_musig2_partial_sig_size(const struct wally_psbt_input *input,
                                                  size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    *written = input->musig2_partial_sigs.num_items;
    return WALLY_OK;
}

SET_MAP(wally_psbt_input, signature, _internal)
int wally_psbt_input_add_signature(struct wally_psbt_input *input,
                                   const unsigned char *pub_key, size_t pub_key_len,
                                   const unsigned char *sig, size_t sig_len)
{
    if (input && sig && sig_len) {
        const unsigned char sighash = sig[sig_len - 1];
        if (!sighash || (input->sighash && input->sighash != sighash))
            return WALLY_EINVAL; /* Incompatible sighash */
    }
    return wally_psbt_input_add_signature_internal(input, pub_key, pub_key_len,
                                                   sig, sig_len);
}
SET_MAP(wally_psbt_input, unknown,)
int wally_psbt_input_set_previous_txid(struct wally_psbt_input *input,
                                       const unsigned char *txhash, size_t txhash_len)
{
    if (!input || BYTES_INVALID_N(txhash, txhash_len, WALLY_TXHASH_LEN))
        return WALLY_EINVAL;
    if (txhash && !mem_is_zero(txhash, txhash_len)) {
        if (!memcmp(input->txhash, txhash, txhash_len))
            return WALLY_OK; /* No-op */
        if (input->utxo && !is_matching_txid(input->utxo, txhash, txhash_len))
            return WALLY_EINVAL; /* Does not match existing utxo */
        memcpy(input->txhash, txhash, txhash_len);
    } else
        wally_clear(input->txhash, WALLY_TXHASH_LEN);
    return WALLY_OK;
}

int wally_psbt_input_set_sighash(struct wally_psbt_input *input, uint32_t sighash)
{
    size_t i;

    if (!input)
        return WALLY_EINVAL;
    /* Note we do not skip this check if sighash == input->sighash.
     * This is because we set the loaded value again after reading a PSBT
     * input, in order to ensure the loaded signatures are compatible with
     * it (since they can be read in any order).
     */
    if (sighash) {
        for (i = 0; i < input->signatures.num_items; ++i) {
            const struct wally_map_item *item = &input->signatures.items[i];
            if (!item->value || !item->value_len ||
                sighash != item->value[item->value_len - 1]) {
                /* Cannot set a sighash that is incompatible with existing sigs */
                return WALLY_EINVAL;
            }
        }
    }
    input->sighash = sighash;
    return WALLY_OK;
}

int wally_psbt_input_set_output_index(struct wally_psbt_input *input, uint32_t index)
{
    if (!input || (index & ~WALLY_TX_INDEX_MASK) ||
        (input->utxo && index >= input->utxo->num_outputs))
        return WALLY_EINVAL; /* Invalid or can't possibly be valid */
#ifdef BUILD_ELEMENTS
    /* As for the utxo setters, check the output the input would now spend */
    if (input->utxo && index != input->index &&
        (!pset_utxos_match(input->witness_utxo, &input->utxo->outputs[index]) ||
         !pset_check_explicit_proven(input, &input->utxo->outputs[index], 0)))
        return WALLY_EINVAL; /* Witness utxo mismatch or invalid proof */
#endif
    input->index = index;
    return WALLY_OK;
}

int wally_psbt_input_set_sequence(struct wally_psbt_input *input, uint32_t sequence)
{
    if (!input)
        return WALLY_EINVAL;
    input->sequence = sequence;
    return WALLY_OK;
}

int wally_psbt_input_clear_sequence(struct wally_psbt_input *input)
{
    return wally_psbt_input_set_sequence(input, WALLY_TX_SEQUENCE_FINAL);
}

int wally_psbt_input_set_required_locktime(struct wally_psbt_input *input, uint32_t locktime)
{
    if (!input || !locktime || locktime < PSBT_LOCKTIME_MIN_TIMESTAMP)
        return WALLY_EINVAL;
    input->required_locktime = locktime;
    return WALLY_OK;
}

int wally_psbt_input_clear_required_locktime(struct wally_psbt_input *input)
{
    if (!input)
        return WALLY_EINVAL;
    input->required_locktime = 0;
    return WALLY_OK;
}

int wally_psbt_input_set_required_lockheight(struct wally_psbt_input *input, uint32_t lockheight)
{
    if (!input || !lockheight || lockheight >= PSBT_LOCKTIME_MIN_TIMESTAMP)
        return WALLY_EINVAL;
    input->required_lockheight = lockheight;
    return WALLY_OK;
}

int wally_psbt_input_clear_required_lockheight(struct wally_psbt_input *input)
{
    if (!input)
        return WALLY_EINVAL;
    input->required_lockheight = 0;
    return WALLY_OK;
}

/* Verify a DER encoded ECDSA sig plus sighash byte */
static int der_sig_verify(const unsigned char *der, size_t der_len)
{
    unsigned char sig[EC_SIGNATURE_LEN];
    if (der_len)
        return wally_ec_sig_from_der(der, der_len - 1, sig, sizeof(sig));
    return WALLY_EINVAL;
}

static int pubkey_sig_verify(const unsigned char *key, size_t key_len,
                             const unsigned char *val, size_t val_len)
{
    int ret = wally_ec_public_key_strict_verify(key, key_len);
    if (ret == WALLY_OK)
        ret = der_sig_verify(val, val_len);
    return ret;
}

static int map_leaf_hashes_verify(const unsigned char *key, size_t key_len,
                                  const unsigned char *val, size_t val_len)
{
    int ret = wally_ec_xonly_public_key_verify(key, key_len);
    if (ret == WALLY_OK) {
        if (BYTES_INVALID(val, val_len) || (val_len && val_len % SHA256_LEN) ||
            val_len > PSBT_TAPLEAF_HASHES_MAX_LEN)
            ret = WALLY_EINVAL;
    }
    return ret;
}

/* BIP-371 PSBT_IN_TAP_SCRIPT_SIG: key = x-only pubkey(32) + leaf hash(32),
 * value = 64 or 65 byte BIP-340 Schnorr signature. */
static int taproot_leaf_signature_verify(const unsigned char *key, size_t key_len,
                                         const unsigned char *val, size_t val_len)
{
    if (!key || key_len != EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN)
        return WALLY_EINVAL;
    if (wally_ec_xonly_public_key_verify(key, EC_XONLY_PUBLIC_KEY_LEN) != WALLY_OK)
        return WALLY_EINVAL;
    if (!val || (val_len != EC_SIGNATURE_LEN && val_len != EC_SIGNATURE_LEN + 1))
        return WALLY_EINVAL;
    return WALLY_OK;
}

/* BIP-371 PSBT_IN_TAP_LEAF_SCRIPT: key = BIP-341 control block, value = the
 * tapscript (the leaf version is taken from the control block, see BIP-341).
 * The tapscript may be empty. */
static int taproot_leaf_script_verify(const unsigned char *key, size_t key_len,
                                      const unsigned char *val, size_t val_len)
{
    if (wally_bip341_control_block_verify(key, key_len) != WALLY_OK)
        return WALLY_EINVAL;
    if (BYTES_INVALID(val, val_len))
        return WALLY_EINVAL;
    return WALLY_OK;
}

/* BIP-371 PSBT_OUT_TAP_TREE value: a depth-first sequence of
 * <8-bit depth> <8-bit leaf version> <compact-size scriptlen> <script>. */
static int taproot_tree_value_verify(const unsigned char *val, size_t val_len)
{
    /* branch[d] is set while a node at depth d waits for its sibling */
    bool branch[WALLY_DESCRIPTOR_TAPTREE_MAX_DEPTH + 1];
    size_t branch_len = 0, depth;

    if (!val || !val_len)
        return WALLY_EINVAL;
    while (val_len) {
        uint64_t script_len;
        size_t vlen;
        if (val_len < 3)
            return WALLY_EINVAL; /* depth(1) + leaf version(1) + >=1 script-len byte */
        depth = val[0];
        if (depth > WALLY_DESCRIPTOR_TAPTREE_MAX_DEPTH)
            return WALLY_EINVAL; /* depth exceeds the BIP-341 maximum */
        if (depth + 1 < branch_len)
            return WALLY_EINVAL; /* leaf above an unfinished branch */
        while (branch_len > depth && branch[depth]) {
            --branch_len; /* combine with its sibling */
            if (!depth)
                return WALLY_EINVAL; /* leaf after the tree is complete */
            --depth;
        }
        while (branch_len <= depth)
            branch[branch_len++] = false;
        branch[depth] = true;
        if ((val[1] & 1u) || val[1] == 0x50u)
            return WALLY_EINVAL; /* leaf version parity bit set, or annex tag */
        val += 2;
        val_len -= 2;
        vlen = varint_length_from_bytes(val); /* safe: val_len >= 1 here */
        if (val_len < vlen || !varint_is_canonical(val))
            return WALLY_EINVAL;
        varint_from_bytes(val, &script_len);
        val += vlen;
        val_len -= vlen;
        if (script_len > val_len)
            return WALLY_EINVAL; /* script overruns the buffer */
        val += script_len;
        val_len -= script_len;
    }
    return branch_len == 1 && branch[0] ? WALLY_OK : WALLY_EINVAL;
}

/* Integer-keyed map of PSBT_OUT_TAP_TREE values (key is NULL). */
static int taproot_tree_verify(const unsigned char *key, size_t key_len,
                               const unsigned char *val, size_t val_len)
{
    (void)key_len;
    if (key)
        return WALLY_EINVAL;
    return taproot_tree_value_verify(val, val_len);
}

static int psbt_input_field_verify(uint32_t field_type,
                                   const unsigned char *val, size_t val_len)
{
    if (val) {
        switch (field_type) {
        case PSBT_IN_REDEEM_SCRIPT:
        case PSBT_IN_WITNESS_SCRIPT:
        case PSBT_IN_FINAL_SCRIPTSIG:
        case PSBT_IN_POR_COMMITMENT:
            /* Scripts, or UTF-8 proof of reserves message */
            return val_len ? WALLY_OK : WALLY_EINVAL;
        case PSBT_IN_TAP_KEY_SIG:
            /* 64 byte Schnorr signature, optionally with a sighash byte */
            return val_len == EC_SIGNATURE_LEN || val_len == EC_SIGNATURE_LEN + 1 ? WALLY_OK : WALLY_EINVAL;
        case PSBT_IN_TAP_INTERNAL_KEY:
        case PSBT_IN_TAP_MERKLE_ROOT:
            /* 32 byte x-only pubkey, or 32 byte merkle hash */
            return val_len == SHA256_LEN ? WALLY_OK : WALLY_EINVAL;
        default:
            break;
        }
    }
    return WALLY_EINVAL;
}

static int musig2_participant_pubkeys_verify(const unsigned char *key, size_t key_len,
                                             const unsigned char *val, size_t val_len)
{
    size_t i;

    /* Key must be a 33-byte compressed pubkey; value N*33, N>=2 */
    if (!key || key_len != EC_PUBLIC_KEY_LEN ||
        wally_ec_public_key_verify(key, key_len) != WALLY_OK)
        return WALLY_EINVAL;
    if (!val || val_len < EC_PUBLIC_KEY_LEN * 2 || val_len % EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    for (i = 0; i < val_len; i += EC_PUBLIC_KEY_LEN)
        if (wally_ec_public_key_verify(val + i, EC_PUBLIC_KEY_LEN) != WALLY_OK)
            return WALLY_EINVAL;
    return WALLY_OK;
}

static int musig2_composite_key_verify(const unsigned char *key, size_t key_len,
                                       const unsigned char *val, size_t val_len,
                                       size_t expected_val_len)
{
    /* Key: participant (33) + agg (33) + optional leaf_hash (32) */
    if (!key || (key_len != EC_PUBLIC_KEY_LEN * 2 &&
                 key_len != EC_PUBLIC_KEY_LEN * 2 + SHA256_LEN))
        return WALLY_EINVAL;
    if (wally_ec_public_key_verify(key, EC_PUBLIC_KEY_LEN) != WALLY_OK ||
        wally_ec_public_key_verify(key + EC_PUBLIC_KEY_LEN,
                                   EC_PUBLIC_KEY_LEN) != WALLY_OK)
        return WALLY_EINVAL;
    if (!val || val_len != expected_val_len)
        return WALLY_EINVAL;
    return WALLY_OK;
}

static int musig2_pubnonce_verify(const unsigned char *key, size_t key_len,
                                  const unsigned char *val, size_t val_len)
{
    return musig2_composite_key_verify(key, key_len, val, val_len,
                                       WALLY_MUSIG_PUBNONCE_LEN);
}

static int musig2_partial_sig_verify(const unsigned char *key, size_t key_len,
                                     const unsigned char *val, size_t val_len)
{
    return musig2_composite_key_verify(key, key_len, val, val_len,
                                       WALLY_MUSIG_PARTIAL_SIG_LEN);
}

static int psbt_map_input_field_verify(const unsigned char *key, size_t key_len,
                                       const unsigned char *val, size_t val_len)
{
    return key ? WALLY_EINVAL : psbt_input_field_verify(key_len, val, val_len);
}

static int psbt_output_field_verify(uint32_t field_type,
                                    const unsigned char *val, size_t val_len)
{
    switch (field_type) {
    case PSBT_OUT_REDEEM_SCRIPT:
    case PSBT_OUT_WITNESS_SCRIPT:
        /* Scripts */
        return val_len ? WALLY_OK : WALLY_EINVAL;
    case PSBT_OUT_TAP_INTERNAL_KEY:
        /* 32 byte x-only pubkey */
        return val && val_len == SHA256_LEN ? WALLY_OK : WALLY_EINVAL;
    case PSBT_OUT_TAP_TREE:
        return taproot_tree_value_verify(val, val_len);
    default:
        break;
    }
    return WALLY_EINVAL;
}

static int psbt_map_output_field_verify(const unsigned char *key, size_t key_len,
                                        const unsigned char *val, size_t val_len)
{
    return key ? WALLY_EINVAL : psbt_output_field_verify(key_len, val, val_len);
}

#ifdef BUILD_ELEMENTS
static int pset_input_field_verify(uint32_t field_type,
                                   const unsigned char *val, size_t val_len)
{
    if (!val || !val_len)
        return WALLY_EINVAL;
    switch (field_type) {
    case PSET_IN_ISSUANCE_VALUE_COMMITMENT:
    case PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT:
        /* 33 byte commitments */
        if (val_len != WALLY_TX_ASSET_CT_LEN ||
            confidential_value_length_from_bytes(val) != WALLY_TX_ASSET_CT_LEN)
            return WALLY_EINVAL;
        break;
    case PSET_IN_ISSUANCE_VALUE_RANGEPROOF:
    case PSET_IN_ISSUANCE_INFLATION_KEYS_RANGEPROOF:
    case PSET_IN_PEG_IN_TXOUT_PROOF:
    case PSET_IN_PEG_IN_CLAIM_SCRIPT:
    case PSET_IN_UTXO_RANGEPROOF:
    case PSET_IN_ISSUANCE_BLIND_VALUE_PROOF:
    case PSET_IN_ISSUANCE_BLIND_INFLATION_KEYS_PROOF:
    case PSET_IN_VALUE_PROOF:
    case PSET_IN_ASSET_PROOF:
        /* Byte sequences of varying lengths */
        break;
    case PSET_IN_PEG_IN_GENESIS_HASH:
    case PSET_IN_ISSUANCE_BLINDING_NONCE:
    case PSET_IN_ISSUANCE_ASSET_ENTROPY:
    case PSET_IN_EXPLICIT_ASSET:
        /* 32 byte hash, entropy, or asset */
        if (val_len != SHA256_LEN)
            return WALLY_EINVAL;
        break;
    default:
        return WALLY_EINVAL;
    }
    return WALLY_OK;
}

static int pset_map_input_field_verify(const unsigned char *key, size_t key_len,
                                       const unsigned char *val, size_t val_len)
{
    return key ? WALLY_EINVAL : pset_input_field_verify(key_len, val, val_len);
}

static int pset_output_field_verify(uint32_t field_type,
                                    const unsigned char *val, size_t val_len)
{
    size_t len;
    if (!val || !val_len)
        return WALLY_EINVAL;
    switch (field_type) {
    case PSET_OUT_ASSET:
        /* 32 byte asset id */
        if (val_len != ASSET_TAG_LEN)
            return WALLY_EINVAL;
        break;
    case PSET_OUT_VALUE_COMMITMENT:
        len = confidential_value_length_from_bytes(val);
        if (len != val_len ||
            (len != WALLY_TX_ASSET_CT_VALUE_LEN && len != WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN))
            return WALLY_EINVAL;
        break;
    case PSET_OUT_ASSET_COMMITMENT:
        /* 33 byte commitments */
        if (val_len != WALLY_TX_ASSET_CT_LEN ||
            confidential_asset_length_from_bytes(val) != WALLY_TX_ASSET_CT_LEN)
            return WALLY_EINVAL;
        break;
    case PSET_OUT_BLINDING_PUBKEY:
    case PSET_OUT_ECDH_PUBKEY:
        /* 33 byte compressed pubkeys */
        if (val_len != EC_PUBLIC_KEY_LEN)
            return WALLY_EINVAL; /* Uncompressed keys are not allowed */
        return wally_ec_public_key_strict_verify(val, val_len);
        break;
    case PSET_OUT_VALUE_RANGEPROOF:
    case PSET_OUT_ASSET_SURJECTION_PROOF:
    case PSET_OUT_BLIND_VALUE_PROOF:
    case PSET_OUT_BLIND_ASSET_PROOF:
        /* Byte sequences of varying lengths */
        break;
    default:
        return WALLY_EINVAL;
    }
    return WALLY_OK;
}

static int pset_map_output_field_verify(const unsigned char *key, size_t key_len,
                                        const unsigned char *val, size_t val_len)
{
    return key ? WALLY_EINVAL : pset_output_field_verify(key_len, val, val_len);
}
#endif /* BUILD_ELEMENTS */

#ifndef WALLY_ABI_NO_ELEMENTS
int wally_psbt_input_set_amount(struct wally_psbt_input *input, uint64_t amount)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!input)
        return WALLY_EINVAL;
    if (utxo_has_explicit_value(input->witness_utxo))
        return WALLY_EINVAL; /* UTXO value is already explicit */
    input->amount = amount;
    input->has_amount = 1u;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_input_generate_explicit_proofs(
    struct wally_psbt_input *input,
    uint64_t satoshi,
    const unsigned char *asset, size_t asset_len,
    const unsigned char *abf, size_t abf_len,
    const unsigned char *vbf, size_t vbf_len,
    const unsigned char *entropy, size_t entropy_len)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    const struct wally_tx_output *utxo = utxo_from_input(NULL, input, false);
    unsigned char proof[ASSET_SURJECTIONPROOF_MAX_LEN]; /* > ASSET_EXPLICIT_RANGEPROOF_MAX_LEN */
    size_t proof_len;
    int ret;

    if (!utxo || utxo_has_explicit_value(utxo) || utxo_has_explicit_asset(utxo))
        return WALLY_EINVAL; /* No UTXO, or UTXO value/asset already explicit */

    /* Generate the explicit proofs and set them in the input */
    ret = wally_explicit_rangeproof(satoshi, entropy, entropy_len,
                                    vbf, vbf_len,
                                    utxo->value, utxo->value_len,
                                    utxo->asset, utxo->asset_len,
                                    proof, sizeof(proof), &proof_len);
    if (ret == WALLY_OK) {
        if (proof_len > sizeof(proof))
            ret = WALLY_ERROR; /* Should never happen */
        else
            ret = wally_psbt_input_set_amount_rangeproof(input, proof, proof_len);
        if (ret == WALLY_OK)
            ret = wally_psbt_input_set_amount(input, satoshi);
    }
    if (ret == WALLY_OK) {
        proof_len = ASSET_EXPLICIT_SURJECTIONPROOF_LEN;
        ret = wally_explicit_surjectionproof(asset, asset_len,
                                             abf, abf_len,
                                             utxo->asset, utxo->asset_len,
                                             proof, proof_len);
    }
    if (ret == WALLY_OK) {
        ret = wally_psbt_input_set_asset_surjectionproof(input, proof, proof_len);
        if (ret == WALLY_OK)
            ret = wally_psbt_input_set_asset(input, asset, asset_len);
    }

    if (ret != WALLY_OK) {
        wally_psbt_input_clear_amount_rangeproof(input); /* Clears amount */
        wally_psbt_input_clear_asset_surjectionproof(input); /* Clears asset */
    }
    wally_clear(proof, sizeof(proof));
    return ret;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_input_clear_amount(struct wally_psbt_input *input)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!input)
        return WALLY_EINVAL;
    input->amount = 0;
    input->has_amount = 0;
    /* Remove any associated explicit value proof */
    wally_map_remove_integer(&input->pset_fields, PSET_IN_VALUE_PROOF);
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_input_set_issuance_amount(struct wally_psbt_input *input,
                                         uint64_t amount)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!input)
        return WALLY_EINVAL;
    input->issuance_amount = amount;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_input_set_inflation_keys(struct wally_psbt_input *input,
                                        uint64_t amount)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!input)
        return WALLY_EINVAL;
    input->inflation_keys = amount;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_input_set_pegin_amount(struct wally_psbt_input *input, uint64_t amount)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!input)
        return WALLY_EINVAL;
    input->pegin_amount = amount;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

SET_STRUCT_PSET(wally_psbt_input, pegin_tx, wally_tx, tx_clone_alloc, wally_tx_free)
SET_STRUCT_PSET(wally_psbt_input, pegin_witness, wally_tx_witness_stack,
                wally_tx_witness_stack_clone_alloc, wally_tx_witness_stack_free)

MAP_INNER_FIELD_PSET(input, issuance_amount_commitment, PSET_IN_ISSUANCE_VALUE_COMMITMENT,)
MAP_INNER_FIELD_PSET(input, issuance_amount_rangeproof, PSET_IN_ISSUANCE_VALUE_RANGEPROOF,)
MAP_INNER_FIELD_PSET(input, issuance_blinding_nonce, PSET_IN_ISSUANCE_BLINDING_NONCE,)
MAP_INNER_FIELD_PSET(input, issuance_asset_entropy, PSET_IN_ISSUANCE_ASSET_ENTROPY,)
MAP_INNER_FIELD_PSET(input, issuance_amount_blinding_rangeproof, PSET_IN_ISSUANCE_BLIND_VALUE_PROOF,)
MAP_INNER_FIELD_PSET(input, pegin_claim_script, PSET_IN_PEG_IN_CLAIM_SCRIPT,)
MAP_INNER_FIELD_PSET(input, pegin_genesis_blockhash, PSET_IN_PEG_IN_GENESIS_HASH,)
MAP_INNER_FIELD_PSET(input, pegin_txout_proof, PSET_IN_PEG_IN_TXOUT_PROOF,)
MAP_INNER_FIELD_PSET(input, inflation_keys_commitment, PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT,)
MAP_INNER_FIELD_PSET(input, inflation_keys_rangeproof, PSET_IN_ISSUANCE_INFLATION_KEYS_RANGEPROOF,)
MAP_INNER_FIELD_PSET(input, inflation_keys_blinding_rangeproof, PSET_IN_ISSUANCE_BLIND_INFLATION_KEYS_PROOF,)
MAP_INNER_FIELD_PSET(input, amount_rangeproof, PSET_IN_VALUE_PROOF,
                     if (p) { p->amount = 0; p->has_amount = 0; })
MAP_INNER_FIELD_PSET(input, asset, PSET_IN_EXPLICIT_ASSET,
                     if (p && ret == WALLY_OK) ret = wally_map_remove_integer(&p->pset_fields, PSET_IN_ASSET_PROOF);)
MAP_INNER_FIELD_PSET(input, asset_surjectionproof, PSET_IN_ASSET_PROOF,
                     if (p && ret == WALLY_OK) ret = wally_map_remove_integer(&p->pset_fields, PSET_IN_EXPLICIT_ASSET);)
MAP_INNER_FIELD_PSET(input, utxo_rangeproof, PSET_IN_UTXO_RANGEPROOF,)
#endif /* WALLY_ABI_NO_ELEMENTS */

static void psbt_input_init(struct wally_psbt_input *input)
{
    wally_clear(input, sizeof(*input));
    wally_map_init(0, wally_keypath_public_key_verify, &input->keypaths);
    wally_map_init(0, pubkey_sig_verify, &input->signatures);
    wally_map_init(0, NULL, &input->unknowns);
    wally_map_init(0, wally_map_hash_preimage_verify, &input->preimages);
    wally_map_init(0, psbt_map_input_field_verify, &input->psbt_fields);
    wally_map_init(0, taproot_leaf_signature_verify, &input->taproot_leaf_signatures);
    wally_map_init(0, taproot_leaf_script_verify, &input->taproot_leaf_scripts);
    wally_map_init(0, map_leaf_hashes_verify, &input->taproot_leaf_hashes);
    wally_map_init(0, wally_keypath_xonly_public_key_verify, &input->taproot_leaf_paths);
    wally_map_init(0, musig2_participant_pubkeys_verify, &input->musig2_pubkeys);
    wally_map_init(0, musig2_pubnonce_verify, &input->musig2_pubnonces);
    wally_map_init(0, musig2_partial_sig_verify, &input->musig2_partial_sigs);
#ifdef BUILD_ELEMENTS
    wally_map_init(0, pset_map_input_field_verify, &input->pset_fields);
#endif /* BUILD_ELEMENTS */
}

static int psbt_input_free(struct wally_psbt_input *input, bool free_parent)
{
    if (input) {
        wally_tx_free(input->utxo);
        wally_tx_output_free(input->witness_utxo);
        wally_tx_witness_stack_free(input->final_witness);
        wally_map_clear(&input->keypaths);
        wally_map_clear(&input->signatures);
        wally_map_clear(&input->unknowns);
        wally_map_clear(&input->preimages);
        wally_map_clear(&input->psbt_fields);
        wally_map_clear(&input->taproot_leaf_signatures);
        wally_map_clear(&input->taproot_leaf_scripts);
        wally_map_clear(&input->taproot_leaf_hashes);
        wally_map_clear(&input->taproot_leaf_paths);
        wally_map_clear(&input->musig2_pubkeys);
        wally_map_clear(&input->musig2_pubnonces);
        wally_map_clear(&input->musig2_partial_sigs);
#ifdef BUILD_ELEMENTS
        wally_tx_free(input->pegin_tx);
        wally_tx_witness_stack_free(input->pegin_witness);
        wally_map_clear(&input->pset_fields);
#endif /* BUILD_ELEMENTS */
        wally_clear(input, sizeof(*input));
        if (free_parent)
            wally_free(input);
    }
    return WALLY_OK;
}

static void psbt_inputs_free(struct wally_psbt_input *inputs, size_t num_inputs)
{
    if (inputs) {
        for (size_t i = 0; i < num_inputs; ++i)
            psbt_input_free(&inputs[i], false);
        wally_free(inputs);
    }
}

MAP_INNER_FIELD(output, redeem_script, PSBT_OUT_REDEEM_SCRIPT, psbt_fields,)
MAP_INNER_FIELD(output, witness_script, PSBT_OUT_WITNESS_SCRIPT, psbt_fields,)
MAP_INNER_FIELD(output, taproot_internal_key, PSBT_OUT_TAP_INTERNAL_KEY, psbt_fields,)
SET_MAP(wally_psbt_output, keypath,)
ADD_KEYPATH(wally_psbt_output)
ADD_TAP_KEYPATH(wally_psbt_output)
SET_MAP(wally_psbt_output, musig2_pubkey,)
int wally_psbt_output_add_musig2_participant_pubkeys(struct wally_psbt_output *output,
                                                     const unsigned char *agg_pubkey,
                                                     size_t agg_pubkey_len,
                                                     const unsigned char *participants,
                                                     size_t participants_len)
{
    if (!output || !agg_pubkey || agg_pubkey_len != EC_PUBLIC_KEY_LEN ||
        !participants || participants_len < EC_PUBLIC_KEY_LEN * 2 ||
        participants_len % EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    return wally_map_replace(&output->musig2_pubkeys,
                             agg_pubkey, agg_pubkey_len,
                             participants, participants_len);
}
SET_MAP(wally_psbt_output, unknown,)

int wally_psbt_output_set_script(struct wally_psbt_output *output,
                                 const unsigned char *bytes, size_t len)
{
    if (!output)
        return WALLY_EINVAL;
    return replace_bytes(bytes, len, &output->script, &output->script_len);
}

int wally_psbt_output_set_amount(struct wally_psbt_output *output, uint64_t amount)
{
    if (!output)
        return WALLY_EINVAL;
    output->amount = amount;
    output->has_amount = 1u;
    return WALLY_OK;
}

int wally_psbt_output_clear_amount(struct wally_psbt_output *output)
{
    if (!output)
        return WALLY_EINVAL;
    output->amount = 0;
    output->has_amount = 0;
    return WALLY_OK;
}

#ifndef WALLY_ABI_NO_ELEMENTS
int wally_psbt_output_set_blinder_index(struct wally_psbt_output *output, uint32_t index)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!output)
        return WALLY_EINVAL;
    output->blinder_index = index;
    output->has_blinder_index = 1u;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_output_clear_blinder_index(struct wally_psbt_output *output)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!output)
        return WALLY_EINVAL;
    output->blinder_index = 0;
    output->has_blinder_index = 0;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

MAP_INNER_FIELD_PSET(output, value_commitment, PSET_OUT_VALUE_COMMITMENT,)
MAP_INNER_FIELD_PSET(output, asset, PSET_OUT_ASSET,)
MAP_INNER_FIELD_PSET(output, asset_commitment, PSET_OUT_ASSET_COMMITMENT,)
MAP_INNER_FIELD_PSET(output, value_rangeproof, PSET_OUT_VALUE_RANGEPROOF,)
MAP_INNER_FIELD_PSET(output, asset_surjectionproof, PSET_OUT_ASSET_SURJECTION_PROOF,)
MAP_INNER_FIELD_PSET(output, blinding_public_key, PSET_OUT_BLINDING_PUBKEY,)
MAP_INNER_FIELD_PSET(output, ecdh_public_key, PSET_OUT_ECDH_PUBKEY,)
MAP_INNER_FIELD_PSET(output, value_blinding_rangeproof, PSET_OUT_BLIND_VALUE_PROOF,)
MAP_INNER_FIELD_PSET(output, asset_blinding_surjectionproof, PSET_OUT_BLIND_ASSET_PROOF,)

#ifdef BUILD_ELEMENTS
static int psbt_output_get_blinding_state(const struct wally_psbt_output *output, uint64_t *written)
{
    const struct wally_map_item *p;
    uint32_t ft;

    *written = 0;
    for (ft = PSET_OUT_VALUE_COMMITMENT; ft <= PSET_OUT_ECDH_PUBKEY; ++ft) {
        if (PSET_OUT_BLINDING_FIELDS & PSET_FT(ft)) {
            if ((p = wally_map_get_integer(&output->pset_fields, ft))) {
                *written |= PSET_FT(ft);
                if ((ft == PSET_OUT_BLINDING_PUBKEY || ft == PSET_OUT_ECDH_PUBKEY) &&
                    wally_ec_public_key_strict_verify(p->value, p->value_len) != WALLY_OK)
                    return WALLY_ERROR; /* Invalid */
            }
        }
    }
    return WALLY_OK;
}
#endif /* BUILD_ELEMENTS */

int wally_psbt_output_get_blinding_status(const struct wally_psbt_output *output,
                                          uint32_t flags, size_t *written)
{
#ifndef BUILD_ELEMENTS
    if (written)
        *written = 0;
    return WALLY_ERROR;
#else
    uint64_t state;

    if (written)
        *written = WALLY_PSET_BLINDED_NONE;
    if (!output || flags || !written)
        return WALLY_EINVAL;

    if (psbt_output_get_blinding_state(output, &state) != WALLY_OK)
        return WALLY_ERROR;

    if (PSET_BLINDING_STATE_REQUIRED(state)) {
        if (PSET_BLINDING_STATE_FULL(state))
            *written = WALLY_PSET_BLINDED_FULL;
        else if (PSET_BLINDING_STATE_PARTIAL(state))
            *written = WALLY_PSET_BLINDED_PARTIAL;
        else
            *written = WALLY_PSET_BLINDED_REQUIRED;
    }
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

#ifdef BUILD_ELEMENTS
/* Verify that unblinded values, their commitment, and commitment proof
 * are provided/elided where required, and proofs are valid if provided.
 */
static bool pset_check_proof(const struct wally_psbt_input *in,
                             const struct wally_tx_output *utxo,
                             const struct wally_psbt_output *out,
                             uint64_t value_bit,
                             uint64_t commitment_key, uint64_t proof_key, uint32_t flags)
{
    const bool is_mandatory = !!out; /* Both output commitments/values are mandatory */
    const bool is_utxo_value = in && (value_bit == PSET_FT(PSET_IN_EXPLICIT_VALUE));
    const bool is_utxo_asset = in && (value_bit == PSET_FT(PSET_IN_EXPLICIT_ASSET));
    const struct wally_map *pset_fields = out ? &out->pset_fields : &in->pset_fields;
    const struct wally_map_item *item, *proof;
    struct wally_map_item commitment, asset;
    uint64_t value = 0;
    bool has_value = false, has_explicit = false, do_verify = true;;
    int ret;

    if (!in && !out)
        return false; /* Not possible, but it fixes static analysis */

    wally_clear(&commitment, sizeof(commitment));
    wally_clear(&asset, sizeof(asset));

    /* Get the explicit proof, if any */
    proof = wally_map_get_integer(pset_fields, proof_key);

    /* Get the unblinded asset or value and its commitment, if any.
     * For value rangeproofs, also get the asset commitment: 'asset' is
     * - The unblinded asset value for asset surjection proofs, or
     * - The asset commitment, for value rangeproofs.
     */
    if (is_utxo_value || is_utxo_asset) {
        /* Get explicit value and commitments from the inputs UTXO */
        has_value = is_utxo_value && in->has_amount;
        value = in->amount;
        if (utxo) {
            if (is_utxo_value) {
                commitment.value = utxo->value;
                commitment.value_len = utxo->value_len;
                asset.value = utxo->asset;
                asset.value_len = utxo->asset_len;
                has_explicit = has_value;
            } else {
                commitment.value = utxo->asset;
                commitment.value_len = utxo->asset_len;
                if ((item = wally_map_get_integer(pset_fields, PSET_IN_EXPLICIT_ASSET)) != NULL) {
                    memcpy(&asset, item, sizeof(asset));
                    has_explicit = true;
                }
            }
        }
    } else {
        /* Get commitment from the PSET fields map */
        if ((item = wally_map_get_integer(pset_fields, commitment_key)) != NULL)
            memcpy(&commitment, item, sizeof(commitment));

        if (in) {
            /* Input issuance/re-issuance proofs */
            if (value_bit == PSET_FT(PSET_IN_ISSUANCE_VALUE))
                value = in->issuance_amount;
            else
                value = in->inflation_keys; /* PSET_FT(PSET_IN_ISSUANCE_INFLATION_KEYS_AMOUNT) */
            has_value = value != 0;
            has_explicit = has_value;
            /* FIXME: Elements doesn't currently ever generate or validate issuance
             *        proofs; its not immediately clear what the asset commitment
             *        should be for the rangeproof either */
            do_verify = false;
        } else {
            /* Output value/asset proofs */
            if (value_bit == PSBT_FT(PSBT_OUT_AMOUNT)) {
                value = out->amount;
                has_value = out->has_amount;
                has_explicit = has_value;
                if ((item = wally_map_get_integer(pset_fields, PSET_OUT_ASSET_COMMITMENT)) != NULL)
                    memcpy(&asset, item, sizeof(asset));
            } else {
                /* PSET_FT(PSET_OUT_ASSET) */
                if ((item = wally_map_get_integer(pset_fields, PSET_OUT_ASSET)) != NULL) {
                    memcpy(&asset, item, sizeof(asset));
                    has_explicit = true;
                }
            }
        }
    }

    if (proof && !commitment.value)
        return false; /* Proof without commitment value */
    if (commitment.value) {
        if (!has_explicit)
            return true; /* Explicit value has been removed, nothing to prove */
        if (!proof && (flags & WALLY_PSBT_PARSE_FLAG_STRICT))
            return false; /* value and commitment without range/surjection proof */
    } else if (!has_explicit && is_mandatory) {
        /* No value, commitment or proof for a mandatory field - invalid */
        return false;
    }

    if (!proof || !commitment.value || !has_explicit)
        return true; /* Nothing to validate */

    /* Validate the proof */
    if (has_value) {
        if (!do_verify) {
            ret = WALLY_OK;
        } else if (!asset.value || !asset.value_len) {
            /* For value rangeproofs, the asset commitment is mandatory
             * to allow verification, although the PSET spec misses this */
            ret = WALLY_EINVAL;
        } else
            ret = wally_explicit_rangeproof_verify(proof->value, proof->value_len, value,
                                                   commitment.value, commitment.value_len,
                                                   asset.value, asset.value_len);
    } else {
        ret = wally_explicit_surjectionproof_verify(proof->value, proof->value_len,
                                                    asset.value, asset.value_len,
                                                    commitment.value, commitment.value_len);
    }
    return ret == WALLY_OK;
}

static bool pset_check_explicit_proven(const struct wally_psbt_input *in,
                                       const struct wally_tx_output *utxo,
                                       uint32_t flags)
{
    /* Commitment key isn't used for PSET_IN_EXPLICIT_VALUE/ASSET */
    const uint64_t unused_key = 0xffffffff;
    return pset_check_proof(in, utxo, NULL, PSET_FT(PSET_IN_EXPLICIT_VALUE),
                            unused_key, PSET_IN_VALUE_PROOF, flags) &&
           pset_check_proof(in, utxo, NULL, PSET_FT(PSET_IN_EXPLICIT_ASSET),
                            unused_key, PSET_IN_ASSET_PROOF, flags);
}

/* Check explicit asset/value and their proofs are consistent */
static bool pset_check_explicit_fields(const struct wally_psbt_input *in,
                                       const struct wally_tx_output *utxo,
                                       uint32_t flags)
{
    const struct wally_map *fields = &in->pset_fields;
    const bool has_value = in->has_amount != 0;
    const bool has_asset = wally_map_get_integer(fields, PSET_IN_EXPLICIT_ASSET) != NULL;
    /* PSET is v2, so the spent output is found without the psbt */
    const struct wally_tx_output *spent = utxo_from_input(NULL, in, true);

    if (!pset_utxos_match(in->witness_utxo, spent))
        return false; /* witness/non-witness utxo mismatch */

    if (has_value != (wally_map_get_integer(fields, PSET_IN_VALUE_PROOF) != NULL) ||
        has_asset != (wally_map_get_integer(fields, PSET_IN_ASSET_PROOF) != NULL))
        return false; /* Each explicit field must be given with its proof */

    return pset_check_explicit_proven(in, utxo, flags);
}

/* True if explicit fields, commitments and proofs satisfy parsing rules */
static bool pset_output_proofs_are_valid(const struct wally_psbt_output *out)
{
    return pset_check_proof(NULL, NULL, out, PSBT_FT(PSBT_OUT_AMOUNT),
                            PSET_OUT_VALUE_COMMITMENT,
                            PSET_OUT_BLIND_VALUE_PROOF,
                            WALLY_PSBT_PARSE_FLAG_STRICT) &&
           pset_check_proof(NULL, NULL, out, PSET_FT(PSET_OUT_ASSET),
                            PSET_OUT_ASSET_COMMITMENT,
                            PSET_OUT_BLIND_ASSET_PROOF,
                            WALLY_PSBT_PARSE_FLAG_STRICT);
}
#endif /* BUILD_ELEMENTS */
#endif /* WALLY_ABI_NO_ELEMENTS */

static void psbt_output_init(struct wally_psbt_output *output)
{
    wally_clear(output, sizeof(*output));
    wally_map_init(0, wally_keypath_public_key_verify, &output->keypaths);
    wally_map_init(0, NULL, &output->unknowns);
    wally_map_init(0, psbt_map_output_field_verify, &output->psbt_fields);
    wally_map_init(0, taproot_tree_verify, &output->taproot_tree);
    wally_map_init(0, map_leaf_hashes_verify, &output->taproot_leaf_hashes);
    wally_map_init(0, wally_keypath_xonly_public_key_verify, &output->taproot_leaf_paths);
    wally_map_init(0, musig2_participant_pubkeys_verify, &output->musig2_pubkeys);
#ifdef BUILD_ELEMENTS
    wally_map_init(0, pset_map_output_field_verify, &output->pset_fields);
#endif /* BUILD_ELEMENTS */
}

static int psbt_output_free(struct wally_psbt_output *output, bool free_parent)
{
    if (output) {
        wally_map_clear(&output->keypaths);
        wally_map_clear(&output->unknowns);
        clear_and_free(output->script, output->script_len);
        wally_map_clear(&output->psbt_fields);
        wally_map_clear(&output->taproot_tree);
        wally_map_clear(&output->taproot_leaf_hashes);
        wally_map_clear(&output->taproot_leaf_paths);
        wally_map_clear(&output->musig2_pubkeys);
#ifdef BUILD_ELEMENTS
        wally_map_clear(&output->pset_fields);
#endif /* BUILD_ELEMENTS */

        wally_clear(output, sizeof(*output));
        if (free_parent)
            wally_free(output);
    }
    return WALLY_OK;
}

static void psbt_outputs_free(struct wally_psbt_output *outputs, size_t num_outputs)
{
    if (outputs) {
        for (size_t i = 0; i < num_outputs; ++i)
            psbt_output_free(&outputs[i], false);
        wally_free(outputs);
    }
}

static int psbt_init(uint32_t version, size_t num_inputs, size_t num_outputs,
                     size_t num_unknowns, uint32_t flags,
                     size_t max_num_inputs, size_t max_num_outputs,
                     struct wally_psbt *psbt_out)
{
    int ret;

    if (psbt_out)
        wally_clear(psbt_out, sizeof(*psbt_out));
    if ((version != PSBT_0 && version != PSBT_2) || !psbt_out)
        return WALLY_EINVAL; /* Only v0/v2 are specified/supported */
    if (num_inputs > TX_MAX_INPUTS || num_outputs > TX_MAX_OUTPUTS)
        return WALLY_EINVAL; /* Resulting tx would be non-standard */
#ifdef BUILD_ELEMENTS
    if (flags & ~WALLY_PSBT_INIT_PSET ||
        (flags & WALLY_PSBT_INIT_PSET && version != PSBT_2))
        return WALLY_EINVAL;
#else
    if (flags)
        return WALLY_EINVAL;
#endif /* BUILD_ELEMENTS */

    if (num_inputs) {
        if (num_inputs > max_num_inputs)
            num_inputs = max_num_inputs;
        psbt_out->inputs = array_calloc(num_inputs, sizeof(struct wally_psbt_input));
    }
    if (num_outputs) {
        if (num_outputs > max_num_outputs)
            num_outputs = max_num_outputs;
        psbt_out->outputs = array_calloc(num_outputs, sizeof(struct wally_psbt_output));
    }

    ret = wally_map_init(num_unknowns, NULL, &psbt_out->unknowns);
    if (ret == WALLY_OK)
        ret = wally_map_init(0, wally_keypath_bip32_verify, &psbt_out->global_xpubs);
#ifdef BUILD_ELEMENTS
    if (ret == WALLY_OK)
        ret = wally_map_init(0, scalar_verify, &psbt_out->global_scalars);
#endif /* BUILD_ELEMENTS */

    if (ret != WALLY_OK ||
        (num_inputs && !psbt_out->inputs) ||
        (num_outputs && !psbt_out->outputs)) {
        wally_free(psbt_out->inputs);
        wally_free(psbt_out->outputs);
        wally_map_clear(&psbt_out->unknowns);
        wally_clear(psbt_out, sizeof(*psbt_out));
        return ret != WALLY_OK ? ret : WALLY_ENOMEM;
    }

    psbt_out->version = version;
    psbt_out->tx_version = 2u; /* Minimum tx version is 2 */
    /* Both inputs and outputs can be added to a newly created PSBT */
    psbt_out->tx_modifiable_flags = WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_OUTPUTS;

#ifdef BUILD_ELEMENTS
    if (flags & WALLY_PSBT_INIT_PSET)
        memcpy(psbt_out->magic, PSET_MAGIC, sizeof(PSET_MAGIC));
    else
#endif /* BUILD_ELEMENTS */
    memcpy(psbt_out->magic, PSBT_MAGIC, sizeof(PSBT_MAGIC));
    psbt_out->inputs_allocation_len = num_inputs;
    psbt_out->outputs_allocation_len = num_outputs;
    psbt_out->tx = NULL;
    return WALLY_OK;
}

static int psbt_init_alloc(uint32_t version, size_t num_inputs, size_t num_outputs,
                           size_t num_unknowns, uint32_t flags,
                           size_t max_num_inputs, size_t max_num_outputs,
                           struct wally_psbt **output)
{
    int ret;

    OUTPUT_CHECK;
    OUTPUT_ALLOC(struct wally_psbt);
    ret = psbt_init(version, num_inputs, num_outputs, num_unknowns, flags,
                    max_num_inputs, max_num_outputs, *output);
    if (ret != WALLY_OK) {
        wally_free(*output);
        *output = NULL;
    }
    return ret;
}

int wally_psbt_init_alloc(uint32_t version, size_t num_inputs, size_t num_outputs,
                          size_t num_unknowns, uint32_t flags, struct wally_psbt **output)
{
    return psbt_init_alloc(version, num_inputs, num_outputs, num_unknowns,
                           flags, TX_MAX_INPUTS_ALLOC, TX_MAX_OUTPUTS_ALLOC,
                           output);
}

int wally_psbt_from_tx(const struct wally_tx *tx, uint32_t version,
                       uint32_t flags, struct wally_psbt **output)
{
    size_t i;
    int ret;

    if (output)
        *output = NULL;
    if (!tx || !output || (version == WALLY_PSBT_VERSION_2 && tx->version < 2u))
        return WALLY_EINVAL;
    ret = psbt_init_alloc(version, tx->num_inputs, tx->num_outputs, 0, flags,
                          tx->num_inputs, tx->num_outputs, output);
    if (ret == WALLY_OK && version == WALLY_PSBT_VERSION_0)
        ret = wally_psbt_set_global_tx(*output, tx);
    else {
        for (i = 0; ret == WALLY_OK && i < tx->num_inputs; ++i)
            ret = wally_psbt_add_tx_input_at(*output, i, 0, tx->inputs + i);
        for (i = 0; ret == WALLY_OK && i < tx->num_outputs; ++i)
            ret = wally_psbt_add_tx_output_at(*output, i, 0, tx->outputs + i);
        if (ret == WALLY_OK) {
            (*output)->tx_version = tx->version;
            ret = wally_psbt_set_fallback_locktime(*output, tx->locktime);
        }
    }
    if (ret != WALLY_OK) {
        wally_psbt_free(*output);
        *output = NULL;
    }
    return ret;
}

static void psbt_claim_allocated_inputs(struct wally_psbt *psbt, size_t num_inputs, size_t num_outputs)
{
    size_t i;

    /* Requires num_inputs/outputs are <= the allocated lengths */
    psbt->num_inputs = num_inputs;
    for (i = 0; i < num_inputs; i++) {
        psbt_input_init(psbt->inputs + i);
        psbt->inputs[i].sequence = WALLY_TX_SEQUENCE_FINAL;
    }
    psbt->num_outputs = num_outputs;
    for (i = 0; i < num_outputs; i++)
        psbt_output_init(psbt->outputs + i);
}

int wally_psbt_free(struct wally_psbt *psbt)
{
    if (psbt) {
        wally_tx_free(psbt->tx);
        psbt_inputs_free(psbt->inputs, psbt->num_inputs);
        psbt_outputs_free(psbt->outputs, psbt->num_outputs);

        wally_map_clear(&psbt->unknowns);
        wally_map_clear(&psbt->global_xpubs);
#ifdef BUILD_ELEMENTS
        wally_map_clear(&psbt->global_scalars);
#endif /* BUILD_ELEMENTS */
        wally_psbt_signing_cache_disable(psbt);
        clear_and_free(psbt, sizeof(*psbt));
    }
    return WALLY_OK;
}

int wally_psbt_get_global_tx_alloc(const struct wally_psbt *psbt, struct wally_tx **output)
{
    OUTPUT_CHECK;
    if (!psbt || psbt->version != PSBT_0)
        return WALLY_EINVAL;
    if (!psbt->tx)
        return WALLY_OK; /* Return a NULL tx if not present */
    return tx_clone_alloc(psbt->tx, output);
}

#define PSBT_GET(name, v) \
    int wally_psbt_get_ ## name(const struct wally_psbt *psbt, size_t *written) { \
        if (written) \
            *written = 0; \
        if (!psbt || !written || (v == PSBT_2 && psbt->version != v)) \
            return WALLY_EINVAL; \
        *written = psbt->name; \
        return WALLY_OK; \
    }

#ifdef BUILD_ELEMENTS
#define PSBT_GET_PSET(name, v) PSBT_GET(name, v)
#else
#define PSBT_GET_PSET(name, v) \
    int wally_psbt_get_ ## name(const struct wally_psbt *psbt, size_t *written) { \
        if (written) *written = 0; \
        return WALLY_ERROR; \
    }
#endif /* BUILD_ELEMENTS */

PSBT_GET(version, PSBT_0)
PSBT_GET(num_inputs, PSBT_0)
PSBT_GET(num_outputs, PSBT_0)
PSBT_GET(fallback_locktime, PSBT_2)
PSBT_GET(tx_version, PSBT_2)
PSBT_GET(tx_modifiable_flags, PSBT_2)
#ifndef WALLY_ABI_NO_ELEMENTS
int wally_psbt_set_global_genesis_blockhash(
    struct wally_psbt *psbt,
    const unsigned char* genesis_blockhash, size_t genesis_blockhash_len)
{
    size_t is_pset;
    if ((wally_psbt_is_elements(psbt, &is_pset)) != WALLY_OK || !is_pset ||
        !genesis_blockhash || genesis_blockhash_len != SHA256_LEN)
        return WALLY_EINVAL;
    memcpy(psbt->genesis_blockhash, genesis_blockhash, genesis_blockhash_len);
    return WALLY_OK;
}

int wally_psbt_has_global_genesis_blockhash(struct wally_psbt *psbt, size_t *written)
{
    size_t is_pset;
    if (written)
        *written = 0;
    if ((wally_psbt_is_elements(psbt, &is_pset)) != WALLY_OK || !is_pset || !written)
        return WALLY_EINVAL;
    *written = !mem_is_zero(psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash));
    return WALLY_OK;
}

int wally_psbt_get_global_genesis_blockhash(struct wally_psbt *psbt,
                                            unsigned char* bytes_out, size_t len,
                                            size_t *written)
{
    size_t has_blockhash;
    if (written)
        *written = 0;
     if ((wally_psbt_has_global_genesis_blockhash(psbt, &has_blockhash)) != WALLY_OK ||
        !bytes_out || len < SHA256_LEN || !written)
        return WALLY_EINVAL;
    if (has_blockhash) {
        memcpy(bytes_out, psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash));
        *written = sizeof(psbt->genesis_blockhash);
    }
    return WALLY_OK;
}
#endif /* WALLY_ABI_NO_ELEMENTS */

int wally_psbt_has_fallback_locktime(const struct wally_psbt *psbt, size_t *written)
{
    if (written)
        *written = 0;
    if (!psbt || !written || psbt->version != PSBT_2)
        return WALLY_EINVAL;
    *written = psbt->has_fallback_locktime ? 1 : 0;
    return WALLY_OK;
}

int wally_psbt_set_tx_version(struct wally_psbt *psbt, uint32_t tx_version) {
    if (!psbt || psbt->version != PSBT_2 || tx_version < 2u)
        return WALLY_EINVAL;
    psbt->tx_version = tx_version;
    return WALLY_OK;
}

int wally_psbt_set_fallback_locktime(struct wally_psbt *psbt, uint32_t locktime) {
    if (!psbt || psbt->version != PSBT_2)
        return WALLY_EINVAL;
    psbt->fallback_locktime = locktime;
    psbt->has_fallback_locktime = 1u;
    return WALLY_OK;
}

int wally_psbt_clear_fallback_locktime(struct wally_psbt *psbt) {
    if (!psbt || psbt->version != PSBT_2)
        return WALLY_EINVAL;
    psbt->fallback_locktime = 0u;
    psbt->has_fallback_locktime = 0u;
    return WALLY_OK;
}

int wally_psbt_set_tx_modifiable_flags(struct wally_psbt *psbt, uint32_t flags) {
    if (!psbt || psbt->version != PSBT_2 || (flags & ~0xff))
        return WALLY_EINVAL;
    psbt->tx_modifiable_flags = flags;
    return WALLY_OK;
}

int wally_psbt_find_input_spending_utxo(const struct wally_psbt *psbt,
                                        const unsigned char *txhash, size_t txhash_len,
                                        uint32_t utxo_index, size_t *written)
{
    size_t i;
    if (written)
        *written = 0;
    if (!psbt_is_valid(psbt) || !txhash || txhash_len != WALLY_TXHASH_LEN ||
        !written)
        return WALLY_EINVAL;
    for (i = 0; i < psbt->num_inputs; ++i) {
        if (psbt->version == PSBT_0) {
            const struct wally_tx_input *input = &psbt->tx->inputs[i];
            if (input->index == utxo_index &&
                !memcmp(input->txhash, txhash, txhash_len)) {
                *written = i + 1;
                return WALLY_OK;
            }
        } else {
            const struct wally_psbt_input *input = &psbt->inputs[i];
            if (input->index == utxo_index &&
                !memcmp(input->txhash, txhash, txhash_len)) {
                *written = i + 1;
                return WALLY_OK;
            }
        }
    }
    return WALLY_OK; /* Not found, return 0 */
}

/* Ensure a utxo is consistent with an inputs prevout details */
static bool psbt_validate_utxo(const struct wally_psbt *psbt,
                               const struct wally_psbt_input *input,
                               const struct wally_tx *utxo)
{
    size_t index;

    if (!psbt || !input)
        return false;

    if (!utxo)
        return true; /* Can always un-set the current utxo */

    index = input - psbt->inputs; /* Must be inside psbt->inputs */

    /* Check the prevout index exists in the utxo */
    if (psbt->version == PSBT_0) {
        uint32_t output_index;
        if (!psbt->tx || psbt->tx->num_inputs <= index)
            return false; /* Shouldn't happen! */
        output_index = psbt->tx->inputs[index].index;
        if (output_index >= utxo->num_outputs)
            return false;
    } else if (input->index >= utxo->num_outputs)
        return false;

    if (psbt->version == PSBT_0) {
        /* v0: Check against global tx input */
        return is_matching_txid(utxo, psbt->tx->inputs[index].txhash,
                                sizeof(psbt->tx->inputs[index].txhash));
    }

    /* v2: Check against psbt input prevout txid */
    return is_matching_txid(utxo, input->txhash, sizeof(input->txhash));
}

#ifndef WALLY_ABI_NO_ELEMENTS
int wally_psbt_get_global_scalars_size(const struct wally_psbt *psbt, size_t *written)
{
    if (written) *written = 0;
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt_is_valid(psbt) || psbt->version == PSBT_0 || !written)
        return WALLY_EINVAL;
    *written = psbt->global_scalars.num_items;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_find_global_scalar(struct wally_psbt *psbt,
                                  const unsigned char *scalar, size_t scalar_len,
                                  size_t *written)
{
    if (written) *written = 0;
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt_is_valid(psbt) || psbt->version == PSBT_0)
        return WALLY_EINVAL;
    return wally_map_find(&psbt->global_scalars, scalar, scalar_len, written);
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_get_global_scalar(const struct wally_psbt *psbt, size_t index,
                                 unsigned char *bytes_out, size_t len)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt_is_valid(psbt) || psbt->version == PSBT_0 ||
        index >= psbt->global_scalars.num_items ||
        !bytes_out || len != WALLY_SCALAR_OFFSET_LEN)
        return WALLY_EINVAL;
    memcpy(bytes_out, psbt->global_scalars.items[index].key, len);
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_add_global_scalar(struct wally_psbt *psbt,
                                 const unsigned char *scalar, size_t scalar_len)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt_is_valid(psbt) || psbt->version == PSBT_0)
        return WALLY_EINVAL;
    return wally_map_add(&psbt->global_scalars, scalar, scalar_len, NULL, 0);
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_set_global_scalars(struct wally_psbt *psbt, const struct wally_map *map_in)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt_is_valid(psbt) || psbt->version == PSBT_0)
        return WALLY_EINVAL;
    return wally_map_assign(&psbt->global_scalars, map_in);
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_set_pset_modifiable_flags(struct wally_psbt *psbt, uint32_t flags)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt_is_valid(psbt) || psbt->version == PSBT_0 || flags & ~PSET_TXMOD_ALL_FLAGS)
        return WALLY_EINVAL;
    psbt->pset_modifiable_flags = flags & ~WALLY_PSET_TXMOD_RESERVED;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

PSBT_GET_PSET(pset_modifiable_flags, PSBT_2)
#endif /* WALLY_ABI_NO_ELEMENTS */

int wally_psbt_is_finalized(const struct wally_psbt *psbt,
                            size_t *written)
{
    size_t i;

    if (written)
        *written = 0;
    if (!psbt_is_valid(psbt) || !written)
        return WALLY_EINVAL;

    for (i = 0; i < psbt->num_inputs; ++i) {
        if (!psbt->inputs[i].final_witness &&
            !wally_map_get_integer(&psbt->inputs[i].psbt_fields, PSBT_IN_FINAL_SCRIPTSIG))
            return WALLY_OK; /* Non fully finalized */
    }
    /* We are finalized if we have inputs since they are all finalized */
    *written = psbt->num_inputs ?  1 : 0;
    return WALLY_OK;
}

int wally_psbt_is_input_finalized(const struct wally_psbt *psbt,
                                  size_t index, size_t *written)
{
    return wally_psbt_input_is_finalized(psbt_get_input(psbt, index), written);
}

static int psbt_set_global_tx(struct wally_psbt *psbt, struct wally_tx *tx, bool do_clone)
{
    struct wally_tx *new_tx = NULL;
    struct wally_psbt_input *new_inputs = NULL;
    struct wally_psbt_output *new_outputs = NULL;
    size_t i;
    int ret;

    if (!psbt_is_valid(psbt) || !tx || psbt->tx || psbt->version != PSBT_0)
        return WALLY_EINVAL; /* PSBT must be v0 and completely empty */

    if (do_clone) {
        /* clone without scriptSigs and witnesses */
        const uint32_t clone_flags = WALLY_TX_CLONE_FLAG_NON_FINAL;
        if ((ret = wally_tx_clone_alloc(tx, clone_flags, &new_tx)) != WALLY_OK)
            return ret;
    } else {
        /* tx mustn't have scriptSigs or witnesses */
        for (i = 0; i < tx->num_inputs; ++i)
            if (tx->inputs[i].script || tx->inputs[i].witness)
                return WALLY_EINVAL;
    }

    if (psbt->inputs_allocation_len < tx->num_inputs) {
        new_inputs = array_calloc(tx->num_inputs, sizeof(struct wally_psbt_input));
        for (i = 0; new_inputs && i < tx->num_inputs; ++i)
            psbt_input_init(&new_inputs[i]);
    }

    if (psbt->outputs_allocation_len < tx->num_outputs) {
        new_outputs = array_calloc(tx->num_outputs, sizeof(struct wally_psbt_output));
        for (i = 0; new_outputs && i < tx->num_outputs; ++i)
            psbt_output_init(&new_outputs[i]);
    }

    if ((psbt->inputs_allocation_len < tx->num_inputs && !new_inputs) ||
        (psbt->outputs_allocation_len < tx->num_outputs && !new_outputs)) {
        psbt_inputs_free(new_inputs, tx->num_inputs);
        psbt_outputs_free(new_outputs, tx->num_outputs);
        wally_tx_free(new_tx);
        return WALLY_ENOMEM;
    }

    if (new_inputs) {
        psbt_inputs_free(psbt->inputs, psbt->num_inputs);
        psbt->inputs = new_inputs;
        psbt->inputs_allocation_len = tx->num_inputs;
    } else {
        for (i = 0; i < tx->num_inputs; ++i)
            psbt_input_init(&psbt->inputs[i]);
    }
    if (new_outputs) {
        psbt_outputs_free(psbt->outputs, psbt->num_outputs);
        psbt->outputs = new_outputs;
        psbt->outputs_allocation_len = tx->num_outputs;
    } else {
        for (i = 0; i < tx->num_outputs; ++i)
            psbt_output_init(&psbt->outputs[i]);
    }
    psbt->num_inputs = tx->num_inputs;
    psbt->num_outputs = tx->num_outputs;
    psbt->tx = do_clone ? new_tx : tx;
    return WALLY_OK;
}

int wally_psbt_set_global_tx(struct wally_psbt *psbt, const struct wally_tx *tx)
{
    return psbt_set_global_tx(psbt, (struct wally_tx *)tx, true);
}

#ifdef BUILD_ELEMENTS
static int add_commitment(const unsigned char *value, size_t value_len,
                          uint32_t ft, uint32_t ft_commitment,
                          struct wally_map *map_in)
{
    if (value_len <= 1)
        return WALLY_OK; /* Empty or null commitment */
    if (*value == 0x1) {
        /* Asset isn't blinded: add it as the non-commitment field */
        return wally_map_add_integer(map_in, ft, value + 1, value_len - 1);
    }
    return wally_map_add_integer(map_in, ft_commitment, value, value_len);
}

static int add_commitment_amount(const unsigned char *value, size_t value_len,
                                 uint32_t ft_commitment,
                                 uint64_t *amount, uint32_t *has_amount,
                                 struct wally_map *map_in)
{
    *amount = 0;
    *has_amount = 0;
    if (value_len <= 1)
        return WALLY_OK; /* Empty or null commitment */
    if (*value == 0x1) {
        /* Asset isn't blinded: add the explicit value and mark it present */
        if (wally_tx_confidential_value_to_satoshi(value, value_len, amount) != WALLY_OK)
            return WALLY_EINVAL;
        *has_amount = *value != 0;
        return WALLY_OK;
    }
    return wally_map_add_integer(map_in, ft_commitment, value, value_len);
}

static int psbt_input_from_tx_input_issuance(const struct wally_tx_input *txin,
                                             struct wally_psbt_input *dst)
{
    uint32_t has_amount;
    int ret = add_commitment_amount(txin->issuance_amount, txin->issuance_amount_len,
                                    PSET_IN_ISSUANCE_VALUE_COMMITMENT,
                                    &dst->issuance_amount, &has_amount,
                                    &dst->pset_fields);
    if (ret == WALLY_OK && txin->issuance_amount_rangeproof)
        ret = wally_map_add_integer(&dst->pset_fields, PSET_IN_ISSUANCE_VALUE_RANGEPROOF,
                                    txin->issuance_amount_rangeproof,
                                    txin->issuance_amount_rangeproof_len);
    if (ret == WALLY_OK)
        ret = add_commitment_amount(txin->inflation_keys, txin->inflation_keys_len,
                                    PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT,
                                    &dst->inflation_keys, &has_amount,
                                    &dst->pset_fields);
    if (ret == WALLY_OK && txin->inflation_keys_rangeproof)
        ret = wally_map_add_integer(&dst->pset_fields, PSET_IN_ISSUANCE_INFLATION_KEYS_RANGEPROOF,
                                    txin->inflation_keys_rangeproof,
                                    txin->inflation_keys_rangeproof_len);
    if (ret == WALLY_OK && !mem_is_zero(txin->blinding_nonce, sizeof(txin->blinding_nonce)))
        ret = wally_map_add_integer(&dst->pset_fields, PSET_IN_ISSUANCE_BLINDING_NONCE,
                                    txin->blinding_nonce, sizeof(txin->blinding_nonce));
    if (ret == WALLY_OK && !mem_is_zero(txin->entropy, sizeof(txin->entropy)))
        ret = wally_map_add_integer(&dst->pset_fields, PSET_IN_ISSUANCE_ASSET_ENTROPY,
                                    txin->entropy, sizeof(txin->entropy));
    return ret;
}

static int psbt_input_from_tx_input_pegin(const struct wally_tx_input *txin,
                                          struct wally_psbt_input *dst)
{
    (void)txin;
    (void)dst;
    return WALLY_ERROR; /* FIXME: Implement peg-in fields */
}
#endif /* BUILD_ELEMENTS */

static int psbt_input_from_tx_input(struct wally_psbt *psbt,
                                    const struct wally_tx_input *txin,
                                    bool is_pset, struct wally_psbt_input *dst)
{
    int ret = WALLY_OK;

    psbt_input_init(dst);
    if (psbt->version == PSBT_0)
        return WALLY_OK; /* Nothing to do */

    if (!is_pset && (txin->index & ~WALLY_TX_INDEX_MASK))
        return WALLY_EINVAL; /* Can't possibly be valid for v2 */
    memcpy(dst->txhash, txin->txhash, WALLY_TXHASH_LEN);
    dst->index = is_pset && txin->index != 0xffffffff
                 ? txin->index & WALLY_TX_INDEX_MASK : txin->index;
    dst->sequence = txin->sequence;

    if (psbt->version == PSBT_2) {
        if (is_pset) {
#ifdef BUILD_ELEMENTS
            if (txin->features & WALLY_TX_IS_ISSUANCE)
                ret = psbt_input_from_tx_input_issuance(txin, dst);
            if (ret == WALLY_OK && txin->features & WALLY_TX_IS_PEGIN)
                ret = psbt_input_from_tx_input_pegin(txin, dst);
#endif /* BUILD_ELEMENTS */
        }
    }
    if (ret != WALLY_OK)
        psbt_input_free(dst, false);
    return ret;
}

int wally_psbt_add_input_keypath(
    struct wally_psbt *psbt, uint32_t index,
    const unsigned char *pub_key, size_t pub_key_len,
    const unsigned char *fingerprint, size_t fingerprint_len,
    const uint32_t *child_path, size_t child_path_len)
{
    struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    if (!inp || !psbt_is_valid(psbt) ||
        !psbt_can_modify(psbt, WALLY_PSBT_TXMOD_INPUTS))
        return WALLY_EINVAL;

    return wally_psbt_input_keypath_add(inp, pub_key, pub_key_len,
                                        fingerprint, fingerprint_len,
                                        child_path, child_path_len);
}

int wally_psbt_add_input_taproot_keypath(
    struct wally_psbt *psbt,
    uint32_t index, uint32_t flags,
    const unsigned char *pub_key, size_t pub_key_len,
    const unsigned char *tapleaf_hashes, size_t tapleaf_hashes_len,
    const unsigned char *fingerprint, size_t fingerprint_len,
    const uint32_t *child_path, size_t child_path_len)
{
    struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    if (!inp || !psbt_is_valid(psbt) || flags ||
        !psbt_can_modify(psbt, WALLY_PSBT_TXMOD_INPUTS))
        return WALLY_EINVAL;

    return wally_psbt_input_taproot_keypath_add(inp, pub_key, pub_key_len,
                                                tapleaf_hashes, tapleaf_hashes_len,
                                                fingerprint, fingerprint_len,
                                                child_path, child_path_len);
}

int wally_psbt_input_add_taproot_leaf_script(
    struct wally_psbt_input *input,
    const unsigned char *control_block, size_t control_block_len,
    const unsigned char *script, size_t script_len)
{
    /* Note the maps verify_fn validates the control block and script */
    if (!input || BYTES_INVALID(script, script_len))
        return WALLY_EINVAL;
    return map_add(&input->taproot_leaf_scripts,
                   control_block, control_block_len,
                   script, script_len, false, false);
}

int wally_psbt_input_get_taproot_leaf_script_size(
    const struct wally_psbt_input *input, size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    *written = input->taproot_leaf_scripts.num_items;
    return WALLY_OK;
}

int wally_psbt_input_add_taproot_leaf_signature(
    struct wally_psbt_input *input,
    const unsigned char *pubkey_and_hash, size_t pubkey_and_hash_len,
    const unsigned char *sig, size_t sig_len)
{
    /* Note the maps verify_fn validates the key and signature */
    if (!input || !sig)
        return WALLY_EINVAL;
    return map_add(&input->taproot_leaf_signatures,
                   pubkey_and_hash, pubkey_and_hash_len,
                   sig, sig_len, false, false);
}

int wally_psbt_input_get_taproot_leaf_signature_size(
    const struct wally_psbt_input *input, size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    *written = input->taproot_leaf_signatures.num_items;
    return WALLY_OK;
}

int wally_psbt_input_get_taproot_keypaths_size(
    const struct wally_psbt_input *input, size_t *written)
{
    if (written)
        *written = 0;
    if (!input || !written)
        return WALLY_EINVAL;
    *written = input->taproot_leaf_paths.num_items;
    return WALLY_OK;
}

int wally_psbt_add_tx_input_at(struct wally_psbt *psbt,
                               uint32_t index, uint32_t flags,
                               const struct wally_tx_input *txin)
{
    struct wally_tx_input txin_copy;
    size_t is_pset;
    int ret = WALLY_OK;

    if (!psbt_is_valid(psbt) || (psbt->version == PSBT_0 && !psbt->tx) ||
        (flags & ~WALLY_PSBT_FLAG_NON_FINAL) || index > psbt->num_inputs || !txin)
        return WALLY_EINVAL;

    if (!psbt_can_modify(psbt, WALLY_PSBT_TXMOD_INPUTS))
        return WALLY_EINVAL; /* FIXME: WALLY_PSBT_TXMOD_SINGLE */

    if ((ret = wally_psbt_is_elements(psbt, &is_pset)) != WALLY_OK)
        return ret;

    if (psbt->num_inputs >= psbt->inputs_allocation_len &&
        (ret = array_grow((void *)&psbt->inputs, psbt->num_inputs,
                          &psbt->inputs_allocation_len,
                          sizeof(*psbt->inputs))) != WALLY_OK)
        return ret;

    memcpy(&txin_copy, txin, sizeof(*txin));
    if (flags & WALLY_PSBT_FLAG_NON_FINAL) {
        /* Clear scriptSig and witness before adding */
        txin_copy.script = NULL;
        txin_copy.script_len = 0;
        txin_copy.witness = NULL;
    }

    if (psbt->version == PSBT_0)
        ret = wally_tx_add_input_at(psbt->tx, index, &txin_copy);

    if (ret == WALLY_OK) {
        struct wally_psbt_input tmp, *dst = psbt->inputs + index;

        ret = psbt_input_from_tx_input(psbt, &txin_copy, !!is_pset, &tmp);
        if (ret == WALLY_OK) {
            memmove(dst + 1, dst, (psbt->num_inputs - index) * sizeof(*psbt->inputs));
            memcpy(dst, &tmp, sizeof(tmp));
            wally_clear(&tmp, sizeof(tmp));
            psbt->num_inputs += 1;
        } else if (psbt->version == PSBT_0)
            wally_tx_remove_input(psbt->tx, index); /* Undo tx insertion */
    }
    wally_clear(&txin_copy, sizeof(txin_copy));
    return ret;
}

int wally_psbt_remove_input(struct wally_psbt *psbt, uint32_t index)
{
    int ret = WALLY_OK;

    if (!psbt_is_valid(psbt) || (psbt->version == PSBT_0 && !psbt->tx) ||
        index >= psbt->num_inputs)
        return WALLY_EINVAL;

    if (!psbt_can_modify(psbt, WALLY_PSBT_TXMOD_INPUTS))
        return WALLY_EINVAL; /* FIXME: WALLY_PSBT_TXMOD_SINGLE */

    if (psbt->version == PSBT_0)
        ret = wally_tx_remove_input(psbt->tx, index);
    if (ret == WALLY_OK) {
        struct wally_psbt_input *to_remove = psbt->inputs + index;
        bool need_single = false;
        size_t i;
        if (psbt->version == PSBT_2 &&
            (to_remove->sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_SINGLE) {
            /* Remove SINGLE from tx modifiable flags if no longer needed */
            for (i = 0; i < psbt->num_inputs && !need_single; ++i) {
                need_single |= i != index &&
                               (psbt->inputs[i].sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_SINGLE;
            }
            if (!need_single)
                psbt->tx_modifiable_flags &= ~WALLY_PSBT_TXMOD_SINGLE;
        }
        psbt_input_free(to_remove, false);
        memmove(to_remove, to_remove + 1,
                (psbt->num_inputs - index - 1) * sizeof(*to_remove));
        psbt->num_inputs -= 1;
    }
    return ret;
}

static int psbt_output_from_tx_output(struct wally_psbt *psbt,
                                      const struct wally_tx_output *txout,
                                      bool is_pset, struct wally_psbt_output *dst)
{
    int ret;

    psbt_output_init(dst);
    if (psbt->version == PSBT_0)
        return WALLY_OK; /* Nothing to do */

    if (!is_pset && txout->satoshi > WALLY_SATOSHI_MAX)
        return WALLY_EINVAL; /* Invalid BTC amount */

    ret = replace_bytes(txout->script, txout->script_len,
                        &dst->script, &dst->script_len);
    if (ret == WALLY_OK) {
        /* Note we check for wallys sentinel indicating no explicit satoshi */
        dst->has_amount = txout->satoshi != MAX_INVALID_SATOSHI;
        dst->amount = dst->has_amount ? txout->satoshi : 0;
        if (is_pset) {
#ifdef BUILD_ELEMENTS
            ret = add_commitment(txout->asset, txout->asset_len,
                                 PSET_OUT_ASSET, PSET_OUT_ASSET_COMMITMENT,
                                 &dst->pset_fields);
            if (ret == WALLY_OK)
                ret = add_commitment_amount(txout->value, txout->value_len,
                                            PSET_OUT_VALUE_COMMITMENT,
                                            &dst->amount, &dst->has_amount,
                                            &dst->pset_fields);
            if (ret == WALLY_OK && txout->nonce_len)
                ret = wally_map_add_integer(&dst->pset_fields, PSET_OUT_ECDH_PUBKEY,
                                            txout->nonce, txout->nonce_len);
            if (ret == WALLY_OK && txout->surjectionproof_len)
                ret = wally_map_add_integer(&dst->pset_fields, PSET_OUT_ASSET_SURJECTION_PROOF,
                                            txout->surjectionproof, txout->surjectionproof_len);
            if (ret == WALLY_OK && txout->rangeproof_len)
                ret = wally_map_add_integer(&dst->pset_fields, PSET_OUT_VALUE_RANGEPROOF,
                                            txout->rangeproof, txout->rangeproof_len);
#endif /* BUILD_ELEMENTS */
        }
    }
    if (ret != WALLY_OK)
        psbt_output_free(dst, false);
    return ret;
}

int wally_psbt_add_output_keypath(
    struct wally_psbt *psbt, uint32_t index,
    const unsigned char *pub_key, size_t pub_key_len,
    const unsigned char *fingerprint, size_t fingerprint_len,
    const uint32_t *child_path, size_t child_path_len)
{
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (!p || !psbt_is_valid(psbt) ||
        !psbt_can_modify(psbt, WALLY_PSBT_TXMOD_OUTPUTS))
        return WALLY_EINVAL;

    return wally_psbt_output_keypath_add(p, pub_key, pub_key_len,
                                         fingerprint, fingerprint_len,
                                         child_path, child_path_len);
}

int wally_psbt_add_output_taproot_keypath(
    struct wally_psbt *psbt,
    uint32_t index, uint32_t flags,
    const unsigned char *pub_key, size_t pub_key_len,
    const unsigned char *tapleaf_hashes, size_t tapleaf_hashes_len,
    const unsigned char *fingerprint, size_t fingerprint_len,
    const uint32_t *child_path, size_t child_path_len)
{
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (!p || !psbt_is_valid(psbt) || flags ||
        !psbt_can_modify(psbt, WALLY_PSBT_TXMOD_OUTPUTS))
        return WALLY_EINVAL;

    return wally_psbt_output_taproot_keypath_add(p, pub_key, pub_key_len,
                                                 tapleaf_hashes, tapleaf_hashes_len,
                                                 fingerprint, fingerprint_len,
                                                 child_path, child_path_len);
}

int wally_psbt_add_tx_output_at(struct wally_psbt *psbt,
                                uint32_t index, uint32_t flags,
                                const struct wally_tx_output *txout)
{
    size_t is_pset;
    int ret = WALLY_OK;

    if (!psbt_is_valid(psbt) || (psbt->version == PSBT_0 && !psbt->tx) ||
        flags || index > psbt->num_outputs || !txout)
        return WALLY_EINVAL;

    if (!psbt_can_modify(psbt, WALLY_PSBT_TXMOD_OUTPUTS))
        return WALLY_EINVAL; /* FIXME: WALLY_PSBT_TXMOD_SINGLE */

    if ((ret = wally_psbt_is_elements(psbt, &is_pset)) != WALLY_OK)
        return ret;

    if (psbt->num_outputs >= psbt->outputs_allocation_len &&
        (ret = array_grow((void *)&psbt->outputs, psbt->num_outputs,
                          &psbt->outputs_allocation_len,
                          sizeof(*psbt->outputs))) != WALLY_OK)
        return ret;

    if (psbt->version == PSBT_0)
        ret = wally_tx_add_output_at(psbt->tx, index, txout);

    if (ret == WALLY_OK) {
        struct wally_psbt_output tmp, *dst = psbt->outputs + index;

        ret = psbt_output_from_tx_output(psbt, txout, !!is_pset, &tmp);
        if (ret == WALLY_OK) {
            memmove(dst + 1, dst, (psbt->num_outputs - index) * sizeof(*psbt->outputs));
            memcpy(dst, &tmp, sizeof(tmp));
            wally_clear(&tmp, sizeof(tmp));
            psbt->num_outputs += 1;
        } else if (psbt->version == PSBT_0)
            wally_tx_remove_output(psbt->tx, index); /* Undo tx insertion */
    }
    return ret;
}

int wally_psbt_remove_output(struct wally_psbt *psbt, uint32_t index)
{
    int ret = WALLY_OK;

    if (!psbt_is_valid(psbt) || (psbt->version == PSBT_0 && !psbt->tx) ||
        index >= psbt->num_outputs)
        return WALLY_EINVAL;

    if (!psbt_can_modify(psbt, WALLY_PSBT_TXMOD_OUTPUTS))
        return WALLY_EINVAL; /* FIXME: WALLY_PSBT_TXMOD_SINGLE */

    if (psbt->version == PSBT_0)
        ret = wally_tx_remove_output(psbt->tx, index);
    if (ret == WALLY_OK) {
        struct wally_psbt_output *to_remove = psbt->outputs + index;
        psbt_output_free(to_remove, false);
        memmove(to_remove, to_remove + 1,
                (psbt->num_outputs - index - 1) * sizeof(*to_remove));
        psbt->num_outputs -= 1;
    }
    return ret;
}

static uint8_t pull_u8_subfield(const unsigned char **cursor, size_t *max)
{
    const unsigned char *val;
    size_t val_len;
    uint8_t ret;
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);
    ret = pull_u8(&val, &val_len);
    subfield_nomore_end(cursor, max, val, val_len);
    return ret;
}

static uint32_t pull_le32_subfield(const unsigned char **cursor, size_t *max)
{
    const unsigned char *val;
    size_t val_len;
    uint32_t ret;
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);
    ret = pull_le32(&val, &val_len);
    subfield_nomore_end(cursor, max, val, val_len);
    return ret;
}

static uint64_t pull_le64_subfield(const unsigned char **cursor, size_t *max)
{
    const unsigned char *val;
    size_t val_len;
    uint64_t ret;
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);
    ret = pull_le64(&val, &val_len);
    subfield_nomore_end(cursor, max, val, val_len);
    return ret;
}

static size_t pull_count_subfield(const unsigned char **cursor, size_t *max)
{
    const unsigned char *val;
    size_t val_len;
    uint64_t ret;
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);
    ret = pull_varint(&val, &val_len);
    subfield_nomore_end(cursor, max, val, val_len);
    if (ret > SIZE_MAX) {
        pull_failed(cursor, max); /* Count is too large for this platform */
        return 0;
    }
    return ret;
}

static int pull_output_varbuf(const unsigned char **cursor, size_t *max,
                              struct wally_psbt_output *output,
                              int (*set_fn)(struct wally_psbt_output *, const unsigned char *, size_t))
{
    const unsigned char *val;
    size_t val_len;
    pull_varlength_buff(cursor, max, &val, &val_len);
    return val_len ? set_fn(output, val, val_len) : WALLY_OK;
}

static int map_add_capped(struct wally_map *map_in, size_t max_items,
                          const unsigned char *key, size_t key_len,
                          const unsigned char *val, size_t val_len)
{
    if (map_in->num_items >= max_items)
        return WALLY_EINVAL; /* Unsupported number of map items */
    return map_add(map_in, key, key_len, val, val_len, false, false);
}

static int pull_map_item(const unsigned char **cursor, size_t *max,
                         const unsigned char *key, size_t key_len,
                         size_t max_items, struct wally_map *map_in)
{
    const unsigned char *val;
    size_t val_len;

    pull_varlength_buff(cursor, max, &val, &val_len);
    return map_add_capped(map_in, max_items, key, key_len,
                          val_len ? val : NULL, val_len);
}

static int pull_preimage(const unsigned char **cursor, size_t *max,
                         size_t type, const unsigned char *key, size_t key_len,
                         struct wally_map *map_in)
{
    const unsigned char *val;
    size_t val_len;

    pull_varlength_buff(cursor, max, &val, &val_len);
    if (map_in->num_items >= PSBT_MAX_MAP_ITEMS)
        return WALLY_EINVAL; /* Unsupported number of map items */
    return map_add_preimage_and_hash(map_in, key, key_len, val, val_len, type, false);
}

static int pull_tx(const unsigned char **cursor, size_t *max,
                   uint32_t tx_flags, struct wally_tx **tx_out)
{
    const unsigned char *val;
    size_t val_len;
    int ret;

    if (*tx_out)
        return WALLY_EINVAL; /* Duplicate */
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);
    ret = wally_tx_from_bytes(val, val_len,
                              tx_flags | WALLY_TX_FLAG_COMPLETE, tx_out);
    pull_subfield_end(cursor, max, val, val_len);
    return ret;
}

#ifdef BUILD_ELEMENTS
typedef size_t (*commitment_len_fn_t)(const unsigned char *);

static bool pull_commitment(const unsigned char **cursor, size_t *max,
                            const unsigned char **dst, size_t *len,
                            commitment_len_fn_t len_fn)
{
    if (!*cursor || !*max)
        return false;

    if (!(*len = len_fn(*cursor)))
        return false; /* Invalid commitment */
    if (!(*dst = pull_skip(cursor, max, *len)))
        return false;
    if (*len == 1u) {
        *dst = NULL; /* NULL commitment */
        *len = 0;
    }
    return true;
}
#endif /* BUILD_ELEMENTS */

static int pull_tx_output(const unsigned char **cursor, size_t *max,
                          bool is_pset, struct wally_tx_output **txout_out)
{
    const unsigned char *val, *script;
    size_t val_len, script_len;
    uint64_t satoshi;
    int ret;

    (void)is_pset;
    if (*txout_out)
        return WALLY_EINVAL; /* Duplicate */
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);

#ifdef BUILD_ELEMENTS
    if (is_pset) {
        const unsigned char *asset, *value, *nonce;
        size_t asset_len, value_len, nonce_len;

        if (!pull_commitment(&val, &val_len, &asset, &asset_len,
                             confidential_asset_length_from_bytes) ||
            !pull_commitment(&val, &val_len, &value, &value_len,
                             confidential_value_length_from_bytes) ||
            !pull_commitment(&val, &val_len, &nonce, &nonce_len,
                             confidential_nonce_length_from_bytes))
            return WALLY_EINVAL;
        if (!asset || !value)
            return WALLY_EINVAL; /* Elements: "Confidential values may not be null" */

        /* Note unlike non-Elements, script can be empty for fee outputs */
        pull_varint_buff(&val, &val_len, &script, &script_len);
        ret = wally_tx_elements_output_init_alloc(script_len ? script : NULL, script_len,
                                                  asset, asset_len,
                                                  value, value_len, nonce, nonce_len,
                                                  NULL, 0, NULL, 0, txout_out);
        subfield_nomore_end(cursor, max, val, val_len);
        return ret;
    }
#endif /* BUILD_ELEMENTS */
    satoshi = pull_le64(&val, &val_len);
    pull_varint_buff(&val, &val_len, &script, &script_len);
    if (!script || !script_len)
        return WALLY_EINVAL;
    ret = wally_tx_output_init_alloc(satoshi, script, script_len, txout_out);
    subfield_nomore_end(cursor, max, val, val_len);
    return ret;
}

/* BIP-174 proprietary keys are <0xfc> <id> <subtype> <keydata>,
 * where id is a compact size prefixed string and subtype a compact size.
 */
static bool is_valid_proprietary_key(const unsigned char *key, size_t key_len)
{
    if (!key || !key_len || *key != WALLY_PSBT_PROPRIETARY_TYPE)
        return true; /* Not a proprietary key */
    ++key;
    --key_len;
    pull_skip(&key, &key_len, pull_varlength(&key, &key_len)); /* identifier */
    if (pull_varint(&key, &key_len) > PSBT_MAX_FIELD_TYPE) /* subtype */
        return false; /* As Bitcoin Core's ReadCompactSize */
    return key != NULL;
}

/* Rewind cursor to prekey, and append unknown key/value to unknowns */
static int pull_unknown_key_value(const unsigned char **cursor, size_t *max,
                                  const unsigned char *pre_key,
                                  struct wally_map *unknowns)
{
    const unsigned char *key;
    size_t key_len;

    /* If we've already failed, it's invalid */
    if (!*cursor)
        return WALLY_EINVAL;

    /* We have to unwind a bit, to get entire key again. */
    *max += (*cursor - pre_key);
    *cursor = pre_key;

    pull_varlength_buff(cursor, max, &key, &key_len);
    if (!is_valid_proprietary_key(key, key_len))
        return WALLY_EINVAL;
    return pull_map_item(cursor, max, key, key_len,
                         PSBT_MAX_MAP_ITEMS, unknowns);
}

static uint64_t pull_field_type(const unsigned char **cursor, size_t *max,
                                const unsigned char **key, size_t *key_len,
                                bool is_pset, bool *is_pset_ft)
{
    uint64_t field_type;
    *is_pset_ft = false;
    pull_subfield_start(cursor, max, *key_len, key, key_len);
    field_type = pull_varint(key, key_len);
    if (field_type > PSBT_MAX_FIELD_TYPE)
        pull_failed(cursor, max); /* As Bitcoin Core's ReadCompactSize */
    if (is_pset && field_type == WALLY_PSBT_PROPRIETARY_TYPE) {
#ifdef BUILD_ELEMENTS
        const size_t pset_key_len = pull_varlength(key, key_len);
        if (is_pset_key(*key, pset_key_len)) {
            pull_skip(key, key_len, PSET_PREFIX_LEN);
            field_type = pull_varint(key, key_len);
            *is_pset_ft = true;
        }
#endif /* BUILD_ELEMENTS */
    }
    return field_type;
}

static int pull_taproot_leaf_signature(const unsigned char **cursor, size_t *max,
                                       const unsigned char **key, size_t *key_len,
                                       struct wally_map *leaf_sigs)
{
    const size_t sig_key_len = EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN;
    const unsigned char *val, *xonly_hash;
    size_t val_len;

    /* key = x-only pubkey + leaf hash */
    if (*key_len != sig_key_len || !(xonly_hash = pull_skip(key, key_len, *key_len)))
        return WALLY_EINVAL;
    subfield_nomore_end(cursor, max, *key, *key_len);

    pull_varlength_buff(cursor, max, &val, &val_len);
    /* Note the maps verify_fn validates the signature length */
    return map_add_capped(leaf_sigs, PSBT_MAX_MAP_ITEMS,
                          xonly_hash, sig_key_len, val, val_len);
}

static int pull_taproot_leaf_script(const unsigned char **cursor, size_t *max,
                                    const unsigned char **key, size_t *key_len,
                                    struct wally_map *leaf_scripts)
{
    const unsigned char *ctrl, *val;
    size_t ctrl_len = *key_len, val_len;

    ctrl = pull_skip(key, key_len, ctrl_len);
    if (wally_bip341_control_block_verify(ctrl, ctrl_len) != WALLY_OK)
        return WALLY_EINVAL;
    subfield_nomore_end(cursor, max, *key, *key_len);

    pull_varlength_buff(cursor, max, &val, &val_len);
    /* BIP-371: value is the tapscript followed by a 1-byte leaf version, which
     * must match the leaf version encoded in the control block. We store the
     * script only; the leaf version is always recovered from the control block.
     * The tapscript may be empty. */
    if (!val || !val_len || val[val_len - 1] != (ctrl[0] & 0xfeu))
        return WALLY_EINVAL;

    return map_add_capped(leaf_scripts, PSBT_MAX_MAP_ITEMS, ctrl, ctrl_len,
                          val_len > 1u ? val : NULL, val_len - 1u);
}

static int pull_taproot_derivation(const unsigned char **cursor, size_t *max,
                                   const unsigned char **key, size_t *key_len,
                                   struct wally_map *leaf_hashes,
                                   struct wally_map *leaf_paths)
{
    const unsigned char *xonly = *key, *hashes, *val;
    size_t xonly_len = *key_len, hashes_len, val_len;
    uint64_t num_hashes;
    int ret;

    if (xonly_len != EC_XONLY_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    pull_subfield_start(cursor, max, pull_varint(cursor, max), &val, &val_len);
    num_hashes = pull_varint(&val, &val_len);
    if (num_hashes > val_len / SHA256_LEN)
        return WALLY_EINVAL; /* More hashes than the value holds */
    hashes_len = num_hashes * SHA256_LEN;
    if (!(hashes = pull_skip(&val, &val_len, hashes_len)))
        return WALLY_EINVAL;

    if (val_len < sizeof(uint32_t) || val_len % sizeof(uint32_t))
        return WALLY_EINVAL; /* Invalid fingerprint + path */

    ret = map_add_capped(leaf_hashes, PSBT_MAX_MAP_ITEMS, xonly, xonly_len,
                         hashes_len ? hashes : NULL, hashes_len);
    if (ret == WALLY_OK) {
        ret = map_add_capped(leaf_paths, PSBT_MAX_MAP_ITEMS,
                             xonly, xonly_len, val, val_len);
        if (ret == WALLY_OK) {
            pull_skip(&val, &val_len, val_len);
            subfield_nomore_end(cursor, max, val, val_len);
        }
    }
    return ret;
}

static int pull_psbt(const unsigned char **cursor, size_t *max,
                     struct wally_psbt **output)
{
    const unsigned char *magic = pull_skip(cursor, max, sizeof(PSBT_MAGIC));
    int ret = WALLY_EINVAL;

    if (magic && !memcmp(magic, PSBT_MAGIC, sizeof(PSBT_MAGIC)))
        ret = wally_psbt_init_alloc(0, 0, 0, 8, 0, output);
#ifdef BUILD_ELEMENTS
    else if (magic && !memcmp(magic, PSET_MAGIC, sizeof(PSET_MAGIC)))
        ret = wally_psbt_init_alloc(2, 0, 0, 8, WALLY_PSBT_INIT_PSET, output);
#endif /* BUILD_ELEMENTS */
    return ret;
}

static int pull_psbt_input(struct wally_psbt *psbt,
                           const unsigned char **cursor, size_t *max,
                           uint32_t tx_flags, uint32_t flags,
                           struct wally_psbt_input *result)
{
    size_t key_len, val_len;
    const unsigned char *pre_key = *cursor, *val_p;
    const bool is_pset = (tx_flags & WALLY_TX_FLAG_USE_ELEMENTS) != 0;
    struct wally_tx *non_witness_utxo = NULL;
    uint64_t mandatory = psbt->version == PSBT_0 ? PSBT_IN_MANDATORY_V0 : PSBT_IN_MANDATORY_V2;
    uint64_t disallowed = psbt->version == PSBT_0 ? PSBT_IN_DISALLOWED_V0 : PSBT_IN_DISALLOWED_V2;
    uint64_t keyset = 0;
    int ret = WALLY_OK;

    if (!is_pset) {
        /* PSBT: Remove mandatory/disallowed PSET fields */
        mandatory &= PSBT_FT_MASK;
        disallowed &= PSBT_FT_MASK;
    }

    /* Default any non-zero input values */
    result->sequence = WALLY_TX_SEQUENCE_FINAL;

    /* Read key value pairs */
    while (ret == WALLY_OK && (key_len = pull_varlength(cursor, max)) != 0) {
        const unsigned char *key;
        bool is_pset_ft;
        uint64_t field_type = pull_field_type(cursor, max, &key, &key_len, is_pset, &is_pset_ft);
        const uint64_t raw_field_type = field_type;
        uint64_t field_bit = 0;
        bool is_known;

        if (is_pset_ft) {
            is_known = field_type <= PSET_IN_MAX;
            if (is_known) {
                field_type = PSET_FT(field_type);
                field_bit = field_type;
            }
        } else {
            is_known = field_type <= PSBT_IN_MAX &&
                       field_type != PSBT_IN_RESERVED_0X19;
            if (is_known)
                field_bit = PSBT_FT(field_type);
        }

        /* Process based on type */
        if (is_known) {
            if (keyset & field_bit && (!(field_bit & PSBT_IN_REPEATABLE))) {
                ret = WALLY_EINVAL; /* Duplicate value */
                break;
            }
            keyset |= field_bit;
            if (field_bit & PSBT_IN_HAVE_KEYDATA)
                pull_subfield_end(cursor, max, key, key_len);
            else
                subfield_nomore_end(cursor, max, key, key_len);

            switch (field_type) {
            case PSBT_IN_NON_WITNESS_UTXO:
                ret = pull_tx(cursor, max, tx_flags, &non_witness_utxo);
                if (ret == WALLY_OK && !non_witness_utxo->num_inputs)
                    ret = WALLY_EINVAL; /* Not a complete (serializable) tx */
                break;
            case PSBT_IN_WITNESS_UTXO:
                ret = pull_tx_output(cursor, max, is_pset, &result->witness_utxo);
                break;
            case PSBT_IN_PARTIAL_SIG:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->signatures);
                break;
            case PSBT_IN_SIGHASH_TYPE:
                result->sighash = pull_le32_subfield(cursor, max);
                break;
            case PSBT_IN_BIP32_DERIVATION:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->keypaths);
                break;
            case PSBT_IN_FINAL_SCRIPTWITNESS:
                ret = pull_witness(cursor, max, &result->final_witness, true);
                break;
            case PSBT_IN_RIPEMD160:
            case PSBT_IN_SHA256:
            case PSBT_IN_HASH160:
            case PSBT_IN_HASH256:
                ret = pull_preimage(cursor, max, field_type, key, key_len, &result->preimages);
                break;
            case PSBT_IN_REDEEM_SCRIPT:
            case PSBT_IN_WITNESS_SCRIPT:
            case PSBT_IN_FINAL_SCRIPTSIG:
            case PSBT_IN_POR_COMMITMENT:
            case PSBT_IN_TAP_KEY_SIG:
            case PSBT_IN_TAP_INTERNAL_KEY:
            case PSBT_IN_TAP_MERKLE_ROOT:
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                ret = wally_map_add_integer(&result->psbt_fields, raw_field_type,
                                            val_p, val_len);
                break;
            case PSBT_IN_PREVIOUS_TXID:
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                if (val_len != WALLY_TXHASH_LEN || mem_is_zero(val_p, val_len))
                    ret = WALLY_EINVAL;
                else
                    memcpy(result->txhash, val_p, val_len);
                break;
            case PSBT_IN_OUTPUT_INDEX:
                result->index = pull_le32_subfield(cursor, max);
                if ((result->index & ~WALLY_TX_INDEX_MASK) &&
                    !(is_pset && result->index == 0xffffffff))
                    ret = WALLY_EINVAL; /* Can't possibly be valid */
                break;
            case PSBT_IN_SEQUENCE:
                result->sequence = pull_le32_subfield(cursor, max);
                break;
            case PSBT_IN_REQUIRED_TIME_LOCKTIME:
                ret = wally_psbt_input_set_required_locktime(result, pull_le32_subfield(cursor, max));
                break;
            case PSBT_IN_REQUIRED_HEIGHT_LOCKTIME:
                ret = wally_psbt_input_set_required_lockheight(result, pull_le32_subfield(cursor, max));
                break;
            case PSBT_IN_TAP_SCRIPT_SIG:
                ret = pull_taproot_leaf_signature(cursor, max, &key, &key_len,
                                                  &result->taproot_leaf_signatures);
                break;
            case PSBT_IN_TAP_LEAF_SCRIPT:
                ret = pull_taproot_leaf_script(cursor, max, &key, &key_len,
                                               &result->taproot_leaf_scripts);
                break;
            case PSBT_IN_TAP_BIP32_DERIVATION:
                ret = pull_taproot_derivation(cursor, max, &key, &key_len,
                                              &result->taproot_leaf_hashes,
                                              &result->taproot_leaf_paths);
                break;
            case PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->musig2_pubkeys);
                break;
            case PSBT_IN_MUSIG2_PUB_NONCE:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->musig2_pubnonces);
                break;
            case PSBT_IN_MUSIG2_PARTIAL_SIG:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->musig2_partial_sigs);
                break;
#ifdef BUILD_ELEMENTS
            case PSET_FT(PSET_IN_EXPLICIT_VALUE):
                ret = wally_psbt_input_set_amount(result, pull_le64_subfield(cursor, max));
                break;
            case PSET_FT(PSET_IN_ISSUANCE_VALUE):
                ret = wally_psbt_input_set_issuance_amount(result,
                                                           pull_le64_subfield(cursor, max));
                break;
            case PSET_FT(PSET_IN_PEG_IN_VALUE):
                ret = wally_psbt_input_set_pegin_amount(result, pull_le64_subfield(cursor, max));
                break;
            case PSET_FT(PSET_IN_ISSUANCE_INFLATION_KEYS_AMOUNT):
                ret = wally_psbt_input_set_inflation_keys(result,
                                                          pull_le64_subfield(cursor, max));
                break;
            case PSET_FT(PSET_IN_PEG_IN_TX):
                /* Note 0 for tx_flags here as peg-in tx is from the base chain */
                ret = pull_tx(cursor, max, 0, &result->pegin_tx);
                break;
            case PSET_FT(PSET_IN_PEG_IN_WITNESS):
                ret = pull_witness(cursor, max, &result->pegin_witness, true);
                break;
            case PSET_FT(PSET_IN_ISSUANCE_VALUE_COMMITMENT):
            case PSET_FT(PSET_IN_ISSUANCE_VALUE_RANGEPROOF):
            case PSET_FT(PSET_IN_ISSUANCE_INFLATION_KEYS_RANGEPROOF):
            case PSET_FT(PSET_IN_PEG_IN_TXOUT_PROOF):
            case PSET_FT(PSET_IN_PEG_IN_GENESIS_HASH):
            case PSET_FT(PSET_IN_PEG_IN_CLAIM_SCRIPT):
            case PSET_FT(PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT):
            case PSET_FT(PSET_IN_ISSUANCE_BLINDING_NONCE):
            case PSET_FT(PSET_IN_ISSUANCE_ASSET_ENTROPY):
            case PSET_FT(PSET_IN_UTXO_RANGEPROOF):
            case PSET_FT(PSET_IN_ISSUANCE_BLIND_VALUE_PROOF):
            case PSET_FT(PSET_IN_ISSUANCE_BLIND_INFLATION_KEYS_PROOF):
            case PSET_FT(PSET_IN_VALUE_PROOF):
            case PSET_FT(PSET_IN_EXPLICIT_ASSET):
            case PSET_FT(PSET_IN_ASSET_PROOF):
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                ret = wally_map_add_integer(&result->pset_fields, raw_field_type,
                                            val_p, val_len);
                break;
#endif /* BUILD_ELEMENTS */
            default:
                goto unknown;
            }
        } else {
unknown:
            /* Unknown case without elements or for unknown proprietary types */
            ret = pull_unknown_key_value(cursor, max, pre_key, &result->unknowns);
        }
        pre_key = *cursor;
    }

    if (ret == WALLY_OK && !(flags & WALLY_PSBT_PARSE_FLAG_LOOSE)) {
        if (mandatory && (keyset & mandatory) != mandatory)
            ret = WALLY_EINVAL; /* Mandatory field is missing */
        else if (disallowed && (keyset & disallowed))
            ret = WALLY_EINVAL; /* Disallowed field present */
    }

    if (ret == WALLY_OK && result->sighash) {
        /* Verify that the sighash provided matches any signatures given */
        ret = wally_psbt_input_set_sighash(result, result->sighash);
    }

    if (ret == WALLY_OK && non_witness_utxo) {
        /* Previous txid can be missing under PSBT_PARSE_FLAG_LOOSE */
        bool is_txid_missing = psbt->version == PSBT_2 &&
                               mem_is_zero(result->txhash, sizeof(result->txhash));
        if (is_txid_missing && result->index >= non_witness_utxo->num_outputs)
            ret = WALLY_EINVAL;
        else if (!is_txid_missing && !psbt_validate_utxo(psbt, result, non_witness_utxo))
            ret = WALLY_EINVAL;
        else {
            result->utxo = non_witness_utxo;
            non_witness_utxo = NULL; /* Now owned by the input */
        }
    }

#ifdef BUILD_ELEMENTS
    if (ret == WALLY_OK && is_pset) {
        /* This works here only for v2+, which is fine since PSET is v2+ */
        const struct wally_tx_output *utxo = utxo_from_input(psbt, result, false);
        /* Proofs must validate even in non-strict mode */
        const uint32_t strict_flags = flags | WALLY_PSBT_PARSE_FLAG_STRICT;

        if (!pset_check_proof(result, utxo, NULL, PSET_FT(PSET_IN_ISSUANCE_VALUE),
                              PSET_IN_ISSUANCE_VALUE_COMMITMENT,
                              PSET_IN_ISSUANCE_BLIND_VALUE_PROOF, flags) ||
            !pset_check_proof(result, utxo, NULL, PSET_FT(PSET_IN_ISSUANCE_INFLATION_KEYS_AMOUNT),
                              PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT,
                              PSET_IN_ISSUANCE_BLIND_INFLATION_KEYS_PROOF, flags) ||
            !pset_check_explicit_fields(result, utxo, strict_flags))
            ret = WALLY_EINVAL;
    }
#endif /* BUILD_ELEMENTS */
    if (non_witness_utxo)
        wally_tx_free(non_witness_utxo);
    return ret;
}

static int pull_psbt_output(const struct wally_psbt *psbt,
                            const unsigned char **cursor, size_t *max,
                            uint32_t tx_flags, uint32_t flags,
                            struct wally_psbt_output *result)
{
    size_t key_len, val_len;
    const unsigned char *pre_key = *cursor, *val_p;
    const bool is_pset = (tx_flags & WALLY_TX_FLAG_USE_ELEMENTS) != 0;
    uint64_t mandatory = psbt->version == PSBT_0 ? PSBT_OUT_MANDATORY_V0 : PSBT_OUT_MANDATORY_V2;
    uint64_t disallowed = psbt->version == PSBT_0 ? PSBT_OUT_DISALLOWED_V0 : PSBT_OUT_DISALLOWED_V2;
    uint64_t keyset = 0;
    int ret = WALLY_OK;

    if (!is_pset) {
        /* PSBT: Remove mandatory/disallowed PSET fields */
        mandatory &= PSBT_FT_MASK;
        disallowed &= PSBT_FT_MASK;
    }

    /* Read key value pairs */
    while (ret == WALLY_OK && (key_len = pull_varlength(cursor, max)) != 0) {
        const unsigned char *key;
        bool is_pset_ft;
        uint64_t field_type = pull_field_type(cursor, max, &key, &key_len, is_pset, &is_pset_ft);
        const uint64_t raw_field_type = field_type;
        uint64_t field_bit = 0;
        bool is_known;

        if (is_pset_ft) {
            is_known = field_type <= PSET_OUT_MAX;
            if (is_known) {
                field_type = PSET_FT(field_type);
                field_bit = field_type;
            }
        } else {
            is_known = field_type <= PSBT_OUT_MAX;
            if (is_known)
                field_bit = PSBT_FT(field_type);
        }

        /* Process based on type */
        if (is_known) {
            if (keyset & field_bit && (!(field_bit & PSBT_OUT_REPEATABLE))) {
                ret = WALLY_EINVAL; /* Duplicate value */
                break;
            }
            keyset |= field_bit;
            if (field_bit & PSBT_OUT_HAVE_KEYDATA)
                pull_subfield_end(cursor, max, key, key_len);
            else
                subfield_nomore_end(cursor, max, key, key_len);

            switch (field_type) {
            case PSBT_OUT_BIP32_DERIVATION:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->keypaths);
                break;
            case PSBT_OUT_AMOUNT: {
                const uint64_t amount = pull_le64_subfield(cursor, max);
                if (!is_pset && amount > WALLY_SATOSHI_MAX)
                    ret = WALLY_EINVAL; /* Invalid BTC amount */
                else
                    ret = wally_psbt_output_set_amount(result, amount);
                break;
            }
            case PSBT_OUT_SCRIPT:
                ret = pull_output_varbuf(cursor, max, result,
                                         wally_psbt_output_set_script);
                if (ret == WALLY_OK && !is_pset && !result->script_len) {
                    /* Require non-empty script for PSBT */
                    keyset &= ~PSBT_FT(PSBT_OUT_SCRIPT);
                }
                break;
            case PSBT_OUT_REDEEM_SCRIPT:
            case PSBT_OUT_WITNESS_SCRIPT:
            case PSBT_OUT_TAP_INTERNAL_KEY:
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                ret = wally_map_add_integer(&result->psbt_fields, raw_field_type,
                                            val_p, val_len);
                break;
            case PSBT_OUT_TAP_TREE:
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                /* Add the leaf to the map keyed by its (1-based) position */
                ret = wally_map_add_integer(&result->taproot_tree,
                                            result->taproot_tree.num_items + 1,
                                            val_p, val_len);
                break;
            case PSBT_OUT_TAP_BIP32_DERIVATION:
                ret = pull_taproot_derivation(cursor, max, &key, &key_len,
                                              &result->taproot_leaf_hashes,
                                              &result->taproot_leaf_paths);
                break;
            case PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &result->musig2_pubkeys);
                break;
#ifdef BUILD_ELEMENTS
            case PSET_FT(PSET_OUT_BLINDER_INDEX):
                result->blinder_index = pull_le32_subfield(cursor, max);
                result->has_blinder_index = 1u;
                break;
            case PSET_FT(PSET_OUT_VALUE_COMMITMENT):
            case PSET_FT(PSET_OUT_ASSET):
            case PSET_FT(PSET_OUT_ASSET_COMMITMENT):
            case PSET_FT(PSET_OUT_VALUE_RANGEPROOF):
            case PSET_FT(PSET_OUT_ASSET_SURJECTION_PROOF):
            case PSET_FT(PSET_OUT_BLINDING_PUBKEY):
            case PSET_FT(PSET_OUT_ECDH_PUBKEY):
            case PSET_FT(PSET_OUT_BLIND_VALUE_PROOF):
            case PSET_FT(PSET_OUT_BLIND_ASSET_PROOF):
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                ret = wally_map_add_integer(&result->pset_fields, raw_field_type,
                                            val_p, val_len);
                break;
#endif /* BUILD_ELEMENTS */
            default:
                goto unknown;
            }
        } else {
unknown:
            ret = pull_unknown_key_value(cursor, max, pre_key, &result->unknowns);
        }
        pre_key = *cursor;
    }
#ifdef BUILD_ELEMENTS
    if (is_pset) {
        /* Amount must be removed if commitments are present; therefore
         * unlike PSBT v2 it is not unconditionally mandatory */
        mandatory &= ~PSBT_FT(PSBT_OUT_AMOUNT);
    }
#endif /* BUILD_ELEMENTS */

    if (ret == WALLY_OK && !(flags & WALLY_PSBT_PARSE_FLAG_LOOSE)) {
        if (mandatory && (keyset & mandatory) != mandatory)
            ret = WALLY_EINVAL; /* Mandatory field is missing*/
        else if (disallowed && (keyset & disallowed))
            ret = WALLY_EINVAL; /* Disallowed field present */
    }
#ifdef BUILD_ELEMENTS
    if (ret == WALLY_OK && is_pset) {
        if (!pset_output_proofs_are_valid(result))
            ret = WALLY_EINVAL; /* Proofs must validate even in non-strict mode */
    }
#endif /* BUILD_ELEMENTS */
    return ret;
}

int wally_psbt_from_bytes(const unsigned char *bytes, size_t len,
                          uint32_t flags, struct wally_psbt **output)
{
    const unsigned char **cursor = &bytes;
    const unsigned char *pre_key;
    size_t *max = &len, i, key_len, input_count = 0, output_count = 0;
    uint32_t tx_flags = 0, pre144flag = WALLY_TX_FLAG_PRE_BIP144;
    uint64_t mandatory, disallowed, keyset = 0;
    bool is_pset = false;
    int ret = WALLY_OK;

    OUTPUT_CHECK;
    if (!bytes || len < sizeof(PSBT_MAGIC) || (flags & ~PSBT_ALL_PARSE_FLAGS) || !output)
        return WALLY_EINVAL;

    if ((flags & (WALLY_PSBT_PARSE_FLAG_STRICT|WALLY_PSBT_PARSE_FLAG_LOOSE)) ==
        (WALLY_PSBT_PARSE_FLAG_STRICT|WALLY_PSBT_PARSE_FLAG_LOOSE))
        return WALLY_EINVAL; /* Cannot use these flags together */

    if ((ret = pull_psbt(cursor, max, output)) != WALLY_OK)
        return ret;

    if (memcmp((*output)->magic, PSBT_MAGIC, sizeof(PSBT_MAGIC))) {
        is_pset = true;
        tx_flags |= WALLY_TX_FLAG_USE_ELEMENTS; /* Elements PSET */
        pre144flag = 0;
    }
    /* Reset modifiable flags for loaded PSBTs */
    (*output)->tx_modifiable_flags = 0;
#ifdef BUILD_ELEMENTS
    (*output)->pset_modifiable_flags = 0;
#endif /* BUILD_ELEMENTS */

    /* Read globals first */
    pre_key = *cursor;
    while (ret == WALLY_OK && (key_len = pull_varlength(cursor, max)) != 0) {
        const unsigned char *key;
        bool is_pset_ft;
        uint64_t field_type = pull_field_type(cursor, max, &key, &key_len, is_pset, &is_pset_ft);
        uint64_t field_bit = 0;
        bool is_known;

        if (is_pset_ft) {
            is_known = field_type <= PSET_GLOBAL_MAX;
            if (is_known) {
                field_type = PSET_FT(field_type);
                field_bit = field_type;
            }
        } else {
            is_known = field_type <= PSBT_GLOBAL_MAX || field_type == PSBT_GLOBAL_VERSION;
            if (is_known) {
                if (field_type == PSBT_GLOBAL_VERSION)
                    field_bit = PSBT_GLOBAL_VERSION_BIT;
                else
                    field_bit = PSBT_FT(field_type);
            }
        }

        /* Process based on type */
        if (is_known) {
            struct wally_tx *tx = NULL;

            if (keyset & field_bit && (!(field_bit & PSBT_GLOBAL_REPEATABLE))) {
                ret = WALLY_EINVAL; /* Duplicate value */
                break;
            }
            keyset |= field_bit;
            if (field_bit & PSBT_GLOBAL_HAVE_KEYDATA)
                pull_subfield_end(cursor, max, key, key_len);
            else
                subfield_nomore_end(cursor, max, key, key_len);

            switch (field_type) {
            case PSBT_GLOBAL_UNSIGNED_TX:
                if ((ret = pull_tx(cursor, max, tx_flags | pre144flag, &tx)) == WALLY_OK)
                    ret = psbt_set_global_tx(*output, tx, false);
                if (ret != WALLY_OK)
                    wally_tx_free(tx);
                break;
            case PSBT_GLOBAL_XPUB:
                ret = pull_map_item(cursor, max, key, key_len,
                                    PSBT_MAX_MAP_ITEMS, &(*output)->global_xpubs);
                break;
            case PSBT_GLOBAL_VERSION:
                (*output)->version = pull_le32_subfield(cursor, max);
                if ((*output)->version != PSBT_0 && (*output)->version != PSBT_2)
                    ret = WALLY_EINVAL; /* Unsupported version number */
                break;
            case PSBT_GLOBAL_INPUT_COUNT:
                input_count = pull_count_subfield(cursor, max);
                break;
            case PSBT_GLOBAL_OUTPUT_COUNT:
                output_count = pull_count_subfield(cursor, max);
                break;
            case PSBT_GLOBAL_TX_VERSION:
                (*output)->tx_version = pull_le32_subfield(cursor, max);
                break;
            case PSBT_GLOBAL_FALLBACK_LOCKTIME:
                (*output)->fallback_locktime = pull_le32_subfield(cursor, max);
                (*output)->has_fallback_locktime = 1u;
                break;
            case PSBT_GLOBAL_TX_MODIFIABLE:
                (*output)->tx_modifiable_flags = pull_u8_subfield(cursor, max);
                break;
#ifdef BUILD_ELEMENTS
            case PSET_FT(PSET_GLOBAL_SCALAR): {
                const unsigned char *workaround;
                size_t workaround_len;

                /* Work around an elements bug with scalars */
                pull_varlength_buff(cursor, max, &workaround, &workaround_len);
                ret = map_add_capped(&(*output)->global_scalars, PSBT_MAX_MAP_ITEMS,
                                     key, key_len, NULL, 0);
                break;
            }
            case PSET_FT(PSET_GLOBAL_TX_MODIFIABLE):
                (*output)->pset_modifiable_flags = pull_u8_subfield(cursor, max);
                /* Ignore the reserved flag if set */
                (*output)->pset_modifiable_flags &= ~WALLY_PSET_TXMOD_RESERVED;
                if ((*output)->pset_modifiable_flags & ~PSET_TXMOD_ALL_FLAGS)
                    ret = WALLY_EINVAL; /* Invalid flags */
                break;
            case PSET_FT(PSET_GLOBAL_GENESIS_HASH): {
                size_t val_len;
                const unsigned char *val_p;
                pull_varlength_buff(cursor, max, &val_p, &val_len);
                ret = wally_psbt_set_global_genesis_blockhash(*output, val_p, val_len);
                break;
            }
#endif /* BUILD_ELEMENTS */
            default:
                goto unknown;
            }
        } else {
unknown:
            ret = pull_unknown_key_value(cursor, max, pre_key, &(*output)->unknowns);
        }
        pre_key = *cursor;
    }

    mandatory = (*output)->version == PSBT_0 ? PSBT_GLOBAL_MANDATORY_V0 : PSBT_GLOBAL_MANDATORY_V2;
    disallowed = (*output)->version == PSBT_0 ? PSBT_GLOBAL_DISALLOWED_V0 : PSBT_GLOBAL_DISALLOWED_V2;
    if (!is_pset) {
        /* PSBT: Remove mandatory/disallowed PSET fields */
        mandatory &= PSBT_FT_MASK;
        disallowed &= PSBT_FT_MASK;
    }
    if (ret == WALLY_OK && !(flags & WALLY_PSBT_PARSE_FLAG_LOOSE)) {
        if (mandatory && (keyset & mandatory) != mandatory)
            ret = WALLY_EINVAL; /* Mandatory field is missing*/
        else if (disallowed && (keyset & disallowed))
            ret = WALLY_EINVAL; /* Disallowed field present */
    }

    if (ret == WALLY_OK && (*output)->version == PSBT_2) {
        if ((*output)->tx)
            ret = WALLY_EINVAL; /* v2 cannot have a tx, even when parsing loosely */
        else if ((*output)->tx_version < 2)
            ret = WALLY_EINVAL; /* Tx version must be >= 2 */
        else {
            struct wally_psbt tmp;
            ret = psbt_init((*output)->version, input_count, output_count,
                            0, 0, input_count, output_count, &tmp);
            if (ret == WALLY_OK) {
                /* Steal the allocated input/output arrays */
                (*output)->inputs = tmp.inputs;
                (*output)->inputs_allocation_len = tmp.inputs_allocation_len;
                (*output)->outputs = tmp.outputs;
                (*output)->outputs_allocation_len = tmp.outputs_allocation_len;
                psbt_claim_allocated_inputs(*output, input_count, output_count);
            }
        }
    }

    /* Read inputs */
    for (i = 0; ret == WALLY_OK && i < (*output)->num_inputs; ++i)
        ret = pull_psbt_input(*output, cursor, max, tx_flags,flags,
                              (*output)->inputs + i);

    /* Read outputs */
    for (i = 0; ret == WALLY_OK && i < (*output)->num_outputs; ++i)
        ret = pull_psbt_output(*output, cursor, max, tx_flags, flags,
                               (*output)->outputs + i);

    if (ret == WALLY_OK && !*cursor)
        ret = WALLY_EINVAL; /* Ran out of data */
    else if (ret == WALLY_OK && *max && (flags & WALLY_PSBT_PARSE_FLAG_COMPLETE))
        ret = WALLY_EINVAL; /* Trailing data */

    if (ret != WALLY_OK) {
        wally_psbt_free(*output);
        *output = NULL;
    }
    return ret;
}

int wally_psbt_get_length(const struct wally_psbt *psbt, uint32_t flags, size_t *written)
{
    return wally_psbt_to_bytes(psbt, flags, NULL, 0, written);
}

static void push_psbt_key(unsigned char **cursor, size_t *max,
                          uint64_t type, const void *extra, size_t extra_len)
{
    push_varint(cursor, max, varint_get_length(type) + extra_len);
    push_varint(cursor, max, type);
    push_bytes(cursor, max, extra, extra_len);
}

#ifdef BUILD_ELEMENTS
static void push_pset_key(unsigned char **cursor, size_t *max,
                          uint64_t type, const void *extra, size_t extra_len)
{
    const size_t prefix_len = 6u; /* PROPRIETARY_TYPE + len("pset") + "pset" */
    push_varint(cursor, max, prefix_len + varint_get_length(type) + extra_len);
    push_varint(cursor, max, WALLY_PSBT_PROPRIETARY_TYPE);
    push_varbuff(cursor, max, PSET_MAGIC, PSET_PREFIX_LEN);
    push_varint(cursor, max, type);
    push_bytes(cursor, max, extra, extra_len);
}
#endif /* BUILD_ELEMENTS */

static void push_key(unsigned char **cursor, size_t *max,
                     uint64_t type, bool is_pset,
                     const void *extra, size_t extra_len)
{
    (void)is_pset;
#ifdef BUILD_ELEMENTS
    if (is_pset)
        push_pset_key(cursor, max, type, extra, extra_len);
    else
#endif
    push_psbt_key(cursor, max, type, extra, extra_len);
}

static int push_length_and_tx(unsigned char **cursor, size_t *max,
                              const struct wally_tx *tx, uint32_t flags)
{
    int ret;
    size_t tx_len, tx_written;
    unsigned char *p;

    if ((ret = wally_tx_get_length(tx, flags, &tx_len)) != WALLY_OK)
        return ret;

    push_varint(cursor, max, tx_len);

    /* TODO: convert wally_tx to use push  */
    if (!(p = push_bytes(cursor, max, NULL, tx_len)))
        return WALLY_OK; /* We catch this in caller. */

    ret = wally_tx_to_bytes(tx, flags, p, tx_len, &tx_written);
    if (ret == WALLY_OK && tx_written != tx_len)
        ret = WALLY_ERROR; /* Shouldn't happen! */
    return ret;
}

static void push_witness(unsigned char **cursor, size_t *max,
                         uint64_t type, bool is_pset,
                         const struct wally_tx_witness_stack *witness)
{
    size_t wit_len = 0;
    push_witness_stack(NULL, &wit_len, witness); /* calculate length */

    push_key(cursor, max, type, is_pset, NULL, 0);
    push_varint(cursor, max, wit_len);
    push_witness_stack(cursor, max, witness);
}

static void push_psbt_varbuff(unsigned char **cursor, size_t *max,
                              uint64_t type, bool is_pset,
                              const unsigned char *bytes, size_t bytes_len)
{
    if (bytes) {
        push_key(cursor, max, type, is_pset, NULL, 0);
        push_varbuff(cursor, max, bytes, bytes_len);
    }
}

static void push_psbt_le32(unsigned char **cursor, size_t *max,
                           uint64_t type, bool is_pset, uint32_t value)
{
    push_key(cursor, max, type, is_pset, NULL, 0);
    push_varint(cursor, max, sizeof(value));
    push_le32(cursor, max, value);
}

static void push_psbt_le64(unsigned char **cursor, size_t *max,
                           uint64_t type, bool is_pset, uint64_t value)
{
    push_key(cursor, max, type, is_pset, NULL, 0);
    push_varint(cursor, max, sizeof(value));
    push_le64(cursor, max, value);
}

static void push_map(unsigned char **cursor, size_t *max,
                     const struct wally_map *map_in)
{
    size_t i;
    for (i = 0; i < map_in->num_items; ++i) {
        const struct wally_map_item *item = map_in->items + i;
        push_varbuff(cursor, max, item->key, item->key_len);
        push_varbuff(cursor, max, item->value, item->value_len);
    }
}

static void push_psbt_map(unsigned char **cursor, size_t *max,
                          uint64_t type, bool is_pset,
                          const struct wally_map *map_in)
{
    size_t i;
    for (i = 0; i < map_in->num_items; ++i) {
        const struct wally_map_item *item = map_in->items + i;
        push_key(cursor, max, type, is_pset, item->key, item->key_len);
        push_varbuff(cursor, max, item->value, item->value_len);
    }
}

static int push_preimages(unsigned char **cursor, size_t *max,
                          const struct wally_map *map_in)
{
    size_t i;
    for (i = 0; i < map_in->num_items; ++i) {
        const struct wally_map_item *item = map_in->items + i;
        const uint64_t type = item->key[0];

        push_key(cursor, max, type, false, item->key + 1, item->key_len - 1);
        push_varbuff(cursor, max, item->value, item->value_len);
    }
    return WALLY_OK;
}

static int push_taproot_leaf_signatures(unsigned char **cursor, size_t *max, size_t ft,
                                        const struct wally_map *leaf_sigs)
{
    size_t i;

    for (i = 0; i < leaf_sigs->num_items; ++i) {
        const struct wally_map_item *item = leaf_sigs->items + i;
        push_key(cursor, max, ft, false, item->key, item->key_len);
        push_varbuff(cursor, max, item->value, item->value_len);
    }
    return WALLY_OK;
}

static int push_taproot_leaf_scripts(unsigned char **cursor, size_t *max, size_t ft,
                                     const struct wally_map *leaf_scripts)
{
    size_t i;

    for (i = 0; i < leaf_scripts->num_items; ++i) {
        const struct wally_map_item *item = leaf_scripts->items + i;

        if (wally_bip341_control_block_verify(item->key, item->key_len) != WALLY_OK)
            return WALLY_EINVAL;

        push_key(cursor, max, ft, false, item->key, item->key_len);
        /* BIP-371 value = tapscript || 1-byte leaf version (from the control block) */
        push_varint(cursor, max, item->value_len + 1u);
        push_bytes(cursor, max, item->value, item->value_len);
        push_u8(cursor, max, item->key[0] & 0xfeu);
    }
    return WALLY_OK;
}

static size_t get_taproot_derivation_size(size_t num_hashes, size_t path_len)
{
    return varint_get_length(num_hashes) + num_hashes * SHA256_LEN +
           sizeof(uint32_t) + path_len * sizeof(uint32_t);
}

static int push_taproot_derivation(unsigned char **cursor, size_t *max, size_t ft,
                                   const struct wally_map *leaf_hashes,
                                   const struct wally_map *leaf_paths)
{
    size_t i, index, num_hashes, num_children;
    const struct wally_map_item *hashes, *path;
    int ret;

    for (i = 0; i < leaf_paths->num_items; ++i) {
        /* Find the hashes to write with this xonly keys path */
        path = leaf_paths->items + i;
        if (path->value_len < sizeof(uint32_t) || path->value_len % sizeof(uint32_t))
            return WALLY_EINVAL; /* Invalid fingerprint + path */

        ret = wally_map_find(leaf_hashes, path->key, path->key_len, &index);
        if (ret != WALLY_OK || !index)
            return WALLY_EINVAL; /* Corresponding hashes not found */

        hashes = leaf_hashes->items + index - 1;
        num_hashes = hashes->value_len / SHA256_LEN;
        num_children = path->value_len / sizeof(uint32_t) - 1;

        /* Key is the x-only pubkey */
        push_key(cursor, max, ft, false, path->key, path->key_len);
        /* Compute and write the length of the associated data */
        push_varint(cursor, max, get_taproot_derivation_size(num_hashes, num_children));
        /* <hashes len> <leaf hash>* */
        push_varint(cursor, max, num_hashes); /* Not the length as BIP371 suggests */
        push_bytes(cursor, max, hashes->value, hashes->value_len);
        /* <4 byte fingerprint> <32-bit uint>* */
        push_bytes(cursor, max, path->value, path->value_len);
    }
    return WALLY_OK;
}

#ifdef BUILD_ELEMENTS
static bool push_commitment(unsigned char **cursor, size_t *max,
                            const unsigned char *commitment, size_t commitment_len)
{
    if (!BYTES_VALID(commitment, commitment_len))
        return false;
    if (!commitment)
        push_u8(cursor, max, 0); /* NULL commitment */
    else
        push_bytes(cursor, max, commitment, commitment_len);
    return true;
}
#endif /* BUILD_ELEMENTS */

static int push_tx_output(unsigned char **cursor, size_t *max,
                          bool is_pset, const struct wally_tx_output *txout)
{
#ifdef BUILD_ELEMENTS
    if (is_pset) {
        if (!push_commitment(cursor, max, txout->asset, txout->asset_len) ||
            !push_commitment(cursor, max, txout->value, txout->value_len) ||
            !push_commitment(cursor, max, txout->nonce, txout->nonce_len))
            return WALLY_EINVAL;
        push_varbuff(cursor, max, txout->script, txout->script_len);
    } else
#endif /* BUILD_ELEMENTS */
    {
        (void)is_pset;
        push_le64(cursor, max, txout->satoshi);
        push_varbuff(cursor, max, txout->script, txout->script_len);
    }
    return WALLY_OK;
}

static int push_varbuff_from_map(unsigned char **cursor, size_t *max,
                                 uint64_t type, uint32_t key, bool is_pset,
                                 const struct wally_map *map_in)
{
    size_t index;
    int ret = wally_map_find_integer(map_in, key, &index);
    if (ret == WALLY_OK && index) {
        const struct wally_map_item *item = map_in->items + index - 1;
        push_psbt_varbuff(cursor, max, type, is_pset,
                          item->value, item->value_len);
    }
    return ret;
}

#ifdef BUILD_ELEMENTS
/* True if the associated paired explicit field is present */
static bool pset_has_explicit_pair(const struct wally_psbt_input *input, uint32_t ft)
{
    if (ft == PSET_IN_VALUE_PROOF)
        return input->has_amount != 0;
    else {
        uint32_t key = ft == PSET_IN_EXPLICIT_ASSET ? PSET_IN_ASSET_PROOF
                                                    : PSET_IN_EXPLICIT_ASSET;
        return wally_map_get_integer(&input->pset_fields, key) != NULL;
    }
}
#endif /* BUILD_ELEMENTS */

static int push_psbt_input(const struct wally_psbt *psbt,
                           unsigned char **cursor, size_t *max,
                           uint32_t tx_flags, uint32_t flags,
                           const struct wally_psbt_input *input)
{
    const bool is_pset = (tx_flags & WALLY_TX_FLAG_USE_ELEMENTS) != 0;
    int ret;
    const struct wally_map_item *final_scriptsig;

    /* Non witness utxo */
    if (input->utxo) {
        if (*cursor) {
            /* Serializing: check prevout */
            if (!psbt_validate_utxo(psbt, input, input->utxo))
                return WALLY_EINVAL; /* Inconsistent prevout */
        }
        push_psbt_key(cursor, max, PSBT_IN_NON_WITNESS_UTXO, NULL, 0);
        /* Note we don't serialize witness data for input UTXOs */
        ret = push_length_and_tx(cursor, max, input->utxo, 0);
        if (ret != WALLY_OK)
            return ret;
    }

    /* Witness utxo */
    if (input->witness_utxo) {
        size_t txout_len = 0;
        push_psbt_key(cursor, max, PSBT_IN_WITNESS_UTXO, NULL, 0);
        /* Push the txout length then its contents */
        ret = push_tx_output(NULL, &txout_len, is_pset, input->witness_utxo);
        if (ret == WALLY_OK) {
            push_varint(cursor, max, txout_len);
            ret = push_tx_output(cursor, max, is_pset, input->witness_utxo);
        }
        if (ret != WALLY_OK)
            return ret;
    }

    final_scriptsig = wally_map_get_integer(&input->psbt_fields, PSBT_IN_FINAL_SCRIPTSIG);
    if ((!input->final_witness && !final_scriptsig) ||
        (flags & WALLY_PSBT_SERIALIZE_FLAG_REDUNDANT)) {
        /* BIP-0174 is clear that once finalized, these members should be
         * removed from the PSBT and therefore obviously not serialized.
         * If an input is finalized eternally (by setting final_witness/
         * final_scriptsig directly), then these fields may still be present
         * in the PSBT. By default, wally will not serialize them in that case
         * unless WALLY_PSBT_SERIALIZE_FLAG_REDUNDANT is given, since doing so
         * violates the spec and makes the PSBT unnecessarily larger.
         * WALLY_PSBT_SERIALIZE_FLAG_REDUNDANT is supported to allow matching
         * the buggy behaviour of other implementations, since it seems there
         * is already code incorrectly relying on this behaviour in the wild.
         */
        /* Partial sigs */
        push_psbt_map(cursor, max, PSBT_IN_PARTIAL_SIG, false, &input->signatures);
        /* Sighash type */
        if (input->sighash)
            push_psbt_le32(cursor, max, PSBT_IN_SIGHASH_TYPE, false, input->sighash);

        if ((ret = push_varbuff_from_map(cursor, max, PSBT_IN_REDEEM_SCRIPT,
                                         PSBT_IN_REDEEM_SCRIPT,
                                         false, &input->psbt_fields)) != WALLY_OK)
            return ret;

        if ((ret = push_varbuff_from_map(cursor, max, PSBT_IN_WITNESS_SCRIPT,
                                         PSBT_IN_WITNESS_SCRIPT,
                                         false, &input->psbt_fields)) != WALLY_OK)
            return ret;

        /* Keypaths */
        push_psbt_map(cursor, max, PSBT_IN_BIP32_DERIVATION, false, &input->keypaths);
    }

    if (final_scriptsig)
        push_psbt_varbuff(cursor, max, PSBT_IN_FINAL_SCRIPTSIG, false,
                          final_scriptsig->value, final_scriptsig->value_len);

    /* Final scriptWitness */
    if (input->final_witness)
        push_witness(cursor, max, PSBT_IN_FINAL_SCRIPTWITNESS,
                     false, input->final_witness);

    if ((ret = push_varbuff_from_map(cursor, max, PSBT_IN_POR_COMMITMENT,
                                     PSBT_IN_POR_COMMITMENT,
                                     false, &input->psbt_fields)) != WALLY_OK)
        return ret;

    if ((ret = push_preimages(cursor, max, &input->preimages)) != WALLY_OK)
        return ret;

    if (psbt->version == PSBT_2) {
        if (mem_is_zero(input->txhash, WALLY_TXHASH_LEN))
            return WALLY_EINVAL; /* No previous txid provided */

        push_psbt_varbuff(cursor, max, PSBT_IN_PREVIOUS_TXID, false,
                          input->txhash, sizeof(input->txhash));

        push_psbt_le32(cursor, max, PSBT_IN_OUTPUT_INDEX, false, input->index);

        if (input->sequence != WALLY_TX_SEQUENCE_FINAL)
            push_psbt_le32(cursor, max, PSBT_IN_SEQUENCE, false, input->sequence);

        if (input->required_locktime)
            push_psbt_le32(cursor, max, PSBT_IN_REQUIRED_TIME_LOCKTIME, false, input->required_locktime);

        if (input->required_lockheight)
            push_psbt_le32(cursor, max, PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, false, input->required_lockheight);
    }

    if ((ret = push_varbuff_from_map(cursor, max, PSBT_IN_TAP_KEY_SIG,
                                     PSBT_IN_TAP_KEY_SIG,
                                     false, &input->psbt_fields)) != WALLY_OK)
        return ret;

    if ((ret = push_taproot_leaf_signatures(cursor, max, PSBT_IN_TAP_SCRIPT_SIG,
                                            &input->taproot_leaf_signatures)) != WALLY_OK)
        return ret;

    if ((ret = push_taproot_leaf_scripts(cursor, max, PSBT_IN_TAP_LEAF_SCRIPT,
                                         &input->taproot_leaf_scripts)) != WALLY_OK)
        return ret;

    if (input->taproot_leaf_hashes.num_items) {
        ret = push_taproot_derivation(cursor, max, PSBT_IN_TAP_BIP32_DERIVATION,
                                      &input->taproot_leaf_hashes,
                                      &input->taproot_leaf_paths);
        if (ret != WALLY_OK)
            return ret;
    }

    if ((ret = push_varbuff_from_map(cursor, max, PSBT_IN_TAP_INTERNAL_KEY,
                                     PSBT_IN_TAP_INTERNAL_KEY,
                                     false, &input->psbt_fields)) != WALLY_OK)
        return ret;
    if ((ret = push_varbuff_from_map(cursor, max, PSBT_IN_TAP_MERKLE_ROOT,
                                     PSBT_IN_TAP_MERKLE_ROOT,
                                     false, &input->psbt_fields)) != WALLY_OK)
        return ret;

    push_psbt_map(cursor, max, PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS, false,
                  &input->musig2_pubkeys);
    push_psbt_map(cursor, max, PSBT_IN_MUSIG2_PUB_NONCE, false,
                  &input->musig2_pubnonces);
    push_psbt_map(cursor, max, PSBT_IN_MUSIG2_PARTIAL_SIG, false,
                  &input->musig2_partial_sigs);

#ifdef BUILD_ELEMENTS
    if (is_pset && psbt->version == PSBT_2) {
        uint32_t ft;
        if (!pset_utxos_match(input->witness_utxo, utxo_from_input(NULL, input, true)))
            return WALLY_EINVAL; /* witness/non-witness utxo mismatch: would not parse */
        if (*cursor) {
            /* Serializing: check proofs */
            if (!pset_check_explicit_proven(input, utxo_from_input(psbt, input, false), 0))
                return WALLY_EINVAL; /* Proofs don't verify */
        }
        for (ft = PSET_IN_ISSUANCE_VALUE; ft <= PSET_IN_MAX; ++ft) {
            switch (ft) {
                /* Note for explicit fields, we only write the field
                 * when we have its proof and vice-versa. */
            case PSET_IN_EXPLICIT_VALUE:
                if (input->has_amount &&
                    wally_map_get_integer(&input->pset_fields, PSET_IN_VALUE_PROOF))
                    push_psbt_le64(cursor, max, ft, true, input->amount);
                break;
            case PSET_IN_VALUE_PROOF:
            case PSET_IN_EXPLICIT_ASSET:
            case PSET_IN_ASSET_PROOF:
                if (pset_has_explicit_pair(input, ft)) {
                    ret = push_varbuff_from_map(cursor, max, ft, ft, true,
                                                &input->pset_fields);
                    if (ret != WALLY_OK)
                        return ret;
                }
                break;
            case PSET_IN_ISSUANCE_VALUE:
                if (input->issuance_amount)
                    push_psbt_le64(cursor, max, ft, true, input->issuance_amount);
                break;
            case PSET_IN_PEG_IN_TX:
                if (input->pegin_tx) {
                    push_key(cursor, max, ft, true, NULL, 0);
                    if ((ret = push_length_and_tx(cursor, max, input->pegin_tx,
                                                  WALLY_TX_FLAG_USE_WITNESS)) != WALLY_OK)
                        return ret;
                }
                break;
            case PSET_IN_PEG_IN_VALUE:
                if (input->pegin_amount)
                    push_psbt_le64(cursor, max, ft, true, input->pegin_amount);
                break;
            case PSET_IN_PEG_IN_WITNESS:
                if (input->pegin_witness)
                    push_witness(cursor, max, ft, true, input->pegin_witness);
                break;
            case PSET_IN_ISSUANCE_INFLATION_KEYS_AMOUNT:
                if (input->inflation_keys)
                    push_psbt_le64(cursor, max, ft, true, input->inflation_keys);
                break;
            default:
                ret = push_varbuff_from_map(cursor, max, ft, ft, true,
                                            &input->pset_fields);
                if (ret != WALLY_OK)
                    return ret;
                break;
            }
        }
    }
#endif /* BUILD_ELEMENTS */

    /* Unknowns */
    push_map(cursor, max, &input->unknowns);
    /* Separator */
    push_u8(cursor, max, PSBT_SEPARATOR);
    return WALLY_OK;
}

static int push_psbt_output(const struct wally_psbt *psbt,
                            unsigned char **cursor, size_t *max, bool is_pset,
                            const struct wally_psbt_output *output)
{
    size_t i;
    unsigned char dummy = 0;
    int ret;

    if ((ret = push_varbuff_from_map(cursor, max, PSBT_OUT_REDEEM_SCRIPT,
                                     PSBT_OUT_REDEEM_SCRIPT,
                                     false, &output->psbt_fields)) != WALLY_OK)
        return ret;

    if ((ret = push_varbuff_from_map(cursor, max, PSBT_OUT_WITNESS_SCRIPT,
                                     PSBT_OUT_WITNESS_SCRIPT,
                                     false, &output->psbt_fields)) != WALLY_OK)
        return ret;

    /* Keypaths */
    push_psbt_map(cursor, max, PSBT_OUT_BIP32_DERIVATION, false, &output->keypaths);

    if (psbt->version == PSBT_2) {
        if (!is_pset && (!output->has_amount || !output->script || !output->script_len))
            return WALLY_EINVAL; /* Must be provided */

        if (output->has_amount)
            push_psbt_le64(cursor, max, PSBT_OUT_AMOUNT, false, output->amount);

        /* Core/Elements always write the script; if missing its written as empty */
        push_psbt_varbuff(cursor, max, PSBT_OUT_SCRIPT, false,
                          output->script ? output->script : &dummy,
                          output->script_len);
    }

    if ((ret = push_varbuff_from_map(cursor, max, PSBT_OUT_TAP_INTERNAL_KEY,
                                     PSBT_OUT_TAP_INTERNAL_KEY,
                                     false, &output->psbt_fields)) != WALLY_OK)
        return ret;

    for (i = 0; i < output->taproot_tree.num_items; ++i) {
        ret = push_varbuff_from_map(cursor, max, PSBT_OUT_TAP_TREE, i + 1,
                                    false, &output->taproot_tree);
        if (ret != WALLY_OK)
            return ret;
    }

    if (output->taproot_leaf_hashes.num_items) {
        ret = push_taproot_derivation(cursor, max, PSBT_OUT_TAP_BIP32_DERIVATION,
                                      &output->taproot_leaf_hashes,
                                      &output->taproot_leaf_paths);
        if (ret != WALLY_OK)
            return ret;
    }

    push_psbt_map(cursor, max, PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS, false,
                  &output->musig2_pubkeys);

#ifdef BUILD_ELEMENTS
    if (is_pset && psbt->version == PSBT_2) {
        uint32_t ft;
        if (*cursor) {
            /* Serializing: check proofs */
            if (!pset_output_proofs_are_valid(output))
                return WALLY_EINVAL; /* Would serialize fields that do not parse */
        }
        for (ft = PSET_OUT_VALUE_COMMITMENT; ft <= PSET_OUT_MAX; ++ft) {
            switch (ft) {
            case PSET_OUT_BLINDER_INDEX:
                if (output->has_blinder_index)
                    push_psbt_le32(cursor, max, ft, true, output->blinder_index);
                break;
            default:
                ret = push_varbuff_from_map(cursor, max, ft, ft, true,
                                            &output->pset_fields);
                if (ret != WALLY_OK)
                    return ret;
                break;
            }
        }
    }
#endif /* BUILD_ELEMENTS */

    /* Unknowns */
    push_map(cursor, max, &output->unknowns);
    /* Separator */
    push_u8(cursor, max, PSBT_SEPARATOR);
    return WALLY_OK;
}

static int psbt_sigs_to_bytes(const struct wally_psbt *psbt, uint32_t flags,
                              unsigned char *bytes_out, size_t len,
                              size_t *written)
{
    unsigned char *cursor = bytes_out;
    size_t max = len;
    (void)flags;

    push_bytes(&cursor, &max, psbt->magic, sizeof(psbt->magic));
    push_psbt_le32(&cursor, &max, PSBT_GLOBAL_VERSION, false, 2);
    push_psbt_key(&cursor, &max, PSBT_GLOBAL_INPUT_COUNT, NULL, 0);
    push_varint_varbuff(&cursor, &max, psbt->num_inputs);
    push_psbt_key(&cursor, &max, PSBT_GLOBAL_OUTPUT_COUNT, NULL, 0);
    push_varint_varbuff(&cursor, &max, 0);
    push_u8(&cursor, &max, PSBT_SEPARATOR);

    /* Push each inputs signatures */
    for (size_t i = 0; i < psbt->num_inputs; ++i) {
        const struct wally_psbt_input *input = &psbt->inputs[i];
        int ret;
        push_psbt_map(&cursor, &max, PSBT_IN_PARTIAL_SIG, false, &input->signatures);
        ret = push_varbuff_from_map(&cursor, &max, PSBT_IN_TAP_KEY_SIG,
                                    PSBT_IN_TAP_KEY_SIG, false, &input->psbt_fields);
        if (ret == WALLY_OK)
            ret = push_taproot_leaf_signatures(&cursor, &max, PSBT_IN_TAP_SCRIPT_SIG,
                                               &input->taproot_leaf_signatures);

        if (ret != WALLY_OK)
            return ret;
        /* MuSig2 nonces and partial signatures, merged by COMBINE_SIGS */
        push_psbt_map(&cursor, &max, PSBT_IN_MUSIG2_PUB_NONCE, false,
                      &input->musig2_pubnonces);
        push_psbt_map(&cursor, &max, PSBT_IN_MUSIG2_PARTIAL_SIG, false,
                      &input->musig2_partial_sigs);
        push_u8(&cursor, &max, PSBT_SEPARATOR);
    }
    if (cursor == NULL) {
        /* Once cursor is NULL, max holds how many bytes we needed */
        *written = len + max;
    } else {
        *written = len - max;
    }
    return WALLY_OK;
}

int wally_psbt_to_bytes(const struct wally_psbt *psbt, uint32_t flags,
                        unsigned char *bytes_out, size_t len,
                        size_t *written)
{
    const uint32_t all_flags = WALLY_PSBT_SERIALIZE_FLAG_REDUNDANT |
                               WALLY_PSBT_SERIALIZE_SIGS_ONLY;
    unsigned char *cursor = bytes_out;
    size_t max = len, i, is_pset;
    uint32_t tx_flags;
    int ret;

    if (written)
        *written = 0;

    if (!psbt_is_valid(psbt) || BYTES_INVALID(bytes_out, len) ||
        (flags & ~all_flags) || !written)
        return WALLY_EINVAL;

    if (flags & WALLY_PSBT_SERIALIZE_SIGS_ONLY)
        return psbt_sigs_to_bytes(psbt, flags, bytes_out, len, written);

    if ((ret = wally_psbt_is_elements(psbt, &is_pset)) != WALLY_OK)
        return ret;

    tx_flags = is_pset ? WALLY_TX_FLAG_USE_ELEMENTS : 0;
    push_bytes(&cursor, &max, psbt->magic, sizeof(psbt->magic));

    /* Global tx */
    if (psbt->tx) {
        push_psbt_key(&cursor, &max, PSBT_GLOBAL_UNSIGNED_TX, NULL, 0);
        ret = push_length_and_tx(&cursor, &max, psbt->tx,
                                 WALLY_TX_FLAG_ALLOW_PARTIAL | WALLY_TX_FLAG_PRE_BIP144);
        if (ret != WALLY_OK)
            return ret;
    }
    /* Global XPubs */
    push_psbt_map(&cursor, &max, PSBT_GLOBAL_XPUB, false, &psbt->global_xpubs);

    if (psbt->version == PSBT_2) {
        push_psbt_le32(&cursor, &max, PSBT_GLOBAL_TX_VERSION, false, psbt->tx_version);

        if (psbt->has_fallback_locktime)
            push_psbt_le32(&cursor, &max, PSBT_GLOBAL_FALLBACK_LOCKTIME, false, psbt->fallback_locktime);

        push_psbt_key(&cursor, &max, PSBT_GLOBAL_INPUT_COUNT, NULL, 0);
        push_varint_varbuff(&cursor, &max, psbt->num_inputs);

        push_psbt_key(&cursor, &max, PSBT_GLOBAL_OUTPUT_COUNT, NULL, 0);
        push_varint_varbuff(&cursor, &max, psbt->num_outputs);

        if (psbt->tx_modifiable_flags) {
            push_psbt_key(&cursor, &max, PSBT_GLOBAL_TX_MODIFIABLE, NULL, 0);
            push_varint(&cursor, &max, sizeof(uint8_t));
            push_u8(&cursor, &max, psbt->tx_modifiable_flags & 0xff);
        }
#ifdef BUILD_ELEMENTS
        push_psbt_map(&cursor, &max, PSET_GLOBAL_SCALAR, true, &psbt->global_scalars);

        if (psbt->pset_modifiable_flags) {
            push_key(&cursor, &max, PSET_GLOBAL_TX_MODIFIABLE, true, NULL, 0);
            push_varint(&cursor, &max, sizeof(uint8_t));
            push_u8(&cursor, &max, psbt->pset_modifiable_flags);
        }
        if (!mem_is_zero(psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash))) {
            push_key(&cursor, &max, PSET_GLOBAL_GENESIS_HASH, true, NULL, 0);
            push_varbuff(&cursor, &max, psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash));
        }
#endif /* BUILD_ELEMENTS */
    }

    if (psbt->version == PSBT_2)
        push_psbt_le32(&cursor, &max, PSBT_GLOBAL_VERSION, false, psbt->version);

    /* Unknowns */
    push_map(&cursor, &max, &psbt->unknowns);

    /* Separator */
    push_u8(&cursor, &max, PSBT_SEPARATOR);

    /* Push each input and output */
    for (i = 0; i < psbt->num_inputs; ++i) {
        const struct wally_psbt_input *input = &psbt->inputs[i];
        if ((ret = push_psbt_input(psbt, &cursor, &max, tx_flags, flags, input)) != WALLY_OK)
            return ret;
    }
    for (i = 0; i < psbt->num_outputs; ++i) {
        const struct wally_psbt_output *output = &psbt->outputs[i];
        if ((ret = push_psbt_output(psbt, &cursor, &max, !!is_pset, output)) != WALLY_OK)
            return ret;
    }

    if (cursor == NULL) {
        /* Once cursor is NULL, max holds how many bytes we needed */
        *written = len + max;
    } else {
        *written = len - max;
    }

    return WALLY_OK;
}

int wally_psbt_from_base64_n(const char *str_in, size_t str_len, uint32_t flags, struct wally_psbt **output)
{
    unsigned char *decoded;
    size_t max_len, written;
    int ret;

    OUTPUT_CHECK;
    if ((ret = wally_base64_n_get_maximum_length(str_in, str_len, 0, &max_len)) != WALLY_OK)
        return ret;

    /* Allocate the buffer to decode into */
    if ((decoded = wally_malloc(max_len)) == NULL)
        return WALLY_ENOMEM;

    /* Decode the base64 psbt into binary */
    ret = wally_base64_n_to_bytes(str_in, str_len, 0, decoded, max_len, &written);
    if (ret != WALLY_OK)
        goto done;

    if (written <= sizeof(PSBT_MAGIC)) {
        ret = WALLY_EINVAL; /* Not enough bytes for the magic + any data */
        goto done;
    }
    if (written > max_len) {
        ret = WALLY_ERROR; /* Max len too small, should never happen! */
        goto done;
    }

    /* Parse the psbt. For base64, require all bytes to be consumed. */
    ret = wally_psbt_from_bytes(decoded, written,
                                flags | WALLY_PSBT_PARSE_FLAG_COMPLETE, output);

done:
    clear_and_free(decoded, max_len);
    return ret;
}

int wally_psbt_from_base64(const char *str_in, uint32_t flags, struct wally_psbt **output)
{
    size_t str_len = str_in ? strlen(str_in) : 0;
    return wally_psbt_from_base64_n(str_in, str_len, flags, output);
}

int wally_psbt_to_base64(const struct wally_psbt *psbt, uint32_t flags, char **output)
{
    unsigned char *buff;
    size_t len, written;
    int ret;

    OUTPUT_CHECK;

    if ((ret = wally_psbt_get_length(psbt, flags, &len)) != WALLY_OK)
        return ret;

    if ((buff = wally_malloc(len)) == NULL)
        return WALLY_ENOMEM;

    /* Get psbt bytes */
    if ((ret = wally_psbt_to_bytes(psbt, flags, buff, len, &written)) != WALLY_OK)
        goto done;

    if (written != len) {
        ret = WALLY_ERROR; /* Length calculated incorrectly */
        goto done;
    }

    /* Base64 encode */
    ret = wally_base64_from_bytes(buff, len, 0, output);

done:
    clear_and_free(buff, len);
    return ret;
}

static int combine_txs(struct wally_tx **dst, struct wally_tx *src)
{
    if (!dst)
        return WALLY_EINVAL;

    if (!*dst && src)
        return tx_clone_alloc(src, dst);

    return WALLY_OK;
}

static int combine_map_if_empty(struct wally_map *dst, const struct wally_map *src)
{
    if (!dst->num_items && src->num_items)
        return wally_map_combine(dst, src);
    return WALLY_OK;
}

/* Add leaf hashes for a taproot key, keeping any the key already has */
static int combine_leaf_hashes(struct wally_map *dst,
                               const unsigned char *key, size_t key_len,
                               const unsigned char *hashes, size_t hashes_len)
{
    const struct wally_map_item *item = wally_map_get(dst, key, key_len);
    unsigned char *combined;
    size_t combined_len, i, j;
    int ret;

    if (!item)
        return wally_map_merkle_path_add(dst, key, key_len, hashes, hashes_len);
    if (!hashes_len)
        return WALLY_OK; /* Nothing to add */

    if (!(combined = wally_malloc(item->value_len + hashes_len)))
        return WALLY_ENOMEM;
    combined_len = item->value_len;
    if (combined_len)
        memcpy(combined, item->value, combined_len);
    for (i = 0; i < hashes_len; i += SHA256_LEN) {
        for (j = 0; j < combined_len; j += SHA256_LEN)
            if (!memcmp(combined + j, hashes + i, SHA256_LEN))
                break;
        if (j == combined_len) {
            memcpy(combined + combined_len, hashes + i, SHA256_LEN);
            combined_len += SHA256_LEN;
        }
    }
    ret = wally_map_replace(dst, key, key_len, combined, combined_len);
    wally_free(combined);
    return ret;
}

static int combine_taproot_keypaths(struct wally_map *dst_paths, struct wally_map *dst_hashes,
                                    const struct wally_map *src_paths,
                                    const struct wally_map *src_hashes)
{
    int ret = wally_map_combine(dst_paths, src_paths);
    for (size_t i = 0; ret == WALLY_OK && i < src_hashes->num_items; ++i) {
        const struct wally_map_item *item = src_hashes->items + i;
        ret = combine_leaf_hashes(dst_hashes, item->key, item->key_len,
                                  item->value, item->value_len);
    }
    return ret;
}

#ifdef BUILD_ELEMENTS
static int combine_map_item(struct wally_map *dst, const struct wally_map *src, uint32_t ft)
{
    if (!wally_map_get_integer(dst, ft)) {
        const struct wally_map_item *src_item;
        if ((src_item = wally_map_get_integer(src, ft)))
            return wally_map_add_integer(dst, ft, src_item->value, src_item->value_len);
    }
    return WALLY_OK;
}

static int merge_value_commitment(struct wally_map *dst_fields, uint64_t *dst_amount,
                                  const struct wally_map *src_fields, uint64_t src_amount,
                                  uint32_t ft, bool for_clone)
{
    const struct wally_map_item *dst_commitment, *src_commitment;
    bool have_dst_commitment, have_src_commitment;
    int ret;

    dst_commitment = wally_map_get_integer(dst_fields, ft);
    have_dst_commitment = dst_commitment && dst_commitment->value_len != 1u;
    src_commitment = wally_map_get_integer(src_fields, ft);
    have_src_commitment = src_commitment && src_commitment->value_len != 1u;

    if (for_clone || (!*dst_amount && !have_dst_commitment && src_amount)) {
        /* We don't have an amount or a commitment for one, copy source amount */
        *dst_amount = src_amount;
    }
    if (!have_dst_commitment && have_src_commitment) {
        /* Source has an amount commitment, copy it and clear our value */
        ret = wally_map_replace_integer(dst_fields, ft,
                                        src_commitment->value, src_commitment->value_len);
        if (ret != WALLY_OK)
            return ret;
        if (!for_clone) {
            /* Not cloning: clear the amount when we have a commitment to it */
            *dst_amount = 0;
        }
    }
    return WALLY_OK;
}
#endif /* BUILD_ELEMENTS */

static int combine_input(struct wally_psbt *psbt, size_t index,
                         struct wally_psbt_input *dst,
                         const struct wally_psbt_input *src,
                         bool is_pset, bool for_clone)
{
#ifdef BUILD_ELEMENTS
    const bool value_absent = !dst->has_amount;
    const bool vproof_absent = !wally_map_get_integer(&dst->pset_fields, PSET_IN_VALUE_PROOF);
    const bool asset_absent = !wally_map_get_integer(&dst->pset_fields, PSET_IN_EXPLICIT_ASSET);
    const bool aproof_absent = !wally_map_get_integer(&dst->pset_fields, PSET_IN_ASSET_PROOF);
#endif
    const bool utxo_combined = !dst->utxo && src->utxo;
    const bool witness_utxo_combined = !dst->witness_utxo && src->witness_utxo;
    int ret;

    if (for_clone && mem_is_zero(dst->txhash, WALLY_TXHASH_LEN)) {
        memcpy(dst->txhash, src->txhash, WALLY_TXHASH_LEN);
        dst->index = src->index;
    } else if (memcmp(dst->txhash, src->txhash, WALLY_TXHASH_LEN) ||
               dst->index != src->index)
        return WALLY_EINVAL; /* Mismatched inputs */

    if (dst->sequence == WALLY_TX_SEQUENCE_FINAL)
        dst->sequence = src->sequence;

    if (utxo_combined) {
        /* Clone as-is: setting would fill in the previous txid if missing */
        ret = for_clone ? tx_clone_alloc(src->utxo, &dst->utxo) :
              wally_psbt_set_input_utxo(psbt, index, src->utxo);
        if (ret != WALLY_OK)
            return ret;
    }

#ifdef BUILD_ELEMENTS
    if (is_pset && !dst->has_amount && src->has_amount) {
        if ((ret = wally_psbt_input_set_amount(dst, src->amount)) != WALLY_OK)
            return ret;
    }
#endif

    if (witness_utxo_combined) {
        ret = wally_psbt_set_input_witness_utxo(psbt, index, src->witness_utxo);
        if (ret != WALLY_OK)
            return ret;
    }

    if (!dst->final_witness && src->final_witness &&
        (ret = wally_psbt_input_set_final_witness(dst, src->final_witness)) != WALLY_OK)
        return ret;
    if ((ret = wally_map_combine(&dst->keypaths, &src->keypaths)) != WALLY_OK)
        return ret;
    if ((ret = wally_map_combine(&dst->signatures, &src->signatures)) != WALLY_OK)
        return ret;
    if ((ret = wally_map_combine(&dst->unknowns, &src->unknowns)) != WALLY_OK)
        return ret;
    if (!dst->sighash && src->sighash)
        dst->sighash = src->sighash;
    if (!for_clone &&
        (ret = wally_psbt_input_set_sighash(dst, dst->sighash)) != WALLY_OK)
        return ret; /* Merged sigs don't match the merged sighash */
    if (!dst->required_locktime && src->required_locktime)
        dst->required_locktime = src->required_locktime;
    if (!dst->required_lockheight && src->required_lockheight)
        dst->required_lockheight = src->required_lockheight;
    if ((ret = wally_map_combine(&dst->preimages, &src->preimages)) != WALLY_OK)
        return ret;
    if ((ret = wally_map_combine(&dst->psbt_fields, &src->psbt_fields)) != WALLY_OK)
        return ret;
    if ((ret = wally_map_combine(&dst->taproot_leaf_signatures, &src->taproot_leaf_signatures)) != WALLY_OK)
        return ret;
    if ((ret = wally_map_combine(&dst->taproot_leaf_scripts, &src->taproot_leaf_scripts)) != WALLY_OK)
        return ret;
    ret = combine_taproot_keypaths(&dst->taproot_leaf_paths, &dst->taproot_leaf_hashes,
                                   &src->taproot_leaf_paths, &src->taproot_leaf_hashes);
    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->musig2_pubkeys, &src->musig2_pubkeys);
    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->musig2_pubnonces, &src->musig2_pubnonces);
    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->musig2_partial_sigs, &src->musig2_partial_sigs);
    if (ret == WALLY_OK && is_pset) {
#ifdef BUILD_ELEMENTS
        uint32_t ft;
        if (ret == WALLY_OK)
            ret = merge_value_commitment(&dst->pset_fields, &dst->issuance_amount,
                                         &src->pset_fields, src->issuance_amount,
                                         PSET_IN_ISSUANCE_VALUE_COMMITMENT, for_clone);

        if (ret == WALLY_OK)
            ret = merge_value_commitment(&dst->pset_fields, &dst->inflation_keys,
                                         &src->pset_fields, src->inflation_keys,
                                         PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT, for_clone);
        if (ret == WALLY_OK && !dst->pegin_amount && src->pegin_amount)
            dst->pegin_amount = src->pegin_amount;

        if (ret == WALLY_OK)
            ret = combine_txs(&dst->pegin_tx, src->pegin_tx);

        if (ret == WALLY_OK && !dst->pegin_witness && src->pegin_witness)
            ret = wally_psbt_input_set_pegin_witness(dst, src->pegin_witness);

        for (ft = 0; ret == WALLY_OK && ft <= PSET_IN_MAX; ++ft) {
            if (PSET_IN_MERGEABLE & PSET_FT(ft))
                ret = combine_map_item(&dst->pset_fields, &src->pset_fields, ft);
        }

        /* Explicit values/proofs in the merged result must validate.
         * Note the merge is not undone on failure: invalid fields are
         * caught again when the psbt is serialized. */
        if (ret == WALLY_OK && !for_clone &&
            ((value_absent && dst->has_amount) ||
             (vproof_absent && wally_map_get_integer(&dst->pset_fields, PSET_IN_VALUE_PROOF)) ||
             (asset_absent && wally_map_get_integer(&dst->pset_fields, PSET_IN_EXPLICIT_ASSET)) ||
             (aproof_absent && wally_map_get_integer(&dst->pset_fields, PSET_IN_ASSET_PROOF)) ||
             utxo_combined || witness_utxo_combined) &&
            !pset_check_explicit_fields(dst, utxo_from_input(psbt, dst, false),
                                        WALLY_PSBT_PARSE_FLAG_STRICT))
            ret = WALLY_EINVAL;
#endif /* BUILD_ELEMENTS */
    }
    return ret;
}

static int combine_output(struct wally_psbt_output *dst,
                          const struct wally_psbt_output *src,
                          bool is_pset, bool for_clone)
{
    int ret = WALLY_OK;
#ifdef BUILD_ELEMENTS
    size_t dst_asset, src_asset = 0;
    const bool had_all_blinding_fields = dst->has_amount &&
        !!wally_map_get_integer(&dst->pset_fields, PSET_OUT_BLIND_VALUE_PROOF) &&
        !!wally_map_get_integer(&dst->pset_fields, PSET_OUT_VALUE_COMMITMENT) &&
        !!wally_map_get_integer(&dst->pset_fields, PSET_OUT_ASSET) &&
        !!wally_map_get_integer(&dst->pset_fields, PSET_OUT_BLIND_ASSET_PROOF) &&
        !!wally_map_get_integer(&dst->pset_fields, PSET_OUT_ASSET_COMMITMENT);

    ret = wally_map_find_integer(&dst->pset_fields, PSET_OUT_ASSET, &dst_asset);
    if (ret == WALLY_OK)
        ret = wally_map_find_integer(&src->pset_fields, PSET_OUT_ASSET, &src_asset);
    if (ret != WALLY_OK)
        return ret;
#endif

    if (for_clone) {
        /* Copy amount, script (and asset, for elements) */
        if (!dst->has_amount && src->has_amount) {
            dst->amount = src->amount;
            dst->has_amount = src->has_amount;
        }
        if (!dst->script && src->script)
            ret = wally_psbt_output_set_script(dst, src->script, src->script_len);
#ifdef BUILD_ELEMENTS
        if (ret == WALLY_OK && is_pset && src_asset) {
            const struct wally_map_item *src_p = src->pset_fields.items + src_asset - 1;
            ret = wally_map_replace_integer(&dst->pset_fields, PSET_OUT_ASSET,
                                            src_p->value, src_p->value_len);
        }
#endif
    } else {
        /* Ensure amount, script (and asset, for elements) match */
        if (dst->has_amount != src->has_amount || dst->amount != src->amount ||
            dst->script_len != src->script_len ||
            (dst->script_len && memcmp(dst->script, src->script, src->script_len)))
            ret = WALLY_EINVAL; /* Mismatched amount or script */
        else if (is_pset) {
#ifdef BUILD_ELEMENTS
            const uint32_t ft = !dst_asset && !src_asset ? PSET_OUT_ASSET_COMMITMENT
                                                         : PSET_OUT_ASSET;
            if (!map_find_equal_integer(&dst->pset_fields, &src->pset_fields, ft)) {
                /* Mismatched asset(or commitment if blinded and asset was removed) */
                ret = WALLY_EINVAL;
            }
#endif
        }
    }

    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->keypaths, &src->keypaths);
    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->unknowns, &src->unknowns);
    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->psbt_fields, &src->psbt_fields);
    if (ret == WALLY_OK)
        ret = combine_map_if_empty(&dst->taproot_tree, &src->taproot_tree);
    if (ret == WALLY_OK)
        ret = combine_taproot_keypaths(&dst->taproot_leaf_paths, &dst->taproot_leaf_hashes,
                                       &src->taproot_leaf_paths, &src->taproot_leaf_hashes);
    if (ret == WALLY_OK)
        ret = wally_map_combine(&dst->musig2_pubkeys, &src->musig2_pubkeys);

#ifdef BUILD_ELEMENTS
    if (ret == WALLY_OK && is_pset) {
        uint64_t dst_state, src_state;

        if (for_clone) {
            if (!dst->has_blinder_index && src->has_blinder_index) {
                dst->blinder_index = src->blinder_index;
                dst->has_blinder_index = src->has_blinder_index;
            }
            return wally_map_combine(&dst->pset_fields, &src->pset_fields);
        }

        ret = psbt_output_get_blinding_state(dst, &dst_state);
        if (ret == WALLY_OK)
            ret = psbt_output_get_blinding_state(src, &src_state);

        if (ret == WALLY_OK && PSET_BLINDING_STATE_REQUIRED(dst_state) &&
            PSET_BLINDING_STATE_REQUIRED(src_state)) {
            /* Both outputs require blinding */
            if (!dst->has_blinder_index || !src->has_blinder_index ||
                dst->blinder_index != src->blinder_index ||
                !map_find_equal_integer(&dst->pset_fields, &src->pset_fields,
                                        PSET_OUT_BLINDING_PUBKEY))
                ret = WALLY_EINVAL; /* Blinding index/pubkey do not match */
        }

        if (ret == WALLY_OK && PSET_BLINDING_STATE_FULL(src_state)) {
            /* The source is fully blinded, either copy or verify the fields */
            uint32_t ft;
            for (ft = PSET_OUT_VALUE_COMMITMENT; ret == WALLY_OK && ft <= PSET_OUT_ECDH_PUBKEY; ++ft) {
                if (!(PSET_OUT_BLINDING_FIELDS & PSET_FT(ft)))
                    continue;
                if (PSET_BLINDING_STATE_FULL(dst_state)) {
                    /* Both fully blinded: verify */
                    if (!map_find_equal_integer(&dst->pset_fields, &src->pset_fields, ft))
                        ret = WALLY_EINVAL; /* Fields do not match */
                } else {
                    /* Copy (overwriting if present) */
                    const struct wally_map_item *from;
                    from = wally_map_get_integer(&src->pset_fields, ft);
                    ret = wally_map_replace_integer(&dst->pset_fields, ft,
                                                    from->value, from->value_len);
                }
            }
            /* The explicit proofs go with the commitments: take the source's
             * if we copied its commitments, or if we have none of our own */
            for (ft = PSET_OUT_BLIND_VALUE_PROOF; ret == WALLY_OK && ft <= PSET_OUT_BLIND_ASSET_PROOF; ++ft) {
                if (PSET_BLINDING_STATE_FULL(dst_state))
                    ret = combine_map_item(&dst->pset_fields, &src->pset_fields, ft);
                else {
                    const struct wally_map_item *from;
                    from = wally_map_get_integer(&src->pset_fields, ft);
                    if (from)
                        ret = wally_map_replace_integer(&dst->pset_fields, ft,
                                                        from->value, from->value_len);
                    else
                        ret = wally_map_remove_integer(&dst->pset_fields, ft);
                }
            }
            if (ret == WALLY_OK && !PSET_BLINDING_STATE_REQUIRED(dst_state)) {
                /* We copied the blinding pubkey: its blinder index goes with it */
                if (!dst->has_blinder_index) {
                    dst->blinder_index = src->blinder_index;
                    dst->has_blinder_index = src->has_blinder_index;
                } else if (src->has_blinder_index && dst->blinder_index != src->blinder_index)
                    ret = WALLY_EINVAL; /* Blinding index does not match */
            }
        }

        if (ret == WALLY_OK &&
            (!had_all_blinding_fields ||
             (PSET_BLINDING_STATE_FULL(src_state) &&
              !PSET_BLINDING_STATE_FULL(dst_state)))) {
            /* We have merged or replaced blinding fields: re-validate */
            ret = pset_output_proofs_are_valid(dst) ? WALLY_OK : WALLY_EINVAL;
        }
    }
#endif /* BUILD_ELEMENTS */

    return ret;
}

static int psbt_combine(struct wally_psbt *psbt, const struct wally_psbt *src,
                        bool is_pset, bool for_clone)
{
    size_t i;
    int ret = WALLY_OK;

    if (psbt->num_inputs != src->num_inputs ||
        psbt->num_outputs != src->num_outputs ||
        memcmp(psbt->magic, src->magic, sizeof(src->magic)))
        return WALLY_EINVAL;

    if (!psbt->has_fallback_locktime) {
        psbt->fallback_locktime = src->fallback_locktime;
        psbt->has_fallback_locktime = src->has_fallback_locktime;
    }

    if (for_clone)
        psbt->tx_modifiable_flags = src->tx_modifiable_flags;
    else {
        /* A signature in either PSBT restricts what can be modified, so
         * only keep what both allow, and SIGHASH_SINGLE if either has it */
        const uint32_t perms = WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_OUTPUTS;
        const uint32_t both = psbt->tx_modifiable_flags & src->tx_modifiable_flags;
        const uint32_t either = psbt->tx_modifiable_flags | src->tx_modifiable_flags;
        psbt->tx_modifiable_flags = (both & perms) | (either & ~perms);
    }

    for (i = 0; ret == WALLY_OK && i < psbt->num_inputs; ++i) {
        struct wally_psbt_input *dst = psbt_get_input(psbt, i);
        if (!dst)
           ret = WALLY_EINVAL;
        else
            ret = combine_input(psbt, i, dst, &src->inputs[i], is_pset, for_clone);
    }

    for (i = 0; ret == WALLY_OK && i < psbt->num_outputs; ++i)
        ret = combine_output(&psbt->outputs[i], &src->outputs[i], is_pset, for_clone);

    if (ret == WALLY_OK)
        ret = wally_map_combine(&psbt->unknowns, &src->unknowns);

    if (ret == WALLY_OK)
        ret = wally_map_combine(&psbt->global_xpubs, &src->global_xpubs);

#ifdef BUILD_ELEMENTS
    if (ret == WALLY_OK && is_pset) {
        psbt->pset_modifiable_flags |= src->pset_modifiable_flags;
        if (mem_is_zero(psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash)))
            memcpy(psbt->genesis_blockhash, src->genesis_blockhash,
                   sizeof(psbt->genesis_blockhash));
        ret = wally_map_combine(&psbt->global_scalars, &src->global_scalars);
    }
#endif /* BUILD_ELEMENTS */

    return ret;
}

/* Update a v2 PSBT's modifiable flags for a signature that was added
 * using the given sighash, as BIP-370 requires of signers. A taproot
 * SIGHASH_DEFAULT signature covers the same as SIGHASH_ALL. */
static void psbt_signature_added(struct wally_psbt *psbt, uint32_t sighash)
{
    if (psbt->version != PSBT_2)
        return;
    if (sighash == WALLY_SIGHASH_DEFAULT)
        sighash = WALLY_SIGHASH_ALL;
    if (!(sighash & WALLY_SIGHASH_ANYONECANPAY))
        psbt->tx_modifiable_flags &= ~WALLY_PSBT_TXMOD_INPUTS;
    if ((sighash & WALLY_SIGHASH_MASK) != WALLY_SIGHASH_NONE)
        psbt->tx_modifiable_flags &= ~WALLY_PSBT_TXMOD_OUTPUTS;
    if ((sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_SINGLE)
        psbt->tx_modifiable_flags |= WALLY_PSBT_TXMOD_SINGLE;
}

/* Return the sighash of a taproot signature */
static uint32_t taproot_sig_sighash(const unsigned char *sig, size_t sig_len)
{
    return sig_len == EC_SIGNATURE_LEN + 1 ? sig[EC_SIGNATURE_LEN] : WALLY_SIGHASH_DEFAULT;
}

static bool taproot_sighash_matches(uint32_t sighash_type,
                                    const unsigned char *sig, size_t sig_len)
{
    uint32_t sig_sighash;

    if (!sighash_type) {
        /* TODO: We don't yet differentiate between no-sighash-given
         * and DEFAULT, so we can't validate DEFAULT here */
        return true;
    } else if (sighash_type & ~0xffu)
        return false; /* Invalid */

    sig_sighash = taproot_sig_sighash(sig, sig_len);
    if (sig_sighash == WALLY_SIGHASH_DEFAULT)
        sig_sighash = WALLY_SIGHASH_ALL;

    return sig_sighash == sighash_type;
}

/* Whether all taproot signatures of an input match its sighash type */
static bool taproot_sigs_match_sighash(const struct wally_psbt_input *input)
{
    const struct wally_map *leaf_sigs = &input->taproot_leaf_signatures;
    const struct wally_map_item *sig;

    sig = wally_map_get_integer(&input->psbt_fields, PSBT_IN_TAP_KEY_SIG);
    if (sig && !taproot_sighash_matches(input->sighash, sig->value, sig->value_len))
        return false;
    for (size_t i = 0; i < leaf_sigs->num_items; ++i) {
        sig = &leaf_sigs->items[i];
        if (!taproot_sighash_matches(input->sighash, sig->value, sig->value_len))
            return false;
    }
    return true;
}

static int psbt_combine_sigs(struct wally_psbt *psbt, const struct wally_psbt *src)
{
    int ret = WALLY_OK;

    if (psbt->num_inputs != src->num_inputs || src->version != PSBT_2 ||
        src->num_outputs || memcmp(psbt->magic, src->magic, sizeof(src->magic)))
        return WALLY_EINVAL; /* Not a valid signature-only PSBT, or wrong type */

    for (size_t i = 0; ret == WALLY_OK && i < psbt->num_inputs; ++i) {
        struct wally_psbt_input *dst_p = psbt->inputs + i;
        const struct wally_psbt_input *src_p = src->inputs + i;
        const struct wally_map_item *key_sig = NULL;

        ret = wally_map_combine(&dst_p->signatures, &src_p->signatures);
        if (ret == WALLY_OK) {
            /* Ensure the signatures match the sighash */
            ret = wally_psbt_input_set_sighash(dst_p, dst_p->sighash);
        }
        if (ret == WALLY_OK) {
            key_sig = wally_map_get_integer(&src_p->psbt_fields, PSBT_IN_TAP_KEY_SIG);
            if (key_sig)
                ret = wally_map_add_integer(&dst_p->psbt_fields, PSBT_IN_TAP_KEY_SIG,
                                            key_sig->value, key_sig->value_len);
        }
        if (ret == WALLY_OK)
            ret = wally_map_combine(&dst_p->taproot_leaf_signatures,
                                    &src_p->taproot_leaf_signatures);
        if (ret == WALLY_OK)
            ret = wally_map_combine(&dst_p->musig2_pubnonces, &src_p->musig2_pubnonces);
        if (ret == WALLY_OK)
            ret = wally_map_combine(&dst_p->musig2_partial_sigs, &src_p->musig2_partial_sigs);
        if (ret == WALLY_OK) {
            /* Update the modifiable flags for the signatures added */
            const struct wally_map *m = &src_p->signatures;
            for (size_t j = 0; j < m->num_items; ++j)
                if (m->items[j].value_len)
                    psbt_signature_added(psbt, m->items[j].value[m->items[j].value_len - 1]);
            if (key_sig)
                psbt_signature_added(psbt, taproot_sig_sighash(key_sig->value,
                                                               key_sig->value_len));
            m = &src_p->taproot_leaf_signatures;
            for (size_t j = 0; j < m->num_items; ++j)
                psbt_signature_added(psbt, taproot_sig_sighash(m->items[j].value,
                                                               m->items[j].value_len));
            /* MuSig2 partial signatures are made with the input's sighash */
            if (src_p->musig2_partial_sigs.num_items)
                psbt_signature_added(psbt, dst_p->sighash);
        }
    }
    return ret;
}

int wally_psbt_get_locktime(const struct wally_psbt *psbt, size_t *locktime)
{
    bool only_locktime = false, only_lockheight = false;
    uint32_t max_locktime = 0, max_lockheight = 0;

    if (locktime)
        *locktime = 0;
    if (!psbt_is_valid(psbt) || psbt->version != PSBT_2 || !locktime)
        return WALLY_EINVAL;

    for (size_t i = 0; i < psbt->num_inputs; ++i) {
        const struct wally_psbt_input *pi = &psbt->inputs[i];

        const bool has_locktime = pi->required_locktime != 0;
        const bool has_lockheight = pi->required_lockheight != 0;

        only_locktime |= has_locktime && !has_lockheight;
        only_lockheight |= has_lockheight && !has_locktime;

        if (only_locktime && only_lockheight)
            return WALLY_EINVAL; /* Conflicting lock types cannot be satisfied */

        if (has_locktime && max_locktime < pi->required_locktime)
            max_locktime = pi->required_locktime;

        if (has_lockheight && max_lockheight < pi->required_lockheight)
            max_lockheight = pi->required_lockheight;
    }

    if (only_locktime)
        *locktime = max_locktime;
    else if (only_lockheight)
        *locktime = max_lockheight;
    else {
        if (max_lockheight)
            *locktime = max_lockheight; /* Use height, even if time also given */
        else if (max_locktime)
            *locktime = max_locktime;
        else
            *locktime = psbt->has_fallback_locktime ? psbt->fallback_locktime : 0;
    }
    return WALLY_OK;
}

#define BUILD_ITEM(n, ft) const struct wally_map_item *n = wally_map_get_integer(&src->pset_fields, ft)
#define BUILD_PARAM(n) n ? n->value : NULL, n ? n->value_len : 0

static int psbt_build_input(const struct wally_psbt_input *src,
                            bool is_pset, bool unblinded, struct wally_tx *tx)
{
    if (is_pset) {
#ifndef BUILD_ELEMENTS
        (void)unblinded;
        return WALLY_EINVAL;
#else
        BUILD_ITEM(issuance_blinding_nonce, PSET_IN_ISSUANCE_BLINDING_NONCE);
        BUILD_ITEM(issuance_asset_entropy, PSET_IN_ISSUANCE_ASSET_ENTROPY);
        BUILD_ITEM(issuance_amount_commitment, PSET_IN_ISSUANCE_VALUE_COMMITMENT);
        BUILD_ITEM(inflation_keys_commitment, PSET_IN_ISSUANCE_INFLATION_KEYS_COMMITMENT);
        unsigned char issuance_amount[WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN];
        unsigned char inflation_keys[WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN];
        BUILD_ITEM(issuance_rangeproof, PSET_IN_ISSUANCE_VALUE_RANGEPROOF);
        BUILD_ITEM(inflation_keys_rangeproof, PSET_IN_ISSUANCE_INFLATION_KEYS_RANGEPROOF);
        struct wally_map_item issuance_amount_item = { NULL, 0, issuance_amount, sizeof(issuance_amount) };
        struct wally_map_item inflation_keys_item = { NULL, 0, inflation_keys, sizeof(inflation_keys) };
        uint32_t src_index = src->index;
        const bool has_issuance = src->issuance_amount || src->inflation_keys ||
                                  issuance_amount_commitment || inflation_keys_commitment;

        if (!has_issuance && (issuance_blinding_nonce || issuance_asset_entropy)) {
            /* Under elements, an issuance with both amounts null is invalid */
            return WALLY_EINVAL; /* Elements: "Superfluous issuance record" */
        }

        /* Elements: the input is a peg-in if peg-in witness is not empty */
        if (src->pegin_witness && src->pegin_witness->num_items)
            src_index |= WALLY_TX_PEGIN_FLAG;

        /* FIXME: Pegin parameters need to be set for pegins to work */
        /* NOTE: This is an area of PSET that needs improvement */

        if (src->issuance_amount && (unblinded || !issuance_amount_commitment)) {
            if (wally_tx_confidential_value_from_satoshi(src->issuance_amount,
                                                         issuance_amount,
                                                         sizeof(issuance_amount)) != WALLY_OK)
                return WALLY_EINVAL;
            issuance_amount_commitment = &issuance_amount_item;
        }
        if (src->inflation_keys && (unblinded || !inflation_keys_commitment)) {
            if (wally_tx_confidential_value_from_satoshi(src->inflation_keys,
                                                         inflation_keys,
                                                         sizeof(inflation_keys)) != WALLY_OK)
                return WALLY_EINVAL;
            inflation_keys_commitment = &inflation_keys_item;
        }

        return wally_tx_add_elements_raw_input(tx,
                                               src->txhash, WALLY_TXHASH_LEN,
                                               src_index, src->sequence, NULL, 0, NULL,
                                               BUILD_PARAM(issuance_blinding_nonce),
                                               BUILD_PARAM(issuance_asset_entropy),
                                               BUILD_PARAM(issuance_amount_commitment),
                                               BUILD_PARAM(inflation_keys_commitment),
                                               BUILD_PARAM(issuance_rangeproof),
                                               BUILD_PARAM(inflation_keys_rangeproof), NULL, 0);
#endif /* BUILD_ELEMENTS */
    }
    return wally_tx_add_raw_input(tx, src->txhash, WALLY_TXHASH_LEN,
                                  src->index, src->sequence, NULL, 0, NULL, 0);
}

static int psbt_build_output(const struct wally_psbt_output *src,
                             bool is_pset, bool unblinded, struct wally_tx *tx)
{
    if (is_pset) {
#ifndef BUILD_ELEMENTS
        (void)unblinded;
        return WALLY_EINVAL;
#else
        BUILD_ITEM(value_commitment, PSET_OUT_VALUE_COMMITMENT);
        BUILD_ITEM(value_rangeproof, PSET_OUT_VALUE_RANGEPROOF);
        BUILD_ITEM(asset, PSET_OUT_ASSET);
        BUILD_ITEM(asset_commitment, PSET_OUT_ASSET_COMMITMENT);
        BUILD_ITEM(asset_surjectionproof, PSET_OUT_ASSET_SURJECTION_PROOF);
        BUILD_ITEM(ecdh_public_key, PSET_OUT_ECDH_PUBKEY);
        unsigned char value[WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN];
        unsigned char asset_u[WALLY_TX_ASSET_CT_ASSET_LEN];
        struct wally_map_item value_item = { NULL, 0, value, sizeof(value) };
        struct wally_map_item asset_u_item = { NULL, 0, asset_u, sizeof(asset_u) };

        if (unblinded || (src->has_amount && !value_commitment)) {
            /* FIXME: Check the blind value proof */
            /* Use the unblinded amount */
            if (wally_tx_confidential_value_from_satoshi(src->amount,
                                                         value, sizeof(value)) != WALLY_OK)
                return WALLY_EINVAL;
            value_commitment = &value_item;
            value_rangeproof = NULL;
        }

        if (unblinded || !asset_commitment) {
            /* FIXME: Check the blind asset proof */
            if (!asset)
                asset_commitment = NULL;
            else {
                asset_u[0] = 0x1; /* Use the unblinded asset */
                if (asset->value_len != WALLY_TX_ASSET_TAG_LEN)
                    return WALLY_EINVAL;
                memcpy(asset_u + 1, asset->value, asset->value_len);
                asset_commitment = &asset_u_item;
            }
            asset_surjectionproof = NULL;
        }

        if (unblinded)
            ecdh_public_key = NULL;

        return wally_tx_add_elements_raw_output(tx,
                                                src->script, src->script_len,
                                                BUILD_PARAM(asset_commitment),
                                                BUILD_PARAM(value_commitment),
                                                BUILD_PARAM(ecdh_public_key),
                                                BUILD_PARAM(asset_surjectionproof),
                                                BUILD_PARAM(value_rangeproof), 0);
#endif /* BUILD_ELEMENTS */
    }
    if (!src->has_amount)
        return WALLY_EINVAL;
    return wally_tx_add_raw_output(tx, src->amount, src->script, src->script_len, 0);
}

static int psbt_build_tx(const struct wally_psbt *psbt, struct wally_tx **tx,
                         bool *is_pset, bool unblinded)
{
    size_t is_elements, locktime, i;
    int ret;

    *tx = NULL;
    *is_pset = 0;

    if (!psbt_is_valid(psbt) || (psbt->version == PSBT_0 && !psbt->tx))
        return WALLY_EINVAL;

    if ((ret = wally_psbt_is_elements(psbt, &is_elements)) != WALLY_OK)
        return ret;
    *is_pset = !!is_elements;

    if (psbt->version == PSBT_0)
        return wally_tx_clone_alloc(psbt->tx, 0, tx);

    ret = wally_psbt_get_locktime(psbt, &locktime);
    if (ret == WALLY_OK)
        ret = wally_tx_init_alloc(psbt->tx_version, locktime, psbt->num_inputs, psbt->num_outputs, tx);

    for (i = 0; ret == WALLY_OK && i < psbt->num_inputs; ++i)
        ret = psbt_build_input(psbt->inputs + i, *is_pset, unblinded, *tx);

    for (i = 0; ret == WALLY_OK && i < psbt->num_outputs; ++i)
        ret = psbt_build_output(psbt->outputs + i, *is_pset, unblinded, *tx);

    if (ret != WALLY_OK) {
        wally_tx_free(*tx);
        *tx = NULL;
    }
    return ret;
}

static int psbt_v0_to_v2(struct wally_psbt *psbt)
{
    size_t i;

    for (i = 0; i < psbt->tx->num_inputs; ++i)
        if (psbt->tx->inputs[i].index & ~WALLY_TX_INDEX_MASK)
            return WALLY_EINVAL; /* Can't possibly be valid for v2 */

    /* Upgrade to v2 */
    psbt->version = PSBT_2;
    /* v2 requires a tx version of at least 2 */
    psbt->tx_version = psbt->tx->version < 2 ? 2 : psbt->tx->version;
    /* V0 only has the tx locktime, and no per-input locktimes,
     * so set the V2 fallback locktime to the tx locktime, unless
     * it is the default value of 0.
     */
    psbt->fallback_locktime = psbt->tx->locktime;
    psbt->has_fallback_locktime = psbt->fallback_locktime != 0;
    /* V0 PSBTs are implicitly modifiable; reflect that in our flags */
    psbt->tx_modifiable_flags = WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_OUTPUTS;
    /* FIXME: Detect SIGHASH_SINGLE in any signatures present and
     * set WALLY_PSBT_TXMOD_SINGLE if found.
     */

    for (i = 0; i < psbt->tx->num_inputs; ++i) {
        struct wally_psbt_input *pi = &psbt->inputs[i];
        const struct wally_tx_input *txin = &psbt->tx->inputs[i];
        memcpy(pi->txhash, txin->txhash, sizeof(pi->txhash));
        pi->index = txin->index;
        pi->sequence = txin->sequence;
    }

    for (i = 0; i < psbt->tx->num_outputs; ++i) {
        struct wally_psbt_output *po = &psbt->outputs[i];
        struct wally_tx_output *txout = &psbt->tx->outputs[i];
        /* We steal script directly from the tx output so this can't fail */
        po->script = txout->script;
        txout->script = NULL;
        po->script_len = txout->script_len;
        txout->script_len = 0;
        po->amount = txout->satoshi;
        po->has_amount = true;
    }

    wally_tx_free(psbt->tx);
    psbt->tx = NULL;
    return WALLY_OK;
}

static int psbt_v2_to_v0(struct wally_psbt *psbt)
{
    size_t i;
    bool is_pset;
    int ret = psbt_build_tx(psbt, &psbt->tx, &is_pset, false);

    if (ret != WALLY_OK)
        return ret;

    for (i = 0; i < psbt->num_inputs; ++i) {
        struct wally_psbt_input *pi = &psbt->inputs[i];
        pi->index = 0;
        pi->sequence = 0;
        pi->required_locktime = 0;
        pi->required_lockheight = 0;
        wally_clear(pi->txhash, sizeof(pi->txhash));
    }

    for (i = 0; i < psbt->num_outputs; ++i) {
        struct wally_psbt_output *po = &psbt->outputs[i];
        po->amount = 0;
        po->has_amount = false;
        clear_and_free_bytes(&po->script, &po->script_len);
    }

    psbt->version = PSBT_0;
    psbt->tx_version = 0;
    psbt->fallback_locktime = 0;
    psbt->has_fallback_locktime = false;
    psbt->tx_modifiable_flags = 0;
    return WALLY_OK;
}

int wally_psbt_set_version(struct wally_psbt *psbt,
                           uint32_t flags,
                           uint32_t version)
{
    size_t is_pset;

    if (!psbt_is_valid(psbt) || flags || (version != PSBT_0 && version != PSBT_2))
        return WALLY_EINVAL;

    if (psbt->version == version)
        return WALLY_OK; /* No-op */

    if (psbt->version == PSBT_0 && !psbt->tx)
        return WALLY_EINVAL; /* No global tx to upgrade from */

    if (wally_psbt_is_elements(psbt, &is_pset) != WALLY_OK || is_pset)
        return WALLY_EINVAL; /* PSET only supports v2 */

    return psbt->version == PSBT_0 ? psbt_v0_to_v2(psbt) : psbt_v2_to_v0(psbt);
}

int wally_psbt_get_id(const struct wally_psbt *psbt, uint32_t flags, unsigned char *bytes_out, size_t len)
{
    struct wally_tx *tx;
    size_t i;
    bool is_pset;
    int ret;

    if ((flags & ~PSBT_ID_ALL_FLAGS) || !bytes_out || len != WALLY_TXHASH_LEN)
        return WALLY_EINVAL;

    if ((ret = psbt_build_tx(psbt, &tx, &is_pset, true)) == WALLY_OK) {
        if (!(flags & WALLY_PSBT_ID_USE_LOCKTIME)) {
            /* Set locktime to 0. This is what core/Elements do,
             * although the specs aren't fixed to describe this yet */
            tx->locktime = 0;
        }
        if (psbt->version == PSBT_2 || (flags & WALLY_PSBT_ID_AS_V2)) {
            /* Set all inputs sequence numbers to 0 as per BIP-370 */
            for (i = 0; i < tx->num_inputs; ++i)
                tx->inputs[i].sequence = 0;
        }
        ret = wally_tx_get_txid(tx, bytes_out, len);
        wally_tx_free(tx);
    }
    return ret;
}

int wally_psbt_combine_ex(struct wally_psbt *psbt, uint32_t flags,
                          const struct wally_psbt *src)
{
    unsigned char id[WALLY_TXHASH_LEN], src_id[WALLY_TXHASH_LEN];
    size_t is_pset;
    int ret;

    if (!psbt_is_valid(psbt) || !psbt_is_valid(src) ||
        flags & ~WALLY_PSBT_COMBINE_SIGS)
        return WALLY_EINVAL;

    if (psbt == src)
        return WALLY_OK; /* Combine with self: no-op */

    if (flags & WALLY_PSBT_COMBINE_SIGS)
        return psbt_combine_sigs(psbt, src);

    if (psbt->version != src->version)
        return WALLY_EINVAL;

    if ((ret = wally_psbt_get_id(psbt, 0, id, sizeof(id))) != WALLY_OK)
        return ret;

    if ((ret = wally_psbt_get_id(src, 0, src_id, sizeof(src_id))) == WALLY_OK &&
        (ret = wally_psbt_is_elements(psbt, &is_pset)) == WALLY_OK) {
        if (memcmp(src_id, id, sizeof(id)) != 0)
            ret = WALLY_EINVAL; /* Cannot combine different txs */
        else
            ret = psbt_combine(psbt, src, !!is_pset, false);
    }
    wally_clear_2(id, sizeof(id), src_id, sizeof(src_id));
    return ret;
}

int wally_psbt_combine(struct wally_psbt *psbt, const struct wally_psbt *src)
{
    return wally_psbt_combine_ex(psbt, 0, src);
}

int wally_psbt_clone_alloc(const struct wally_psbt *psbt, uint32_t flags,
                           struct wally_psbt **output)
{
    size_t is_pset;
    int ret;

    OUTPUT_CHECK;
    if (!psbt_is_valid(psbt) || flags || !output)
        return WALLY_EINVAL;

    ret = wally_psbt_is_elements(psbt, &is_pset);
    if (ret == WALLY_OK)
        ret = psbt_init_alloc(psbt->version,
                              psbt->inputs_allocation_len,
                              psbt->outputs_allocation_len,
                              psbt->unknowns.items_allocation_len,
                              is_pset ? WALLY_PSBT_INIT_PSET : 0,
                              psbt->inputs_allocation_len,
                              psbt->outputs_allocation_len,
                              output);
    if (ret == WALLY_OK && psbt->tx)
        ret = tx_clone_alloc(psbt->tx, &(*output)->tx);
    if (ret == WALLY_OK) {
        (*output)->tx_version = psbt->tx_version;
        psbt_claim_allocated_inputs(*output, psbt->num_inputs, psbt->num_outputs);
        (*output)->tx_modifiable_flags = 0;
#ifdef BUILD_ELEMENTS
        (*output)->pset_modifiable_flags = 0;
#endif
        ret = psbt_combine(*output, psbt, !!is_pset, true);
    }
    if (ret != WALLY_OK) {
        wally_psbt_free(*output);
        *output = NULL;
    }
    return ret;
}

/* Find a key derived from hdkey to sign an input with, if one exists */
static int psbt_get_input_bip32_key_from(const struct wally_psbt *psbt,
                                         size_t index, size_t subindex,
                                         const struct ext_key *hdkey,
                                         struct ext_key *output, bool *found)
{
    const struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    size_t written = 0, sig_idx = 0;
    int ret;

    *found = false;
    wally_clear(output, sizeof(*output));
    if (!inp || !hdkey)
        return WALLY_EINVAL;

    /* Find any matching key in the inputs keypaths */
    ret = wally_map_keypath_get_bip32_key_from(&inp->keypaths, subindex,
                                               hdkey, output, &written);
    if (ret == WALLY_OK && written) {
        /* Found: Make sure we don't have a signature already */
        ret = wally_map_find_bip32_public_key_from(&inp->signatures, 0,
                                                   output, &sig_idx);
        *found = ret == WALLY_OK && !sig_idx;
    } else if (ret == WALLY_OK &&
               !wally_map_get_integer(&inp->psbt_fields, PSBT_IN_TAP_KEY_SIG)) {
        /* We don't have a taproot signature, so try matching the taproot key */
        ret = wally_map_keypath_get_bip32_key_from(&inp->taproot_leaf_paths,
                                                   subindex, hdkey, output, &written);
        *found = ret == WALLY_OK && written;
    }
    if (!*found)
        wally_clear(output, sizeof(*output));
    return ret;
}

int wally_psbt_get_input_bip32_key_from_alloc(const struct wally_psbt *psbt,
                                              size_t index, size_t subindex,
                                              uint32_t flags,
                                              const struct ext_key *hdkey,
                                              struct ext_key **output)
{
    struct ext_key key;
    int ret;
    bool found;

    if (output)
        *output = NULL;
    if (!psbt_get_input(psbt, index) || flags || !hdkey || !output)
        return WALLY_EINVAL;

    ret = psbt_get_input_bip32_key_from(psbt, index, subindex, hdkey, &key, &found);
    if (ret == WALLY_OK && found) {
        if (!(*output = wally_calloc(sizeof(**output))))
            ret = WALLY_ENOMEM;
        else
            memcpy(*output, &key, sizeof(key));
    }
    wally_clear(&key, sizeof(key));
    return ret;
}

static int is_matching_redeem(const unsigned char *scriptpk, size_t scriptpk_len,
                              const unsigned char *redeem, size_t redeem_len)
{
    unsigned char p2sh[WALLY_SCRIPTPUBKEY_P2SH_LEN];
    size_t p2sh_len;
    int ret = wally_scriptpubkey_p2sh_from_bytes(redeem, redeem_len,
                                                 WALLY_SCRIPT_HASH160,
                                                 p2sh, sizeof(p2sh), &p2sh_len);
    if (ret == WALLY_OK &&
        (p2sh_len != scriptpk_len || memcmp(p2sh, scriptpk, p2sh_len)))
        ret = WALLY_EINVAL; /* Redeem script doesn't match */
    return ret;
}

/* Get the scriptpubkey or redeem script from an input */
static int get_signing_script(const struct wally_psbt *psbt, size_t index,
                              const unsigned char **script, size_t *script_len)
{
    const struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    const struct wally_tx_output *utxo = utxo_from_input(psbt, inp, false);
    const struct wally_map_item *item;
    int ret;

    *script = NULL;
    *script_len = 0;
    if (!utxo)
        return WALLY_EINVAL;

    item = wally_map_get_integer(&inp->psbt_fields, PSBT_IN_REDEEM_SCRIPT);
    if (item) {
        if ((ret = is_matching_redeem(utxo->script, utxo->script_len,
                                      item->value, item->value_len)) != WALLY_OK)
            return ret;
        *script = item->value;
        *script_len = item->value_len;
    } else {
        *script = utxo->script;
        *script_len = utxo->script_len;
    }
    if (BYTES_INVALID(*script, *script_len)) {
        *script = NULL;
        *script_len = 0;
        return WALLY_EINVAL;
    }
    return WALLY_OK;
}

int wally_psbt_get_input_signing_script_len(const struct wally_psbt *psbt,
                                        size_t index, size_t *written)
{
    const unsigned char *p;
    if (written)
        *written = 0;
    return written ? get_signing_script(psbt, index, &p, written) : WALLY_EINVAL;
}

int wally_psbt_get_input_signing_script(const struct wally_psbt *psbt,
                                        size_t index,
                                        unsigned char *bytes_out, size_t len,
                                        size_t *written)
{
    const unsigned char *p;
    int ret;
    if (written)
        *written = 0;
    if (!bytes_out || !len || !written)
        return WALLY_EINVAL;
    ret = get_signing_script(psbt, index, &p, written);
    if (ret == WALLY_OK && *written && *written <= len)
        memcpy(bytes_out, p, *written);
    return ret;
}

static int get_scriptcode(const struct wally_psbt *psbt, size_t index,
                          unsigned char *buff, size_t buff_len,
                          const unsigned char *scriptcode, size_t scriptcode_len,
                          const unsigned char **script, size_t *script_len)
{
    const struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    uint32_t sighash_type;
    int ret;

    if (script)
        *script = NULL;
    if (script_len)
        *script_len = 0;
    if (!inp || !buff || buff_len != WALLY_SCRIPTPUBKEY_P2PKH_LEN ||
        !scriptcode || !scriptcode_len || !script || !script_len)
        return WALLY_EINVAL;

    if (inp->utxo) {
        if (!psbt_validate_utxo(psbt, inp, inp->utxo))
            return WALLY_EINVAL; /* Prevout doesn't match input */

        if (inp->witness_utxo) {
            /* Have witness + non-witness utxos: verify they are consistent */
            const struct wally_tx_output *utxo;
            utxo = utxo_from_input(psbt, inp, /*non_witness_only=*/ true);
            if (!utxo ||
                utxo->script_len != inp->witness_utxo->script_len ||
                memcmp(utxo->script, inp->witness_utxo->script, utxo->script_len))
                return WALLY_EINVAL; /* Inconsistent utxos */
#ifdef BUILD_ELEMENTS
            size_t is_pset;
            if (wally_psbt_is_elements(psbt, &is_pset) != WALLY_OK)
                return WALLY_EINVAL; /* Invalid PSET */
            if (is_pset) {
                if (utxo->asset_len != inp->witness_utxo->asset_len ||
                    memcmp(utxo->asset, inp->witness_utxo->asset, utxo->asset_len) ||
                    utxo->value_len != inp->witness_utxo->value_len ||
                    memcmp(utxo->value, inp->witness_utxo->value, utxo->value_len))
                    return WALLY_EINVAL; /* Inconsistent utxos */
            } else /* Fall through */
#endif
            if (utxo->satoshi != inp->witness_utxo->satoshi)
                return WALLY_EINVAL; /* Inconsistent utxos */
        }
    }

    if (!psbt_get_input_signature_type(psbt, index, &sighash_type))
        return WALLY_EINVAL;

    if (sighash_type == WALLY_SIGTYPE_SW_V0 ||
        sighash_type == WALLY_SIGTYPE_SW_V1) {
        /* Segwit input */
        size_t script_type, written;

        ret = wally_scriptpubkey_get_type(scriptcode, scriptcode_len, &script_type);

        if (ret == WALLY_OK && script_type == WALLY_SCRIPT_TYPE_P2WPKH) {
            /* P2WPKH */
            ret = wally_scriptpubkey_p2pkh_from_bytes(&scriptcode[2],
                                                      HASH160_LEN, 0,
                                                      buff, buff_len,
                                                      &written);
            if (ret != WALLY_OK || written > buff_len)
                return WALLY_EINVAL;
            *script = buff; /* Return the scriptpubkey */
            *script_len = written;
            return WALLY_OK;
        }

        if (ret == WALLY_OK && script_type == WALLY_SCRIPT_TYPE_P2WSH) {
            /* P2WSH */
            unsigned char p2wsh[WALLY_SCRIPTPUBKEY_P2WSH_LEN];
            const struct wally_map_item *wit_script;

            if (!(wit_script = wally_map_get_integer(&inp->psbt_fields,
                                                     PSBT_IN_WITNESS_SCRIPT)))
                return WALLY_EINVAL;
            ret = wally_witness_program_from_bytes(wit_script->value,
                                                   wit_script->value_len,
                                                   WALLY_SCRIPT_SHA256,
                                                   p2wsh, sizeof(p2wsh),
                                                   &written);
            if (ret != WALLY_OK)
                return ret;
            if (written != sizeof(p2wsh) ||
                written != scriptcode_len || memcmp(p2wsh, scriptcode, written))
                return WALLY_EINVAL;
            *script = wit_script->value; /* Return the witness script */
            *script_len = wit_script->value_len;
            return WALLY_OK;
        }

        if (ret == WALLY_OK && script_type == WALLY_SCRIPT_TYPE_P2TR) {
            /* P2TR */
            *script = scriptcode; /* Return the scriptpubkey */
            *script_len = scriptcode_len;
            return WALLY_OK;
        }
        return WALLY_EINVAL; /* Unknown scriptPubKey type/not enough info */
    } else {
        /* Non-segwit input */
        *script = scriptcode;
        *script_len = scriptcode_len;
        return WALLY_OK;
    }
}

int wally_psbt_get_input_scriptcode_len(const struct wally_psbt *psbt, size_t index,
                                        const unsigned char *script, size_t script_len,
                                        size_t *written)
{
    unsigned char p2pkh[WALLY_SCRIPTPUBKEY_P2PKH_LEN];
    const unsigned char *p;

    if (written)
        *written = 0;
    return get_scriptcode(psbt, index, p2pkh, sizeof(p2pkh),
                          script, script_len, &p, written);
}

int wally_psbt_get_input_scriptcode(const struct wally_psbt *psbt, size_t index,
                                    const unsigned char *script, size_t script_len,
                                    unsigned char *bytes_out, size_t len,
                                    size_t *written)
{
    unsigned char p2pkh[WALLY_SCRIPTPUBKEY_P2PKH_LEN];
    const unsigned char *p;
    int ret;
    if (written)
        *written = 0;
    if (!bytes_out || !len || !written)
        return WALLY_EINVAL;
    ret = get_scriptcode(psbt, index, p2pkh, sizeof(p2pkh),
                         script, script_len, &p, written);
    if (ret == WALLY_OK && *written && *written <= len)
        memcpy(bytes_out, p, *written);
    return ret;
}

static void append_signing_data(struct wally_map *m, size_t index,
                                unsigned char* bytes, size_t len)
{
    if (bytes && len) {
        m->items[m->num_items].key = NULL;
        m->items[m->num_items].key_len = index;
        m->items[m->num_items].value = bytes;
        m->items[m->num_items].value_len = len;
        ++m->num_items;
    }
}

/* Get input scripts, assets (if applicable) and values for tx signing.
 * Creates non-owning maps, avoiding allocations/copying.
 */
static int get_signing_data(const struct wally_psbt *psbt,
                            struct wally_map *scripts,
                            struct wally_map *assets,
                            struct wally_map *values)
{
    int ret;

    memset(scripts, 0, sizeof(*scripts));
    memset(values, 0, sizeof(*values));
    if (assets)
        memset(assets, 0, sizeof(*assets));

    ret = wally_map_init(psbt->num_inputs, NULL, scripts);
    if (ret == WALLY_OK)
        ret = wally_map_init(psbt->num_inputs, NULL, values);
    if (ret == WALLY_OK && assets)
        ret = wally_map_init(psbt->num_inputs, NULL, assets);

    /* We add all the data we have and let the signing code
     * validate that it is sufficient, since the required data
     * depends on things like the sighash type being signed with.
     */
    for (size_t i = 0; i < psbt->num_inputs && ret == WALLY_OK; ++i) {
        const struct wally_psbt_input *p = psbt->inputs + i;
        const struct wally_tx_output *utxo = utxo_from_input(psbt, p, false);
        if (utxo) {
            /* Add items to maps without allocating/copying */
            append_signing_data(scripts, i, utxo->script, utxo->script_len);
#ifdef BUILD_ELEMENTS
            if (assets) {
                append_signing_data(assets, i, utxo->asset, utxo->asset_len);
                append_signing_data(values, i, utxo->value, utxo->value_len);
            } else
#endif
            {
                append_signing_data(values, i, (unsigned char*)&utxo->satoshi,
                                    sizeof(utxo->satoshi));
            }
        }
    }
    return ret;
}

int wally_psbt_get_input_signature_hash(struct wally_psbt *psbt, size_t index,
                                        const struct wally_tx *tx,
                                        const unsigned char *script, size_t script_len,
                                        uint32_t flags,
                                        unsigned char *bytes_out, size_t len)
{
    struct wally_map scripts, assets, values, *assets_p;
    size_t is_pset;
    uint32_t sighash, sighash_type;
    const struct wally_psbt_input *inp = psbt_get_input_signature_type(psbt, index, &sighash_type);
    const bool is_taproot = sighash_type == WALLY_SIGTYPE_SW_V1;
    int ret;

    if (!tx || !inp || flags)
        return WALLY_EINVAL;

    if ((ret = wally_psbt_is_elements(psbt, &is_pset)) != WALLY_OK)
        return ret;
#ifndef BUILD_ELEMENTS
    if (is_pset)
        return WALLY_EINVAL; /* Unsupported */
#endif
    assets_p = is_pset ? &assets : NULL;

    sighash = inp->sighash;
    if (!sighash)
        sighash = is_taproot ? WALLY_SIGHASH_DEFAULT : WALLY_SIGHASH_ALL;
    else if (sighash & 0xffffff00)
        return WALLY_EINVAL;

    if (sighash_type == WALLY_SIGTYPE_PRE_SW &&
        ((sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_SINGLE) &&
        index >= psbt->num_outputs)
        return WALLY_EINVAL; /* Disallow legacy SIGHASH_SINGLE bug */

    if (is_taproot) {
        /* Key-path spend: no leaf script. Script-path sighashes are
         * computed internally during signing (psbt_sign_script_path) */
        script = NULL;
        script_len = 0;
    }

    ret = get_signing_data(psbt, &scripts, assets_p, &values);
    if (ret == WALLY_OK)
        ret = wally_tx_get_input_signature_hash(tx, index,
                &scripts, assets_p, &values,
                script, script_len,
                0, WALLY_NO_CODESEPARATOR, NULL, 0,
#ifdef BUILD_ELEMENTS
                psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash),
#else
                NULL, 0,
#endif
                sighash, sighash_type,
                psbt->signing_cache, bytes_out, len);

    wally_free(scripts.items); /* No need to clear the value pointers */
    wally_free(values.items);
    if (assets_p)
        wally_free(assets_p->items);
    return ret;
}

/* Find the leaf script in taproot_leaf_scripts whose tapleaf hash matches
 * leaf_hash. *found is NULL if there is no match */
static int find_tap_leaf_script_by_hash(
    const struct wally_psbt_input *inp,
    const unsigned char *leaf_hash,
    bool is_elements,
    const struct wally_map_item **found)
{
    unsigned char computed[SHA256_LEN];
    size_t j;
    int ret;

    *found = NULL;
    for (j = 0; j < inp->taproot_leaf_scripts.num_items; j++) {
        const struct wally_map_item *ls = &inp->taproot_leaf_scripts.items[j];
        const unsigned char lv = ls->key[0] & 0xfeu; /* BIP-341: leaf_version = ctrl_block[0] & 0xfe */
        ret = bip341_tapleaf_hash(lv, ls->value, ls->value_len, is_elements,
                                  computed, sizeof(computed));
        if (ret != WALLY_OK)
            return ret; /* Hashing failed */
        if (!memcmp(computed, leaf_hash, SHA256_LEN)) {
            *found = ls;
            break;
        }
    }
    return WALLY_OK;
}

/* Compute a BIP-342 script-path sighash (bypasses the key-path forced NULL).
 * The scripts/values signing maps are loop-invariant across an input's leaves
 * and so are supplied by the caller. */
static int psbt_script_path_sighash(struct wally_psbt *psbt, size_t index,
                                     const struct wally_tx *tx,
                                     const struct wally_map *scripts,
                                     const struct wally_map *assets,
                                     const struct wally_map *values,
                                     const unsigned char *leaf_script, size_t leaf_script_len,
                                     uint32_t sighash,
                                     unsigned char *bytes_out, size_t len)
{
    return wally_tx_get_input_signature_hash(tx, index,
            scripts, assets, values,
            leaf_script, leaf_script_len,
            0, WALLY_NO_CODESEPARATOR, NULL, 0,
#ifdef BUILD_ELEMENTS
            psbt->genesis_blockhash, sizeof(psbt->genesis_blockhash),
#else
            NULL, 0,
#endif
            sighash, WALLY_SIGTYPE_SW_V1,
            psbt->signing_cache, bytes_out, len);
}

/* Sign a taproot script-path input for all matching leaves */
static int psbt_sign_script_path(struct wally_psbt *psbt, size_t index,
                                  const struct wally_tx *tx,
                                  struct wally_psbt_input *inp,
                                  const struct wally_map_item *lh_item,
                                  const struct ext_key *derived)
{
    unsigned char sig[EC_SIGNATURE_LEN + 1];
    unsigned char sig_key[EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN]; /* xonly || leaf_hash */
    unsigned char txhash[WALLY_TXHASH_LEN];
    struct wally_map scripts, assets, values, *assets_p;
    size_t sig_len = EC_SIGNATURE_LEN;
    size_t i, num_leaf_hashes, is_pset = 0;
    uint32_t sighash;
    bool is_elements;
    int ret = WALLY_OK;

    wally_psbt_is_elements(psbt, &is_pset);
    is_elements = is_pset != 0;
    assets_p = is_elements ? &assets : NULL;
    num_leaf_hashes = lh_item->value_len / SHA256_LEN;
    sighash = inp->sighash;
    if (!sighash)
        sighash = WALLY_SIGHASH_DEFAULT;
    else if (sighash & 0xffffff00u)
        return WALLY_EINVAL;

    /* The signing data (prevout scripts/values) is identical for every leaf
     * of this input, so fetch it once rather than per matching leaf. */
    ret = get_signing_data(psbt, &scripts, assets_p, &values);
    if (ret != WALLY_OK)
        goto done;

    /* Key for sig_key: xonly pubkey (32 bytes, from leaf_hashes map key) */
    memcpy(sig_key, lh_item->key, EC_XONLY_PUBLIC_KEY_LEN);

    for (i = 0; i < num_leaf_hashes; i++) {
        const unsigned char *leaf_hash = lh_item->value + i * SHA256_LEN;
        const struct wally_map_item *ls;

        ret = find_tap_leaf_script_by_hash(inp, leaf_hash, is_elements, &ls);
        if (ret != WALLY_OK)
            goto done;
        if (!ls)
            continue; /* No leaf script for this hash - skip */
        if ((ls->key[0] & 0xfe) != TAPSCRIPT_LEAF_VERSION(is_elements))
            continue; /* Not a tapscript leaf: we can't sign for it */
        if (!ls->value_len)
            continue; /* Empty script: has no keys to sign for */

        /* Compute script-path sighash directly (bypass the key-path NULL forced in public API) */
        ret = psbt_script_path_sighash(psbt, index, tx,
                                       &scripts, assets_p, &values,
                                       ls->value, ls->value_len, sighash,
                                       txhash, sizeof(txhash));
        if (ret != WALLY_OK)
            goto done;

        /* Sign with UNTWEAKED private key */
        ret = wally_ec_sig_from_bytes(derived->priv_key + 1, EC_PRIVATE_KEY_LEN,
                                      txhash, sizeof(txhash),
                                      EC_FLAG_SCHNORR,
                                      sig, sig_len);
        if (ret != WALLY_OK)
            goto done;

        if (sighash != WALLY_SIGHASH_DEFAULT)
            sig[sig_len++] = sighash & 0xff;

        /* Store: key = xonly_pubkey || leaf_hash */
        memcpy(sig_key + EC_XONLY_PUBLIC_KEY_LEN, leaf_hash, SHA256_LEN);
        ret = map_add(&inp->taproot_leaf_signatures,
                      sig_key, sizeof(sig_key), sig, sig_len, false, true);
        if (ret != WALLY_OK)
            goto done;
        psbt_signature_added(psbt, sighash);

        sig_len = EC_SIGNATURE_LEN; /* Reset for next leaf */
    }

done:
    wally_free(scripts.items);
    wally_free(values.items);
    if (assets_p)
        wally_free(assets_p->items);
    wally_clear_2(sig, sizeof(sig), txhash, sizeof(txhash));
    return ret;
}

/* BIP-341: the internal key is the only key whose signature spends an output
 * by the key path. Tweaking any other key by the merkle root produces a
 * signature for a key that does not spend this input.
 *
 * The internal key is the key that the input's merkle root tweaks to the
 * output key being spent, so that is what we check. The PSBT fields alone
 * cannot be relied on: TAP_INTERNAL_KEY or TAP_MERKLE_ROOT can be missing
 * or wrong, and while BIP-371 lists the internal key with no leaf hashes,
 * it may also appear in leaves, and the participants of a musig() internal
 * key are listed with no leaf hashes too. */
static int psbt_is_taproot_internal_key(const struct wally_psbt *psbt,
                                        size_t index,
                                        const struct ext_key *hdkey,
                                        uint32_t flags, bool *is_internal)
{
    const struct wally_psbt_input *inp = psbt_get_input(psbt, index);
    const struct wally_map_item *p;
    unsigned char output_key[EC_PUBLIC_KEY_LEN];
    const unsigned char *script;
    size_t script_len;
    int ret;

    *is_internal = false;
    ret = inp ? get_signing_script(psbt, index, &script, &script_len) : WALLY_EINVAL;
    if (ret == WALLY_OK && (!script || !scriptpubkey_is_p2tr(script, script_len)))
        ret = WALLY_EINVAL;
    if (ret == WALLY_OK) {
        p = wally_map_get_integer(&inp->psbt_fields, PSBT_IN_TAP_MERKLE_ROOT);
        ret = wally_ec_public_key_bip341_tweak(hdkey->pub_key, sizeof(hdkey->pub_key),
                                               p ? p->value : NULL,
                                               p ? p->value_len : 0,
                                               flags & EC_FLAG_ELEMENTS,
                                               output_key, sizeof(output_key));
    }
    if (ret == WALLY_OK) /* Compare to the x-only key in <OP_1> <32> <key> */
        *is_internal = !memcmp(output_key + 1, script + 2, EC_XONLY_PUBLIC_KEY_LEN);
    return ret;
}

/* Sign the script path of taproot input `index` for every leaf that a key
 * of `hdkey` is in. If `hdkey` also holds the internal key and the input
 * has no key-path signature yet, the internal key is returned in `internal`
 * for the caller to sign the key path with.
 *
 * A signer can hold several of an input's keys, e.g. the internal key and a
 * recovery leaf key derived from the same master, listed in any order. So
 * taproot_leaf_paths is read directly rather than going through
 * psbt_get_input_bip32_key_from, which returns only the first matching key
 * and stops consulting that map once the input holds a key-path signature. */
static int psbt_sign_taproot_leaves(struct wally_psbt *psbt, size_t index,
                                    const struct wally_tx *tx,
                                    struct wally_psbt_input *inp,
                                    const struct ext_key *hdkey,
                                    uint32_t flags,
                                    struct ext_key *internal, bool *found)
{
    /* Once the input is key-path signed, only its leaves are left to sign */
    const bool need_internal = !wally_map_get_integer(&inp->psbt_fields,
                                                      PSBT_IN_TAP_KEY_SIG);
    size_t subindex = 0;
    int ret = WALLY_OK;

    *found = false;
    wally_clear(internal, sizeof(*internal));

    while (ret == WALLY_OK) {
        const struct wally_map_item *lh = NULL;
        struct ext_key derived;
        size_t found_index = 0, pubkey_idx = 0;

        ret = wally_map_keypath_get_bip32_key_from(&inp->taproot_leaf_paths,
                                                   subindex, hdkey,
                                                   &derived, &found_index);
        if (ret != WALLY_OK || !found_index)
            break;
        subindex = found_index; /* Resume past the entry just matched */

        /* Search from zero: the leaf hash and leaf path maps are filled
         * together but nothing enforces that their positions line up. */
        ret = wally_map_find_bip32_public_key_from(&inp->taproot_leaf_hashes, 0,
                                                   &derived, &pubkey_idx);
        if (ret == WALLY_OK && pubkey_idx)
            lh = &inp->taproot_leaf_hashes.items[pubkey_idx - 1];

        /* A key listed with no leaf hashes has no leaf to sign, and without
         * the leaf scripts we cannot script-path sign. */
        if (ret == WALLY_OK && lh && lh->value_len &&
            inp->taproot_leaf_scripts.num_items)
            ret = psbt_sign_script_path(psbt, index, tx, inp, lh, &derived);

        if (ret == WALLY_OK && need_internal && !*found) {
            ret = psbt_is_taproot_internal_key(psbt, index, &derived,
                                               flags, found);
            if (ret == WALLY_OK && *found)
                wally_memcpy(internal, &derived, sizeof(derived));
        }
        wally_clear(&derived, sizeof(derived));
    }

    if (ret != WALLY_OK) {
        wally_clear(internal, sizeof(*internal));
        *found = false;
    }
    return ret;
}

int wally_psbt_sign_input_bip32(struct wally_psbt *psbt,
                                size_t index, size_t subindex,
                                const unsigned char *txhash, size_t txhash_len,
                                const struct ext_key *hdkey,
                                uint32_t flags)
{
    unsigned char sig[EC_SIGNATURE_LEN + 1], der[EC_SIGNATURE_DER_MAX_LEN + 1];
    unsigned char signing_key[EC_PRIVATE_KEY_LEN];
    size_t sig_len = EC_SIGNATURE_LEN, der_len, pubkey_idx;
    uint32_t sighash, sighash_type;
    struct wally_psbt_input *inp = psbt_get_input_signature_type(psbt, index, &sighash_type);
    const bool is_taproot = sighash_type == WALLY_SIGTYPE_SW_V1;
    int ret;

    if (!inp || !hdkey || hdkey->priv_key[0] != BIP32_FLAG_KEY_PRIVATE ||
        (flags & ~(EC_FLAG_GRIND_R|EC_FLAG_ELEMENTS)))
        return WALLY_EINVAL;

    /* Find the public key this signature is for */
    if (is_taproot)
        ret = wally_map_find_bip32_public_key_from(&inp->taproot_leaf_hashes,
                                                   subindex, hdkey,
                                                   &pubkey_idx);
    else
        ret = wally_map_find_bip32_public_key_from(&inp->keypaths,
                                                   subindex, hdkey,
                                                   &pubkey_idx);
    if (ret != WALLY_OK || !pubkey_idx)
        return WALLY_EINVAL; /* Signing pubkey key not found */

    if (!is_taproot) {
        /* ECDSA: Use untweaked private key. Only grinding flag is relevant */
        wally_memcpy(signing_key, hdkey->priv_key + 1, EC_PRIVATE_KEY_LEN);
        flags = EC_FLAG_ECDSA | (flags & EC_FLAG_GRIND_R);
    } else {
        /* Schnorr BIP340: Tweak the private key */
        const struct wally_map_item *p;
        const unsigned char *merkle_root;
        size_t merkle_root_len;
        bool is_internal;

        ret = psbt_is_taproot_internal_key(psbt, index, hdkey, flags, &is_internal);
        if (ret == WALLY_OK && !is_internal)
            ret = WALLY_EINVAL; /* Not the internal key: cannot sign key-path */
        if (ret != WALLY_OK)
            return ret;

        p = wally_map_get_integer(&inp->psbt_fields, PSBT_IN_TAP_MERKLE_ROOT);
        merkle_root = p ? p->value : NULL;
        merkle_root_len = p ? p->value_len : 0;

        ret = wally_ec_private_key_bip341_tweak(hdkey->priv_key + 1, EC_PRIVATE_KEY_LEN,
                                                merkle_root, merkle_root_len,
                                                flags & EC_FLAG_ELEMENTS,
                                                signing_key, sizeof(signing_key));
        if (ret != WALLY_OK)
            goto done;
        /* Only Elements flag is relevant */
        flags = EC_FLAG_SCHNORR | (flags & EC_FLAG_ELEMENTS);
    }

    sighash = inp->sighash;
    if (!sighash)
        sighash = is_taproot ? WALLY_SIGHASH_DEFAULT : WALLY_SIGHASH_ALL;
    else if (sighash & 0xffffff00) {
        ret = WALLY_EINVAL;
        goto done;
    }

    /* Compute the sig */
    ret = wally_ec_sig_from_bytes(signing_key, EC_PRIVATE_KEY_LEN,
                                  txhash, txhash_len, flags, sig, sig_len);
    if (ret == WALLY_OK) {
        if (flags & EC_FLAG_SCHNORR) {
            /* Add sighash byte (if needed) and store */
            if (sighash != WALLY_SIGHASH_DEFAULT)
                sig[sig_len++] = sighash & 0xff;
            ret = wally_psbt_input_set_taproot_signature(inp, sig, sig_len);
        } else {
            /* Convert to DER, add sighash byte and store */
            ret = wally_ec_sig_to_der(sig, sig_len, der, sizeof(der), &der_len);
            if (ret == WALLY_OK) {
                const struct wally_map_item *pk;
                der[der_len++] = sighash & 0xff;
                pk = &inp->keypaths.items[pubkey_idx - 1];
                ret = wally_psbt_input_add_signature(inp, pk->key, pk->key_len,
                                                     der, der_len);
            }
        }
        if (ret == WALLY_OK)
            psbt_signature_added(psbt, sighash);
    }
done:
    wally_clear_3(signing_key, sizeof(signing_key), sig,
                  sizeof(sig), der, sizeof(der));
    return ret;
}

int wally_psbt_sign_bip32(struct wally_psbt *psbt,
                          const struct ext_key *hdkey, uint32_t flags)
{
    unsigned char p2pkh[WALLY_SCRIPTPUBKEY_P2PKH_LEN];
    size_t i;
    bool is_pset;
    int ret;
    struct wally_tx *tx;

    if (!hdkey || hdkey->priv_key[0] != BIP32_FLAG_KEY_PRIVATE ||
        (flags & ~EC_FLAG_GRIND_R))
        return WALLY_EINVAL;

    if ((ret = psbt_build_tx(psbt, &tx, &is_pset, false)) != WALLY_OK)
        return ret;

#ifdef BUILD_ELEMENTS
    if (is_pset) {
        flags |= EC_FLAG_ELEMENTS;
    }
#endif

    /* Go through each of the inputs */
    for (i = 0; ret == WALLY_OK && i < psbt->num_inputs; ++i) {
        unsigned char txhash[WALLY_TXHASH_LEN];
        const unsigned char *script, *scriptcode;
        size_t script_len, scriptcode_len, subindex = 0;
        struct ext_key derived;
        bool found;
        uint32_t sighash_type;
        struct wally_psbt_input *inp;

        inp = psbt_get_input_signature_type(psbt, i, &sighash_type);

        if (inp && sighash_type == WALLY_SIGTYPE_SW_V1) {
            /* Sign the script path with each of our keys that are in a
             * leaf. A key that is not the internal key is never key-path
             * signed, which would store an invalid TAP_KEY_SIG. */
            ret = psbt_sign_taproot_leaves(psbt, i, tx, inp, hdkey, flags,
                                           &derived, &found);
        } else {
            /* Get or derive a key for signing this input.
             * Note that we do not iterate subindex in this loop, so we will not
             * sign more than one signature that derives from the same parent key.
             */
            ret = psbt_get_input_bip32_key_from(psbt, i, subindex, hdkey,
                                                &derived, &found);
        }
        if (ret != WALLY_OK || !found)
            continue; /* Error, or no key to sign with */

        if (!inp) {
            wally_clear(&derived, sizeof(derived));
            ret = WALLY_EINVAL;
            break;
        }

        /* Get the scriptpubkey or redeemscript */
        if (ret == WALLY_OK)
            ret = get_signing_script(psbt, i, &script, &script_len);

        /* Get the actual script to sign with */
        if (ret == WALLY_OK)
            ret = get_scriptcode(psbt, i, p2pkh, sizeof(p2pkh),
                                 script, script_len,
                                 &scriptcode, &scriptcode_len);

        /* Get the hash to sign */
        if (ret == WALLY_OK)
            ret = wally_psbt_get_input_signature_hash(psbt, i, tx,
                                                      scriptcode, scriptcode_len,
                                                      0, txhash, sizeof(txhash));
        /* Sign the input */
        if (ret == WALLY_OK)
            ret = wally_psbt_sign_input_bip32(psbt, i, subindex,
                                              txhash, sizeof(txhash),
                                              &derived, flags);
        wally_clear(&derived, sizeof(derived));
    }

    wally_tx_free(tx);
    return ret;
}

int wally_psbt_sign(struct wally_psbt *psbt,
                    const unsigned char *priv_key, size_t priv_key_len, uint32_t flags)
{
    struct ext_key hdkey;
    const uint32_t ver = BIP32_VER_MAIN_PRIVATE;
    int ret;

    /* Build a partial/non-derivable key, and use the bip32 signing impl */
    ret = psbt ? bip32_key_from_private_key(ver, priv_key, priv_key_len,
                                            &hdkey) : WALLY_EINVAL;
    if (ret == WALLY_OK)
        ret = wally_psbt_sign_bip32(psbt, &hdkey, flags);
    wally_clear(&hdkey, sizeof(hdkey));
    return ret;
}

int wally_psbt_signing_cache_enable(struct wally_psbt *psbt, uint32_t flags)
{
    if (!psbt || flags)
        return WALLY_EINVAL;
    wally_psbt_signing_cache_disable(psbt);
    return wally_map_init_alloc(TXIO_CACHE_INITIAL_SIZE, NULL,
                                &psbt->signing_cache);
}

int wally_psbt_signing_cache_disable(struct wally_psbt *psbt)
{
    if (!psbt)
        return WALLY_EINVAL;
    wally_map_free(psbt->signing_cache);
    psbt->signing_cache = NULL;
    return WALLY_OK;
}

static const struct wally_map_item *get_sig(const struct wally_psbt_input *input,
                                            size_t i, size_t n)
{
    return input->signatures.num_items != n ? NULL : &input->signatures.items[i];
}

static bool finalize_p2pkh(struct wally_psbt_input *input)
{
    unsigned char script[WALLY_SCRIPTSIG_P2PKH_MAX_LEN];
    size_t script_len;
    const struct wally_map_item *sig = get_sig(input, 0, 1);

    if (!sig ||
        wally_scriptsig_p2pkh_from_der(sig->key, sig->key_len,
                                       sig->value, sig->value_len,
                                       script, sizeof(script),
                                       &script_len) != WALLY_OK)
        return false;
    if (script_len > sizeof(script))
        return false; /* Shouldn't happen! */
    return wally_psbt_input_set_final_scriptsig(input, script, script_len) == WALLY_OK;
}

static bool finalize_p2sh_wrapped(struct wally_psbt_input *input)
{
    /* P2SH wrapped witness: add scriptSig pushing the redeemScript */
    const struct wally_map_item *redeem_script;
    redeem_script = wally_map_get_integer(&input->psbt_fields, PSBT_IN_REDEEM_SCRIPT);
    if (redeem_script) {
        unsigned char script[WALLY_SCRIPTSIG_MAX_LEN + 1];
        size_t script_len;
        if (wally_script_push_from_bytes(redeem_script->value,
                                         redeem_script->value_len, 0,
                                         script, sizeof(script),
                                         &script_len) == WALLY_OK &&
            script_len <= sizeof(script) &&
            wally_psbt_input_set_final_scriptsig(input,
                                                 script, script_len) == WALLY_OK)
            return true;
    }
    /* Failed: clear caller-created witness stack before returning */
    wally_tx_witness_stack_free(input->final_witness);
    input->final_witness = NULL;
    return false;
}

static bool finalize_p2wpkh(struct wally_psbt_input *input)
{
    const struct wally_map_item *sig = get_sig(input, 0, 1);

    if (!sig ||
        wally_witness_p2wpkh_from_der(sig->key, sig->key_len,
                                      sig->value, sig->value_len,
                                      &input->final_witness) != WALLY_OK)
        return false;

    if (!wally_map_get_integer(&input->psbt_fields, PSBT_IN_REDEEM_SCRIPT))
        return true;
    return finalize_p2sh_wrapped(input);
}

static bool is_input_csv_expired(const struct wally_psbt *psbt,
                                 const struct wally_psbt_input *input,
                                 size_t index, uint32_t blocks);
static const struct wally_map_item *find_preimage(
    const struct wally_psbt_input *input,
    unsigned char type,
    const unsigned char *hash, size_t hash_len);

struct psbt_sat_ctx {
    const struct wally_psbt       *psbt;
    const struct wally_psbt_input *input;
    size_t                         index;
    const unsigned char           *leaf_hash; /* 32-byte hash of the current
                                               * taproot leaf, or NULL */
};

static bool p2wsh_lookup_sig(const ms_satisfier *stfr,
                             const unsigned char *pk, size_t pk_len,
                             unsigned char *sig_out, size_t *sig_len_out)
{
    const struct psbt_sat_ctx *ctx = stfr->user_data;
    size_t idx;
    if (wally_map_find(&ctx->input->signatures, pk, pk_len, &idx) != WALLY_OK || !idx)
        return false;
    const struct wally_map_item *item = &ctx->input->signatures.items[idx - 1];
    if (item->value_len > EC_SIGNATURE_DER_MAX_LEN + 1)
        return false; /* Too long for the satisfier's buffer */
    memcpy(sig_out, item->value, item->value_len);
    *sig_len_out = item->value_len;
    return true;
}

static bool psbt_lookup_preimage(const ms_satisfier *stfr,
                                 const unsigned char *hash, size_t hash_len,
                                 uint32_t hash_type,
                                 unsigned char preimage_out[32])
{
    static const unsigned char ms_to_psbt[] = {
        PSBT_IN_SHA256,    /* MS_HASH_SHA256    = 0 */
        PSBT_IN_HASH256,   /* MS_HASH_HASH256   = 1 */
        PSBT_IN_RIPEMD160, /* MS_HASH_RIPEMD160 = 2 */
        PSBT_IN_HASH160,   /* MS_HASH_HASH160   = 3 */
    };
    const struct psbt_sat_ctx *ctx = stfr->user_data;
    const struct wally_map_item *item;
    if (hash_type >= sizeof(ms_to_psbt) / sizeof(ms_to_psbt[0]))
        return false;
    item = find_preimage(ctx->input, ms_to_psbt[hash_type], hash, hash_len);
    if (!item || item->value_len != 32)
        return false; /* Miniscript hash fragments require a 32 byte preimage */
    memcpy(preimage_out, item->value, item->value_len);
    return true;
}

static bool psbt_check_older(const ms_satisfier *stfr, uint32_t lock)
{
    const struct psbt_sat_ctx *ctx = stfr->user_data;
    const struct wally_psbt *psbt = ctx->psbt;
    const uint32_t version = psbt->tx ? psbt->tx->version : psbt->tx_version;
    const uint32_t disable_flag = 1u << 31u, type_flag = 1u << 22u;
    const uint32_t mask = type_flag | 0xffffu; /* BIP-68 type flag and value */
    uint32_t seq;

    /* Mirror OP_CHECKSEQUENCEVERIFY (BIP-112), since finalizing a branch
     * whose lock it would reject produces a witness that consensus rejects:
     * CSV is only enforced for tx version >= 2, fails if the input's sequence
     * disables relative locks, and otherwise requires the lock and sequence
     * to both be height-based or both time-based, with the sequence's value
     * reaching the lock's. Bits outside the BIP-68 mask are ignored. */
    if (version < 2)
        return false;
    if (psbt->version == PSBT_0 && !psbt->tx)
        return false; /* A v0 psbt without a tx cannot be checked */
    seq = psbt->version == PSBT_0 ? psbt->tx->inputs[ctx->index].sequence
                                  : ctx->input->sequence;
    if (seq & disable_flag)
        return false;
    seq &= mask;
    lock &= mask;
    if ((seq & type_flag) != (lock & type_flag))
        return false;
    return lock <= seq;
}

static bool psbt_check_after(const ms_satisfier *stfr, uint32_t lock)
{
    const struct psbt_sat_ctx *ctx = stfr->user_data;
    const struct wally_psbt *psbt = ctx->psbt;
    size_t locktime = 0;
    uint32_t seq;

    if (psbt->version == PSBT_0 && !psbt->tx)
        return false; /* A v0 psbt without a tx cannot be checked */

    /* OP_CHECKLOCKTIMEVERIFY (BIP-65) is only enforced when the input's
     * sequence is not final. */
    seq = psbt->version == PSBT_0 ? psbt->tx->inputs[ctx->index].sequence
                                  : ctx->input->sequence;
    if (seq == 0xffffffffu)
        return false;

    /* Use the locktime the extracted transaction will have. For v2 this is
     * derived from the inputs' required locktimes (and the fallback), not the
     * fallback alone. */
    if (psbt->version == PSBT_0)
        locktime = psbt->tx->locktime;
    else if (wally_psbt_get_locktime(psbt, &locktime) != WALLY_OK)
        return false;

    /* Both must be block heights, or both unix times (BIP-65 threshold) */
    if ((locktime < 500000000u) != (lock < 500000000u))
        return false;
    return locktime >= lock;
}

static bool p2tr_lookup_sig(const ms_satisfier *stfr,
                             const unsigned char *pk, size_t pk_len,
                             unsigned char *sig_out, size_t *sig_len_out)
{
    const struct psbt_sat_ctx *ctx = stfr->user_data;
    unsigned char key[EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN];
    size_t idx;
    if (pk_len != EC_XONLY_PUBLIC_KEY_LEN)
        return false;
    memcpy(key, pk, EC_XONLY_PUBLIC_KEY_LEN);
    memcpy(key + EC_XONLY_PUBLIC_KEY_LEN, ctx->leaf_hash, SHA256_LEN);
    if (wally_map_find(&ctx->input->taproot_leaf_signatures, key, sizeof(key), &idx) != WALLY_OK || !idx)
        return false;
    {
        const struct wally_map_item *item = &ctx->input->taproot_leaf_signatures.items[idx - 1];
        if (item->value_len > EC_SIGNATURE_DER_MAX_LEN + 1)
            return false; /* Too long for the satisfier's buffer */
        memcpy(sig_out, item->value, item->value_len);
        *sig_len_out = item->value_len;
    }
    return true;
}

static bool finalize_p2wsh(const struct wally_psbt *psbt,
                           struct wally_psbt_input *input, size_t index,
                           int *ret_out)
{
    const struct wally_map_item *ws;
    struct wally_descriptor *descriptor;
    ms_satisfaction sat, dissat;
    struct wally_tx_witness_stack *witness = NULL;
    struct psbt_sat_ctx ctx = { psbt, input, index, NULL };
    ms_satisfier stfr = {
        p2wsh_lookup_sig,
        psbt_lookup_preimage,
        psbt_check_older,
        psbt_check_after,
        &ctx
    };
    bool ret = false;
    size_t i;

    ws = wally_map_get_integer(&input->psbt_fields, PSBT_IN_WITNESS_SCRIPT);
    if (!ws)
        return false;

    /* Keys for pk_h() are found from the input's keypaths */
    *ret_out = ms_descriptor_from_script(ws->value, ws->value_len,
                                         &input->keypaths, 0, &descriptor);
    if (*ret_out != WALLY_OK) {
        if (*ret_out == WALLY_EINVAL)
            *ret_out = WALLY_OK; /* Not miniscript: we can't finalize it */
        return false;
    }

    ms_satisfy_node(descriptor->top_node, &stfr, true, &sat, &dissat);
    wally_descriptor_free(descriptor);
    if (sat.witness_kind == MS_WITNESS_OOM)
        *ret_out = WALLY_ENOMEM;

    if (*ret_out != WALLY_OK || sat.witness_kind != MS_WITNESS_STACK)
        goto cleanup;

    *ret_out = wally_tx_witness_stack_init_alloc(sat.witness.num_items + 1, &witness);
    for (i = 0; *ret_out == WALLY_OK && i < sat.witness.num_items; i++)
        *ret_out = wally_tx_witness_stack_add(witness,
                                              sat.witness.items[i].witness,
                                              sat.witness.items[i].witness_len);
    if (*ret_out == WALLY_OK)
        *ret_out = wally_tx_witness_stack_add(witness, ws->value, ws->value_len);
    if (*ret_out != WALLY_OK)
        goto cleanup;

    wally_tx_witness_stack_free(input->final_witness);
    input->final_witness = witness;
    witness = NULL;
    ret = true;

    if (ret && wally_map_get_integer(&input->psbt_fields, PSBT_IN_REDEEM_SCRIPT))
        ret = finalize_p2sh_wrapped(input);

cleanup:
    ms_satisfaction_free(&sat);
    ms_satisfaction_free(&dissat);
    wally_tx_witness_stack_free(witness);
    return ret;
}

static bool finalize_multisig(struct wally_psbt_input *input,
                              const unsigned char *out_script, size_t out_script_len,
                              bool is_witness, bool is_p2sh)
{
    unsigned char sigs[EC_SIGNATURE_LEN * 15];
    uint32_t sighashes[15];
    const unsigned char *p = out_script, *end = p + out_script_len;
    size_t threshold, n_pubkeys, n_found = 0, i;
    bool ret = false;

    if (!script_is_op_n(out_script[0], false, &threshold) ||
        input->signatures.num_items < threshold ||
        !script_is_op_n(out_script[out_script_len - 2], false, &n_pubkeys) ||
        n_pubkeys > 15)
        goto fail; /* Failed to parse or invalid script */

    ++p; /* Skip the threshold */

    /* Collect signatures corresponding to pubkeys in the multisig script */
    for (i = 0; i < n_pubkeys && p < end; ++i) {
        size_t opcode_size, found_pubkey_len;
        const unsigned char *found_pubkey;
        const struct wally_map_item *found_sig;
        size_t sig_index;

        if (script_get_push_size_from_bytes(p, end - p,
                                            &found_pubkey_len) != WALLY_OK ||
            script_get_push_opcode_size_from_bytes(p, end - p,
                                                   &opcode_size) != WALLY_OK)
            goto fail; /* Script is malformed, bail */

        p += opcode_size;
        found_pubkey = p;
        p += found_pubkey_len; /* Move to next pubkey push */

        /* Find the associated signature for this pubkey */
        if (wally_map_find(&input->signatures,
                           found_pubkey, found_pubkey_len,
                           &sig_index) != WALLY_OK || !sig_index)
            continue; /* Not found: try the next pubkey in the script */

        found_sig = &input->signatures.items[sig_index - 1];

        /* Sighash is appended to the DER signature */
        sighashes[n_found] = found_sig->value[found_sig->value_len - 1];
        /* Convert the DER signature to compact form */
        if (wally_ec_sig_from_der(found_sig->value, found_sig->value_len - 1,
                                  sigs + n_found * EC_SIGNATURE_LEN,
                                  EC_SIGNATURE_LEN) != WALLY_OK)
            continue; /* Failed to parse, try next pubkey */

        if (++n_found == threshold)
            break; /* We have enough signatures, ignore any more */
    }

    if (n_found != threshold)
        goto fail; /* Failed to find enough signatures */

    if (is_witness) {
        if (wally_witness_multisig_from_bytes(out_script, out_script_len,
                                              sigs, n_found * EC_SIGNATURE_LEN,
                                              sighashes, n_found,
                                              0, &input->final_witness) != WALLY_OK)
            goto fail;

        if (is_p2sh && !finalize_p2sh_wrapped(input))
            goto fail;
    } else {
        /* OP_0 <sig>... <script>. This can be larger than
         * WALLY_SCRIPTSIG_MAX_LEN, which limits a single push */
        const size_t push_len = script_get_push_size(out_script_len);
        const size_t max_len = 1 + n_found * (EC_SIGNATURE_DER_MAX_LEN + 2) + push_len;
        unsigned char *script = wally_malloc(max_len);
        size_t script_len;
        bool ok;

        ok = script &&
             wally_scriptsig_multisig_from_bytes(out_script, out_script_len,
                                                 sigs, n_found * EC_SIGNATURE_LEN,
                                                 sighashes, n_found, 0,
                                                 script, max_len, &script_len) == WALLY_OK &&
             script_len <= max_len;
        if (ok && !is_p2sh)
            script_len -= push_len; /* Bare multisig: don't push the script */
        ok = ok && wally_psbt_input_set_final_scriptsig(input, script, script_len) == WALLY_OK;
        clear_and_free(script, max_len);
        if (!ok)
            goto fail;
    }
    ret = true;
fail:
    wally_clear_2(sigs, sizeof(sigs), sighashes, sizeof(sighashes));
    return ret;
}

/* Find a hash preimage in the input's preimage map.
 * The map key is [type_byte || hash_bytes]. */
static const struct wally_map_item *find_preimage(
    const struct wally_psbt_input *input,
    unsigned char type,
    const unsigned char *hash, size_t hash_len)
{
    unsigned char key[SHA256_LEN + 1];
    size_t idx;
    if (hash_len > SHA256_LEN)
        return NULL;
    key[0] = type;
    memcpy(key + 1, hash, hash_len);
    /* wally_map_find returns 0 in idx if not found, otherwise (index + 1) */
    if (wally_map_find(&input->preimages, key, hash_len + 1, &idx) != WALLY_OK || !idx)
        return NULL;
    return &input->preimages.items[idx - 1];
}

/* Select the taproot leaf that produces the smallest satisfiable witness.
 * On success, sets output pointers. Caller owns *best_witness_out and must free it. */
static int select_best_tapscript_leaf(
    const struct wally_psbt *psbt,
    const struct wally_psbt_input *input,
    size_t index,
    struct wally_tx_witness_stack **best_witness_out,
    const unsigned char **best_script_out, size_t *best_script_len_out,
    const unsigned char **best_ctrl_out,   size_t *best_ctrl_len_out)
{
    size_t i, best_weight = SIZE_MAX, is_pset = 0;
    ms_satisfaction best_sat;
    bool any_satisfiable = false;
    bool is_elements;

    wally_psbt_is_elements(psbt, &is_pset);
    is_elements = is_pset != 0;
    memset(&best_sat, 0, sizeof(best_sat));
    *best_witness_out = NULL;
    *best_script_out = NULL;
    *best_script_len_out = 0;
    *best_ctrl_out = NULL;
    *best_ctrl_len_out = 0;

    for (i = 0; i < input->taproot_leaf_scripts.num_items; i++) {
        const struct wally_map_item *ls = &input->taproot_leaf_scripts.items[i];
        const unsigned char *ctrl = ls->key;
        size_t ctrl_len = ls->key_len;
        const unsigned char *script = ls->value;
        size_t script_len = ls->value_len;
        unsigned char leaf_version = ctrl[0] & 0xfeu;
        unsigned char leaf_hash[SHA256_LEN];
        struct wally_descriptor *descriptor = NULL;
        ms_satisfaction sat, dissat;
        size_t j, w;

        int ret;

        if (leaf_version != TAPSCRIPT_LEAF_VERSION(is_elements))
            continue; /* Not a tapscript leaf: we can't satisfy it */

        ret = bip341_tapleaf_hash(leaf_version, script, script_len, is_elements,
                                  leaf_hash, sizeof(leaf_hash));
        /* Keys for pk_h() are found from the input's leaf keypaths */
        if (ret == WALLY_OK)
            ret = ms_descriptor_from_script(script, script_len,
                                            &input->taproot_leaf_paths,
                                            WALLY_MINISCRIPT_TAPSCRIPT, &descriptor);
        if (ret == WALLY_EINVAL)
            continue; /* Not miniscript: we can't satisfy it */
        if (ret != WALLY_OK) {
            ms_satisfaction_free(&best_sat);
            return ret; /* Hashing or allocation failed */
        }

        {
            struct psbt_sat_ctx ctx = { psbt, input, index, leaf_hash };
            ms_satisfier stfr = {
                p2tr_lookup_sig,
                psbt_lookup_preimage,
                psbt_check_older,
                psbt_check_after,
                &ctx
            };
            ms_satisfy_node(descriptor->top_node, &stfr, true, &sat, &dissat);
            if (sat.witness_kind == MS_WITNESS_OOM)
                ret = WALLY_ENOMEM;
        }
        wally_descriptor_free(descriptor);
        ms_satisfaction_free(&dissat);
        if (ret != WALLY_OK) {
            ms_satisfaction_free(&sat);
            ms_satisfaction_free(&best_sat);
            return ret; /* Hashing or allocation failed */
        }

        if (sat.witness_kind != MS_WITNESS_STACK) {
            ms_satisfaction_free(&sat);
            continue;
        }

        /* Compute witness weight from the satisfaction witness */
        w = varint_get_length(sat.witness.num_items + 2);
        for (j = 0; j < sat.witness.num_items; j++)
            w += varint_get_length(sat.witness.items[j].witness_len) +
                 sat.witness.items[j].witness_len;
        w += varint_get_length(script_len) + script_len;
        w += varint_get_length(ctrl_len) + ctrl_len;

        if (!any_satisfiable || w < best_weight) {
            ms_satisfaction_free(&best_sat);
            best_sat = sat;
            *best_script_out = script;
            *best_script_len_out = script_len;
            *best_ctrl_out = ctrl;
            *best_ctrl_len_out = ctrl_len;
            best_weight = w;
            any_satisfiable = true;
        } else {
            ms_satisfaction_free(&sat);
        }
    }

    if (!any_satisfiable)
        return WALLY_EINVAL;

    /* Build the final witness stack from the best satisfaction */
    {
        struct wally_tx_witness_stack *ws = NULL;
        if (wally_tx_witness_stack_init_alloc(best_sat.witness.num_items + 2, &ws) != WALLY_OK) {
            ms_satisfaction_free(&best_sat);
            return WALLY_ENOMEM;
        }
        for (i = 0; i < best_sat.witness.num_items; i++) {
            int ret = wally_tx_witness_stack_add(ws,
                    best_sat.witness.items[i].witness,
                    best_sat.witness.items[i].witness_len);
            if (ret != WALLY_OK) {
                wally_tx_witness_stack_free(ws);
                ms_satisfaction_free(&best_sat);
                return ret;
            }
        }
        ms_satisfaction_free(&best_sat);
        *best_witness_out = ws;
    }
    return WALLY_OK;
}

/* Finalize a P2TR input via script-path spend.
 * Returns true on success (sets input->final_witness). */
static bool finalize_p2tr_script_path(const struct wally_psbt *psbt,
                                       struct wally_psbt_input *input,
                                       size_t index, int *ret_out)
{
    struct wally_tx_witness_stack *witness = NULL;
    const unsigned char *script, *ctrl;
    size_t script_len, ctrl_len;
    int ret;

    /* Select the best (smallest weight) satisfiable leaf */
    ret = select_best_tapscript_leaf(psbt, input, index, &witness,
                                     &script, &script_len,
                                     &ctrl,   &ctrl_len);
    if (ret != WALLY_OK || !witness) {
        if (ret != WALLY_EINVAL)
            *ret_out = ret; /* Hashing/allocation failed, not just unsatisfiable */
        return false;
    }

    /* Append the leaf script as the second-to-last witness item */
    if ((*ret_out = wally_tx_witness_stack_add(witness, script, script_len)) != WALLY_OK)
        goto fail;

    /* Append the control block as the last witness item */
    if ((*ret_out = wally_tx_witness_stack_add(witness, ctrl, ctrl_len)) != WALLY_OK)
        goto fail;

    /* Install as final witness */
    wally_tx_witness_stack_free(input->final_witness);
    input->final_witness = witness;
    return true;

fail:
    wally_tx_witness_stack_free(witness);
    return false;
}

/* Finalize P2TR: try key-path first, then script-path */
static bool finalize_p2tr(const struct wally_psbt *psbt,
                           struct wally_psbt_input *input,
                           size_t index, int *ret_out)
{
    const struct wally_map_item *sig;

    /* BIP-174: Do not finalize if any signature doesn't match the sighash */
    if (!taproot_sigs_match_sighash(input))
        return false;

    /* Try key-path spend first (TAP_KEY_SIG present) */
    sig = wally_map_get_integer(&input->psbt_fields, PSBT_IN_TAP_KEY_SIG);
    if (sig && wally_witness_p2tr_from_sig(sig->value, sig->value_len,
                                           &input->final_witness) == WALLY_OK)
        return true;

    /* Fall back to script-path spend via miniscript leaf satisfaction */
    return finalize_p2tr_script_path(psbt, input, index, ret_out);
}

static bool is_input_csv_expired(const struct wally_psbt *psbt,
                                 const struct wally_psbt_input *input,
                                 size_t index, uint32_t blocks)
{
    uint32_t seq = psbt->version == PSBT_0 ? psbt->tx->inputs[index].sequence : input->sequence;
    if (seq & ((1u << 31u) | (1u << 22u)))
        return false; /* Locktime opt-out enabled, or time-based lock */

    if (seq & 0xffff0000) {
        /* Locktime extra bits are set: return false as a soft-fork may
         * have changed their meaning in a way we don't understand. */
        return false;
    }

    return blocks <= seq; /* Check against the bottom 16 bits of seq */
}

static bool finalize_csv2of2_1(const struct wally_psbt *psbt,
                               struct wally_psbt_input *input, size_t index,
                               const unsigned char *out_script, size_t out_script_len,
                               bool is_witness, bool is_p2sh, bool is_optimized)
{
    const struct wally_map_item *sig_1, *sig_2, empty = { 0 };
    const unsigned char *pk_1, *pk_2;
    const uint32_t tx_version = psbt->tx ? psbt->tx->version : psbt->tx_version;
    uint32_t blocks;
    bool is_expired, is_expired_unoptimized;

    if (!is_witness)
        return false; /* Only supported for segwit inputs */

    if (wally_scriptpubkey_csv_blocks_from_csv_2of2_then_1(out_script, out_script_len,
                                                           &blocks) != WALLY_OK)
        return false;

    is_expired = tx_version >= 2 && is_input_csv_expired(psbt, input, index, blocks);
    is_expired_unoptimized = is_expired && !is_optimized;

    if (is_optimized) {
        pk_1 = out_script + 1;
        pk_2 = out_script + 1 + EC_PUBLIC_KEY_LEN + 1 + 1;
    } else {
        pk_1 = out_script + 4;
        pk_2 = out_script + out_script_len - 1 - EC_PUBLIC_KEY_LEN;
    }

    sig_1 = wally_map_get(&input->signatures, pk_1, EC_PUBLIC_KEY_LEN);
    sig_2 = wally_map_get(&input->signatures, pk_2, EC_PUBLIC_KEY_LEN);
    if (is_expired) {
        if (is_optimized) {
            sig_2 = &empty; /* Spend with an empty witness element */
        } else {
            sig_1 = &empty; /* Not used except to pass the if check below */
        }
    }

    if (!sig_1 || !sig_2)
        return false; /* Missing required signature(s) */

    if (wally_tx_witness_stack_init_alloc(3, &input->final_witness) != WALLY_OK)
        return false;

    if (wally_tx_witness_stack_add(input->final_witness, sig_2->value, sig_2->value_len) == WALLY_OK &&
        (is_expired_unoptimized ||
          wally_tx_witness_stack_add(input->final_witness, sig_1->value, sig_1->value_len) == WALLY_OK) &&
        wally_tx_witness_stack_add(input->final_witness, out_script, out_script_len) == WALLY_OK) {
        if (!is_p2sh || finalize_p2sh_wrapped(input))
            return true;
    }
    wally_tx_witness_stack_free(input->final_witness);
    input->final_witness = NULL;
    return false;
}

int wally_psbt_finalize_input(struct wally_psbt *psbt, size_t index, uint32_t flags)
{
    struct wally_psbt_input *input = psbt_get_input(psbt, index);
    const struct wally_map_item *script;
    const unsigned char *p;
    unsigned char *out_script = NULL;
    size_t out_script_len = 0, type = WALLY_SCRIPT_TYPE_UNKNOWN, p_len;
    uint32_t utxo_index;
    bool is_witness = false, is_p2sh = false;
    int ret = WALLY_OK;

    if (!psbt_is_valid(psbt) || !input || (flags & ~WALLY_PSBT_FINALIZE_NO_CLEAR))
        return WALLY_EINVAL;

    if (wally_psbt_get_input_output_index(psbt, index, &utxo_index) != WALLY_OK)
        return WALLY_EINVAL;

    if (input->final_witness ||
        wally_map_get_integer(&input->psbt_fields, PSBT_IN_FINAL_SCRIPTSIG))
        return WALLY_OK; /* Already finalized: dont clear finalization data */

    /* Note that if we supply the non-witness utxo tx field (tx) for
     * witness inputs also, we'll need a different way to signal
     * p2sh-p2wpkh scripts */
    if (input->witness_utxo && input->witness_utxo->script_len) {
        out_script = input->witness_utxo->script;
        out_script_len = input->witness_utxo->script_len;
        is_witness = true;
    } else if (input->utxo && utxo_index < input->utxo->num_outputs) {
        struct wally_tx_output *utxo = &input->utxo->outputs[utxo_index];
        out_script = utxo->script;
        out_script_len = utxo->script_len;
    }
    script = wally_map_get_integer(&input->psbt_fields, PSBT_IN_REDEEM_SCRIPT);
    if (script) {
        out_script = script->value;
        out_script_len = script->value_len;
        is_p2sh = true;
    }
    script = wally_map_get_integer(&input->psbt_fields, PSBT_IN_WITNESS_SCRIPT);
    if (script) {
        out_script = script->value;
        out_script_len = script->value_len;
        is_witness = true;
    }

    if (out_script &&
        wally_scriptpubkey_get_type(out_script, out_script_len, &type) != WALLY_OK)
        return WALLY_OK; /* Invalid/missing script */

    if (script && type != WALLY_SCRIPT_TYPE_MULTISIG &&
        type != WALLY_SCRIPT_TYPE_CSV2OF2_1 && type != WALLY_SCRIPT_TYPE_CSV2OF2_1_OPT) {
        /* Any other witness script is finalized as miniscript by
         * finalize_p2wsh, if the input spends a (P2SH wrapped) P2WSH output */
        type = WALLY_SCRIPT_TYPE_UNKNOWN;
        if (get_signing_script(psbt, index, &p, &p_len) == WALLY_OK &&
            scriptpubkey_is_p2wsh(p, p_len))
            type = WALLY_SCRIPT_TYPE_P2WSH;
    }

    switch (type) {
    case WALLY_SCRIPT_TYPE_P2PKH:
        if (!finalize_p2pkh(input))
            return WALLY_OK;
        break;
    case WALLY_SCRIPT_TYPE_P2WPKH:
        if (!finalize_p2wpkh(input))
            return WALLY_OK;
        break;
    case WALLY_SCRIPT_TYPE_P2WSH:
        if (!finalize_p2wsh(psbt, input, index, &ret))
            return ret;
        break;
    case WALLY_SCRIPT_TYPE_MULTISIG:
        /* P2WSH multisigs with too many keys for finalize_multisig are
         * finalized as miniscript */
        if (!finalize_multisig(input, out_script, out_script_len, is_witness, is_p2sh) &&
            (!script || !finalize_p2wsh(psbt, input, index, &ret)))
            return ret;
        break;
    case WALLY_SCRIPT_TYPE_P2TR:
        if (!finalize_p2tr(psbt, input, index, &ret))
            return ret;
        break;
    case WALLY_SCRIPT_TYPE_CSV2OF2_1:
    case WALLY_SCRIPT_TYPE_CSV2OF2_1_OPT:
        if (!finalize_csv2of2_1(psbt, input, index, out_script, out_script_len,
                                is_witness, is_p2sh,
                                type == WALLY_SCRIPT_TYPE_CSV2OF2_1_OPT))
            return WALLY_OK;
        break;
    default:
        return WALLY_OK; /* Unhandled script type  */
    }

    if (!(flags & WALLY_PSBT_FINALIZE_NO_CLEAR)) {
        /* Clear non-final things */
        wally_map_remove_integer(&input->psbt_fields, PSBT_IN_REDEEM_SCRIPT);
        wally_map_remove_integer(&input->psbt_fields, PSBT_IN_WITNESS_SCRIPT);
        wally_map_remove_integer(&input->psbt_fields, PSBT_IN_TAP_KEY_SIG);
        wally_map_remove_integer(&input->psbt_fields, PSBT_IN_TAP_INTERNAL_KEY);
        wally_map_remove_integer(&input->psbt_fields, PSBT_IN_TAP_MERKLE_ROOT);
        wally_map_clear(&input->keypaths);
        wally_map_clear(&input->signatures);
        wally_map_clear(&input->taproot_leaf_paths);
        wally_map_clear(&input->taproot_leaf_signatures);
        wally_map_clear(&input->taproot_leaf_scripts);
        wally_map_clear(&input->taproot_leaf_hashes);
        wally_map_clear(&input->musig2_pubkeys);
        wally_map_clear(&input->musig2_pubnonces);
        wally_map_clear(&input->musig2_partial_sigs);
        input->sighash = 0;
    }
    return WALLY_OK;
}

int wally_psbt_finalize(struct wally_psbt *psbt, uint32_t flags)
{
    size_t i;
    int ret = WALLY_OK;

    if (!psbt_is_valid(psbt) || (flags & ~WALLY_PSBT_FINALIZE_NO_CLEAR))
        return WALLY_EINVAL;
    for (i = 0; ret == WALLY_OK && i < psbt->num_inputs; ++i)
        ret = wally_psbt_finalize_input(psbt, i, flags);
    return ret;
}

#define ALL_EXTRACT_FLAGS (WALLY_PSBT_EXTRACT_NON_FINAL|WALLY_PSBT_EXTRACT_OPT_FINAL)

int wally_psbt_extract(const struct wally_psbt *psbt, uint32_t flags, struct wally_tx **output)
{
    struct wally_tx *result;
    size_t i;
    bool is_pset, for_final = !(flags & WALLY_PSBT_EXTRACT_NON_FINAL);
    int ret;

    OUTPUT_CHECK;

    if (!psbt || flags & ~ALL_EXTRACT_FLAGS ||
        (flags & ALL_EXTRACT_FLAGS) == ALL_EXTRACT_FLAGS)
        return WALLY_EINVAL;

    if ((ret = psbt_build_tx(psbt, &result, &is_pset, false)) != WALLY_OK)
        return ret;

    for (i = 0; for_final && i < psbt->num_inputs; ++i) {
        const struct wally_psbt_input *input = &psbt->inputs[i];
        struct wally_tx_input *txin = &result->inputs[i];
        const struct wally_map_item *final_scriptsig;

        final_scriptsig = wally_map_get_integer(&input->psbt_fields, PSBT_IN_FINAL_SCRIPTSIG);

        if (!input->final_witness && !final_scriptsig &&
            !(flags & WALLY_PSBT_EXTRACT_OPT_FINAL)) {
            /* Input isn't finalized, and we haven't opted
             * in to partial finalization */
            ret = WALLY_EINVAL;
            break;
        }

        if (final_scriptsig) {
            if (txin->script) {
                /* Our global tx shouldn't have a scriptSig */
                ret = WALLY_EINVAL;
                break;
            }
            if (!clone_bytes(&txin->script,
                             final_scriptsig->value, final_scriptsig->value_len)) {
                ret = WALLY_ENOMEM;
                break;
            }
            txin->script_len = final_scriptsig->value_len;
        }
        if (input->final_witness) {
            if (txin->witness) {
                /* Our global tx shouldn't have a witness */
                ret = WALLY_EINVAL;
                break;
            }
            ret = wally_tx_witness_stack_clone_alloc(input->final_witness,
                                                     &txin->witness);
            if (ret != WALLY_OK)
                break;
        }
    }

    if (ret == WALLY_OK)
        *output = result;
    else
        wally_tx_free(result);
    return ret;
}

#ifdef BUILD_ELEMENTS
static int compute_final_vbf(struct wally_psbt *psbt,
                             const unsigned char *input_scalar,
                             unsigned char *output_scalar,
                             unsigned char *vbf)
{
    size_t i;
    int ret = wally_ec_scalar_subtract_from(output_scalar, EC_SCALAR_LEN,
                                            input_scalar, EC_SCALAR_LEN);
    if (ret == WALLY_OK) {
        ret = wally_ec_scalar_subtract_from(vbf, EC_SCALAR_LEN,
                                            output_scalar, EC_SCALAR_LEN);
        for (i = 0; ret == WALLY_OK && i < psbt->global_scalars.num_items; ++i) {
            const struct wally_map_item *scalar = psbt->global_scalars.items + i;
            ret = wally_ec_scalar_subtract_from(vbf, EC_SCALAR_LEN,
                                                scalar->key, scalar->key_len);
        }
    }
    if (ret == WALLY_OK && mem_is_zero(vbf, EC_SCALAR_LEN))
        ret = WALLY_ERROR;
    if (ret == WALLY_OK)
        ret = wally_map_clear(&psbt->global_scalars);
    return ret;
}
#endif /* BUILD_ELEMENTS */

#ifndef WALLY_ABI_NO_ELEMENTS
int wally_psbt_blind(struct wally_psbt *psbt,
                     const struct wally_map *values,
                     const struct wally_map *vbfs,
                     const struct wally_map *assets,
                     const struct wally_map *abfs,
                     const unsigned char *entropy, size_t entropy_len,
                     uint32_t output_index, uint32_t flags,
                     struct wally_map *ephemeral_keys_out)
{
#ifdef BUILD_ELEMENTS
    const secp256k1_context *ctx = secp_ctx();
    unsigned char *fixed_input_tags, *ephemeral_input_tags, *input_abfs;
    unsigned char input_scalar[EC_SCALAR_LEN] = { 0 }, output_scalar[EC_SCALAR_LEN] = { 0 };
    unsigned char tmp[EC_SCALAR_LEN], vbf_buf[EC_SCALAR_LEN];
    unsigned char *output_statuses; /* Blinding status of each output */
    size_t i, num_to_blind = 0, num_blinded = 0;
    bool did_find_input = false, did_blind_output = false, did_blind_last = false;
    int ret = WALLY_OK;

    if (!ctx)
        return WALLY_ENOMEM;
#endif /* BUILD_ELEMENTS */

    if (!psbt_is_valid(psbt) || !psbt->num_inputs || !psbt->num_outputs ||
        !values || !vbfs || !assets || !abfs || flags ||
        (output_index != WALLY_PSET_BLIND_ALL && output_index >= psbt->num_outputs) ||
        !entropy || !entropy_len)
        return WALLY_EINVAL;
#ifndef BUILD_ELEMENTS
    (void)ephemeral_keys_out;
    return WALLY_OK; /* No-op */
#else
    if (entropy_len % BLINDING_FACTOR_LEN)
        return WALLY_EINVAL;
    output_statuses = wally_calloc(psbt->num_outputs * sizeof(unsigned char));
    fixed_input_tags = wally_calloc(psbt->num_inputs * ASSET_TAG_LEN);
    ephemeral_input_tags = wally_calloc(psbt->num_inputs * ASSET_GENERATOR_LEN);
    input_abfs = wally_calloc(psbt->num_inputs * BLINDING_FACTOR_LEN);
    if (!output_statuses || !fixed_input_tags || !ephemeral_input_tags || !input_abfs) {
        ret = WALLY_ENOMEM;
        goto done;
    }

    /* Compute the input data needed to blind our outputs */
    for (i = 0; ret == WALLY_OK && i < psbt->num_inputs; ++i) {
        /* TODO: Handle issuance */
        const struct wally_psbt_input *in = psbt->inputs + i;
        const struct wally_tx_output *utxo = utxo_from_input(psbt, in, false);
        unsigned char *ephemeral_input_tag = ephemeral_input_tags + i * ASSET_GENERATOR_LEN;
        const struct wally_map_item *value;

        if (!utxo || !utxo->asset || utxo->asset_len != WALLY_TX_ASSET_CT_ASSET_LEN)
            ret = WALLY_EINVAL; /* UTXO not found */
        else
            ret = wally_asset_generator_from_bytes(utxo->asset, utxo->asset_len, NULL, 0,
                                                   ephemeral_input_tag, ASSET_GENERATOR_LEN);
        if (ret != WALLY_OK)
            goto done;

        if ((value = wally_map_get_integer(values, i)) != NULL) {
            const struct wally_map_item *asset = wally_map_get_integer(assets, i);
            const struct wally_map_item *abf = wally_map_get_integer(abfs, i);
            const struct wally_map_item *vbf = wally_map_get_integer(vbfs, i);
            uint64_t satoshi;

            did_find_input = true; /* This input belongs to us */
            ret = wally_tx_confidential_value_to_satoshi(value->value, value->value_len,
                                                         &satoshi);
            if (ret != WALLY_OK ||
                !asset || asset->value_len != ASSET_TAG_LEN ||
                !abf || abf->value_len != BLINDING_FACTOR_LEN ||
                !vbf || vbf->value_len != BLINDING_FACTOR_LEN) {
                ret = WALLY_EINVAL;
                goto done;
            }

            memcpy(fixed_input_tags + i * ASSET_TAG_LEN, asset->value, asset->value_len);
            memcpy(input_abfs + i * BLINDING_FACTOR_LEN, abf->value, abf->value_len);
            /* Compute the input scalar */
            ret = wally_asset_scalar_offset(satoshi, abf->value, abf->value_len,
                                            vbf->value, vbf->value_len, tmp, sizeof(tmp));
            if (ret == WALLY_OK)
                ret = wally_ec_scalar_add_to(input_scalar, sizeof(input_scalar),
                                             tmp, sizeof(tmp));
        } else {
            /* Not ours: use the UTXO asset commitment and leave asset blinder as 0 */
            memcpy(fixed_input_tags + i * ASSET_TAG_LEN,
                   utxo->asset + 1, utxo->asset_len - 1);
        }
    }

    /* Compute which outputs need blinding */
    for (i = 0; ret == WALLY_OK && i < psbt->num_outputs; ++i) {
        size_t status;
        ret = wally_psbt_output_get_blinding_status(psbt->outputs + i, 0, &status);
        if (ret == WALLY_OK) {
            output_statuses[i] = status & 0xff; /* Store as char to reduce memory use */
            num_blinded += status == WALLY_PSET_BLINDED_FULL ? 1 : 0;
            num_to_blind += status == WALLY_PSET_BLINDED_NONE ? 0 : 1;
        }
    }
    if (ret != WALLY_OK || !num_to_blind || num_to_blind == num_blinded)
        goto done; /* Something failed, or there is nothing to do */

    if (!did_find_input) {
        ret = WALLY_EINVAL; /* No matching inputs found, so no output can be blinded */
        goto done;
    }

    /* Blind each output that needs it */
    for (i = 0; ret == WALLY_OK && i < psbt->num_outputs; ++i) {
        struct wally_psbt_output *out = psbt->outputs + i;
        const unsigned char *abf = entropy;
        const unsigned char *vbf = abf + BLINDING_FACTOR_LEN;
        const unsigned char *ephemeral_key = vbf + BLINDING_FACTOR_LEN;
        const unsigned char *explicit_rangeproof_seed = ephemeral_key + BLINDING_FACTOR_LEN;
        const unsigned char *surjectionproof_seed = explicit_rangeproof_seed + BLINDING_FACTOR_LEN;
        const struct wally_map_item *p = wally_map_get_integer(&out->pset_fields, PSET_OUT_ASSET);
        const unsigned char *asset = p && p->value_len == ASSET_TAG_LEN ? p->value : NULL;
        const struct wally_map_item *blinding_pubkey;
        unsigned char asset_commitment[ASSET_COMMITMENT_LEN];
        unsigned char value_commitment[ASSET_COMMITMENT_LEN];
        const size_t entropy_per_output = 5;

        if (output_index != WALLY_PSET_BLIND_ALL && output_index != i)
            continue; /* We havent been asked to blind this output */

        if (output_statuses[i] == WALLY_PSET_BLINDED_FULL) {
            /* TODO: This is Elements logic, treating an existing blinded output as ours */
            did_blind_output = true;
            continue;
        }

        if (!out->has_blinder_index || !wally_map_get_integer(values, out->blinder_index))
            continue; /* Not our output */

        if (!asset || !out->has_amount || entropy_len < BLINDING_FACTOR_LEN * entropy_per_output) {
            ret = WALLY_EINVAL; /* Missing asset, value, or insufficient entropy */
            goto done;
        }
        blinding_pubkey = wally_map_get_integer(&out->pset_fields, PSET_OUT_BLINDING_PUBKEY);
        if (!blinding_pubkey) {
            ret = WALLY_EINVAL; /* Missing blinding pubkey */
            goto done;
        }

        entropy += BLINDING_FACTOR_LEN * entropy_per_output;
        entropy_len -= BLINDING_FACTOR_LEN * entropy_per_output;

        /* Compute the output scalar */
        ret = wally_asset_scalar_offset(out->amount, abf, BLINDING_FACTOR_LEN,
                                        vbf, BLINDING_FACTOR_LEN, tmp, sizeof(tmp));
        if (ret == WALLY_OK)
            ret = wally_ec_scalar_add_to(output_scalar, sizeof(output_scalar),
                                         tmp, sizeof(tmp));

        if (++num_blinded == num_to_blind) {
            memcpy(vbf_buf, vbf, sizeof(vbf_buf));
            vbf = vbf_buf;
            ret = compute_final_vbf(psbt, input_scalar, output_scalar, vbf_buf);
            did_blind_last = ret == WALLY_OK;
        }

        if (ret == WALLY_OK)
            ret = wally_asset_generator_from_bytes(asset, ASSET_TAG_LEN,
                                                   abf, BLINDING_FACTOR_LEN,
                                                   asset_commitment, ASSET_COMMITMENT_LEN);
        if (ret == WALLY_OK)
            ret = wally_psbt_output_set_asset_commitment(out, asset_commitment,
                                                         ASSET_COMMITMENT_LEN);
        if (ret == WALLY_OK)
            ret = wally_asset_value_commitment(out->amount, vbf, BLINDING_FACTOR_LEN,
                                               asset_commitment, ASSET_COMMITMENT_LEN,
                                               value_commitment, ASSET_COMMITMENT_LEN);
        if (ret == WALLY_OK)
            ret = wally_psbt_output_set_value_commitment(out, value_commitment,
                                                         ASSET_COMMITMENT_LEN);
        if (ret == WALLY_OK) {
            unsigned char rangeproof[ASSET_RANGEPROOF_MAX_LEN];
            size_t rangeproof_len;
            ret = wally_asset_rangeproof(out->amount,
                                         blinding_pubkey->value, blinding_pubkey->value_len,
                                         ephemeral_key, EC_PRIVATE_KEY_LEN,
                                         asset, ASSET_TAG_LEN,
                                         abf, BLINDING_FACTOR_LEN,
                                         vbf, BLINDING_FACTOR_LEN,
                                         value_commitment, ASSET_COMMITMENT_LEN,
                                         out->script, out->script_len,
                                         asset_commitment, ASSET_COMMITMENT_LEN,
                                         1, 0, 52,
                                         rangeproof, sizeof(rangeproof),
                                         &rangeproof_len);
            if (ret == WALLY_OK) {
                if (rangeproof_len > sizeof(rangeproof))
                    ret = WALLY_ERROR; /* Shouldn't happen! */
                else
                    ret = wally_psbt_output_set_value_rangeproof(out, rangeproof,
                                                                 rangeproof_len);
            }
        }

        if (ret == WALLY_OK) {
            unsigned char rangeproof[ASSET_EXPLICIT_RANGEPROOF_MAX_LEN];
            size_t rangeproof_len;
            ret = wally_explicit_rangeproof(out->amount,
                                            explicit_rangeproof_seed, BLINDING_FACTOR_LEN,
                                            vbf, BLINDING_FACTOR_LEN,
                                            value_commitment, ASSET_COMMITMENT_LEN,
                                            asset_commitment, ASSET_COMMITMENT_LEN,
                                            rangeproof, sizeof(rangeproof),
                                            &rangeproof_len);
            if (ret == WALLY_OK) {
                if (rangeproof_len > sizeof(rangeproof))
                    ret = WALLY_ERROR; /* Shouldn't happen! */
                else
                    ret = wally_psbt_output_set_value_blinding_rangeproof(out, rangeproof,
                                                                          rangeproof_len);
            }
        }

        if (ret == WALLY_OK) {
            /* FIXME: When issuance is implemented, the input array lengths
             * may be different than psbt->num_inputs * X as passed here */
            unsigned char surjectionproof[ASSET_SURJECTIONPROOF_MAX_LEN];
            size_t surjectionproof_len;
            ret = wally_asset_surjectionproof(asset, ASSET_TAG_LEN,
                                              abf, BLINDING_FACTOR_LEN,
                                              asset_commitment, ASSET_COMMITMENT_LEN,
                                              surjectionproof_seed, 32u,
                                              fixed_input_tags, psbt->num_inputs * ASSET_TAG_LEN,
                                              input_abfs, psbt->num_inputs * BLINDING_FACTOR_LEN,
                                              ephemeral_input_tags, psbt->num_inputs * ASSET_GENERATOR_LEN,
                                              surjectionproof, sizeof(surjectionproof),
                                              &surjectionproof_len);
            if (ret == WALLY_OK) {
                if (surjectionproof_len > sizeof(surjectionproof))
                    ret = WALLY_EINVAL; /* Should never happen */
                else
                    ret = wally_psbt_output_set_asset_surjectionproof(out, surjectionproof,
                                                                      surjectionproof_len);
            }
        }

        if (ret == WALLY_OK) {
            unsigned char surjectionproof[ASSET_EXPLICIT_SURJECTIONPROOF_LEN];
            ret = wally_explicit_surjectionproof(asset, ASSET_TAG_LEN,
                                                 abf, BLINDING_FACTOR_LEN,
                                                 asset_commitment, ASSET_COMMITMENT_LEN,
                                                 surjectionproof, sizeof(surjectionproof));
            if (ret == WALLY_OK)
                ret = wally_psbt_output_set_asset_blinding_surjectionproof(out, surjectionproof,
                                                                           sizeof(surjectionproof));
        }

        if (ret == WALLY_OK) {
            unsigned char pubkey[EC_PUBLIC_KEY_LEN];
            ret = wally_ec_public_key_from_private_key(ephemeral_key, EC_PRIVATE_KEY_LEN,
                                                       pubkey, sizeof(pubkey));
            if (ret == WALLY_OK) {
                ret = wally_psbt_output_set_ecdh_public_key(out, pubkey, sizeof(pubkey));
                if (ret == WALLY_OK && ephemeral_keys_out) {
                    /* Return the ephemeral private key for this output */
                    ret = wally_map_add_integer(ephemeral_keys_out, i,
                                                ephemeral_key, EC_PRIVATE_KEY_LEN);
                }
            }
        }

        if (ret == WALLY_OK) {
            did_blind_output = true;
        } else {
            /* FIXME: Delete blinding fields */
            break;
        }
    }

    if (ret == WALLY_OK && !did_blind_output) {
        ret = WALLY_EINVAL; /* We had outputs to blind but didn't blind anything */
        goto done;
    }

    if (ret == WALLY_OK && !did_blind_last && !mem_is_zero(output_scalar, EC_SCALAR_LEN)) {
        ret = wally_ec_scalar_subtract_from(output_scalar, EC_SCALAR_LEN,
                                            input_scalar, EC_SCALAR_LEN);
        if (ret == WALLY_OK)
            ret = wally_map_add(&psbt->global_scalars, output_scalar, EC_SCALAR_LEN, NULL, 0);
    }

done:
    if (ret != WALLY_OK)
        wally_map_clear(ephemeral_keys_out);
    wally_clear_4(input_scalar, sizeof(input_scalar), output_scalar, sizeof(output_scalar),
                  tmp, sizeof(tmp), vbf_buf, sizeof(vbf_buf));
    clear_and_free(output_statuses, psbt->num_outputs * sizeof(unsigned char));
    clear_and_free(fixed_input_tags, psbt->num_inputs * ASSET_TAG_LEN);
    clear_and_free(ephemeral_input_tags, psbt->num_inputs * ASSET_GENERATOR_LEN);
    clear_and_free(input_abfs, psbt->num_inputs * BLINDING_FACTOR_LEN);
    return ret;
#endif /* BUILD_ELEMENTS */
}

int wally_psbt_blind_alloc(struct wally_psbt *psbt,
                           const struct wally_map *values,
                           const struct wally_map *vbfs,
                           const struct wally_map *assets,
                           const struct wally_map *abfs,
                           const unsigned char *entropy, size_t entropy_len,
                           uint32_t output_index, uint32_t flags,
                           struct wally_map **output)
{
    int ret;

    OUTPUT_CHECK;
    OUTPUT_ALLOC(struct wally_map);
    ret = wally_psbt_blind(psbt, values, vbfs, assets, abfs,
                           entropy, entropy_len, output_index, flags, *output);
    if (ret != WALLY_OK) {
        wally_map_free(*output);
        *output = NULL;
    }
    return ret;
}
#endif /* WALLY_ABI_NO_ELEMENTS */

int wally_psbt_is_elements(const struct wally_psbt *psbt, size_t *written)
{
    if (written)
        *written = 0;
    if (!psbt || !written)
        return WALLY_EINVAL;

    *written = memcmp(psbt->magic, PSET_MAGIC, sizeof(PSET_MAGIC)) ? 0 : 1;
    if (*written && psbt->version != PSBT_2)
        return WALLY_EINVAL; /* PSET must be v2 */
    return WALLY_OK;
}

/* Getters for maps in inputs/outputs */
#define PSBT_GET_K(typ, name) \
    int wally_psbt_get_ ## typ ## _ ## name ## s_size(const struct wally_psbt *psbt, size_t index, \
                                                      size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written) return WALLY_EINVAL; \
        *written = p->name ## s ? p->name ## s->num_items : 0; \
        return WALLY_OK; \
    }

#define PSBT_GET_M(typ, name) \
    int wally_psbt_get_ ## typ ## _ ## name ## s_size(const struct wally_psbt *psbt, size_t index, \
                                                      size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written) return WALLY_EINVAL; \
        *written = p->name ## s.num_items; \
        return WALLY_OK; \
    } \
    int wally_psbt_find_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                             const unsigned char *key, size_t key_len, size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !key || !key_len || !written) return WALLY_EINVAL; \
        return wally_psbt_ ## typ ## _find_ ## name(p, key, key_len, written); \
    } \
    int wally_psbt_get_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                            size_t subindex, unsigned char *bytes_out, size_t len, size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !bytes_out || !len || !written || subindex >= p->name ## s.num_items) return WALLY_EINVAL; \
        *written = p->name ## s.items[subindex].value_len; \
        if (*written <= len) \
            memcpy(bytes_out, p->name ## s.items[subindex].value, *written); \
        return WALLY_OK; \
    } \
    int wally_psbt_get_ ## typ ## _ ## name ## _len(const struct wally_psbt *psbt, size_t index, \
                                                    size_t subindex, size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written || subindex >= p->name ## s.num_items) return WALLY_EINVAL; \
        *written = p->name ## s.items[subindex].value_len; \
        return WALLY_OK; \
    }


/* Get a binary buffer value from an input/output */
#define PSBT_GET_B(typ, name, v) \
    int wally_psbt_get_ ## typ ## _ ## name ## _len(const struct wally_psbt *psbt, size_t index, \
                                                    size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written || (v && psbt->version != v)) return WALLY_EINVAL; \
        *written = p->name ## _len; \
        return WALLY_OK; \
    } \
    int wally_psbt_get_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                            unsigned char *bytes_out, size_t len, size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written || (v && psbt->version != v)) return WALLY_EINVAL; \
        *written = p->name ## _len; \
        if (p->name ## _len <= len) \
            memcpy(bytes_out, p->name, p->name ## _len); \
        return WALLY_OK; \
    }

/* Set a binary buffer value on an input/output */
#define PSBT_SET_B(typ, name, v) \
    int wally_psbt_set_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index, \
                                            const unsigned char *name, size_t name ## _len) { \
        if (!psbt || (v && psbt->version != v)) return WALLY_EINVAL; \
        return wally_psbt_ ## typ ## _set_ ## name(psbt_get_ ## typ(psbt, index), name, name ## _len); \
    }
#ifdef BUILD_ELEMENTS
#define PSBT_SET_B_PSET(typ, name, v) PSBT_SET_B(typ, name, v)
#else
#define PSBT_SET_B_PSET(typ, name, v) \
    int wally_psbt_set_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index, \
                                            const unsigned char *name, size_t name ## _len) { \
        return WALLY_ERROR; \
    }
#endif /* BUILD_ELEMENTS */

/* Get an integer value from an input/output */
#define PSBT_GET_I(typ, name, inttyp, v) \
    int wally_psbt_get_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                            inttyp *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written || (v && psbt->version != v)) return WALLY_EINVAL; \
        *written = p->name; \
        return WALLY_OK; \
    }

#ifdef BUILD_ELEMENTS
#define PSBT_GET_I_PSET(typ, name, inttyp, v) PSBT_GET_I(typ, name, inttyp, v)
#else
#define PSBT_GET_I_PSET(typ, name, inttyp, v) \
    int wally_psbt_get_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                            inttyp *written) { \
        return WALLY_ERROR; \
    }
#endif /* BUILD_ELEMENTS */

/* Set an integer value on an input/output */
#define PSBT_SET_I(typ, name, inttyp, v) \
    int wally_psbt_set_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index, \
                                            inttyp val) { \
        if (!psbt || (v && psbt->version != v)) return WALLY_EINVAL; \
        return wally_psbt_ ## typ ## _set_ ## name(psbt_get_ ## typ(psbt, index), val); \
    }

#ifdef BUILD_ELEMENTS
#define PSBT_SET_I_PSET(typ, name, inttyp, v) PSBT_SET_I(typ, name, inttyp, v)
#else
#define PSBT_SET_I_PSET(typ, name, inttyp, v) \
    int wally_psbt_set_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index, \
                                            inttyp val) { \
        return WALLY_ERROR; \
    }
#endif /* BUILD_ELEMENTS */

/* Get a struct from an input/output */
#define PSBT_GET_S(typ, name, structtyp, clonefn) \
    int wally_psbt_get_ ## typ ## _ ## name ## _alloc(const struct wally_psbt *psbt, size_t index, \
                                                      struct structtyp **output) { \
        const struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (output) *output = NULL; \
        if (!p || !output) return WALLY_EINVAL; \
        return p->name ? clonefn(p->name, output) : WALLY_OK; \
    }

/* Set a struct on an input/output */
#define PSBT_SET_S(typ, name, structtyp) \
    int wally_psbt_set_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index, \
                                            const struct structtyp *p) { \
        return wally_psbt_ ## typ ## _set_ ## name(psbt_get_ ## typ(psbt, index), p); \
    }

/* Methods for a binary fields */
#define PSBT_FIELD(typ, name, ver) \
    int wally_psbt_get_ ## typ ## _ ## name ## _len(const struct wally_psbt *psbt, \
                                                    size_t index, size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written || (ver && psbt->version != ver)) return WALLY_EINVAL; \
        return wally_psbt_ ## typ ## _get_ ## name ## _len(p, written); \
    } \
    int wally_psbt_get_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                            unsigned char *bytes_out, size_t len, size_t *written) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (written) *written = 0; \
        if (!p || !written || (ver && psbt->version != ver)) return WALLY_EINVAL; \
        return wally_psbt_ ## typ ## _get_ ## name(p, bytes_out, len, written); \
    } \
    int wally_psbt_clear_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index) { \
        struct wally_psbt_ ## typ *p = psbt_get_ ## typ(psbt, index); \
        if (!p || (ver && psbt->version != ver)) return WALLY_EINVAL; \
        return wally_psbt_ ## typ ## _clear_ ## name(p); \
    } \
    PSBT_SET_B(typ, name, ver)

#ifdef BUILD_ELEMENTS
#define PSBT_FIELD_PSET(typ, name, ver) PSBT_FIELD(typ, name, ver)
#else
#define PSBT_FIELD_PSET(typ, name, ver) \
    int wally_psbt_get_ ## typ ## _ ## name ## _len(const struct wally_psbt *psbt, \
                                                    size_t index, size_t *written) { \
        if (written) *written = 0; \
        return WALLY_ERROR; \
    } \
    int wally_psbt_get_ ## typ ## _ ## name(const struct wally_psbt *psbt, size_t index, \
                                            unsigned char *bytes_out, size_t len, size_t *written) { \
        if (written) *written = 0; \
        return WALLY_ERROR; \
    } \
    int wally_psbt_clear_ ## typ ## _ ## name(struct wally_psbt *psbt, size_t index) { \
        return WALLY_ERROR; \
    } \
    PSBT_SET_B_PSET(typ, name, ver)
#endif /* BUILD_ELEMENTS */

PSBT_GET_S(input, utxo, wally_tx, tx_clone_alloc)
PSBT_GET_S(input, witness_utxo, wally_tx_output, wally_tx_output_clone_alloc)

int wally_psbt_get_input_best_utxo(const struct wally_psbt *psbt, size_t index,
                                   const struct wally_tx_output **output)
{
    const struct wally_psbt_input *p = psbt_get_input(psbt, index);
    const struct wally_tx_output *utxo = p ? utxo_from_input(psbt, p, false) : NULL;
    if (output) *output = NULL;
    if (!p || !output)
        return WALLY_EINVAL;
    *output = utxo;
    return WALLY_OK;
}
int wally_psbt_get_input_best_utxo_alloc(const struct wally_psbt *psbt, size_t index,
                                         struct wally_tx_output **output)
{
    int ret = wally_psbt_get_input_best_utxo(psbt, index, (const struct wally_tx_output **)output);
    if (ret == WALLY_OK)
        ret = *output ? wally_tx_output_clone_alloc(*output, output) : WALLY_OK;
    return ret;
}

PSBT_FIELD(input, redeem_script, PSBT_0)
PSBT_FIELD(input, witness_script, PSBT_0)
PSBT_FIELD(input, final_scriptsig, PSBT_0)
PSBT_FIELD(input, taproot_signature, PSBT_0)
PSBT_FIELD(input, taproot_internal_key, PSBT_0)
PSBT_GET_S(input, final_witness, wally_tx_witness_stack, wally_tx_witness_stack_clone_alloc)
PSBT_GET_M(input, keypath)
PSBT_GET_M(input, signature)
PSBT_GET_M(input, unknown)
PSBT_GET_I(input, sighash, size_t, PSBT_0)

int wally_psbt_get_input_previous_txid(const struct wally_psbt *psbt, size_t index,
                                       unsigned char *bytes_out, size_t len)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    const unsigned char *txhash;
    if (!p || !bytes_out || len != WALLY_TXHASH_LEN)
        return WALLY_EINVAL;
    txhash = psbt->version == PSBT_0 ? psbt->tx->inputs[index].txhash : p->txhash;
    memcpy(bytes_out, txhash, len);
    return WALLY_OK;
}

int wally_psbt_get_input_output_index(const struct wally_psbt *psbt, size_t index,
                                      uint32_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written)
        *written = 0;
    if (!p || !written)
        return WALLY_EINVAL;
    /* Note the asymmetry here: you can get from a v0 but not set */
    if (psbt->version == PSBT_0)
        *written = psbt->tx->inputs[index].index;
    else
        *written = p->index;
    return WALLY_OK;
}

int wally_psbt_get_input_sequence(const struct wally_psbt *psbt, size_t index,
                                  uint32_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written)
        *written = 0;
    if (!p || !written)
        return WALLY_EINVAL;
    *written = psbt->version == PSBT_0 ? psbt->tx->inputs[index].sequence : p->sequence;
    return WALLY_OK;
}

int wally_psbt_get_input_required_locktime(const struct wally_psbt *psbt,
                                           size_t index, uint32_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    if (!p->required_locktime) return WALLY_EINVAL;
    *written = p->required_locktime;
    return WALLY_OK;
}

int wally_psbt_has_input_required_locktime(const struct wally_psbt *psbt,
                                           size_t index, size_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    *written = p->required_locktime != 0;
    return WALLY_OK;
}

int wally_psbt_get_input_required_lockheight(const struct wally_psbt *psbt,
                                             size_t index, uint32_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    if (!p->required_lockheight) return WALLY_EINVAL;
    *written = p->required_lockheight;
    return WALLY_OK;
}

int wally_psbt_has_input_required_lockheight(const struct wally_psbt *psbt,
                                             size_t index, size_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    *written = p->required_lockheight != 0;
    return WALLY_OK;
}

int wally_psbt_set_input_utxo(struct wally_psbt *psbt, size_t index,
                              const struct wally_tx *utxo)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    unsigned char txhash[WALLY_TXHASH_LEN];
    struct wally_tx *new_utxo = NULL;
    bool fill_txid;
    int ret;

    if (!p)
        return WALLY_EINVAL;
    /* v2 with no previous txid: take it from the utxo once nothing can fail */
    fill_txid = utxo && psbt->version != PSBT_0 &&
                mem_is_zero(p->txhash, sizeof(p->txhash));
    if (fill_txid) {
        if (p->index >= utxo->num_outputs ||
            wally_tx_get_txid(utxo, txhash, sizeof(txhash)) != WALLY_OK)
            return WALLY_EINVAL;
    } else if (!psbt_validate_utxo(psbt, p, utxo))
        return WALLY_EINVAL;
#ifdef BUILD_ELEMENTS
    if (utxo && p->index < utxo->num_outputs &&
        (!pset_utxos_match(p->witness_utxo, &utxo->outputs[p->index]) ||
         !pset_check_explicit_proven(p, &utxo->outputs[p->index], 0)))
        return WALLY_EINVAL; /* Witness utxo mismatch or invalid proof */
#endif
    if (utxo && (ret = tx_clone_alloc(utxo, &new_utxo)) != WALLY_OK)
        return ret;
    if (fill_txid)
        memcpy(p->txhash, txhash, sizeof(p->txhash));
    wally_tx_free(p->utxo);
    p->utxo = new_utxo;
    return WALLY_OK;
}

PSBT_SET_S(input, witness_utxo, wally_tx_output)
int wally_psbt_set_input_witness_utxo_from_tx(struct wally_psbt *psbt, size_t index,
                                              const struct wally_tx *utxo, uint32_t utxo_index)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    return wally_psbt_input_set_witness_utxo_from_tx(p, utxo, utxo_index);
}
PSBT_SET_S(input, final_witness, wally_tx_witness_stack)
PSBT_SET_S(input, keypaths, wally_map)
PSBT_SET_S(input, signatures, wally_map)
int wally_psbt_add_input_signature(struct wally_psbt *psbt, size_t index,
                                   const unsigned char *pub_key, size_t pub_key_len,
                                   const unsigned char *sig, size_t sig_len)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    int ret;
    if (!p)
        return WALLY_EINVAL;
    ret = wally_psbt_input_add_signature(p, pub_key, pub_key_len, sig, sig_len);
    if (ret == WALLY_OK)
        psbt_signature_added(psbt, sig[sig_len - 1]);
    return ret;
}

PSBT_SET_S(input, unknowns, wally_map)
PSBT_SET_I(input, sighash, uint32_t, PSBT_0)
PSBT_SET_B(input, previous_txid, PSBT_2)
PSBT_SET_I(input, output_index, uint32_t, PSBT_2)
PSBT_SET_I(input, sequence, uint32_t, PSBT_2)
int wally_psbt_clear_input_sequence(struct wally_psbt *psbt, size_t index) {
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_input_clear_sequence(psbt_get_input(psbt, index));
}
PSBT_SET_I(input, required_locktime, uint32_t, PSBT_2)
int wally_psbt_clear_input_required_locktime(struct wally_psbt *psbt, size_t index) {
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_input_clear_required_locktime(psbt_get_input(psbt, index));
}
PSBT_SET_I(input, required_lockheight, uint32_t, PSBT_2)
int wally_psbt_clear_input_required_lockheight(struct wally_psbt *psbt, size_t index) {
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_input_clear_required_lockheight(psbt_get_input(psbt, index));
}
PSBT_FIELD(output, taproot_internal_key, PSBT_0)

#ifndef WALLY_ABI_NO_ELEMENTS
#ifndef BUILD_ELEMENTS
PSBT_GET_I_PSET(input, amount, uint64_t, PSBT_2)
int wally_psbt_has_input_amount(const struct wally_psbt *psbt, size_t index, size_t* written)
{
    if (written)
        *written = 0;
    return WALLY_EINVAL;
}
#else
int wally_psbt_get_input_amount(const struct wally_psbt *psbt, size_t index,
                                uint64_t *written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2 || !p->has_amount)
        return WALLY_EINVAL;
    *written = p->amount;
    return WALLY_OK;
}
int wally_psbt_has_input_amount(const struct wally_psbt *psbt, size_t index, size_t* written)
{
    struct wally_psbt_input *p = psbt_get_input(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2)
        return WALLY_EINVAL;
    *written = p->has_amount ? 1 : 0;
    return WALLY_OK;
}
#endif
int wally_psbt_clear_input_amount(struct wally_psbt *psbt, size_t index) {
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_input_clear_amount(psbt_get_input(psbt, index));
}
PSBT_GET_I_PSET(input, issuance_amount, uint64_t, PSBT_2)
PSBT_GET_I_PSET(input, inflation_keys, uint64_t, PSBT_2)
PSBT_GET_I_PSET(input, pegin_amount, uint64_t, PSBT_2)

PSBT_SET_I_PSET(input, amount, uint64_t, PSBT_2)
PSBT_SET_I_PSET(input, issuance_amount, uint64_t, PSBT_2)
PSBT_SET_I_PSET(input, inflation_keys, uint64_t, PSBT_2)
PSBT_SET_I_PSET(input, pegin_amount, uint64_t, PSBT_2)

PSBT_FIELD_PSET(input, amount_rangeproof, PSBT_2)
PSBT_FIELD_PSET(input, asset, PSBT_2)
PSBT_FIELD_PSET(input, asset_surjectionproof, PSBT_2)
PSBT_FIELD_PSET(input, issuance_amount_commitment, PSBT_2)
PSBT_FIELD_PSET(input, issuance_amount_rangeproof, PSBT_2)
PSBT_FIELD_PSET(input, issuance_blinding_nonce, PSBT_2)
PSBT_FIELD_PSET(input, issuance_asset_entropy, PSBT_2)
PSBT_FIELD_PSET(input, issuance_amount_blinding_rangeproof, PSBT_2)
PSBT_FIELD_PSET(input, pegin_claim_script, PSBT_2)
PSBT_FIELD_PSET(input, pegin_genesis_blockhash, PSBT_2)
PSBT_FIELD_PSET(input, pegin_txout_proof, PSBT_2)
PSBT_FIELD_PSET(input, inflation_keys_commitment, PSBT_2)
PSBT_FIELD_PSET(input, inflation_keys_rangeproof, PSBT_2)
PSBT_FIELD_PSET(input, inflation_keys_blinding_rangeproof, PSBT_2)
PSBT_FIELD_PSET(input, utxo_rangeproof, PSBT_2)

int wally_psbt_generate_input_explicit_proofs(
    struct wally_psbt *psbt, size_t index,
    uint64_t satoshi,
    const unsigned char *asset, size_t asset_len,
    const unsigned char *abf, size_t abf_len,
    const unsigned char *vbf, size_t vbf_len,
    const unsigned char *entropy, size_t entropy_len)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    size_t is_pset;
    int ret = wally_psbt_is_elements(psbt, &is_pset);
    if (ret != WALLY_OK || !is_pset) {
        ret = WALLY_EINVAL;
    } else {
        struct wally_psbt_input *inp = psbt_get_input(psbt, index);
        ret = wally_psbt_input_generate_explicit_proofs(inp, satoshi,
                                                        asset, asset_len,
                                                        abf, abf_len,
                                                        vbf, vbf_len,
                                                        entropy, entropy_len);
    }
    return ret;
#endif
}
#endif /* WALLY_ABI_NO_ELEMENTS */

PSBT_FIELD(output, redeem_script, PSBT_0)
PSBT_FIELD(output, witness_script, PSBT_0)
PSBT_GET_M(output, keypath)
PSBT_GET_M(output, unknown)
int wally_psbt_get_output_amount(const struct wally_psbt *psbt, size_t index,
                                 uint64_t *written)
{
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2 || !p->has_amount)
        return WALLY_EINVAL;
    *written = p->amount;
    return WALLY_OK;
}

int wally_psbt_has_output_amount(const struct wally_psbt *psbt, size_t index, size_t *written) {
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    *written = p->has_amount ? 1 : 0;
    return WALLY_OK;
}

int wally_psbt_get_output_script_len(const struct wally_psbt *psbt, size_t index,
                                     size_t *written) {
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (written)
        *written = 0;
    if (!p || !written)
        return WALLY_EINVAL;
    *written = psbt->version == PSBT_0 ? psbt->tx->outputs[index].script_len : p->script_len;
    return WALLY_OK;
}

int wally_psbt_get_output_script(const struct wally_psbt *psbt, size_t index,
                                 unsigned char *bytes_out, size_t len, size_t *written) {
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (written)
        *written = 0;
    if (!p || BYTES_INVALID(bytes_out, len) || !written)
        return WALLY_EINVAL;
    *written = psbt->version == PSBT_0 ? psbt->tx->outputs[index].script_len : p->script_len;
    if (bytes_out && *written <= len && *written)
        memcpy(bytes_out,
               psbt->version == PSBT_0 ? psbt->tx->outputs[index].script : p->script,
               *written);
    return WALLY_OK;
}

PSBT_SET_S(output, keypaths, wally_map)
PSBT_SET_S(output, unknowns, wally_map)
int wally_psbt_set_output_amount(struct wally_psbt *psbt, size_t index, uint64_t amount)
{
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    if (amount > WALLY_SATOSHI_MAX) {
        size_t is_pset;
        if (wally_psbt_is_elements(psbt, &is_pset) != WALLY_OK || !is_pset)
            return WALLY_EINVAL; /* Invalid BTC amount */
    }
    return wally_psbt_output_set_amount(psbt_get_output(psbt, index), amount);
}
int wally_psbt_clear_output_amount(struct wally_psbt *psbt, size_t index) {
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_output_clear_amount(psbt_get_output(psbt, index));
}
PSBT_SET_B(output, script, PSBT_2)

#ifndef WALLY_ABI_NO_ELEMENTS
PSBT_GET_I_PSET(output, blinder_index, uint32_t, PSBT_2)

int wally_psbt_has_output_blinder_index(const struct wally_psbt *psbt, size_t index, size_t *written) {
#ifndef BUILD_ELEMENTS
    if (written) *written = 0;
    return WALLY_ERROR;
#else
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (written) *written = 0;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    *written = p->has_blinder_index ? 1 : 0;
    return WALLY_OK;
#endif /* BUILD_ELEMENTS */
}

PSBT_SET_I_PSET(output, blinder_index, uint32_t, PSBT_2)

int wally_psbt_clear_output_blinder_index(struct wally_psbt *psbt, size_t index) {
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    if (!psbt || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_output_clear_blinder_index(psbt_get_output(psbt, index));
#endif /* BUILD_ELEMENTS */
}

PSBT_FIELD_PSET(output, value_commitment, PSBT_2)
PSBT_FIELD_PSET(output, asset, PSBT_2)
PSBT_FIELD_PSET(output, asset_commitment, PSBT_2)
PSBT_FIELD_PSET(output, value_rangeproof, PSBT_2)
PSBT_FIELD_PSET(output, asset_surjectionproof, PSBT_2)
PSBT_FIELD_PSET(output, blinding_public_key, PSBT_2)
PSBT_FIELD_PSET(output, ecdh_public_key, PSBT_2)
PSBT_FIELD_PSET(output, value_blinding_rangeproof, PSBT_2)
PSBT_FIELD_PSET(output, asset_blinding_surjectionproof, PSBT_2)

int wally_psbt_get_output_blinding_status(const struct wally_psbt *psbt, size_t index, uint32_t flags, size_t *written)
{
#ifndef BUILD_ELEMENTS
    if (written) *written = 0;
    return WALLY_ERROR;
#else
    struct wally_psbt_output *p = psbt_get_output(psbt, index);
    if (written) *written = WALLY_PSET_BLINDED_NONE;
    if (!p || !written || psbt->version != PSBT_2) return WALLY_EINVAL;
    return wally_psbt_output_get_blinding_status(p, flags, written);
#endif /* BUILD_ELEMENTS */
}
#endif /* WALLY_ABI_NO_ELEMENTS */

/*
 * Helper: build binary derivation path for a descriptor key.
 * Returns a malloc'd uint32_t array (caller frees). *path_len is set to the number of elements.
 */
static int psbt_descriptor_key_binary_path(
    const struct wally_descriptor *descriptor,
    size_t key_index,
    uint32_t multi_index, uint32_t child_num,
    uint32_t **path_out, size_t *path_len_out)
{
    const uint32_t child_flags = BIP32_FLAG_STR_WILDCARD | BIP32_FLAG_STR_BARE |
                                 BIP32_FLAG_STR_MULTIPATH;
    char *origin_str = NULL, *child_str = NULL;
    size_t origin_str_len = 0, child_str_len = 0;
    size_t origin_path_len = 0, child_path_len = 0, total_path_len = 0;
    uint32_t *path_buf = NULL, features;
    int ret;

    *path_out = NULL;
    *path_len_out = 0;

    /* Only ranged/multi-path keys use the child number/multi-path index */
    if ((ret = wally_descriptor_get_key_features(descriptor, key_index,
                                                 &features)) != WALLY_OK)
        return ret;
    if (!(features & WALLY_MS_IS_RANGED))
        child_num = 0;
    if (!(features & WALLY_MS_IS_MULTIPATH))
        multi_index = 0;

    /* Get origin path string (may be empty if no origin info) */
    ret = wally_descriptor_get_key_origin_path_str_len(descriptor, key_index,
                                                        &origin_str_len);
    if (ret != WALLY_OK)
        return ret;

    /* Get child path string length */
    ret = wally_descriptor_get_key_child_path_str_len(descriptor, key_index,
                                                       &child_str_len);
    if (ret != WALLY_OK)
        return ret;

    if (origin_str_len) {
        ret = wally_descriptor_get_key_origin_path_str(descriptor, key_index,
                                                        &origin_str);
        if (ret != WALLY_OK)
            goto done;
        ret = bip32_path_from_str_n_len(origin_str, origin_str_len,
                                        0, 0, BIP32_FLAG_STR_BARE, &origin_path_len);
        if (ret != WALLY_OK)
            goto done;
    }

    if (child_str_len) {
        ret = wally_descriptor_get_key_child_path_str(descriptor, key_index,
                                                       &child_str);
        if (ret != WALLY_OK)
            goto done;
        ret = bip32_path_from_str_n_len(child_str, child_str_len,
                                        child_num, multi_index, child_flags,
                                        &child_path_len);
        if (ret != WALLY_OK)
            goto done;
    }

    total_path_len = origin_path_len + child_path_len;
    if (!total_path_len) {
        ret = WALLY_OK;
        goto done;
    }

    if (!(path_buf = wally_malloc(total_path_len * sizeof(uint32_t)))) {
        ret = WALLY_ENOMEM;
        goto done;
    }

    if (origin_path_len && origin_str) {
        ret = bip32_path_from_str_n(origin_str, origin_str_len,
                                    0, 0, BIP32_FLAG_STR_BARE,
                                    path_buf, total_path_len, &origin_path_len);
        if (ret != WALLY_OK)
            goto done;
    }

    if (child_path_len && child_str) {
        ret = bip32_path_from_str_n(child_str, child_str_len,
                                    child_num, multi_index, child_flags,
                                    path_buf + origin_path_len,
                                    total_path_len - origin_path_len,
                                    &child_path_len);
        if (ret != WALLY_OK)
            goto done;
    }

    *path_out = path_buf;
    *path_len_out = origin_path_len + child_path_len;
    path_buf = NULL;

done:
    wally_free_string(origin_str);
    wally_free_string(child_str);
    wally_free(path_buf);
    return ret;
}

/* Populate TAP_BIP32_DERIVATION for the internal key and all keys in a tr()
 * descriptor's taptree. `leaf_paths`/`leaf_hashes` are the
 * taproot_leaf_paths/taproot_leaf_hashes maps of the PSBT input or output
 * being populated. A key can appear under several descriptor key indices
 * (e.g. once per leaf it is used in): its entry lists all of its leaves. */
/* A descriptor key's x-only pubkey and index, for sorting */
struct tap_key_ref {
    unsigned char xonly[EC_XONLY_PUBLIC_KEY_LEN];
    uint32_t index;
};

static int tap_key_ref_compare(const void *lhs, const void *rhs)
{
    const struct tap_key_ref *l = lhs, *r = rhs;
    int ret = memcmp(l->xonly, r->xonly, sizeof(l->xonly));
    if (!ret)
        ret = l->index < r->index ? -1 : l->index > r->index;
    return ret;
}

static int psbt_populate_taproot_keypaths_from_descriptor(
    struct wally_map *leaf_paths, struct wally_map *leaf_hashes,
    const struct wally_descriptor *descriptor,
    uint32_t multi_index, uint32_t child_num)
{
    uint32_t num_leaves = 0, num_desc_keys = 0, leaf_idx, key_idx, i;
    unsigned char fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    struct tap_key_ref *keys = NULL;
    /* Per descriptor key: its canonical index (the first index with the
     * same x-only pubkey), the last leaf counted for it, and the start and
     * end of its leaf hashes in hash_buf */
    uint32_t *canonical = NULL, *last_leaf = NULL, *starts = NULL, *ends = NULL;
    uint32_t *leaf_keys = NULL, *leaf_starts = NULL; /* Each leaf's key indices */
    unsigned char *all_leaf_hashes = NULL, *hash_buf = NULL;
    uint32_t *path_buf = NULL;
    size_t path_len = 0, max_leaf_hashes, num_leaf_keys = 0, num_hashes = 0, pos;
    int ret = WALLY_OK;

    if ((ret = wally_descriptor_get_taproot_num_leaves(descriptor, &num_leaves)) != WALLY_OK)
        return ret;
    if ((ret = wally_descriptor_get_num_keys(descriptor, &num_desc_keys)) != WALLY_OK)
        return ret;
    /* A key appears at most once per leaf */
    max_leaf_hashes = PSBT_TAPLEAF_HASHES_MAX_LEN / SHA256_LEN;
    if (num_leaves < max_leaf_hashes)
        max_leaf_hashes = num_leaves;
    /* Heap-allocate the scratch buffers to keep them off the (small, on
     * embedded targets) stack; they hold public data only. */
    keys = array_calloc(num_desc_keys, sizeof(*keys));
    canonical = array_calloc(num_desc_keys, sizeof(*canonical));
    last_leaf = array_calloc(num_desc_keys, sizeof(*last_leaf));
    starts = array_calloc(num_desc_keys, sizeof(*starts));
    ends = array_calloc(num_desc_keys, sizeof(*ends));
    leaf_starts = array_calloc(num_leaves + 1, sizeof(*leaf_starts));
    if (!keys || !canonical || !last_leaf || !starts || !ends || !leaf_starts) {
        ret = WALLY_ENOMEM;
        goto done;
    }

    /* Get the x-only pubkey of every key, to match keys across indices:
     * the same key may appear under several indices (e.g. in several
     * leaves). Sort to find duplicates, and map each to its first index. */
    for (key_idx = 0; key_idx < num_desc_keys; key_idx++) {
        keys[key_idx].index = key_idx;
        ret = descriptor_get_key_xonly_public_key(descriptor, key_idx,
                                                  multi_index, child_num,
                                                  keys[key_idx].xonly,
                                                  EC_XONLY_PUBLIC_KEY_LEN);
        if (ret != WALLY_OK)
            goto done;
    }
    qsort(keys, num_desc_keys, sizeof(*keys), tap_key_ref_compare);
    for (i = 0; i < num_desc_keys; i++) {
        if (!i || memcmp(keys[i - 1].xonly, keys[i].xonly, EC_XONLY_PUBLIC_KEY_LEN))
            key_idx = keys[i].index; /* First index of this key */
        canonical[keys[i].index] = key_idx;
    }

    /* Compute each leaf's tapleaf hash and collect its keys once here,
     * rather than once per key that appears in it: both are O(the leaf's
     * size), so doing them per key made population quadratic (or worse)
     * in the key count. */
    if (num_leaves) {
        all_leaf_hashes = array_calloc(num_leaves, SHA256_LEN);
        if (!all_leaf_hashes) {
            ret = WALLY_ENOMEM;
            goto done;
        }
        for (leaf_idx = 0; leaf_idx < num_leaves; leaf_idx++) {
            size_t num_keys = 0;
            ret = wally_descriptor_get_taproot_leaf_hash(
                descriptor, leaf_idx, multi_index, child_num, 0,
                all_leaf_hashes + leaf_idx * SHA256_LEN, SHA256_LEN);
            if (ret == WALLY_OK)
                ret = descriptor_get_taproot_leaf_key_indices(descriptor, leaf_idx,
                                                              NULL, 0, &num_keys);
            if (ret != WALLY_OK)
                goto done;
            leaf_starts[leaf_idx] = (uint32_t)num_leaf_keys;
            num_leaf_keys += num_keys;
        }
        leaf_starts[num_leaves] = (uint32_t)num_leaf_keys;
        if (!(leaf_keys = array_calloc(num_leaf_keys ? num_leaf_keys : 1, sizeof(*leaf_keys)))) {
            ret = WALLY_ENOMEM;
            goto done;
        }
        for (leaf_idx = 0; leaf_idx < num_leaves; leaf_idx++) {
            const size_t num_keys = leaf_starts[leaf_idx + 1] - leaf_starts[leaf_idx];
            size_t written = 0;
            ret = descriptor_get_taproot_leaf_key_indices(descriptor, leaf_idx,
                                                          leaf_keys + leaf_starts[leaf_idx],
                                                          num_keys, &written);
            if (ret == WALLY_OK && written != num_keys)
                ret = WALLY_EINVAL; /* Shouldn't happen */
            if (ret != WALLY_OK)
                goto done;
        }
    }

    /* Count the leaves each key participates in (each leaf once, under the
     * key's canonical index), then lay out their hashes contiguously */
    for (pos = 0; pos < num_leaf_keys; pos++) {
        if (leaf_keys[pos] >= num_desc_keys) {
            ret = WALLY_EINVAL;
            goto done;
        }
        leaf_keys[pos] = canonical[leaf_keys[pos]];
    }
    for (key_idx = 0; key_idx < num_desc_keys; key_idx++)
        last_leaf[key_idx] = 0xffffffffu;
    for (leaf_idx = 0; leaf_idx < num_leaves; leaf_idx++)
        for (pos = leaf_starts[leaf_idx]; pos < leaf_starts[leaf_idx + 1]; pos++) {
            key_idx = leaf_keys[pos];
            if (last_leaf[key_idx] == leaf_idx)
                continue; /* Count each leaf once */
            last_leaf[key_idx] = leaf_idx;
            if (++ends[key_idx] > max_leaf_hashes) {
                ret = WALLY_EINVAL; /* Too many leaf hashes */
                goto done;
            }
        }
    for (key_idx = 0; key_idx < num_desc_keys; key_idx++) {
        starts[key_idx] = (uint32_t)num_hashes;
        num_hashes += ends[key_idx];
        ends[key_idx] = starts[key_idx]; /* Reset to the write cursor */
        last_leaf[key_idx] = 0xffffffffu;
    }
    if (!(hash_buf = array_calloc(num_hashes ? num_hashes : 1, SHA256_LEN))) {
        ret = WALLY_ENOMEM;
        goto done;
    }
    for (leaf_idx = 0; leaf_idx < num_leaves; leaf_idx++)
        for (pos = leaf_starts[leaf_idx]; pos < leaf_starts[leaf_idx + 1]; pos++) {
            key_idx = leaf_keys[pos];
            if (last_leaf[key_idx] == leaf_idx)
                continue; /* Add each leaf once */
            last_leaf[key_idx] = leaf_idx;
            memcpy(hash_buf + ends[key_idx]++ * SHA256_LEN,
                   all_leaf_hashes + leaf_idx * SHA256_LEN, SHA256_LEN);
        }

    for (key_idx = 0; key_idx < num_desc_keys; key_idx++) {
        const unsigned char *xonly_pub, *key_hashes;
        size_t num_leaf_hashes;

        if (canonical[key_idx] != key_idx)
            continue; /* Already added under an earlier key index */
        num_leaf_hashes = ends[key_idx] - starts[key_idx];
        key_hashes = num_leaf_hashes ? hash_buf + starts[key_idx] * SHA256_LEN : NULL;

        if (!num_leaf_hashes) {
            /* BIP-371: the internal key (key 0) is listed without leaf
             * hashes. musig() internal keys are handled by
             * wally_psbt_populate_musig2_from_descriptor */
            uint32_t key_features;
            if (key_idx)
                continue; /* Not in any leaf and not the internal key */
            ret = wally_descriptor_get_key_features(descriptor, key_idx, &key_features);
            if (ret != WALLY_OK)
                goto done;
            if (key_features & WALLY_MS_IS_MUSIG)
                continue;
        }

        /* Get fingerprint (use zeros if no origin info) */
        memset(fingerprint, 0, sizeof(fingerprint));
        (void)wally_descriptor_get_key_origin_fingerprint(descriptor, key_idx,
                                                           fingerprint, sizeof(fingerprint));
        /* Ignore error - if no origin, zeros are used */

        /* Get full binary derivation path */
        wally_free(path_buf);
        path_buf = NULL;
        path_len = 0;
        ret = psbt_descriptor_key_binary_path(descriptor, key_idx, multi_index, child_num,
                                              &path_buf, &path_len);
        if (ret != WALLY_OK)
            goto done;

        /* Add TAP_BIP32_DERIVATION entry (as per ADD_TAP_KEYPATH) */
        for (i = 0; i < num_desc_keys && keys[i].index != key_idx; i++)
            ;
        xonly_pub = keys[i].xonly;
        ret = map_leaf_hashes_verify(xonly_pub, EC_XONLY_PUBLIC_KEY_LEN,
                                     key_hashes, num_leaf_hashes * SHA256_LEN);
        if (ret == WALLY_OK)
            ret = wally_map_keypath_add(leaf_paths, xonly_pub, EC_XONLY_PUBLIC_KEY_LEN,
                                        fingerprint, sizeof(fingerprint),
                                        path_buf, path_len);
        if (ret == WALLY_OK)
            /* The key may already be present without its leaf hashes, e.g.
             * from wally_psbt_populate_musig2_from_descriptor */
            ret = combine_leaf_hashes(leaf_hashes, xonly_pub, EC_XONLY_PUBLIC_KEY_LEN,
                                      key_hashes, num_leaf_hashes * SHA256_LEN);
        if (ret != WALLY_OK)
            goto done;
    }

done:
    wally_free(keys);
    wally_free(canonical);
    wally_free(last_leaf);
    wally_free(starts);
    wally_free(ends);
    wally_free(leaf_keys);
    wally_free(leaf_starts);
    wally_free(all_leaf_hashes);
    wally_free(hash_buf);
    wally_free(path_buf);
    return ret;
}

/* Fetch the internal key of a tr() descriptor. This is always key index 0,
 * including for ct() descriptors, since blinding keys are not indexed keys.
 * The result is returned as an extended key whose x-only public key is
 * pub_key + 1 (for bare x-only keys, pub_key[0] is zero, not a parity byte).
 * rawtr() is rejected: its key is the output key, not an internal key.
 */
static int descriptor_get_taproot_internal_key(
    const struct wally_descriptor *descriptor,
    uint32_t multi_index, uint32_t child_num, struct ext_key *output)
{
    uint32_t features;
    int ret = wally_descriptor_get_features(descriptor, &features);

    if (ret != WALLY_OK)
        return ret;
    if ((features & (WALLY_MS_IS_TAPROOT | WALLY_MS_IS_RAW_EXPR)) != WALLY_MS_IS_TAPROOT)
        return WALLY_EINVAL; /* Not a tr() descriptor */
    return wally_descriptor_derive_bip32_key(descriptor, 0, 0, multi_index,
                                             child_num,
                                             BIP32_FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH,
                                             output);
}

/* Check that a Bitcoin descriptor is used with a PSBT and an Elements
 * descriptor with a PSET */
static int descriptor_psbt_network_check(const struct wally_psbt *psbt,
                                         const struct wally_descriptor *descriptor)
{
    uint32_t features;
    size_t is_pset;
    int ret = wally_descriptor_get_features(descriptor, &features);
    if (ret == WALLY_OK)
        ret = wally_psbt_is_elements(psbt, &is_pset);
    if (ret == WALLY_OK && !(features & WALLY_MS_IS_ELEMENTS) != !is_pset)
        ret = WALLY_EINVAL; /* Bitcoin/Elements descriptor/PSBT mismatch */
    return ret;
}

int wally_psbt_input_populate_taproot_from_descriptor(
    struct wally_psbt *psbt, size_t index,
    const struct wally_descriptor *descriptor,
    uint32_t multi_index, uint32_t child_num, uint32_t flags)
{
    const size_t ctrl_block_len = 1 + EC_XONLY_PUBLIC_KEY_LEN +
                                  WALLY_DESCRIPTOR_TAPTREE_MAX_DEPTH * SHA256_LEN;
    struct wally_psbt_input *inp;
    struct ext_key internal_key;
    unsigned char *ctrl_block = NULL;
    unsigned char *leaf_script = NULL;
    unsigned char merkle_root[SHA256_LEN];
    uint32_t num_leaves = 0, leaf_idx;
    size_t ctrl_len, script_len;
    int ret;

    if (!psbt || !descriptor || flags)
        return WALLY_EINVAL;
    if (!(inp = psbt_get_input(psbt, index)))
        return WALLY_EINVAL;
    if ((ret = descriptor_psbt_network_check(psbt, descriptor)) != WALLY_OK)
        return ret;

    /* Heap-allocate the control block scratch to keep it off the (small,
     * on embedded targets) stack; it holds public data only. */
    if (!(ctrl_block = wally_malloc(ctrl_block_len)))
        return WALLY_ENOMEM;

    ret = descriptor_get_taproot_internal_key(descriptor, multi_index, child_num,
                                              &internal_key);
    if (ret == WALLY_OK)
        ret = wally_psbt_input_set_taproot_internal_key(inp, internal_key.pub_key + 1,
                                                        EC_XONLY_PUBLIC_KEY_LEN);
    wally_clear(&internal_key, sizeof(internal_key));
    if (ret != WALLY_OK)
        goto done;

    ret = wally_descriptor_get_taproot_num_leaves(descriptor, &num_leaves);
    if (ret != WALLY_OK)
        goto done;

    /* TAP_MERKLE_ROOT is only set when the descriptor has a taptree */
    if (num_leaves > 0) {
        ret = wally_descriptor_get_taproot_merkle_root(descriptor, multi_index, child_num, 0,
                                                        merkle_root, sizeof(merkle_root));
        if (ret != WALLY_OK)
            goto done;
        ret = map_field_set(&inp->psbt_fields, PSBT_IN_TAP_MERKLE_ROOT,
                             merkle_root, sizeof(merkle_root));
        if (ret != WALLY_OK)
            goto done;
    }

    /* Add TAP_LEAF_SCRIPT for each leaf */
    for (leaf_idx = 0; leaf_idx < num_leaves; leaf_idx++) {
        ctrl_len = 0;
        script_len = 0;

        /* Get control block (query size first) */
        ret = wally_descriptor_get_taproot_control_block(descriptor, leaf_idx,
                multi_index, child_num, 0,
                NULL, 0, &ctrl_len);
        if (ret != WALLY_OK)
            goto done;
        if (ctrl_len > ctrl_block_len) {
            ret = WALLY_EINVAL;
            goto done;
        }
        ret = wally_descriptor_get_taproot_control_block(descriptor, leaf_idx,
                multi_index, child_num, 0,
                ctrl_block, ctrl_len, &ctrl_len);
        if (ret != WALLY_OK)
            goto done;

        /* Get leaf script (query size first, then allocate dynamically) */
        ret = wally_descriptor_get_taproot_leaf_script_len(descriptor, leaf_idx,
                multi_index, child_num, 0, &script_len);
        if (ret != WALLY_OK)
            goto done;
        leaf_script = wally_malloc(script_len ? script_len : 1);
        if (!leaf_script) {
            ret = WALLY_ENOMEM;
            goto done;
        }
        ret = wally_descriptor_get_taproot_leaf_script(descriptor, leaf_idx,
                multi_index, child_num, 0,
                leaf_script, script_len, &script_len);
        if (ret != WALLY_OK)
            goto done;

        /* Ignore existing leaves, so that populating again succeeds */
        ret = map_add(&inp->taproot_leaf_scripts, ctrl_block, ctrl_len,
                      leaf_script, script_len, false, true);
        wally_free(leaf_script);
        leaf_script = NULL;
        if (ret != WALLY_OK)
            goto done;
    }

    /* Add TAP_BIP32_DERIVATION for the internal key and each taptree key */
    ret = psbt_populate_taproot_keypaths_from_descriptor(&inp->taproot_leaf_paths,
                                                         &inp->taproot_leaf_hashes,
                                                         descriptor,
                                                         multi_index, child_num);

done:
    wally_free(leaf_script);
    wally_free(ctrl_block);
    return ret;
}

int wally_psbt_output_populate_taproot_from_descriptor(
    struct wally_psbt *psbt, size_t index,
    const struct wally_descriptor *descriptor,
    uint32_t multi_index, uint32_t child_num, uint32_t flags)
{
    struct wally_psbt_output *outp;
    struct ext_key internal_key;
    int ret;

    if (!psbt || !descriptor || flags)
        return WALLY_EINVAL;
    if (!(outp = psbt_get_output(psbt, index)))
        return WALLY_EINVAL;
    if ((ret = descriptor_psbt_network_check(psbt, descriptor)) != WALLY_OK)
        return ret;

    /* Set TAP_INTERNAL_KEY */
    ret = descriptor_get_taproot_internal_key(descriptor, multi_index, child_num,
                                              &internal_key);
    if (ret == WALLY_OK)
        ret = wally_psbt_output_set_taproot_internal_key(outp, internal_key.pub_key + 1,
                                                         EC_XONLY_PUBLIC_KEY_LEN);
    wally_clear(&internal_key, sizeof(internal_key));
    if (ret == WALLY_OK) {
        /* Add TAP_BIP32_DERIVATION for the internal key and each taptree key */
        ret = psbt_populate_taproot_keypaths_from_descriptor(&outp->taproot_leaf_paths,
                                                             &outp->taproot_leaf_hashes,
                                                             descriptor,
                                                             multi_index, child_num);
    }
    return ret;
}

#ifndef BUILD_STANDARD_SECP

static int pubkey_cmp(const void *a, const void *b)
{
    return memcmp(a, b, EC_PUBLIC_KEY_LEN);
}

int wally_psbt_populate_musig2_from_descriptor(
    struct wally_psbt *psbt,
    const struct wally_descriptor *descriptor,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags)
{
    unsigned char spk[WALLY_SCRIPTPUBKEY_P2TR_LEN];
    bool have_spk = false;
    uint32_t num_keys, features;
    size_t musig_idx;
    int ret = WALLY_OK;

    if (!psbt || !descriptor || flags)
        return WALLY_EINVAL;
    if ((ret = descriptor_psbt_network_check(psbt, descriptor)) != WALLY_OK)
        return ret;

    ret = wally_descriptor_get_num_keys(descriptor, &num_keys);
    if (ret != WALLY_OK)
        return ret;

    for (musig_idx = 0; musig_idx < num_keys && ret == WALLY_OK; ++musig_idx) {
        unsigned char *raw_pubkeys = NULL, *sorted_pubkeys = NULL;
        unsigned char agg_xonly[EC_XONLY_PUBLIC_KEY_LEN];
        unsigned char agg_comp[EC_PUBLIC_KEY_LEN];
        struct wally_musig_keyagg_cache *cache = NULL;
        unsigned char *fps = NULL;
        uint32_t **paths = NULL;
        size_t *path_lens = NULL;
        size_t n_participants = 0, j, k;

        features = 0;
        ret = wally_descriptor_get_key_features(descriptor, musig_idx, &features);
        if (ret != WALLY_OK)
            break;
        if (!(features & WALLY_MS_IS_MUSIG))
            continue;

        /* Derive the descriptor's scriptPubKey for this child number, to
         * match against the PSBTs input/output scripts below. musig() is
         * only valid inside tr(), so the script is always P2TR. */
        if (!have_spk) {
            size_t written = 0;
            ret = wally_descriptor_to_script(descriptor, 0, 0, 0, multi_index,
                                             child_num, 0, spk, sizeof(spk), &written);
            if (ret == WALLY_OK && written != sizeof(spk))
                ret = WALLY_EINVAL;
            if (ret != WALLY_OK)
                break;
            have_spk = true;
        }

        /* Collect participant pubkeys */
        ret = wally_descriptor_get_musig_num_participants(
            descriptor, musig_idx, &n_participants);
        if (ret != WALLY_OK)
            break;
        if (n_participants < 2) {
            ret = WALLY_EINVAL;
            break;
        }

        raw_pubkeys = array_calloc(n_participants, EC_PUBLIC_KEY_LEN);
        sorted_pubkeys = array_calloc(n_participants, EC_PUBLIC_KEY_LEN);
        fps = array_calloc(n_participants, BIP32_KEY_FINGERPRINT_LEN);
        paths = array_calloc(n_participants, sizeof(uint32_t *));
        path_lens = array_calloc(n_participants, sizeof(size_t));
        if (!raw_pubkeys || !sorted_pubkeys || !fps || !paths || !path_lens) {
            ret = WALLY_ENOMEM;
            goto free_bufs;
        }

        /* Derive each participant's pubkey and key path. These depend only
         * on the participant, not the input, so are derived once here. */
        for (k = 0; k < n_participants && ret == WALLY_OK; ++k)
            ret = descriptor_get_musig_participant_keypath(
                descriptor, musig_idx, k, multi_index, child_num,
                raw_pubkeys + k * EC_PUBLIC_KEY_LEN, EC_PUBLIC_KEY_LEN,
                fps + k * BIP32_KEY_FINGERPRINT_LEN, BIP32_KEY_FINGERPRINT_LEN,
                &paths[k], &path_lens[k]);
        if (ret != WALLY_OK)
            goto free_bufs;

        /* Sort participant pubkeys for aggregation (BIP-390) */
        memcpy(sorted_pubkeys, raw_pubkeys, n_participants * EC_PUBLIC_KEY_LEN);
        qsort(sorted_pubkeys, n_participants, EC_PUBLIC_KEY_LEN, pubkey_cmp);

        /* Compute aggregate pubkeys */
        ret = wally_musig_pubkey_agg(sorted_pubkeys,
                                     n_participants * EC_PUBLIC_KEY_LEN,
                                     agg_xonly, sizeof(agg_xonly), &cache);
        if (ret != WALLY_OK)
            goto free_bufs;

        ret = wally_musig_pubkey_get(cache, agg_comp, sizeof(agg_comp));
        wally_musig_keyagg_cache_free(cache);
        cache = NULL;
        if (ret != WALLY_OK)
            goto free_bufs;

        /* The aggregate must be the descriptors taproot internal key. It is
         * not for BIP-390 aggregate-then-derive musig(k1,k2)/path expressions,
         * whose signing needs BIP-328 tweaks that we do not yet support:
         * reject them rather than populate an internal key we cannot sign. */
        {
            struct ext_key internal_key;
            ret = descriptor_get_taproot_internal_key(descriptor, multi_index,
                                                      child_num, &internal_key);
            if (ret == WALLY_OK &&
                memcmp(internal_key.pub_key + 1, agg_xonly, sizeof(agg_xonly)))
                ret = WALLY_EINVAL; /* Aggregate-then-derive: unsupported */
            wally_clear(&internal_key, sizeof(internal_key));
        }
        if (ret != WALLY_OK)
            goto free_bufs;

        /* Populate only inputs spending this descriptor's scriptPubKey */
        for (j = 0; j < psbt->num_inputs && ret == WALLY_OK; ++j) {
            struct wally_psbt_input *inp = &psbt->inputs[j];

            if (!inp->witness_utxo ||
                inp->witness_utxo->script_len != sizeof(spk) ||
                memcmp(inp->witness_utxo->script, spk, sizeof(spk)))
                continue; /* Input does not spend this descriptor */

            ret = wally_psbt_input_add_musig2_participant_pubkeys(
                inp, agg_comp, EC_PUBLIC_KEY_LEN,
                sorted_pubkeys, n_participants * EC_PUBLIC_KEY_LEN);
            if (ret != WALLY_OK)
                break;

            ret = wally_psbt_input_set_taproot_internal_key(
                inp, agg_xonly, EC_XONLY_PUBLIC_KEY_LEN);
            if (ret != WALLY_OK)
                break;

            for (k = 0; k < n_participants && ret == WALLY_OK; ++k) {
                const unsigned char *xonly = raw_pubkeys + k * EC_PUBLIC_KEY_LEN + 1;

                ret = wally_psbt_input_taproot_keypath_add(
                    inp,
                    xonly, EC_XONLY_PUBLIC_KEY_LEN,
                    NULL, 0,
                    fps + k * BIP32_KEY_FINGERPRINT_LEN, BIP32_KEY_FINGERPRINT_LEN,
                    paths[k], path_lens[k]);
            }
        }
        if (ret != WALLY_OK)
            goto free_bufs;

        /* Populate only outputs paying to this descriptor's scriptPubKey */
        for (j = 0; j < psbt->num_outputs && ret == WALLY_OK; ++j) {
            struct wally_psbt_output *out = &psbt->outputs[j];
            const unsigned char *out_script = out->script;
            size_t out_script_len = out->script_len;

            if (psbt->version == PSBT_0 && psbt->tx && j < psbt->tx->num_outputs) {
                out_script = psbt->tx->outputs[j].script;
                out_script_len = psbt->tx->outputs[j].script_len;
            }
            if (!out_script || out_script_len != sizeof(spk) ||
                memcmp(out_script, spk, sizeof(spk)))
                continue; /* Output does not pay to this descriptor */

            ret = wally_psbt_output_add_musig2_participant_pubkeys(
                out, agg_comp, EC_PUBLIC_KEY_LEN,
                sorted_pubkeys, n_participants * EC_PUBLIC_KEY_LEN);
        }

free_bufs:
        if (paths)
            for (k = 0; k < n_participants; ++k)
                wally_free(paths[k]);
        wally_free(fps);
        wally_free(paths);
        wally_free(path_lens);
        wally_free(raw_pubkeys);
        wally_free(sorted_pubkeys);
    }
    return ret;
}

/* Compute the sighash that a MuSig2 signature for input `index` commits to.
 * Returns WALLY_EINVAL if the PSBT lacks a complete transaction or the
 * UTXO/script data needed to compute the sighash. */
static int musig2_input_sighash(struct wally_psbt *psbt, size_t index,
                                unsigned char *sighash, size_t sighash_len)
{
    unsigned char p2pkh[WALLY_SCRIPTPUBKEY_P2PKH_LEN];
    const unsigned char *script = NULL, *scriptcode = NULL;
    size_t script_len = 0, scriptcode_len = 0;
    struct wally_tx *tx = NULL;
    bool is_pset;
    int ret;

    ret = psbt_build_tx(psbt, &tx, &is_pset, false);
    if (ret == WALLY_OK) {
        ret = get_signing_script(psbt, index, &script, &script_len);
        if (ret == WALLY_OK)
            ret = get_scriptcode(psbt, index, p2pkh, sizeof(p2pkh),
                                 script, script_len, &scriptcode, &scriptcode_len);
        if (ret == WALLY_OK)
            ret = wally_psbt_get_input_signature_hash(psbt, index, tx,
                                                      scriptcode, scriptcode_len,
                                                      0, sighash, sighash_len);
        wally_tx_free(tx);
    }
    return ret; /* EINVAL if data is missing, ERROR if hashing failed */
}

int wally_psbt_musig2_add_nonce(
    struct wally_psbt *psbt,
    size_t index,
    const unsigned char *session_secrand32,
    size_t session_secrand_len,
    const unsigned char *seckey,
    size_t seckey_len,
    const unsigned char *pubkey33,
    size_t pubkey33_len,
    const unsigned char *agg_pubkey,
    size_t agg_pubkey_len,
    const unsigned char *leaf_hash,
    size_t leaf_hash_len,
    const struct wally_musig_keyagg_cache *keyagg_cache,
    uint32_t flags,
    struct wally_musig_secnonce **secnonce_out)
{
    struct wally_musig_secnonce *secnonce = NULL;
    struct wally_musig_pubnonce *pubnonce = NULL;
    const struct wally_map_item *pubkeys_item;
    unsigned char sighash[SHA256_LEN];
    unsigned char pubnonce_bytes[WALLY_MUSIG_PUBNONCE_LEN];
    size_t existing = 0, i;
    int ret;

    if (secnonce_out)
        *secnonce_out = NULL;
    if (!psbt || index >= psbt->num_inputs)
        return WALLY_EINVAL;
    if (!session_secrand32 || session_secrand_len != 32)
        return WALLY_EINVAL;
    if (seckey && seckey_len != EC_PRIVATE_KEY_LEN)
        return WALLY_EINVAL;
    if (!seckey && seckey_len != 0)
        return WALLY_EINVAL;
    if (!pubkey33 || pubkey33_len != EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    if (!agg_pubkey || agg_pubkey_len != EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    if (leaf_hash && leaf_hash_len != SHA256_LEN)
        return WALLY_EINVAL;
    if (!leaf_hash && leaf_hash_len != 0)
        return WALLY_EINVAL;
    if (leaf_hash)
        return WALLY_EINVAL; /* Script-path MuSig2 not yet supported (would sign a key-path BIP-341 sighash) */
    if (flags)
        return WALLY_EINVAL;
    if (!secnonce_out)
        return WALLY_EINVAL;

    /* Verify the signer is a registered participant for this aggregate key */
    pubkeys_item = wally_map_get(&psbt->inputs[index].musig2_pubkeys,
                                 agg_pubkey, agg_pubkey_len);
    if (!pubkeys_item || !pubkeys_item->value ||
        pubkeys_item->value_len < EC_PUBLIC_KEY_LEN * 2 ||
        pubkeys_item->value_len % EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    for (i = 0; i < pubkeys_item->value_len; i += EC_PUBLIC_KEY_LEN)
        if (!memcmp(pubkeys_item->value + i, pubkey33, EC_PUBLIC_KEY_LEN))
            break;
    if (i >= pubkeys_item->value_len)
        return WALLY_EINVAL; /* Signer is not in the participant set */

    /* Nonce reuse prevention: reject if a pubnonce already exists */
    ret = wally_psbt_input_find_musig2_pubnonce(
        &psbt->inputs[index],
        pubkey33, pubkey33_len,
        agg_pubkey, agg_pubkey_len,
        leaf_hash, leaf_hash_len,
        &existing);
    if (ret != WALLY_OK)
        return ret;
    if (existing)
        return WALLY_ERROR;

    /* Bind the nonce to the sighash being signed. Without it, inputs given
     * the same session randomness would get the same nonce, so fail instead */
    ret = musig2_input_sighash(psbt, index, sighash, sizeof(sighash));
    if (ret != WALLY_OK)
        goto done;

    /* Generate the nonce pair */
    ret = wally_musig_nonce_gen(session_secrand32, session_secrand_len,
                                seckey, seckey_len,
                                pubkey33, pubkey33_len,
                                keyagg_cache,
                                sighash, sizeof(sighash),
                                NULL, 0,
                                &secnonce, &pubnonce);
    if (ret != WALLY_OK)
        goto done;

    /* Serialize the public nonce to bytes */
    ret = wally_musig_pubnonce_serialize(pubnonce, pubnonce_bytes, sizeof(pubnonce_bytes));
    if (ret != WALLY_OK)
        goto done;

    /* Store the serialized pubnonce in the PSBT */
    ret = wally_psbt_input_add_musig2_pubnonce(
        &psbt->inputs[index],
        pubkey33, pubkey33_len,
        agg_pubkey, agg_pubkey_len,
        leaf_hash, leaf_hash_len,
        pubnonce_bytes, sizeof(pubnonce_bytes));
    if (ret != WALLY_OK)
        goto done;

    /* Transfer secnonce ownership to caller */
    *secnonce_out = secnonce;
    secnonce = NULL;

done:
    wally_musig_pubnonce_free(pubnonce);
    if (secnonce)
        wally_musig_secnonce_free(secnonce);
    wally_clear(sighash, sizeof(sighash));
    return ret;
}

/* For a key-path taproot MuSig2 spend the aggregated signature must verify
 * against the BIP-341 tweaked output key Q = P + H_TapTweak(P, merkle_root)*G,
 * not the internal aggregate key P. secp256k1 applies such an output tweak via
 * the keyagg cache, so we sign with a tweaked *copy* of the caller's cache,
 * leaving the caller's cache untouched. Q must be the output key of the UTXO
 * being spent: a signature under any other key does not spend the input, e.g.
 * if TAP_MERKLE_ROOT is missing or wrong, or the aggregate key is not the
 * internal key of this input. On success *out is the tweaked cache
 * (caller must free) for the key-path case, or NULL for the script-path case
 * (leaf_hash set), where the leaf script commits to the aggregate key directly
 * and no output tweak is applied. */
static int musig2_get_signing_cache(
    const struct wally_psbt *psbt, size_t index,
    const struct wally_musig_keyagg_cache *keyagg_cache,
    const unsigned char *leaf_hash,
    struct wally_musig_keyagg_cache **out)
{
    unsigned char cache_bytes[WALLY_MUSIG_KEYAGG_CACHE_LEN];
    unsigned char agg_pk[EC_PUBLIC_KEY_LEN];
    unsigned char tweak[SHA256_LEN];
    unsigned char tweaked_pk[EC_PUBLIC_KEY_LEN];
    const struct wally_map_item *mr;
    const unsigned char *merkle_root, *script;
    struct wally_musig_keyagg_cache *copy = NULL;
    size_t script_len;
    uint32_t tweak_flags = 0;
    int ret;

    *out = NULL;
    if (leaf_hash)
        return WALLY_OK; /* Script-path: sign under the aggregate key, no output tweak */

    mr = wally_map_get_integer(&psbt->inputs[index].psbt_fields,
                               PSBT_IN_TAP_MERKLE_ROOT);
    if (mr && mr->value_len != SHA256_LEN)
        return WALLY_EINVAL;
    merkle_root = mr ? mr->value : NULL;

#ifdef BUILD_ELEMENTS
    {
        size_t is_pset = 0;
        if (wally_psbt_is_elements(psbt, &is_pset) == WALLY_OK && is_pset)
            tweak_flags = EC_FLAG_ELEMENTS;
    }
#endif

    /* P = the aggregate (internal) key held in the cache */
    ret = wally_musig_pubkey_get(keyagg_cache, agg_pk, sizeof(agg_pk));
    if (ret == WALLY_OK)
        ret = get_bip341_tweak(agg_pk, sizeof(agg_pk), merkle_root, tweak_flags,
                               tweak, sizeof(tweak));
    /* Copy the cache (serialize+parse) so the caller's cache is not mutated */
    if (ret == WALLY_OK)
        ret = wally_musig_keyagg_cache_serialize(keyagg_cache, cache_bytes,
                                                 sizeof(cache_bytes));
    if (ret == WALLY_OK)
        ret = wally_musig_keyagg_cache_parse(cache_bytes, sizeof(cache_bytes), &copy);
    if (ret == WALLY_OK)
        ret = wally_musig_pubkey_xonly_tweak_add(copy, tweak, sizeof(tweak),
                                                 tweaked_pk, sizeof(tweaked_pk));
    if (ret == WALLY_OK)
        ret = get_signing_script(psbt, index, &script, &script_len);
    if (ret == WALLY_OK &&
        (!script || !scriptpubkey_is_p2tr(script, script_len) ||
         memcmp(tweaked_pk + 1, script + 2, EC_XONLY_PUBLIC_KEY_LEN)))
        ret = WALLY_EINVAL; /* Not the key of the output being spent */
    if (ret == WALLY_OK)
        *out = copy;
    else
        wally_musig_keyagg_cache_free(copy);
    return ret;
}

/* Create a MuSig2 signing session for input `index`: look up the participant
 * list for `agg_pubkey` (verifying that `pubkey33` is a member, if given),
 * collect and aggregate all participant pubnonces, compute the sighash and
 * process the aggregate nonce with it.
 * On success returns the participant list, the collected pubnonces (owned by
 * the caller), the tweaked signing cache from musig2_get_signing_cache (owned
 * by the caller, NULL for the script-path case) and the session (owned by
 * the caller). */
static int musig2_session_init(
    struct wally_psbt *psbt, size_t index,
    const unsigned char *pubkey33,
    const unsigned char *agg_pubkey,
    const unsigned char *leaf_hash,
    const struct wally_musig_keyagg_cache *keyagg_cache,
    const unsigned char **participants_out, size_t *n_participants_out,
    unsigned char **pubnonces_out,
    struct wally_musig_keyagg_cache **signing_cache_out,
    struct wally_musig_session **session_out)
{
    const struct wally_map_item *pubkeys_item;
    unsigned char composite_key[EC_PUBLIC_KEY_LEN * 2 + SHA256_LEN];
    size_t composite_key_len;
    unsigned char sighash[SHA256_LEN], listed_agg[EC_XONLY_PUBLIC_KEY_LEN];
    unsigned char *pubnonces_buf = NULL;
    const unsigned char *participants;
    size_t participants_len, n_participants, i;
    struct wally_musig_aggnonce *aggnonce = NULL;
    int ret;

    *participants_out = NULL;
    *n_participants_out = 0;
    *pubnonces_out = NULL;
    *signing_cache_out = NULL;
    *session_out = NULL;

    {
        /* Verify the given keyagg cache corresponds to the aggregate key.
         * This also catches callers passing an (incorrectly) pre-tweaked
         * cache, which would otherwise sign under the wrong key. */
        unsigned char derived[EC_PUBLIC_KEY_LEN];
        if (wally_musig_pubkey_get(keyagg_cache, derived,
                                   sizeof(derived)) != WALLY_OK ||
            memcmp(derived, agg_pubkey, sizeof(derived)))
            return WALLY_EINVAL;
    }

    /* Look up the participant pubkeys for this aggregate key */
    pubkeys_item = wally_map_get(&psbt->inputs[index].musig2_pubkeys,
                                 agg_pubkey, EC_PUBLIC_KEY_LEN);
    if (!pubkeys_item)
        return WALLY_EINVAL;
    participants = pubkeys_item->value;
    participants_len = pubkeys_item->value_len;
    if (!participants || participants_len < EC_PUBLIC_KEY_LEN * 2 ||
        participants_len % EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    n_participants = participants_len / EC_PUBLIC_KEY_LEN;

    /* BIP-373 lists the participants in the order required for aggregation.
     * The nonces and partial signatures are collected for the listed keys,
     * so they must be the keys that make up the aggregate key. */
    ret = wally_musig_pubkey_agg(participants, participants_len,
                                 listed_agg, sizeof(listed_agg), NULL);
    if (ret == WALLY_OK &&
        memcmp(listed_agg, agg_pubkey + 1, sizeof(listed_agg)))
        ret = WALLY_EINVAL;
    if (ret != WALLY_OK)
        return ret;

    if (pubkey33) {
        /* Verify the signer is a registered participant for this aggregate key */
        for (i = 0; i < n_participants; ++i)
            if (!memcmp(participants + i * EC_PUBLIC_KEY_LEN, pubkey33, EC_PUBLIC_KEY_LEN))
                break;
        if (i == n_participants)
            return WALLY_EINVAL; /* Signer is not in the participant set */
    }

    /* Allocate flat buffer for all serialized pubnonces */
    pubnonces_buf = wally_malloc(n_participants * WALLY_MUSIG_PUBNONCE_LEN);
    if (!pubnonces_buf)
        return WALLY_ENOMEM;

    /* Collect all pubnonces in participant order */
    for (i = 0; i < n_participants; ++i) {
        const unsigned char *participant_i = participants + i * EC_PUBLIC_KEY_LEN;
        const struct wally_map_item *nonce_item;

        musig2_composite_key_build(participant_i, agg_pubkey, leaf_hash,
                                   composite_key, &composite_key_len);
        nonce_item = wally_map_get(&psbt->inputs[index].musig2_pubnonces,
                                   composite_key, composite_key_len);
        if (!nonce_item || nonce_item->value_len != WALLY_MUSIG_PUBNONCE_LEN) {
            ret = WALLY_ERROR;
            goto done;
        }
        memcpy(pubnonces_buf + i * WALLY_MUSIG_PUBNONCE_LEN,
               nonce_item->value, WALLY_MUSIG_PUBNONCE_LEN);
    }

    /* Aggregate all pubnonces */
    ret = wally_musig_nonce_agg(pubnonces_buf,
                                n_participants * WALLY_MUSIG_PUBNONCE_LEN,
                                n_participants, &aggnonce);
    if (ret != WALLY_OK)
        goto done;

    /* Compute the sighash to bind the session to this transaction */
    ret = musig2_input_sighash(psbt, index, sighash, sizeof(sighash));
    if (ret != WALLY_OK)
        goto done;

    /* For a key-path spend, sign with a BIP-341 output-tweaked copy of the cache
     * so the aggregated signature is valid under the on-chain output key. */
    ret = musig2_get_signing_cache(psbt, index, keyagg_cache, leaf_hash,
                                   signing_cache_out);
    if (ret != WALLY_OK)
        goto done;

    /* Process the aggregate nonce with the sighash to create a signing session */
    ret = wally_musig_nonce_process(aggnonce, sighash, sizeof(sighash),
                                    *signing_cache_out ? *signing_cache_out : keyagg_cache,
                                    NULL, 0, session_out);

done:
    if (ret == WALLY_OK) {
        *participants_out = participants;
        *n_participants_out = n_participants;
        *pubnonces_out = pubnonces_buf;
    } else {
        wally_clear(pubnonces_buf, n_participants * WALLY_MUSIG_PUBNONCE_LEN);
        wally_free(pubnonces_buf);
        wally_musig_keyagg_cache_free(*signing_cache_out);
        *signing_cache_out = NULL;
    }
    wally_musig_aggnonce_free(aggnonce);
    wally_clear(sighash, sizeof(sighash));
    return ret;
}

int wally_psbt_musig2_sign(
    struct wally_psbt *psbt,
    size_t index,
    struct wally_musig_secnonce *secnonce,
    const unsigned char *seckey,
    size_t seckey_len,
    const unsigned char *pubkey33,
    size_t pubkey33_len,
    const unsigned char *agg_pubkey,
    size_t agg_pubkey_len,
    const unsigned char *leaf_hash,
    size_t leaf_hash_len,
    const struct wally_musig_keyagg_cache *keyagg_cache,
    uint32_t flags,
    struct wally_musig_partial_sig **partial_sig_out)
{
    unsigned char partial_sig_bytes[WALLY_MUSIG_PARTIAL_SIG_LEN];
    unsigned char signer_pubkey[EC_PUBLIC_KEY_LEN];
    unsigned char psig_key[EC_PUBLIC_KEY_LEN * 2 + SHA256_LEN];
    unsigned char *pubnonces_buf = NULL;
    const unsigned char *participants;
    size_t n_participants, psig_key_len, psig_idx = 0;
    struct wally_map *psigs = NULL;
    struct wally_musig_session *session = NULL;
    struct wally_musig_partial_sig *partial_sig = NULL;
    struct wally_musig_keyagg_cache *signing_cache = NULL;
    bool added_psig = false;
    int ret;

    if (partial_sig_out)
        *partial_sig_out = NULL;
    if (!psbt || index >= psbt->num_inputs)
        return WALLY_EINVAL;
    if (!secnonce)
        return WALLY_EINVAL;
    if (!seckey || seckey_len != EC_PRIVATE_KEY_LEN)
        return WALLY_EINVAL;
    if (!pubkey33 || pubkey33_len != EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    if (!agg_pubkey || agg_pubkey_len != EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    if (leaf_hash && leaf_hash_len != SHA256_LEN)
        return WALLY_EINVAL;
    if (!leaf_hash && leaf_hash_len != 0)
        return WALLY_EINVAL;
    if (leaf_hash)
        return WALLY_EINVAL; /* Script-path MuSig2 not yet supported (would sign a key-path BIP-341 sighash) */
    if (!keyagg_cache)
        return WALLY_EINVAL;
    if (flags)
        return WALLY_EINVAL;

    /* The partial signature is stored under pubkey33: it must be ours */
    ret = wally_ec_public_key_from_private_key(seckey, seckey_len,
                                               signer_pubkey, sizeof(signer_pubkey));
    if (ret == WALLY_OK && memcmp(signer_pubkey, pubkey33, sizeof(signer_pubkey)))
        ret = WALLY_EINVAL;
    if (ret != WALLY_OK)
        return ret;

    ret = musig2_session_init(psbt, index, pubkey33, agg_pubkey, leaf_hash,
                              keyagg_cache, &participants, &n_participants,
                              &pubnonces_buf, &signing_cache, &session);
    if (ret != WALLY_OK)
        return ret;

    /* Signing consumes the secnonce, so nothing may fail after it: add the
     * PSBT entry for the partial signature now, filling it in after signing */
    psigs = &psbt->inputs[index].musig2_partial_sigs;
    musig2_composite_key_build(pubkey33, agg_pubkey, leaf_hash, psig_key, &psig_key_len);
    ret = wally_map_find(psigs, psig_key, psig_key_len, &psig_idx);
    if (ret == WALLY_OK && !psig_idx) {
        memset(partial_sig_bytes, 0, sizeof(partial_sig_bytes));
        ret = wally_map_add(psigs, psig_key, psig_key_len,
                            partial_sig_bytes, sizeof(partial_sig_bytes));
        added_psig = ret == WALLY_OK;
        if (ret == WALLY_OK)
            ret = wally_map_find(psigs, psig_key, psig_key_len, &psig_idx);
    }
    if (ret == WALLY_OK &&
        psigs->items[psig_idx - 1].value_len != WALLY_MUSIG_PARTIAL_SIG_LEN)
        ret = WALLY_EINVAL; /* Should not happen: validated by the map */
    if (ret != WALLY_OK)
        goto done;

    /* Produce the partial signature (secnonce is zeroed by this call) */
    ret = wally_musig_partial_sign(secnonce,
                                   seckey, seckey_len,
                                   signing_cache ? signing_cache : keyagg_cache,
                                   session,
                                   &partial_sig);
    if (ret != WALLY_OK)
        goto done;

    /* Serialize the partial signature into the PSBT */
    ret = wally_musig_partial_sig_serialize(partial_sig,
                                            partial_sig_bytes,
                                            sizeof(partial_sig_bytes));
    if (ret != WALLY_OK)
        goto done;
    memcpy(psigs->items[psig_idx - 1].value, partial_sig_bytes, sizeof(partial_sig_bytes));
    added_psig = false; /* The entry is now complete */
    /* A partial signature commits to the transaction like any other */
    psbt_signature_added(psbt, psbt->inputs[index].sighash);

    /* Transfer ownership to caller if requested */
    if (partial_sig_out) {
        *partial_sig_out = partial_sig;
        partial_sig = NULL;
    }

done:
    if (added_psig)
        wally_map_remove(psigs, psig_key, psig_key_len); /* Doesn't allocate */
    wally_clear(pubnonces_buf, n_participants * WALLY_MUSIG_PUBNONCE_LEN);
    wally_free(pubnonces_buf);
    wally_musig_session_free(session);
    wally_musig_keyagg_cache_free(signing_cache);
    if (partial_sig)
        wally_musig_partial_sig_free(partial_sig);
    wally_clear(partial_sig_bytes, sizeof(partial_sig_bytes));
    return ret;
}

int wally_psbt_musig2_finalize_input(
    struct wally_psbt *psbt,
    size_t index,
    const unsigned char *agg_pubkey,
    size_t agg_pubkey_len,
    const unsigned char *leaf_hash,
    size_t leaf_hash_len,
    const struct wally_musig_keyagg_cache *keyagg_cache,
    uint32_t flags)
{
    unsigned char composite_key[EC_PUBLIC_KEY_LEN * 2 + SHA256_LEN];
    size_t composite_key_len;
    unsigned char sig64[EC_SIGNATURE_LEN];
    unsigned char sig65[EC_SIGNATURE_LEN + 1]; /* for non-default sighash */
    unsigned char tap_sig_key[EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN]; /* 64-byte leaf sig key */
    unsigned char *pubnonces_buf = NULL;
    unsigned char *partial_sigs_buf = NULL;
    const unsigned char *participants;
    size_t n_participants, i;
    struct wally_musig_session *session = NULL;
    struct wally_musig_keyagg_cache *signing_cache = NULL;
    const struct wally_musig_keyagg_cache *use_cache;
    int ret;

    if (!psbt || index >= psbt->num_inputs)
        return WALLY_EINVAL;
    if (!agg_pubkey || agg_pubkey_len != EC_PUBLIC_KEY_LEN)
        return WALLY_EINVAL;
    if (leaf_hash && leaf_hash_len != SHA256_LEN)
        return WALLY_EINVAL;
    if (!leaf_hash && leaf_hash_len != 0)
        return WALLY_EINVAL;
    if (leaf_hash)
        return WALLY_EINVAL; /* Script-path MuSig2 not yet supported (would sign a key-path BIP-341 sighash) */
    if (!keyagg_cache)
        return WALLY_EINVAL;
    if (flags)
        return WALLY_EINVAL;

    ret = musig2_session_init(psbt, index, NULL, agg_pubkey, leaf_hash,
                              keyagg_cache, &participants, &n_participants,
                              &pubnonces_buf, &signing_cache, &session);
    if (ret != WALLY_OK)
        return ret;
    use_cache = signing_cache ? signing_cache : keyagg_cache;

    /* Allocate flat buffer for all partial sigs */
    partial_sigs_buf = wally_malloc(n_participants * WALLY_MUSIG_PARTIAL_SIG_LEN);
    if (!partial_sigs_buf) {
        ret = WALLY_ENOMEM;
        goto done;
    }

    /* Collect all partial sigs in participant order */
    for (i = 0; i < n_participants; ++i) {
        const unsigned char *participant_i = participants + i * EC_PUBLIC_KEY_LEN;
        const struct wally_map_item *sig_item;

        musig2_composite_key_build(participant_i, agg_pubkey, leaf_hash,
                                   composite_key, &composite_key_len);
        sig_item = wally_map_get(&psbt->inputs[index].musig2_partial_sigs,
                                 composite_key, composite_key_len);
        if (!sig_item || sig_item->value_len != WALLY_MUSIG_PARTIAL_SIG_LEN) {
            ret = WALLY_ERROR;
            goto done;
        }
        memcpy(partial_sigs_buf + i * WALLY_MUSIG_PARTIAL_SIG_LEN,
               sig_item->value, WALLY_MUSIG_PARTIAL_SIG_LEN);
    }

    /* Verify each partial sig so a corrupt or malicious contribution is
     * detected before aggregation, leaving the PSBT contents unchanged */
    for (i = 0; i < n_participants; ++i) {
        const unsigned char *participant_i = participants + i * EC_PUBLIC_KEY_LEN;
        struct wally_musig_partial_sig *psig = NULL;
        struct wally_musig_pubnonce *pubnonce = NULL;

        ret = wally_musig_partial_sig_parse(
            partial_sigs_buf + i * WALLY_MUSIG_PARTIAL_SIG_LEN,
            WALLY_MUSIG_PARTIAL_SIG_LEN, &psig);
        if (ret == WALLY_OK)
            ret = wally_musig_pubnonce_parse(
                pubnonces_buf + i * WALLY_MUSIG_PUBNONCE_LEN,
                WALLY_MUSIG_PUBNONCE_LEN, &pubnonce);
        if (ret == WALLY_OK)
            ret = wally_musig_partial_sig_verify(psig, pubnonce,
                                                 participant_i, EC_PUBLIC_KEY_LEN,
                                                 use_cache, session);
        wally_musig_partial_sig_free(psig);
        wally_musig_pubnonce_free(pubnonce);
        if (ret != WALLY_OK)
            goto done;
    }

    /* Aggregate all partial sigs into a final 64-byte BIP-340 signature */
    ret = wally_musig_partial_sig_agg(partial_sigs_buf,
                                      n_participants * WALLY_MUSIG_PARTIAL_SIG_LEN,
                                      n_participants,
                                      session,
                                      sig64, sizeof(sig64));
    if (ret != WALLY_OK)
        goto done;

    /* Store the final signature in the PSBT.
     * For non-default sighash, append the sighash byte to produce a 65-byte sig. */
    {
        const uint32_t input_sighash = psbt->inputs[index].sighash;
        const unsigned char *sig_to_store = sig64;
        size_t sig_len = sizeof(sig64);

        if (input_sighash & ~(uint32_t)0xff) {
            ret = WALLY_EINVAL; /* Sighash does not fit in the sighash byte */
            goto done;
        }
        if (input_sighash) {
            memcpy(sig65, sig64, EC_SIGNATURE_LEN);
            sig65[EC_SIGNATURE_LEN] = (unsigned char)input_sighash;
            sig_to_store = sig65;
            sig_len = sizeof(sig65);
        }

        if (!leaf_hash) {
            ret = wally_map_replace_integer(&psbt->inputs[index].psbt_fields,
                                            PSBT_IN_TAP_KEY_SIG,
                                            sig_to_store, sig_len);
        } else {
            /* taproot_leaf_signatures key is x-only agg_pubkey(32) + leaf_hash(32) */
            memcpy(tap_sig_key, agg_pubkey + 1, EC_XONLY_PUBLIC_KEY_LEN);
            memcpy(tap_sig_key + EC_XONLY_PUBLIC_KEY_LEN, leaf_hash, leaf_hash_len);
            ret = wally_map_replace(&psbt->inputs[index].taproot_leaf_signatures,
                                    tap_sig_key, sizeof(tap_sig_key),
                                    sig_to_store, sig_len);
        }
    }

    /* Remove nonce and partial sig entries now that aggregation is complete */
    if (ret == WALLY_OK) {
        wally_map_clear(&psbt->inputs[index].musig2_pubnonces);
        wally_map_clear(&psbt->inputs[index].musig2_partial_sigs);
        psbt_signature_added(psbt, psbt->inputs[index].sighash);
    }

done:
    wally_clear(pubnonces_buf, n_participants * WALLY_MUSIG_PUBNONCE_LEN);
    wally_free(pubnonces_buf);
    if (partial_sigs_buf) {
        wally_clear(partial_sigs_buf, n_participants * WALLY_MUSIG_PARTIAL_SIG_LEN);
        wally_free(partial_sigs_buf);
    }
    wally_musig_session_free(session);
    wally_musig_keyagg_cache_free(signing_cache);
    wally_clear(sig64, sizeof(sig64));
    wally_clear(sig65, sizeof(sig65));
    return ret;
}

#endif /* ndef BUILD_STANDARD_SECP */
