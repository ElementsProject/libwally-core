#include "internal.h"
#include <include/wally_script.h>
#include <include/wally_transaction.h>
#include "pullpush.h"
#include "script.h"
#include "script_int.h"
#include "tx_io.h"
#include <string.h>

#define SIGTYPE_ALL (WALLY_SIGTYPE_PRE_SW | WALLY_SIGTYPE_SW_V0 | WALLY_SIGTYPE_SW_V1)

#if defined(CCAN_CRYPTO_SHA256_USE_OPENSSL) || defined(CCAN_CRYPTO_SHA256_USE_MBEDTLS) || \
    defined(CCAN_CRYPTO_SHA256_USE_PSA)
/* For external sha256 implementations, we cannot cache the sha256 context as
 * they require extra setup before use that only sha256_init() provides, and
 * their state may be opaque or heap-backed and so cannot be copied by value.
 */
#define TXIO_CTX_CACHEABLE 0
#else
/* For our built-in sha256 implementation we can cache and use the context */
#define TXIO_CTX_CACHEABLE 1
#endif

/* Cache keys for data that is constant while signing a given tx.
 * We also cache other data keyed by their binary value directly.
 */
#define TXIO_UNCACHED                 0 /* Signals that data should not be cached */
#define TXIO_SHA256_D                 0x80000000 /* Data should be double hashed */
#define TXIO_UNCACHED_D               (TXIO_UNCACHED | TXIO_SHA256_D)
#define TXIO_SHA_TAPSIGHASH_CTX       1 /* Initial sha256_ctx for taproot bip340 hashing */
/* Taproot cached data ... */
#define TXIO_SHA_OUTPOINT_FLAGS       2
#define TXIO_SHA_PREVOUTS             3
#define TXIO_SHA_AMOUNTS              4
#define TXIO_SHA_ASSET_AMOUNTS        5
#define TXIO_SHA_SCRIPTPUBKEYS        6
#define TXIO_SHA_SEQUENCES            7
#define TXIO_SHA_ISSUANCES            8
#define TXIO_SHA_ISSUANCE_RANGEPROOFS 9
#define TXIO_SHA_OUTPUTS              10
#define TXIO_SHA_OUTPUT_WITNESSES     11
/* ... end of taproot cached data */
/* Segwit v0 data */
#define TXIO_SHA_PREVOUTS_D           (TXIO_SHA_PREVOUTS | TXIO_SHA256_D)
#define TXIO_SHA_SEQUENCES_D          (TXIO_SHA_SEQUENCES | TXIO_SHA256_D)
#define TXIO_SHA_ISSUANCES_D          (TXIO_SHA_ISSUANCES | TXIO_SHA256_D)
#define TXIO_SHA_OUTPUTS_D            (TXIO_SHA_OUTPUTS | TXIO_SHA256_D)
#define TXIO_SHA_OUTPUT_WITNESSES_D   (TXIO_SHA_OUTPUT_WITNESSES | TXIO_SHA256_D)
/* ... end of segwit cached data */

/* Data cached by binary value */
#define TXIO_CACHED_ANNEX             1
#define TXIO_CACHED_TAPLEAF           2
/* Type byte + version byte + hash */
#define TXIO_CACHED_BYTES_LEN         (2 + SHA256_LEN)

static const unsigned char zero_hash[SHA256_LEN];
static const unsigned char EMPTY_PRE_SW_OUTPUT[9] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00
};
#ifdef BUILD_ELEMENTS
/* Null asset, value and nonce, empty script */
static const unsigned char EMPTY_PRE_SW_OUTPUT_ELEMENTS[4] = {
    0x00, 0x00, 0x00, 0x00
};
#endif

/* SHA256(TapSighash) */
static const unsigned char TAPSIGHASH_SHA256[SHA256_LEN] = {
    0xf4, 0x0a, 0x48, 0xdf, 0x4b, 0x2a, 0x70, 0xc8, 0xb4, 0x92, 0x4b, 0xf2, 0x65, 0x46, 0x61, 0xed,
    0x3d, 0x95, 0xfd, 0x66, 0xa3, 0x13, 0xeb, 0x87, 0x23, 0x75, 0x97, 0xc6, 0x28, 0xe4, 0xa0, 0x31
};
/* SHA256(TapLeaf) */
static const unsigned char TAPLEAF_SHA256[SHA256_LEN] = {
    0xae, 0xea, 0x8f, 0xdc, 0x42, 0x08, 0x98, 0x31, 0x05, 0x73, 0x4b, 0x58, 0x08, 0x1d, 0x1e, 0x26,
    0x38, 0xd3, 0x5f, 0x1c, 0xb5, 0x40, 0x08, 0xd4, 0xd3, 0x57, 0xca, 0x03, 0xbe, 0x78, 0xe9, 0xee
};
/* SHA256(TapBranch) */
static const unsigned char TAPBRANCH_SHA256[SHA256_LEN] = {
    0x19, 0x41, 0xa1, 0xf2, 0xe5, 0x6e, 0xb9, 0x5f, 0xa2, 0xa9, 0xf1, 0x94, 0xbe, 0x5c, 0x01, 0xf7,
    0x21, 0x6f, 0x33, 0xed, 0x82, 0xb0, 0x91, 0x46, 0x34, 0x90, 0xd0, 0x5b, 0xf5, 0x16, 0xa0, 0x15
};

#ifdef BUILD_ELEMENTS
/* SHA256(TapSighash/elements) */
static const unsigned char TAPSIGHASH_SHA256_ELEMENTS[SHA256_LEN] = {
    0xe3, 0x43, 0x16, 0x49, 0xdc, 0xb6, 0x48, 0x53, 0x3d, 0x8e, 0x36, 0x4a, 0xff, 0xd6, 0x06, 0xcb,
    0x7d, 0xe9, 0x78, 0xd6, 0x0c, 0xd0, 0x12, 0x2d, 0x1e, 0x55, 0x17, 0x48, 0x75, 0xca, 0xba, 0x08
};
/* SHA256(TapLeaf/elements) */
static const unsigned char TAPLEAF_SHA256_ELEMENTS[SHA256_LEN] = {
    0x69, 0xff, 0xb5, 0x5a, 0xb8, 0xc8, 0x1c, 0x21, 0xf5, 0x8b, 0x2a, 0xdc, 0xb0, 0x83, 0x5a, 0x08,
    0x60, 0x8a, 0xf5, 0x9d, 0x04, 0x2f, 0x03, 0x37, 0x64, 0x33, 0x9c, 0xd8, 0xe6, 0xba, 0x33, 0xe7
};
/* SHA256(TapBranch/elements) */
static const unsigned char TAPBRANCH_SHA256_ELEMENTS[SHA256_LEN] = {
    0xa0, 0x37, 0x22, 0xab, 0xcb, 0x0d, 0x54, 0xaa, 0x9e, 0x6b, 0x38, 0x93, 0xe9, 0xf8, 0x13, 0x7d,
    0x90, 0x60, 0x21, 0x9c, 0x42, 0xcc, 0x13, 0x9c, 0x32, 0xc2, 0xeb, 0x67, 0x08, 0x0d, 0x73, 0xc6
};
#define TAPSIGHASH_SHA256(is_elements) (is_elements ? TAPSIGHASH_SHA256_ELEMENTS : TAPSIGHASH_SHA256)
#define TAPLEAF_SHA256(is_elements) (is_elements ? TAPLEAF_SHA256_ELEMENTS : TAPLEAF_SHA256)
#define TAPBRANCH_SHA256(is_elements) (is_elements ? TAPBRANCH_SHA256_ELEMENTS : TAPBRANCH_SHA256)
#else
#define TAPSIGHASH_SHA256(is_elements) TAPSIGHASH_SHA256
#define TAPLEAF_SHA256(is_elements) TAPLEAF_SHA256
#define TAPBRANCH_SHA256(is_elements) TAPBRANCH_SHA256
#endif /* BUILD_ELEMENTS */

static bool script_len_ok(size_t len) { return len != 0; }
static bool asset_len_ok(size_t len) { return len == WALLY_TX_ASSET_CT_ASSET_LEN; }
static bool satoshi_len_ok(size_t len) { return len == sizeof(uint64_t); }
static bool value_len_ok(size_t len)
{
    return len == WALLY_TX_ASSET_CT_VALUE_LEN ||
           len == WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN;
}

static uint64_t satoshi_from_item(const struct wally_map_item *item)
{
    uint64_t v = WALLY_SATOSHI_MAX + 1;
    if (item && satoshi_len_ok(item->value_len)) {
        /* memcpy as values must be in cpu byte order but may not be aligned */
        memcpy(&v, item->value, item->value_len);
    }
    return v;
}

/* Ensure 'm' is integer-indexed with num_items valid items */
static bool map_has_all(const struct wally_map *m, size_t num_items,
                        bool (*len_fn)(size_t))
{
    if (!m || m->num_items != num_items)
        return false;
    for (size_t i = 0; i < num_items; ++i) {
        const struct wally_map_item *item = m->items + i;
        if (item->key || item->key_len != i ||
            !item->value || !len_fn(item->value_len))
            return false;
    }
    return true;
}

/* Ensure 'm' is integer-indexed containing a valid item for 'index' */
static bool map_has_one(const struct wally_map *m, size_t index,
                        bool (*len_fn)(size_t))
{
    if (!m || !m->num_items)
        return false;
    for (size_t i = 0; i < m->num_items; ++i) {
        const struct wally_map_item *item = m->items + i;
        if (item->key || !item->value || !len_fn(item->value_len))
            return false;
        if (index == item->key_len) {
            if (len_fn == satoshi_len_ok &&
                satoshi_from_item(item) > WALLY_SATOSHI_MAX)
                    return false; /* Invalid BTC amount */
            return true;
        }
    }
    return false;
}

static inline void hash_u8(struct sha256_ctx *ctx, uint8_t v)
{
    sha256_u8(ctx, v);
}

static inline void hash_le32(struct sha256_ctx *ctx, uint32_t v)
{
    sha256_le32(ctx, v);
}

static inline void hash_le64(struct sha256_ctx *ctx, uint64_t v)
{
    sha256_le64(ctx, v);
}

static void hash_map_le64(struct sha256_ctx *ctx,
                          const struct wally_map *m, size_t index)
{
    hash_le64(ctx, satoshi_from_item(wally_map_get_integer(m, index)));
}

static inline void hash_bytes(struct sha256_ctx *ctx,
                              const unsigned char *bytes, size_t bytes_len)
{
    sha256_update(ctx, bytes, bytes_len);
}

static void hash_varint(struct sha256_ctx *ctx,
                         uint64_t v)
{
    unsigned char buff[9];
    size_t n = varint_to_bytes(v, buff);
    hash_bytes(ctx, buff, n);
}

void hash_varbuff(struct sha256_ctx *ctx,
                  const unsigned char *bytes, size_t bytes_len)
{
    hash_varint(ctx, bytes_len);
    hash_bytes(ctx, bytes, bytes_len);
}

static void hash_map_varbuff(struct sha256_ctx *ctx,
                             const struct wally_map *m, size_t index)
{
    const struct wally_map_item *item = wally_map_get_integer(m, index);
    if (item)
        hash_varbuff(ctx, item->value, item->value_len);
}

static bool txio_hash_cached_item(cursor_io *io, uint32_t key)
{
    const struct wally_map_item *item;
    item = io->cache ? wally_map_get_integer(io->cache, key) : NULL;
    if (!item)
        return false;
    hash_bytes(&io->ctx, item->value, item->value_len);
    return true;
}

static void txio_hash_sha256_ctx(cursor_io *io, struct sha256_ctx *ctx, int key)
{
    struct sha256 hash;
    bool ok = sha256_done(ctx, &hash);
    if (ok && (key & TXIO_SHA256_D)) {
        struct sha256 hash2;
        ok = sha256(&hash2, hash.u.u8, sizeof(hash));
        memcpy(hash.u.u8, hash2.u.u8, sizeof(hash));
    }
    if (!ok) {
        io->hash_failed = true; /* Don't cache the failed hash */
        return;
    }
    hash_bytes(&io->ctx, hash.u.u8, sizeof(hash));
    if (io->cache && (key & ~TXIO_SHA256_D) != TXIO_UNCACHED)
        wally_map_add_integer(io->cache, key, hash.u.u8, sizeof(hash));
}

static bool txio_hash_cached_bytes(cursor_io *io,
                                   unsigned char type, unsigned char leaf_version,
                                   const unsigned char *key, size_t key_len)
{
    const struct wally_map_item *item;
    item = io->cache ? wally_map_get(io->cache, key, key_len) : NULL;
    if (!item || item->value_len != TXIO_CACHED_BYTES_LEN ||
        item->value[0] != type || item->value[1] != leaf_version)
        return false; /* Not cached, or cached as a different type */
    hash_bytes(&io->ctx, item->value + 2, SHA256_LEN);
    return true;
}

static void txio_hash_and_cache_bytes(cursor_io *io,
                                      unsigned char type, unsigned char leaf_version,
                                      const unsigned char *key, size_t key_len,
                                      const unsigned char *hash)
{
    hash_bytes(&io->ctx, hash, SHA256_LEN);
    if (io->cache) {
        unsigned char value[TXIO_CACHED_BYTES_LEN];
        value[0] = type;
        value[1] = leaf_version;
        memcpy(value + 2, hash, SHA256_LEN);
        /* If the key is already cached as a different type, this leaves
         * the original cached value in place; caching will be slightly
         * less efficient, but this isn't expected to happen in practice.
         */
        wally_map_add(io->cache, key, key_len, value, sizeof(value));
    }
}

/* Note the caller must initialize io->ctx after calling */
static void txio_init(cursor_io *io, struct wally_map *cache,
                      unsigned char *bytes_out, size_t len)
{
    io->cache = cache;
    io->cursor = bytes_out;
    io->max = len;
    io->hash_failed = false;
}

static uint8_t txin_get_outpoint_flag(const struct wally_tx_input *txin)
{
    uint8_t outpoint_flag = 0;
    if (txin->features & WALLY_TX_IS_ISSUANCE)
        outpoint_flag |= WALLY_TX_ISSUANCE_FLAG >> 24;
    if (txin->features & WALLY_TX_IS_PEGIN)
        outpoint_flag |= WALLY_TX_PEGIN_FLAG >> 24;
    return outpoint_flag;
}

static int txio_done(cursor_io *io, uint32_t flags)
{
    struct sha256 hash;
    bool ok = sha256_done(&io->ctx, &hash);
    if (ok && (flags & TXIO_SHA256_D)) {
        struct sha256 hash2;
        ok = sha256(&hash2, hash.u.u8, sizeof(hash));
        memcpy(hash.u.u8, hash2.u.u8, sizeof(hash));
    }
    if (!ok || io->hash_failed)
        return WALLY_ERROR;
    push_bytes(&io->cursor, &io->max, hash.u.u8, sizeof(hash));
    if (io->max)
        return WALLY_ERROR; /* Wrote the wrong number of bytes: should not happen! */
    return WALLY_OK;
}

/* Initialize a sha256 context for bip340 tagged hashing.
 * 'hash' must be SHA256(tag), e.g. 'TapSighash', 'TapLeaf' etc.
 */
void tagged_hash_init(struct sha256_ctx *ctx,
                      const unsigned char *hash, size_t hash_len)
{
    sha256_init(ctx);
    hash_bytes(ctx, hash, hash_len);
    hash_bytes(ctx, hash, hash_len);
}

#ifdef BUILD_ELEMENTS
static void hash_commmitment(struct sha256_ctx *ctx,
                             const unsigned char *bytes, size_t bytes_len)
{
    if (!bytes_len)
        hash_u8(ctx, 0);
    else
        hash_bytes(ctx, bytes, bytes_len);
}

static void hash_map_commmitment(struct sha256_ctx *ctx,
                                 const struct wally_map *m, size_t index)
{
    const struct wally_map_item *item = wally_map_get_integer(m, index);
    if (item)
        hash_commmitment(ctx, item->value, item->value_len);
}

static void hash_asset_issuance(struct sha256_ctx *ctx,
                                const struct wally_tx_input *txin)
{
    hash_bytes(ctx, txin->blinding_nonce, sizeof(txin->blinding_nonce));
    hash_bytes(ctx, txin->entropy, sizeof(txin->entropy));
    hash_commmitment(ctx, txin->issuance_amount, txin->issuance_amount_len);
    hash_commmitment(ctx, txin->inflation_keys, txin->inflation_keys_len);
}

static void hash_issuance_rangeproofs(struct sha256_ctx *ctx,
                                      const struct wally_tx_input *txin)
{
    if (!(txin->features & WALLY_TX_IS_ISSUANCE)) {
        hash_u8(ctx, 0);
        hash_u8(ctx, 0);
        return;
    }
    hash_varbuff(ctx, txin->issuance_amount_rangeproof, txin->issuance_amount_rangeproof_len);
    hash_varbuff(ctx, txin->inflation_keys_rangeproof, txin->inflation_keys_rangeproof_len);
}

static void hash_output_elements(struct sha256_ctx *ctx,
                                 const struct wally_tx_output *txout)
{
    hash_commmitment(ctx, txout->asset, txout->asset_len);
    hash_commmitment(ctx, txout->value, txout->value_len);
    hash_commmitment(ctx, txout->nonce, txout->nonce_len);
    hash_varbuff(ctx, txout->script, txout->script_len);
}

static void hash_output_witness(struct sha256_ctx *ctx,
                                const struct wally_tx_output *txout,
                                uint32_t key)
{
    /* Elements taproot hashing reverses the order, d'oh */
    if (!(key & TXIO_SHA256_D))
        hash_varbuff(ctx, txout->surjectionproof, txout->surjectionproof_len);
    hash_varbuff(ctx, txout->rangeproof, txout->rangeproof_len);
    if (key & TXIO_SHA256_D)
        hash_varbuff(ctx, txout->surjectionproof, txout->surjectionproof_len);
}

static void txio_hash_sha_outpoint_flags(cursor_io *io, const struct wally_tx *tx)
{
    if (!txio_hash_cached_item(io, TXIO_SHA_OUTPOINT_FLAGS)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_inputs; ++i)
            hash_u8(&ctx, txin_get_outpoint_flag(tx->inputs + i));
        txio_hash_sha256_ctx(io, &ctx, TXIO_SHA_OUTPOINT_FLAGS);
    }
}

static void txio_hash_sha_asset_amounts(cursor_io *io,
                                        const struct wally_map *values,
                                        const struct wally_map *assets)
{
    if (!txio_hash_cached_item(io, TXIO_SHA_ASSET_AMOUNTS)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < values->num_items; ++i) {
            hash_commmitment(&ctx, assets->items[i].value, assets->items[i].value_len);
            hash_commmitment(&ctx, values->items[i].value, values->items[i].value_len);
        }
        txio_hash_sha256_ctx(io, &ctx, TXIO_SHA_ASSET_AMOUNTS);
    }
}

static void txio_hash_sha_issuances(cursor_io *io, const struct wally_tx *tx, uint32_t key)
{
    if (!txio_hash_cached_item(io, key)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_inputs; ++i) {
            const struct wally_tx_input *txin = tx->inputs + i;
            if (txin->features & WALLY_TX_IS_ISSUANCE)
                hash_asset_issuance(&ctx, txin);
            else
                hash_u8(&ctx, 0);
        }
        txio_hash_sha256_ctx(io, &ctx, key);
    }
}

static void txio_hash_sha_issuance_rangeproofs(cursor_io *io, const struct wally_tx *tx)
{
    if (!txio_hash_cached_item(io, TXIO_SHA_ISSUANCE_RANGEPROOFS)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_inputs; ++i)
            hash_issuance_rangeproofs(&ctx, tx->inputs + i);
        txio_hash_sha256_ctx(io, &ctx, TXIO_SHA_ISSUANCE_RANGEPROOFS);
    }
}

static void txio_hash_sha_outputs_elements(cursor_io *io, const struct wally_tx *tx, uint32_t key)
{
    if (!txio_hash_cached_item(io, key)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_outputs; ++i)
            hash_output_elements(&ctx, tx->outputs + i);
        txio_hash_sha256_ctx(io, &ctx, key);
    }
}

static void txio_hash_sha_output_witnesses(cursor_io *io, const struct wally_tx *tx, uint32_t key)
{
    if (!txio_hash_cached_item(io, key)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_outputs; ++i)
            hash_output_witness(&ctx, tx->outputs + i, key);
        txio_hash_sha256_ctx(io, &ctx, key);
    }
}

static void txio_hash_input_elements(cursor_io *io,
                                     const struct wally_tx *tx, size_t index,
                                     const struct wally_map *scripts,
                                     const struct wally_map *assets,
                                     const struct wally_map *values,
                                     const unsigned char *scriptcode, size_t scriptcode_len,
                                     uint32_t hash_type)
{
    const struct wally_tx_input *txin = tx->inputs + index;

    if (hash_type == WALLY_SIGTYPE_SW_V0) {
        hash_varbuff(&io->ctx, scriptcode, scriptcode_len);
        hash_map_commmitment(&io->ctx, values, index);
    } else {
        /* Elements taproot hashing reverses the order, d'oh */
        hash_map_commmitment(&io->ctx, assets, index);
        hash_map_commmitment(&io->ctx, values, index);
        hash_map_varbuff(&io->ctx, scripts, index);
    }
    hash_le32(&io->ctx, txin->sequence);

    if (!(txin->features & WALLY_TX_IS_ISSUANCE)) {
        if (hash_type != WALLY_SIGTYPE_SW_V0)
            hash_u8(&io->ctx, 0);
    } else {
        hash_asset_issuance(&io->ctx, txin);
        if (hash_type != WALLY_SIGTYPE_SW_V0) {
            /* sha_single_issuance_rangeproofs */
            struct sha256_ctx ctx;
            sha256_init(&ctx);
            hash_issuance_rangeproofs(&ctx, txin);
            txio_hash_sha256_ctx(io, &ctx, TXIO_UNCACHED);
        }
    }
}

static void txio_hash_sha_single_output_elements(cursor_io *io,
                                                 const struct wally_tx_output *txout,
                                                 uint32_t key)
{
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    hash_output_elements(&ctx, txout);
    txio_hash_sha256_ctx(io, &ctx, key);
}

static void txio_hash_sha_single_output_witness(cursor_io *io,
                                                const struct wally_tx_output *txout,
                                                uint32_t key)
{
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    hash_output_witness(&ctx, txout, key);
    txio_hash_sha256_ctx(io, &ctx, key);
}
#endif /* BUILD_ELEMENTS */

static void hash_output(struct sha256_ctx *ctx,
                        const struct wally_tx_output *txout)
{
    hash_le64(ctx, txout->satoshi);
    hash_varbuff(ctx, txout->script, txout->script_len);
}

static void hash_tx_output(struct sha256_ctx *ctx,
                           const struct wally_tx_output *txout,
                           bool is_elements)
{
#ifdef BUILD_ELEMENTS
    if (is_elements) {
        hash_output_elements(ctx, txout);
        return;
    }
#else
    (void)is_elements;
#endif
    hash_output(ctx, txout);
}

static void hash_outpoint(struct sha256_ctx *ctx,
                          const struct wally_tx_input *txin,
                          uint8_t outpoint_flag)
{
    hash_bytes(ctx, txin->txhash, sizeof(txin->txhash));
    hash_le32(ctx, txin->index | ((uint32_t)outpoint_flag << 24));
}

static void txio_hash_sha_prevouts(cursor_io *io, const struct wally_tx *tx,
                                   uint32_t key)
{
    if (!txio_hash_cached_item(io, key)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_inputs; ++i)
            hash_outpoint(&ctx, tx->inputs + i, 0);
        txio_hash_sha256_ctx(io, &ctx, key);
    }
}

static void txio_hash_sha_amounts(cursor_io *io, const struct wally_map *values)
{
    if (!txio_hash_cached_item(io, TXIO_SHA_AMOUNTS)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < values->num_items; ++i)
            hash_le64(&ctx, satoshi_from_item(values->items + i));
        txio_hash_sha256_ctx(io, &ctx, TXIO_SHA_AMOUNTS);
    }
}

static void txio_hash_sha_scriptpubkeys(cursor_io *io, const struct wally_map *scripts)
{
    if (!txio_hash_cached_item(io, TXIO_SHA_SCRIPTPUBKEYS)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < scripts->num_items; ++i)
            hash_varbuff(&ctx, scripts->items[i].value, scripts->items[i].value_len);
        txio_hash_sha256_ctx(io, &ctx, TXIO_SHA_SCRIPTPUBKEYS);
    }
}

static void txio_hash_sha_sequences(cursor_io *io, const struct wally_tx *tx,
                                    uint32_t key)
{
    if (!txio_hash_cached_item(io, key)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_inputs; ++i)
            hash_le32(&ctx, tx->inputs[i].sequence);
        txio_hash_sha256_ctx(io, &ctx, key);
    }
}

static void txio_hash_sha_outputs(cursor_io *io, const struct wally_tx *tx,
                                  uint32_t key)
{
    if (!txio_hash_cached_item(io, key)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        for (size_t i = 0; i < tx->num_outputs; ++i)
            hash_output(&ctx, tx->outputs + i);
        txio_hash_sha256_ctx(io, &ctx, key);
    }
}

static void txio_hash_input(cursor_io *io,
                            const struct wally_tx *tx, size_t index,
                            const struct wally_map *scripts,
                            const struct wally_map *values,
                            const unsigned char *scriptcode, size_t scriptcode_len,
                            uint32_t hash_type)
{
    if (hash_type == WALLY_SIGTYPE_SW_V0) {
        hash_varbuff(&io->ctx, scriptcode, scriptcode_len);
        hash_map_le64(&io->ctx, values, index);
    } else {
        /* Elements taproot hashing reverses the order, d'oh */
        hash_map_le64(&io->ctx, values, index);
        hash_map_varbuff(&io->ctx, scripts, index);
    }
    hash_le32(&io->ctx, tx->inputs[index].sequence);
}

static void txio_hash_sha_single_output(cursor_io *io,
                                        const struct wally_tx_output *txout,
                                        uint32_t key)
{
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    hash_output(&ctx, txout);
    txio_hash_sha256_ctx(io, &ctx, key);
}

static void txio_hash_annex(cursor_io *io,
                            const unsigned char *annex, size_t annex_len)
{
    if (!txio_hash_cached_bytes(io, TXIO_CACHED_ANNEX, 0, annex, annex_len)) {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        hash_varbuff(&ctx, annex, annex_len);
        struct sha256 hash;
        if (!sha256_done(&ctx, &hash)) {
            io->hash_failed = true; /* Don't cache the failed hash */
            return;
        }
        txio_hash_and_cache_bytes(io, TXIO_CACHED_ANNEX, 0,
                                  annex, annex_len, hash.u.u8);
    }
}

int bip341_tapbranch_hash(const unsigned char *lhs, size_t lhs_len,
                          const unsigned char *rhs, size_t rhs_len,
                          bool is_elements, unsigned char *bytes_out, size_t len)
{
    struct sha256_ctx ctx;
    struct sha256 hash;

    if (!lhs || lhs_len != SHA256_LEN || !rhs || rhs_len != SHA256_LEN ||
        !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

#ifndef BUILD_ELEMENTS
    if (is_elements)
        return WALLY_EINVAL;
#endif

    tagged_hash_init(&ctx, TAPBRANCH_SHA256(is_elements), SHA256_LEN);
    /* BIP-341: child hashes are sorted lexicographically before hashing so
     * the merkle path doesn't need to encode left/right direction.
     *   If k_j < e_j: k_{j+1} = hash_TapBranch(k_j || e_j)
     *   If k_j >= e_j: k_{j+1} = hash_TapBranch(e_j || k_j) */
    if (memcmp(lhs, rhs, lhs_len) > 0) {
        const unsigned char *tmp = lhs;
        lhs = rhs;
        rhs = tmp;
    }
    hash_bytes(&ctx, lhs, lhs_len);
    hash_bytes(&ctx, rhs, rhs_len);
    if (!sha256_done(&ctx, &hash))
        return WALLY_ERROR;
    memcpy(bytes_out, hash.u.u8, sizeof(hash));
    return WALLY_OK;
}

int bip341_tapleaf_hash(unsigned char leaf_version,
                        const unsigned char *script, size_t script_len,
                        bool is_elements, unsigned char *bytes_out, size_t len)
{
    struct sha256_ctx ctx;
    struct sha256 hash;

    if (!bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

#ifndef BUILD_ELEMENTS
    if (is_elements)
        return WALLY_EINVAL;
#endif

    tagged_hash_init(&ctx, TAPLEAF_SHA256(is_elements), SHA256_LEN);
    hash_u8(&ctx, leaf_version);
    hash_varbuff(&ctx, script, script_len);
    if (!sha256_done(&ctx, &hash))
        return WALLY_ERROR;
    memcpy(bytes_out, hash.u.u8, sizeof(hash));
    return WALLY_OK;
}

static void txio_hash_tapleaf_hash(cursor_io *io, unsigned char leaf_version,
                                   const unsigned char *tapleaf_script, size_t tapleaf_script_len,
                                   bool is_elements)
{
    if (!txio_hash_cached_bytes(io, TXIO_CACHED_TAPLEAF, leaf_version,
                                tapleaf_script, tapleaf_script_len)) {
        unsigned char hash[SHA256_LEN];
        if (bip341_tapleaf_hash(leaf_version, tapleaf_script, tapleaf_script_len,
                                is_elements, hash, sizeof(hash)) != WALLY_OK) {
            io->hash_failed = true; /* Don't cache the failed hash */
            return;
        }
        txio_hash_and_cache_bytes(io, TXIO_CACHED_TAPLEAF, leaf_version,
                                  tapleaf_script, tapleaf_script_len, hash);
    }
}

int wally_tx_get_txid(const struct wally_tx *tx,
                      unsigned char *bytes_out, size_t len)
{
    size_t is_elements = 0;
    cursor_io io;

    if (!tx_is_fully_valid(tx, WALLY_TX_FLAG_ALLOW_PARTIAL) ||
        !bytes_out || len != WALLY_TXHASH_LEN)
        return WALLY_EINVAL;

#ifdef BUILD_ELEMENTS
    if (wally_tx_is_elements(tx, &is_elements) != WALLY_OK)
        return WALLY_EINVAL;
#endif

    /* Init */
    txio_init(&io, NULL, bytes_out, len);
    sha256_init(&io.ctx);
    /* Tx version */
    hash_le32(&io.ctx, tx->version);
    if (is_elements)
        hash_u8(&io.ctx, 0); /* Flag byte: No witness data is hashed */
    /* Input data.
     * Note a BTC tx with no inputs is hashed as-is (pre-BIP 144 format).
     */
    hash_varint(&io.ctx, tx->num_inputs);
    for (size_t i = 0; i < tx->num_inputs; ++i) {
        const struct wally_tx_input *txin = tx->inputs + i;

        hash_outpoint(&io.ctx, txin, txin_get_outpoint_flag(txin));
        hash_varbuff(&io.ctx, txin->script, txin->script_len);
        hash_le32(&io.ctx, txin->sequence);
#ifdef BUILD_ELEMENTS
        if (txin->features & WALLY_TX_IS_ISSUANCE)
            hash_asset_issuance(&io.ctx, txin);
#endif
    }

    /* Output data */
    hash_varint(&io.ctx, tx->num_outputs);
    for (size_t i = 0; i < tx->num_outputs; ++i)
        hash_tx_output(&io.ctx, tx->outputs + i, is_elements);

    /* Locktime */
    hash_le32(&io.ctx, tx->locktime);
    return txio_done(&io, TXIO_SHA256_D);
}

/* Pre-segwit */
static int legacy_signature_hash(
    const struct wally_tx *tx, size_t index,
    const struct wally_map *values,
    const unsigned char *script, size_t script_len,
    uint32_t sighash,
    struct wally_map *cache,
    bool is_elements,
    unsigned char *bytes_out, size_t len)
{
    const bool sh_anyonecanpay = sighash & WALLY_SIGHASH_ANYONECANPAY;
    const bool sh_none = (sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_NONE;
    const bool sh_single = (sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_SINGLE;
    cursor_io io;
#ifndef BUILD_ELEMENTS
    (void)is_elements;
#endif

    /* Note that script can be empty, so we don't check it here */
    if (!values || BYTES_INVALID(script, script_len) ||
        !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

    if (index >= tx->num_inputs || (sh_single && index >= tx->num_outputs)) {
        memset(bytes_out, 0, SHA256_LEN);
        bytes_out[0] = 0x1;
        return WALLY_OK;
    }

    /* Init */
    txio_init(&io, cache, bytes_out, len);
    sha256_init(&io.ctx);
    /* Tx data */
    hash_le32(&io.ctx, tx->version);
    /* Input data */
    hash_varint(&io.ctx, sh_anyonecanpay ? 1 : tx->num_inputs);
    for (size_t i = 0; i < tx->num_inputs; ++i) {
        const struct wally_tx_input *txin = tx->inputs + i;
        if (sh_anyonecanpay && i != index)
            continue; /* sh_anyonecanpay only signs the given index */

        hash_outpoint(&io.ctx, txin, 0);
        if (i == index)
            hash_varbuff(&io.ctx, script, script_len);
        else
            hash_u8(&io.ctx, 0); /* Blank scripts for non-signing inputs */

        if ((sh_none || sh_single) && i != index)
            hash_le32(&io.ctx, 0);
        else
            hash_le32(&io.ctx, txin->sequence);
#ifdef BUILD_ELEMENTS
        if (is_elements && txin->features & WALLY_TX_IS_ISSUANCE)
            hash_asset_issuance(&io.ctx, txin);
#endif
    }

    /* Output data */
    if (sh_none)
        hash_u8(&io.ctx, 0);
    else {
        size_t num_outputs = sh_single ? index + 1 : tx->num_outputs;
        hash_varint(&io.ctx, num_outputs);

        for (size_t i = 0; i < num_outputs; ++i) {
            const struct wally_tx_output *txout = tx->outputs + i;
            if (sh_single && i != index) {
#ifdef BUILD_ELEMENTS
                if (is_elements)
                    hash_bytes(&io.ctx, EMPTY_PRE_SW_OUTPUT_ELEMENTS,
                               sizeof(EMPTY_PRE_SW_OUTPUT_ELEMENTS));
                else
#endif
                    hash_bytes(&io.ctx,
                               EMPTY_PRE_SW_OUTPUT, sizeof(EMPTY_PRE_SW_OUTPUT));
            } else {
                hash_tx_output(&io.ctx, txout, is_elements);
#ifdef BUILD_ELEMENTS
                if (is_elements && (sighash & WALLY_SIGHASH_RANGEPROOF))
                    hash_output_witness(&io.ctx, txout, TXIO_UNCACHED_D);
#endif
            }
        }
    }

    hash_le32(&io.ctx, tx->locktime);
    hash_le32(&io.ctx, sighash);
    return txio_done(&io, TXIO_SHA256_D);
}

/* BIP 143 */
static int bip143_signature_hash(
    const struct wally_tx *tx, size_t index,
    const struct wally_map *values,
    const unsigned char *scriptcode, size_t scriptcode_len,
    uint32_t sighash,
    struct wally_map *cache,
    bool is_elements,
    unsigned char *bytes_out, size_t len)
{
    const bool sh_anyonecanpay = sighash & WALLY_SIGHASH_ANYONECANPAY;
#ifdef BUILD_ELEMENTS
    const bool sh_rangeproof = sighash & WALLY_SIGHASH_RANGEPROOF;
#endif
    const bool sh_none = (sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_NONE;
    const bool sh_single = (sighash & WALLY_SIGHASH_MASK) == WALLY_SIGHASH_SINGLE;
    cursor_io io;

    /* Note that scriptcode can be empty, so we don't check it here */
    if (index >= tx->num_inputs || !values ||
        BYTES_INVALID(scriptcode, scriptcode_len) || sighash & 0xffffff00)
        return WALLY_EINVAL;

    {
        /* Validate input values: We must have the value at 'index'. */
        bool (*value_len_fn)(size_t) = is_elements ? value_len_ok : satoshi_len_ok;
        if (!map_has_one(values, index, value_len_fn))
            return WALLY_EINVAL;
    }

    /* Init */
    txio_init(&io, cache, bytes_out, len);
    sha256_init(&io.ctx);
    /* Tx data */
    hash_le32(&io.ctx, tx->version);
    if (sh_anyonecanpay)
        hash_bytes(&io.ctx, zero_hash, sizeof(zero_hash));
    else
        txio_hash_sha_prevouts(&io, tx, TXIO_SHA_PREVOUTS_D);
    if (sh_anyonecanpay || sh_single || sh_none)
        hash_bytes(&io.ctx, zero_hash, sizeof(zero_hash));
    else
        txio_hash_sha_sequences(&io, tx, TXIO_SHA_SEQUENCES_D);
#ifdef BUILD_ELEMENTS
    if (is_elements) {
        if (sh_anyonecanpay)
            hash_bytes(&io.ctx, zero_hash, sizeof(zero_hash));
        else
            txio_hash_sha_issuances(&io, tx, TXIO_SHA_ISSUANCES_D);
    }
#endif
    /* Input data */
    hash_outpoint(&io.ctx, tx->inputs + index, 0);
#ifdef BUILD_ELEMENTS
    if (is_elements)
        txio_hash_input_elements(&io, tx, index, NULL, NULL, values,
                                 scriptcode, scriptcode_len, WALLY_SIGTYPE_SW_V0);
    else
#endif
        txio_hash_input(&io, tx, index, NULL, values,
                        scriptcode, scriptcode_len, WALLY_SIGTYPE_SW_V0);

    /* Output data */
    if (sh_none || (sh_single && index >= tx->num_outputs))
        hash_bytes(&io.ctx, zero_hash, sizeof(zero_hash));
    else if (sh_single) {
        const struct wally_tx_output *txout = tx->outputs + index;
#ifdef BUILD_ELEMENTS
        if (is_elements)
            txio_hash_sha_single_output_elements(&io, txout, TXIO_UNCACHED_D);
        else
#endif
            txio_hash_sha_single_output(&io, txout, TXIO_UNCACHED_D);
    } else {
#ifdef BUILD_ELEMENTS
        if (is_elements)
            txio_hash_sha_outputs_elements(&io, tx, TXIO_SHA_OUTPUTS_D);
        else
#endif
            txio_hash_sha_outputs(&io, tx, TXIO_SHA_OUTPUTS_D);
    }

#ifdef BUILD_ELEMENTS
    if (sh_rangeproof) {
        if (sh_none || (sh_single && index >= tx->num_outputs))
            hash_bytes(&io.ctx, zero_hash, sizeof(zero_hash));
        else if (sh_single) {
            const struct wally_tx_output *txout = tx->outputs + index;
            txio_hash_sha_single_output_witness(&io, txout, TXIO_UNCACHED_D);
        } else
            txio_hash_sha_output_witnesses(&io, tx, TXIO_SHA_OUTPUT_WITNESSES_D);
    }
#endif

    hash_le32(&io.ctx, tx->locktime);
    hash_le32(&io.ctx, sighash);
    return txio_done(&io, TXIO_SHA256_D);
}

/* BIP 341 */
static void txio_bip341_init(cursor_io *io,
                             const unsigned char *genesis_blockhash, size_t genesis_blockhash_len)
{
    if (TXIO_CTX_CACHEABLE && io->cache) {
        const struct wally_map_item *item = NULL;
        item = wally_map_get_integer(io->cache, TXIO_SHA_TAPSIGHASH_CTX);
        if (item && item->value_len == sizeof(io->ctx)) {
            /* Note we cached the initial sha256_ctx itself here and so memcpy it */
            memcpy(&io->ctx, item->value, item->value_len);
            return;
        }
    }

    tagged_hash_init(&io->ctx, TAPSIGHASH_SHA256(genesis_blockhash != NULL), SHA256_LEN);
    if (genesis_blockhash) {
        hash_bytes(&io->ctx, genesis_blockhash, genesis_blockhash_len);
        hash_bytes(&io->ctx, genesis_blockhash, genesis_blockhash_len);
    }
    if (TXIO_CTX_CACHEABLE && io->cache)
        wally_map_add_integer(io->cache, TXIO_SHA_TAPSIGHASH_CTX,
                              (const unsigned char*)&io->ctx, sizeof(io->ctx));
}

static inline uint32_t tr_get_output_sighash_type(uint32_t sighash)
{
    if (sighash == WALLY_SIGHASH_DEFAULT)
       return WALLY_SIGHASH_ALL;
    return sighash & 0x3;
}

static inline bool bip341_is_input_hash_type(uint32_t sighash, uint32_t hash_type)
{
    return (sighash & WALLY_SIGHASH_TR_IN_MASK) == hash_type;
}

static int bip341_signature_hash(
    const struct wally_tx *tx, size_t index,
    const struct wally_map *scripts,
    const struct wally_map *assets,
    const struct wally_map *values,
    const unsigned char *tapleaf_script, size_t tapleaf_script_len,
    uint32_t key_version,
    uint32_t codesep_position,
    const unsigned char *annex, size_t annex_len,
    const unsigned char *genesis_blockhash, size_t genesis_blockhash_len,
    uint32_t sighash,
    struct wally_map *cache,
    bool is_elements,
    unsigned char *bytes_out, size_t len)
{
    const uint32_t output_type = tr_get_output_sighash_type(sighash);
    const bool sh_anyonecanpay = sighash & WALLY_SIGHASH_ANYONECANPAY;
    const bool sh_anyprevout = bip341_is_input_hash_type(sighash, WALLY_SIGHASH_ANYPREVOUT);
    const bool sh_anyprevout_anyscript = bip341_is_input_hash_type(sighash, WALLY_SIGHASH_ANYPREVOUTANYSCRIPT);
    cursor_io io;

    if (index >= tx->num_inputs ||
        (output_type == WALLY_SIGHASH_SINGLE && index >= tx->num_outputs) ||
        (annex && *annex != 0x50))
        return WALLY_EINVAL;

    if (is_elements) {
        if (!genesis_blockhash ||
            mem_is_zero(genesis_blockhash, genesis_blockhash_len))
           return WALLY_EINVAL;
    } else {
        genesis_blockhash = NULL;
        genesis_blockhash_len = 0;
    }

    {
        /* Validate input scripts/values/assets:
         * For ACP/APO, we must have the items at 'index', and look them up.
         * Otherwise we need all values, and iterate them.
         */
        const struct wally_map_item *item;
        bool (*value_len_fn)(size_t) = is_elements ? value_len_ok : satoshi_len_ok;
        if (!sh_anyonecanpay && !sh_anyprevout) {
            if (!map_has_all(scripts, tx->num_inputs, script_len_ok) ||
                !map_has_all(values, tx->num_inputs, value_len_fn) ||
                (is_elements && !map_has_all(assets, tx->num_inputs, asset_len_ok)))
                return WALLY_EINVAL;
        } else {
            if (!map_has_one(scripts, index, script_len_ok) ||
                !map_has_one(values, index, value_len_fn) ||
                (is_elements && !map_has_one(assets, index, asset_len_ok)))
                return WALLY_EINVAL;
        }
        item = wally_map_get_integer(scripts, index);
        if (!scriptpubkey_is_p2tr(item->value, item->value_len))
            return WALLY_EINVAL;
    }

    /* Init */
    txio_init(&io, cache, bytes_out, len);
    txio_bip341_init(&io, genesis_blockhash, genesis_blockhash_len);
    if (!is_elements)
        hash_u8(&io.ctx, 0); /* sighash epoch */
    /* Tx data */
    hash_u8(&io.ctx, sighash); /* hash_type */
    hash_le32(&io.ctx, tx->version);
    hash_le32(&io.ctx, tx->locktime);
#ifdef BUILD_ELEMENTS
    if (is_elements & !sh_anyonecanpay)
        txio_hash_sha_outpoint_flags(&io, tx);
#endif
    if (!sh_anyonecanpay && !sh_anyprevout) {
        txio_hash_sha_prevouts(&io, tx, TXIO_SHA_PREVOUTS);
#ifdef BUILD_ELEMENTS
        if (is_elements)
            txio_hash_sha_asset_amounts(&io, values, assets);
        else
#endif
            txio_hash_sha_amounts(&io, values);
        txio_hash_sha_scriptpubkeys(&io, scripts);
        txio_hash_sha_sequences(&io, tx, TXIO_SHA_SEQUENCES);
#ifdef BUILD_ELEMENTS
        if (is_elements) {
            txio_hash_sha_issuances(&io, tx, TXIO_SHA_ISSUANCES);
            txio_hash_sha_issuance_rangeproofs(&io, tx);
        }
#endif
    }
    if (output_type == WALLY_SIGHASH_ALL) {
#ifdef BUILD_ELEMENTS
        if (is_elements) {
            txio_hash_sha_outputs_elements(&io, tx, TXIO_SHA_OUTPUTS);
            txio_hash_sha_output_witnesses(&io, tx, TXIO_SHA_OUTPUT_WITNESSES);
        } else
#endif
            txio_hash_sha_outputs(&io, tx, TXIO_SHA_OUTPUTS);
    }
    /* Input data */
    hash_u8(&io.ctx, (tapleaf_script ? 1 : 0) * 2 + (annex ? 1 : 0)); /* spend_type */
    if (sh_anyprevout_anyscript) {
        // Note that this means sh_anyonecanpay is set so we check this first
        hash_le32(&io.ctx, tx->inputs[index].sequence); /* nSequence */
    } else if (sh_anyonecanpay || sh_anyprevout) {
        if (sh_anyonecanpay) {
            const struct wally_tx_input *txin = tx->inputs + index;
#ifdef BUILD_ELEMENTS
            if (is_elements)
                hash_u8(&io.ctx, txin_get_outpoint_flag(txin));
#endif
            hash_outpoint(&io.ctx, txin, 0);
        }
#ifdef BUILD_ELEMENTS
        if (is_elements)
            txio_hash_input_elements(&io, tx, index, scripts, assets, values,
                                     NULL, 0, WALLY_SIGTYPE_SW_V1);
        else
#endif
            txio_hash_input(&io, tx, index, scripts, values, NULL, 0, WALLY_SIGTYPE_SW_V1);
    } else {
        hash_le32(&io.ctx, index); /* input_index */
    }
    if (annex) {
        txio_hash_annex(&io, annex, annex_len);
    }
    /* Output data */
    if (output_type == WALLY_SIGHASH_SINGLE) {
        const struct wally_tx_output *txout = tx->outputs + index;
#ifdef BUILD_ELEMENTS
        if (is_elements) {
            txio_hash_sha_single_output_elements(&io, txout, TXIO_UNCACHED);
            txio_hash_sha_single_output_witness(&io, txout, TXIO_UNCACHED);
        } else
#endif
            txio_hash_sha_single_output(&io, txout, TXIO_UNCACHED);
    }
    /* Tapscript Extensions */
    if (tapleaf_script) {
        if (!sh_anyprevout_anyscript)
            txio_hash_tapleaf_hash(&io, TAPSCRIPT_LEAF_VERSION(is_elements),
                                   tapleaf_script, tapleaf_script_len, is_elements);
        hash_u8(&io.ctx, key_version & 0xff);
        hash_le32(&io.ctx, codesep_position);
    }
    return txio_done(&io, 0);
}

int wally_tx_get_input_signature_hash(
    const struct wally_tx *tx, size_t index,
    const struct wally_map *scripts,
    const struct wally_map *assets,
    const struct wally_map *values,
    const unsigned char *script, size_t script_len,
    uint32_t key_version,
    uint32_t codesep_position,
    const unsigned char *annex, size_t annex_len,
    const unsigned char *genesis_blockhash, size_t genesis_blockhash_len,
    uint32_t sighash,
    uint32_t flags,
    struct wally_map *cache,
    unsigned char *bytes_out, size_t len)
{
    size_t is_elements = 0;
    uint32_t sighash_type = flags & WALLY_SIGTYPE_MASK;

    /* Note txs without both inputs and outputs are invalid for signing */
    if (!tx_is_fully_valid(tx, 0) || !values ||
        BYTES_INVALID(script, script_len) || key_version > 1 ||
        codesep_position != WALLY_NO_CODESEPARATOR || /* TODO: Add support */
        BYTES_INVALID(annex, annex_len) ||
        BYTES_INVALID_N(genesis_blockhash, genesis_blockhash_len, SHA256_LEN) ||
        !flags || (flags & ~SIGTYPE_ALL) || !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

    if (cache && (cache == scripts || cache == assets || cache == values))
        return WALLY_EINVAL; /* Caller error */

#ifdef BUILD_ELEMENTS
    if (wally_tx_is_elements(tx, &is_elements) != WALLY_OK)
        return WALLY_EINVAL;
#else
    (void)is_elements;
#endif

    switch (sighash) {
        case WALLY_SIGHASH_DEFAULT:
#if 0
            /* TODO: The previous impl allows a sighash of 0 for
             * pre-segwit/segwit v0 txs. We should probably disallow this.
             */
            if (sighash_type != WALLY_SIGTYPE_SW_V1)
                return WALLY_EINVAL; /* Only valid for taproot */
            break;
#endif
        case WALLY_SIGHASH_ALL:
        case WALLY_SIGHASH_NONE:
        case WALLY_SIGHASH_SINGLE:
        case WALLY_SIGHASH_ALL | WALLY_SIGHASH_ANYONECANPAY:
        case WALLY_SIGHASH_NONE | WALLY_SIGHASH_ANYONECANPAY:
        case WALLY_SIGHASH_SINGLE | WALLY_SIGHASH_ANYONECANPAY:
            break; /* Always valid */
        case WALLY_SIGHASH_ALL | WALLY_SIGHASH_ANYPREVOUT:
        case WALLY_SIGHASH_NONE | WALLY_SIGHASH_ANYPREVOUT:
        case WALLY_SIGHASH_SINGLE | WALLY_SIGHASH_ANYPREVOUT:
        case WALLY_SIGHASH_ALL | WALLY_SIGHASH_ANYPREVOUT | WALLY_SIGHASH_ANYONECANPAY:
        case WALLY_SIGHASH_NONE | WALLY_SIGHASH_ANYPREVOUT | WALLY_SIGHASH_ANYONECANPAY:
        case WALLY_SIGHASH_SINGLE | WALLY_SIGHASH_ANYPREVOUT | WALLY_SIGHASH_ANYONECANPAY:
            if (sighash_type == WALLY_SIGTYPE_PRE_SW ||
                sighash_type == WALLY_SIGTYPE_SW_V0) {
                if (!is_elements)
                    return WALLY_EINVAL; /* ANYPREVOUT == FORKID for BTC */
                break; /* ANYPREVOUT == RANGEPROOF for Elements */
            }
            if (sighash_type != WALLY_SIGTYPE_SW_V1 || key_version != 1)
                return WALLY_EINVAL; /* Only valid for taproot key version 1 */
            if (is_elements) {
                /* Activation status unclear and no ELIP: disallow for now */
                return WALLY_ERROR;
            }
            break;
        default:
            return WALLY_EINVAL; /* Unknown sighash type */
    }

    if (sighash_type == WALLY_SIGTYPE_PRE_SW)
        return legacy_signature_hash(tx, index, values, script, script_len,
                                     sighash, cache, is_elements,
                                     bytes_out, len);
    if (sighash_type == WALLY_SIGTYPE_SW_V0)
        return bip143_signature_hash(tx, index, values, script, script_len,
                                     sighash, cache, is_elements,
                                     bytes_out, len);
    if (sighash_type == WALLY_SIGTYPE_SW_V1)
        return bip341_signature_hash(tx, index, scripts, assets, values,
                                     script, script_len,
                                     key_version, codesep_position,
                                     annex, annex_len,
                                     genesis_blockhash, genesis_blockhash_len,
                                     sighash, cache, is_elements,
                                     bytes_out, len);
    return WALLY_EINVAL; /* Unknown sighash type */
}
