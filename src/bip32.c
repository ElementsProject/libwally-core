#include "internal.h"
#include "hmac.h"
#include "ccan/ccan/crypto/ripemd160/ripemd160.h"
#include "ccan/ccan/crypto/sha512/sha512.h"
#include "ccan/ccan/endian/endian.h"
#include "ccan/ccan/build_assert/build_assert.h"
#include <include/wally_bip32.h>
#include <include/wally_crypto.h>
#include <include/wally_map.h>
#include "bip32_int.h"

#define BIP32_BTC_DEFINED_FLAGS (BIP32_FLAG_KEY_PRIVATE | \
                                 BIP32_FLAG_KEY_PUBLIC | \
                                 BIP32_FLAG_SKIP_HASH | \
                                 BIP32_FLAG_STR_WILDCARD | \
                                 BIP32_FLAG_STR_BARE | \
                                 BIP32_FLAG_ALLOW_UPPER | \
                                 BIP32_FLAG_STR_MULTIPATH)

#ifdef BUILD_ELEMENTS
#define BIP32_ALL_DEFINED_FLAGS (BIP32_BTC_DEFINED_FLAGS | BIP32_FLAG_KEY_TWEAK_SUM)
#else
#define BIP32_ALL_DEFINED_FLAGS BIP32_BTC_DEFINED_FLAGS
#endif

static const unsigned char HMAC_KEY[] = {
    'B', 'i', 't', 'c', 'o', 'i', 'n', ' ', 's', 'e', 'e', 'd'
};

/* LCOV_EXCL_START */
/* Check assumptions we expect to hold true */
static void assert_bip32_assumptions(void)
{
#define key_off(member) offsetof(struct ext_key,  member)
#define key_size(member) sizeof(((struct ext_key *)0)->member)

    /* Our ripend buffers must be uint32_t aligned and the correct size */
    BUILD_ASSERT(key_off(parent160) % sizeof(uint32_t) == 0);
    BUILD_ASSERT(key_off(hash160) % sizeof(uint32_t) == 0);
    BUILD_ASSERT(key_size(parent160) == sizeof(struct ripemd160));
    BUILD_ASSERT(key_size(hash160) == sizeof(struct ripemd160));
    BUILD_ASSERT(key_size(priv_key) == EC_PRIVATE_KEY_LEN + 1);

    /* Our keys following the parity byte must be uint64_t aligned */
    BUILD_ASSERT((key_off(priv_key) + 1) % sizeof(uint64_t) == 0);
    BUILD_ASSERT((key_off(pub_key) + 1) % sizeof(uint64_t) == 0);

    /* child_num must be contigous after priv_key */
    BUILD_ASSERT((key_off(priv_key) + key_size(priv_key)) == key_off(child_num));

    /* We use priv_key[0] to determine if this extended key is public or
     * private, If priv_key[0] is BIP32_FLAG_KEY_PRIVATE then this key is private
     * with a computed public key present. If set to BIP32_FLAG_KEY_PUBLIC then
     * this is a public key with no private key (A BIP32 'neutered' key).
     *
     * For this to work BIP32_FLAG_KEY_PRIVATE must be zero so the whole 33 byte
     * private key is valid when serialized, and BIP32_FLAG_KEY_PUBLIC cannot be
     * 2 or 3 as they are valid parity bytes for public keys.
     */
    BUILD_ASSERT(BIP32_FLAG_KEY_PRIVATE == 0);
    BUILD_ASSERT(BIP32_FLAG_KEY_PUBLIC != BIP32_FLAG_KEY_PRIVATE &&
                 BIP32_FLAG_KEY_PUBLIC != 2u &&
                 BIP32_FLAG_KEY_PUBLIC != 3u);
}
/* LCOV_EXCL_STOP */

static bool child_is_hardened(uint32_t child_num)
{
    return child_num >= BIP32_INITIAL_HARDENED_CHILD;
}

static bool version_is_valid(uint32_t ver, uint32_t flags)
{
    if (ver == BIP32_VER_MAIN_PRIVATE || ver == BIP32_VER_TEST_PRIVATE)
        return true;

    return flags == BIP32_FLAG_KEY_PUBLIC &&
           (ver == BIP32_VER_MAIN_PUBLIC || ver == BIP32_VER_TEST_PUBLIC);
}

static bool version_is_mainnet(uint32_t ver)
{
    return ver == BIP32_VER_MAIN_PRIVATE || ver == BIP32_VER_MAIN_PUBLIC;
}

static bool is_hardened_indicator(char c, bool allow_upper)
{
    return c == '\'' || c == 'h' || (allow_upper && c == 'H');
}

static size_t get_child_num(const char *str, size_t str_len, bool allow_upper, uint32_t *v)
{
    uint64_t value = 0;
    size_t i = 0;
    while (i < str_len && str[i] >= '0' && str[i] <= '9') {
        value = value * 10 + (uint64_t)(str[i] - '0');
        if (value >= BIP32_INITIAL_HARDENED_CHILD)
            return 0; /* Derivation index too large */
        ++i;
    }
    if (i) {
        if (i < str_len && is_hardened_indicator(str[i], allow_upper)) {
            value |= BIP32_INITIAL_HARDENED_CHILD;
            ++i;
        }
        *v = value & 0xffffffff;
    }
    return i;
}

static int check_reused_child_num(struct wally_map *child_map,
                                  uint64_t *first64, size_t remaining_len,
                                  uint32_t child_num)
{
    if (child_num < 64) {
        /* Fast path for small numbers uses 'first64' as a bitset */
        if ((*first64) & (uint64_t)1 << child_num)
            return WALLY_EINVAL; /* Re-used */
        (*first64) |= (uint64_t)1 << child_num;
        return WALLY_OK; /* Unused, added to the bitset */
    } else {
        /* Look up large numbers in 'child_map' */
        int ret;
        size_t found_idx;
        if (!child_map->items_allocation_len) {
            /* Initialize on demand, try to minimize reallocs */
            ret = wally_map_init((remaining_len >> 2) + 1, NULL, child_map);
            if (ret != WALLY_OK)
                return ret;
        } else {
            ret = wally_map_find_integer(child_map, child_num, &found_idx);
            if (ret != WALLY_OK || found_idx != 0)
                return WALLY_EINVAL; /* Re-used */
        }
        /* Unused, add it to 'child_map' */
        return wally_map_add_integer(child_map, child_num, NULL, 0);
    }
}

static int get_multi_index(const char *str, size_t str_len,
                           uint32_t multi_index, bool allow_upper,
                           uint32_t *features, uint32_t *v, size_t *expr_len_out)
{
    struct wally_map child_map;
    uint64_t first64 = 0;
    size_t i = 1; /* Start at 1 to skip '<' */
    uint32_t cur_index = 0;
    bool found_ours = false;
    int ret = WALLY_OK;

    *expr_len_out = 0;

    if (!str_len || str[0] != '<')
        return WALLY_OK; /* Not a multi-index expression */

    child_map.items_allocation_len = 0; /* Initialized on-demand */

    while (i < str_len) {
        uint32_t value = 0;
        size_t expr_len = get_child_num(str + i, str_len - i, allow_upper, &value);
        if (!expr_len) {
            if (str[i] != '>' || !found_ours || cur_index < 2) {
                /* No number, improperly terminated, multi_index not found,
                 * or only a single number alone */
                break;
            }
            *features |= BIP32_PATH_IS_MULTIPATH;
            *features |= (cur_index << BIP32_PATH_MULTI_SHIFT);
            if (child_map.items_allocation_len)
                wally_map_clear(&child_map);
            *expr_len_out = i + 1; /* Consume trailing '>' */
            return WALLY_OK;
        }
        i += expr_len;
        ret = check_reused_child_num(&child_map, &first64, str_len - i, value);
        if (ret != WALLY_OK)
            break;
        if (cur_index == multi_index) {
            found_ours = true;
            *v = value;
        }
        if (++cur_index > 255)
            break; /* Unsupported number of multi_indices */
        if (value & BIP32_INITIAL_HARDENED_CHILD)
            *features |= BIP32_PATH_IS_HARDENED;
        if (i < str_len) {
           if (str[i] == ';') {
               ++i;
               if (i == str_len || (str[i] < '0' || str[i] > '9'))
                   break; /* ';' not followed by number */
           } else if (str[i] != '>')
               break; /* Not terminated by '>' */
        }
    }
    /* No valid multi-index expression found */
    if (child_map.items_allocation_len)
        wally_map_clear(&child_map);
    *features = 0;
    *v = 0;
    return ret;
}

static int path_from_str_n(const char *str, size_t str_len,
                           uint32_t child_num, uint32_t multi_index,
                           uint32_t *features, uint32_t flags,
                           uint32_t *child_path, size_t child_path_len,
                           size_t *written)
{
    const bool allow_upper = flags & BIP32_FLAG_ALLOW_UPPER;
    size_t i = 0;
    int ret = WALLY_OK;

    if (written)
        *written = 0;

    if (!str || !str_len || child_num >= BIP32_INITIAL_HARDENED_CHILD ||
        (flags & ~BIP32_ALL_DEFINED_FLAGS) ||
        (!(flags & BIP32_FLAG_STR_WILDCARD) && child_num) ||
        (!(flags & BIP32_FLAG_STR_MULTIPATH) && multi_index) ||
        !child_path || !child_path_len || !features || !written)
        goto fail;

    *features = 0;
    *written = 0;

    if (flags & BIP32_FLAG_STR_BARE) {
        if (i < str_len && str[i] == '/')
            goto fail; /* bare path must start with a number */
        *features |= BIP32_PATH_IS_BARE;
    } else {
        size_t start = i;
        if (i < str_len && (str[i] == 'm' || (allow_upper && str[i] == 'M')))
            ++i; /* Skip */
        if (i < str_len && str[i] == '/') {
            ++i; /* Skip */
        } else if (i == start + 1)
            goto fail; /* Leading m with no following slash */
        if (start == i)
            *features |= BIP32_PATH_IS_BARE;
    }

    while (i < str_len) {
        size_t expr_len = 0;
        uint32_t v = 0;

        if (str[i] == '<') {
            /* Start of a multi-path expression */
            if (!(flags & BIP32_FLAG_STR_MULTIPATH))
                goto fail; /* Multi-path not allowed */
            flags &= ~BIP32_FLAG_STR_MULTIPATH; /* Only allow one multi-path */
            ret = get_multi_index(str + i, str_len - i, multi_index,
                                  allow_upper, features, &v, &expr_len);
            if (ret != WALLY_OK || !expr_len)
                goto fail; /* Error during parse or invalid multi-path */

        } else if (str[i] == '*') {
            /* Wildcard ('*') */
            if (!(flags & BIP32_FLAG_STR_WILDCARD))
                goto fail; /* Wildcard not allowed, or previously seen */
            ++i;
            flags &= ~BIP32_FLAG_STR_WILDCARD; /* Only allow one wildcard */
            *features |= BIP32_PATH_IS_WILDCARD;
            *features |= (*written << BIP32_PATH_WILDCARD_SHIFT);
            v = child_num; /* Use the given child number for the wildcard value */
            if (i < str_len && is_hardened_indicator(str[i], allow_upper)) {
                v |= BIP32_INITIAL_HARDENED_CHILD;
                *features |= BIP32_PATH_IS_HARDENED;
                ++i;
            }
        } else {
            /* Child number */
            expr_len = get_child_num(str + i, str_len - i, allow_upper, &v);
            if (!expr_len)
                goto fail; /* Expected a number */
            if (v & BIP32_INITIAL_HARDENED_CHILD)
                *features |= BIP32_PATH_IS_HARDENED;
        }
        i += expr_len;
        if (i < str_len) {
            if (str[i] != '/' || i == str_len - 1)
                goto fail; /* Expected a slash, but not as the final element */
            ++i;
        }

        if (*written == child_path_len) {
            /* Continue counting the resulting length, but don't write any more */
            child_path = NULL;
        }
        if (child_path)
            child_path[*written] = v;
        ++*written;
    }

    if (*written && *written <= BIP32_PATH_MAX_LEN &&
        (!child_num || (*features & BIP32_PATH_IS_WILDCARD)) &&
        (!multi_index || (*features & BIP32_PATH_IS_MULTIPATH))) {
        *features |= (*written << BIP32_PATH_LEN_SHIFT);
        return WALLY_OK;
    }

fail:
    if (features)
        *features = 0;
    if (written)
        *written = 0;
    return ret != WALLY_OK ? ret : WALLY_EINVAL;
}

int bip32_path_from_str_n(const char *str, size_t str_len,
                          uint32_t child_num, uint32_t multi_index,
                          uint32_t flags,
                          uint32_t *child_path, size_t child_path_len,
                          size_t *written)
{
    uint32_t features;
    return path_from_str_n(str, str_len, child_num, multi_index, &features,
                           flags, child_path, child_path_len, written);
}

int bip32_path_from_str_n_len(const char *str, size_t str_len,
                              uint32_t child_num, uint32_t multi_index,
                              uint32_t flags,
                              size_t *written)
{
    uint32_t child_path;
    return bip32_path_from_str_n(str, str_len, child_num, multi_index,
                                 flags, &child_path, 1, written);
}

int bip32_path_from_str(const char *str, uint32_t child_num,
                        uint32_t multi_index, uint32_t flags,
                        uint32_t *child_path, size_t child_path_len,
                        size_t *written)
{
    uint32_t features;
    return path_from_str_n(str, str ? strlen(str) : 0, child_num,
                           multi_index, &features, flags,
                           child_path, child_path_len, written);
}

int bip32_path_from_str_len(const char *str, uint32_t child_num,
                            uint32_t multi_index, uint32_t flags,
                            size_t *written)
{
    return bip32_path_from_str_n_len(str, str ? strlen(str) : 0, child_num,
                           multi_index, flags, written);
}

int bip32_path_str_n_get_features(const char *str, size_t str_len,
                                  uint32_t *value_out)
{
    uint32_t dummy, child_num = 0, multi_index = 0;
    uint32_t flags = BIP32_FLAG_STR_WILDCARD | BIP32_FLAG_ALLOW_UPPER |
                     BIP32_FLAG_STR_MULTIPATH;
    size_t written;
    return path_from_str_n(str, str_len, child_num, multi_index, value_out,
                           flags, &dummy, 1, &written);
}

int bip32_path_str_get_features(const char *str, uint32_t *value_out)
{
    return bip32_path_str_n_get_features(str, str ? strlen(str) : 0, value_out);
}

static bool key_is_private(const struct ext_key *hdkey)
{
    return hdkey->priv_key[0] == BIP32_FLAG_KEY_PRIVATE;
}

/* Compute a public key from a private key */
static int key_compute_pub_key(struct ext_key *key_out)
{
    return wally_ec_public_key_from_private_key(key_out->priv_key + 1,
                                                EC_PRIVATE_KEY_LEN,
                                                key_out->pub_key,
                                                sizeof(key_out->pub_key));
}

WARN_UNUSED_RESULT static int key_compute_hash160(struct ext_key *key_out)
{
    return wally_hash160(key_out->pub_key, sizeof(key_out->pub_key),
                         key_out->hash160, sizeof(key_out->hash160));
}

int bip32_key_free(const struct ext_key *hdkey)
{
    if (!hdkey)
        return WALLY_EINVAL;
    clear_and_free((void *)hdkey, sizeof(*hdkey));
    return WALLY_OK;
}

static bool is_valid_parent160_len(size_t len) {
    /* Allow partial as well as full fingerprints */
    return len == BIP32_KEY_FINGERPRINT_LEN || len == key_size(parent160);
}

static bool is_valid_seed_len(size_t len) {
    return len == BIP32_ENTROPY_LEN_512 || len == BIP32_ENTROPY_LEN_256 ||
           len == BIP32_ENTROPY_LEN_128;
}

/* Wipe a key and return failure for the caller to propigate */
static int wipe_key_fail(struct ext_key *key_out)
{
    wally_clear(key_out, sizeof(*key_out));
    return WALLY_EINVAL;
}

/* Wipe a key and return a hashing failure for the caller to propagate */
static int wipe_key_error(struct ext_key *key_out)
{
    wally_clear(key_out, sizeof(*key_out));
    return WALLY_ERROR;
}

int bip32_key_from_private_key(uint32_t version,
                               const unsigned char *priv_key, size_t priv_key_len,
                               struct ext_key *key_out)
{
    const secp256k1_context *ctx;

    if (key_out)
        wally_clear(key_out, sizeof(*key_out));

    if (!(ctx = secp_ctx()))
        return WALLY_ENOMEM;

    if (!version_is_valid(version, BIP32_FLAG_KEY_PRIVATE) ||
        !priv_key || priv_key_len != EC_PRIVATE_KEY_LEN || !key_out)
        return WALLY_EINVAL;

    /* Check that the generated private key is valid */
    if (!secp256k1_ec_seckey_verify(ctx, priv_key)) {
        return WALLY_ERROR; /* Invalid private key */
    }

    key_out->version = version;
    /* Copy the private key and set its prefix */
    key_out->priv_key[0] = BIP32_FLAG_KEY_PRIVATE;
    wally_memcpy(key_out->priv_key + 1, priv_key, priv_key_len);
    /* Compute the public key */
    if (key_compute_pub_key(key_out) != WALLY_OK)
        return wipe_key_fail(key_out);

    /* Returned key is partial; it must be further initialized for deriving */
    return WALLY_OK;
}

int bip32_key_from_seed_custom(const unsigned char *bytes, size_t bytes_len,
                               uint32_t version,
                               const unsigned char *hmac_key, size_t hmac_key_len,
                               uint32_t flags, struct ext_key *key_out)
{
    struct sha512 sha;
    int ret;

    if (key_out)
        wally_clear(key_out, sizeof(*key_out));

    if (!bytes || !is_valid_seed_len(bytes_len) ||
        (hmac_key == NULL) != (hmac_key_len == 0) ||
        (flags & ~BIP32_FLAG_SKIP_HASH) || !key_out)
        return WALLY_EINVAL;

    if (!hmac_key) {
        hmac_key = HMAC_KEY; /* Use the default BIP32 hmac key */
        hmac_key_len = sizeof(HMAC_KEY);
    }

    /* Generate private key and chain code */
    ret = hmac_sha512_impl(&sha, hmac_key, hmac_key_len, bytes, bytes_len);
    if (ret == WALLY_OK)
        ret = bip32_key_from_private_key(version, sha.u.u8, EC_PRIVATE_KEY_LEN, key_out);
    if (ret == WALLY_OK) {
        /* Copy the chain code and set other members */
        wally_memcpy(key_out->chain_code, sha.u.u8 + sizeof(sha) / 2, sizeof(sha) / 2);
        key_out->depth = 0; /* Master key, depth 0 */
        key_out->child_num = 0;
        if (!(flags & BIP32_FLAG_SKIP_HASH) &&
            (ret = key_compute_hash160(key_out)) != WALLY_OK)
            wally_clear(key_out, sizeof(*key_out));
    }
    wally_clear(&sha, sizeof(sha));
    return ret;
}

int bip32_key_from_seed(const unsigned char *bytes, size_t bytes_len,
                        uint32_t version, uint32_t flags,
                        struct ext_key *key_out)
{
    return bip32_key_from_seed_custom(bytes, bytes_len, version,
                                      NULL, 0, flags, key_out);
}

#define ALLOC_KEY() \
    if (!output) \
        return WALLY_EINVAL; \
    *output = wally_calloc(sizeof(struct ext_key)); \
    if (!*output) \
        return WALLY_ENOMEM

int bip32_key_from_seed_custom_alloc(const unsigned char *bytes, size_t bytes_len,
                                     uint32_t version,
                                     const unsigned char *hmac_key, size_t hmac_key_len,
                                     uint32_t flags, struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_from_seed_custom(bytes, bytes_len, version,
                                     hmac_key, hmac_key_len, flags, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

int bip32_key_from_seed_alloc(const unsigned char *bytes, size_t bytes_len,
                              uint32_t version, uint32_t flags,
                              struct ext_key **output)
{
    return bip32_key_from_seed_custom_alloc(bytes, bytes_len, version,
                                            NULL, 0, flags, output);
}

static unsigned char *copy_out(unsigned char *dest,
                               const void *src, size_t len)
{
    wally_memcpy(dest, src, len);
    return dest + len;
}

static bool key_is_valid(const struct ext_key *hdkey)
{
    bool is_private = key_is_private(hdkey);
    bool is_master = !hdkey->depth;
    uint8_t ver_flags = is_private ? BIP32_FLAG_KEY_PRIVATE : BIP32_FLAG_KEY_PUBLIC;

    if (!version_is_valid(hdkey->version, ver_flags))
        return false;

    if (mem_is_zero(hdkey->chain_code, sizeof(hdkey->chain_code)) ||
        (hdkey->pub_key[0] != 0x2 && hdkey->pub_key[0] != 0x3) ||
        mem_is_zero(hdkey->pub_key + 1, sizeof(hdkey->pub_key) - 1))
        return false;

    if (hdkey->priv_key[0] != BIP32_FLAG_KEY_PUBLIC &&
        hdkey->priv_key[0] != BIP32_FLAG_KEY_PRIVATE)
        return false;

    if (is_private &&
        mem_is_zero(hdkey->priv_key + 1, sizeof(hdkey->priv_key) - 1))
        return false;

    if (is_master &&
        !mem_is_zero(hdkey->parent160, sizeof(hdkey->parent160)))
        return false;

    return true;
}

int bip32_key_serialize(const struct ext_key *hdkey, uint32_t flags,
                        unsigned char *bytes_out, size_t len)
{
    const bool serialize_private = !(flags & BIP32_FLAG_KEY_PUBLIC);
    unsigned char *out = bytes_out;
    uint32_t tmp32;
    beint32_t tmp32_be;

    if (flags & ~BIP32_FLAG_KEY_PUBLIC)
        return WALLY_EINVAL; /* Only this flag makes sense here */

    /* Validate our arguments and then the input key */
    if (!hdkey ||
        (serialize_private && !key_is_private(hdkey)) ||
        !key_is_valid(hdkey) ||
        !bytes_out || len != BIP32_SERIALIZED_LEN)
        return WALLY_EINVAL;

    tmp32 = hdkey->version;
    if (!serialize_private) {
        /* Change version if serializing the public part of a private key */
        if (tmp32 == BIP32_VER_MAIN_PRIVATE)
            tmp32 = BIP32_VER_MAIN_PUBLIC;
        else if (tmp32 == BIP32_VER_TEST_PRIVATE)
            tmp32 = BIP32_VER_TEST_PUBLIC;
    }
    tmp32_be = cpu_to_be32(tmp32);
    out = copy_out(out, &tmp32_be, sizeof(tmp32_be));

    *out++ = hdkey->depth;

    /* Save the first 32 bits of the parent key (aka fingerprint) only */
    out = copy_out(out, hdkey->parent160, BIP32_KEY_FINGERPRINT_LEN);

    tmp32_be = cpu_to_be32(hdkey->child_num);
    out = copy_out(out, &tmp32_be, sizeof(tmp32_be));

    out = copy_out(out, hdkey->chain_code, sizeof(hdkey->chain_code));

    if (serialize_private)
        copy_out(out, hdkey->priv_key, sizeof(hdkey->priv_key));
    else
        copy_out(out, hdkey->pub_key, sizeof(hdkey->pub_key));

    return WALLY_OK;
}

static const unsigned char *copy_in(void *dest,
                                    const unsigned char *src, size_t len)
{
    wally_memcpy(dest, src, len);
    return src + len;
}

int bip32_key_unserialize(const unsigned char *bytes, size_t bytes_len,
                          struct ext_key *key_out)
{
    if (!bytes || bytes_len != BIP32_SERIALIZED_LEN || !key_out)
        return WALLY_EINVAL;

    wally_clear(key_out, sizeof(*key_out));

    bytes = copy_in(&key_out->version, bytes, sizeof(key_out->version));
    key_out->version = be32_to_cpu(key_out->version);
    if (!version_is_valid(key_out->version, BIP32_FLAG_KEY_PUBLIC))
        return wipe_key_fail(key_out);

    bytes = copy_in(&key_out->depth, bytes, sizeof(key_out->depth));

    /* We only have a partial fingerprint available. Copy it, but the
     * user will need to call bip32_key_set_parent() (FIXME: Implement)
     * later if they want it to be fully populated.
     */
    bytes = copy_in(key_out->parent160, bytes, BIP32_KEY_FINGERPRINT_LEN);
    bytes = copy_in(&key_out->child_num, bytes, sizeof(key_out->child_num));
    key_out->child_num = be32_to_cpu(key_out->child_num);
    bytes = copy_in(key_out->chain_code, bytes, sizeof(key_out->chain_code));

    if (bytes[0] == BIP32_FLAG_KEY_PRIVATE) {
        if (key_out->version == BIP32_VER_MAIN_PUBLIC ||
            key_out->version == BIP32_VER_TEST_PUBLIC)
            return wipe_key_fail(key_out); /* Private key data in public key */

        copy_in(key_out->priv_key, bytes, sizeof(key_out->priv_key));
        if (key_compute_pub_key(key_out) != WALLY_OK)
            return wipe_key_fail(key_out);
    } else {
        if (key_out->version == BIP32_VER_MAIN_PRIVATE ||
            key_out->version == BIP32_VER_TEST_PRIVATE)
            return wipe_key_fail(key_out); /* Public key data in private key */

        if (wally_ec_public_key_verify(bytes, sizeof(key_out->pub_key)) != WALLY_OK)
            return wipe_key_fail(key_out); /* Invalid public key */

        copy_in(key_out->pub_key, bytes, sizeof(key_out->pub_key));
        bip32_key_strip_private_key(key_out);
    }

    if (key_compute_hash160(key_out) != WALLY_OK)
        return wipe_key_error(key_out);
    return WALLY_OK;
}

int bip32_key_unserialize_alloc(const unsigned char *bytes, size_t bytes_len,
                                struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_unserialize(bytes, bytes_len, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

#ifdef BUILD_ELEMENTS
static int bip32_seckey_tweak_add(const unsigned char *tweak, size_t tweak_len,
                                  struct ext_key *key_out)
{
    if (!tweak || tweak_len != sizeof(key_out->pub_key_tweak_sum) || !key_out)
        return WALLY_EINVAL;

    if (!mem_is_zero(key_out->pub_key_tweak_sum, tweak_len))
        return seckey_tweak_add(key_out->pub_key_tweak_sum, tweak) ? WALLY_OK : WALLY_EINVAL;

    /* tweak sum is zero: start with the tweak */
    memcpy(key_out->pub_key_tweak_sum, tweak, tweak_len);
    return WALLY_OK;
}
#endif /* BUILD_ELEMENTS */

/* BIP32: Child Key Derivations
 *
 * The spec doesn't have a simple table of derivations, its:
 *
 * Parent   Child    Hardened  Status  Path  In Spec
 * private  private  no        OK      m/n   Y
 * private  private  yes       OK      m/nH  Y
 * private  public   no        OK      -     N
 * private  public   yes       OK      -     N
 * public   private  no        FAIL   (N/A) (N/A)
 * public   private  yes       FAIL   (N/A) (N/A)
 * public   public   no        OK      M/n   N
 * public   public   yes       FAIL    M/nH (N/A)
 *
 * The spec path nomenclature only expresses derivations where the parent
 * and desired child type match. For private->public the derivation is
 * described in terms of private-private and public->public, but there are
 * no test vectors or paths describing these values to validate against.
 * Further, there are no public-public vectors in the BIP32 spec either.
 */
int bip32_key_from_parent(const struct ext_key *hdkey, uint32_t child_num,
                          uint32_t flags, struct ext_key *key_out)
{
    struct sha512 sha;
    const bool we_are_private = hdkey && key_is_private(hdkey);
    const bool derive_private = !(flags & BIP32_FLAG_KEY_PUBLIC);
    const bool hardened = child_is_hardened(child_num);
    int ret = WALLY_EINVAL;

    if (hdkey == key_out)
        return WALLY_EINVAL; /* Cannot derive a key in place */

    if (key_out)
        wally_clear(key_out, sizeof(*key_out)); /* Clear padding bytes */

   if (flags & ~BIP32_ALL_DEFINED_FLAGS)
        return WALLY_EINVAL; /* These flags are not defined yet */

    if (!hdkey || !key_out)
        return WALLY_EINVAL;

    if (!we_are_private && (derive_private || hardened))
        return WALLY_EINVAL; /* Unsupported derivation */

    if (hdkey->depth == 0xff)
        return WALLY_EINVAL; /* Maximum depth reached */

    /*
     *  Private parent -> private child:
     *    CKDpriv((kpar, cpar), i) -> (ki, ci)
     *
     *  Private parent -> public child:
     *    N(CKDpriv((kpar, cpar), i) -> (ki, ci))
     *  As we always calculate the public key, we can derive a public
     *  child by deriving a private one and stripping its private key.
     *
     * Public parent -> non hardened public child
     *    CKDpub((Kpar, cpar), i) -> (Ki, ci)
     */

    /* NB: We use the key_outs' priv_key+child_num to hold 'Data' here */
    if (hardened) {
        /* Hardened: Data = 0x00 || ser256(kpar) || ser32(i)) */
        wally_memcpy(key_out->priv_key, hdkey->priv_key, sizeof(hdkey->priv_key));
    } else {
        /* Non Hardened Private: Data = serP(point(kpar)) || ser32(i)
         * Non Hardened Public : Data = serP(kpar) || ser32(i)
         *   point(kpar) when par is private is the public key.
         */
        wally_memcpy(key_out->priv_key, hdkey->pub_key, sizeof(hdkey->pub_key));
    }

    /* This is the '|| ser32(i)' part of the above */
    key_out->child_num = cpu_to_be32(child_num);

    /* I = HMAC-SHA512(Key = cpar, Data) */
    if (hmac_sha512_impl(&sha, hdkey->chain_code, sizeof(hdkey->chain_code),
                         key_out->priv_key,
                         sizeof(key_out->priv_key) + sizeof(key_out->child_num)) != WALLY_OK) {
        ret = WALLY_ERROR;
        goto fail;
    }

    /* Split I into two 32-byte sequences, IL and IR
     * The returned chain code ci is IR (i.e. the 2nd half of our hmac sha512)
     */
    wally_memcpy(key_out->chain_code, sha.u.u8 + sizeof(sha) / 2,
           sizeof(key_out->chain_code));

    if (we_are_private) {
        /* The returned child key ki is parse256(IL) + kpar (mod n)
         * In case parse256(IL) ≥ n or ki = 0, the resulting key is invalid
         * (NOTE: seckey_tweak_add checks both conditions)
         */
        wally_memcpy(key_out->priv_key, hdkey->priv_key, sizeof(hdkey->priv_key));
        if (!seckey_tweak_add(key_out->priv_key + 1, sha.u.u8) ||
            key_compute_pub_key(key_out) != WALLY_OK)
            goto fail;
    } else {
        /* The returned child key ki is point(parse256(IL) + kpar)
         * In case parse256(IL) ≥ n or Ki is the point at infinity, the
         * resulting key is invalid (NOTE: wally_ec_public_key_tweak checks
         * both conditions)
         */
        if (wally_ec_public_key_tweak(hdkey->pub_key, sizeof(hdkey->pub_key),
                                      sha.u.u8, EC_PRIVATE_KEY_LEN,
                                      key_out->pub_key, sizeof(key_out->pub_key))
            != WALLY_OK)
            goto fail;
    }
#ifndef WALLY_ABI_NO_ELEMENTS
    memset(key_out->pub_key_tweak_sum, 0,
           sizeof(key_out->pub_key_tweak_sum));
#endif /* WALLY_ABI_NO_ELEMENTS */
#ifdef BUILD_ELEMENTS
    if (flags & BIP32_FLAG_KEY_TWEAK_SUM) {
        memcpy(key_out->pub_key_tweak_sum,
               hdkey->pub_key_tweak_sum, sizeof(hdkey->pub_key_tweak_sum));
        if (bip32_seckey_tweak_add(sha.u.u8, SHA256_LEN, key_out) != WALLY_OK)
            goto fail;
    }
#endif /* BUILD_ELEMENTS */

    if (derive_private) {
        if (version_is_mainnet(hdkey->version))
            key_out->version = BIP32_VER_MAIN_PRIVATE;
        else
            key_out->version = BIP32_VER_TEST_PRIVATE;

    } else {
        if (version_is_mainnet(hdkey->version))
            key_out->version = BIP32_VER_MAIN_PUBLIC;
        else
            key_out->version = BIP32_VER_TEST_PUBLIC;

        bip32_key_strip_private_key(key_out);
    }

    key_out->depth = hdkey->depth + 1;
    key_out->child_num = child_num;
    if (flags & BIP32_FLAG_SKIP_HASH)
        wally_clear_2(&key_out->parent160, sizeof(key_out->parent160),
                      &key_out->hash160, sizeof(key_out->hash160));
    else {
        memcpy(key_out->parent160, hdkey->hash160, sizeof(hdkey->hash160));
        if (key_compute_hash160(key_out) != WALLY_OK) {
            ret = WALLY_ERROR;
            goto fail;
        }
    }
    wally_clear(&sha, sizeof(sha));
    return WALLY_OK;
fail:
    wally_clear_2(&sha, sizeof(sha), key_out, sizeof(*key_out));
    return ret;
}

int bip32_key_from_parent_alloc(const struct ext_key *hdkey,
                                uint32_t child_num, uint32_t flags,
                                struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_from_parent(hdkey, child_num, flags, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

int bip32_key_from_parent_path(const struct ext_key *hdkey,
                               const uint32_t *child_path, size_t child_path_len,
                               uint32_t flags, struct ext_key *key_out)
{
    struct ext_key tmp[2];
    size_t i, tmp_idx = 0, private_until = 0;
    int ret = WALLY_OK;

    if (flags & ~BIP32_ALL_DEFINED_FLAGS)
        return WALLY_EINVAL; /* These flags are not defined yet */

    if (!hdkey || !child_path || !child_path_len || child_path_len > BIP32_PATH_MAX_LEN || !key_out)
        return WALLY_EINVAL;

    if (flags & BIP32_FLAG_KEY_PUBLIC) {
        /* Public derivation: Check for intermediate hardened keys */
        for (i = 0; i < child_path_len; ++i) {
            if (child_is_hardened(child_path[i]))
                private_until = i + 1; /* Derive privately until this index */
        }
        if (private_until && !key_is_private(hdkey))
            return WALLY_EINVAL; /* Unsupported derivation */
    }

    for (i = 0; i < child_path_len; ++i) {
        struct ext_key *derived = &tmp[tmp_idx];
        uint32_t derivation_flags = flags;

        if (private_until && i < private_until - 1) {
            /* Derive privately until we reach the last hardened child */
            derivation_flags &= ~BIP32_FLAG_KEY_PUBLIC;
            derivation_flags |= BIP32_FLAG_KEY_PRIVATE;
        }
        if (i + 2 < child_path_len)
            derivation_flags |= BIP32_FLAG_SKIP_HASH; /* Skip hash for internal keys */

        ret = bip32_key_from_parent(hdkey, child_path[i], derivation_flags, derived);
        if (ret != WALLY_OK)
            break;

        hdkey = derived;    /* Derived becomes next parent */
        tmp_idx = !tmp_idx; /* Use free slot in tmp for next derived */
    }

    if (ret == WALLY_OK)
        wally_memcpy(key_out, hdkey, sizeof(*key_out));

    wally_clear(tmp, sizeof(tmp));
    return ret;
}

int bip32_key_from_parent_path_alloc(const struct ext_key *hdkey,
                                     const uint32_t *child_path, size_t child_path_len,
                                     uint32_t flags,
                                     struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_from_parent_path(hdkey, child_path, child_path_len,
                                     flags, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

#ifndef WALLY_ABI_NO_ELEMENTS
int bip32_key_with_tweak_from_parent_path(const struct ext_key *hdkey,
                                          const uint32_t *child_path,
                                          size_t child_path_len,
                                          uint32_t flags,
                                          struct ext_key *output)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    /* KEY_TWEAK_SUM is required in flags in order to compute the key.
     * The tweak sum accumulates onto hdkey's, whose pub_key already
     * includes it: the derived pub_key is hdkey's plus the path tweaks */
    return bip32_key_from_parent_path(hdkey, child_path, child_path_len,
                                      flags | BIP32_FLAG_KEY_TWEAK_SUM,
                                      output);
#endif /* BUILD_ELEMENTS */
}

int bip32_key_with_tweak_from_parent_path_alloc(const struct ext_key *hdkey,
                                                const uint32_t *child_path, size_t child_path_len,
                                                uint32_t flags,
                                                struct ext_key **output)
{
#ifndef BUILD_ELEMENTS
    return WALLY_ERROR;
#else
    int ret;

    ALLOC_KEY();
    ret = bip32_key_with_tweak_from_parent_path(hdkey, child_path, child_path_len,
                                                flags, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
#endif /* BUILD_ELEMENTS */
}
#endif /* WALLY_ABI_NO_ELEMENTS */

int bip32_key_from_parent_path_str_n(const struct ext_key *hdkey,
                                     const char *str, size_t str_len,
                                     uint32_t child_num, uint32_t flags,
                                     struct ext_key *key_out)
{
    uint32_t path[BIP32_PATH_MAX_LEN], *path_p = path, features;
    const uint32_t multi_index = 0; /* Multi-path not supported */
    size_t written;
    if (flags & BIP32_FLAG_STR_MULTIPATH)
        return WALLY_EINVAL; /* Multi-path is not supported for this call */
    int ret = path_from_str_n(str, str_len, child_num, multi_index, &features,
                              flags, path_p, BIP32_PATH_MAX_LEN, &written);

    if (ret == WALLY_OK)
        ret = bip32_key_from_parent_path(hdkey, path, written, flags, key_out);

    return ret;
}

int bip32_key_from_parent_path_str(const struct ext_key *hdkey,
                                   const char *str,
                                   uint32_t child_num, uint32_t flags,
                                   struct ext_key *key_out)
{
    return bip32_key_from_parent_path_str_n(hdkey, str, str ? strlen(str) : 0,
                                            child_num, flags, key_out);
}

int bip32_key_from_parent_path_str_n_alloc(const struct ext_key *hdkey,
                                           const char *str, size_t str_len,
                                           uint32_t child_num, uint32_t flags,
                                           struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_from_parent_path_str_n(hdkey, str, str_len, child_num, flags, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

int bip32_key_from_parent_path_str_alloc(const struct ext_key *hdkey,
                                         const char *str,
                                         uint32_t child_num, uint32_t flags,
                                         struct ext_key **output)
{
    return bip32_key_from_parent_path_str_n_alloc(hdkey, str, str ? strlen(str) : 0,
                                                  child_num, flags, output);
}


int bip32_key_init_alloc(uint32_t version, uint32_t depth, uint32_t child_num,
                         const unsigned char *chain_code, size_t chain_code_len,
                         const unsigned char *pub_key, size_t pub_key_len,
                         const unsigned char *priv_key, size_t priv_key_len,
                         const unsigned char *hash160, size_t hash160_len,
                         const unsigned char *parent160, size_t parent160_len,
                         struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_init(version, depth, child_num, chain_code, chain_code_len,
                         pub_key, pub_key_len, priv_key, priv_key_len,
                         hash160, hash160_len, parent160, parent160_len, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

int bip32_key_init(uint32_t version, uint32_t depth, uint32_t child_num,
                   const unsigned char *chain_code, size_t chain_code_len,
                   const unsigned char *pub_key, size_t pub_key_len,
                   const unsigned char *priv_key, size_t priv_key_len,
                   const unsigned char *hash160, size_t hash160_len,
                   const unsigned char *parent160, size_t parent160_len,
                   struct ext_key *key_out)
{
    bool is_private_key;

    if (key_out)
        wally_clear(key_out, sizeof(*key_out));

    switch (version) {
    case BIP32_VER_MAIN_PRIVATE:
    case BIP32_VER_TEST_PRIVATE:
        is_private_key = true;
        if (!priv_key || priv_key_len != key_size(priv_key) - 1 ||
            mem_is_zero(priv_key, priv_key_len))
            return WALLY_EINVAL; /* Private wanted but not given */
        break;
    case BIP32_VER_MAIN_PUBLIC:
    case BIP32_VER_TEST_PUBLIC:
        is_private_key = false;
        if (!pub_key && !priv_key)
            return WALLY_EINVAL; /* Public wanted but neither given */
        break;
    default:
        return WALLY_EINVAL;
    }

    if (!chain_code || chain_code_len != key_size(chain_code))
        return WALLY_EINVAL;

    if ((priv_key && priv_key_len != key_size(priv_key) - 1) || (!priv_key && priv_key_len) ||
        (pub_key && pub_key_len != key_size(pub_key)) || (!pub_key && pub_key_len) ||
        (hash160 && hash160_len != key_size(hash160)) || (!hash160 && hash160_len) ||
        (parent160 && !is_valid_parent160_len(parent160_len)) ||
        (!parent160 && parent160_len) || depth > 0xff || !key_out)
        return WALLY_EINVAL;

    key_out->version = version;
    key_out->depth = depth;
    key_out->child_num = child_num;

    wally_memcpy(key_out->chain_code, chain_code, key_size(chain_code));

    if (is_private_key)
        wally_memcpy(key_out->priv_key + 1, priv_key, key_size(priv_key) - 1);
    else
        key_out->priv_key[0] = BIP32_FLAG_KEY_PUBLIC;

    if (priv_key && !mem_is_zero(priv_key, priv_key_len)) {
        /* Private key given: derive pubkey and compare if possible */
        if (wally_ec_public_key_from_private_key(priv_key, priv_key_len,
                                                 key_out->pub_key,
                                                 key_size(pub_key)) != WALLY_OK)
            return wipe_key_fail(key_out); /* Invalid private key */
        if (pub_key && memcmp(pub_key, key_out->pub_key, key_size(pub_key)) &&
            !mem_is_zero(pub_key, key_size(pub_key)))
            return wipe_key_fail(key_out); /* Derived pubkey != given pubkey */
    } else {
        /* Public key given */
        if (!pub_key ||
            wally_ec_public_key_verify(pub_key, key_size(pub_key)) != WALLY_OK)
            return wipe_key_fail(key_out); /* Missing or invalid pubkey */
        memcpy(key_out->pub_key, pub_key, key_size(pub_key));
    }

    /* The key hash always derives from the public key computed above, and an
     * all-zero supplied hash is treated as not having been given. */
    if (key_compute_hash160(key_out) != WALLY_OK)
        return wipe_key_error(key_out);
    if (hash160 && memcmp(hash160, key_out->hash160, key_size(hash160)) &&
        !mem_is_zero(hash160, key_size(hash160)))
        return wipe_key_fail(key_out); /* Derived hash160 != given hash160 */

    if (parent160)
        memcpy(key_out->parent160, parent160, parent160_len);

    return WALLY_OK;
}

int bip32_key_to_base58(const struct ext_key *hdkey,
                        uint32_t flags,
                        char **output)
{
    int ret;
    unsigned char bytes[BIP32_SERIALIZED_LEN];

    if ((ret = bip32_key_serialize(hdkey, flags, bytes, sizeof(bytes))))
        return ret;

    ret = wally_base58_from_bytes(bytes, BIP32_SERIALIZED_LEN, BASE58_FLAG_CHECKSUM, output);

    wally_clear(bytes, sizeof(bytes));
    return ret;
}

int bip32_key_from_base58_n(const char *base58, size_t base58_len,
                            struct ext_key *output)
{
    int ret;
    unsigned char bytes[BIP32_SERIALIZED_LEN + BASE58_CHECKSUM_LEN];
    size_t written;

    if ((ret = wally_base58_n_to_bytes(base58, base58_len, BASE58_FLAG_CHECKSUM,
                                       bytes, sizeof(bytes), &written)))
        return ret;

    if (written != BIP32_SERIALIZED_LEN)
        ret = WALLY_EINVAL;
    else
        ret = bip32_key_unserialize(bytes, BIP32_SERIALIZED_LEN, output);

    wally_clear(bytes, sizeof(bytes));
    return ret;
}

int bip32_key_from_base58(const char *base58,
                          struct ext_key *output)
{
    return bip32_key_from_base58_n(base58, base58 ? strlen(base58) : 0, output);
}

int bip32_key_from_base58_n_alloc(const char *base58, size_t base58_len,
                                  struct ext_key **output)
{
    int ret;

    ALLOC_KEY();
    ret = bip32_key_from_base58_n(base58, base58_len, *output);
    if (ret != WALLY_OK) {
        bip32_key_free(*output);
        *output = NULL;
    }
    return ret;
}

int bip32_key_from_base58_alloc(const char *base58,
                                struct ext_key **output)
{
    return bip32_key_from_base58_n_alloc(base58, base58 ? strlen(base58) : 0, output);
}

int bip32_key_strip_private_key(struct ext_key *key_out)
{
    if (!key_out)
        return WALLY_EINVAL;
    key_out->priv_key[0] = BIP32_FLAG_KEY_PUBLIC;
    wally_clear(key_out->priv_key + 1, sizeof(key_out->priv_key) - 1);
    return WALLY_OK;
}

int bip32_key_get_fingerprint(struct ext_key *hdkey,
                              unsigned char *bytes_out, size_t len)
{
    /* Validate our arguments and then the input key */
    if (!hdkey ||
        !key_is_valid(hdkey) ||
        !bytes_out || len != BIP32_KEY_FINGERPRINT_LEN)
        return WALLY_EINVAL;

    /* Derive hash160 if needed. */
    if (mem_is_zero(hdkey->hash160, sizeof(hdkey->hash160)) &&
        key_compute_hash160(hdkey) != WALLY_OK) {
        /* Leave hash160 zeroed so that it is computed again next time */
        wally_clear(hdkey->hash160, sizeof(hdkey->hash160));
        return WALLY_ERROR;
    }

    /* Fingerprint is first 32 bits of the key hash. */
    memcpy(bytes_out, hdkey->hash160, BIP32_KEY_FINGERPRINT_LEN);
    return WALLY_OK;
}

#if defined (SWIG_JAVA_BUILD) || defined (SWIG_PYTHON_BUILD) || defined (SWIG_JAVASCRIPT_BUILD) || defined(WASM_BUILD)

/* Getters for ext_key values */

static int getb_impl(const struct ext_key *hdkey,
                     const unsigned char *src, size_t src_len,
                     unsigned char *bytes_out, size_t len)
{
    if (!hdkey || !bytes_out || len != src_len)
        return WALLY_EINVAL;
    wally_memcpy(bytes_out, src, len);
    return WALLY_OK;
}

#define GET_B(name) \
    int bip32_key_get_ ## name(const struct ext_key *hdkey, unsigned char *bytes_out, size_t len) { \
        return getb_impl(hdkey, hdkey->name, sizeof(hdkey->name), bytes_out, len); \
    }

GET_B(chain_code)
GET_B(parent160)
GET_B(hash160)
GET_B(pub_key)
#ifndef WALLY_ABI_NO_ELEMENTS
#ifndef BUILD_ELEMENTS
int bip32_key_get_pub_key_tweak_sum(const struct ext_key *hdkey, unsigned char *bytes_out, size_t len) {
    return WALLY_ERROR;
}
#else
GET_B(pub_key_tweak_sum)
#endif /* BUILD_ELEMENTS */
#endif /* WALLY_ABI_NO_ELEMENTS */

int bip32_key_get_priv_key(const struct ext_key *hdkey, unsigned char *bytes_out, size_t len) {
    return getb_impl(hdkey, hdkey->priv_key + 1, sizeof(hdkey->priv_key) - 1, bytes_out, len);
}


#define GET_I(name) \
    int bip32_key_get_ ## name(const struct ext_key *hdkey, size_t *written) { \
        if (written) *written = 0; \
        if (!hdkey || !written) return WALLY_EINVAL; \
        *written = hdkey->name; \
        return WALLY_OK; \
    }

GET_I(depth)
GET_I(child_num)
GET_I(version)

#endif /* SWIG_JAVA_BUILD/SWIG_PYTHON_BUILD/SWIG_JAVASCRIPT_BUILD/WASM_BUILD */
