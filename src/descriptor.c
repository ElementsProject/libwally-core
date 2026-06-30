#include "internal.h"

#include "descriptor_int.h"
#include "script.h"
#include "script_int.h"
#include "tx_io.h"

#include <include/wally_address.h>
#include <include/wally_bip32.h>
#include <include/wally_crypto.h>
#include <include/wally_descriptor.h>
#include <include/wally_map.h>
#include <include/wally_script.h>
#ifndef BUILD_STANDARD_SECP
#include <include/wally_musig.h>
#endif
#ifdef BUILD_ELEMENTS
#include <include/wally_elements.h>
#endif

#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>

#define MS_FLAGS_ALL (WALLY_MINISCRIPT_TAPSCRIPT | \
        WALLY_MINISCRIPT_ONLY | \
        WALLY_MINISCRIPT_REQUIRE_CHECKSUM | \
        WALLY_MINISCRIPT_POLICY_TEMPLATE | \
        WALLY_MINISCRIPT_UNIQUE_KEYPATHS | \
        WALLY_MINISCRIPT_AS_ELEMENTS | \
        WALLY_MINISCRIPT_ALLOW_NON_SANE)
#define MS_FLAGS_CANONICALIZE (WALLY_MINISCRIPT_REQUIRE_CHECKSUM | \
        WALLY_MINISCRIPT_POLICY_TEMPLATE)

/* OP_0 properties: Bzudemsxk */
#define PROP_OP_0  (TYPE_B | PROP_Z | PROP_U | PROP_D | PROP_E | PROP_M | PROP_S | PROP_X | PROP_K)
/* OP_1 properties: Bzufmxk */
#define PROP_OP_1  (TYPE_B | PROP_Z | PROP_U | PROP_F | PROP_M | PROP_X | PROP_K)

#define DESCRIPTOR_MIN_SIZE     20
#define MINISCRIPT_MULTI_MAX    20
#define MULTI_A_NUM_KEYS_MAX    999 /* BIP-342: stack limited to 1000 elements, one used by the threshold */
#define REDEEM_SCRIPT_MAX_SIZE  520
#define WITNESS_SCRIPT_MAX_SIZE 10000
#define DESCRIPTOR_SEQ_LOCKTIME_TYPE_FLAG 0x00400000
#define DESCRIPTOR_SEQ_LOCKTIME_MASK_BITS 0x0000ffff
#define DESCRIPTOR_LOCKTIME_THRESHOLD     500000000
#define DESCRIPTOR_CHECKSUM_LENGTH 8

struct addr_ver_t {
    const unsigned char network;
    const unsigned char version_p2pkh;
    const unsigned char version_p2sh;
    const unsigned char version_wif;
    const unsigned char elements_prefix;
    const char bech32[5];  /* bech32 prefix */
    const char blech32[4]; /* blech32 prefix */
};

static const struct addr_ver_t g_address_versions[] = {
    {
        WALLY_NETWORK_BITCOIN_MAINNET,
        WALLY_ADDRESS_VERSION_P2PKH_MAINNET,
        WALLY_ADDRESS_VERSION_P2SH_MAINNET,
        WALLY_ADDRESS_VERSION_WIF_MAINNET,
        0,
        { 'b', 'c', '\0', '\0', '\0' },
        { '\0', '\0', '\0', '\0' }
    },
    {
        WALLY_NETWORK_BITCOIN_TESTNET,
        WALLY_ADDRESS_VERSION_P2PKH_TESTNET,
        WALLY_ADDRESS_VERSION_P2SH_TESTNET,
        WALLY_ADDRESS_VERSION_WIF_TESTNET,
        0,
        { 't', 'b', '\0', '\0', '\0' },
        { '\0', '\0', '\0', '\0' }
    },
    {   /* Bitcoin regtest. This must remain immediately after WALLY_NETWORK_BITCOIN_TESTNET */
        WALLY_NETWORK_BITCOIN_REGTEST,
        WALLY_ADDRESS_VERSION_P2PKH_TESTNET,
        WALLY_ADDRESS_VERSION_P2SH_TESTNET,
        WALLY_ADDRESS_VERSION_WIF_TESTNET,
        0,
        { 'b', 'c', 'r', 't', '\0' },
        { '\0', '\0', '\0', '\0' }
    },
    {
        WALLY_NETWORK_LIQUID,
        WALLY_ADDRESS_VERSION_P2PKH_LIQUID,
        WALLY_ADDRESS_VERSION_P2SH_LIQUID,
        WALLY_ADDRESS_VERSION_WIF_MAINNET,
        12,
        { 'e', 'x', '\0', '\0', '\0' },
        { 'l', 'q', '\0', '\0' }
    },
    {
        WALLY_NETWORK_LIQUID_TESTNET,
        WALLY_ADDRESS_VERSION_P2PKH_LIQUID_TESTNET,
        WALLY_ADDRESS_VERSION_P2SH_LIQUID_TESTNET,
        WALLY_ADDRESS_VERSION_WIF_TESTNET,
        23,
        { 't', 'e', 'x', '\0', '\0' },
        { 't', 'l', 'q', '\0' }
    },
    {
        WALLY_NETWORK_LIQUID_REGTEST,
        WALLY_ADDRESS_VERSION_P2PKH_LIQUID_REGTEST,
        WALLY_ADDRESS_VERSION_P2SH_LIQUID_REGTEST,
        WALLY_ADDRESS_VERSION_WIF_TESTNET,
        4,
        { 'e', 'r', 't', '\0', '\0' },
        { 'e', 'l', '\0', '\0' }
    },
};

static int ctx_add_key_node(ms_ctx *ctx, ms_node *node)
{
    const char *v = (char *)node;
    return map_add(&ctx->keys, NULL, ctx->keys.num_items,
                   (unsigned char *)v, 1, true, false);
}

/* Copy a descriptor's evaluation context, setting the given indices.
 * On success the caller must ctx_clear(ctx) when done with the context.
 */
static int ctx_clone(const struct wally_descriptor *descriptor,
                     uint32_t variant, uint32_t multi_index,
                     uint32_t child_num, ms_ctx *ctx)
{
    memcpy(ctx, descriptor, sizeof(*ctx));
    ctx->variant = variant;
    ctx->child_num = child_num;
    ctx->multi_index = multi_index;
    ctx->path_buff = NULL;
    if (ctx->max_path_elems &&
        !(ctx->path_buff = wally_malloc(ctx->max_path_elems * sizeof(uint32_t))))
        return WALLY_ENOMEM;
    return WALLY_OK;
}

static inline void ctx_clear(ms_ctx *ctx)
{
    if (ctx->path_buff)
        wally_free(ctx->path_buff);
}

/* Check the generation index arguments for a descriptor */
static bool index_args_valid(const struct wally_descriptor *descriptor,
                             uint32_t variant, uint32_t multi_index,
                             uint32_t child_num)
{
    return descriptor && variant < descriptor->num_variants &&
           child_num < BIP32_INITIAL_HARDENED_CHILD &&
           (!child_num || (descriptor->features & WALLY_MS_IS_RANGED)) &&
           multi_index < descriptor->num_multipaths;
}

static int ensure_unique_keys(const ms_ctx *ctx, bool is_policy);

/* Built-in miniscript expressions */
typedef int (*node_verify_fn_t)(ms_ctx *ctx, ms_node *node);
typedef int (*node_gen_fn_t)(ms_ctx *ctx, ms_node *node,
                             unsigned char *script, size_t script_len, size_t *written);

struct ms_builtin_t {
    const char *name;
    const uint32_t name_len;
    const uint32_t kind;
    const uint32_t type_properties;
    const uint32_t child_count; /* Number of expected children */
    const node_verify_fn_t verify_fn;
    const node_gen_fn_t generate_fn;
};

/* FIXME: the max is actually 20 in a witness script */
#define CHECKMULTISIG_NUM_KEYS_MAX 15
struct multisig_sort_data_t {
    size_t pubkey_len;
    unsigned char pubkey[EC_PUBLIC_KEY_UNCOMPRESSED_LEN];
};

static const struct addr_ver_t *addr_ver_from_network(uint32_t network)
{
    size_t i;
    if (network != WALLY_NETWORK_NONE) {
        for (i = 0; i < NUM_ELEMS(g_address_versions); ++i) {
            if (network == g_address_versions[i].network)
                return g_address_versions + i;
        }
    }
    return NULL; /* Not found */
}

static const struct addr_ver_t *addr_ver_from_version(
    uint32_t version, const struct addr_ver_t *expected, bool *is_p2sh)
{
    size_t i;

    for (i = 0; i < NUM_ELEMS(g_address_versions); ++i) {
        const struct addr_ver_t *addr_ver = g_address_versions + i;
        if (version == addr_ver->version_p2pkh || version == addr_ver->version_p2sh) {
            /* Found a matching network based on base58 address version */
            if (expected && addr_ver->network != expected->network) {
                /* Mismatch on caller provided network */
                if (addr_ver->network == WALLY_NETWORK_BITCOIN_TESTNET &&
                    expected->network == WALLY_NETWORK_BITCOIN_REGTEST)
                    ++addr_ver; /* testnet/regtest use the same versions; use regtest */
                else
                    return NULL; /* Mismatch on provided network: Not found */
            }
            *is_p2sh = version == addr_ver->version_p2sh;
            return addr_ver; /* Found */
        }
    }
    return NULL; /* Not found */
}

static const struct addr_ver_t *addr_ver_from_family(
    const char *family, size_t family_len, uint32_t network)
{
    const struct addr_ver_t *addr_ver = addr_ver_from_network(network);
    if (!addr_ver || !family || strlen(addr_ver->bech32) != family_len ||
        memcmp(family, addr_ver->bech32, family_len))
        return NULL; /* Not found or mismatched address version */
    return addr_ver; /* Found */
}

/* Elements expressions cannot be used on a Bitcoin network. Elements also
 * tweaks taproot keys with different tagged hashes, so a Bitcoin tr()
 * expression cannot be used on an Elements network */
static bool is_wrong_network(const ms_ctx *ctx,
                             const struct addr_ver_t *addr_ver)
{
    const bool is_elements = ctx->features & WALLY_MS_IS_ELEMENTS;
    if (!addr_ver)
        return false;
    if (!addr_ver->blech32[0])
        return is_elements;
    if (is_elements || !(ctx->features & WALLY_MS_IS_TAPROOT))
        return false;
    /* Allow rawtr() for Elements since it is not tweaked like tr() */
    return !ctx->top_node || ctx->top_node->kind != KIND_DESCRIPTOR_RAW_TR;
}

/* Function prototype */
static const struct ms_builtin_t *builtin_get(const ms_node *node);
static int generate_script(ms_ctx *ctx, ms_node *node,
                           unsigned char *script, size_t script_len, size_t *written);
static int node_generation_size(const ms_node *node, size_t *total);
static int is_valid_policy_map(const struct wally_map *map_in, bool *is_elements);
static bool node_is_musig(const ms_node *node);
#ifndef BUILD_STANDARD_SECP
static int musig_derive_key(ms_ctx *ctx, const ms_node *node,
                            uint32_t flags, struct ext_key *output);
#endif

static bool is_elements_policy_map(const struct wally_map *map_in)
{
    /* Elements policy maps must have the blinding key @B first */
    return map_in && map_in->num_items && map_in->items[0].key_len == 2 &&
        map_in->items[0].key[0] == '@' && map_in->items[0].key[1] == 'B';
}

/* Wrapper for strtoll */
static bool strtoll_n(const char *str, size_t str_len, int64_t *v)
{
    char buf[21]; /* from -9223372036854775808 to 9223372036854775807 */
    char *end = NULL;

    if (!str_len || str_len > sizeof(buf) - 1u ||
        /* Must start with '-' or a number */
        (str[0] != '-' && (str[0] < '0' || str[0] > '9')) ||
        /* Must not contain leading zeros */
        (str[0] == '0' && str_len > 1) ||
        /* Must not be negative and contain leading zeros */
        (str[0] == '-' && str_len > 1 && str[1] == '0'))
        return false; /* Too short/long, or invalid format */

    memcpy(buf, str, str_len);
    buf[str_len] = '\0';
    *v = strtoll(buf, &end, 10);
    return end == buf + str_len && *v != LLONG_MIN && *v != LLONG_MAX;
}

/*
 * Checksum code adapted from bitcoin core: bitcoin/src/script/descriptor.cpp DescriptorChecksum()
 */
/* The character set for the checksum itself (same as bech32). */
static const char *checksum_charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static const unsigned char checksum_positions[] = {
    0x5f, 0x3c, 0x5d, 0x5c, 0x1d, 0x1e, 0x33, 0x10, 0x0b, 0x0c, 0x12, 0x34, 0x0f, 0x35, 0x36, 0x11,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x1c, 0x37, 0x38, 0x39, 0x3a, 0x3b,
    0x1b, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x0d, 0x5e, 0x0e, 0x3d, 0x3e,
    0x5b, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x1f, 0x3f, 0x20, 0x40
};

static inline size_t checksum_get_position(char c)
{
    return c < ' ' || c > '~' ? 0 : checksum_positions[(unsigned char)(c - ' ')];
}

static uint64_t poly_mod_descriptor_checksum(uint64_t c, int val)
{
    uint8_t c0 = c >> 35;
    c = ((c & 0x7ffffffff) << 5) ^ val;
    if (c0 & 1) c ^= 0xf5dee51989;
    if (c0 & 2) c ^= 0xa9fdca3312;
    if (c0 & 4) c ^= 0x1bab10e32d;
    if (c0 & 8) c ^= 0x3706b1677a;
    if (c0 & 16) c ^= 0x644d626ffd;
    return c;
}

static int generate_checksum(const char *str, size_t str_len, char *checksum_out)
{
    uint64_t c = 1;
    int cls = 0;
    int clscount = 0;
    size_t pos;
    size_t i;

    for (i = 0; i < str_len; ++i) {
        if ((pos = checksum_get_position(str[i])) == 0)
            return WALLY_EINVAL; /* Invalid character */
        --pos;
        /* Emit a symbol for the position inside the group, for every character. */
        c = poly_mod_descriptor_checksum(c, pos & 31);
        /* Accumulate the group numbers */
        cls = cls * 3 + (int)(pos >> 5);
        if (++clscount == 3) {
            /* Emit an extra symbol representing the group numbers, for every 3 characters. */
            c = poly_mod_descriptor_checksum(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if (clscount > 0)
        c = poly_mod_descriptor_checksum(c, cls);
    for (i = 0; i < DESCRIPTOR_CHECKSUM_LENGTH; ++i)
        c = poly_mod_descriptor_checksum(c, 0);
    c ^= 1;

    for (i = 0; i < DESCRIPTOR_CHECKSUM_LENGTH; ++i)
        checksum_out[i] = checksum_charset[(c >> (5 * (7 - i))) & 31];
    checksum_out[DESCRIPTOR_CHECKSUM_LENGTH] = '\0';

    return WALLY_OK;
}

typedef bool (*is_identifer_fn)(char c);

static bool is_identifer_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}
static bool is_policy_start_char(char c) { return c == '@'; }
static bool is_policy_id_char(char c) { return c >= '0' && c <= '9'; }
static bool is_elements_policy_id_char(char c) { return c == 'B' || is_policy_id_char(c); }

/* Add n to the canonicalized descriptor length in *len, leaving room for
 * the checksum separator, checksum and NUL terminator.
 * Returns false if the resulting length would overflow.
 */
static bool canonical_len_add(size_t *len, size_t n)
{
    const size_t max_len = SIZE_MAX - (1 + DESCRIPTOR_CHECKSUM_LENGTH + 1);
    if (n > max_len - *len)
        return false;
    *len += n;
    return true;
}

static int canonicalize_impl(const char *descriptor,
                             const struct wally_map *vars_in, uint32_t flags,
                             char **output, size_t *num_substitutions)
{
    const size_t VAR_MAX_NAME_LEN = 16;
    is_identifer_fn is_id_start = is_identifer_char, is_id_char = is_identifer_char;
    size_t required_len = 0;
    int key_index_hwm = -1;
    const char *p = descriptor, *start;
    char *out;
    bool found_policy_single = false, found_policy_multi = false;
    bool found_policy_elements = false;

    *output = NULL;
    *num_substitutions = 0;
    if (!descriptor || (flags & ~MS_FLAGS_CANONICALIZE))
        return WALLY_EINVAL;

    if (flags & WALLY_MINISCRIPT_POLICY_TEMPLATE) {
        const int ret = is_valid_policy_map(vars_in, &found_policy_elements);
        if (ret != WALLY_OK)
            return ret; /* Invalid policy variables given */
#ifndef BUILD_ELEMENTS
        if (found_policy_elements)
            return WALLY_EINVAL; /* No Elements support */
#endif
        is_id_start = is_policy_start_char;
        is_id_char = found_policy_elements ? is_elements_policy_id_char : is_policy_id_char;
    }

    /* First, find the length of the canonicalized descriptor */
    while (*p && *p != '#') {
        start = p;
        while (*p && *p != '#' && !is_id_start(*p))
            ++p;
        if (!canonical_len_add(&required_len, p - start))
            return WALLY_EINVAL; /* Too long */
        if (!is_id_start(*p))
            break;
        start = p++;
        while (is_id_char(*p))
            ++p;
        if (p != start) {
            const bool starts_with_digit = *start >= '0' && *start <= '9';
            const size_t lookup_len = p - start;
            if (!vars_in || lookup_len > VAR_MAX_NAME_LEN || starts_with_digit) {
                /* Too long/wrong format for an identifier */
                if (!canonical_len_add(&required_len, lookup_len))
                    return WALLY_EINVAL; /* Too long */
            } else {
                /* Lookup the potential identifier */
                const struct wally_map_item *item;
                item = wally_map_get(vars_in, (unsigned char*)start, lookup_len);
                if (!item) {
                    if (!canonical_len_add(&required_len, lookup_len))
                        return WALLY_EINVAL; /* Too long */
                    continue;
                }
                if (!canonical_len_add(&required_len, item->value_len))
                    return WALLY_EINVAL; /* Too long */
                ++*num_substitutions;
                if (flags & WALLY_MINISCRIPT_POLICY_TEMPLATE) {
                    int key_index = (int)(item - vars_in->items);
                    if (key_index > key_index_hwm + 1)
                        return WALLY_EINVAL; /* Must be ordered with no gaps */
                    if (key_index > key_index_hwm)
                        key_index_hwm = key_index;
                    if (found_policy_elements && key_index == 0) {
                        /* The blinding key in a ct() policy */
                        if (*p != ')' && *p != ',')
                            return WALLY_EINVAL; /* Must be a single key */
                        continue;
                    }
                    /* Check for a key path. Note that policies, unlike
                     * raw descriptors, cannot be used to encode single
                     * keys (as they are used to register wallet structures,
                     * not to expose single addresses).
                     */
                    if (*p++ != '/')
                        return WALLY_EINVAL;
                    if (!canonical_len_add(&required_len, 1))
                        return WALLY_EINVAL; /* Too long */
                    if (*p == '<') {
                        found_policy_multi = true;
                        continue;
                    }
                    if (*p++ != '*')
                        return WALLY_EINVAL;
                    if (*p == '*') {
                        found_policy_multi = true;
                        ++p;
                        if (!canonical_len_add(&required_len, strlen("<0;1>/*")))
                            return WALLY_EINVAL; /* Too long */
                    } else {
                        found_policy_single = true;
                        if (!canonical_len_add(&required_len, 1))
                            return WALLY_EINVAL; /* Too long */
                    }
                }
            }
        }
    }

    if (!*p && (flags & WALLY_MINISCRIPT_REQUIRE_CHECKSUM))
        return WALLY_EINVAL; /* Checksum required but not present */
    if (flags & WALLY_MINISCRIPT_POLICY_TEMPLATE) {
        if (found_policy_single && found_policy_multi)
            return WALLY_EINVAL; /* Cannot mix cardinality of policy keys */
        if (key_index_hwm == -1 || key_index_hwm != (int)vars_in->num_items - 1)
            return WALLY_EINVAL; /* One or more keys wasn't substituted */
    }
    if (!(*output = wally_malloc(required_len + 1 + DESCRIPTOR_CHECKSUM_LENGTH + 1)))
        return WALLY_ENOMEM;

    p = descriptor;
    out = *output;
    while (*p && *p != '#') {
        while (*p && *p != '#' && !is_id_start(*p)) {
            *out++ = *p++;
        }
        if (!is_id_start(*p))
            break;
        start = p++;
        while (is_id_char(*p))
            ++p;
        if (p != start) {
            const bool is_number = *start >= '0' && *start <= '9';
            size_t lookup_len = p - start;
            if (!vars_in || lookup_len > VAR_MAX_NAME_LEN || is_number)
                wally_memcpy(out, start, lookup_len);
            else {
                /* Lookup the potential identifier */
                const struct wally_map_item *item;
                item = wally_map_get(vars_in, (unsigned char*)start, lookup_len);
                lookup_len = item ? item->value_len : lookup_len;
                if (item && item->value && memchr(item->value, '#', item->value_len))
                    goto fail; /* Invalid substitution text */
                if (lookup_len) /* Substitution text may be empty (NULL) */
                    wally_memcpy(out, item ? (char *)item->value : start, lookup_len);
                if (item && flags & WALLY_MINISCRIPT_POLICY_TEMPLATE) {
                    if (p[0] == '/' && p[1] == '*' && p[2] == '*') {
                        out += lookup_len;
                        lookup_len = strlen("/<0;1>/*");
                        memcpy(out, "/<0;1>/*", lookup_len);
                        p += strlen("/**");
                    }
                }
            }
            out += lookup_len;
        }
    }

    if ((size_t)(out - *output) != required_len) {
        clear_and_free(*output, required_len + 1 + DESCRIPTOR_CHECKSUM_LENGTH + 1);
        *output = NULL;
        return WALLY_ERROR; /* Should not happen! */
    }

    *out++ = '#';
    out[DESCRIPTOR_CHECKSUM_LENGTH] = '\0';
    if (generate_checksum(*output, required_len, out) != WALLY_OK ||
        (*p == '#' && strcmp(p + 1, out))) {
        /* Invalid character in input or failed to match passed in checksum */
fail:
        clear_and_free(*output, required_len + 1 + DESCRIPTOR_CHECKSUM_LENGTH + 1);
        *output = NULL;
        return WALLY_EINVAL;
    }
    return WALLY_OK;
}

static uint32_t node_get_child_count(const ms_node *node)
{
    int32_t ret = 0;
    const ms_node *child;
    for (child = node->child; child; child = child->next)
        ++ret;
    return ret;
}

static bool node_has_uncompressed_key(const ms_ctx *ctx, const ms_node *node)
{
    if (ctx->features & WALLY_MS_IS_UNCOMPRESSED) {
        const ms_node *child;
        for (child = node->child; child; child = child->next)
            if ((child->flags & WALLY_MS_IS_UNCOMPRESSED) || node_has_uncompressed_key(ctx, child))
                return true;
    }
    return false;
}

static bool node_is_bare_number(const ms_node *node)
{
    /* A bare number must not have any wrappers applied */
    return node && node->kind == KIND_NUMBER && node->wrapper_str[0] == '\0';
}

static inline bool node_is_ct(const ms_node *node)
{
#ifdef BUILD_ELEMENTS
    return !node->parent && node->kind == KIND_DESCRIPTOR_CT;
#else
    (void)node;
    return false;
#endif
}

static int node_is_top(const ms_node *node)
{
    /* True if this is the top node in the descriptor
     * (ignoring ct() parent for Elements) */
    return !node->parent || node_is_ct(node->parent);
}

static bool node_is_root(const ms_node *node)
{
    /* True if this is a (possibly temporary) top level node, or an argument of a builtin,
     * or a direct child of a taptree branch node (each taptree leaf is an independent
     * miniscript expression that must be validated as its own root) */
    return !node->parent || node->parent->builtin ||
           node->parent->kind == KIND_BRANCH;
}

static bool node_must_be_xonly(const ms_node *node, uint32_t flags)
{
    /* True if this node must be treated as an x-only key */
    if (node->parent && (node->parent->kind == KIND_DESCRIPTOR_RAW_TR ||
                         node->parent->kind == KIND_DESCRIPTOR_TR))
        return true; /* Taproot internal key: x-only */
    if (node->parent && node_is_ct(node->parent))
        return false; /* ct() blinding key: Not x-only */
    return (flags & WALLY_MINISCRIPT_TAPSCRIPT) != 0;
}

/* Free node and all of its descendants (but not ->next siblings) */
static void node_free(ms_node *node, bool always_free)
{
    if (node) {
        ms_node *stack = node->child;
        while (true) {
            /* Free current node */
            if (always_free || node->kind & (KIND_RAW | KIND_ADDRESS) ||
                node->kind == KIND_PUBLIC_KEY || node->kind == KIND_PRIVATE_KEY)
                clear_and_free((void*)node->data, node->data_len);
            clear_and_free(node, sizeof(*node));

            if (!(node = stack))
                return; /* Done */

            /* continue processing the stack */
            stack = stack->next;
            ms_node *child = node->child;
            while (child) {
                /* push child siblings onto the stack of items to process */
                ms_node *next = child->next;
                child->next = stack;
                stack = child;
                child = next;
            }
        }
    }
}

static int node_derive_key(ms_ctx* ctx, const ms_node* node,
                           uint32_t flags, struct ext_key* output)
{
    const unsigned char* data = (const unsigned char*)node->data;

    wally_clear(output, sizeof(*output));

    if (node->kind == KIND_PUBLIC_KEY) {
        int ret;
        if (node->data_len == EC_XONLY_PUBLIC_KEY_LEN) {
            memcpy(output->pub_key+1, data, node->data_len);
            ret = WALLY_OK;
        } else
            ret = wally_ec_public_key_compress(data, node->data_len,
                                               output->pub_key,
                                               sizeof(output->pub_key));
        if (ret == WALLY_OK)
            ret = bip32_key_strip_private_key(output); /* Mark as pubkey only */
        return ret;
    } else if (node->kind == KIND_PRIVATE_KEY) {
        int ret;
        if (!(flags & BIP32_FLAG_KEY_PUBLIC)) {
            wally_memcpy(output->priv_key + 1, data, sizeof(output->priv_key) - 1);
            return WALLY_OK;
        }
        ret = wally_ec_public_key_from_private_key(data, node->data_len,
                                                   output->pub_key, sizeof(output->pub_key));
        if (ret == WALLY_OK)
            ret = bip32_key_strip_private_key(output); /* Mark as pubkey only */
        return ret;
    } else if (node->kind == KIND_RAW && node->parent &&
               node->parent->kind == KIND_DESCRIPTOR_SLIP77) {
        /* SLIP77 blinding key is returned as a private key */
        wally_memcpy(output->priv_key + 1, data, sizeof(output->priv_key) - 1);
        return WALLY_OK;
    }
#ifndef BUILD_STANDARD_SECP
    else if (node_is_musig(node)) {
        /* BIP-390 musig(): return the (possibly derived) aggregate key */
        return musig_derive_key(ctx, node, flags, output);
    }
#endif
    else if ((node->kind & KIND_BIP32) == KIND_BIP32) {
        int ret = bip32_key_from_base58_n(node->data, node->data_len, output);
        if (ret == WALLY_OK && node->child_path_len) {
            size_t path_len;
            const uint32_t path_flags = BIP32_FLAG_STR_WILDCARD |
                                        BIP32_FLAG_STR_BARE |
                                        BIP32_FLAG_STR_MULTIPATH;
            const uint32_t derive_flags = flags & (BIP32_FLAG_SKIP_HASH |
                                                   BIP32_FLAG_KEY_PUBLIC);
            const bool is_ranged = node->flags & WALLY_MS_IS_RANGED;
            const bool is_multi = node->flags & WALLY_MS_IS_MULTIPATH;
            struct ext_key derived;

            ret = bip32_path_from_str_n(node->child_path, node->child_path_len,
                                        is_ranged ? ctx->child_num : 0,
                                        is_multi ? ctx->multi_index : 0,
                                        path_flags, ctx->path_buff, ctx->max_path_elems,
                                        &path_len);
            if (ret == WALLY_OK)
                ret = bip32_key_from_parent_path(output, ctx->path_buff, path_len,
                                                 derive_flags, &derived);
            if (ret == WALLY_OK)
                memcpy(output, &derived, sizeof(derived));
            wally_clear(&derived, sizeof(derived));
        } else if (ret == WALLY_OK && (flags & BIP32_FLAG_KEY_PUBLIC)) {
            ret = bip32_key_strip_private_key(output);
        }
        return ret;
    }
    return WALLY_ERROR; /* Not a key node */
}

static bool has_two_different_lock_states(uint32_t primary, uint32_t secondary)
{
    return ((primary & PROP_G) && (secondary & PROP_H)) ||
            ((primary & PROP_H) && (secondary & PROP_G)) ||
            ((primary & PROP_I) && (secondary & PROP_J)) ||
            ((primary & PROP_J) && (secondary & PROP_I));
}

int wally_descriptor_free(ms_ctx *ctx)
{
    if (ctx) {
        /* Just clear the item storage, the actual items are owned by
         * the tree of nodes */
        clear_and_free(ctx->keys.items,
                       ctx->keys.num_items * sizeof(*ctx->keys.items));
        wally_free_string(ctx->src);
        node_free(ctx->top_node, false);
        clear_and_free(ctx, sizeof(*ctx));
    }
    return WALLY_OK;
}

static bool child_is_valid_script(const ms_node *node)
{
    /* Miniscript children must be top-level, i.e. type B. Descriptor-only
     * children (e.g. sortedmulti) have no miniscript type and are not checked.
     */
    return !(node->child->kind & KIND_MINISCRIPT) ||
           (node->child->type_properties & TYPE_B);
}

static int verify_sh(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (!node_is_top(node) || !node->child->builtin ||
        !child_is_valid_script(node))
        return WALLY_EINVAL;

    node->type_properties = node->child->type_properties;
    return WALLY_OK;
}

static int verify_wsh(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (node->parent && node->parent->kind != KIND_DESCRIPTOR_SH &&
        node->parent->kind != KIND_DESCRIPTOR_CT)
        return WALLY_EINVAL;
    if (!node->child->builtin || !child_is_valid_script(node) ||
        node_has_uncompressed_key(ctx, node))
        return WALLY_EINVAL;

    node->type_properties = node->child->type_properties;
    return WALLY_OK;
}

static int verify_pk(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (node->child->builtin || !(node->child->kind & KIND_KEY))
        return WALLY_EINVAL;
    if (node->parent && node_has_uncompressed_key(ctx, node) &&
        node->parent->kind != KIND_DESCRIPTOR_SH &&
        node->parent->kind != KIND_DESCRIPTOR_WSH)
        return WALLY_EINVAL;
    node->type_properties = builtin_get(node)->type_properties;
    return WALLY_OK;
}

static int verify_wpkh(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    ms_node *parent = node->parent;
    if (parent && (!parent->builtin || parent->kind & KIND_MINISCRIPT))
        return WALLY_EINVAL;
    if (node->child->builtin || !(node->child->kind & KIND_KEY))
        return WALLY_EINVAL;

    for (/* no-op */; parent; parent = parent->parent)
        if (parent->kind == KIND_DESCRIPTOR_WSH)
            return WALLY_EINVAL;

    return node_has_uncompressed_key(ctx, node) ?  WALLY_EINVAL : WALLY_OK;
}

static int verify_combo(ms_ctx *ctx, ms_node *node)
{
    const bool has_uncompressed_key = node_has_uncompressed_key(ctx, node);
    int ret;

    if (!node_is_top(node))
        return WALLY_EINVAL;

    if (has_uncompressed_key) {
        ctx->num_variants = 2; /* p2pk and p2pkh */
    } else {
        ctx->num_variants = 4; /* p2pk, p2pkh, p2wpkh and p2sh-p2wpkh */
    }
    ret = verify_pk(ctx, node);
    /* pkh is the same verification as pk, so skipped */
    if (ret == WALLY_OK && !has_uncompressed_key) {
        ret = verify_wpkh(ctx, node);
        /* p2sh, i.e. p2sh-wpkh is valid if pk and wpkh are */
    }
    /* Take our properties from the combo builtin; this means
     * you can't really say anything about combo validity.
     */
    node->type_properties = builtin_get(node)->type_properties;
    return ret;
}

static int verify_multi_impl(ms_ctx *ctx, ms_node *node, uint32_t flags, int32_t max_keys)
{
    const ms_node *top = node->child;
    ms_node *key = top ? top->next : NULL;
    int64_t key_count = 0;

    if (!top || !key || top->builtin ||
        !node_is_bare_number(top) || top->number < 1)
        return WALLY_EINVAL;

    if ((ctx->features & WALLY_MS_IS_TAPSCRIPT) != (flags & WALLY_MS_IS_TAPSCRIPT))
        return WALLY_EINVAL; /* _a/non-_a tapscript/non-tapscript mismatch */

    while (key) {
        if (key->builtin || !(key->kind & KIND_KEY) || ++key_count > max_keys)
            return WALLY_EINVAL;
        key = key->next;
    }
    if (top->number > key_count)
        return WALLY_EINVAL;

    node->type_properties = builtin_get(node)->type_properties;
    return WALLY_OK;
}

static int verify_multi(ms_ctx *ctx, ms_node *node)
{
    return verify_multi_impl(ctx, node, 0, MINISCRIPT_MULTI_MAX);
}

static int verify_multi_a(ms_ctx *ctx, ms_node *node)
{
    return verify_multi_impl(ctx, node, WALLY_MS_IS_TAPSCRIPT, MULTI_A_NUM_KEYS_MAX);
}

static int verify_addr(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (node->parent || node->child->builtin || !(node->child->kind & KIND_ADDRESS))
        return WALLY_EINVAL;
    return WALLY_OK;
}

static int verify_raw(ms_ctx *ctx, ms_node *node)
{
    const uint32_t child_count = node_get_child_count(node);
    (void)ctx;
    if (node->parent || child_count > 1)
        return WALLY_EINVAL;
    if (child_count && (node->child->builtin || !(node->child->kind & KIND_RAW)))
        return WALLY_EINVAL;
    ctx->features |= WALLY_MS_IS_RAW_EXPR;
    return WALLY_OK;
}

#ifndef BUILD_STANDARD_SECP
static int musig_pubkey_cmp(const void *a, const void *b)
{
    return memcmp(a, b, EC_PUBLIC_KEY_LEN);
}

static bool node_is_musig(const ms_node *node)
{
    return node->builtin && builtin_get(node)->kind == KIND_DESCRIPTOR_MUSIG;
}
#else
static bool node_is_musig(const ms_node *node) { (void)node; return false; }
#endif /* ndef BUILD_STANDARD_SECP */

static int verify_raw_tr(ms_ctx *ctx, ms_node *node)
{
    if (node->parent)
        return WALLY_EINVAL;
    if (!node_is_musig(node->child) &&
        (node->child->builtin || !(node->child->kind & KIND_KEY)))
        return WALLY_EINVAL;
    if (node_has_uncompressed_key(ctx, node))
        return WALLY_EINVAL;
    node->type_properties = builtin_get(node)->type_properties;
    ctx->features |= WALLY_MS_IS_RAW_EXPR;
    return WALLY_OK;
}

static int verify_tr(ms_ctx *ctx, ms_node *node)
{
    const uint32_t child_count = node_get_child_count(node);
    /* only tr(key) and tr(key, tree) is valid */
    if (child_count < 1u || child_count > 2u)
        return WALLY_EINVAL;
    if (!node_is_top(node))
        return WALLY_EINVAL;
    if (!node_is_musig(node->child) &&
        (node->child->builtin || !(node->child->kind & KIND_KEY)))
        return WALLY_EINVAL;
    if (node_has_uncompressed_key(ctx, node))
        return WALLY_EINVAL;
    node->type_properties = builtin_get(node)->type_properties;
    return WALLY_OK;
}

#ifndef BUILD_STANDARD_SECP
static int verify_musig(ms_ctx *ctx, ms_node *node)
{
    const uint32_t count = node_get_child_count(node);
    ms_node *key;

    /* Require at least 2 participants (wally_musig_pubkey_agg's minimum;
     * BIP-390 itself sets no minimum) */
    if (count < 2)
        return WALLY_EINVAL;

    /* BIP-390: musig() is only valid in taproot context */
    /* TODO: also allow miniscript pk/pkh parent kinds when tapscript path support is added (currently blocked by tr() FIXME) */
    if (!node->parent || !node->parent->builtin)
        return WALLY_EINVAL;
    {
        const uint32_t parent_kind = builtin_get(node->parent)->kind;
        if (parent_kind != KIND_DESCRIPTOR_TR && parent_kind != KIND_DESCRIPTOR_RAW_TR)
            return WALLY_EINVAL;
    }

    /* Each child must be a raw key expression; no nested musig(), no independent trailing paths */
    key = node->child;
    while (key) {
        if (key->builtin || !(key->kind & KIND_KEY))
            return WALLY_EINVAL;
        /* BIP-390: participant keys must not use hardened derivation (no private key available) */
        if (key->child_path_len) {
            uint32_t key_features;
            if (bip32_path_str_n_get_features(key->child_path, key->child_path_len,
                                              &key_features) != WALLY_OK)
                return WALLY_EINVAL;
            if (key_features & BIP32_PATH_IS_HARDENED)
                return WALLY_EINVAL;
            /* BIP-390: ranged or multi-path participant derivation is mutually
             * exclusive with derivation steps after the musig() expression */
            if (node->child_path_len &&
                (key_features & (BIP32_PATH_IS_WILDCARD | BIP32_PATH_IS_MULTIPATH)))
                return WALLY_EINVAL;
        }
        key = key->next;
    }

    /* Validate trailing derivation path if present (set in analyze_miniscript) */
    if (node->child_path_len) {
        uint32_t features, num_elems, num_multi, wildcard_pos;
        if (bip32_path_str_n_get_features(node->child_path,
                                          node->child_path_len,
                                          &features) != WALLY_OK)
            return WALLY_EINVAL;
        /* BIP-390: no hardened derivation after musig() */
        if (features & BIP32_PATH_IS_HARDENED)
            return WALLY_EINVAL;
        if (!(features & BIP32_PATH_IS_BARE))
            return WALLY_EINVAL;
        num_elems = (features & BIP32_PATH_LEN_MASK) >> BIP32_PATH_LEN_SHIFT;
        num_multi = (features & BIP32_PATH_MULTI_MASK) >> BIP32_PATH_MULTI_SHIFT;
        if (num_multi) {
            if (ctx->num_multipaths != 1 && ctx->num_multipaths != num_multi)
                return WALLY_EINVAL; /* Conflicting multi-path lengths */
            ctx->num_multipaths = num_multi;
            ctx->features |= WALLY_MS_IS_MULTIPATH;
            node->flags |= WALLY_MS_IS_MULTIPATH;
        }
        if (features & BIP32_PATH_IS_WILDCARD) {
            wildcard_pos = (features & BIP32_PATH_WILDCARD_MASK) >> BIP32_PATH_WILDCARD_SHIFT;
            if (wildcard_pos != num_elems - 1)
                return WALLY_EINVAL; /* Wildcard must be last element */
            ctx->features |= WALLY_MS_IS_RANGED;
            node->flags |= WALLY_MS_IS_RANGED;
        }
        if (num_elems > ctx->max_path_elems)
            ctx->max_path_elems = num_elems;
    }

    node->type_properties = builtin_get(node)->type_properties;
    /* Register the musig() aggregate itself as a key for introspection.
     * It is x-only, as are all taproot keys; its participants are not */
    node->flags |= WALLY_MS_IS_MUSIG | WALLY_MS_IS_X_ONLY;
    ctx->features |= WALLY_MS_IS_MUSIG | WALLY_MS_IS_X_ONLY;
    return ctx_add_key_node(ctx, node);
}

/* Derive the BIP-390 aggregate key of a musig() node.
 * Without a trailing path the result is a bare key holding the compressed
 * aggregate; otherwise it is the BIP-328 synthetic xpub derived to child_num.
 */
static int musig_derive_key(ms_ctx *ctx, const ms_node *node,
                            uint32_t flags, struct ext_key *output)
{
    const uint32_t n = node_get_child_count(node);
    unsigned char *pubkeys = NULL;
    unsigned char agg_xonly[EC_XONLY_PUBLIC_KEY_LEN];
    unsigned char agg_full[EC_PUBLIC_KEY_LEN];
    struct wally_musig_keyagg_cache *keyagg_cache = NULL;
    struct ext_key *synthetic_xpub = NULL;
    ms_node *key;
    uint32_t i;
    int ret;

    wally_clear(output, sizeof(*output));

    if (!(pubkeys = wally_malloc(n * EC_PUBLIC_KEY_LEN)))
        return WALLY_ENOMEM;

    /* Step 1: Resolve each participant key to a 33-byte compressed pubkey.
     * BIP-390 requires musig() participants to be standard key expressions
     * (xpub, WIF, compressed pubkey), which always produce 33-byte output. */
    key = node->child;
    for (i = 0; i < n; i++, key = key->next) {
        unsigned char buf[EC_PUBLIC_KEY_LEN];
        size_t key_written = 0;
        ret = generate_script(ctx, key, buf, sizeof(buf), &key_written);
        if (ret != WALLY_OK)
            goto cleanup;
        if (key_written != EC_PUBLIC_KEY_LEN) {
            ret = WALLY_EINVAL;
            goto cleanup;
        }
        memcpy(pubkeys + i * EC_PUBLIC_KEY_LEN, buf, EC_PUBLIC_KEY_LEN);
    }

    /* Step 2: Sort pubkeys lexicographically per BIP-390 */
    qsort(pubkeys, n, EC_PUBLIC_KEY_LEN, musig_pubkey_cmp);

    /* Step 3: Aggregate the sorted keys. The full compressed aggregate is
     * returned to the caller, and its real parity byte is required for
     * BIP-328 derivation below, so the x-only form alone is insufficient. */
    ret = wally_musig_pubkey_agg(pubkeys, n * EC_PUBLIC_KEY_LEN,
                                 agg_xonly, sizeof(agg_xonly), &keyagg_cache);
    if (ret == WALLY_OK)
        ret = wally_musig_pubkey_get(keyagg_cache, agg_full, sizeof(agg_full));
    if (ret != WALLY_OK)
        goto cleanup;

    if (!node->child_path_len) {
        /* No trailing path: the aggregate key is the result */
        memcpy(output->pub_key, agg_full, sizeof(agg_full));
        ret = bip32_key_strip_private_key(output); /* Mark as pubkey only */
    } else {
        /* Aggregate-then-derive: musig(k1,k2)/path
         * Per BIP-390: aggregate -> BIP-328 synthetic xpub -> derive child. */
        const bool is_mainnet = !ctx->addr_ver ||
                                ctx->addr_ver->network == WALLY_NETWORK_BITCOIN_MAINNET ||
                                ctx->addr_ver->network == WALLY_NETWORK_LIQUID;
        const uint32_t bip32_ver = is_mainnet ? BIP32_VER_MAIN_PUBLIC : BIP32_VER_TEST_PUBLIC;
        const uint32_t path_flags = BIP32_FLAG_STR_WILDCARD |
                                    BIP32_FLAG_STR_BARE |
                                    BIP32_FLAG_STR_MULTIPATH;
        /* The synthetic xpub is public-only, so KEY_PUBLIC is implied */
        const uint32_t derive_flags = (flags & BIP32_FLAG_SKIP_HASH) |
                                      BIP32_FLAG_KEY_PUBLIC;
        size_t path_len = 0;

        ret = wally_musig_pubkey_to_xpub(agg_full, sizeof(agg_full),
                                         bip32_ver, &synthetic_xpub);
        if (ret != WALLY_OK)
            goto cleanup;

        ret = bip32_path_from_str_n(
            node->child_path, node->child_path_len,
            (node->flags & WALLY_MS_IS_RANGED) ? ctx->child_num : 0,
            (node->flags & WALLY_MS_IS_MULTIPATH) ? ctx->multi_index : 0,
            path_flags, ctx->path_buff, ctx->max_path_elems, &path_len);
        if (ret == WALLY_OK)
            ret = bip32_key_from_parent_path(synthetic_xpub, ctx->path_buff,
                                             path_len, derive_flags, output);
        if (ret != WALLY_OK)
            wally_clear(output, sizeof(*output));
    }

cleanup:
    bip32_key_free(synthetic_xpub); /* NULL-safe; defensive free */
    wally_musig_keyagg_cache_free(keyagg_cache);
    wally_free(pubkeys);
    return ret;
}

static int generate_musig(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    struct ext_key key;
    int ret;

    *written = 0;

    ret = musig_derive_key(ctx, node, BIP32_FLAG_SKIP_HASH, &key);
    if (ret == WALLY_OK) {
        /* Taproot keys are x-only: skip the aggregate keys parity byte */
        if (script_len >= EC_XONLY_PUBLIC_KEY_LEN)
            memcpy(script, key.pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN);
        *written = EC_XONLY_PUBLIC_KEY_LEN;
    }
    wally_clear(&key, sizeof(key));
    return ret;
}
#endif /* ndef BUILD_STANDARD_SECP */

static int verify_delay(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (node->child->builtin || !node_is_bare_number(node->child) ||
        node->child->number < 1 || node->child->number > 0x7fffffff)
        return WALLY_EINVAL;

    node->type_properties = builtin_get(node)->type_properties;
    if (builtin_get(node)->kind == KIND_MINISCRIPT_OLDER) {
        const uint64_t value = node->child->number & ~DESCRIPTOR_SEQ_LOCKTIME_TYPE_FLAG;
        if (value > DESCRIPTOR_SEQ_LOCKTIME_MASK_BITS)
            return WALLY_EINVAL; /* invalid blocks/timesteps */
        if (node->child->number & DESCRIPTOR_SEQ_LOCKTIME_TYPE_FLAG)
            node->type_properties |= PROP_G;
        else
            node->type_properties |= PROP_H;
    } else {
        /* KIND_MINISCRIPT_AFTER */
        if (node->child->number >= DESCRIPTOR_LOCKTIME_THRESHOLD)
            node->type_properties |= PROP_I;
        else
            node->type_properties |= PROP_J;
    }
    return WALLY_OK;
}

static int verify_hash_type(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (node->child->builtin || !(node->child->kind & KIND_RAW))
        return WALLY_EINVAL;

    node->type_properties = builtin_get(node)->type_properties;
    return WALLY_OK;
}

static uint32_t verify_andor_property(uint32_t x_prop, uint32_t y_prop, uint32_t z_prop)
{
    /* Y and Z are both B, K, or V */
    uint32_t prop = PROP_X;
    uint32_t need_x = TYPE_B | PROP_D | PROP_U;
    uint32_t need_yz = TYPE_B | TYPE_K | TYPE_V;
    if ((x_prop & need_x) != need_x)
        return 0;
    if (!(y_prop & z_prop & need_yz))
        return 0;

    prop |= y_prop & z_prop & need_yz;
    prop |= x_prop & y_prop & z_prop & PROP_Z;
    if ((x_prop | (y_prop & z_prop)) & PROP_Z)
        prop |= (x_prop | (y_prop & z_prop)) & PROP_O;
    prop |= y_prop & z_prop & PROP_U;
    prop |= z_prop & PROP_D;
    prop |= (x_prop | y_prop | z_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    if (x_prop & PROP_S || y_prop & PROP_F) {
        prop |= z_prop & PROP_F;
        prop |= z_prop & PROP_E;
    }
    if (x_prop & PROP_E &&
        (x_prop | y_prop | z_prop) & PROP_S) {
        prop |= x_prop & y_prop & z_prop & PROP_M;
    }
    prop |= z_prop & (x_prop | y_prop) & PROP_S;
    if ((x_prop & y_prop & z_prop & PROP_K) &&
        !has_two_different_lock_states(x_prop, y_prop))
        prop |= PROP_K;
    return prop;
}

static int verify_andor(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    node->type_properties = verify_andor_property(node->child->type_properties,
                                                  node->child->next->type_properties,
                                                  node->child->next->next->type_properties);
    return node->type_properties ? WALLY_OK : WALLY_EINVAL;
}

static uint32_t verify_and_v_property(uint32_t x_prop, uint32_t y_prop)
{
    uint32_t prop = 0;
    prop |= x_prop & PROP_N;
    prop |= y_prop & (PROP_U | PROP_X);
    prop |= x_prop & y_prop & (PROP_D | PROP_M | PROP_Z);
    prop |= (x_prop | y_prop) & PROP_S;
    prop |= (x_prop | y_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    if (x_prop & TYPE_V)
        prop |= y_prop & (TYPE_K | TYPE_V | TYPE_B);
    if (x_prop & PROP_Z)
        prop |= y_prop & PROP_N;
    if ((x_prop | y_prop) & PROP_Z)
        prop |= (x_prop | y_prop) & PROP_O;
    if (y_prop & PROP_F || x_prop & PROP_S)
        prop |= PROP_F;
    if ((x_prop & y_prop & PROP_K) &&
        !has_two_different_lock_states(x_prop, y_prop))
        prop |= PROP_K;

    return prop & TYPE_MASK ? prop : 0;
}

static int verify_and_v(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    node->type_properties = verify_and_v_property(
        node->child->type_properties,
        node->child->next->type_properties);
    return node->type_properties ? WALLY_OK : WALLY_EINVAL;
}

static int verify_and_b(ms_ctx *ctx, ms_node *node)
{
    const uint32_t x_prop = node->child->type_properties;
    const uint32_t y_prop = node->child->next->type_properties;
    (void)ctx;
    node->type_properties = PROP_U | PROP_X;
    node->type_properties |= x_prop & y_prop & (PROP_D | PROP_Z | PROP_M);
    node->type_properties |= (x_prop | y_prop) & PROP_S;
    node->type_properties |= (x_prop | y_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    node->type_properties |= x_prop & PROP_N;
    if (y_prop & TYPE_W)
        node->type_properties |= x_prop & TYPE_B;
    if ((x_prop | y_prop) & PROP_Z)
        node->type_properties |= (x_prop | y_prop) & PROP_O;
    if (x_prop & PROP_Z)
        node->type_properties |= y_prop & PROP_N;
    if ((x_prop & y_prop) & PROP_S)
        node->type_properties |= x_prop & y_prop & PROP_E;
    if (((x_prop & y_prop) & PROP_F) ||
        !(~x_prop & (PROP_S | PROP_F)) ||
        !(~y_prop & (PROP_S | PROP_F)))
        node->type_properties |= PROP_F;
    if ((x_prop & y_prop & PROP_K) &&
        !has_two_different_lock_states(x_prop, y_prop))
        node->type_properties |= PROP_K;

    return (node->type_properties & TYPE_B) ? WALLY_OK : WALLY_EINVAL;
}

static int verify_and_n(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    node->type_properties = verify_andor_property(node->child->type_properties,
                                                  node->child->next->type_properties,
                                                  PROP_OP_0);
    return node->type_properties ? WALLY_OK : WALLY_EINVAL;
}

static int verify_or_b(ms_ctx *ctx, ms_node *node)
{
    const uint32_t x_prop = node->child->type_properties;
    const uint32_t y_prop = node->child->next->type_properties;
    (void)ctx;
    node->type_properties = PROP_D | PROP_U | PROP_X;
    node->type_properties |= x_prop & y_prop & (PROP_Z | PROP_S | PROP_E);
    node->type_properties |= (x_prop | y_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    node->type_properties |= (x_prop & y_prop) & PROP_K;
    if (!(~x_prop & (TYPE_B | PROP_D)) &&
        !(~y_prop & (TYPE_W | PROP_D)))
        node->type_properties |= TYPE_B;
    if ((x_prop | y_prop) & PROP_Z)
        node->type_properties |= (x_prop | y_prop) & PROP_O;
    if (((x_prop | y_prop) & PROP_S) &&
        ((x_prop & y_prop) & PROP_E))
        node->type_properties |= x_prop & y_prop & PROP_M;

    return (node->type_properties & TYPE_B) ? WALLY_OK : WALLY_EINVAL;
}

static int verify_or_c(ms_ctx *ctx, ms_node *node)
{
    const uint32_t x_prop = node->child->type_properties;
    const uint32_t y_prop = node->child->next->type_properties;
    (void)ctx;
    node->type_properties = PROP_F | PROP_X;
    node->type_properties |= x_prop & y_prop & (PROP_Z | PROP_S);
    node->type_properties |= (x_prop | y_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    node->type_properties |= (x_prop & y_prop) & PROP_K;
    if (!(~x_prop & (TYPE_B | PROP_D | PROP_U)))
        node->type_properties |= y_prop & TYPE_V;
    if (y_prop & PROP_Z)
        node->type_properties |= x_prop & PROP_O;
    if (x_prop & PROP_E && ((x_prop | y_prop) & PROP_S))
        node->type_properties |= x_prop & y_prop & PROP_M;

    return (node->type_properties & TYPE_V) ? WALLY_OK : WALLY_EINVAL;
}

static int verify_or_d(ms_ctx *ctx, ms_node *node)
{
    const uint32_t x_prop = node->child->type_properties;
    const uint32_t y_prop = node->child->next->type_properties;
    (void)ctx;
    node->type_properties = PROP_X;
    node->type_properties |= x_prop & y_prop & (PROP_Z | PROP_S);
    node->type_properties |= y_prop & (PROP_U | PROP_F | PROP_D | PROP_E);
    node->type_properties |= (x_prop | y_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    node->type_properties |= (x_prop & y_prop) & PROP_K;
    if (!(~x_prop & (TYPE_B | PROP_D | PROP_U)))
        node->type_properties |= y_prop & TYPE_B;
    if (y_prop & PROP_Z)
        node->type_properties |= x_prop & PROP_O;
    if (x_prop & PROP_E && ((x_prop | y_prop) & PROP_S))
        node->type_properties |= x_prop & y_prop & PROP_M;

    return (node->type_properties & TYPE_B) ? WALLY_OK : WALLY_EINVAL;
}

static uint32_t verify_or_i_property(uint32_t x_prop, uint32_t y_prop)
{
    uint32_t prop = PROP_X;
    prop |= x_prop & y_prop & (TYPE_V | TYPE_B | TYPE_K | PROP_U | PROP_F | PROP_S);
    prop |= (x_prop | y_prop) & (PROP_G | PROP_H | PROP_I | PROP_J);
    prop |= (x_prop & y_prop) & PROP_K;
    if (!(prop & TYPE_MASK))
        return 0;

    prop |= (x_prop | y_prop) & PROP_D;
    if ((x_prop & y_prop) & PROP_Z)
        prop |= PROP_O;
    if ((x_prop | y_prop) & PROP_F)
        prop |= (x_prop | y_prop) & PROP_E;
    if ((x_prop | y_prop) & PROP_S)
        prop |= x_prop & y_prop & PROP_M;

    return prop;
}

static int verify_or_i(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    node->type_properties = verify_or_i_property(node->child->type_properties,
                                                 node->child->next->type_properties);
    return node->type_properties ? WALLY_OK : WALLY_EINVAL;
}

static int verify_thresh(ms_ctx *ctx, ms_node *node)
{
    ms_node *top = node->child, *child;
    int64_t count = 0, num_s = 0, args = 0;
    uint32_t acc_tl = PROP_K, tmp_acc_tl;
    bool all_e = true, all_m = true;

    (void)ctx;
    if (!top || top->builtin || !node_is_bare_number(top))
        return WALLY_EINVAL;

    for (child = top->next; child; child = child->next) {
        const uint32_t expected_type = count ? TYPE_W : TYPE_B;

        if (~child->type_properties & (expected_type | PROP_D | PROP_U))
            return WALLY_EINVAL;

        if (~child->type_properties & PROP_E)
            all_e = false;
        if (~child->type_properties & PROP_M)
            all_m = false;
        if (child->type_properties & PROP_S)
            ++num_s;
        if (!(child->type_properties & PROP_Z))
            args += (child->type_properties & PROP_O) ? 1 : 2;


        tmp_acc_tl = ((acc_tl | child->type_properties) & (PROP_G | PROP_H | PROP_I | PROP_J));
        if ((acc_tl & child->type_properties) & PROP_K) {
            if (top->number <= 1 || (top->number > 1 &&
                !has_two_different_lock_states(acc_tl, child->type_properties)))
                tmp_acc_tl |= PROP_K;
        }
        acc_tl = tmp_acc_tl;
        ++count;
    }
    if (top->number < 1 || top->number > count)
        return WALLY_EINVAL;

    node->type_properties = TYPE_B | PROP_D | PROP_U;
    if (args == 0)
        node->type_properties |= PROP_Z;
    else if (args == 1)
        node->type_properties |= PROP_O;
    if (all_e && num_s == count)
        node->type_properties |= PROP_E;
    if (all_e && all_m && num_s >= count - top->number)
        node->type_properties |= PROP_M;
    if (num_s >= count - top->number + 1)
        node->type_properties |= PROP_S;
    node->type_properties |= acc_tl;

    return WALLY_OK;
}

#ifdef BUILD_ELEMENTS
static int verify_ct(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (node->parent || node->wrapper_str[0])
        return WALLY_EINVAL;
    if (node->child->kind != KIND_DESCRIPTOR_SLIP77 &&
        !(node->child->kind & KIND_KEY) &&
        node->child->kind != KIND_DESCRIPTOR_ELIP151)
        return WALLY_EINVAL;
    if (node->child->kind & KIND_KEY) {
        if (node_has_uncompressed_key(ctx, node) ||
            (node->flags & WALLY_MS_IS_X_ONLY))
        return WALLY_EINVAL; /* Blinding keys must be compressed non-x-only */
    }
    /* Ensure the second child is a valid top level node */
    if ((node->child->next->kind & KIND_MINISCRIPT) &&
        !(node->child->next->type_properties & TYPE_B))
        return WALLY_EINVAL; /* Not a base expression, e.g. pk_k() or v:pk() */
    switch (node->child->next->kind) {
    case KIND_DESCRIPTOR_PK | KIND_MINISCRIPT_PK:
    case KIND_DESCRIPTOR_PKH | KIND_MINISCRIPT_PKH:
    case KIND_DESCRIPTOR_MULTI | KIND_MINISCRIPT_MULTI:
    case KIND_DESCRIPTOR_MULTI_S:
    case KIND_DESCRIPTOR_SH:
    case KIND_DESCRIPTOR_WPKH:
    case KIND_DESCRIPTOR_WSH:
    case KIND_DESCRIPTOR_COMBO:
    case KIND_DESCRIPTOR_TR:
    case KIND_MINISCRIPT_PK_K:
    case KIND_MINISCRIPT_PK_H:
        return WALLY_OK;
    }
    return WALLY_EINVAL;
}

static int verify_slip77(ms_ctx *ctx, ms_node *node)
{
    (void)ctx;
    if (!node->parent || node->parent->kind != KIND_DESCRIPTOR_CT)
        return WALLY_EINVAL;
    if (node->child->builtin || !(node->child->kind & KIND_RAW) ||
        node->child->data_len != 32 || node->wrapper_str[0])

        return WALLY_EINVAL;
    return WALLY_OK;
}
#endif /* ifdef BUILD_ELEMENTS */

static int node_verify_wrappers(ms_ctx *ctx, ms_node *node)
{
    uint32_t *properties = &node->type_properties;
    size_t i;

    if (node->wrapper_str[0] == '\0')
        return WALLY_OK; /* No wrappers */

    /* Validate the nodes wrappers in reverse order */
    for (i = strlen(node->wrapper_str); i != 0; --i) {
        const uint32_t x_prop = *properties;
#define PROP_REQUIRE(props) if ((x_prop & (props)) != (props)) return WALLY_EINVAL
#define PROP_CHANGE_TYPE(clr, set) *properties &= ~(clr); *properties |= set
#define PROP_CHANGE(keep, set) *properties &= (TYPE_MASK | keep); *properties |= set

        switch(node->wrapper_str[i - 1]) {
        case 'a':
            PROP_REQUIRE(TYPE_B);
            PROP_CHANGE_TYPE(TYPE_B, TYPE_W);
            PROP_CHANGE(PROP_U | PROP_D | PROP_F | PROP_E | PROP_M | PROP_S |
                        PROP_G | PROP_H | PROP_I | PROP_J | PROP_K, PROP_X);
            break;
        case 's':
            PROP_REQUIRE(TYPE_B | PROP_O);
            PROP_CHANGE_TYPE(TYPE_B | PROP_O, TYPE_W);
            PROP_CHANGE(PROP_U | PROP_D | PROP_F | PROP_E | PROP_M | PROP_S |
                        PROP_X | PROP_G | PROP_H | PROP_I | PROP_J | PROP_K, 0);
            break;
        case 'c':
            PROP_REQUIRE(TYPE_K);
            PROP_CHANGE_TYPE(TYPE_K, TYPE_B);
            PROP_CHANGE(PROP_O | PROP_N | PROP_D | PROP_F | PROP_E | PROP_M |
                        PROP_G | PROP_H | PROP_I | PROP_J | PROP_K, PROP_U | PROP_S);
            break;
        case 't':
            *properties = verify_and_v_property(x_prop, PROP_OP_1);
            if (!(*properties & TYPE_MASK))
                return WALLY_EINVAL;
            /* prop >= PROP_F */
            break;
        case 'd':
            PROP_REQUIRE(TYPE_V | PROP_Z);
            PROP_CHANGE_TYPE(TYPE_V | PROP_Z, TYPE_B);
            PROP_CHANGE(PROP_M | PROP_S | PROP_G | PROP_H | PROP_I | PROP_J |
                        PROP_K, PROP_N | PROP_D | PROP_X);
            if (x_prop & PROP_Z)
                *properties |= PROP_O;
            if (x_prop & PROP_F) {
                *properties &= ~PROP_F;
                *properties |= PROP_E;
            }
            if (ctx->features & WALLY_MS_IS_TAPSCRIPT) {
                /* d: gains the u property under tapscript thanks to
                 * tapscript requiring MINIMALIF enforcement */
                *properties |= PROP_U;
            }
            break;
        case 'v':
            PROP_REQUIRE(TYPE_B);
            PROP_CHANGE_TYPE(TYPE_B, TYPE_V);
            PROP_CHANGE(PROP_Z | PROP_O | PROP_N | PROP_M | PROP_S | PROP_G |
                        PROP_H | PROP_I | PROP_J | PROP_K, PROP_F | PROP_X);
            break;
        case 'j':
            PROP_REQUIRE(TYPE_B | PROP_N);
            PROP_CHANGE(PROP_O | PROP_U | PROP_M | PROP_S | PROP_N | PROP_D |
                        PROP_X | PROP_G | PROP_H | PROP_I | PROP_J | PROP_K,
                        PROP_N | PROP_D | PROP_X);
            if (x_prop & PROP_F) {
                PROP_CHANGE(~PROP_F, PROP_E);
            }
            break;
        case 'n':
            PROP_REQUIRE(TYPE_B);
            PROP_CHANGE(PROP_Z | PROP_O | PROP_N | PROP_D | PROP_F | PROP_E |
                        PROP_M | PROP_S | PROP_X | PROP_G | PROP_H | PROP_I |
                        PROP_J | PROP_K, PROP_U | PROP_X);
            break;
        case 'l':
            *properties = verify_or_i_property(PROP_OP_0, x_prop);
            break;
        case 'u':
            *properties = verify_or_i_property(x_prop, PROP_OP_0);
            break;
        default:
            return WALLY_EINVAL;     /* Wrapper type not found */
            break;
        }
    }

    switch (*properties & TYPE_MASK) {
    case TYPE_B:
    case TYPE_V:
    case TYPE_K:
    case TYPE_W:
        break;
    default:
        return WALLY_EINVAL; /* K, V, B, W all conflict with each other */
    }

    if (((*properties & PROP_Z) && (*properties & PROP_O)) ||
        ((*properties & PROP_N) && (*properties & PROP_Z)) ||
        ((*properties & TYPE_W) && (*properties & PROP_N)) ||
        ((*properties & TYPE_V) && (*properties & PROP_D)) ||
        ((*properties & TYPE_K) && !(*properties & PROP_U)) ||
        ((*properties & TYPE_V) && (*properties & PROP_U)) ||
        ((*properties & PROP_E) && (*properties & PROP_F)) ||
        ((*properties & PROP_E) && !(*properties & PROP_D)) ||
        ((*properties & TYPE_V) && (*properties & PROP_E)) ||
        ((*properties & PROP_D) && (*properties & PROP_F)) ||
        ((*properties & TYPE_V) && !(*properties & PROP_F)) ||
        ((*properties & TYPE_K) && !(*properties & PROP_S)) ||
        ((*properties & PROP_Z) && !(*properties & PROP_M)))
        return WALLY_EINVAL;

    return WALLY_OK;
}

static int generate_number(int64_t number, ms_node *parent,
                           unsigned char *script, size_t script_len, size_t *written)
{
    if (parent && !parent->builtin && parent->kind != KIND_BRANCH)
        return WALLY_EINVAL;

    if (number >= -1 && number <= 16) {
        *written = 1;
        if (*written <= script_len)
            script[0] = number == -1 ? OP_1NEGATE : value_to_op_n(number);
    } else {
        /* PUSH <number> */
        *written = 1 + scriptint_get_length(number);
        if (*written <= script_len) {
            script[0] = *written - 1;
            scriptint_to_bytes(number, script + 1);
        }
    }
    return WALLY_OK;
}

static int generate_pk_k_impl(ms_ctx *ctx, ms_node *node,
                              unsigned char *script, size_t script_len,
                              bool force_xonly, size_t *written)
{
    unsigned char buff[EC_PUBLIC_KEY_UNCOMPRESSED_LEN];
    int ret;

    if (!node->child || !node_is_root(node))
        return WALLY_EINVAL;

    ret = generate_script(ctx, node->child, buff, sizeof(buff), written);
    if (ret == WALLY_OK) {
        if (*written != EC_PUBLIC_KEY_LEN && *written != EC_XONLY_PUBLIC_KEY_LEN &&
            *written != EC_PUBLIC_KEY_UNCOMPRESSED_LEN)
            return WALLY_EINVAL; /* Invalid pubkey length */
        if (force_xonly) {
            if (*written == EC_PUBLIC_KEY_UNCOMPRESSED_LEN)
                return WALLY_EINVAL; /* Can't make x-only from uncompressed key */
            if (*written == EC_XONLY_PUBLIC_KEY_LEN)
                force_xonly = false; /* Already x-only */
            else
                *written -= 1; /* Account for stripping the lead byte below */
        }
        if (*written + 1 <= script_len) {
            script[0] = *written & 0xff; /* push opcode */
            memcpy(script + 1, buff + (force_xonly ? 1 : 0), *written);
        }
        *written += 1;
    }
    return ret;
}

static int generate_pk_k(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    const bool force_xonly = false;
    return generate_pk_k_impl(ctx, node, script, script_len, force_xonly, written);
}

static int generate_pk_h(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    /* Note 4 instead of 1 here to align the data to hash to 32 bits */
    unsigned char buff[4 + EC_PUBLIC_KEY_UNCOMPRESSED_LEN];
    int ret = WALLY_OK;

    if (script_len >= WALLY_SCRIPTPUBKEY_P2PKH_LEN - 1) {
        ret = generate_pk_k(ctx, node, buff+3, sizeof(buff)-3, written);
        if (ret == WALLY_OK) {
            if ((node->child->flags & WALLY_MS_IS_X_ONLY) &&
                !(ctx->features & WALLY_MS_IS_TAPSCRIPT))
                return WALLY_EINVAL;
            script[0] = OP_DUP;
            script[1] = OP_HASH160;
            script[2] = HASH160_LEN;
            ret = wally_hash160(buff+4, *written - 1, script + 3, HASH160_LEN);
            script[3 + HASH160_LEN] = OP_EQUALVERIFY;
        }
    }
    *written = WALLY_SCRIPTPUBKEY_P2PKH_LEN - 1;
    return ret;
}

static int generate_sh_wsh(ms_ctx *ctx, ms_node *node,
                           unsigned char *script, size_t script_len, size_t *written)
{
    const bool is_sh = node->kind == KIND_DESCRIPTOR_SH;
    const size_t final_len = is_sh ? WALLY_SCRIPTPUBKEY_P2SH_LEN : WALLY_SCRIPTPUBKEY_P2WSH_LEN;
    const uint32_t flags = is_sh ? WALLY_SCRIPT_HASH160 : WALLY_SCRIPT_SHA256;
    unsigned char output[WALLY_SCRIPTPUBKEY_P2WSH_LEN];
    size_t output_len;
    int ret;

    if (!node->child || !node_is_root(node))
        return WALLY_EINVAL;

    ret = generate_script(ctx, node->child, script, script_len, &output_len);
    if (ret == WALLY_OK) {
        if (output_len > (is_sh ? REDEEM_SCRIPT_MAX_SIZE : WITNESS_SCRIPT_MAX_SIZE))
            ret = WALLY_EINVAL;
        else {
           const size_t required = output_len > final_len ? output_len : final_len;
           if (script_len < required) {
               *written = required; /* To generate, not for the final script */
           } else {
               ret = (is_sh ? wally_scriptpubkey_p2sh_from_bytes :
                              wally_witness_program_from_bytes)(
                      script, output_len, flags, output, sizeof(output), written);
               if (ret == WALLY_OK) {
                   if (*written > sizeof(output))
                       ret = WALLY_EINVAL; /* Shouldn't happen! */
                   else if (*written <= script_len)
                       memcpy(script, output, *written);
               }
           }
        }
    }
    return ret;
}

static int generate_inplace_checksig(unsigned char *script, size_t script_len,
                                     size_t *written)
{
    /* Witness script size limit enforced in generate_inplace_wrappers() for
     * segwit v0 only; tapscript has no script size restriction. */
    if (!*written)
        return WALLY_EINVAL;

    *written += 1;
    if (*written <= script_len)
        script[*written - 1] = OP_CHECKSIG;
    return WALLY_OK;
}

static int generate_pk(ms_ctx *ctx, ms_node *node,
                       unsigned char *script, size_t script_len, size_t *written)
{
    int ret = generate_pk_k(ctx, node, script, script_len, written);
    if (ret == WALLY_OK)
       ret = generate_inplace_checksig(script, script_len, written);
    return ret;
}

static int generate_pkh(ms_ctx *ctx, ms_node *node,
                        unsigned char *script, size_t script_len, size_t *written)
{
    int ret = generate_pk_h(ctx, node, script, script_len, written);
    if (ret == WALLY_OK)
        ret = generate_inplace_checksig(script, script_len, written);
    return ret;
}

static int generate_wpkh(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    unsigned char output[WALLY_SCRIPTPUBKEY_P2WPKH_LEN];
    size_t output_len;
    int ret;

    if (!node->child || !node_is_root(node))
        return WALLY_EINVAL;

    ret = generate_script(ctx, node->child, script, script_len, &output_len);
    if (ret == WALLY_OK) {
        if (output_len > REDEEM_SCRIPT_MAX_SIZE)
            ret = WALLY_EINVAL;
        else {
            const size_t final_len = sizeof(output);
            const size_t required = output_len > final_len ? output_len : final_len;
            if (script_len < required) {
                *written = required; /* To generate, not for the final script */
            } else {
                ret = wally_witness_program_from_bytes(script, output_len,
                                                       WALLY_SCRIPT_HASH160,
                                                       output, final_len, written);
                if (ret == WALLY_OK && *written <= script_len)
                    memcpy(script, output, *written);
            }
        }
    }
    return ret;
}

static int generate_sh_wpkh(ms_ctx *ctx, ms_node *node,
                            unsigned char *script, size_t script_len, size_t *written)
{
    /* Create a fake parent sh() node to wrap our combo w2pkh child */
    ms_ctx fake_ctx;
    const unsigned char builtin_sh_index = 0 + 1;
    ms_node sh_node = { NULL, node, NULL, KIND_DESCRIPTOR_SH,
                        TYPE_NONE, 0, NULL, NULL, 0, 0,
                        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
                        0, builtin_sh_index };

    if (ctx->variant != 3)
        return WALLY_ERROR; /* Should only be called to generate sh-wpkh */
    memcpy(&fake_ctx, ctx, sizeof(fake_ctx));
    fake_ctx.variant = 2; /* Generate wpkh from the combo node */
    return builtin_get(&sh_node)->generate_fn(&fake_ctx, &sh_node,
                                              script, script_len,
                                              written);
}

static int generate_combo(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    const node_gen_fn_t funcs[4] = { generate_pk, generate_pkh, generate_wpkh, generate_sh_wpkh };
    return funcs[ctx->variant](ctx, node, script, script_len, written);
}

static int compare_multisig_node(const void *lhs, const void *rhs)
{
    const struct multisig_sort_data_t *l = lhs;
    /* Note: if pubkeys are different sizes, the head byte will differ and so this
     * memcmp will not read beyond either */
    return memcmp(l->pubkey, ((const struct multisig_sort_data_t *)rhs)->pubkey, l->pubkey_len);
}

/* multisig:
 * standard: M <K1> [<K2> ...] N OP_CHECKMULTISIG
 * tapscript: <K1> OP_CHECKSIG [<K2> OP_CHECKSIGADD ...] <M> OP_NUMEQUAL
 */
static int generate_multi(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len,
                          size_t *written)
{
    size_t offset = 0;
    uint32_t count, i;
    ms_node *child = node->child;
    struct multisig_sort_data_t *sorted;
    int (*pk_verify_fn)(const unsigned char *, size_t);
    const bool is_tapscript = (ctx->features & WALLY_MS_IS_TAPSCRIPT) != 0;
    int ret = WALLY_OK;

    if (!child || !node_is_root(node) || !node->builtin)
        return WALLY_EINVAL;

    count = node_get_child_count(node) - 1;
    if (count > (is_tapscript ? MULTI_A_NUM_KEYS_MAX : MINISCRIPT_MULTI_MAX))
        return WALLY_EINVAL; /* Too many keys for multisig */

    /* standard: generate threshold */
    if (!is_tapscript &&
        (ret = generate_script(ctx, child, script, script_len, &offset)) != WALLY_OK)
        return ret;

    if (!(sorted = wally_malloc(count * sizeof(struct multisig_sort_data_t))))
        return WALLY_ENOMEM;

    pk_verify_fn = is_tapscript ? wally_ec_xonly_public_key_verify : wally_ec_public_key_strict_verify;
    child = child->next; /* Skip threshold */
    for (i = 0; ret == WALLY_OK && i < count; ++i) {
        struct multisig_sort_data_t *item = sorted + i;
        ret = generate_script(ctx, child,
                              item->pubkey, sizeof(item->pubkey), &item->pubkey_len);
        if (ret == WALLY_OK)
            ret = pk_verify_fn(item->pubkey, item->pubkey_len);
        if (ret == WALLY_OK && i > 0) {
            const struct multisig_sort_data_t *prev = sorted + i -1;
            if (prev->pubkey_len != item->pubkey_len)
                ret = WALLY_EINVAL; /* Cannot mix pubkey types */
        }
        child = child->next;
    }

    if (ret == WALLY_OK) {
        if (node->kind == KIND_DESCRIPTOR_MULTI_S ||
            node->kind == KIND_MINISCRIPT_MULTI_A_S) {
            /* Sort keys, skipping if we are already beyond the output
             * size, since sorting won't change the final size computed */
            if (offset <= script_len)
                qsort(sorted, count, sizeof(sorted[0]), compare_multisig_node);
        }

        for (i = 0; ret == WALLY_OK && i < count; ++i) {
            const size_t pubkey_len = sorted[i].pubkey_len;
            if (offset + pubkey_len + 1 <= script_len) {
                script[offset] = pubkey_len;
                memcpy(script + offset + 1, sorted[i].pubkey, pubkey_len);
            }
            offset += pubkey_len + 1;
            if (is_tapscript) {
                /* OP_CHECKSIG/OP_CHECKSIGADD follows the pubkey */
                if (offset + 1 <= script_len)
                    script[offset] = i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD;
                ++offset;
            }
        }

        if (ret == WALLY_OK) {
            /* standard: num_keys OP_CHECKMULTISIG
             * tapscript: threshold OP_NUMEQUAL
             */
            size_t number_len;
            size_t remaining_len = offset > script_len ? 0 : script_len - offset;
            unsigned char *num_script = remaining_len ? script + offset : NULL;
            if (is_tapscript)
                count = node->child->number; /* Threshold */
            ret = generate_number(count, node->parent, num_script,
                                  remaining_len, &number_len);
            if (ret == WALLY_OK) {
                *written = offset + number_len + 1;
                if (*written <= script_len)
                    script[*written - 1] = is_tapscript ? OP_NUMEQUAL : OP_CHECKMULTISIG;
            }
        }
    }
    wally_free(sorted);
    return ret;
}

static int generate_raw(ms_ctx *ctx, ms_node *node,
                        unsigned char *script, size_t script_len, size_t *written)
{
    int ret;
    if (!script_len || !node_is_root(node))
        return WALLY_EINVAL;
    if (!node->child) {
        if (node->kind == KIND_DESCRIPTOR_RAW) {
            *written = 0; /* raw() - empty script */
            return WALLY_OK;
        }
        return WALLY_EINVAL; /* addr() is not valid */
    }
    ret = generate_script(ctx, node->child, script, script_len, written);
    return *written > REDEEM_SCRIPT_MAX_SIZE ?  WALLY_EINVAL : ret;
}

static int generate_raw_tr(ms_ctx *ctx, ms_node *node,
                           unsigned char *script, size_t script_len, size_t *written)
{
    int ret = WALLY_OK;

    if (script_len >= WALLY_SCRIPTPUBKEY_P2TR_LEN) {
        script[0] = OP_1;
        const bool force_xonly = true;
        ret = generate_pk_k_impl(ctx, node, script + 1, script_len - 1,
                                 force_xonly, written);
    }
    *written = WALLY_SCRIPTPUBKEY_P2TR_LEN;
    return ret;
}

static bool ms_ctx_is_elements(const ms_ctx *ctx)
{
#ifdef BUILD_ELEMENTS
    return (ctx->features & WALLY_MS_IS_ELEMENTS) != 0;
#else
    (void)ctx;
    return false;
#endif
}

/* Return the tr() node for a taproot descriptor */
static inline ms_node *tr_get_tr(const struct wally_descriptor *descriptor)
{
    ms_node *node = descriptor->top_node;
    if (node_is_ct(node))
        node = node->child->next; /* tr() from ct(blinding_key,tr(...)) */
    return node;
}

/* Whether a descriptor is a tr() with a taptree. Note that a tapscript
 * miniscript expression is WALLY_MS_IS_TAPSCRIPT but has no taptree */
static inline bool tr_has_tree(const struct wally_descriptor *descriptor)
{
    const uint32_t tree_features = WALLY_MS_IS_TAPROOT | WALLY_MS_IS_TAPSCRIPT;
    return (descriptor->features & tree_features) == tree_features;
}

/* Return the taptree for a tr() descriptor, or NULL if non-tr() or no tree */
static inline ms_node *tr_get_tree(const struct wally_descriptor *descriptor)
{
    if (tr_has_tree(descriptor))
        return tr_get_tr(descriptor)->child->next;
    return NULL;
}

/* Compute the BIP-341 tapleaf hash for a single miniscript leaf node. */
static int leaf_tapleaf_hash(ms_ctx *ctx, ms_node *leaf,
                             unsigned char *hash_out, size_t hash_out_len)
{
    unsigned char *buf;
    size_t buf_len = 0, written = 0;
    int ret;

    ret = node_generation_size(leaf, &buf_len);
    if (ret != WALLY_OK)
        return ret;
    if (!(buf = wally_malloc(buf_len)))
        return WALLY_ENOMEM;

    ret = generate_script(ctx, leaf, buf, buf_len, &written);
    if (ret == WALLY_OK) {
        if (written > buf_len)
            ret = WALLY_ERROR; /* Should not happen! */
        else {
            const bool is_elements = ms_ctx_is_elements(ctx);
            ret = bip341_tapleaf_hash(TAPSCRIPT_LEAF_VERSION(is_elements),
                                      buf, written, is_elements,
                                      hash_out, hash_out_len);
        }
    }
    wally_free(buf);
    return ret;
}

static uint32_t count_taptree_leaves(const ms_node *node)
{
    if (!node) return 0;
    if (node->kind == KIND_BRANCH) {
        if (!node->child || !node->child->next) return 0;
        return count_taptree_leaves(node->child) +
               count_taptree_leaves(node->child->next);
    }
    return 1;
}

/* Return the index-th leaf of a taptree (DFS left-first), NULL if not found.
 * if depth_out is non-NULL, it is populated with the 0-based node depth.
 */
static ms_node *find_taptree_leaf(ms_node *taptree, uint32_t index,
                                  uint32_t *depth_out)
{
    ms_node *p = taptree, *prev = NULL;

    if (depth_out)
        *depth_out = 0;

    if (p->kind != KIND_BRANCH)
        return index ? NULL : taptree; /* Single script tree */

    while (p) {
        if (prev == p->parent || (prev && prev->next == p)) {
            /* Came from parent or lhs child while descending: process p */
            if (p->kind != KIND_BRANCH && index-- == 0)
                return p; /* Leaf node at index: return it */
        }

        if (p->kind == KIND_BRANCH && p->child &&
            prev != p->child && prev != p->child->next) {
            prev = p; /* Branch with unvisted children: descend */
            p = p->child;
            if (depth_out)
                ++*depth_out;
        } else if (p->next) {
            prev = p; /* Move to rhs sibling */
            p = p->next;
        } else {
            prev = p; /* Only child or rhs sibling: ascend */
            p = p->parent;
            if (depth_out)
                --*depth_out;
        }
    }
    return NULL; /* leaf not found at the given index */
}

/* Recursively build a merkle proof for a target leaf in the taptree.
 *
 * Set *path_len=0, *index=0, and *found=false before calling.
 *
 * As recursion unwinds while ascending from leaf to root, each branch
 * on the path appends its sibling hash to path_out. The result is a
 * sequence of BIP-341 merkle hashes in leaf-to-root order:
 *   path_out[0] = the target leaf's immediate sibling
 *   path_out[1] = the next sibling closer to the root
 *   ...
 *   path_out[*path_len_out - 1] = the sibling closest to the root
 *
 * The top-level merkle root hash is placed in hash_out; it is not written
 * to path_out. path_out may be NULL to compute only the merkle root.
 */
static int compute_merkle_info(ms_ctx *ctx, ms_node *taptree,
                               uint32_t target_index, uint32_t *index,
                               unsigned char *path_out, uint32_t *path_len,
                               unsigned char *hash_out, size_t hash_out_len,
                               bool *found)
{
    int ret;
    if (taptree->kind == KIND_BRANCH) {
        unsigned char left_hash[SHA256_LEN], right_hash[SHA256_LEN];
        bool left_found = false, right_found = false;

        ret = compute_merkle_info(ctx, taptree->child, target_index, index,
                                  path_out, path_len, left_hash, sizeof(left_hash), &left_found);
        if (ret != WALLY_OK)
            return ret;
        ret = compute_merkle_info(ctx, taptree->child->next, target_index, index,
                                  path_out, path_len, right_hash, sizeof(right_hash), &right_found);
        if (ret != WALLY_OK)
            return ret;

        if (left_found) {
            if (path_out)
                memcpy(path_out + (*path_len) * SHA256_LEN, right_hash, SHA256_LEN);
            (*path_len)++;
            *found = true;
        } else if (right_found) {
            if (path_out)
                memcpy(path_out + (*path_len) * SHA256_LEN, left_hash, SHA256_LEN);
            (*path_len)++;
            *found = true;
        }
        ret = bip341_tapbranch_hash(left_hash, sizeof(left_hash),
                                    right_hash, sizeof(right_hash),
                                    ms_ctx_is_elements(ctx), hash_out, hash_out_len);
    } else {
        ret = leaf_tapleaf_hash(ctx, taptree, hash_out, hash_out_len);
        if (ret == WALLY_OK) {
            if (*index == target_index)
                *found = true;
            (*index)++;
        }
    }
    return ret;
}

static uint32_t count_keys_in_subtree(const ms_node *node)
{
    uint32_t count = 0;
    const ms_node *child;
    if (!node) return 0;
    if (node->kind & KIND_KEY) return 1;
    if (node->builtin) {
        for (child = node->child; child; child = child->next)
            count += count_keys_in_subtree(child);
    }
    return count;
}

/* Recursive helper for find_nth_key_in_subtree. Caller MUST initialise
 * *current_index to 0 before the (top-level) call. */
static ms_node *find_nth_key_in_subtree_impl(ms_node *node, uint32_t target_index, uint32_t *current_index)
{
    ms_node *child, *found;
    if (!node) return NULL;
    if (node->kind & KIND_KEY) {
        if (*current_index == target_index) return node;
        (*current_index)++;
        return NULL;
    }
    if (node->builtin) {
        for (child = node->child; child; child = child->next) {
            found = find_nth_key_in_subtree_impl(child, target_index, current_index);
            if (found) return found;
        }
    }
    return NULL;
}

/* Return the n-th key (DFS left-first) inside a miniscript subtree, or NULL
 * if target_index is out of range. */
static ms_node *find_nth_key_in_subtree(ms_node *subtree_root, uint32_t target_index)
{
    uint32_t current_index = 0;
    return find_nth_key_in_subtree_impl(subtree_root, target_index, &current_index);
}

/* Helper for generating a taproot script (i.e. the internal key), the
 * merkle path, and merkle root for a tr() descriptor.
 */
static int tr_impl(ms_ctx *ctx, unsigned char *script, size_t script_len,
                   uint32_t target_index,
                   unsigned char *path_out, uint32_t *path_len,
                   unsigned char *merkle_root, size_t merkle_root_len,
                   unsigned char *tweaked, size_t tweaked_len,
                   size_t *written)
{
    unsigned char *merkle_p = NULL;
    ms_node* taptree = tr_get_tree(ctx);
    int ret;

    /* Generate an untweaked p2tr script OP_1 [x-only internal key] */
    ret = generate_raw_tr(ctx, tr_get_tr(ctx), script, script_len, written);
    if (ret != WALLY_OK || script_len < *written)
        return ret;

    if (taptree) {
        /* taptree is present: use its merkle root for our tweak below,
         * and store the merkle path if the caller asked us to. */
        uint32_t index = 0;
        bool found = false;
        if (path_len)
            *path_len = 0;
        ret = compute_merkle_info(ctx, taptree, target_index,
                                  &index, path_out, path_len,
                                  merkle_root, merkle_root_len, &found);
        if (target_index != 0xffffffff && ret == WALLY_OK && !found)
            ret = WALLY_EINVAL; /* target_index given and not found */
        if (ret != WALLY_OK)
            return ret;
        merkle_p = merkle_root; /* Use merkle_root for tweaking */
    }

    /* Tweak the p2tr script x-only pubkey into 'tweaked' */
    const uint32_t flags = ms_ctx_is_elements(ctx) ?  EC_FLAG_ELEMENTS : 0;
    return wally_ec_public_key_bip341_tweak(script + 2, EC_XONLY_PUBLIC_KEY_LEN,
                                            merkle_p, merkle_p ? SHA256_LEN : 0,
                                            flags, tweaked, tweaked_len);
}

static int generate_tr(ms_ctx *ctx, ms_node *node,
                       unsigned char *script, size_t script_len, size_t *written)
{
    unsigned char merkle_root[SHA256_LEN];
    unsigned char tweaked[EC_PUBLIC_KEY_LEN];
    uint32_t path_len = 0;
    int ret;

    (void)node;
    /* Generate an untweaked p2tr script OP_1 [x-only internal key],
     * and collect the merkle root if a taptree is present. */
    ret = tr_impl(ctx, script, script_len, 0xffffffff,
                  NULL, &path_len, merkle_root, sizeof(merkle_root),
                  tweaked, sizeof(tweaked), written);

    if (ret == WALLY_OK && script_len >= *written) {
        /* Replace the p2tr x-only pubkey with the tweaked key */
        memcpy(script + 2, tweaked + 1, EC_XONLY_PUBLIC_KEY_LEN);
    }
    return ret;
}

static int generate_delay(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    int ret;
    size_t output_len;
    if (!node->child || !node_is_root(node) || !node->builtin)
        return WALLY_EINVAL;

    ret = generate_script(ctx, node->child, script, script_len, &output_len);
    if (ret == WALLY_OK) {
        *written = output_len + 1;
        if (*written <= script_len) {
            if (node->kind == KIND_MINISCRIPT_OLDER)
                script[output_len] = OP_CHECKSEQUENCEVERIFY;
            else if (node->kind == KIND_MINISCRIPT_AFTER)
                script[output_len] = OP_CHECKLOCKTIMEVERIFY;
            else
                ret = WALLY_ERROR; /* Shouldn't happen */
        }
    }
    return ret;
}

static int generate_hash_type(ms_ctx *ctx, ms_node *node,
                              unsigned char *script, size_t script_len,
                              size_t *written)
{
    int ret;
    size_t hash_size,  remaining_len = 0;
    unsigned char op_code;

    if (!node->child || !node_is_root(node) || !node->builtin)
        return WALLY_EINVAL;

    if (node->kind == KIND_MINISCRIPT_SHA256) {
        op_code = OP_SHA256;
        hash_size = SHA256_LEN;
    } else if (node->kind == KIND_MINISCRIPT_HASH256) {
        op_code = OP_HASH256;
        hash_size = SHA256_LEN;
    } else if (node->kind == KIND_MINISCRIPT_RIPEMD160) {
        op_code = OP_RIPEMD160;
        hash_size = RIPEMD160_LEN;
    } else if (node->kind == KIND_MINISCRIPT_HASH160) {
        op_code = OP_HASH160;
        hash_size = HASH160_LEN;
    } else
        return WALLY_ERROR; /* Shouldn't happen! */

    if (script_len >= 7)
        remaining_len = script_len - 7;
    ret = generate_script(ctx, node->child, script + 6, remaining_len, written);
    if (ret == WALLY_OK) {
        if (node->child->data_len != hash_size)
            return WALLY_ERROR; /* Shouldn't happen! */
        if (*written + 7 <= script_len) {
            script[0] = OP_SIZE;
            script[1] = 0x01;
            script[2] = 0x20;
            script[3] = OP_EQUALVERIFY;
            script[4] = op_code;
            script[5] = hash_size;
            script[6 + *written] = OP_EQUAL;
        }
        *written += 7;
    }
    return ret;
}

static int generate_concat(ms_ctx *ctx, ms_node *node, size_t target_num,
                           const unsigned char *indices,
                           const unsigned char **insert, const uint8_t *insert_len,
                           unsigned char *script, size_t script_len, size_t *written)
{
    size_t i = 0, offset = 0;
    ms_node *children[3] = { NULL, NULL, NULL };
    static const unsigned char default_indices[] = { 0, 1, 2 };
    int ret = WALLY_OK;

    if (!node->child || !node_is_root(node))
        return WALLY_EINVAL;

    if (!indices)
        indices = default_indices;

    for (i = 0; i < target_num; ++i) {
        children[i] = i == 0 ? node->child : children[i - 1]->next;
        if (!children[i])
            return WALLY_EINVAL;
    }

    for (i = 0; i < target_num; ++i) {
        size_t output_len, remaining_len = 0;

        if (insert_len[i] && offset + insert_len[i] <= script_len)
            memcpy(script + offset, insert[i], insert_len[i]);
        offset += insert_len[i];
        if (offset < script_len)
            remaining_len = script_len - offset;
        ret = generate_script(ctx, children[indices[i]],
                              script + offset, remaining_len, &output_len);
        if (ret != WALLY_OK)
            return ret;
        offset += output_len;
    }

    if (insert_len[3] && offset + insert_len[3] <= script_len)
        memcpy(script + offset, insert[3], insert_len[3]);
    *written = offset + insert_len[3];
    return ret;
}

static int generate_andor(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] NOTIF 0 ELSE [Y] ENDIF */
    static const unsigned char first_op[1] = { OP_NOTIF };
    static const unsigned char second_op[1] = { OP_ELSE };
    static const unsigned char last_op[1] = { OP_ENDIF };
    static const unsigned char indices[3] = { 0, 2, 1 };
    static const unsigned char *insert[4] = { NULL, first_op, second_op, last_op };
    static const uint8_t insert_len[4] = { 0, NUM_ELEMS(first_op), NUM_ELEMS(second_op), NUM_ELEMS(last_op) };
    return generate_concat(ctx, node, 3, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_and_v(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] [Y] */
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { NULL, NULL, NULL, NULL };
    static const uint8_t insert_len[4] = { 0, 0, 0, 0 };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_and_b(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] [Y] BOOLAND */
    static const unsigned char append[1] = { OP_BOOLAND };
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { NULL, NULL, NULL, append };
    static const uint8_t insert_len[4] = { 0, 0, 0, NUM_ELEMS(append) };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_and_n(ms_ctx *ctx, ms_node *node,
                          unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] NOTIF 0 ELSE [Y] ENDIF */
    static const unsigned char middle_op[3] = { OP_NOTIF, OP_0, OP_ELSE };
    static const unsigned char last_op[1] = { OP_ENDIF };
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { NULL, middle_op, NULL, last_op };
    static const uint8_t insert_len[4] = { 0, NUM_ELEMS(middle_op), 0, NUM_ELEMS(last_op) };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_or_b(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] [Y] OP_BOOLOR */
    static const unsigned char append[1] = { OP_BOOLOR };
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { NULL, NULL, NULL, append };
    static const uint8_t insert_len[4] = { 0, 0, 0, NUM_ELEMS(append) };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_or_c(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] NOTIF [Z] ENDIF */
    static const unsigned char middle_op[1] = { OP_NOTIF };
    static const unsigned char last_op[1] = { OP_ENDIF };
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { NULL, middle_op, NULL, last_op };
    static const uint8_t insert_len[4] = { 0, NUM_ELEMS(middle_op), 0, NUM_ELEMS(last_op) };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_or_d(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    /* [X] IFDUP NOTIF [Z] ENDIF */
    static const unsigned char middle_op[2] = { OP_IFDUP, OP_NOTIF };
    static const unsigned char last_op[1] = { OP_ENDIF };
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { NULL, middle_op, NULL, last_op };
    static const uint8_t insert_len[4] = { 0, NUM_ELEMS(middle_op), 0, NUM_ELEMS(last_op) };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_or_i(ms_ctx *ctx, ms_node *node,
                         unsigned char *script, size_t script_len, size_t *written)
{
    /* IF [X] ELSE [Z] ENDIF */
    static const unsigned char top_op[1] = { OP_IF };
    static const unsigned char middle_op[1] = { OP_ELSE };
    static const unsigned char last_op[1] = { OP_ENDIF };
    static const unsigned char indices[2] = { 0, 1 };
    static const unsigned char *insert[4] = { top_op, middle_op, NULL, last_op };
    static const uint8_t insert_len[4] = { NUM_ELEMS(top_op), NUM_ELEMS(middle_op), 0, NUM_ELEMS(last_op) };
    return generate_concat(ctx, node, 2, indices, insert, insert_len,
                           script, script_len, written);
}

static int generate_thresh(ms_ctx *ctx, ms_node *node,
                           unsigned char *script, size_t script_len, size_t *written)
{
    /* [X1] [X2] ADD ... [Xn] ADD <k> EQUAL */
    ms_node *child = node->child;
    size_t output_len, remaining_len, offset = 0, count = 0;
    int ret = WALLY_OK;

    if (!child || !node_is_root(node))
        return WALLY_EINVAL;

    for (child = child->next; child && ret == WALLY_OK; child = child->next) {
        remaining_len = offset >= script_len ? 0 : script_len - offset;
        ret = generate_script(ctx, child,
                              script + offset, remaining_len, &output_len);
        if (ret == WALLY_OK) {
            offset += output_len;
            if (count++) {
                if (++offset < script_len)
                    script[offset - 1] = OP_ADD;
            }
        }
    }
    if (ret == WALLY_OK) {
        remaining_len = offset >= script_len ? 0 : script_len - offset;
        ret = generate_script(ctx, node->child,
                              script + offset, remaining_len, &output_len);
    }
    if (ret == WALLY_OK) {
        *written = offset + output_len + 1;
        if (*written <= script_len)
            script[*written - 1] = OP_EQUAL;
    }
    return ret;
}

static int generate_inplace_wrappers(ms_ctx *ctx, ms_node *node,
                                     unsigned char *script, size_t script_len,
                                     size_t *written)
{
    size_t i = strlen(node->wrapper_str);

    if (!i)
        return WALLY_OK; /* No wrappers */

    if (!*written)
        return WALLY_EINVAL; /* Nothing to wrap */

#define WRAP_REQUIRE(req, move_by) output_len = (req); \
    if (*written + output_len <= script_len) { \
        if (move_by) memmove(script + (move_by), script, *written)
#define WRAP_REQUIRE_END } break

    /* Generate the nodes wrappers in reserve order */
    while (i--) {
        size_t output_len = 0;
        switch(node->wrapper_str[i]) {
        case 'a':
            WRAP_REQUIRE(2, 1);
            script[0] = OP_TOALTSTACK;
            script[*written + 1] = OP_FROMALTSTACK;
            WRAP_REQUIRE_END;
        case 's':
            WRAP_REQUIRE(1, 1);
            script[0] = OP_SWAP;
            WRAP_REQUIRE_END;
        case 'c':
            WRAP_REQUIRE(1, 0);
            script[*written] = OP_CHECKSIG;
            WRAP_REQUIRE_END;
        case 't':
            WRAP_REQUIRE(1, 0);
            script[*written] = OP_1;
            WRAP_REQUIRE_END;
        case 'd':
            WRAP_REQUIRE(3, 2);
            script[0] = OP_DUP;
            script[1] = OP_IF;
            script[*written + 2] = OP_ENDIF;
            WRAP_REQUIRE_END;
        case 'v':
            if (*written >= script_len) {
                /* If we aren't actually generating output because the script
                 * output is too small, we have to assume the worst case, i.e.
                 * that this wrapper will require an extra opcode rather than
                 * modifying in place.
                 */
                output_len = 1;
            } else {
                unsigned char *last = script + *written - 1;
                /* The following check cannot happen, but scan-build believes
                 * it can - check for it to avoid false positives */
                if (last < script)
                    return WALLY_ERROR;
                if (*last == OP_EQUAL)
                    *last = OP_EQUALVERIFY;
                else if (*last == OP_NUMEQUAL)
                    *last = OP_NUMEQUALVERIFY;
                else if (*last == OP_CHECKSIG)
                    *last = OP_CHECKSIGVERIFY;
                else if (*last == OP_CHECKMULTISIG)
                    *last = OP_CHECKMULTISIGVERIFY;
                else {
                    WRAP_REQUIRE(1, 0);
                    script[*written] = OP_VERIFY;
                    WRAP_REQUIRE_END;
                }
            }
            break;
        case 'j':
            WRAP_REQUIRE(4, 3);
            script[0] = OP_SIZE;
            script[1] = OP_0NOTEQUAL;
            script[2] = OP_IF;
            script[*written + 3] = OP_ENDIF;
            WRAP_REQUIRE_END;
        case 'n':
            WRAP_REQUIRE(1, 0);
            script[*written] = OP_0NOTEQUAL;
            WRAP_REQUIRE_END;
        case 'l':
            WRAP_REQUIRE(4, 3);
            script[0] = OP_IF;
            script[1] = OP_0;
            script[2] = OP_ELSE;
            script[*written + 3] = OP_ENDIF;
            WRAP_REQUIRE_END;
        case 'u':
            WRAP_REQUIRE(4, 1);
            script[0] = OP_IF;
            script[*written + 1] = OP_ELSE;
            script[*written + 2] = OP_0;
            script[*written + 3] = OP_ENDIF;
            WRAP_REQUIRE_END;
        default:
            return WALLY_ERROR; /* Wrapper type not found, should not happen */
        }
        if (!(ctx->features & WALLY_MS_IS_TAPSCRIPT) &&
            *written + output_len > WITNESS_SCRIPT_MAX_SIZE)
            return WALLY_EINVAL;
        *written += output_len;
    }
    return WALLY_OK;
}

#define I_NAME(name) name, sizeof(name) - 1
static const struct ms_builtin_t g_builtins[] = {
    /* output descriptor */
    {
        I_NAME("sh"),
        KIND_DESCRIPTOR_SH,
        TYPE_NONE,
        1, verify_sh, generate_sh_wsh
    }, {
        I_NAME("wsh"),
        KIND_DESCRIPTOR_WSH,
        TYPE_NONE,
        1, verify_wsh, generate_sh_wsh
    }, {   /* c:pk_k */
        I_NAME("pk"),
        KIND_DESCRIPTOR_PK | KIND_MINISCRIPT_PK,
        TYPE_B | PROP_O | PROP_N | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_X | PROP_K,
        1, verify_pk, generate_pk
    }, {   /* c:pk_h */
        I_NAME("pkh"),
        KIND_DESCRIPTOR_PKH | KIND_MINISCRIPT_PKH,
        TYPE_B | PROP_N | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_X | PROP_K,
        1, verify_pk, generate_pkh
    }, {
        I_NAME("wpkh"),
        KIND_DESCRIPTOR_WPKH,
        TYPE_NONE,
        1, verify_wpkh, generate_wpkh
    }, {
        I_NAME("combo"),
        KIND_DESCRIPTOR_COMBO,
        TYPE_NONE,
        1, verify_combo, generate_combo
    }, {
        I_NAME("multi"),
        KIND_DESCRIPTOR_MULTI | KIND_MINISCRIPT_MULTI,
        TYPE_B | PROP_N | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_K,
        0xffffffff, verify_multi, generate_multi
    }, {
        I_NAME("sortedmulti"),
        KIND_DESCRIPTOR_MULTI_S,
        TYPE_NONE,
        0xffffffff, verify_multi, generate_multi
    }, {
        I_NAME("addr"),
        KIND_DESCRIPTOR_ADDR,
        TYPE_NONE,
        1, verify_addr, generate_raw
    }, {
        I_NAME("raw"),
        KIND_DESCRIPTOR_RAW,
        TYPE_NONE,
        0xffffffff, verify_raw, generate_raw
    }, {
        I_NAME("rawtr"),
        KIND_DESCRIPTOR_RAW_TR,
        TYPE_NONE,
        1, verify_raw_tr, generate_raw_tr
    }, {
        I_NAME("tr"),
        KIND_DESCRIPTOR_TR,
        TYPE_NONE,
        0xffffffff, verify_tr, generate_tr
    },
#ifndef BUILD_STANDARD_SECP
    {
        I_NAME("musig"),
        KIND_DESCRIPTOR_MUSIG,
        TYPE_NONE,
        0xffffffff, verify_musig, generate_musig
    },
#endif /* ndef BUILD_STANDARD_SECP */
    /* miniscript */
    {
        I_NAME("pk_k"),
        KIND_MINISCRIPT_PK_K,
        TYPE_K | PROP_O | PROP_N | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_X | PROP_K,
        1, verify_pk, generate_pk_k
    }, {
        I_NAME("pk_h"),
        KIND_MINISCRIPT_PK_H,
        TYPE_K | PROP_N | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_X | PROP_K,
        1, verify_pk, generate_pk_h
    }, {
        I_NAME("older"),
        KIND_MINISCRIPT_OLDER,
        TYPE_B | PROP_Z | PROP_F | PROP_M | PROP_X | PROP_K,
        1, verify_delay, generate_delay
    }, {
        I_NAME("after"),
        KIND_MINISCRIPT_AFTER,
        TYPE_B | PROP_Z | PROP_F | PROP_M | PROP_X | PROP_K,
        1, verify_delay, generate_delay
    }, {
        I_NAME("sha256"),
        KIND_MINISCRIPT_SHA256,
        TYPE_B | PROP_O | PROP_N | PROP_D | PROP_U | PROP_M | PROP_K,
        1, verify_hash_type, generate_hash_type
    }, {
        I_NAME("hash256"),
        KIND_MINISCRIPT_HASH256,
        TYPE_B | PROP_O | PROP_N | PROP_D | PROP_U | PROP_M | PROP_K,
        1, verify_hash_type, generate_hash_type
    }, {
        I_NAME("ripemd160"),
        KIND_MINISCRIPT_RIPEMD160,
        TYPE_B | PROP_O | PROP_N | PROP_D | PROP_U | PROP_M | PROP_K,
        1, verify_hash_type, generate_hash_type
    }, {
        I_NAME("hash160"),
        KIND_MINISCRIPT_HASH160,
        TYPE_B | PROP_O | PROP_N | PROP_D | PROP_U | PROP_M | PROP_K,
        1, verify_hash_type, generate_hash_type
    }, {
        I_NAME("andor"),
        KIND_MINISCRIPT_ANDOR,
        TYPE_NONE,
        3, verify_andor, generate_andor
    }, {
        I_NAME("and_v"),
        KIND_MINISCRIPT_AND_V,
        TYPE_NONE, 2, verify_and_v, generate_and_v
    }, {
        I_NAME("and_b"),
        KIND_MINISCRIPT_AND_B,
        TYPE_B | PROP_U,
        2, verify_and_b, generate_and_b
    }, {
        I_NAME("and_n"),
        KIND_MINISCRIPT_AND_N,
        TYPE_NONE,
        2, verify_and_n, generate_and_n
    }, {
        I_NAME("or_b"),
        KIND_MINISCRIPT_OR_B,
        TYPE_B | PROP_D | PROP_U,
        2, verify_or_b, generate_or_b
    }, {
        I_NAME("or_c"),
        KIND_MINISCRIPT_OR_C,
        TYPE_V,
        2, verify_or_c, generate_or_c
    }, {
        I_NAME("or_d"),
        KIND_MINISCRIPT_OR_D,
        TYPE_B,
        2, verify_or_d, generate_or_d
    }, {
        I_NAME("or_i"),
        KIND_MINISCRIPT_OR_I,
        TYPE_NONE,
        2, verify_or_i, generate_or_i
    }, {
        I_NAME("thresh"),
        KIND_MINISCRIPT_THRESH, TYPE_B | PROP_D | PROP_U,
        0xffffffff, verify_thresh, generate_thresh
    }, {
        I_NAME("multi_a"),
        KIND_MINISCRIPT_MULTI_A,
        TYPE_B | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_K,
        0xffffffff, verify_multi_a, generate_multi
    }, {
        I_NAME("sortedmulti_a"),
        KIND_MINISCRIPT_MULTI_A_S,
        TYPE_B | PROP_D | PROP_U | PROP_E | PROP_M | PROP_S | PROP_K,
        0xffffffff, verify_multi_a, generate_multi
    }
    /* Elements confidential descriptors */
#ifdef BUILD_ELEMENTS
    , {
        I_NAME("ct"),
        KIND_DESCRIPTOR_CT,
        TYPE_NONE,
        2, verify_ct, NULL /* Generation is skipped for this node type */
    }, {
        I_NAME("slip77"),
        KIND_DESCRIPTOR_SLIP77,
        TYPE_NONE,
        1, verify_slip77, NULL /* Generation is skipped for this node type */
    }
#endif /* ifdef BUILD_ELEMENTS */
};
#undef I_NAME

static inline bool builtin_is_elements(const char *name, size_t name_len)
{
#ifdef BUILD_ELEMENTS
    /* Elements descriptor builtins are prefixed with "el" */
    return name_len > 2 && name[0] == 'e' && name[1] == 'l';
#else
    (void)name;
    (void)name_len;
    return false;
#endif /* ifdef BUILD_ELEMENTS */
}

static unsigned char builtin_lookup(const char *name, size_t name_len, uint32_t kind)
{
    unsigned char i;
    if (builtin_is_elements(name, name_len)) {
        name += 2; /* Look up without matching the prefix */
        name_len -= 2;
    }
    for (i = 0; i < NUM_ELEMS(g_builtins); ++i) {
        if ((g_builtins[i].kind & kind) &&
            g_builtins[i].name_len == name_len &&
            !memcmp(g_builtins[i].name, name, name_len))
            return i + 1;
    }
    return 0;
}

static const struct ms_builtin_t *builtin_get(const ms_node *node)
{
    return node->builtin ? &g_builtins[node->builtin - 1] : NULL;
}

static int generate_script(ms_ctx *ctx, ms_node *node,
                           unsigned char *script, size_t script_len, size_t *written)
{
    int ret = WALLY_EINVAL;
    size_t output_len = 0;
    *written = 0;

    if (node->builtin) {
        ret = builtin_get(node)->generate_fn(ctx, node, script, script_len, &output_len);
    } else if (node->kind == KIND_NUMBER) {
        ret = generate_number(node->number, node->parent, script, script_len, &output_len);
    } else if (node->kind & (KIND_RAW | KIND_ADDRESS) || node->kind == KIND_PUBLIC_KEY) {
        if (node->data_len <= script_len)
            memcpy(script, node->data, node->data_len);
        output_len = node->data_len;
        ret = WALLY_OK;
    } else if (node->kind == KIND_PRIVATE_KEY) {
        unsigned char pubkey[EC_PUBLIC_KEY_LEN];
        ret = wally_ec_public_key_from_private_key((const unsigned char*)node->data, node->data_len,
                                                   pubkey, sizeof(pubkey));
        if (ret == WALLY_OK) {
            if (node->flags & WALLY_MS_IS_UNCOMPRESSED) {
                output_len = EC_PUBLIC_KEY_UNCOMPRESSED_LEN;
                if (output_len <= script_len)
                    ret = wally_ec_public_key_decompress(pubkey, sizeof(pubkey), script,
                                                         EC_PUBLIC_KEY_UNCOMPRESSED_LEN);
            } else {
                if (node->flags & WALLY_MS_IS_X_ONLY) {
                    output_len = EC_XONLY_PUBLIC_KEY_LEN;
                    if (output_len <= script_len)
                        memcpy(script, &pubkey[1], EC_XONLY_PUBLIC_KEY_LEN);
                } else {
                    output_len = EC_PUBLIC_KEY_LEN;
                    if (output_len <= script_len)
                        memcpy(script, pubkey, EC_PUBLIC_KEY_LEN);
                }
            }
        }
    } else if (node->kind == KIND_BRANCH) {
        /* Taptree branch nodes cannot be directly generated as a script */
        return WALLY_EINVAL;
    } else if ((node->kind & KIND_BIP32) == KIND_BIP32) {
        output_len = node->flags & WALLY_MS_IS_X_ONLY ? EC_XONLY_PUBLIC_KEY_LEN : EC_PUBLIC_KEY_LEN;
        if (output_len > script_len) {
            ret = WALLY_OK; /* Return required length without writing */
        } else {
            struct ext_key master;
            ret = node_derive_key(ctx, node,
                                  BIP32_FLAG_SKIP_HASH|BIP32_FLAG_KEY_PUBLIC,
                                  &master);
            if (ret == WALLY_OK)
                memcpy(script, master.pub_key + EC_PUBLIC_KEY_LEN - output_len,
                       output_len);
            wally_clear(&master, sizeof(master));
        }
    }
    if (ret == WALLY_OK) {
        ret = generate_inplace_wrappers(ctx, node, script, script_len, &output_len);
        if (ret == WALLY_OK)
            *written = output_len;
    }
    return ret;
}

static int analyze_address(ms_ctx *ctx, const char *str, size_t str_len,
                           ms_node *node)
{
    /* Generated script buffer, big enough for ADDRESS_PUBKEY_MAX_LEN too */
    unsigned char buff[WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN];
    unsigned char decoded[1 + HASH160_LEN + BASE58_CHECKSUM_LEN];
    size_t decoded_len, written;
    int ret;
    (void)ctx;

    ret = wally_base58_n_to_bytes(str, str_len, BASE58_FLAG_CHECKSUM,
                                  decoded, sizeof(decoded), &decoded_len);
    if (ret == WALLY_ERROR)
        return ret; /* Hashing the checksum failed */
    if (ret == WALLY_OK && decoded_len == HASH160_LEN + 1) {
        /* P2PKH or P2SH address */
        bool is_p2sh;

        if (!addr_ver_from_version(decoded[0], ctx->addr_ver, &is_p2sh))
            return WALLY_EINVAL; /* Network not found */

        /* Create the scriptpubkey and copy it into the node */
        ret = (is_p2sh ? wally_scriptpubkey_p2sh_from_bytes : wally_scriptpubkey_p2pkh_from_bytes)(
            decoded + 1, HASH160_LEN, 0, buff, sizeof(buff), &written);
        if (ret == WALLY_OK) {
            if (written != (is_p2sh ? WALLY_SCRIPTPUBKEY_P2SH_LEN : WALLY_SCRIPTPUBKEY_P2PKH_LEN))
               ret = WALLY_ERROR; /* Should not happen! */
            else if (!clone_bytes((unsigned char **)&node->data, buff, written))
                ret = WALLY_ENOMEM;
            else {
                node->data_len = written;
                node->kind = KIND_BASE58;
            }
        }
    } else {
        /* Segwit bech32 address */
        char *hrp_end = memchr(str, '1', str_len);
        size_t hrp_len;

        if (!hrp_end)
            return WALLY_EINVAL; /* Address family missing */
        hrp_len = hrp_end - str;

        if (ctx->addr_ver &&
            !addr_ver_from_family(str, hrp_len, ctx->addr_ver->network))
            return WALLY_EINVAL; /* Unknown network or address family mismatch */

        ret = wally_addr_segwit_n_to_bytes(str, str_len, str, hrp_len, 0,
                                           buff, sizeof(buff), &written);
        if (ret == WALLY_OK) {
            if (written != HASH160_LEN + 2 && written != SHA256_LEN + 2)
                ret = WALLY_EINVAL; /* Unknown address format */
            else if (!clone_bytes((unsigned char **)&node->data, buff, written))
                ret = WALLY_ENOMEM;
            else {
                node->data_len = written;
                node->kind = KIND_BECH32;
            }
        }
    }
    return ret;
}

/* take the possible hex data in node->data, if it is a valid key then
 * convert it to an allocated binary buffer and make this node a key node
 */
static int analyze_key_hex(ms_ctx *ctx, ms_node *node, ms_node *parent,
                           uint32_t flags, bool is_ct_key, bool *is_hex)
{
    unsigned char key[EC_PUBLIC_KEY_UNCOMPRESSED_LEN], *key_p = key;
    size_t key_len;
    bool make_xonly = false, is_private = false;
    int ret = WALLY_OK;

    /* Strings too long for 'key' return OK without being hex checked */
    *is_hex = wally_hex_n_to_bytes(node->data, node->data_len,
                                   key, sizeof(key), &key_len) == WALLY_OK &&
              key_len <= sizeof(key);
    if (!*is_hex)
        goto cleanup; /* Not a hex string, or too long to be a key */

    ret = WALLY_EINVAL; /* Any failure during validation is an error */
    if (key_len == EC_PRIVATE_KEY_LEN && is_ct_key) {
        if (wally_ec_private_key_verify(key, key_len) != WALLY_OK)
            goto cleanup; /* Not a valid private key */
        is_private = true;
    } else if (key_len == EC_XONLY_PUBLIC_KEY_LEN) {
        if (wally_ec_xonly_public_key_verify(key, key_len) != WALLY_OK)
            goto cleanup; /* Not a valid x-only key */
    } else if (key_len == EC_PUBLIC_KEY_LEN ||
               key_len == EC_PUBLIC_KEY_UNCOMPRESSED_LEN) {
        if (wally_ec_public_key_strict_verify(key, key_len) != WALLY_OK)
            goto cleanup; /* Not a valid compressed/uncompressed pubkey */
    } else
        goto cleanup; /* Not a pubkey */

    make_xonly = node_must_be_xonly(node, flags);

    if (!is_private) {
        /* Ensure the pubkey is allowed in this context/convert as needed */
        bool allow_xonly = make_xonly || flags & WALLY_MINISCRIPT_TAPSCRIPT;
        if (key_len == EC_PUBLIC_KEY_UNCOMPRESSED_LEN && (is_ct_key || allow_xonly))
            goto cleanup; /* Uncompressed key not allowed here */
        if (key_len == EC_XONLY_PUBLIC_KEY_LEN && !allow_xonly)
            goto cleanup; /* X-only not allowed here */
        if (key_len == EC_PUBLIC_KEY_LEN) {
            if (flags & WALLY_MINISCRIPT_TAPSCRIPT) {
                /* In tapscript, compressed keys are accepted and stripped to x-only */
                make_xonly = true;
            }
            if (make_xonly) {
                /* Convert to x-only */
                --key_len;
                ++key_p;
            }
        }
    }
    ret = WALLY_OK; /* Validation complete */

    if (!clone_bytes((unsigned char **)&node->data, key_p, key_len)) {
        ret = WALLY_ENOMEM;
        goto cleanup;
    }
    node->data_len = key_len;

    if (is_ct_key)
        ctx->features |= WALLY_MS_IS_ELIP150;
    if (is_private) {
        uint32_t features = WALLY_MS_IS_PRIVATE | WALLY_MS_IS_RAW |
                            (make_xonly ? WALLY_MS_IS_X_ONLY : 0);
        node->kind = KIND_PRIVATE_KEY;
        node->flags |= features;
        if (!is_ct_key)
            ctx->features |= features;
        goto cleanup;
    }
    node->kind = KIND_PUBLIC_KEY;
    if (is_ct_key)
        goto cleanup;
    if (key_len == EC_PUBLIC_KEY_UNCOMPRESSED_LEN) {
        node->flags |= WALLY_MS_IS_UNCOMPRESSED;
        ctx->features |= WALLY_MS_IS_UNCOMPRESSED;
    }
    if (key_len == EC_XONLY_PUBLIC_KEY_LEN) {
        node->flags |= WALLY_MS_IS_X_ONLY;
        ctx->features |= WALLY_MS_IS_X_ONLY;
    }
    node->flags |= WALLY_MS_IS_RAW;
    ctx->features |= WALLY_MS_IS_RAW;
    if (parent && node_is_musig(parent))
        goto cleanup; /* Participant keys are not registered directly */
    ret = ctx_add_key_node(ctx, node);
cleanup:
    wally_clear(key, sizeof(key));
    return ret;
}

static int analyze_miniscript_key(ms_ctx *ctx, uint32_t flags,
                                  ms_node *node, ms_node *parent, bool force_ct)
{
    unsigned char privkey[2 + EC_PRIVATE_KEY_LEN + BASE58_CHECKSUM_LEN];
    struct ext_key extkey;
    size_t privkey_len = 0, size;
    int ret;
    bool is_hex;
#ifdef BUILD_ELEMENTS
    /* Whether we are the blinding key child of a ct() expression */
    const bool is_ct_key = force_ct || (parent && parent->kind == KIND_DESCRIPTOR_CT &&
        !parent->child); /* If no child, we are the first child */
#else
    const bool is_ct_key = false;
    (void)force_ct;
#endif

    if (!node || (parent && !parent->builtin))
        return WALLY_EINVAL;

    /*
     * key origin identification
     * https://github.com/bitcoin/bitcoin/blob/master/doc/descriptors.md#key-origin-identification
     */
    if (node->data[0] == '[') {
        const char *end = memchr(node->data, ']', node->data_len);
        uint32_t features;
        if (!end || end < node->data + 9 ||
            wally_hex_n_verify(node->data + 1, 8u) != WALLY_OK ||
            (node->data[9] != ']' && node->data[9] != '/'))
            return WALLY_EINVAL; /* Invalid key origin fingerprint */
        size = end - node->data + 1;
        /* Store offset and length of any origin info in the number field.
         * Skip when parsing a key for policy checks (so src is NULL) */
        node->number = ctx->src ? (uint64_t)(node->data - ctx->src) << 32u : 0;
        node->number |= size;
        node->flags |= WALLY_MS_IS_PARENTED;
        if (!is_ct_key)
            ctx->features |= WALLY_MS_IS_PARENTED;
        if (size > 10u) {
            if (size == 11u)
                return WALLY_EINVAL; /* Single leading '/' */
            /* The key origin has a path. It must be a valid bare path
             * without wildcards or multi-indices.
             */
            ret = bip32_path_str_n_get_features(node->data + 10, size - 11, &features);
            if (ret != WALLY_OK ||
                features & (BIP32_PATH_IS_WILDCARD | BIP32_PATH_IS_MULTIPATH) ||
                !(features & BIP32_PATH_IS_BARE))
                return WALLY_EINVAL;
        }
        /* Remove the key origin info from the key data */
        node->data = end + 1;
        node->data_len -= size;
    }

    /* Check for a hex public key (hex private keys allowed for ct() only) */
    ret = analyze_key_hex(ctx, node, parent, flags, is_ct_key, &is_hex);
    if (ret != WALLY_OK || is_hex)
        return ret;

    /* Check for a WIF private key (not allowed for ct() blinding keys) */
    if (!is_ct_key) {
        ret = wally_base58_n_to_bytes(node->data, node->data_len, BASE58_FLAG_CHECKSUM,
                                      privkey, sizeof(privkey), &privkey_len);
        if (ret == WALLY_ERROR)
            return ret; /* Hashing the checksum failed */
    }
    if (ret == WALLY_OK && privkey_len && privkey_len <= EC_PRIVATE_KEY_LEN + 2) {
        const bool make_xonly = node_must_be_xonly(node, flags);
        if (ctx->addr_ver && ctx->addr_ver->version_wif != privkey[0])
            ret = WALLY_EINVAL;
        else if (privkey_len == EC_PRIVATE_KEY_LEN + 1) {
            if (make_xonly || is_ct_key)
                ret = WALLY_EINVAL; /* Tapscript/blinding must be compressed */
            node->flags |= WALLY_MS_IS_UNCOMPRESSED;
            ctx->features |= WALLY_MS_IS_UNCOMPRESSED;
        } else if (privkey_len != EC_PRIVATE_KEY_LEN + 2 ||
                   privkey[EC_PRIVATE_KEY_LEN + 1] != 1)
            ret = WALLY_EINVAL; /* Unknown WIF format */

        if (ret == WALLY_OK) {
            ret = wally_ec_private_key_verify(&privkey[1], EC_PRIVATE_KEY_LEN);
        }
        if (ret == WALLY_OK && !clone_bytes((unsigned char **)&node->data, &privkey[1], EC_PRIVATE_KEY_LEN))
            ret = WALLY_ENOMEM;
        else if (ret == WALLY_OK) {
            uint32_t features = WALLY_MS_IS_PRIVATE | WALLY_MS_IS_RAW |
                                (make_xonly ? WALLY_MS_IS_X_ONLY : 0);
            node->data_len = EC_PRIVATE_KEY_LEN;
            node->kind = KIND_PRIVATE_KEY;
            node->flags |= features;
            if (!is_ct_key)
                ctx->features |= features;
            if (parent && node_is_musig(parent))
                ret = WALLY_OK; /* Participant keys are not registered directly */
            else
                ret = ctx_add_key_node(ctx, node);
        }
        wally_clear(privkey, sizeof(privkey));
        return ret;
    }

    /* Check for a bip32 key */
    bool is_hardened_path = false;
    if ((node->child_path = memchr(node->data, '/', node->data_len))) {
        node->child_path_len = node->data_len - (node->child_path - node->data);
        node->data_len = node->child_path - node->data; /* Trim to bip32 key */
        if (node->child_path_len > 1) {
            uint32_t features, num_elems, num_multi, wildcard_pos;
            ++node->child_path; /* Skip leading '/' */
            --node->child_path_len;
            if (bip32_path_str_n_get_features(node->child_path,
                                              node->child_path_len,
                                              &features) != WALLY_OK)
                return WALLY_EINVAL; /* Invalid key path */
            if (!(features & BIP32_PATH_IS_BARE))
                return WALLY_EINVAL; /* Must be a bare path */
            num_elems = (features & BIP32_PATH_LEN_MASK) >> BIP32_PATH_LEN_SHIFT;
            /* TODO: Check length of key origin plus our length < 255 */
            num_multi = (features & BIP32_PATH_MULTI_MASK) >> BIP32_PATH_MULTI_SHIFT;
            if (is_ct_key &&
                (features & (BIP32_PATH_IS_WILDCARD | BIP32_PATH_IS_MULTIPATH))) {
                /* ct() blinding keys must resolve to a single key */
                return WALLY_EINVAL;
            }
            if (num_multi) {
                if (ctx->num_multipaths != 1 && ctx->num_multipaths != num_multi)
                    return WALLY_EINVAL; /* Different multi-path lengths */
                ctx->num_multipaths = num_multi;
                ctx->features |= WALLY_MS_IS_MULTIPATH;
                node->flags |= WALLY_MS_IS_MULTIPATH;
            }
            if (features & BIP32_PATH_IS_WILDCARD) {
                wildcard_pos = (features & BIP32_PATH_WILDCARD_MASK) >> BIP32_PATH_WILDCARD_SHIFT;
                if (wildcard_pos != num_elems - 1)
                    return WALLY_EINVAL; /* Must be the last element */
                ctx->features |= WALLY_MS_IS_RANGED;
                node->flags |= WALLY_MS_IS_RANGED;
            }
            if (features & BIP32_PATH_IS_HARDENED)
                is_hardened_path = true;
            if (num_elems > ctx->max_path_elems)
                ctx->max_path_elems = num_elems;
        } else {
            node->child_path = NULL; /* Empty path */
            node->child_path_len = 0;
        }
    }

    if ((ret = bip32_key_from_base58_n(node->data, node->data_len, &extkey)) != WALLY_OK)
        return ret;

    if (extkey.priv_key[0] == BIP32_FLAG_KEY_PRIVATE) {
        node->kind = KIND_BIP32_PRIVATE_KEY;
        node->flags |= WALLY_MS_IS_PRIVATE;
        if (!is_ct_key) {
            /* MS_IS_PRIVATE refers only to signing keys - not blinding keys */
            ctx->features |= WALLY_MS_IS_PRIVATE;
        }
    } else {
        node->kind = KIND_BIP32_PUBLIC_KEY;
        if (is_hardened_path)
            return WALLY_EINVAL; /* Path not derivable from a public parent */
    }

    if (ctx->addr_ver) {
        const bool main_key = extkey.version == BIP32_VER_MAIN_PUBLIC ||
                              extkey.version == BIP32_VER_MAIN_PRIVATE;
        const bool main_net = ctx->addr_ver->network == WALLY_NETWORK_BITCOIN_MAINNET ||
                              ctx->addr_ver->network == WALLY_NETWORK_LIQUID;
        if (main_key != main_net)
            ret = WALLY_EINVAL; /* Mismatched main/test network */
    }

    if (ret == WALLY_OK) {
        if (is_ct_key) {
            ctx->features |= WALLY_MS_IS_ELIP150;
        } else {
            if (node_must_be_xonly(node, flags)) {
                node->flags |= WALLY_MS_IS_X_ONLY;
                ctx->features |= WALLY_MS_IS_X_ONLY;
            }
            if (parent && node_is_musig(parent))
                ret = WALLY_OK; /* Participant keys are not registered directly */
            else
                ret = ctx_add_key_node(ctx, node);
        }
    }
    wally_clear(&extkey, sizeof(extkey));
    return ret;
}

static int analyze_miniscript_value(ms_ctx *ctx, const char *str, size_t str_len,
                                    uint32_t flags, ms_node *node, ms_node *parent)
{

    if (!node || (parent && !parent->builtin) || !str || !str_len)
        return WALLY_EINVAL;

    if (parent && parent->kind == KIND_DESCRIPTOR_ADDR)
        return analyze_address(ctx, str, str_len, node);

    if (parent) {
        const uint32_t kind = parent->kind;
        if (kind == KIND_DESCRIPTOR_RAW || kind == KIND_MINISCRIPT_SHA256 ||
            kind == KIND_MINISCRIPT_HASH256 || kind == KIND_MINISCRIPT_RIPEMD160 ||
            kind == KIND_MINISCRIPT_HASH160 || kind == KIND_DESCRIPTOR_SLIP77) {
            int ret;
            if (kind == KIND_DESCRIPTOR_SLIP77 && str_len != 64)
                ret = WALLY_EINVAL; /* slip77 blinding keys must be 32 bytes */
            else if ((ret = wally_hex_n_verify(str, str_len)) == WALLY_OK) {
                const size_t num_bytes = str_len / 2;
                if ((kind == KIND_MINISCRIPT_SHA256 ||
                     kind == KIND_MINISCRIPT_HASH256) && num_bytes != SHA256_LEN)
                    ret = WALLY_EINVAL;
                else if ((kind == KIND_MINISCRIPT_RIPEMD160 ||
                          kind == KIND_MINISCRIPT_HASH160) && num_bytes != HASH160_LEN)
                    ret = WALLY_EINVAL;
                else if (!(node->data = wally_malloc(num_bytes)))
                    ret = WALLY_ENOMEM;
                else {
                    size_t written;
                    wally_hex_n_to_bytes(str, str_len,
                                         (unsigned char*)node->data, num_bytes,
                                         &written);
                    node->data_len = written;
                    node->kind = KIND_RAW;
                    if (kind == KIND_DESCRIPTOR_SLIP77) {
                        node->flags = WALLY_MS_IS_RAW | WALLY_MS_IS_SLIP77;
                        ctx->features |= (WALLY_MS_IS_ELEMENTS | WALLY_MS_IS_SLIP77);
                    }
                }
            }
            return ret;
        }
    }

    node->data = str;
    node->data_len = str_len;

    if (strtoll_n(node->data, node->data_len, &node->number)) {
        if (str_len == 1 && (node->number == 0 || node->number == 1)) {
            /* The constants 0 and 1 are also miniscript expressions */
            node->type_properties = TYPE_B | PROP_Z | PROP_U | PROP_M | PROP_X | PROP_K;
            node->type_properties |= (node->number ? PROP_F : (PROP_D | PROP_E | PROP_S));
        }
        node->kind = KIND_NUMBER;
        return WALLY_OK;
    }
    const bool force_ct = false;
    return analyze_miniscript_key(ctx, flags, node, parent, force_ct);
}

/* Forward declaration */
static int analyze_miniscript(ms_ctx *ctx, const char *str, size_t str_len,
                              uint32_t kind, uint32_t flags, ms_node *prev_node,
                              ms_node *parent, ms_node **output);

/*
 * Recursively parse a taptree.
 * Expressions in the tree are either a leaf script or a {LEFT,RIGHT} branch.
 */
static int parse_taptree(ms_ctx *ctx, const char *str, size_t str_len,
                         uint32_t flags, uint32_t depth,
                         ms_node *parent, ms_node *prev_sibling, ms_node **output)
{
    int ret;

    /* A leaf at depth N has a merkle path of N hashes; BIP-341 allows up
     * to WALLY_DESCRIPTOR_TAPTREE_MAX_DEPTH path elements, so a leaf at
     * exactly that depth is valid (as per core, which allows 128 levels
     * of tree nesting).
     */
    if (!str_len || depth > WALLY_DESCRIPTOR_TAPTREE_MAX_DEPTH)
        return WALLY_EINVAL; /* No text remaining or exceeded BIP-341 tree depth */

    if (str[0] == '{') {
        /* Branch node: {LEFT, RIGHT} */
        size_t j, brace_depth = 1, paren_depth = 0, comma_pos = 0;
        ms_node *node, *left = NULL, *right = NULL;

        /* Minimum 3 chars: `{`, >=1 byte of content, `}`. The actual minimum
         * valid branch is much larger (each leaf must be a typed miniscript
         * expression); this is just a buffer-size sanity check before we
         * start scanning. */
        if (str_len < 3 || str[str_len - 1] != '}')
            return WALLY_EINVAL;

        /* Find the comma separating left and right subtrees at brace_depth=1, paren_depth=0 */
        for (j = 1; j < str_len - 1; ++j) {
            if (str[j] == '{') ++brace_depth;
            else if (str[j] == '}') {
                if (!brace_depth)
                    return WALLY_EINVAL;
                --brace_depth;
            } else if (str[j] == '(') ++paren_depth;
            else if (str[j] == ')') {
                if (!paren_depth)
                    return WALLY_EINVAL; /* Unmatched ')' */
                --paren_depth;
            } else if (str[j] == ',' && brace_depth == 1 && paren_depth == 0) {
                if (comma_pos != 0)
                    return WALLY_EINVAL; /* Multiple commas at separator level */
                comma_pos = j;
            }
        }
        /* comma_pos == 0:           no separator found
         * comma_pos == 1:           empty left subtree ({,b})
         * comma_pos == str_len - 2: empty right subtree ({a,}) */
        if (comma_pos == 0 || comma_pos == 1 || comma_pos == str_len - 2)
            return WALLY_EINVAL;

        /* Allocate branch node */
        if (!(node = wally_calloc(sizeof(*node))))
            return WALLY_ENOMEM;
        node->kind = KIND_BRANCH;
        node->parent = parent;

        /* Parse left subtree: str[1..comma_pos-1] */
        ret = parse_taptree(ctx, str + 1, comma_pos - 1,
                            flags, depth + 1, node, NULL, &left);
        if (ret != WALLY_OK) {
            node_free(node, false); /* node_free() will also free left */
            return ret;
        }

        /* Parse right subtree: str[comma_pos+1..str_len-2] */
        ret = parse_taptree(ctx, str + comma_pos + 1, str_len - comma_pos - 2,
                            flags, depth + 1, node, left, &right);
        if (ret != WALLY_OK) {
            node_free(node, false); /* node_free() will free all children */
            return ret;
        }
        (void)right; /* linked via left->next by the recursive call */

        /* Link branch node to its parent and previous sibling */
        *output = node;
        /* First child (left arm of {L,R}): link as parent's first child */
        if (parent && !parent->child)
            parent->child = node;
        /* Subsequent child (right arm of {L,R}, or the taptree of tr(KEY,T)):
         * link via the previous sibling */
        else if (prev_sibling)
            prev_sibling->next = node;
    } else {
        /* Leaf node: bare miniscript expression in tapscript context */
        ret = analyze_miniscript(ctx, str, str_len, KIND_MINISCRIPT,
                                 flags | WALLY_MINISCRIPT_TAPSCRIPT,
                                 prev_sibling, parent, output);
        if (ret == WALLY_OK && *output) {
            /* A top-level miniscript expression must be type B. In particular,
             * K, V, and W expressions are only valid as subexpressions. */
            if (((*output)->type_properties & TYPE_MASK) != TYPE_B) {
                if (prev_sibling)
                    prev_sibling->next = NULL; /* unlink from sibling chain */
                else if (parent)
                    parent->child = NULL; /* reset dangling pointer */
                node_free(*output, false);
                *output = NULL;
                ret = WALLY_EINVAL;
            }
        }
    }

    return ret;
}

static int analyze_miniscript(ms_ctx *ctx, const char *str, size_t str_len,
                              uint32_t kind, uint32_t flags, ms_node *prev_node,
                              ms_node *parent, ms_node **output)
{
    size_t i, offset = 0, child_offset = 0;
    uint32_t indent = 0, brace_depth = 0;
    bool seen_indent = false, collect_child = false, copy_child = false;
    ms_node *node, *child = NULL, *prev_child = NULL;
    int ret = WALLY_OK;

    if (!(node = wally_calloc(sizeof(*node))))
        return WALLY_ENOMEM;

    node->parent = parent;

    for (i = 0; i < str_len; ++i) {
        if (!node->builtin && str[i] == ':') {
            if (node->wrapper_str[0] || i == offset ||
                i - offset > sizeof(node->wrapper_str) - 1) {
                /* Wrappers must be a single group, e.g. dv:X not d:v:X */
                ret = WALLY_EINVAL;
                break;
            }
            memcpy(node->wrapper_str, &str[offset], i - offset);
            offset = i + 1;
        } else if (str[i] == '(') {
            if (!node->builtin && indent == 0) {
                collect_child = true;
                if (!(node->builtin = builtin_lookup(str + offset, i - offset, kind))) {
                    ret = WALLY_EINVAL; /* Unknown built-in fragment */
                    break;
                }
                node->kind = builtin_get(node)->kind;
                if (node->wrapper_str[0] && !(node->kind & KIND_MINISCRIPT)) {
                    ret = WALLY_EINVAL; /* Wrapper on a descriptor built-in */
                    break;
                }
                if ((node->kind & KIND_MINISCRIPT) && !(node->kind & KIND_DESCRIPTOR)) {
                    /* Not a pure descriptor */
                    ctx->features &= ~WALLY_MS_IS_DESCRIPTOR;
                }
                if (builtin_is_elements(str + offset, i - offset) &&
                    ((parent && parent->kind != KIND_DESCRIPTOR_CT) ||
                     node->kind == KIND_DESCRIPTOR_CT ||
                     node->kind == KIND_DESCRIPTOR_SLIP77 ||
                     node->wrapper_str[0] || !(kind & KIND_DESCRIPTOR))) {
                    /* Only the outermost script expression can be prefixed */
                    ret = WALLY_EINVAL;
                    break;
                }
                if (builtin_is_elements(str + offset, i - offset) ||
                    node->kind == KIND_DESCRIPTOR_CT) {
                    /* ct() is Elements-only: treat its descriptor as Elements
                     * without an el prefix, e.g. wpkh() as elwpkh() */
                    ctx->features |= WALLY_MS_IS_ELEMENTS;
                }
                if (node->kind == KIND_DESCRIPTOR_TR ||
                    node->kind == KIND_DESCRIPTOR_RAW_TR)
                    ctx->features |= WALLY_MS_IS_TAPROOT;
                offset = i + 1;
                child_offset = offset;
            }
            ++indent;
            seen_indent = true;
        } else if (str[i] == ')') {
            if (indent) {
                --indent;
                if (collect_child && (indent == 0)) {
                    collect_child = false;
                    offset = i + 1;
                    copy_child = true;
                }
            }
            seen_indent = true;
        } else if (str[i] == '{') {
            ++brace_depth;
            seen_indent = true;
        } else if (str[i] == '}') {
            if (!brace_depth) {
                ret = WALLY_EINVAL; /* Unmatched '}' */
                break;
            }
            --brace_depth;
            seen_indent = true;
        } else if (str[i] == ',') {
            if (!indent) {
                ret = WALLY_EINVAL; /* Comma outside of ()'s */
                break;
            }
            if (collect_child && (indent == 1) && brace_depth == 0) {
                copy_child = true;
            }
            seen_indent = true;
        } else if (str[i] == '#') {
            if (i - offset != 0) {
                if (!node->builtin && node->wrapper_str[0]) {
                    /* wrapper:value followed by checksum */
                    if (str_len < DESCRIPTOR_CHECKSUM_LENGTH + 1)
                        ret = WALLY_ERROR; /* Should not happen! */
                    else
                        str_len -= (DESCRIPTOR_CHECKSUM_LENGTH + 1);
                    break;
                }
                ret = WALLY_EINVAL; /* Garbage before checksum */
                break;
            }
            if (!parent && node->builtin && !collect_child && indent == 0) {
                break;  /* end */
            }
        }

        if (copy_child) {
            if (!(i - child_offset) && (str[i] == ',' || prev_child)) {
                ret = WALLY_EINVAL; /* Empty argument in a list */
                break;
            }
            if (i - child_offset) {
                if (node->kind == KIND_DESCRIPTOR_TR && prev_child) {
                    /* Second argument of tr() is the taptree: parse_taptree
                     * handles both {LEFT,RIGHT} branches and a single bare
                     * miniscript leaf. */
                    ctx->features |= WALLY_MS_IS_TAPSCRIPT;
                    ret = parse_taptree(ctx, str + child_offset, i - child_offset,
                                        flags, 0, node, prev_child, &child);
                } else {
                    ret = analyze_miniscript(ctx, str + child_offset, i - child_offset,
                                             kind, flags, prev_child, node, &child);
                }
                if (ret != WALLY_OK)
                    break;
            }

            prev_child = child;
            child = NULL;
            copy_child = false;
            if (str[i] == ',') {
                offset = i + 1;
                child_offset = offset;
            }
        }
    }

    /* A nested expression must consume its entire input. musig() is
     * exempt as it may be followed by a derivation path, which is
     * validated below. The top level is delimited by its checksum instead. */
    if (ret == WALLY_OK && parent && node->builtin &&
        builtin_get(node)->kind != KIND_DESCRIPTOR_MUSIG && offset != str_len)
        ret = WALLY_EINVAL;
    if (ret == WALLY_OK && (indent || brace_depth))
        ret = WALLY_EINVAL; /* Unclosed '(' or '{' */

    if (ret == WALLY_OK && !seen_indent) {
        /* A constant value. Parse it ignoring any already added wrappers */
        offset = node->wrapper_str[0] ? strlen(node->wrapper_str) + 1 : 0;
        ret = analyze_miniscript_value(ctx, str + offset, str_len - offset,
                                       flags, node, parent);
    }

#ifndef BUILD_STANDARD_SECP
    /* Capture trailing derivation path for musig() nodes: musig(k1,k2)/path */
    if (ret == WALLY_OK && node->builtin &&
        builtin_get(node)->kind == KIND_DESCRIPTOR_MUSIG &&
        offset < str_len && str[offset] != '#') {
        if (str[offset] == '/') {
            /* Note a bare trailing slash yields an empty path, matching the
             * parser's leniency for trailing slashes on ordinary keys */
            node->child_path = str + offset + 1; /* skip leading '/' */
            node->child_path_len = str_len - offset - 1;
        } else {
            ret = WALLY_EINVAL; /* Unexpected trailing content after musig() */
        }
    }
#endif /* ndef BUILD_STANDARD_SECP */

    if (ret == WALLY_OK && node->builtin) {
        const uint32_t expected_children = builtin_get(node)->child_count;
        if (expected_children != 0xffffffff && node_get_child_count(node) != expected_children)
            ret = WALLY_EINVAL; /* Too many or too few children */
        else
            ret = builtin_get(node)->verify_fn(ctx, node);
    }

    if (ret == WALLY_OK)
        ret = node_verify_wrappers(ctx, node);

    if (ret != WALLY_OK)
        node_free(node, false);
    else {
        *output = node;
        if (parent && !parent->child)
            parent->child = node;
        if (prev_node)
            prev_node->next = node;
    }

    return ret;
}

/* Compute the maximum size of the buffer we need to generate a script.
 * Although our final script may be small, we need a larger scratch
 * buffer to generate its sub-components to assemble the final script.
 * For example, we may need to generate a sub-script then hash it to
 * produce a top level p2pkh/p2sh etc. Note that the exact size of a
 * script cannot be known up-front without generating it; the 'v' wrapper
 * for example modifies or appends depending on its sub-scripts final
 * opcode, which isn't known until its generated.
 * This can result in over-estimating the size required substantially in
 * some cases, in order to be safe without requiring a huge up-front
 * allocation. The alternative is repeated sub-allocations as we generate,
 * which is undesirable as its slow, and leads to memory fragmentation.
 */
static int node_generation_size(const ms_node *node, size_t *total)
{
    const struct ms_builtin_t *builtin = builtin_get(node);
    const ms_node *child;
    size_t i;
    int ret = WALLY_OK;

    if (builtin) {
        /* TODO: we could collect this into a subtotal and use
         *       max(subtotal, final) to minimise the allocation size
         *       slightly, e.g. for sh-wrapped scripts.
         */
        for (child = node->child; ret == WALLY_OK && child; child = child->next)
            ret = node_generation_size(child, total);
        if (ret != WALLY_OK)
            return ret;

        switch (builtin->kind) {
        case KIND_DESCRIPTOR_PK | KIND_MINISCRIPT_PK:
            *total += 2;
            break;
        case KIND_DESCRIPTOR_PKH | KIND_MINISCRIPT_PKH:
            *total += WALLY_SCRIPTPUBKEY_P2PKH_LEN;
            break;
        case KIND_DESCRIPTOR_MULTI | KIND_MINISCRIPT_MULTI:
        case KIND_DESCRIPTOR_MULTI_S:
            *total += CHECKMULTISIG_NUM_KEYS_MAX * EC_PUBLIC_KEY_UNCOMPRESSED_LEN;
            *total += 5; /* worst case OP_PUSHDATA1 <N> * 2 + OP_CHECKMULTISIG */
            break;
        case KIND_DESCRIPTOR_SH:
            *total += WALLY_SCRIPTPUBKEY_P2SH_LEN;
            break;
        case KIND_DESCRIPTOR_WSH:
            *total += WALLY_SCRIPTPUBKEY_P2WSH_LEN;
            break;
        case KIND_DESCRIPTOR_WPKH:
            *total += WALLY_SCRIPTPUBKEY_P2WPKH_LEN;
            break;
        case KIND_DESCRIPTOR_COMBO:
            /* max of p2pk, p2pkh, p2wpkh, or p2sh-p2wpkh */
            *total += WALLY_SCRIPTPUBKEY_P2PKH_LEN;
            break;
        case KIND_DESCRIPTOR_RAW:
            /* Add an extra byte to handle 'raw()' which results in nothing,
             * as empty output buffers cannot be passed to descriptor calls.
             */
            *total += 1;
        case KIND_DESCRIPTOR_ADDR:
            /* No-op */
            break;
        case KIND_DESCRIPTOR_RAW_TR:
        case KIND_DESCRIPTOR_TR:
            *total += WALLY_SCRIPTPUBKEY_P2TR_LEN;
            break;
        case KIND_MINISCRIPT_MULTI_A:
        case KIND_MINISCRIPT_MULTI_A_S:
            /* Each key: 1 (push) + 32 (x-only key) + 1 (OP_CHECKSIG/OP_CHECKSIGADD) = 34.
             * Plus threshold (up to 3 bytes) + OP_NUMEQUAL (1 byte) = 4. */
            *total += (node_get_child_count(node) - 1) * 34 + 4;
            break;
#ifndef BUILD_STANDARD_SECP
        case KIND_DESCRIPTOR_MUSIG:
            /* The aggregate key generates as one x-only pubkey (32 bytes) */
            *total += EC_XONLY_PUBLIC_KEY_LEN;
            break;
#endif /* ndef BUILD_STANDARD_SECP */
        case KIND_MINISCRIPT_PK_K:
            *total += 1;
            break;
        case KIND_MINISCRIPT_PK_H:
            *total += WALLY_SCRIPTPUBKEY_P2PKH_LEN - 1;
            break;
        case KIND_MINISCRIPT_OLDER:
        case KIND_MINISCRIPT_AFTER:
            *total += 1;
            break;
        case KIND_MINISCRIPT_SHA256:
        case KIND_MINISCRIPT_HASH256:
        case KIND_MINISCRIPT_RIPEMD160:
        case KIND_MINISCRIPT_HASH160:
            *total += 7;
            break;
        case KIND_MINISCRIPT_THRESH:
            *total += node_get_child_count(node) - 1 + 1;
            break;
        case KIND_MINISCRIPT_AND_B:
        case KIND_MINISCRIPT_OR_B:
            *total += 1;
            break;
        case KIND_MINISCRIPT_OR_C:
            *total += 2;
            break;
        case KIND_MINISCRIPT_OR_D:
        case KIND_MINISCRIPT_OR_I:
            *total += 3;
            break;
        case KIND_MINISCRIPT_AND_N:
        case KIND_MINISCRIPT_ANDOR:
            *total += 4;
            break;
        case KIND_MINISCRIPT_AND_V:
            /* no-op */
            break;
#ifdef BUILD_ELEMENTS
        case KIND_DESCRIPTOR_CT:
        case KIND_DESCRIPTOR_SLIP77:
        case KIND_DESCRIPTOR_ELIP151:
            /* Confidential blinding nodes don't change the script */
            break;
#endif
        default:
            return WALLY_ERROR; /* Should not happen! */
        }
    } else if (node->kind == KIND_NUMBER) {
        if (node->number >= -1 && node->number <= 16)
            *total += 1;
        else
            *total += 1 + scriptint_get_length(node->number);
    } else if (node->kind & (KIND_RAW | KIND_ADDRESS) || node->kind == KIND_PUBLIC_KEY) {
        *total += node->data_len;
    } else if (node->kind == KIND_PRIVATE_KEY || (node->kind & KIND_BIP32) == KIND_BIP32) {
        if (node->flags & WALLY_MS_IS_UNCOMPRESSED)
            *total += EC_PUBLIC_KEY_UNCOMPRESSED_LEN;
        else if (node->flags & WALLY_MS_IS_X_ONLY)
            *total += EC_XONLY_PUBLIC_KEY_LEN;
        else
            *total += EC_PUBLIC_KEY_LEN;
    } else if (node->kind == KIND_BRANCH) {
        /* Taptree branch nodes don't contribute to scriptPubkey size */
    } else
        return WALLY_ERROR; /* Should not happen */

    for (i = 0; i < strlen(node->wrapper_str); ++i) {
        switch(node->wrapper_str[i]) {
        case 's': case 'c': case 't': case 'n': case 'v':
            *total += 1; /* max: 'v' can can be 0 or 1 */
            break;
        case 'a':
            *total += 2;
            break;
        case 'd':
            *total += 3;
            break;
        case 'j': case 'l': case 'u':
            *total += 4;
            break;
        }
    }
    return WALLY_OK;
}

static int node_generate_script(ms_ctx *ctx, uint32_t depth, uint32_t index,
                                unsigned char *bytes_out, size_t len,
                                size_t *written)
{
    ms_node *node = ctx->top_node, *parent;
    size_t i;
    int ret;

    *written = 0;

#ifdef BUILD_ELEMENTS
    if (node->kind == KIND_DESCRIPTOR_CT) {
        /* Generate using the actual descriptor as the root */
        node = node->child->next;
    }
#endif

    for (i = 0; i < depth; ++i) {
        if (!node->child)
            return WALLY_EINVAL;
        node = node->child;
    }
    for (i = 0; i < index; ++i) {
        if (!node->next)
            return WALLY_EINVAL;
        node = node->next;
    }

    parent = node->parent;
    node->parent = NULL;
    ret = generate_script(ctx, node, bytes_out, len, written);
    node->parent = parent;
    return ret;
}

static uint32_t get_max_depth(const char *miniscript, size_t miniscript_len)
{
    size_t i;
    uint32_t depth = 1, max_depth = 1;

    for (i = 0; i < miniscript_len; ++i) {
        if (miniscript[i] == '(' || miniscript[i] == '{') {
            if (++depth > max_depth)
                max_depth = depth;
        } else if (miniscript[i] == ')' || miniscript[i] == '}') {
            if (depth == 1)
                return 0xffffffff; /* Mismatched */
            --depth;
        }
    }
    return depth == 1 ? max_depth : 0xffffffff;
}

static int is_valid_policy_map(const struct wally_map *map_in, bool *is_elements)
{
    struct wally_map keys;
    ms_ctx ctx;
    ms_node* node;
    int64_t v;
    size_t i;
    int ret = WALLY_OK;

    *is_elements = false;

    if (!map_in || !map_in->num_items)
        return WALLY_EINVAL; /* Must contain at least one key expression */

    memset(&ctx, 0, sizeof(ctx));
    ret = wally_map_init(map_in->num_items, NULL, &keys);

    for (i = 0; ret == WALLY_OK && i < map_in->num_items; ++i) {
        const struct wally_map_item *item = &map_in->items[i];
        if (!item->key || item->key_len < 2 || item->key[0] != '@' ||
            !item->value || !item->value_len)
            goto fail; /* No valid key/value */

        if (i == 0 && item->key_len == 2 && item->key[1] == 'B') {
            /* @B can be used as the first (blinding) key for ct() policies */
            *is_elements = true;
        } else {
            /* Policy keys can only be @n: positive integers,
               and must be sorted in order from 0-n */
            if (!strtoll_n((const char *)item->key + 1, item->key_len - 1, &v) ||
                v < 0 || (size_t)v + (*is_elements ? 1 : 0) != i)
                goto fail;
        }

        if (!(node = wally_calloc(sizeof(*node)))) {
            ret = WALLY_ENOMEM;
            goto fail_nomem;
        }

        /* Parse the key data */
        node->data = (const char*)item->value;
        node->data_len = item->value_len;
        const bool force_ct = *is_elements && i == 0;
        ret = analyze_miniscript_key(&ctx, 0, node, NULL, force_ct);
        if (ret == WALLY_OK) {
            if (force_ct && node->kind == KIND_PRIVATE_KEY) {
                /* Valid 64 byte hex blinding key: */
                /* no-op */;
            } else if (node->kind != KIND_BIP32_PUBLIC_KEY || node->child_path_len) {
                ret = WALLY_EINVAL; /* Only BIP32 xpubs are allowed */
            }
            if (ctx.features & (WALLY_MS_IS_MULTIPATH | WALLY_MS_IS_RANGED)) {
                /* Range or multipath must be part of the expression, not the key */
                ret = WALLY_EINVAL;
            } else if (ret == WALLY_OK) {
                ret = wally_map_add(&keys, item->value, item->value_len, NULL, 0);
            }
        }
        node_free(node, false);
    }
    if (ret == WALLY_OK && keys.num_items != map_in->num_items) {
        /* One of more keys is not unique */
fail:
        ret = WALLY_EINVAL;
    }
fail_nomem:
    clear_and_free(ctx.keys.items,
                   ctx.keys.num_items * sizeof(*ctx.keys.items));
    wally_map_clear(&keys);
    return ret;
}

static int ensure_sane(const ms_node *node)
{
    if (node->kind == KIND_DESCRIPTOR_SH || node->kind == KIND_DESCRIPTOR_WSH ||
        node->kind == KIND_DESCRIPTOR_TR || node->kind == KIND_DESCRIPTOR_CT ||
        node->kind == KIND_BRANCH) {
        /* Check each script held by this expression */
        ms_node *child;
        for (child = node->child; child != NULL; child = child->next) {
            if (child->builtin || child->kind == KIND_BRANCH ||
                child->kind == KIND_NUMBER) {
                if (ensure_sane(child) != WALLY_OK)
                    return WALLY_EINVAL;
            }
        }
    } else if (node->builtin || node->kind == KIND_NUMBER) {
        /* Fragment (or numeric constant acting as a full script) */
        const uint32_t SANE = PROP_S | PROP_M | PROP_K;
        if ((node->kind & (KIND_MINISCRIPT | KIND_NUMBER)) &&
            (node->type_properties & SANE) != SANE)
            return WALLY_EINVAL; /* Signature-free, malleable or mixed timelocks */
    }
    return WALLY_OK;
}

static int ensure_base_root(const ms_node *node)
{
    /* Ensure a root miniscript expression is a base expression, i.e. that
     * it leaves a single true value on success. Descriptor-only
     * expressions such as wpkh() have no miniscript type to check. */
    if (node->builtin && (builtin_get(node)->kind & KIND_MINISCRIPT) &&
        !(node->type_properties & TYPE_B))
        return WALLY_EINVAL; /* Not a base expression, e.g. pk_k() or v:pk() */
    return WALLY_OK;
}

int wally_descriptor_parse(const char *miniscript,
                           const struct wally_map *vars_in,
                           uint32_t network, uint32_t flags,
                           ms_ctx **output)
{
    const struct addr_ver_t *addr_ver = addr_ver_from_network(network);
    size_t num_substitutions;
    uint32_t max_depth = flags >> WALLY_MINISCRIPT_DEPTH_SHIFT;
    ms_ctx *ctx;
    int ret;

    if (output)
        *output = NULL;
    flags &= ~WALLY_MINISCRIPT_DEPTH_MASK;

    if (!miniscript || flags & ~MS_FLAGS_ALL ||
        (network != WALLY_NETWORK_NONE && !addr_ver) || !output)
        return WALLY_EINVAL;

#ifndef BUILD_ELEMENTS
    if (flags & WALLY_MINISCRIPT_AS_ELEMENTS) {
        return WALLY_EINVAL;
    }
#endif
    if ((flags & WALLY_MINISCRIPT_POLICY_TEMPLATE) &&
        (flags & WALLY_MINISCRIPT_ALLOW_NON_SANE))
        return WALLY_EINVAL; /* Disallow insane policies */

    if (flags & WALLY_MINISCRIPT_TAPSCRIPT)
        flags |= WALLY_MINISCRIPT_ONLY; /* Implied */

    /* Allocate a context to hold the canonicalized/parsed expression */
    if (!(*output = wally_calloc(sizeof(ms_ctx))))
        return WALLY_ENOMEM;
    ctx = *output;
    ctx->addr_ver = addr_ver;
    ctx->num_variants = 1;
    ctx->num_multipaths = 1;
    ret = wally_map_init(vars_in ? vars_in->num_items : 1, NULL, &ctx->keys);
    if (ret == WALLY_OK)
        ret = canonicalize_impl(miniscript, vars_in, flags & MS_FLAGS_CANONICALIZE,
                                &ctx->src, &num_substitutions);
    if (ret == WALLY_OK && (flags & WALLY_MINISCRIPT_POLICY_TEMPLATE)) {
        if (!num_substitutions)
            ret = WALLY_EINVAL; /* Policy with no keys substituted */
    }
    if (ret == WALLY_OK) {
        ctx->src_len = strlen(ctx->src);
        ctx->features = WALLY_MS_IS_DESCRIPTOR; /* Un-set if miniscript found */
        if (flags & WALLY_MINISCRIPT_TAPSCRIPT)
            ctx->features |= WALLY_MS_IS_TAPSCRIPT; /* Apply tapscript rules */
        if (flags & WALLY_MINISCRIPT_AS_ELEMENTS) {
            ctx->features |= WALLY_MS_IS_ELEMENTS; /* Treat as an elements descriptor */
        }

        if (!max_depth || max_depth > 195)
            max_depth = 195; /* [ct] + [tr] + 128 max tree depth + 64 script */
        if (get_max_depth(ctx->src, ctx->src_len) > max_depth)
            ret = WALLY_EINVAL;
        else {
            uint32_t kind = (flags & WALLY_MINISCRIPT_ONLY ? 0 : KIND_DESCRIPTOR);
            ret = analyze_miniscript(ctx, ctx->src, ctx->src_len,
                                     KIND_MINISCRIPT | kind,
                                     flags, NULL, NULL, &ctx->top_node);
        }
        if (ret == WALLY_OK && is_wrong_network(ctx, ctx->addr_ver))
            ret = WALLY_EINVAL; /* Bitcoin/Elements expression/network mismatch */
        if (ret == WALLY_OK)
            ret = node_generation_size(ctx->top_node, &ctx->script_len);
        if (ret == WALLY_OK && (flags & WALLY_MINISCRIPT_POLICY_TEMPLATE)) {
            const bool have_blinding_key = is_elements_policy_map(vars_in);
            const size_t num_skipped_keys = have_blinding_key ? 1 : 0;
            if (ctx->keys.num_items != num_substitutions - num_skipped_keys)
                ret = WALLY_EINVAL; /* non-substituted key in the expression */
            else if (vars_in && ctx->keys.num_items + num_skipped_keys < vars_in->num_items)
                ret = WALLY_EINVAL; /* non-substituted key in substitutions */
            else if (ctx->num_variants > 1 || ctx->num_multipaths > 2)
                ret = WALLY_EINVAL; /* Solved cardinality must be 1 or 2 */
            else if ((ctx->features & (WALLY_MS_IS_SLIP77 | WALLY_MS_IS_ELIP150)) &&
                    !have_blinding_key)
                ret = WALLY_EINVAL; /* this ct policy requires a blinding key var */
        }
        if (ret == WALLY_OK && !(flags & WALLY_MINISCRIPT_ALLOW_NON_SANE)) {
            ret = ensure_sane(ctx->top_node);
            if (ret == WALLY_OK)
                ret = ensure_base_root(ctx->top_node);
            if (ret == WALLY_OK)
                ret = ensure_unique_keys(ctx, flags & WALLY_MINISCRIPT_POLICY_TEMPLATE);
        }
    }
    if (ret != WALLY_OK) {
        wally_descriptor_free(ctx);
        *output = NULL;
    }
    return ret;
}

int wally_descriptor_to_script(const struct wally_descriptor *descriptor,
                               uint32_t depth, uint32_t index,
                               uint32_t variant, uint32_t multi_index,
                               uint32_t child_num, uint32_t flags,
                               unsigned char *bytes_out, size_t len, size_t *written)
{
    ms_ctx ctx;
    int ret;

    if (written)
        *written = 0;

    if (!index_args_valid(descriptor, variant, multi_index, child_num) ||
        (flags & WALLY_MINISCRIPT_ONLY) || !bytes_out || !len || !written)
        return WALLY_EINVAL;

    ret = ctx_clone(descriptor, variant, multi_index, child_num, &ctx);
    if (ret == WALLY_OK)
        ret = node_generate_script(&ctx, depth, index, bytes_out, len, written);
    ctx_clear(&ctx);
    return ret;
}

int wally_descriptor_to_script_get_maximum_length(
    const struct wally_descriptor *descriptor,
    uint32_t depth, uint32_t index, uint32_t variant, uint32_t multi_index,
    uint32_t child_num, uint32_t flags, size_t *written)
{
    (void)depth;
    (void)index;
    (void)variant;
    (void)multi_index;
    (void)child_num;
    if (written)
        *written = 0;
    if (!descriptor || (flags & ~MS_FLAGS_ALL) || !written)
        return WALLY_EINVAL;
#ifndef BUILD_ELEMENTS
    if (flags & WALLY_MINISCRIPT_AS_ELEMENTS) {
        return WALLY_EINVAL;
    }
#endif
    *written = descriptor->script_len;
    return WALLY_OK;
}

static int descriptor_get_addr(struct wally_descriptor *descriptor,
                               const unsigned char* script, size_t script_len,
                               char **output)
{
    const struct addr_ver_t *addr_ver = descriptor->addr_ver;
    char *address = NULL;
    bool is_segwit = false;
    int ret = wally_scriptpubkey_to_address(script, script_len,
                                            addr_ver->network, &address);
    if (ret == WALLY_EINVAL) {
        /* Try a segwit address */
        ret = wally_addr_segwit_from_bytes(script, script_len,
                                           addr_ver->bech32, 0, &address);
        is_segwit = true;
    }
    if (ret != WALLY_OK)
        return ret;

#ifndef BUILD_ELEMENTS
    (void)is_segwit;
#else
    if (descriptor->features & WALLY_MS_IS_ELEMENTS) {
        /* Elements: compute the blinding key and blind the address */
        unsigned char pubkey[EC_PUBLIC_KEY_LEN];
        const ms_node *blinding_node = descriptor->top_node->child->child;
        if (descriptor->features & WALLY_MS_IS_SLIP77) {
            /* SLIP77 blinding key */
            const unsigned char* seed;
            seed = (const unsigned char*)blinding_node->data;
            ret = wally_asset_blinding_key_to_ec_public_key(seed, 32,
                                                            script, script_len,
                                                            pubkey, sizeof(pubkey));
        } else if (descriptor->features & WALLY_MS_IS_ELIP150) {
            /* ELIP-150 blinding key */
            size_t written;
            ret = generate_script(descriptor, descriptor->top_node->child,
                                  pubkey, sizeof(pubkey), &written);
            if (ret == WALLY_OK && written != sizeof(pubkey))
                ret = WALLY_ERROR; /* Unsupported pubkey - should not happen! */
            if (ret == WALLY_OK)
                ret = wally_elip150_public_key_to_ec_public_key(pubkey, sizeof(pubkey),
                                                                script, script_len,
                                                                pubkey, sizeof(pubkey));
        } else
            ret = WALLY_ERROR; /* FIXME: Support ELIP 151 */

        if (ret == WALLY_OK) {
            char *conf_addr = NULL;
            if (is_segwit)
                ret = wally_confidential_addr_from_addr_segwit(address,
                                                               addr_ver->bech32,
                                                               addr_ver->blech32,
                                                               pubkey, sizeof(pubkey),
                                                               &conf_addr);
            else
                ret = wally_confidential_addr_from_addr(address,
                                                        addr_ver->elements_prefix,
                                                        pubkey, sizeof(pubkey),
                                                        &conf_addr);
            wally_free_string(address);
            address = conf_addr;
            wally_clear(pubkey, sizeof(pubkey));
        }
    }
#endif /* BUILD_ELEMENTS */
    *output = address;
    return ret;
}

int wally_descriptor_to_addresses(const struct wally_descriptor *descriptor,
                                  uint32_t variant, uint32_t multi_index,
                                  uint32_t child_num, uint32_t flags,
                                  char **addresses, size_t num_addresses)
{
    ms_ctx ctx;
    unsigned char *p = NULL;
    size_t i, written;
    int ret = WALLY_OK;

    if (!index_args_valid(descriptor, variant, multi_index, child_num) ||
        !descriptor->addr_ver || !descriptor->script_len ||
        (uint64_t)child_num + num_addresses > BIP32_INITIAL_HARDENED_CHILD ||
        num_addresses > SIZE_MAX / sizeof(*addresses) ||
        flags || !addresses || !num_addresses)
        return WALLY_EINVAL;

#ifdef BUILD_ELEMENTS
    if (descriptor->features & WALLY_MS_IS_ELEMENTS &&
       !(descriptor->features & WALLY_MS_ANY_BLINDING_KEY)) {
        /* Elements requires a blinding key to generate addresses */
        return WALLY_ERROR;
    }
#endif
    wally_clear(addresses, num_addresses * sizeof(*addresses));

    ret = ctx_clone(descriptor, variant, multi_index, child_num, &ctx);
    if (ret == WALLY_OK && !(p = wally_malloc(descriptor->script_len)))
        ret = WALLY_ENOMEM;

    for (i = 0; ret == WALLY_OK && i < num_addresses; ++i) {
        ctx.child_num = child_num + i;
        ret = node_generate_script(&ctx, 0, 0, p, ctx.script_len, &written);
        if (ret == WALLY_OK) {
            if (written > ctx.script_len)
                ret = WALLY_ERROR; /* Not enough room - should not happen! */
            else {
                /* Generate the address corresponding to this script */
                ret = descriptor_get_addr(&ctx, p, written, &addresses[i]);
            }
        }
    }

    if (ret != WALLY_OK) {
        /* Free any partial results */
        for (i = 0; i < num_addresses; ++i) {
            wally_free_string(addresses[i]);
            addresses[i] = NULL;
        }
    }
    ctx_clear(&ctx);
    wally_free(p);
    return ret;
}

int wally_descriptor_to_address(const struct wally_descriptor *descriptor,
                                uint32_t variant, uint32_t multi_index,
                                uint32_t child_num, uint32_t flags,
                                char **output)
{
    return wally_descriptor_to_addresses(descriptor, variant, multi_index,
                                         child_num, flags, output, 1);
}

int wally_descriptor_get_checksum(const struct wally_descriptor *descriptor,
                                  uint32_t flags, char **output)
{
    size_t start_offset;
    if (output)
        *output = NULL;

    if (!descriptor || flags || !output)
        return WALLY_EINVAL;

    start_offset = descriptor->src_len - DESCRIPTOR_CHECKSUM_LENGTH;
    if (!(*output = wally_strdup_n(descriptor->src + start_offset, DESCRIPTOR_CHECKSUM_LENGTH)))
        return WALLY_ENOMEM;
    return WALLY_OK;
}

int wally_descriptor_canonicalize(const struct wally_descriptor *descriptor,
                                  uint32_t flags, char **output)
{
    size_t copy_len;

    if (output)
        *output = NULL;

    if (!descriptor || !descriptor->src ||
        descriptor->src_len < DESCRIPTOR_CHECKSUM_LENGTH + 1 ||
        (flags & ~WALLY_MS_CANONICAL_NO_CHECKSUM) || !output)
        return WALLY_EINVAL;

    copy_len = descriptor->src_len;
    if (flags & WALLY_MS_CANONICAL_NO_CHECKSUM)
        copy_len -= (DESCRIPTOR_CHECKSUM_LENGTH + 1);
    if (!(*output = wally_strdup_n(descriptor->src, copy_len)))
        return WALLY_ENOMEM;
    return WALLY_OK;
}

int wally_descriptor_get_network(const struct wally_descriptor *descriptor,
                                 uint32_t *value_out)
{
    if (value_out)
        *value_out = 0;
    if (!descriptor || !value_out)
        return WALLY_EINVAL;
    *value_out = descriptor->addr_ver ? descriptor->addr_ver->network : WALLY_NETWORK_NONE;
    return WALLY_OK;
}

int wally_descriptor_set_network(struct wally_descriptor *descriptor,
                                 uint32_t network)
{
    const struct addr_ver_t *addr_ver = addr_ver_from_network(network);

     /* Allow setting a non-NONE network only if there isn't one already */
    if (!descriptor || network == WALLY_NETWORK_NONE)
        return WALLY_EINVAL;
    if (descriptor->addr_ver && descriptor->addr_ver->network == network)
        return WALLY_OK; /* No-op */
    if (descriptor->addr_ver)
        return WALLY_EINVAL; /* Already have a network */
    if (!addr_ver || is_wrong_network(descriptor, addr_ver))
        return WALLY_EINVAL; /* Unknown or mismatched network */
    descriptor->addr_ver = addr_ver;
    return WALLY_OK;
}

static int descriptor_uint32(const void *descriptor,
                             uint32_t *value_out, size_t offset)
{
    if (value_out)
        *value_out = 0;
    if (!descriptor || !value_out)
        return WALLY_EINVAL;
    memcpy(value_out, (char*)descriptor + offset, sizeof(uint32_t));
    return WALLY_OK;
}

int wally_descriptor_get_features(const struct wally_descriptor *descriptor,
                                  uint32_t *value_out)
{
    return descriptor_uint32(descriptor, value_out,
                             offsetof(struct wally_descriptor, features));
}

int wally_descriptor_get_num_variants(const struct wally_descriptor *descriptor,
                                      uint32_t *value_out)
{
    return descriptor_uint32(descriptor, value_out,
                             offsetof(struct wally_descriptor, num_variants));
}

int wally_descriptor_get_num_paths(const struct wally_descriptor *descriptor,
                                   uint32_t *value_out)
{
    return descriptor_uint32(descriptor, value_out,
                             offsetof(struct wally_descriptor, num_multipaths));
}

static uint32_t node_get_depth(const ms_node *node)
{
    uint32_t max_child_depth = 0;
    while (node) {
        uint32_t child_depth = node_get_depth(node->child);
        if (child_depth > max_child_depth)
            max_child_depth = child_depth;
        node = node->next;
    }
    return 1 + max_child_depth;
}

int wally_descriptor_get_depth(const struct wally_descriptor *descriptor,
                               uint32_t *value_out)
{
    if (value_out)
        *value_out = 0;
    if (!descriptor || !value_out)
        return WALLY_EINVAL;
    *value_out = node_get_depth(descriptor->top_node) - 1;
    return WALLY_OK;
}

int wally_descriptor_get_num_keys(const struct wally_descriptor *descriptor,
                                  uint32_t *value_out)
{
    if (value_out)
        *value_out = 0;
    if (!descriptor || !value_out)
        return WALLY_EINVAL;
    *value_out = (uint32_t)descriptor->keys.num_items;
    return WALLY_OK;
}

/* Ignore incorrect warnings from the ms_node cast below */
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wcast-align"
#elif defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wcast-align"
#endif
static const ms_node *descriptor_get_key(const struct wally_descriptor *descriptor,
                                         size_t index)
{
    if (!descriptor)
        return NULL;

    if (index == WALLY_MS_BLINDING_KEY_INDEX) {
        const ms_node *node = NULL;
        if (node_is_ct(descriptor->top_node)) {
            node = descriptor->top_node->child;
            if (node && node->kind == KIND_DESCRIPTOR_SLIP77)
                node = node->child;
            else if (node && node->kind == KIND_DESCRIPTOR_ELIP151)
                node = NULL; /* FIXME: Support ELIP-151 derivation */
        }
        return node;
    }
    if (index >= descriptor->keys.num_items)
        return NULL;
    return (ms_node *)descriptor->keys.items[index].value;
}

static int format_key_node(const struct wally_descriptor *descriptor,
                           const ms_node *node, char **output)
{
    if (node->kind == KIND_PUBLIC_KEY)
        return wally_hex_from_bytes((const unsigned char *)node->data,
                                    node->data_len, output);
    if (node->kind == KIND_PRIVATE_KEY) {
        uint32_t flags = node->flags & WALLY_MS_IS_UNCOMPRESSED ? WALLY_WIF_FLAG_UNCOMPRESSED : 0;
        if (!descriptor->addr_ver)
            return WALLY_EINVAL;
        return wally_wif_from_bytes((const unsigned char *)node->data, node->data_len,
                                    descriptor->addr_ver->version_wif,
                                    flags, output);
    }
    if ((node->kind & KIND_BIP32) == KIND_BIP32) {
        if (node->child_path_len) {
            /* Include the derivation path: <key>/<child_path> */
            size_t total = node->data_len + 1 + node->child_path_len;
            char *buf = (char *)wally_malloc(total + 1);
            if (!buf)
                return WALLY_ENOMEM;
            memcpy(buf, node->data, node->data_len);
            buf[node->data_len] = '/';
            memcpy(buf + node->data_len + 1, node->child_path, node->child_path_len);
            buf[total] = '\0';
            *output = buf;
        } else {
            if (!(*output = wally_strdup_n(node->data, node->data_len)))
                return WALLY_ENOMEM;
        }
        return WALLY_OK;
    }
    return WALLY_ERROR; /* Unknown key type */
}

int wally_descriptor_get_key(const struct wally_descriptor *descriptor,
                             size_t index, char **output)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (output)
        *output = 0;
    if (!node || !output)
        return WALLY_EINVAL;

#ifdef BUILD_ELEMENTS
    if (index == WALLY_MS_BLINDING_KEY_INDEX) {
        if (node->kind == KIND_PRIVATE_KEY || node->kind == KIND_RAW)
            goto return_hex;
    }
#endif
#ifndef BUILD_STANDARD_SECP
    if (node->kind == KIND_DESCRIPTOR_MUSIG)
        return WALLY_EINVAL; /* musig() aggregate: use wally_descriptor_get_musig_* */
#endif
    if (node->kind == KIND_PUBLIC_KEY) {
#ifdef BUILD_ELEMENTS
return_hex:
#endif
        return wally_hex_from_bytes((const unsigned char *)node->data,
                                    node->data_len, output);
    }
    if (node->kind == KIND_PRIVATE_KEY) {
        uint32_t flags = node->flags & WALLY_MS_IS_UNCOMPRESSED ? WALLY_WIF_FLAG_UNCOMPRESSED : 0;
        if (!descriptor->addr_ver)
            return WALLY_EINVAL; /* Must have a network to fetch private keys */
        return wally_wif_from_bytes((const unsigned char *)node->data, node->data_len,
                                    descriptor->addr_ver->version_wif,
                                    flags, output);
    }
    if ((node->kind & KIND_BIP32) != KIND_BIP32)
        return WALLY_ERROR; /* Unknown key type, should not happen */
    if (!(*output = wally_strdup_n(node->data, node->data_len)))
        return WALLY_ENOMEM;
    return WALLY_OK;
}

int wally_descriptor_get_key_features(const struct wally_descriptor *descriptor,
                                      size_t index, uint32_t *value_out)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (value_out)
        *value_out = 0;
    if (!node || !value_out)
        return WALLY_EINVAL;
    *value_out = node->flags;
    return WALLY_OK;
}

/* Get a key node's origin fingerprint, if any */
static int key_node_origin_fingerprint(const struct wally_descriptor *descriptor,
                                       const ms_node *node,
                                       unsigned char *bytes_out, size_t len)
{
    const char *fingerprint;
    size_t written;
    int ret;

    if (!node || !bytes_out || len != BIP32_KEY_FINGERPRINT_LEN ||
        !(node->flags & WALLY_MS_IS_PARENTED))
        return WALLY_EINVAL;
    fingerprint = descriptor->src + (((uint64_t)node->number) >> 32u) + 1;
    ret = wally_hex_n_to_bytes(fingerprint, BIP32_KEY_FINGERPRINT_LEN * 2,
                               bytes_out, len, &written);
    return ret == WALLY_OK && written != BIP32_KEY_FINGERPRINT_LEN ? WALLY_EINVAL : ret;
}

/* Get the length of a key node's origin path string (0 if not present) */
static size_t key_node_origin_path_str_len(const ms_node *node)
{
    const size_t len = node->flags & WALLY_MS_IS_PARENTED ? node->number & 0xffffffff : 0;
    return len < 11u ? 0 : len - 11u;
}

/* Copy a key node's origin path string ("" if not present) */
static int key_node_origin_path_str(const struct wally_descriptor *descriptor,
                                    const ms_node *node, char **output)
{
    const size_t path_len = key_node_origin_path_str_len(node);
    const char *path = descriptor->src + (((uint64_t)node->number) >> 32u) + 10u;

    if (!(*output = wally_strdup_n(path, path_len)))
        return WALLY_ENOMEM;
    return WALLY_OK;
}

/* Fetch the participant_index'th participant of a musig() key expression,
 * or NULL if the key isn't a musig() aggregate/the index is out of range.
 */
static const ms_node *get_musig_participant(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (!node || !node_is_musig(node))
        return NULL; /* Not a musig() key */
    node = node->child;
    while (node && participant_index--)
        node = node->next;
    return node;
}

int wally_descriptor_get_musig_num_participants(
    const struct wally_descriptor *descriptor,
    size_t index, size_t *written)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (written)
        *written = 0;
    if (!node || !written || !node_is_musig(node))
        return WALLY_EINVAL; /* Not a musig() key */
    *written = node_get_child_count(node);
    return WALLY_OK;
}

int wally_descriptor_get_musig_participant_key(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index,
    char **output)
{
    const ms_node *k = get_musig_participant(descriptor, index, participant_index);

    if (output)
        *output = NULL;
    if (!k || !output)
        return WALLY_EINVAL;
    return format_key_node(descriptor, k, output);
}

int wally_descriptor_get_musig_participant_key_features(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index,
    uint32_t *value_out)
{
    const ms_node *k = get_musig_participant(descriptor, index, participant_index);

    if (value_out)
        *value_out = 0;
    if (!k || !value_out)
        return WALLY_EINVAL;
    *value_out = k->flags;
    return WALLY_OK;
}

int wally_descriptor_get_musig_participant_key_origin_fingerprint(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index,
    unsigned char *bytes_out, size_t len)
{
    const ms_node *k = get_musig_participant(descriptor, index, participant_index);

    return key_node_origin_fingerprint(descriptor, k, bytes_out, len);
}

int wally_descriptor_get_musig_participant_key_origin_path_str_len(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index,
    size_t *written)
{
    const ms_node *k = get_musig_participant(descriptor, index, participant_index);

    if (written)
        *written = 0;
    if (!k || !written)
        return WALLY_EINVAL;
    *written = key_node_origin_path_str_len(k);
    return WALLY_OK;
}

int wally_descriptor_get_musig_participant_key_origin_path_str(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index,
    char **output)
{
    const ms_node *k = get_musig_participant(descriptor, index, participant_index);

    if (output)
        *output = NULL;
    if (!k || !output)
        return WALLY_EINVAL;
    return key_node_origin_path_str(descriptor, k, output);
}

int wally_descriptor_get_key_child_path_str_len(
    const struct wally_descriptor *descriptor, size_t index, size_t *written)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (written)
        *written = 0;
    if (!node || !written)
        return WALLY_EINVAL;
    *written = node->child_path_len;
    return WALLY_OK;
}

int wally_descriptor_get_key_child_path_str(
    const struct wally_descriptor *descriptor, size_t index, char **output)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (output)
        *output = 0;
    if (!node || !output)
        return WALLY_EINVAL;
    if (!(*output = wally_strdup_n(node->child_path, node->child_path_len)))
        return WALLY_ENOMEM;
    return WALLY_OK;
}

int wally_descriptor_get_key_origin_fingerprint(
    const struct wally_descriptor *descriptor, size_t index,
    unsigned char *bytes_out, size_t len)
{
    return key_node_origin_fingerprint(descriptor,
                                       descriptor_get_key(descriptor, index),
                                       bytes_out, len);
}

int wally_descriptor_get_key_origin_path_str_len(
    const struct wally_descriptor *descriptor, size_t index, size_t *written)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (written)
        *written = 0;
    if (!node || !written)
        return WALLY_EINVAL;
    *written = key_node_origin_path_str_len(node);
    return WALLY_OK;
}

int wally_descriptor_get_key_origin_path_str(
    const struct wally_descriptor *descriptor, size_t index, char **output)
{
    const ms_node *node = descriptor_get_key(descriptor, index);

    if (output)
        *output = NULL;
    if (!node || !output)
        return WALLY_EINVAL;
    return key_node_origin_path_str(descriptor, node, output);
}

int wally_descriptor_derive_bip32_key(
    const struct wally_descriptor *descriptor, size_t index, uint32_t variant,
    uint32_t multi_index, uint32_t child_num, uint32_t flags, struct ext_key* output)
{
    ms_ctx ctx, *ctx_p = NULL;
    const ms_node *node = descriptor_get_key(descriptor, index);
    int ret;

    if (output)
        wally_clear(output, sizeof(*output));
    if (!node || !index_args_valid(descriptor, variant, multi_index, child_num) ||
        flags & ~(BIP32_FLAG_KEY_PUBLIC|BIP32_FLAG_SKIP_HASH) || !output)
        return WALLY_EINVAL;
    if (node_is_musig(node) ||
        ((node->kind & KIND_BIP32) == KIND_BIP32 && node->child_path_len)) {
        /* Non-static key: create context required for deriving */
        ret = ctx_clone(descriptor, variant, multi_index, child_num, &ctx);
        if (ret != WALLY_OK)
            return ret;
        ctx_p = &ctx;
    }
    ret = node_derive_key(ctx_p, node, flags, output);
    if (ctx_p)
        ctx_clear(ctx_p);
    if (ret != WALLY_OK)
        wally_clear(output, sizeof(*output));
    return ret;
}

int wally_descriptor_derive_bip32_key_alloc(
    const struct wally_descriptor *descriptor, size_t index, uint32_t variant,
    uint32_t multi_index, uint32_t child_num, uint32_t flags, struct ext_key** output)
{
    int ret;
    OUTPUT_CHECK;
    OUTPUT_ALLOC(struct ext_key);
    ret = wally_descriptor_derive_bip32_key(descriptor, index, variant, multi_index,
                                            child_num, flags, *output);
    if (ret != WALLY_OK) {
        clear_and_free(*output, sizeof(struct ext_key));
        *output = NULL;
    }
    return ret;
}

/* Return the pubkey derived by derive_all_pubkeys for a key and multi-path */
static unsigned char *get_derived_pubkey(const ms_ctx *ctx,
                                         const unsigned char *pubkeys,
                                         uint32_t multi_index, uint32_t key_index)
{
    size_t key_num = multi_index * ctx->keys.num_items + key_index;
    return (unsigned char *)pubkeys + key_num * EC_PUBLIC_KEY_LEN;
}

/* Derive [num_keys * num_multi] permutations for uniqueness checking */
static int derive_all_pubkeys(const ms_ctx *ctx, unsigned char **pubkeys_out)
{
    ms_ctx key_ctx;
    int ret = ctx_clone(ctx, 0, 0, 0, &key_ctx);

    *pubkeys_out = NULL;
    if (ret == WALLY_OK) {
        *pubkeys_out = array_calloc(ctx->keys.num_items,
                                    (size_t)ctx->num_multipaths * EC_PUBLIC_KEY_LEN);
        if (!*pubkeys_out)
            ret = WALLY_ENOMEM;
    }

    for (uint32_t i = 0; ret == WALLY_OK && i < ctx->keys.num_items; ++i) {
        const ms_node *node = descriptor_get_key(ctx, i);
        if (!node)
            ret = WALLY_ERROR; /* Shouldn't happen! */

        for (uint32_t m_i = 0; ret == WALLY_OK && m_i < ctx->num_multipaths; ++m_i) {
            struct ext_key derived;

            key_ctx.multi_index = m_i;
            ret = node_derive_key(&key_ctx, node,
                                  BIP32_FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH,
                                  &derived);
            if (ret == WALLY_OK) {
                memcpy(get_derived_pubkey(ctx, *pubkeys_out, m_i, i),
                       derived.pub_key, EC_PUBLIC_KEY_LEN);
            }
        }
    }

    if (ret != WALLY_OK) {
        wally_free(*pubkeys_out);
        *pubkeys_out = NULL;
    }
    ctx_clear(&key_ctx);
    return ret;
}

/* Ensure the given keys are distinct for each multi-path alternative.
 * If across_multipaths is true, a key derived for one alternative must
 * also differ from the other keys derived for every other alternative */
static int ensure_unique_key_set(const ms_ctx *ctx, const unsigned char *pubkeys,
                                 const uint32_t *indices, size_t num_indices,
                                 bool across_multipaths)
{
    const uint32_t num_multipaths = ctx->num_multipaths;
    size_t key_offset = 0, key_len = EC_PUBLIC_KEY_LEN;
    if (ctx->features & (WALLY_MS_IS_TAPROOT|WALLY_MS_IS_TAPSCRIPT)) {
        key_offset = 1;
        key_len = EC_XONLY_PUBLIC_KEY_LEN;
    }

    for (size_t i = 0; i < num_indices; ++i) {
        for (size_t j = i + 1; j < num_indices; ++j) {
            for (uint32_t m_i = 0; m_i < num_multipaths; ++m_i) {
                const unsigned char *lhs = get_derived_pubkey(ctx, pubkeys, m_i, indices[i]);
                const uint32_t m_start = across_multipaths ? 0 : m_i;
                const uint32_t m_end = across_multipaths ? num_multipaths : m_i + 1;

                for (uint32_t m_j = m_start; m_j < m_end; ++m_j) {
                    if (!memcmp(lhs + key_offset,
                                get_derived_pubkey(ctx, pubkeys, m_j, indices[j]) + key_offset,
                                key_len))
                        return WALLY_EINVAL; /* Duplicate key found */
                }
            }
        }
    }
    return WALLY_OK;
}

static int ensure_unique_keys(const ms_ctx *ctx, bool is_policy)
{
    unsigned char *pubkeys;
    uint32_t *indices;
    int ret;

    if (ctx->keys.num_items < 2)
        return WALLY_OK; /* No repeats possible */

    if ((ret = derive_all_pubkeys(ctx, &pubkeys)) != WALLY_OK)
        return ret;

    if (!(indices = wally_malloc(ctx->keys.num_items * sizeof(uint32_t)))) {
        ret = WALLY_ENOMEM;
        goto done;
    }

    if (is_policy || !tr_has_tree(ctx)) {
        /* Non-taproot descriptor or policy: Ensure all keys are disjoint.
         * BIP-388 policies may only reuse a key with disjoint multi-path
         * derivations, anywhere in the expression including any taptree */
        for (uint32_t i = 0; i < ctx->keys.num_items; ++i)
            indices[i] = i;
        ret = ensure_unique_key_set(ctx, pubkeys, indices,
                                    ctx->keys.num_items, is_policy);
    } else {
        /* Tapscript tree: Ensure each leaf script's keys are disjoint */
        ms_node *taptree = tr_get_tree(ctx);
        const uint32_t num_leaves = count_taptree_leaves(taptree);
        if (!num_leaves) {
            ret = WALLY_ERROR; /* Shouldn't happen! */
            goto done;
        }

        for (uint32_t leaf_i = 0; leaf_i < num_leaves; ++leaf_i) {
            uint32_t num_leaf_keys;
            ret = wally_descriptor_get_taproot_leaf_num_keys(ctx, leaf_i,
                                                             &num_leaf_keys);
            if (ret != WALLY_OK)
                goto done;
            for (uint32_t leaf_key_i = 0; leaf_key_i < num_leaf_keys; ++leaf_key_i) {
                ret = wally_descriptor_get_taproot_leaf_key_index(
                        ctx, leaf_i, leaf_key_i, &indices[leaf_key_i]);
                if (ret != WALLY_OK)
                    goto done;
            }
            ret = ensure_unique_key_set(ctx, pubkeys, indices, num_leaf_keys, false);
            if (ret != WALLY_OK)
                goto done;
        }
    }
done:
    wally_free(pubkeys);
    wally_free(indices);
    return ret;
}

/* Fetch the leaf_index'th leaf (DFS order) of a tr() descriptor's taptree */
static int tr_get_leaf(const struct wally_descriptor *descriptor,
                       uint32_t leaf_index, ms_node **leaf)
{
    *leaf = NULL;
    if (descriptor && tr_has_tree(descriptor)) {
        ms_node *taptree = tr_get_tree(descriptor);
        if (taptree)
            *leaf = find_taptree_leaf(taptree, leaf_index, NULL);
    }
    return *leaf ? WALLY_OK : WALLY_EINVAL;
}

int wally_descriptor_get_taproot_num_leaves(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out)
{
    ms_node *taptree;

    if (value_out)
        *value_out = 0;

    if (!descriptor || !value_out)
        return WALLY_EINVAL;

    if (descriptor->features & WALLY_MS_IS_TAPROOT) {
        /* Return the number of leaves, or zero for key-only tr() expressions */
        if ((taptree = tr_get_tree(descriptor)) != NULL)
            *value_out = count_taptree_leaves(taptree);
    }
    return WALLY_OK;
}

int wally_descriptor_get_taproot_leaf_script(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index, uint32_t multi_index,
    uint32_t child_num, uint32_t flags,
    unsigned char *bytes_out, size_t len, size_t *written)
{
    ms_ctx ctx;
    ms_node *leaf;
    int ret;

    if (written)
        *written = 0;
    if (!index_args_valid(descriptor, 0, multi_index, child_num) ||
        flags || BYTES_INVALID(bytes_out, len) || !written)
        return WALLY_EINVAL;
    if ((ret = tr_get_leaf(descriptor, leaf_index, &leaf)) != WALLY_OK ||
        (ret = ctx_clone(descriptor, 0, multi_index, child_num, &ctx)) != WALLY_OK)
        return ret;

    /* leaf->parent->kind == KIND_BRANCH => node_is_root() is true */
    ret = generate_script(&ctx, leaf, bytes_out, len, written);
    ctx_clear(&ctx);
    return ret;
}

int wally_descriptor_get_taproot_leaf_script_len(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index, uint32_t multi_index,
    uint32_t child_num, uint32_t flags,
    size_t *written)
{
    return wally_descriptor_get_taproot_leaf_script(descriptor, leaf_index,
                                                    multi_index, child_num,
                                                    flags, NULL, 0, written);
}

int wally_descriptor_get_taproot_leaf_hash(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index, uint32_t multi_index,
    uint32_t child_num, uint32_t flags,
    unsigned char *bytes_out, size_t len)
{
    ms_ctx ctx;
    ms_node *leaf;
    int ret;

    if (!index_args_valid(descriptor, 0, multi_index, child_num) ||
        flags || !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;
    if ((ret = tr_get_leaf(descriptor, leaf_index, &leaf)) != WALLY_OK ||
        (ret = ctx_clone(descriptor, 0, multi_index, child_num, &ctx)) != WALLY_OK)
        return ret;

    ret = leaf_tapleaf_hash(&ctx, leaf, bytes_out, len);
    ctx_clear(&ctx);
    return ret;
}

int wally_descriptor_get_taproot_control_block(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index, uint32_t multi_index,
    uint32_t child_num, uint32_t flags,
    unsigned char *bytes_out, size_t len, size_t *written)
{
    unsigned char p2tr[WALLY_SCRIPTPUBKEY_P2TR_LEN]; /* OP_1 [x-only internal key] */
    unsigned char merkle_root[SHA256_LEN];
    unsigned char tweaked[EC_PUBLIC_KEY_LEN];
    ms_ctx ctx;
    uint32_t path_len = 0;
    int ret;

    ret = wally_descriptor_get_taproot_control_block_len(descriptor,
            leaf_index, multi_index, child_num, flags, written);
    if (ret != WALLY_OK || BYTES_INVALID(bytes_out, len)) {
        if (written)
            *written = 0;
        return WALLY_EINVAL;
    }

    if (!bytes_out || len < *written)
        return WALLY_OK; /* Size query, or buffer too small to generate into */

    if ((ret = ctx_clone(descriptor, 0, multi_index, child_num, &ctx)) != WALLY_OK) {
        *written = 0;
        return ret;
    }

    /* Generate an untweaked p2tr script OP_1 [x-only internal key],
     * collecting the path and merkle root if a taptree is present. */
    size_t unused;
    ret = tr_impl(&ctx, p2tr, sizeof(p2tr), leaf_index,
                  bytes_out + 1 + EC_XONLY_PUBLIC_KEY_LEN, &path_len,
                  merkle_root, sizeof(merkle_root),
                  tweaked, sizeof(tweaked), &unused);

    if (ret == WALLY_OK) {
        /* Leaf version is ORed with the output key parity, per BIP-341 */
        bytes_out[0] = TAPSCRIPT_LEAF_VERSION(ms_ctx_is_elements(&ctx));
        bytes_out[0] |= (tweaked[0] & 1);
        /* Followed by the (untweaked) x-only internal key */
        memcpy(bytes_out + 1, p2tr + 2, sizeof(p2tr) - 2);
        /* Followed by the path already written by tr_impl() above */
    }
    ctx_clear(&ctx);
    if (ret != WALLY_OK)
        *written = 0;
    return ret;
}

int wally_descriptor_get_taproot_control_block_len(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index, uint32_t multi_index,
    uint32_t child_num, uint32_t flags,
    size_t *written)
{
    uint32_t leaf_depth;

    if (written)
        *written = 0;
    if (!index_args_valid(descriptor, 0, multi_index, child_num) ||
        flags || !written || !tr_has_tree(descriptor))
        return WALLY_EINVAL;

    if (!find_taptree_leaf(tr_get_tree(descriptor), leaf_index, &leaf_depth))
        return WALLY_EINVAL; /* leaf_index out of range */

    /* Control block size is determined by the depth of the leaf */
    *written = 1u + EC_XONLY_PUBLIC_KEY_LEN + (size_t)leaf_depth * SHA256_LEN;
    return WALLY_OK;
}

static int leaf_num_keys_impl(const struct wally_descriptor *descriptor,
                              uint32_t leaf_index, uint32_t key_index,
                              uint32_t *value_out, bool get_num_keys)
{
    ms_node *leaf, *key_node;
    int ret;

    if (value_out)
        *value_out = 0;
    else
        return WALLY_EINVAL;
    if ((ret = tr_get_leaf(descriptor, leaf_index, &leaf)) != WALLY_OK)
        return ret;

    if (get_num_keys) {
        *value_out = count_keys_in_subtree(leaf);
        return WALLY_OK;
    }
    if ((key_node = find_nth_key_in_subtree(leaf, key_index)) != NULL) {
        for (uint32_t i = 0; i < descriptor->keys.num_items; i++) {
            if ((ms_node *)descriptor->keys.items[i].value == key_node) {
                *value_out = i; /* Found: return descriptor-level key index */
                return WALLY_OK;
            }
        }
    }
    return WALLY_EINVAL; /* key not found in map (should not happen) */
}

int wally_descriptor_get_taproot_leaf_num_keys(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t *value_out)
{
    return leaf_num_keys_impl(descriptor, leaf_index, 0, value_out, true);
}

int wally_descriptor_get_taproot_leaf_key_index(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t key_index,
    uint32_t *value_out)
{
    return leaf_num_keys_impl(descriptor, leaf_index, key_index, value_out, false);
}

static int leaf_key_indices_impl(const struct wally_descriptor *descriptor,
                                 const ms_node *node,
                                 uint32_t *indices_out, size_t num_indices,
                                 size_t *written, size_t *hint)
{
    const ms_node *child;
    int ret;

    if (node->kind & KIND_KEY) {
        /* Keys are registered in parse order, so a leaf's keys are normally
         * contiguous: search forward from the last match, wrapping around,
         * to make collecting a leaf's keys linear rather than quadratic */
        const size_t num_keys = descriptor->keys.num_items;
        size_t i, n;
        for (n = 0; n < num_keys; ++n) {
            i = (*hint + n) % num_keys;
            if ((const ms_node *)descriptor->keys.items[i].value == node)
                break;
        }
        if (n == num_keys)
            return WALLY_EINVAL; /* Key not found in map (should not happen) */
        if (*written < num_indices)
            indices_out[*written] = (uint32_t)i;
        ++*written;
        *hint = i + 1;
        return WALLY_OK;
    }
    if (node->builtin)
        for (child = node->child; child; child = child->next) {
            ret = leaf_key_indices_impl(descriptor, child, indices_out,
                                        num_indices, written, hint);
            if (ret != WALLY_OK)
                return ret;
        }
    return WALLY_OK;
}

int descriptor_get_taproot_leaf_key_indices(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t *indices_out, size_t num_indices, size_t *written)
{
    ms_node *leaf;
    size_t hint = 0;
    int ret;

    if (written)
        *written = 0;
    if (!written || (!indices_out && num_indices))
        return WALLY_EINVAL;
    if ((ret = tr_get_leaf(descriptor, leaf_index, &leaf)) != WALLY_OK)
        return ret;
    return leaf_key_indices_impl(descriptor, leaf, indices_out, num_indices,
                                 written, &hint);
}

/* Internal: derive the x-only pubkey for a descriptor key (used by psbt.c).
 * FIXME: replace with a public get_bip32_key() returning a populated ext_key */
int descriptor_get_key_xonly_public_key(
    const struct wally_descriptor *descriptor,
    size_t index, uint32_t multi_index, uint32_t child_num,
    unsigned char *bytes_out, size_t len)
{
    const ms_node *key_node;
    ms_ctx ctx;
    unsigned char pubkey[EC_PUBLIC_KEY_LEN];
    size_t written = 0;
    int ret;

    if (!descriptor || !bytes_out || len != EC_XONLY_PUBLIC_KEY_LEN ||
        !index_args_valid(descriptor, 0, multi_index, child_num))
        return WALLY_EINVAL;
    if (!(key_node = descriptor_get_key(descriptor, index)))
        return WALLY_EINVAL;

    if ((ret = ctx_clone(descriptor, 0, multi_index, child_num, &ctx)) != WALLY_OK)
        return ret;

    /* Generate the pubkey for this key node */
    ret = generate_script(&ctx, (ms_node *)key_node, pubkey, sizeof(pubkey), &written);
    wally_free(ctx.path_buff);

    if (ret == WALLY_OK) {
        if (written == EC_XONLY_PUBLIC_KEY_LEN) {
            memcpy(bytes_out, pubkey, EC_XONLY_PUBLIC_KEY_LEN);
        } else if (written == EC_PUBLIC_KEY_LEN) {
            /* Compressed key: strip the parity byte */
            memcpy(bytes_out, pubkey + 1, EC_XONLY_PUBLIC_KEY_LEN);
        } else {
            ret = WALLY_EINVAL;
        }
    }
    return ret;
}

int descriptor_get_musig_participant_keypath(
    const struct wally_descriptor *descriptor,
    size_t index, size_t participant_index,
    uint32_t multi_index, uint32_t child_num,
    unsigned char *pub_key_out, size_t pub_key_len,
    unsigned char *fingerprint_out, size_t fingerprint_len,
    uint32_t **path_out, size_t *path_len_out)
{
    const ms_node *k = get_musig_participant(descriptor, index, participant_index);
    const uint32_t child_flags = BIP32_FLAG_STR_WILDCARD | BIP32_FLAG_STR_BARE |
                                 BIP32_FLAG_STR_MULTIPATH;
    const char *origin_str = NULL;
    size_t origin_str_len = 0, origin_len = 0, child_len = 0, written;
    uint32_t child_index = 0, path_index = 0;
    ms_ctx ctx;
    int ret;

    if (path_out)
        *path_out = NULL;
    if (path_len_out)
        *path_len_out = 0;
    if (!k || !pub_key_out || pub_key_len != EC_PUBLIC_KEY_LEN ||
        !fingerprint_out || fingerprint_len != BIP32_KEY_FINGERPRINT_LEN ||
        !path_out || !path_len_out ||
        !index_args_valid(descriptor, 0, multi_index, child_num))
        return WALLY_EINVAL;

    /* Derive the participant's public key, as for aggregation */
    if ((ret = ctx_clone(descriptor, 0, multi_index, child_num, &ctx)) != WALLY_OK)
        return ret;
    ret = generate_script(&ctx, (ms_node *)k, pub_key_out, pub_key_len, &written);
    ctx_clear(&ctx);
    if (ret == WALLY_OK && written != EC_PUBLIC_KEY_LEN)
        ret = WALLY_EINVAL; /* musig() participants are compressed keys */

    memset(fingerprint_out, 0, fingerprint_len);
    if (ret == WALLY_OK && k->flags & WALLY_MS_IS_PARENTED) {
        ret = key_node_origin_fingerprint(descriptor, k, fingerprint_out, fingerprint_len);
        origin_str = descriptor->src + (((uint64_t)k->number) >> 32u) + 10u;
        origin_str_len = key_node_origin_path_str_len(k);
    }

    /* Compute the path length, then fetch the origin and child paths */
    if (ret == WALLY_OK && origin_str_len)
        ret = bip32_path_from_str_n_len(origin_str, origin_str_len,
                                        0, 0, BIP32_FLAG_STR_BARE, &origin_len);
    if (ret == WALLY_OK && k->child_path_len) {
        if (k->flags & WALLY_MS_IS_RANGED)
            child_index = child_num;
        if (k->flags & WALLY_MS_IS_MULTIPATH)
            path_index = multi_index;
        ret = bip32_path_from_str_n_len(k->child_path, k->child_path_len,
                                        child_index, path_index, child_flags,
                                        &child_len);
    }
    if (ret != WALLY_OK || !(origin_len + child_len))
        return ret;
    if (!(*path_out = wally_malloc((origin_len + child_len) * sizeof(uint32_t))))
        return WALLY_ENOMEM;
    if (origin_len)
        ret = bip32_path_from_str_n(origin_str, origin_str_len, 0, 0,
                                    BIP32_FLAG_STR_BARE, *path_out,
                                    origin_len, &written);
    if (ret == WALLY_OK && child_len)
        ret = bip32_path_from_str_n(k->child_path, k->child_path_len,
                                    child_index, path_index, child_flags,
                                    *path_out + origin_len, child_len, &written);
    if (ret == WALLY_OK)
        *path_len_out = origin_len + child_len;
    else {
        wally_free(*path_out);
        *path_out = NULL;
    }
    return ret;
}

int wally_descriptor_get_taproot_merkle_root(
    const struct wally_descriptor *descriptor,
    uint32_t multi_index, uint32_t child_num, uint32_t flags,
    unsigned char *bytes_out, size_t len)
{
    ms_ctx ctx;
    int ret;

    if (!index_args_valid(descriptor, 0, multi_index, child_num) ||
        flags || !bytes_out || len != SHA256_LEN || !tr_has_tree(descriptor))
        return WALLY_EINVAL;

    ret = ctx_clone(descriptor, 0, multi_index, child_num, &ctx);
    if (ret == WALLY_OK) {
        ms_node *taptree = tr_get_tree(&ctx);
        uint32_t index = 0, path_len = 0;
        bool found = false;
        ret = compute_merkle_info(&ctx, taptree, 0xffffffff,
                                  &index, NULL, &path_len,
                                  bytes_out, len, &found);
    }
    ctx_clear(&ctx);
    return ret;
}
