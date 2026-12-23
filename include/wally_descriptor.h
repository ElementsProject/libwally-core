#ifndef LIBWALLY_CORE_DESCRIPTOR_H
#define LIBWALLY_CORE_DESCRIPTOR_H

#include "wally_core.h"

#ifdef __cplusplus
extern "C" {
#endif

struct ext_key;
struct wally_map;
/** An opaque type holding a parsed minscript/descriptor expression */
struct wally_descriptor;

/*** miniscript-flags Miniscript/Descriptor parsing flags */
#define WALLY_MINISCRIPT_TAPSCRIPT        0x01 /** Tapscript, use x-only pubkeys. Implies MINISCRIPT_ONLY */
#define WALLY_MINISCRIPT_ONLY             0x02 /** Only allow miniscript (not descriptor) expressions */
#define WALLY_MINISCRIPT_REQUIRE_CHECKSUM 0x04 /** Require a checksum to be present */
#define WALLY_MINISCRIPT_POLICY_TEMPLATE  0x08 /** Only allow policy templates with @n BIP32 keys */
#define WALLY_MINISCRIPT_UNIQUE_KEYPATHS  0x10 /** Deprecated, no longer used */
#define WALLY_MINISCRIPT_AS_ELEMENTS      0x20 /** Treat non-elements expressions as elements, e.g. tr() as eltr() */
#define WALLY_MINISCRIPT_ALLOW_NON_SANE   0x40 /** Allow scripts that fail miniscript sanity checks */
#define WALLY_MINISCRIPT_DEPTH_MASK       0xffff0000 /** Mask for limiting maximum depth */
#define WALLY_MINISCRIPT_DEPTH_SHIFT      16 /** Shift to convert maximum depth to flags */

/*** miniscript-features Miniscript/Descriptor feature flags */
#define WALLY_MS_IS_RANGED        0x0001 /** Allows key ranges via ``*`` */
#define WALLY_MS_IS_MULTIPATH     0x0002 /** Allows multiple paths via ``<a;b;c>`` */
#define WALLY_MS_IS_PRIVATE       0x0004 /** Contains at least one private key */
#define WALLY_MS_IS_UNCOMPRESSED  0x0008 /** Contains at least one uncompressed key */
#define WALLY_MS_IS_RAW           0x0010 /** Contains at least one raw key */
#define WALLY_MS_IS_DESCRIPTOR    0x0020 /** Contains only descriptor expressions (no miniscript) */
#define WALLY_MS_IS_X_ONLY        0x0040 /** Contains at least one x-only key */
#define WALLY_MS_IS_PARENTED      0x0080 /** Contains at least one key with a parent key origin */
#define WALLY_MS_IS_ELEMENTS      0x0100 /** Contains Elements expressions or was parsed as Elements */
#define WALLY_MS_IS_SLIP77        0x0200 /** A confidential ct() descriptor with SLIP-77 blinding */
#define WALLY_MS_IS_ELIP150       0x0400 /** A confidential ct() descriptor with ELIP-150 blinding */
#define WALLY_MS_IS_ELIP151       0x0800 /** A confidential ct() descriptor with ELIP-151 blinding */
#define WALLY_MS_IS_TAPROOT       0x1000 /** Contains a tr() or rawtr() taproot expression */
#define WALLY_MS_IS_TAPSCRIPT     0x2000 /** Contains a tr(key,{...}) tapscript tree, or is a tapscript miniscript expression */
#define WALLY_MS_IS_RAW_EXPR      0x4000 /** Contains a raw() or (with IS_TAPROOT) rawtr() descriptor */
#define WALLY_MS_IS_MUSIG         0x8000 /** A musig() key aggregate (BIP-390) */
#define WALLY_MS_ANY_BLINDING_KEY 0x0E00 /** SLIP-77, ELIP-150 or ELIP-151 blinding key present */

/*** ms-canonicalization-flags Miniscript/Descriptor canonicalization flags */
#define WALLY_MS_CANONICAL_NO_CHECKSUM 0x01 /** Do not include a checksum */

#define WALLY_MS_BLINDING_KEY_INDEX 0xffffffff /* Key index for confidential blinding key */

#define WALLY_DESCRIPTOR_TAPTREE_MAX_DEPTH 128 /* BIP-341: maximum taptree depth */

/**
 * Parse an output descriptor or miniscript expression.
 *
 * :param descriptor: Output descriptor or miniscript expression to parse.
 * :param vars_in: Map of variable names to values, or NULL.
 * :param network: Network the descriptor belongs to. Pass `WALLY_NETWORK_NONE`
 *|    for miniscript-only expressions, or to set the network later with
 *|    `wally_descriptor_set_network`. The network is not inferred from the
 *|    keys in the expression. Must be one of the :ref:`address-networks`. Taproot expressions for
 *|    Elements networks must use ``eltr()`` or `WALLY_MINISCRIPT_AS_ELEMENTS`.
 *|    Elements expressions cannot be used with Bitcoin networks.
 * :param flags: :ref:`miniscript-flags`. The maximum depth of the descriptor
 *|    can be limited by passing the depth in the upper 16 bits of the flags.
 * :param output: Destination for the resulting parsed descriptor.
 *|    The descriptor returned should be freed using `wally_descriptor_free`.
 *
 * Variable names can be used in the descriptor string and will be substituted
 * with the contents of ``vars_in`` during parsing. Key names for ``vars_in``
 * must be 16 characters or less in length and start with a letter.
 */
WALLY_CORE_API int wally_descriptor_parse(
    const char *descriptor,
    const struct wally_map *vars_in,
    uint32_t network,
    uint32_t flags,
    struct wally_descriptor **output);

/**
 * Free a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression to free.
 */
WALLY_CORE_API int wally_descriptor_free(
    struct wally_descriptor *descriptor);

/**
 * Canonicalize a descriptor.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param flags: :ref:`ms-canonicalization-flags` controlling canonicalization.
 * :param output: Destination for the resulting canonical descriptor.
 *|    The string returned should be freed using `wally_free_string`.
 *
 * .. note:: Other canonicalization (hardened derivation indicator
 * mapping, and private to public key mapping) is not yet implemented.
 */
WALLY_CORE_API int wally_descriptor_canonicalize(
    const struct wally_descriptor *descriptor,
    uint32_t flags,
    char **output);

/**
 * Create an output descriptor checksum.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param flags: For future use. Must be 0.
 * :param output: Destination for the resulting descriptor checksum.
 *|    The string returned should be freed using `wally_free_string`.
 */
WALLY_CORE_API int wally_descriptor_get_checksum(
    const struct wally_descriptor *descriptor,
    uint32_t flags,
    char **output);

/**
 * Get the network used in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param value_out: Destination for the resulting network, returned as one
 *|    of the :ref:`address-networks`.
 *
 * This is the network the descriptor was parsed with, or was later given with
 * `wally_descriptor_set_network`. It is not inferred from the descriptor's
 * keys: a descriptor parsed with `WALLY_NETWORK_NONE` returns
 * `WALLY_NETWORK_NONE`, and `wally_descriptor_set_network` must be called
 * before addresses can be generated from it.
 */
WALLY_CORE_API int wally_descriptor_get_network(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * set the network for a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param network: Network the descriptor should belong to. One of the :ref:`address-networks`.
 *
 * .. note:: The network can only be set if it is currently `WALLY_NETWORK_NONE`.
 *|    A non-Elements taproot descriptor cannot be set to an Elements network,
 *|    and an Elements descriptor cannot be set to a Bitcoin network.
 */
WALLY_CORE_API int wally_descriptor_set_network(
    struct wally_descriptor *descriptor,
    uint32_t network);

/**
 * Get the features used in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param value_out: Destination for the resulting :ref:`miniscript-features`.
 */
WALLY_CORE_API int wally_descriptor_get_features(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * Get the number of variants in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param value_out: Destination for the number of available variants.
 *
 * Expressions such as ``combo()`` can return more than one script/address for
 * a given key or key path. Each available type is represented as a variant
 * numbered from zero. The variant is passed to `wally_descriptor_to_script`
 * or `wally_descriptor_to_addresses` to generate a script/address
 * corresponding to that variant type.
 *
 * For ``combo()``, the variants are ``p2pk``, ``p2pkh``, ``p2wpkh``,
 * and ``p2sh-p2wpkh`` in order from 0-3. If the expression's key is
 * uncompressed, only the first two variants are available.
 */
WALLY_CORE_API int wally_descriptor_get_num_variants(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * Get the number of multi-path items in a descriptors path expression(s).
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param value_out: Destination for the number of ranges.
 *
 * Paths in descriptor key expressions can contain multiple paths in the
 * format ``<x;y;z>``, where each item corresponds to a new path with the
 * given path elements being one of ``x``, ``y``, or ``z`` respectively. The
 * index of the multi-path is passed to `wally_descriptor_to_script`
 * or `wally_descriptor_to_addresses` to generate a script/address
 * corresponding to the corresponding key path.
 */
WALLY_CORE_API int wally_descriptor_get_num_paths(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * Get the maximum depth of a descriptors parse tree.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param value_out: Destination for the descriptor depth.
 *
 * This function is intended for use by callers that need to limit the size
 * of descriptors they process (for example, to limit stack usage).
 */
WALLY_CORE_API int wally_descriptor_get_depth(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * Get the number of keys in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param value_out: Destination for the number of keys.
 *
 * .. note:: Repeated keys are counted once for each time they appear, and any
 *|    blinding key within the descriptor is not included in the count.
 */
WALLY_CORE_API int wally_descriptor_get_num_keys(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * Get the string representation of a key in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key to get, or `WALLY_MS_BLINDING_KEY_INDEX`
 *|    to fetch the descriptors blinding key representaton (if any).
 * :param output: Destination for the resulting string representation.
 *|    The string returned should be freed using `wally_free_string`.
 *
 * .. note:: Keys may be BIP32 xpub/xpriv, WIF or hex pubkeys, and may be
 *|    x-only. The caller can use `wally_descriptor_get_key_features` to
 *|    determine the type of a given key.
 *
 * .. note:: Raw private blinding keys are returned as hex, not WIF.
 *
 * .. note:: A musig() key aggregate occupies a key index but has no single
 *|    string representation; `WALLY_EINVAL` is returned for it. Detect it
 *|    with `WALLY_MS_IS_MUSIG` from `wally_descriptor_get_key_features`,
 *|    then use the `wally_descriptor_get_musig_participant_key` family.
 */
WALLY_CORE_API int wally_descriptor_get_key(
    const struct wally_descriptor *descriptor,
    size_t index,
    char **output);

/**
 * Get the features of a key in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key to get, or `WALLY_MS_BLINDING_KEY_INDEX`
 *|    to fetch the descriptors blinding key features (if any).
 * :param value_out: Destination for the resulting :ref:`miniscript-features`.
 */
WALLY_CORE_API int wally_descriptor_get_key_features(
    const struct wally_descriptor *descriptor,
    size_t index,
    uint32_t *value_out);

/**
 * Get the length of a keys child path string in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key whose child path to get.
 * :param written: Destination for the length of the keys child path string,
 *|    excluding the NUL terminator (zero if not present).
 */
WALLY_CORE_API int wally_descriptor_get_key_child_path_str_len(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t *written);

/**
 * Get the keys child path string in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key whose child path to get.
 * :param output: Destination for the resulting path string (empty if not present).
 *|    The string returned should be freed using `wally_free_string`.
 */
WALLY_CORE_API int wally_descriptor_get_key_child_path_str(
    const struct wally_descriptor *descriptor,
    size_t index,
    char **output);

/**
 * Get the keys parent BIP32 fingerprint in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key whose parent fingerprint to get.
 * :param bytes_out: Destination for the fingerprint.
 * FIXED_SIZED_OUTPUT(len, bytes_out, BIP32_KEY_FINGERPRINT_LEN)
 *
 * If the key does not contain key origin information then `WALLY_EINVAL` is returned.
 */
WALLY_CORE_API int wally_descriptor_get_key_origin_fingerprint(
    const struct wally_descriptor *descriptor,
    size_t index,
    unsigned char *bytes_out,
    size_t len);

/**
 * Get the length of a keys parent path string in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key whose parent path to get.
 * :param written: Destination for the length of the keys parent path string,
 *|    excluding the NUL terminator (zero if not present).
 */
WALLY_CORE_API int wally_descriptor_get_key_origin_path_str_len(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t *written);

/**
 * Get the keys parent path string in a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key whose parent path to get.
 * :param output: Destination for the resulting path string (empty if not present).
 *|    The string returned should be freed using `wally_free_string`.
 */
WALLY_CORE_API int wally_descriptor_get_key_origin_path_str(
    const struct wally_descriptor *descriptor,
    size_t index,
    char **output);


/**
 * Derive a BIP32 extended key from a parsed output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param index: The zero-based index of the key to get, or `WALLY_MS_BLINDING_KEY_INDEX`
 *|    to fetch the descriptors blinding key representaton (if any).
 * :param variant: The variant of descriptor to derive from. See `wally_descriptor_get_num_variants`.
 * :param multi_index: The multi-path item to derive from. See `wally_descriptor_get_num_paths`.
 * :param child_num: The BIP32 child number to derive, or 0 for static descriptors.
 * :param flags: Use `BIP32_FLAG_KEY_PUBLIC` to return public keys from private keys,
 *|    and `BIP32_FLAG_SKIP_HASH` to avoid populating the derived key fingerprint.
 * :param output: Destination for the resulting derived key.
 *
 * .. note:: The returned key may be bare (have only the public or private key populated).
 *|    x-only bare keys have a prefix byte of 0x00. The caller can use `wally_descriptor_get_key_features` to
 *|    determine the type of a given key before extracting data from it.
 *
 * .. note:: SLIP77 blinding keys are returned in the private key of the extended key.
 */
WALLY_CORE_API int wally_descriptor_derive_bip32_key(
    const struct wally_descriptor *descriptor,
    size_t index,
    uint32_t variant,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    struct ext_key *output);

/**
 * Derive a BIP32 extended key from a parsed output descriptor or miniscript expression.
 *
 * See `wally_descriptor_derive_bip32_key`.
 */
WALLY_CORE_API int wally_descriptor_derive_bip32_key_alloc(
    const struct wally_descriptor *descriptor,
    size_t index,
    uint32_t variant,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    struct ext_key **output);

/**
 * Get the number of participants in a musig() key aggregate.
 *
 * :param descriptor: The descriptor to get the participant count from.
 * :param index: The index of the key in the descriptor.
 * :param written: Destination for the number of participants.
 *
 * .. note:: Returns WALLY_EINVAL if the key at ``index`` is not a musig() aggregate.
 */
WALLY_CORE_API int wally_descriptor_get_musig_num_participants(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t *written);

/**
 * Get a participant key from a musig() key aggregate.
 *
 * :param descriptor: The descriptor to get the participant key from.
 * :param index: The index of the musig() key in the descriptor.
 * :param participant_index: The index of the participant within musig().
 * :param output: Destination for the allocated participant key string.
 *|    The string returned should be freed using `wally_free_string`.
 *
 * .. note:: Returns WALLY_EINVAL if the key at ``index`` is not a musig() aggregate
 *|    or if ``participant_index`` is out of range.
 */
WALLY_CORE_API int wally_descriptor_get_musig_participant_key(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t participant_index,
    char **output);

/**
 * Get the features flags for a participant key in a musig() key aggregate.
 *
 * :param descriptor: The descriptor to get the participant key features from.
 * :param index: The index of the musig() key in the descriptor.
 * :param participant_index: The index of the participant within musig().
 * :param value_out: Destination for the resulting :ref:`miniscript-features`.
 *
 * .. note:: Returns WALLY_EINVAL if the key at ``index`` is not a musig() aggregate
 *|    or if ``participant_index`` is out of range.
 */
WALLY_CORE_API int wally_descriptor_get_musig_participant_key_features(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t participant_index,
    uint32_t *value_out);

/**
 * Get the key origin fingerprint for a participant key in a musig() key aggregate.
 *
 * :param descriptor: The descriptor to get the fingerprint from.
 * :param index: The index of the musig() key in the descriptor.
 * :param participant_index: The index of the participant within musig().
 * :param bytes_out: Destination for the 4-byte fingerprint.
 * FIXED_SIZED_OUTPUT(len, bytes_out, BIP32_KEY_FINGERPRINT_LEN)
 *
 * .. note:: Returns WALLY_EINVAL if the participant key has no key origin.
 */
WALLY_CORE_API int wally_descriptor_get_musig_participant_key_origin_fingerprint(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t participant_index,
    unsigned char *bytes_out,
    size_t len);

/**
 * Get the length of the key origin path string for a participant key in a musig() key aggregate.
 *
 * :param descriptor: The descriptor to get the origin path length from.
 * :param index: The index of the musig() key in the descriptor.
 * :param participant_index: The index of the participant within musig().
 * :param written: Destination for the length of the origin path string,
 *|    excluding the NUL terminator (zero if not present).
 */
WALLY_CORE_API int wally_descriptor_get_musig_participant_key_origin_path_str_len(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t participant_index,
    size_t *written);

/**
 * Get the key origin path string for a participant key in a musig() key aggregate.
 *
 * :param descriptor: The descriptor to get the origin path from.
 * :param index: The index of the musig() key in the descriptor.
 * :param participant_index: The index of the participant within musig().
 * :param output: Destination for the allocated origin path string (empty if not present).
 *|    The string returned should be freed using `wally_free_string`.
 */
WALLY_CORE_API int wally_descriptor_get_musig_participant_key_origin_path_str(
    const struct wally_descriptor *descriptor,
    size_t index,
    size_t participant_index,
    char **output);

/**
 * Get the maximum length of a script corresponding to an output descriptor.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param depth: Depth of the expression tree to generate from. Pass 0 to generate from the root.
 * :param index: The zero-based index of the child at depth ``depth`` to generate from.
 * :param variant: The variant of descriptor to generate. See `wally_descriptor_get_num_variants`.
 * :param multi_index: The multi-path item to generate. See `wally_descriptor_get_num_paths`.
 * :param child_num: The BIP32 child number to derive, or 0 for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param written: Destination for the resulting maximum script length.
 *
 * .. note:: This function overestimates the script size required, but is
 *|    cheap to compute (does not require script generation).
 */
WALLY_CORE_API int wally_descriptor_to_script_get_maximum_length(
    const struct wally_descriptor *descriptor,
    uint32_t depth,
    uint32_t index,
    uint32_t variant,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    size_t *written);

/**
 * Create a script corresponding to an output descriptor or miniscript expression.
 *
 * :param descriptor: Parsed output descriptor or miniscript expression.
 * :param depth: Depth of the expression tree to generate from. Pass 0 to generate from the root.
 * :param index: The zero-based index of the child at depth ``depth`` to generate from.
 * :param variant: The variant of descriptor to generate. See `wally_descriptor_get_num_variants`.
 * :param multi_index: The multi-path item to generate. See `wally_descriptor_get_num_paths`.
 * :param child_num: The BIP32 child number to derive, or 0 for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param bytes_out: Destination for the resulting scriptPubKey or script.
 * :param len: The length of ``bytes_out`` in bytes.
 * :param written: Destination for the number of bytes written to ``bytes_out``.
 *
 * .. note:: For miniscript expressions, the script generated is untyped
 *|    bitcoin script. For descriptors, a scriptPubKey is generated.
 *
 * .. note:: ``depth`` and ``index`` can be used to generate sub-scripts from
 *|    the expression tree. These are expected to be useful once introspection
 *|    of the expression is improved, e.g. to allow generating the nested
 *|    script inside sh() or wsh() expressions.
 */
WALLY_CORE_API int wally_descriptor_to_script(
    const struct wally_descriptor *descriptor,
    uint32_t depth,
    uint32_t index,
    uint32_t variant,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    unsigned char *bytes_out,
    size_t len,
    size_t *written);

/**
 * Create an address corresponding to an output descriptor.
 *
 * Returns WALLY_EINVAL if the descriptor script has no address
 * representation, e.g. p2pk or bare multisig.
 *
 * :param descriptor: Parsed output descriptor.
 * :param variant: The variant of descriptor to generate. See `wally_descriptor_get_num_variants`.
 * :param multi_index: The multi-path item to generate. See `wally_descriptor_get_num_paths`.
 * :param child_num: The BIP32 child number to derive, or zero for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param output: Destination for the resulting address.
 *|    The string returned should be freed using `wally_free_string`.
 */
WALLY_CORE_API int wally_descriptor_to_address(
    const struct wally_descriptor *descriptor,
    uint32_t variant,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    char **output);

/**
 * Create addresses that correspond to the derived range of an output descriptor.
 *
 * Returns WALLY_EINVAL if the descriptor script has no address
 * representation, e.g. p2pk or bare multisig.
 *
 * :param descriptor: Parsed output descriptor.
 * :param variant: The variant of descriptor to generate. See `wally_descriptor_get_num_variants`.
 * :param multi_index: The multi-path item to generate. See `wally_descriptor_get_num_paths`.
 * :param child_num: The BIP32 child number to derive, or zero for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param output: Destination for the resulting addresses.
 * :param num_outputs: The non-zero number of items in ``output``. Addresses will
 *|    be generated into this array starting from child_num, incrementing by 1.
 *|    The addresses returned should be freed using `wally_free_string`.
 */
WALLY_CORE_API int wally_descriptor_to_addresses(
    const struct wally_descriptor *descriptor,
    uint32_t variant,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    char **output,
    size_t num_outputs);

/**
 * Get the number of taptree leaves in a taproot output descriptor.
 *
 * Returns WALLY_EINVAL if the descriptor is not taproot.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param value_out: Destination for the number of taptree leaves.
 */
WALLY_CORE_API int wally_descriptor_get_taproot_num_leaves(
    const struct wally_descriptor *descriptor,
    uint32_t *value_out);

/**
 * Get the script for a specific taptree leaf in a taproot output descriptor.
 *
 * Returns WALLY_EINVAL if the descriptor is not taproot or `leaf_index`
 * is out of bounds.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param leaf_index: Zero-based leaf index (depth-first, left-to-right order).
 * :param multi_index: See `wally_descriptor_get_num_paths`.
 * :param child_num: BIP32 child number, or 0 for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param bytes_out: Destination for the compiled tapscript.
 * :param len: Length of ``bytes_out`` in bytes.
 * :param written: Destination for the number of bytes written to ``bytes_out``.
 */
WALLY_CORE_API int wally_descriptor_get_taproot_leaf_script(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    unsigned char *bytes_out,
    size_t len,
    size_t *written);

/**
 * Get the script length for a specific taptree leaf in a taproot output descriptor.
 *
 * See `wally_descriptor_get_taproot_leaf_script`.
 */
WALLY_CORE_API int wally_descriptor_get_taproot_leaf_script_len(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    size_t *written);

/**
 * Get the tapleaf hash for a specific taptree leaf in a taproot output descriptor.
 *
 * Returns WALLY_EINVAL if the descriptor is not taproot or `leaf_index`
 * is out of bounds.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param leaf_index: Zero-based leaf index (depth-first, left-to-right order).
 * :param multi_index: See `wally_descriptor_get_num_paths`.
 * :param child_num: BIP32 child number, or 0 for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param bytes_out: Destination for the 32-byte tapleaf hash.
 * FIXED_SIZED_OUTPUT(len, bytes_out, SHA256_LEN)
 */
WALLY_CORE_API int wally_descriptor_get_taproot_leaf_hash(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    unsigned char *bytes_out,
    size_t len);

/**
 * Get the BIP-341 control block for spending via a specific taptree leaf.
 *
 * Returns WALLY_EINVAL if the descriptor is not taproot or `leaf_index`
 * is out of bounds.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param leaf_index: Zero-based leaf index (depth-first, left-to-right order).
 * :param multi_index: See `wally_descriptor_get_num_paths`.
 * :param child_num: BIP32 child number, or 0 for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param bytes_out: Destination for the control block bytes.
 * :param len: Length of ``bytes_out`` in bytes.
 * :param written: Destination for the number of bytes written to ``bytes_out``.
 */
WALLY_CORE_API int wally_descriptor_get_taproot_control_block(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    unsigned char *bytes_out,
    size_t len,
    size_t *written);

/**
 * Get the BIP-341 control block for spending via a specific taptree leaf.
 *
 * See `wally_descriptor_get_taproot_control_block`.
 */
WALLY_CORE_API int wally_descriptor_get_taproot_control_block_len(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    size_t *written);

/**
 * Get the number of keys in a specific taptree leaf's miniscript.
 *
 * Returns WALLY_EINVAL if the descriptor is not taproot or `leaf_index`
 * is out of bounds.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param leaf_index: Zero-based leaf index (depth-first, left-to-right order).
 * :param value_out: Destination for the key count.
 */
WALLY_CORE_API int wally_descriptor_get_taproot_leaf_num_keys(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t *value_out);

/**
 * Get the descriptor-level key index for a key within a specific taptree leaf.
 *
 * Returns WALLY_EINVAL if the descriptor is not taproot or `leaf_index`
 * is out of bounds.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param leaf_index: Zero-based leaf index (depth-first, left-to-right order).
 * :param key_index: Zero-based index of the key within the leaf's miniscript.
 * :param value_out: Destination for the descriptor-level key index
 *|    (suitable for use with `wally_descriptor_get_key`).
 */
WALLY_CORE_API int wally_descriptor_get_taproot_leaf_key_index(
    const struct wally_descriptor *descriptor,
    uint32_t leaf_index,
    uint32_t key_index,
    uint32_t *value_out);

/**
 * Get the merkle root of the taptree in a tr() descriptor.
 *
 * Returns WALLY_EINVAL if the descriptor does not contain a taptree.
 *
 * :param descriptor: Parsed tr() output descriptor.
 * :param multi_index: See `wally_descriptor_get_num_paths`.
 * :param child_num: BIP32 child number, or 0 for static descriptors.
 * :param flags: For future use. Must be 0.
 * :param bytes_out: Destination for the 32-byte merkle root.
 * FIXED_SIZED_OUTPUT(len, bytes_out, SHA256_LEN)
 */
WALLY_CORE_API int wally_descriptor_get_taproot_merkle_root(
    const struct wally_descriptor *descriptor,
    uint32_t multi_index,
    uint32_t child_num,
    uint32_t flags,
    unsigned char *bytes_out,
    size_t len);

#ifdef __cplusplus
}
#endif

#endif /* LIBWALLY_CORE_DESCRIPTOR_H */
