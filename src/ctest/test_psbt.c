#include "config.h"

#include <wally_address.h>
#include <wally_crypto.h>
#include <wally_elements.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_script.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include "psbts.h"

/* Ignore test logging compiler warnings */
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wformat-nonliteral"
#elif defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif

static void fail(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));

static void fail(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
    va_end(args);
    abort();
}

static struct wally_psbt *checked_clone(const struct wally_psbt *src)
{
    struct wally_psbt *psbt;
    if (wally_psbt_clone_alloc(src, 0, &psbt) != WALLY_OK)
        fail("clone failed");
    return psbt;
}

static void change_version(struct wally_psbt* psbt, uint32_t version)
{
    int ret = wally_psbt_set_version(psbt, 0, version);
    if (ret != WALLY_OK)
        fail("set_version failed");
}

/* Serialize and parse back, optionally match base64 and return it */
static void round_trip(const struct wally_psbt *psbt, const char *b64,
                       struct wally_psbt **check)
{
    struct wally_psbt *parsed;
    char *base64;

    if (wally_psbt_to_base64(psbt, 0, &base64))
        fail("to_base64 failed");
    if (b64 && strcmp(base64, b64))
        fail("serialized psbt does not match");
    if (wally_psbt_from_base64(base64, 0, &parsed))
        fail("from_base64 failed");
    wally_free_string(base64);
    if (check)
        *check = parsed;
    else
        wally_psbt_free(parsed);
}

static void test_clone_and_combine(const struct wally_psbt *psbt, const char *base64_in,
                                   bool is_pset, bool roundtrip)
{
    struct wally_psbt *psbt_clone;

    if (wally_psbt_from_base64(base64_in, 0, &psbt_clone) != WALLY_OK)
        fail("Failed to parse clone");

    if (!is_pset) {
        /* FIXME: combine for elements */
        /* Combining with a copy of ourselves should be a no-op */
        if (wally_psbt_combine(psbt_clone, psbt) != WALLY_OK)
            fail("combine failed");
        round_trip(psbt_clone, roundtrip ? base64_in : NULL, NULL);
    }

    wally_psbt_free(psbt_clone);

    /* Cloning should return an identical copy */
    psbt_clone = checked_clone(psbt);
    round_trip(psbt_clone, roundtrip ? base64_in : NULL, NULL);
    wally_psbt_free(psbt_clone);
}

/* Round-trip a psbt through the other versions it supports */
static void test_change_version(const struct wally_psbt *psbt, const char *base64_in,
                                bool roundtrip)
{
    struct wally_psbt *psbt_clone = checked_clone(psbt);

    if (psbt->version == WALLY_PSBT_VERSION_0) {
        /* V0 -> V2 -> V0 */
        /* We have to save and restore the tx version as v1 txs
         * are upgraded to v2 when the PSBT is upgraded */
        uint32_t tx_version = psbt_clone->tx->version;
        bool is_valid_for_v2 = true;
        for (size_t j = 0; j < psbt->num_inputs; ++j) {
            const struct wally_tx_input *txin = &psbt->tx->inputs[j];
            uint32_t index;
            size_t found;
            if (wally_psbt_get_input_output_index(psbt, j, &index) != WALLY_OK ||
                index != txin->index)
                fail("Wrong prevout index for input %zu of %s", j, base64_in);
            if (wally_psbt_find_input_spending_utxo(psbt, txin->txhash, WALLY_TXHASH_LEN,
                                                    index, &found) != WALLY_OK || !found)
                fail("Failed to find input %zu of %s", j, base64_in);
            is_valid_for_v2 &= index <= WALLY_TX_INDEX_MASK;
        }
        if (is_valid_for_v2) {
            change_version(psbt_clone, WALLY_PSBT_VERSION_2);
            change_version(psbt_clone, WALLY_PSBT_VERSION_0);
            psbt_clone->tx->version = tx_version;
        } else if (wally_psbt_set_version(psbt_clone, 0, WALLY_PSBT_VERSION_2) != WALLY_EINVAL)
            fail("Upgraded a v0 psbt with an out-of-range prevout index");
    } else if (psbt->version == WALLY_PSBT_VERSION_2) {
        /* V2 -> V0 -> V2 */
        bool has_per_input_lock = false;
        for (size_t j = 0; !has_per_input_lock && j < psbt->num_inputs; ++j) {
            has_per_input_lock |= psbt->inputs[j].required_locktime != 0;
            has_per_input_lock |= psbt->inputs[j].required_lockheight != 0;
        }
        if (has_per_input_lock) {
            /* Round-tripping loses per-input timelock information, so
             * skip round-tripping in this case */
        } else {
            struct wally_psbt *parsed;
            change_version(psbt_clone, WALLY_PSBT_VERSION_0);
            /* The downgraded PSBT must be combinable with a parsed copy */
            round_trip(psbt_clone, NULL, &parsed);
            if (wally_psbt_combine(psbt_clone, parsed) != WALLY_OK ||
                wally_psbt_combine(parsed, psbt_clone) != WALLY_OK)
                fail("Failed to combine a downgraded psbt");
            wally_psbt_free(parsed);
            change_version(psbt_clone, WALLY_PSBT_VERSION_2);
            if (psbt->has_fallback_locktime && psbt->fallback_locktime == 0) {
                /* Its possible to redundantly set the fallback locktime
                 * to its default value of zero. In this case the
                 * roundtripped psbt will not have a fallback locktime,
                 * so set it here to allow the check below to pass */
                psbt_clone->has_fallback_locktime = true;
            }
            /* Tx modifiable flags are not round-tripped, since v0 has
             * no concept of non-modifiability */
            psbt_clone->tx_modifiable_flags = psbt->tx_modifiable_flags;
        }
    } else {
        fail("Unknown psbt version %d in %s", psbt->version, base64_in);
    }

    /* Still should match */
    round_trip(psbt_clone, roundtrip ? base64_in : NULL, NULL);
    wally_psbt_free(psbt_clone);
}

/* A v0 PSBT spending a p2wpkh input that SIGNER_WIF can sign */
static const char *SIGNER_PSBT =
    "cHNidP8BAHECAAAAAQ1uGqyWuXswoO+9JP28P/bNV3rmmdNMmCHmpQZOgnLlAAAAAAD9////"
    "AmDqAAAAAAAAFgAUERERERERERERERERERERERERERFYmAAAAAAAABYAFD40mF3Kb93J+zaZ"
    "QOTH2OKHP1KcAAAAAAABAR+ghgEAAAAAABYAFMDOvNbD08qMddxexi6+VTMO+RDiIgYDMNVP"
    "0N1CCm5fjTYk9fNILK41D3nV8HU79b7vnC2RrzwYc8XaClQAAIAAAACAAAAAgAAAAAAAAAAA"
    "AAAA";
#define SIGNER_WIF "cPvoq8Ke6vqL63LD5ibmb2cB7L2ekWVCTHHRC35p6FNfwR9nfRAm"

static struct wally_psbt *signer_psbt(uint32_t version, uint32_t sighash)
{
    struct wally_psbt *psbt;
    if (wally_psbt_from_base64(SIGNER_PSBT, 0, &psbt) != WALLY_OK)
        fail("Failed to parse signer psbt");
    if (version != WALLY_PSBT_VERSION_0)
        change_version(psbt, version);
    if (sighash && wally_psbt_input_set_sighash(&psbt->inputs[0], sighash) != WALLY_OK)
        fail("Failed to set sighash 0x%x", sighash);
    return psbt;
}

static void check_input_prevout_setters(const struct wally_psbt *psbt_in)
{
    unsigned char txid[WALLY_TXHASH_LEN], other[WALLY_TXHASH_LEN], zero[WALLY_TXHASH_LEN];
    struct wally_psbt *psbt = NULL;
    struct wally_psbt_input *in;
    struct wally_tx_input *txin;
    struct wally_tx *utxo, *tx;
    size_t num_inputs;

    /* Test on a clone so the caller's PSBT is left untouched */
    psbt = checked_clone(psbt_in);
    if (psbt->version != WALLY_PSBT_VERSION_2 || !psbt->num_inputs || !psbt->inputs[0].utxo)
        fail("Invalid psbt passed to the prevout setter test");
    in = &psbt->inputs[0];

    memset(other, 0x11, sizeof(other));
    memset(zero, 0, sizeof(zero));
    memcpy(txid, in->txhash, sizeof(txid));

    /* Test the input level setters: these cannot validate as much as the
     * psbt level setters can in many cases.
     */

    /* With a utxo set, the txid and index must match it */
    if (wally_psbt_input_set_previous_txid(in, other, sizeof(other)) != WALLY_EINVAL ||
        memcmp(in->txhash, txid, sizeof(txid)))
        fail("Set a previous txid that does not match the utxo");
    if (wally_psbt_input_set_output_index(in, in->utxo->num_outputs) != WALLY_EINVAL ||
        wally_psbt_input_set_output_index(in, in->index | 0x80000000) != WALLY_EINVAL)
        fail("Set an output index the utxo does not have");

    /* With a txid set, the utxo must match it and have the output */
    if (wally_tx_clone_alloc(in->utxo, 0, &utxo) != WALLY_OK ||
        wally_psbt_input_set_utxo(in, NULL) != WALLY_OK ||
        wally_psbt_input_set_previous_txid(in, other, sizeof(other)) != WALLY_OK)
        fail("Failed to change the previous txid of an input with no utxo");
    if (wally_psbt_input_set_utxo(in, utxo) != WALLY_EINVAL || in->utxo)
        fail("Set a utxo that does not match the previous txid");
    if (wally_psbt_input_set_previous_txid(in, txid, sizeof(txid)) != WALLY_OK ||
        wally_psbt_input_set_output_index(in, utxo->num_outputs) != WALLY_OK ||
        wally_psbt_input_set_utxo(in, utxo) != WALLY_EINVAL || in->utxo)
        fail("Set a utxo without the output the input spends");

    /* Output index is validated independently of previous txid */
    if (wally_psbt_input_set_previous_txid(in, NULL, 0) != WALLY_OK)
        fail("Failed to clear the previous txid");
    if (wally_psbt_input_set_utxo(in, utxo) != WALLY_EINVAL || in->utxo)
        fail("Set a utxo without the output the input spends (unset txid)");

    /* With a valid index and no previous txid, the utxo is accepted */
    if (wally_psbt_input_set_output_index(in, 0) != WALLY_OK)
        fail("Failed to set a valid output index");
    if (wally_psbt_input_set_utxo(in, utxo) != WALLY_OK)
        fail("Failed to set a utxo on an input with no previous txid");
    if (wally_psbt_input_set_utxo(in, NULL) != WALLY_OK)
        fail("Failed to un-set the utxo");

    /* PSBT-level setter fills in an empty previous txid from the utxo */
    if (wally_psbt_input_set_output_index(in, utxo->num_outputs) != WALLY_OK ||
        wally_psbt_set_input_utxo(psbt, 0, utxo) != WALLY_EINVAL ||
        in->utxo || memcmp(in->txhash, zero, sizeof(zero)))
        fail("A rejected utxo changed the input");
    if (wally_psbt_input_set_output_index(in, 0) != WALLY_OK ||
        wally_psbt_set_input_utxo(psbt, 0, utxo) != WALLY_OK ||
        !in->utxo || memcmp(in->txhash, txid, sizeof(txid)))
        fail("Failed to fill the previous txid from the utxo");

    /* Inputs can't be created from a tx input with an impossible index */
    num_inputs = psbt->num_inputs;
    if (wally_psbt_set_tx_modifiable_flags(psbt, WALLY_PSBT_TXMOD_INPUTS) != WALLY_OK ||
        wally_tx_input_init_alloc(txid, sizeof(txid), WALLY_TX_INDEX_MASK + 1u,
                                  0xffffffff, NULL, 0, NULL, &txin) != WALLY_OK ||
        wally_tx_init_alloc(2, 0, 1, 0, &tx) != WALLY_OK ||
        wally_tx_add_input(tx, txin) != WALLY_OK)
        fail("Failed to create a tx input");
    if (wally_psbt_add_tx_input_at(psbt, 0, 0, txin) != WALLY_EINVAL ||
        psbt->num_inputs != num_inputs)
        fail("Added a v2 input with an impossible output index");
    wally_psbt_free(psbt);
    if (wally_psbt_from_tx(tx, WALLY_PSBT_VERSION_2, 0, &psbt) != WALLY_EINVAL || psbt)
        fail("Created a v2 psbt with an impossible output index");
    /* v0 holds the tx as-is, and can't then be upgraded */
    if (wally_psbt_from_tx(tx, WALLY_PSBT_VERSION_0, 0, &psbt) != WALLY_OK ||
        wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_EINVAL)
        fail("Unexpected result for a v0 psbt with an impossible output index");
    wally_psbt_free(psbt);

    wally_tx_input_free(txin);
    wally_tx_free(tx);
    wally_tx_free(utxo);
}

/* Signing a v2 PSBT must update its modifiable flags (BIP-370), including
 * when the signatures are combined into another copy of the PSBT */
static void check_signer_modifiable_flags(void)
{
    static const struct {
        uint32_t sighash;
        uint32_t flags;
    } cases[] = {
        { WALLY_SIGHASH_ALL, 0 },
        { WALLY_SIGHASH_ALL | WALLY_SIGHASH_ANYONECANPAY, WALLY_PSBT_TXMOD_INPUTS },
        { WALLY_SIGHASH_NONE, WALLY_PSBT_TXMOD_OUTPUTS },
        { WALLY_SIGHASH_SINGLE, WALLY_PSBT_TXMOD_SINGLE },
        { WALLY_SIGHASH_SINGLE | WALLY_SIGHASH_ANYONECANPAY,
          WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_SINGLE },
    };
    const uint32_t modifiable = WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_OUTPUTS;
    unsigned char priv_key[EC_PRIVATE_KEY_LEN], other_key[EC_PRIVATE_KEY_LEN];
    struct wally_psbt *psbt;
    char *sigs_base64;
    size_t i;

    if (wally_wif_to_bytes(SIGNER_WIF, WALLY_ADDRESS_VERSION_WIF_TESTNET, 0,
                           priv_key, sizeof(priv_key)) != WALLY_OK)
        fail("Failed to decode signer WIF");
    memset(other_key, 0x11, sizeof(other_key)); /* Not a key in the PSBT */

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct wally_psbt *sigs_only = NULL, *combined = NULL, *clone = NULL;
        psbt = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].sighash);
        if (psbt->tx_modifiable_flags != modifiable)
            fail("Unexpected initial modifiable flags");
        if (wally_psbt_sign(psbt, priv_key, sizeof(priv_key), 0) != WALLY_OK ||
            psbt->inputs[0].signatures.num_items != 1)
            fail("Failed to sign with sighash 0x%x", cases[i].sighash);
        if (psbt->tx_modifiable_flags != cases[i].flags)
            fail("sighash 0x%x: modifiable flags 0x%x, expected 0x%x", cases[i].sighash,
                 psbt->tx_modifiable_flags, cases[i].flags);

        /* Combining just the signatures into the unsigned PSBT gives the same flags */
        combined = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].sighash);
        if (wally_psbt_to_base64(psbt, WALLY_PSBT_SERIALIZE_SIGS_ONLY, &sigs_base64) != WALLY_OK ||
            wally_psbt_from_base64(sigs_base64, WALLY_PSBT_PARSE_FLAG_LOOSE, &sigs_only) != WALLY_OK ||
            wally_psbt_combine_ex(combined, WALLY_PSBT_COMBINE_SIGS, sigs_only) != WALLY_OK)
            fail("Failed to combine signatures for sighash 0x%x", cases[i].sighash);
        if (combined->tx_modifiable_flags != cases[i].flags)
            fail("sighash 0x%x: combined modifiable flags 0x%x, expected 0x%x", cases[i].sighash,
                 combined->tx_modifiable_flags, cases[i].flags);
        wally_free_string(sigs_base64);
        wally_psbt_free(sigs_only);
        wally_psbt_free(combined);

        /* Combining with the unsigned PSBT, in either order, gives the same
         * flags, as does cloning */
        combined = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].sighash);
        if (wally_psbt_combine(combined, psbt) != WALLY_OK ||
            combined->tx_modifiable_flags != cases[i].flags)
            fail("sighash 0x%x: combining the signed PSBT gave flags 0x%x",
                 cases[i].sighash, combined->tx_modifiable_flags);
        wally_psbt_free(combined);
        clone = checked_clone(psbt);
        if (clone->tx_modifiable_flags != cases[i].flags)
            fail("sighash 0x%x: cloning gave flags 0x%x",
                 cases[i].sighash, clone->tx_modifiable_flags);
        combined = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].sighash);
        if (wally_psbt_combine(clone, combined) != WALLY_OK ||
            clone->tx_modifiable_flags != cases[i].flags)
            fail("sighash 0x%x: combining the unsigned PSBT gave flags 0x%x",
                 cases[i].sighash, clone->tx_modifiable_flags);
        wally_psbt_free(combined);
        wally_psbt_free(clone);
        wally_psbt_free(psbt);
    }

    /* Adding no signature leaves the flags unchanged */
    psbt = signer_psbt(WALLY_PSBT_VERSION_2, 0);
    if (wally_psbt_sign(psbt, other_key, sizeof(other_key), 0) != WALLY_OK ||
        psbt->inputs[0].signatures.num_items || psbt->tx_modifiable_flags != modifiable)
        fail("Signing with an unrelated key changed the PSBT");
    wally_psbt_free(psbt);

    /* v0 PSBTs have no modifiable flags */
    psbt = signer_psbt(WALLY_PSBT_VERSION_0, WALLY_SIGHASH_ALL);
    if (wally_psbt_sign(psbt, priv_key, sizeof(priv_key), 0) != WALLY_OK ||
        psbt->inputs[0].signatures.num_items != 1 || psbt->tx_modifiable_flags)
        fail("Signing a v0 PSBT set modifiable flags");
    wally_psbt_free(psbt);
    wally_bzero(priv_key, sizeof(priv_key));
}

static void check_combine_sighash(void)
{
    /* Test that combining ensures signatures match an inputs sighash */
    static const struct {
        uint32_t sighash, signed_sighash; /* Unsigned and signed PSBT sighashes */
        int expected, expected_into_signed;
    } cases[] = {
        { 0, 0, WALLY_OK, WALLY_OK }, /* 0 signs with WALLY_SIGHASH_ALL */
        { 0, WALLY_SIGHASH_NONE, WALLY_OK, WALLY_OK },
        { WALLY_SIGHASH_ALL, 0, WALLY_OK, WALLY_OK },
        /* The destination's sighash is kept if it has one */
        { WALLY_SIGHASH_ALL, WALLY_SIGHASH_NONE, WALLY_EINVAL, WALLY_OK },
        { WALLY_SIGHASH_NONE, 0, WALLY_EINVAL, WALLY_EINVAL },
    };
    unsigned char priv_key[EC_PRIVATE_KEY_LEN];

    if (wally_wif_to_bytes(SIGNER_WIF, WALLY_ADDRESS_VERSION_WIF_TESTNET, 0,
                           priv_key, sizeof(priv_key)) != WALLY_OK)
        fail("Failed to decode signer WIF");

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct wally_psbt *psbt = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].signed_sighash);
        struct wally_psbt *dst, *sigs_only;
        char *base64;

        if (wally_psbt_sign(psbt, priv_key, sizeof(priv_key), 0) != WALLY_OK ||
            wally_psbt_to_base64(psbt, WALLY_PSBT_SERIALIZE_SIGS_ONLY, &base64) != WALLY_OK ||
            wally_psbt_from_base64(base64, WALLY_PSBT_PARSE_FLAG_LOOSE, &sigs_only) != WALLY_OK)
            fail("Failed to get signatures for sighash case %zu", i);
        wally_free_string(base64);

        dst = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].sighash);
        if (wally_psbt_combine(dst, psbt) != cases[i].expected)
            fail("Combining a signed PSBT: wrong result for sighash case %zu", i);
        wally_psbt_free(dst);

        dst = signer_psbt(WALLY_PSBT_VERSION_2, cases[i].sighash);
        if (wally_psbt_combine(psbt, dst) != cases[i].expected_into_signed)
            fail("Combining into a signed PSBT: wrong result for sighash case %zu", i);
        if (wally_psbt_combine_ex(dst, WALLY_PSBT_COMBINE_SIGS, sigs_only) != cases[i].expected)
            fail("Combining signatures: wrong result for sighash case %zu", i);
        wally_psbt_free(dst);
        wally_psbt_free(sigs_only);
        wally_psbt_free(psbt);
    }
    wally_bzero(priv_key, sizeof(priv_key));
}

/* Finalizing a legacy multisig input gives OP_0 <sig>..., followed by the
 * redeem script push for P2SH only */
static void check_finalize_legacy_multisig(void)
{
    static const struct {
        uint32_t threshold;
        size_t n_keys;
        bool is_p2sh;
    } cases[] = {
        { 15, 15, true }, /* The largest P2SH multisig scriptSig */
        { 2, 3, false }, /* Bare multisig */
    };
    unsigned char priv_keys[15][EC_PRIVATE_KEY_LEN];
    unsigned char pub_keys[15 * EC_PUBLIC_KEY_LEN];
    unsigned char multisig[3 + 15 * (EC_PUBLIC_KEY_LEN + 1)];
    unsigned char p2sh[WALLY_SCRIPTPUBKEY_P2SH_LEN], txhash[WALLY_TXHASH_LEN];
    unsigned char expected[1650]; /* MAX_STANDARD_SCRIPTSIG_SIZE */
    const unsigned char fingerprint[4] = { 0 };
    size_t i, j;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const uint32_t threshold = cases[i].threshold;
        const size_t n_keys = cases[i].n_keys;
        const unsigned char *spk = multisig;
        size_t multisig_len, spk_len, expected_len = 1, written, is_finalized;
        struct wally_tx *utxo = NULL, *tx = NULL, *final_tx = NULL;
        struct wally_psbt *psbt = NULL;

        for (j = 0; j < n_keys; ++j) {
            memset(priv_keys[j], (int)j + 1, EC_PRIVATE_KEY_LEN);
            if (wally_ec_public_key_from_private_key(priv_keys[j], EC_PRIVATE_KEY_LEN,
                                                     pub_keys + j * EC_PUBLIC_KEY_LEN,
                                                     EC_PUBLIC_KEY_LEN) != WALLY_OK)
                fail("Failed to create public key");
        }
        if (wally_scriptpubkey_multisig_from_bytes(pub_keys, n_keys * EC_PUBLIC_KEY_LEN,
                                                   threshold, 0, multisig, sizeof(multisig),
                                                   &multisig_len) != WALLY_OK)
            fail("Failed to create %u-of-%zu multisig script", threshold, n_keys);
        spk_len = multisig_len;
        if (cases[i].is_p2sh) {
            if (wally_scriptpubkey_p2sh_from_bytes(multisig, multisig_len, WALLY_SCRIPT_HASH160,
                                                   p2sh, sizeof(p2sh), &spk_len) != WALLY_OK)
                fail("Failed to create p2sh script");
            spk = p2sh;
        }

        memset(txhash, 0x11, sizeof(txhash));
        if (wally_tx_init_alloc(WALLY_TX_VERSION_2, 0, 1, 1, &utxo) != WALLY_OK ||
            wally_tx_add_raw_input(utxo, txhash, sizeof(txhash), 0, 0xffffffff,
                                   NULL, 0, NULL, 0) != WALLY_OK ||
            wally_tx_add_raw_output(utxo, 100000, spk, spk_len, 0) != WALLY_OK ||
            wally_tx_get_txid(utxo, txhash, sizeof(txhash)) != WALLY_OK ||
            wally_tx_init_alloc(WALLY_TX_VERSION_2, 0, 1, 1, &tx) != WALLY_OK ||
            wally_tx_add_raw_input(tx, txhash, sizeof(txhash), 0, 0xffffffff,
                                   NULL, 0, NULL, 0) != WALLY_OK ||
            wally_tx_add_raw_output(tx, 90000, spk, spk_len, 0) != WALLY_OK ||
            wally_psbt_from_tx(tx, WALLY_PSBT_VERSION_0, 0, &psbt) != WALLY_OK ||
            wally_psbt_input_set_utxo(&psbt->inputs[0], utxo) != WALLY_OK ||
            (cases[i].is_p2sh &&
             wally_psbt_input_set_redeem_script(&psbt->inputs[0], multisig,
                                                multisig_len) != WALLY_OK))
            fail("Failed to create %u-of-%zu psbt", threshold, n_keys);
        for (j = 0; j < n_keys; ++j)
            if (wally_psbt_add_input_keypath(psbt, 0, pub_keys + j * EC_PUBLIC_KEY_LEN,
                                             EC_PUBLIC_KEY_LEN, fingerprint,
                                             sizeof(fingerprint), NULL, 0) != WALLY_OK)
                fail("Failed to add keypath");
        for (j = 0; j < threshold; ++j)
            if (wally_psbt_sign(psbt, priv_keys[j], EC_PRIVATE_KEY_LEN, 0) != WALLY_OK)
                fail("Failed to sign %u-of-%zu psbt", threshold, n_keys);
        if (psbt->inputs[0].signatures.num_items != threshold)
            fail("%u-of-%zu psbt has %zu signatures", threshold, n_keys,
                 psbt->inputs[0].signatures.num_items);

        /* The signatures in key order, then the redeem script for P2SH */
        expected[0] = OP_0;
        for (j = 0; j <= threshold; ++j) {
            const unsigned char *push = multisig;
            size_t push_len = multisig_len;
            if (j < threshold) {
                const struct wally_map_item *sig;
                sig = wally_map_get(&psbt->inputs[0].signatures,
                                    pub_keys + j * EC_PUBLIC_KEY_LEN, EC_PUBLIC_KEY_LEN);
                if (!sig)
                    fail("Missing signature %zu", j);
                push = sig->value;
                push_len = sig->value_len;
            } else if (!cases[i].is_p2sh)
                break;
            if (wally_script_push_from_bytes(push, push_len, 0, expected + expected_len,
                                             sizeof(expected) - expected_len,
                                             &written) != WALLY_OK ||
                written > sizeof(expected) - expected_len)
                fail("Failed to build the expected scriptSig");
            expected_len += written;
        }

        if (wally_psbt_finalize(psbt, 0) != WALLY_OK ||
            wally_psbt_is_finalized(psbt, &is_finalized) != WALLY_OK || !is_finalized)
            fail("%u-of-%zu %s psbt was not finalized", threshold, n_keys,
                 cases[i].is_p2sh ? "p2sh" : "bare");
        if (wally_psbt_extract(psbt, 0, &final_tx) != WALLY_OK ||
            final_tx->inputs[0].script_len != expected_len ||
            memcmp(final_tx->inputs[0].script, expected, expected_len))
            fail("%u-of-%zu %s psbt has the wrong scriptSig", threshold, n_keys,
                 cases[i].is_p2sh ? "p2sh" : "bare");

        wally_psbt_free(psbt);
        wally_tx_free(final_tx);
        wally_tx_free(tx);
        wally_tx_free(utxo);
    }
    wally_bzero(priv_keys, sizeof(priv_keys));
}

#ifdef BUILD_ELEMENTS
static void check_explicit_fields(const struct wally_psbt *psbt_in)
{
    /* The setters only require a non-empty proof and a 32 byte asset tag */
    static const unsigned char proof[] = { 0x01, 0x02 };
    static const unsigned char asset[SHA256_LEN] = { 0xaa };
    static const struct {
        const char *name;
        int (*set)(struct wally_psbt_input *, const unsigned char *, size_t);
        int (*clear)(struct wally_psbt_input *);
        const unsigned char *value;
        size_t value_len;
    } fields[] = {
        { "value proof", wally_psbt_input_set_amount_rangeproof,
          wally_psbt_input_clear_amount_rangeproof, proof, sizeof(proof) },
        { "asset", wally_psbt_input_set_asset,
          wally_psbt_input_clear_asset, asset, sizeof(asset) },
        { "asset proof", wally_psbt_input_set_asset_surjectionproof,
          wally_psbt_input_clear_asset_surjectionproof, proof, sizeof(proof) },
    };
    struct wally_psbt *psbt = checked_clone(psbt_in);
    struct wally_psbt_input *in = &psbt->inputs[0];
    unsigned char *clean = NULL, *bytes = NULL;
    size_t i, len, written;

    /* Clearing one of explicit field + proof clears the other one */
    if (wally_psbt_input_set_amount(in, 1000) != WALLY_OK)
        fail("pset input must have a confidential UTXO amount");
    if (wally_psbt_input_set_amount_rangeproof(in, proof, sizeof(proof)) ||
        wally_psbt_input_clear_amount_rangeproof(in) || in->has_amount ||
        wally_psbt_input_get_amount_rangeproof_len(in, &written) || written)
        fail("Clear amount proof left amount");
    if (wally_psbt_input_set_asset(in, asset, sizeof(asset)) ||
        wally_psbt_input_set_asset_surjectionproof(in, proof, sizeof(proof)) ||
        wally_psbt_input_clear_asset(in) ||
        wally_psbt_input_get_asset_len(in, &written) || written ||
        wally_psbt_input_get_asset_surjectionproof_len(in, &written) || written)
        fail("clear asset left asset proof");
    if (wally_psbt_input_set_asset(in, asset, sizeof(asset)) ||
        wally_psbt_input_set_asset_surjectionproof(in, proof, sizeof(proof)) ||
        wally_psbt_input_clear_asset_surjectionproof(in) ||
        wally_psbt_input_get_asset_len(in, &written) || written ||
        wally_psbt_input_get_asset_surjectionproof_len(in, &written) || written)
        fail("clear asset proof left asset");

    /* Setting to (NULL, 0) behaves exactly like clearing */
    if (wally_psbt_input_set_amount(in, 1000) ||
        wally_psbt_input_set_amount_rangeproof(in, proof, sizeof(proof)) ||
        wally_psbt_input_set_amount_rangeproof(in, NULL, 0) || in->has_amount ||
        wally_psbt_input_get_amount_rangeproof_len(in, &written) || written)
        fail("NULL amount proof left amount");
    if (wally_psbt_input_set_asset(in, asset, sizeof(asset)) ||
        wally_psbt_input_set_asset_surjectionproof(in, proof, sizeof(proof)) ||
        wally_psbt_input_set_asset(in, NULL, 0) ||
        wally_psbt_input_get_asset_len(in, &written) || written ||
        wally_psbt_input_get_asset_surjectionproof_len(in, &written) || written)
        fail("NULL asset proof left asset");

    /* Serializing drops a lone field instead of writing it,
     * so that the result can always be parsed back in */
    wally_psbt_input_clear_amount_rangeproof(in);
    wally_psbt_input_clear_asset_surjectionproof(in);
    if (wally_psbt_get_length(psbt, 0, &len) != WALLY_OK ||
        !(clean = malloc(len)) || !(bytes = malloc(len)) ||
        wally_psbt_to_bytes(psbt, 0, clean, len, &written) != WALLY_OK ||
        written != len)
        fail("Failed to serialize a pset with no explicit fields");
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        if (fields[i].set(in, fields[i].value, fields[i].value_len) != WALLY_OK)
            fail("Failed to set %s", fields[i].name);
        if (wally_psbt_to_bytes(psbt, 0, bytes, len, &written) != WALLY_OK ||
            written != len || memcmp(bytes, clean, len))
            fail("Serialized %s without paired field", fields[i].name);
        fields[i].clear(in);
    }

    /* Explicit amount is dropped the same way when its proof is missing */
    if (wally_psbt_input_set_amount(in, 1000) != WALLY_OK ||
        wally_psbt_to_bytes(psbt, 0, bytes, len, &written) != WALLY_OK ||
        written != len || memcmp(bytes, clean, len))
        fail("Serialized explicit amount without amount proof");
    wally_psbt_input_clear_amount_rangeproof(in);

    wally_psbt_free(psbt);
    free(clean);
    free(bytes);
}

static void clear_output_commitments(struct wally_psbt_output *out)
{
    if (wally_psbt_output_clear_value_commitment(out) != WALLY_OK ||
        wally_psbt_output_clear_value_blinding_rangeproof(out) != WALLY_OK ||
        wally_psbt_output_clear_asset_commitment(out) != WALLY_OK ||
        wally_psbt_output_clear_asset_blinding_surjectionproof(out) != WALLY_OK)
        fail("Failed to clear the output commitments and proofs");
}

/* Set a value/asset commitment with the explicit proofs that prove them,
 * exactly as an Elements blinder would. The proofs verify against
 * 'amount' and 'asset', so the resulting PSET parses back in. */
static void set_valid_output_commitments(struct wally_psbt_output *out,
                                         uint64_t amount,
                                         const unsigned char *asset)
{
    static const unsigned char abf[BLINDING_FACTOR_LEN] = { 0x22 };
    static const unsigned char vbf[BLINDING_FACTOR_LEN] = { 0x33 };
    static const unsigned char nonce[BLINDING_FACTOR_LEN] = { 0x44 };
    unsigned char generator[ASSET_GENERATOR_LEN] = { 0 };
    unsigned char commitment[ASSET_COMMITMENT_LEN] = { 0 };
    unsigned char vproof[ASSET_EXPLICIT_RANGEPROOF_MAX_LEN] = { 0 };
    unsigned char aproof[ASSET_EXPLICIT_SURJECTIONPROOF_LEN] = { 0 };
    size_t vproof_len = 0;

    if (wally_asset_generator_from_bytes(asset, ASSET_TAG_LEN, abf, sizeof(abf),
                                         generator, sizeof(generator)) != WALLY_OK ||
        wally_asset_value_commitment(amount, vbf, sizeof(vbf), generator,
                                     sizeof(generator), commitment,
                                     sizeof(commitment)) != WALLY_OK ||
        wally_explicit_rangeproof(amount, nonce, sizeof(nonce), vbf, sizeof(vbf),
                                  commitment, sizeof(commitment), generator,
                                  sizeof(generator), vproof, sizeof(vproof),
                                  &vproof_len) != WALLY_OK ||
        wally_explicit_surjectionproof(asset, ASSET_TAG_LEN, abf, sizeof(abf),
                                       generator, sizeof(generator),
                                       aproof, sizeof(aproof)) != WALLY_OK)
        fail("Failed to generate output commitments and proofs");

    clear_output_commitments(out);
    if (wally_psbt_output_set_value_commitment(out, commitment,
                                               sizeof(commitment)) != WALLY_OK ||
        wally_psbt_output_set_value_blinding_rangeproof(out, vproof,
                                                        vproof_len) != WALLY_OK ||
        wally_psbt_output_set_asset_commitment(out, generator,
                                               sizeof(generator)) != WALLY_OK ||
        wally_psbt_output_set_asset_blinding_surjectionproof(out, aproof,
                                                             sizeof(aproof)) != WALLY_OK)
        fail("Failed to set output commitments and proofs");
}

static bool output_has_commitments(const struct wally_psbt_output *out)
{
    size_t written;
    return wally_psbt_output_get_value_commitment_len(out, &written) == WALLY_OK && written &&
           wally_psbt_output_get_value_blinding_rangeproof_len(out, &written) == WALLY_OK && written &&
           wally_psbt_output_get_asset_commitment_len(out, &written) == WALLY_OK && written &&
           wally_psbt_output_get_asset_blinding_surjectionproof_len(out, &written) == WALLY_OK && written;
}

static void check_output_commitments(const struct wally_psbt *psbt_in)
{
    static const unsigned char value_commitment[WALLY_TX_ASSET_CT_LEN] = { 0x08 };
    static const unsigned char asset_commitment[WALLY_TX_ASSET_CT_LEN] = { 0x0a };
    static const unsigned char asset[ASSET_TAG_LEN] = { 0xaa };
    static const unsigned char proof[] = { 0x01, 0x02 };
    static const struct {
        const char *name;
        int (*set)(struct wally_psbt_output *, const unsigned char *, size_t);
        const unsigned char *value;
        size_t value_len;
    } fields[] = {
        { "value commitment", wally_psbt_output_set_value_commitment,
          value_commitment, sizeof(value_commitment) },
        { "blind value proof", wally_psbt_output_set_value_blinding_rangeproof,
          proof, sizeof(proof) },
        { "asset commitment", wally_psbt_output_set_asset_commitment,
          asset_commitment, sizeof(asset_commitment) },
        { "blind asset proof", wally_psbt_output_set_asset_blinding_surjectionproof,
          proof, sizeof(proof) },
    };
    struct wally_psbt *psbt = checked_clone(psbt_in), *parsed = NULL;
    struct wally_psbt_output *out = &psbt->outputs[0];
    size_t i;
    char *base64 = NULL;

    if (wally_psbt_output_set_amount(out, 1000) != WALLY_OK ||
        wally_psbt_output_set_asset(out, asset, sizeof(asset)) != WALLY_OK)
        fail("Failed to set an output amount and asset");
    clear_output_commitments(out);

    /* An explicit value with its commitments and proofs round-trips,
     * keeping every field that was set */
    set_valid_output_commitments(out, 1000, asset);
    if (wally_psbt_to_base64(psbt, 0, &base64) != WALLY_OK ||
        wally_psbt_from_base64(base64, 0, &parsed) != WALLY_OK)
        fail("Failed to serialize a complete set of output commitments");
    if (!parsed->outputs[0].has_amount || parsed->outputs[0].amount != 1000 ||
        !output_has_commitments(&parsed->outputs[0]))
        fail("Serializing a complete set of output commitments lost a field");
    wally_free_string(base64);
    base64 = NULL;
    wally_psbt_free(parsed);
    parsed = NULL;

    /* An explicit zero value with valid proofs is not special */
    if (wally_psbt_output_set_amount(out, 0) != WALLY_OK)
        fail("Failed to clear an output amount");
    set_valid_output_commitments(out, 0, asset);
    if (wally_psbt_to_base64(psbt, 0, &base64) != WALLY_OK ||
        wally_psbt_from_base64(base64, 0, &parsed) != WALLY_OK)
        fail("Failed to serialize a zero valued output commitment");
    wally_free_string(base64);
    base64 = NULL;
    wally_psbt_free(parsed);
    parsed = NULL;

    /* A blinded output has commitments but no explicit value or asset */
    if (wally_psbt_output_clear_amount(out) != WALLY_OK ||
        wally_psbt_output_clear_asset(out) != WALLY_OK)
        fail("Failed to clear an output amount and asset");
    if (wally_psbt_to_base64(psbt, 0, &base64) != WALLY_OK ||
        wally_psbt_from_base64(base64, 0, &parsed) != WALLY_OK)
        fail("Failed to serialize a blinded output");
    if (parsed->outputs[0].has_amount || !output_has_commitments(&parsed->outputs[0]))
        fail("Serializing a blinded output lost a commitment");
    /* ... and can be combined, provided that the commitments match */
    if (wally_psbt_combine(psbt, parsed) != WALLY_OK ||
        !output_has_commitments(&psbt->outputs[0]))
        fail("Failed to combine a blinded output");
    if (wally_psbt_output_set_asset_commitment(&parsed->outputs[0], asset_commitment,
                                               sizeof(asset_commitment)) != WALLY_OK ||
        wally_psbt_combine(psbt, parsed) != WALLY_EINVAL)
        fail("Combined blinded outputs with different asset commitments");
    wally_free_string(base64);
    base64 = NULL;
    wally_psbt_free(parsed);
    parsed = NULL;

    /* An output with neither an amount nor a commitment cannot be written */
    clear_output_commitments(out);
    if (wally_psbt_to_base64(psbt, 0, &base64) != WALLY_EINVAL || base64)
        fail("Serialized an output with no value");

    /* Unpaired and unverifiable fields are rejected rather than silently
     * dropped or written in a form that does not parse back in */
    if (wally_psbt_output_set_amount(out, 1000) != WALLY_OK ||
        wally_psbt_output_set_asset(out, asset, sizeof(asset)) != WALLY_OK)
        fail("Failed to set an output amount and asset");
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        if (fields[i].set(out, fields[i].value, fields[i].value_len) != WALLY_OK)
            fail("Failed to set %s", fields[i].name);
        if (wally_psbt_to_base64(psbt, 0, &base64) != WALLY_EINVAL || base64)
            fail("Serialized an unpaired %s", fields[i].name);
        clear_output_commitments(out);
    }

    /* A proof that does not verify cannot be written either */
    set_valid_output_commitments(out, 1000, asset);
    if (wally_psbt_output_set_value_blinding_rangeproof(out, proof,
                                                       sizeof(proof)) != WALLY_OK ||
        wally_psbt_to_base64(psbt, 0, &base64) != WALLY_EINVAL || base64)
        fail("Serialized an output commitment with a proof that does not verify");

    /* A value proof cannot be verified without the asset commitment */
    clear_output_commitments(out);
    set_valid_output_commitments(out, 1000, asset);
    if (wally_psbt_output_clear_asset_commitment(out) != WALLY_OK ||
        wally_psbt_output_clear_asset_blinding_surjectionproof(out) != WALLY_OK ||
        wally_psbt_to_base64(psbt, 0, &base64) != WALLY_EINVAL || base64)
        fail("Serialized a value proof with no asset commitment");

    wally_psbt_free(psbt);
}

static void check_output_blinding_combine_failure(const struct wally_psbt *psbt_in)
{
    /* Verify that combining invalid blinding fields fails, whether the
     * destination had commitments of its own or not */
    static const unsigned char value_commitment[WALLY_TX_ASSET_CT_LEN] = { 0x08 };
    static const unsigned char asset_commitment[WALLY_TX_ASSET_CT_LEN] = { 0x0a };
    static const unsigned char proof[] = { 0x01, 0x02 };
    static const unsigned char priv_key[EC_PRIVATE_KEY_LEN] = { 0x01 };
    static unsigned char pub_key[EC_PUBLIC_KEY_LEN];
    struct wally_psbt *psbt = checked_clone(psbt_in), *src = checked_clone(psbt_in);
    struct wally_psbt_output *src_out = &src->outputs[0];
    /* Blinding fields */
    static const struct {
        const char *name;
        int (*set)(struct wally_psbt_output *, const unsigned char *, size_t);
        const unsigned char *value;
        size_t value_len;
    } fields[] = {
        { "value commitment", wally_psbt_output_set_value_commitment,
          value_commitment, sizeof(value_commitment) },
        { "asset commitment", wally_psbt_output_set_asset_commitment,
          asset_commitment, sizeof(asset_commitment) },
        { "blind value proof", wally_psbt_output_set_value_blinding_rangeproof,
          proof, sizeof(proof) },
        { "blind asset proof", wally_psbt_output_set_asset_blinding_surjectionproof,
          proof, sizeof(proof) },
        { "value rangeproof", wally_psbt_output_set_value_rangeproof,
          proof, sizeof(proof) },
        { "asset surjectionproof", wally_psbt_output_set_asset_surjectionproof,
          proof, sizeof(proof) },
        { "ecdh pubkey", wally_psbt_output_set_ecdh_public_key,
          pub_key, EC_PUBLIC_KEY_LEN },
    };
    size_t i;

    wally_ec_public_key_from_private_key(priv_key, sizeof(priv_key),
                                         pub_key, sizeof(pub_key));

    /* Add junk values to src_out, so the combined result doesn't validate */
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        if (fields[i].set(src_out, fields[i].value, fields[i].value_len) != WALLY_OK)
            fail("Failed to set %s", fields[i].name);
    }

    /* The destination has no commitments of its own */
    if (wally_psbt_combine(psbt, src) != WALLY_EINVAL)
        fail("Combined an output with invalid commitments and proofs");
    wally_psbt_free(psbt);

    /* The destination has valid commitments and proofs of its own, which
     * the source's junk replaces: the result must still be rejected */
    psbt = checked_clone(psbt_in);
    {
        struct wally_psbt_output *out = &psbt->outputs[0];
        unsigned char asset[ASSET_TAG_LEN];
        size_t written = 0;
        if (wally_psbt_output_get_asset(out, asset, sizeof(asset), &written) != WALLY_OK)
            fail("Failed to get the output asset");
        set_valid_output_commitments(out, out->amount, asset);
    }
    if (wally_psbt_combine(psbt, src) != WALLY_EINVAL)
        fail("Combined junk over an output with valid commitments and proofs");

    wally_psbt_free(src);
    wally_psbt_free(psbt);
}

static void check_explicit_utxo(const struct wally_psbt *psbt_in)
{
    struct wally_psbt *psbt, *src = NULL, *check = NULL;
    struct wally_psbt_input *in;
    struct wally_tx_output *witness_utxo;
    size_t proof_len;
    char *base64 = NULL;

    psbt = checked_clone(psbt_in);
    in = &psbt->inputs[0];

    if (!in->has_amount ||
        wally_psbt_input_get_amount_rangeproof_len(in, &proof_len) != WALLY_OK ||
        !proof_len)
        fail("Test pset input must have an explicit amount and proof");

    wally_tx_output_clone_alloc(in->witness_utxo, &witness_utxo);

    /* Set an incorrect explicit amount for the input */
    if (wally_psbt_input_set_amount(in, in->amount + 1) != WALLY_OK)
        fail("Failed to set explicit amount");
    /* Explicit amount proof is now invalid, so serialization must fail.
     * get_length() succeeds as it doesn't check proofs (by design) */
    if (wally_psbt_get_length(psbt, 0, &proof_len) != WALLY_OK ||
        wally_psbt_to_base64(psbt, 0, &base64) != WALLY_EINVAL || base64)
        fail("Serialized invalid proof");
    /* Witness UTXO can always be cleared, regardless of proof state */
    if (wally_psbt_input_set_witness_utxo(in, NULL) != WALLY_OK)
        fail("Failed to clear witness utxo");
    /* Setting witness UTXO requires the proof to be valid against it */
    if (wally_psbt_input_set_witness_utxo(in, witness_utxo) != WALLY_EINVAL)
        fail("Allowed witness utxo with invalid proof");
    /* Setting non-witness UTXO behaves the same */
    if (wally_psbt_set_input_utxo(psbt, 0, in->utxo) != WALLY_EINVAL)
        fail("Allowed non-witness utxo with invalid proof (psbt-level)");
    if (wally_psbt_input_set_utxo(in, in->utxo) != WALLY_EINVAL)
        fail("Allowed non-witness utxo with invalid proof (input-level)");

    /* Setting the correct explicit amount again allows setting */
    if (wally_psbt_input_set_amount(in, in->amount - 1) != WALLY_OK)
        fail("Failed to restore explicit amount");
    if (wally_psbt_input_set_witness_utxo(in, witness_utxo) != WALLY_OK ||
        wally_psbt_set_input_utxo(psbt, 0, in->utxo) != WALLY_OK ||
        wally_psbt_input_set_utxo(in, in->utxo) != WALLY_OK)
        fail("Rejected utxo with valid proof");

    /* Clear utxo and proof, set an invalid amount */
    if (wally_psbt_input_set_witness_utxo(in, NULL) != WALLY_OK ||
        wally_psbt_input_clear_amount_rangeproof(in) != WALLY_OK ||
        in->has_amount || wally_psbt_input_set_amount(in, 999999) != WALLY_OK)
        fail("Failed to set invalid explicit amount");
    /* Can set any otherwise-valid UTXO as there is no proof to invalidate it */
    if (wally_psbt_input_set_witness_utxo(in, witness_utxo) != WALLY_OK ||
        wally_psbt_set_input_utxo(psbt, 0, in->utxo) != WALLY_OK)
        fail("Rejected utxo explicit amount without proof");
    wally_psbt_free(psbt);

    /* Checks must remain valid across a combine call */
    psbt = checked_clone(psbt_in);
    src = checked_clone(psbt);
    if (wally_psbt_set_input_utxo(psbt, 0, NULL) != WALLY_OK ||
        wally_psbt_set_input_witness_utxo(psbt, 0, NULL) != WALLY_OK ||
        wally_psbt_combine(psbt, src) != WALLY_OK)
        fail("Failed to combine a valid utxo");
    round_trip(psbt, NULL, &check);
    if (!check->inputs[0].has_amount)
        fail("Combine removed explicit amount");

    wally_psbt_free(check);
    wally_psbt_free(src);
    wally_psbt_free(psbt);

    /* Combining an unproven explicit value into an input that has a
     * UTXO but no value of its own must fail */
    psbt = checked_clone(psbt_in);
    src = checked_clone(psbt_in);
    if (wally_psbt_input_clear_amount_rangeproof(&psbt->inputs[0]) != WALLY_OK ||
        wally_psbt_input_clear_asset(&psbt->inputs[0]) != WALLY_OK ||
        wally_psbt_input_clear_amount_rangeproof(&src->inputs[0]) != WALLY_OK ||
        wally_psbt_input_set_amount(&src->inputs[0], 999999) != WALLY_OK ||
        wally_psbt_combine(psbt, src) != WALLY_EINVAL)
        fail("Combined an unproven explicit value");

    wally_psbt_free(src);
    wally_psbt_free(psbt);
    wally_tx_output_free(witness_utxo);
}

static void check_pset_issuance(const struct wally_psbt *psbt_in)
{
    struct wally_psbt *psbt = checked_clone(psbt_in);
    struct wally_psbt_input *in = &psbt->inputs[0];
    struct wally_tx *tx = NULL;
    unsigned char id[WALLY_TXHASH_LEN], *bytes;
    const uint64_t amount = in->issuance_amount;
    size_t len, written;

    /* With amounts, an issuance input should be extracted */
    if (wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_OK ||
        !(tx->inputs[0].features & WALLY_TX_IS_ISSUANCE))
        fail("Complete issuance fields failed to extract");
    wally_tx_free(tx);
    tx = NULL;

    /* Without amounts, building the tx must fail */
    if (wally_psbt_input_set_issuance_amount(in, 0) != WALLY_OK ||
        wally_psbt_input_set_inflation_keys(in, 0) != WALLY_OK ||
        wally_psbt_input_clear_issuance_amount_commitment(in) != WALLY_OK ||
        wally_psbt_input_clear_inflation_keys_commitment(in) != WALLY_OK)
        fail("Failed to clear issuance amounts");
    if (wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_EINVAL || tx)
        fail("Extracted issuance without amounts");
    if (wally_psbt_get_id(psbt, 0, id, sizeof(id)) != WALLY_EINVAL)
        fail("Computed the id of an issuance without amounts");

    /* The PSET is still serializable, it just can't be extracted */
    if (wally_psbt_get_length(psbt, 0, &len) != WALLY_OK || !(bytes = malloc(len)) ||
        wally_psbt_to_bytes(psbt, 0, bytes, len, &written) != WALLY_OK ||
        written != len)
        fail("Failed to serialize a PSET issuance without amounts");
    free(bytes);

    /* Restoring the amount makes it extractable again. The amount that is
     * not present must be null, and not an (invalid) explicit zero */
    if (wally_psbt_input_set_issuance_amount(in, amount) != WALLY_OK ||
        wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_OK ||
        !(tx->inputs[0].features & WALLY_TX_IS_ISSUANCE) ||
        tx->inputs[0].issuance_amount_len != WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN ||
        tx->inputs[0].inflation_keys_len)
        fail("Failed to extract issuance");
    wally_tx_free(tx);
    tx = NULL;
    if (wally_psbt_input_set_issuance_amount(in, 0) != WALLY_OK ||
        wally_psbt_input_set_inflation_keys(in, amount) != WALLY_OK ||
        wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_OK ||
        !(tx->inputs[0].features & WALLY_TX_IS_ISSUANCE) ||
        tx->inputs[0].issuance_amount_len ||
        tx->inputs[0].inflation_keys_len != WALLY_TX_ASSET_CT_VALUE_UNBLIND_LEN)
        fail("Failed to extract inflation keys only issuance");
    wally_tx_free(tx);
    wally_psbt_free(psbt);
}
#endif /* BUILD_ELEMENTS */

int main(void)
{
    size_t i;
    bool tested_prevout_setters = false;
#ifdef BUILD_ELEMENTS
    bool tested_explicit = false;
    bool tested_issuance = false;
    size_t nonce_len = 0;
#endif

    for (i = 0; i < sizeof(invalid_psbts) / sizeof(invalid_psbts[0]); i++) {
        struct wally_psbt *psbt;

        if (wally_psbt_from_base64(invalid_psbts[i].base64, 0, &psbt) != WALLY_OK)
            continue;
        fail("Should have failed to parse psbt %s", invalid_psbts[i].base64);
    }

    for (i = 0; i < sizeof(valid_psbts) / sizeof(valid_psbts[0]); i++) {
        const char *base64_in = valid_psbts[i].base64;
        struct wally_psbt *psbt;
        const bool roundtrip = valid_psbts[i].can_round_trip;

#ifndef BUILD_ELEMENTS
        if (valid_psbts[i].is_pset)
            continue;
#endif

        if (wally_psbt_from_base64(base64_in, 0, &psbt) != WALLY_OK)
            fail("Failed to parse psbt %s", base64_in);

#ifdef BUILD_ELEMENTS
        {
            size_t is_elements;
            if (wally_psbt_is_elements(psbt, &is_elements) != WALLY_OK)
                fail("Failed to check PSET status %s", base64_in);
            if (!!is_elements != valid_psbts[i].is_pset)
                fail("psbt %s has the wrong is_pset flag", base64_in);
        }
#endif

        round_trip(psbt, roundtrip ? base64_in : NULL, NULL);

        test_clone_and_combine(psbt, base64_in, valid_psbts[i].is_pset, roundtrip);

        if (!tested_prevout_setters && !valid_psbts[i].is_pset && psbt->version == 2 &&
            psbt->num_inputs && psbt->inputs[0].utxo) {
            check_input_prevout_setters(psbt);
            tested_prevout_setters = true; /* Only test once */
        }

#ifdef BUILD_ELEMENTS
        if (!tested_explicit && valid_psbts[i].is_pset && psbt->num_inputs &&
            psbt->inputs[0].has_amount && psbt->inputs[0].utxo && psbt->num_outputs) {
            check_explicit_fields(psbt);
            check_explicit_utxo(psbt);
            check_output_commitments(psbt);
            check_output_blinding_combine_failure(psbt);
            tested_explicit = true; /* Only test once */
        }

        if (!tested_issuance && valid_psbts[i].is_pset && psbt->num_inputs &&
            psbt->inputs[0].issuance_amount &&
            wally_psbt_input_get_issuance_blinding_nonce_len(&psbt->inputs[0],
                                                             &nonce_len) == WALLY_OK &&
            nonce_len) {
            check_pset_issuance(psbt);
            tested_issuance = true; /* Only test once */
        }
#endif

        if (valid_psbts[i].is_pset) {
            if (wally_psbt_set_version(psbt, 0, 0) != WALLY_EINVAL)
                fail("PSET version change did not fail");
        } else
            test_change_version(psbt, base64_in, roundtrip);

        if (psbt->version == WALLY_PSBT_VERSION_0 && psbt->num_inputs && psbt->inputs[0].utxo) {
            /* Verify we can't serialize a prevout that doesn't match the global tx */
            struct wally_tx *other = NULL;
            char *base64 = NULL;
            if (wally_psbt_get_global_tx_alloc(psbt, &other) != WALLY_OK ||
                wally_psbt_set_input_utxo(psbt, 0, other) != WALLY_EINVAL)
                fail("Set a v0 utxo that does not match the global tx");
            if (wally_psbt_input_set_utxo(&psbt->inputs[0], other) != WALLY_OK)
                fail("The input-level setter cannot check a v0 utxo");
            if (wally_psbt_to_base64(psbt, 0, &base64) != WALLY_EINVAL || base64)
                fail("Serialized a v0 psbt whose utxo does not match the global tx");
            wally_tx_free(other);
        }

        wally_psbt_free(psbt);
    }

    check_signer_modifiable_flags();
    check_combine_sighash();
    check_finalize_legacy_multisig();
#ifdef BUILD_ELEMENTS
    if (!tested_explicit)
        fail("No corpus PSET carries an explicit amount and both utxos");
    if (!tested_issuance)
        fail("No corpus PSET carries an issuance");
#endif

    wally_cleanup(0);
    return 0;
}
