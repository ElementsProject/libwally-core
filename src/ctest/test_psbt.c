#include "config.h"

#include <wally_address.h>
#include <wally_crypto.h>
#include <wally_psbt.h>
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

static void fail(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
    va_end(args);
    abort();
}

static void change_version(struct wally_psbt* psbt, uint32_t version, const char* base64_in)
{
    int ret = wally_psbt_set_version(psbt, 0, version);
    if (ret != WALLY_OK)
        fail("psbt set version to %u returned %d for %s", version, ret, base64_in);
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
        change_version(psbt, version, SIGNER_PSBT);
    if (sighash && wally_psbt_input_set_sighash(&psbt->inputs[0], sighash) != WALLY_OK)
        fail("Failed to set sighash 0x%x", sighash);
    return psbt;
}

static void check_input_prevout_setters(const struct wally_psbt *psbt_in)
{
    unsigned char txid[WALLY_TXHASH_LEN], other[WALLY_TXHASH_LEN], zero[WALLY_TXHASH_LEN];
    struct wally_psbt *psbt = NULL;
    struct wally_psbt_input *in;
    struct wally_tx *utxo;

    /* Test on a clone so the caller's PSBT is left untouched */
    if (wally_psbt_clone_alloc(psbt_in, 0, &psbt) != WALLY_OK ||
        psbt->version != WALLY_PSBT_VERSION_2 || !psbt->num_inputs || !psbt->inputs[0].utxo)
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

    /* The output index is validated even when no previous txid is set: an
     * input with no txid must not accept a utxo lacking its output.
     */
    if (wally_psbt_input_set_previous_txid(in, NULL, 0) != WALLY_OK ||
        memcmp(in->txhash, zero, sizeof(zero)))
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

    wally_tx_free(utxo);
    wally_psbt_free(psbt);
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
        if (wally_psbt_clone_alloc(psbt, 0, &clone) != WALLY_OK ||
            clone->tx_modifiable_flags != cases[i].flags)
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

int main(void)
{
    size_t i;
    bool tested_prevout_setters = false;

    for (i = 0; i < sizeof(invalid_psbts) / sizeof(invalid_psbts[0]); i++) {
        struct wally_psbt *psbt;

        if (wally_psbt_from_base64(invalid_psbts[i].base64, 0, &psbt) != WALLY_OK)
            continue;
        fail("Should have failed to parse psbt %s", invalid_psbts[i].base64);
    }

    for (i = 0; i < sizeof(valid_psbts) / sizeof(valid_psbts[0]); i++) {
        const char *base64_in = valid_psbts[i].base64;
        struct wally_psbt *psbt, *psbt_clone;
        char *output;
        unsigned char *bytes;
        size_t is_elements, len, written;

#ifndef BUILD_ELEMENTS
        if (valid_psbts[i].is_pset)
            continue;
#endif /* ndef BUILD_ELEMENTS */

        if (wally_psbt_from_base64(base64_in, 0, &psbt) != WALLY_OK)
            fail("Failed to parse psbt %s", base64_in);

        if (wally_psbt_to_base64(psbt, 0, &output) != WALLY_OK)
            fail("Failed to base64 psbt %s", base64_in);

        if (valid_psbts[i].can_round_trip) {
            if (strcmp(output, base64_in) != 0)
                fail("psbt %s turned into %s?", base64_in, output);
        }

        wally_free_string(output);

        if (wally_psbt_get_length(psbt, 0, &len) != WALLY_OK)
            fail("Failed to get psbt %s len", base64_in);

        bytes = malloc(len);
        if (wally_psbt_to_bytes(psbt, 0, bytes, len, &written) != WALLY_OK)
            fail("psbt %s could not to_bytes?", base64_in);

        if (len != written)
            fail("psbt %s to_bytes to %zu not %zu?", base64_in, written, len);

        if (wally_base64_from_bytes(bytes, len, 0, &output) != WALLY_OK)
            fail("Failed to convert psbt bytes to base64");

        if (valid_psbts[i].can_round_trip) {
            if (strcmp(output, base64_in) != 0)
                fail("psbt[%zi] base64 %s not %s", i, output, base64_in);
        }

        wally_free_string(output);
        output = NULL;
        free(bytes);

        /* combining with a copy of ourselves should be a no-op */
        if (wally_psbt_from_base64(base64_in, 0, &psbt_clone) != WALLY_OK)
            fail("Failed to parse psbt clone %s", base64_in);

        if (wally_psbt_is_elements(psbt_clone, &is_elements) != WALLY_OK)
            fail("Failed to check PSET status %s", base64_in);

        if (!is_elements) {
            /* FIXME: combine for elements */
            if (wally_psbt_combine(psbt_clone, psbt) != WALLY_OK)
                fail("Failed to combine psbts %s", base64_in);

            if (wally_psbt_to_base64(psbt_clone, 0, &output) != WALLY_OK)
                fail("Failed to base64 psbt combined %s", base64_in);

            if (valid_psbts[i].can_round_trip) {
                if (strcmp(output, base64_in) != 0)
                    fail("psbt combine %s turned into %s?", base64_in, output);
            }
        }

        wally_free_string(output);
        wally_psbt_free(psbt_clone);

        /* Clone should return an identical copy */
        if (wally_psbt_clone_alloc(psbt, 0, &psbt_clone) != WALLY_OK)
            fail("Failed to clone psbts %s", base64_in);

        if (wally_psbt_to_base64(psbt_clone, 0, &output) != WALLY_OK)
            fail("Failed to base64 psbt clone %s", base64_in);

        if (valid_psbts[i].can_round_trip) {
            if (strcmp(output, base64_in) != 0)
                fail("psbt clone %s turned into %s?", base64_in, output);
        }

        wally_free_string(output);

        if (!tested_prevout_setters && !is_elements && psbt->version == 2 &&
            psbt->num_inputs && psbt->inputs[0].utxo) {
            check_input_prevout_setters(psbt);
            tested_prevout_setters = true; /* Only test once */
        }

        /* Round-trip psbts through versions */
        if (is_elements) {
            /* Only PSETv2 is supported, so skip round-tripping */
        } else if (psbt->version == WALLY_PSBT_VERSION_0) {
            /* V0 -> V2 -> V0 */
            /* We have to save and restore the tx version as v1 txs
             * are upgraded to v2 when the PSBT is upgraded */
            uint32_t tx_version = psbt_clone->tx->version;
            change_version(psbt_clone, WALLY_PSBT_VERSION_2, base64_in);
            change_version(psbt_clone, WALLY_PSBT_VERSION_0, base64_in);
            psbt_clone->tx->version = tx_version;
            /* Likewise, the upgrade masks out-of-range prevout indices */
            for (size_t j = 0; j < psbt->tx->num_inputs; ++j)
                psbt_clone->tx->inputs[j].index = psbt->tx->inputs[j].index;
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
                change_version(psbt_clone, WALLY_PSBT_VERSION_0, base64_in);
                change_version(psbt_clone, WALLY_PSBT_VERSION_2, base64_in);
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
        if (wally_psbt_to_base64(psbt_clone, 0, &output) != WALLY_OK)
            fail("Failed to base64 psbt clone %s", base64_in);

        if (valid_psbts[i].can_round_trip) {
            if (strcmp(output, base64_in) != 0)
                fail("psbt clone %s turned into %s?", base64_in, output);
        }

        wally_free_string(output);
        wally_psbt_free(psbt_clone);
        wally_psbt_free(psbt);
    }

    check_signer_modifiable_flags();
    check_finalize_legacy_multisig();

    wally_cleanup(0);
    return 0;
}
