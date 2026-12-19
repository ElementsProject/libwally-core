"""Tests for PSBT wrappers"""
import unittest
from types import SimpleNamespace
from wallycore import *

V0 = 'cHNidP8BAFICAAAAAZ38ZijCbFiZ/hvT3DOGZb/VXXraEPYiCXPfLTht7BJ2AAAAAAD/////AfA9zR0AAAAAFgAUezoAv9wU0neVwrdJAdCdpu8TNXkAAAAATwEENYfPAto/0AiAAAAAlwSLGtBEWx7IJ1UXcnyHtOTrwYogP/oPlMAVZr046QADUbdDiH7h1A3DKmBDck8tZFmztaTXPa7I+64EcvO8Q+IM2QxqT64AAIAAAACATwEENYfPAto/0AiAAAABuQRSQnE5zXjCz/JES+NTzVhgXj5RMoXlKLQH+uP2FzUD0wpel8itvFV9rCrZp+OcFyLrrGnmaLbyZnzB1nHIPKsM2QxqT64AAIABAACAAAEBKwBlzR0AAAAAIgAgLFSGEmxJeAeagU4TcV1l82RZ5NbMre0mbQUIZFuvpjIBBUdSIQKdoSzbWyNWkrkVNq/v5ckcOrlHPY5DtTODarRWKZyIcSEDNys0I07Xz5wf6l0F1EFVeSe+lUKxYusC4ass6AIkwAtSriIGAp2hLNtbI1aSuRU2r+/lyRw6uUc9jkO1M4NqtFYpnIhxENkMak+uAACAAAAAgAAAAAAiBgM3KzQjTtfPnB/qXQXUQVV5J76VQrFi6wLhqyzoAiTACxDZDGpPrgAAgAEAAIAAAAAAACICA57/H1R6HV+S36K6evaslxpL0DukpzSwMVaiVritOh75EO3kXMUAAACAAAAAgAEAAIAA'
V2 = 'cHNidP8BAgR7AAAAAQQBAQEFAQEB+wQCAAAAAAEOIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAQ8EAAAAAAABAwiH1hIAAAAAAAEEIQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
PSET = 'cHNldP8BAgQCAAAAAQQBAQEFAQEBBgEDAfsEAgAAAAABDiCd/GYowmxYmf4b09wzhmW/1V162hD2Iglz3y04bewSdgEPBAEAAAABEAT///8AAAEDCPA9zR0AAAAAAQQWABR7OgC/3BTSd5XCt0kB0J2m7xM1eQf8BHBzZXQCIHd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3AA=='

TXMOD_BOTH = WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_OUTPUTS
TXMOD_INP_SINGLE = WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_SINGLE

SIG_BYTES = hex_to_bytes('30450220263325fcbd579f5a3d0c49aa96538d9562ee41dc690d50dcc5a0af4ba2b9efcf022100fd8d53c6be9b3f68c74eed559cca314e718df437b5c5c57668c5930e14140502')
TAPROOT_SIG_BYTES = hex_to_bytes('6faa94f318aa24a767fa53991eecccfc98ce888237ad3fb89b6b0c151b12d1e28d17ccf3119a3552150e97f0f99a325e36349d94edfe79947d7dbfcff2358307')

SEED = hex_to_bytes('000102030405060708090a0b0c0d0e0f')
P2WPKH = hex_to_bytes('00147b3a00bfdc14d27795c2b74901d09da6ef133579')
VALUE = 4000
ENTROPY = hex_to_bytes('77' * 32)  # Issuance entropy for our test asset

# Wrong type for a keypath or signature map
BAD_MAP = map_from_dict({bytes(sha256(b'other')): None})


def accessors(typ, field):
    names = [f'psbt_set_{typ}_{field}',
             f'psbt_get_{typ}_{field}', f'psbt_get_{typ}_{field}_len',
             f'psbt_has_{typ}_{field}', f'psbt_clear_{typ}_{field}']
    fns = [globals().get(n) for n in names]
    assert fns[0], f'no setter for {typ} {field}'
    return fns


class PSBTTests(unittest.TestCase):

    def _throws(self, func, psbt, *args):
        self.assertRaises(ValueError, lambda: func(psbt, *args))

    def _try_invalid(self, func, psbt, *args):
        self._throws(func, None, 0, *args)  # Null PSBT
        self._throws(func, psbt, 1, *args)  # Invalid index

    def _round_trip(self, psbt):
        psbt_bytes = psbt_to_bytes(psbt, 0)
        deserialized = psbt_from_bytes(psbt_bytes)
        new_bytes = psbt_to_bytes(deserialized, 0)
        self.assertEqual(psbt_bytes, new_bytes)

    def _try_set(self, func, psbt, valid_value, null_value=None,
                 mandatory=False, allow_null=True, roundtrip=True):
        if roundtrip:
            self._round_trip(psbt)
        func(psbt, 0, valid_value)  # Set
        if roundtrip:
            self._round_trip(psbt)
        if allow_null:
            func(psbt, 0, null_value)  # Un-set
            if mandatory:
                func(psbt, 0, valid_value)  # Set
            elif roundtrip:
                self._round_trip(psbt)
        else:
            self._throws(func, psbt, 0, null_value)
        self._try_invalid(func, psbt, valid_value)

    def _try_get_set_int(self, setfn, clearfn, getfn, hasfn, psbt,
                         valid_value, invalid_value=None, mandatory=False):
        self._try_invalid(setfn, psbt, valid_value)
        setfn(psbt, 0, valid_value)  # Set
        if hasfn:
            self.assertTrue(hasfn(psbt, 0))
        self._round_trip(psbt)
        self._try_invalid(getfn, psbt)
        ret = getfn(psbt, 0)  # Get
        self.assertEqual(valid_value, ret)
        if clearfn:
            self._try_invalid(clearfn, psbt)
            clearfn(psbt, 0)
            if hasfn:
                self.assertFalse(hasfn(psbt, 0))
                self._throws(getfn, psbt, 0)
            if mandatory:
                setfn(psbt, 0, valid_value)  # Set Again
            else:
                self._round_trip(psbt)
        if invalid_value is not None:
            self._throws(setfn, psbt, 0, invalid_value)

    def _try_get_set_bytes(self, setfn, getfn, lenfn, psbt, valid_value,
                           null_value=None, mandatory=False, roundtrip=True):
        self._try_set(setfn, psbt, valid_value, null_value, mandatory, roundtrip=roundtrip)
        setfn(psbt, 0, valid_value)  # Set
        if roundtrip:
            self._round_trip(psbt)
        if lenfn:
            self._try_invalid(lenfn, psbt)
        self._try_invalid(getfn, psbt)
        ret = getfn(psbt, 0)  # Get
        self.assertEqual(valid_value, ret)

    def _try_get_set_map(self, setfn, sizefn, lenfn, getfn, findfn, psbt,
                         valid_value, valid_item, invalid_value=None):
        self._try_set(setfn, psbt, valid_value, None, allow_null=False)
        if invalid_value is not None:
            self._throws(setfn, psbt, 0, invalid_value)  # Map of the wrong type
        self._try_invalid(sizefn, psbt)
        setfn(psbt, 0, valid_value)  # Set
        self.assertEqual(sizefn(psbt, 0), 1)  # 1 item in the map
        self._try_invalid(lenfn, psbt, 0)
        self._throws(lenfn, psbt, 0, 1)  # Invalid subindex
        self._try_invalid(getfn, psbt, 0)
        self._throws(getfn, psbt, 0, 1)  # Invalid subindex
        map_val = getfn(psbt, 0, 0)
        self.assertTrue(len(map_val) > 0)
        self.assertEqual(lenfn(psbt, 0, 0), len(map_val))
        self._try_invalid(findfn, psbt, valid_item)
        self._throws(findfn, psbt, 0, b'')  # Empty key
        self.assertEqual(findfn(psbt, 0, valid_item), 1)

    def _try_get_set_global_int(self, setfn, clearfn, getfn, psbt, valid_value):
        self._throws(setfn, None, valid_value)  # Null PSBT
        setfn(psbt, valid_value)  # Set
        self._round_trip(psbt)
        self._throws(getfn, None)  # Null PSBT
        self.assertEqual(valid_value, getfn(psbt))  # Get
        if clearfn:
            clearfn(psbt)
            self._round_trip(psbt)

    def _try_get_set_global_map(self, setfn, sizefn, getfn, findfn, psbt, valid_value, valid_item):
        self._throws(setfn, None, valid_value)  # Null PSBT
        self._throws(setfn, psbt, None)  # Null map
        self._throws(sizefn, None)  # Null PSBT
        self.assertEqual(sizefn(psbt), 0)
        setfn(psbt, valid_value)  # Set
        self._round_trip(psbt)
        self.assertEqual(sizefn(psbt), 1)  # 1 item in the map
        map_val = getfn(psbt, 0)
        self.assertTrue(len(map_val) > 0)
        self._throws(getfn, None, 0)  # Null PSBT
        self._throws(findfn, None, map_val)  # Null PSBT
        self.assertEqual(findfn(psbt, valid_item), 1)

    def _try_pset_fields(self, typ, p, p2, cases):
        """Set, get and clear each PSET field in cases on the clone p2"""
        for field, valid_value, invalid_value in cases:
            setfn, getfn, lenfn, hasfn, clearfn = accessors(typ, field)
            self._throws(setfn, self.v0, 0, valid_value)   # v0 unsupported
            self._throws(setfn, p2, 0, invalid_value)      # Invalid value
            # 'has' is the one accessor these fields do not all provide
            for func in getfn, lenfn, clearfn:
                self._throws(func, self.v0, 0)             # v0 unsupported
            self._try_get_set_bytes(setfn, getfn, lenfn, p2, valid_value, roundtrip=False)
            clearfn(p2, 0)  # Leave p2 clean for the next field
        self._round_trip(p)

    def check_txout(self, lhs, rhs):
        self.assertEqual(tx_output_get_satoshi(lhs), tx_output_get_satoshi(rhs))
        self.assertEqual(tx_output_get_script(lhs), tx_output_get_script(rhs))
        if is_elements_build():
            # get_satoshi returns UINT64_MAX for every confidential output,
            # so only the commitments can tell two of them apart
            self.assertEqual(tx_output_get_value(lhs), tx_output_get_value(rhs))

    def check_keypath(self, keypaths, master, derived, pubkey, fingerprint, path):
        """Check keypath helper functions"""
        # The pubkey should be the first and only element
        self.assertEqual(map_get_num_items(keypaths), 1)
        self.assertEqual(map_find(keypaths, pubkey), 1)
        self.assertEqual(map_find_from(keypaths, 0, pubkey), 1)
        self.assertEqual(map_find_from(keypaths, 1, pubkey), 0)  # Not found
        # Test map to python dict conversion and its inverse
        m2d, d2m = map_to_dict, map_from_dict
        self.assertEqual(m2d(keypaths), m2d(d2m(m2d(keypaths))))
        # Test fetching the values out of the map matches what we put in
        fp_out = map_keypath_get_item_fingerprint(keypaths, 0)
        self.assertEqual(fingerprint, fp_out)
        self.assertEqual(map_keypath_get_item_path_len(keypaths, 0), len(path))
        self.assertEqual(map_keypath_get_item_path(keypaths, 0), path)
        # Test deriving a matching key from the map
        key = map_keypath_get_bip32_key_from(keypaths, 0, derived)
        self.assertEqual(key, None)  # No key in the map derived from 'derived'
        key = map_keypath_get_bip32_key_from(keypaths, 0, master)
        self.assertEqual(bip32_key_serialize(key, 0), bip32_key_serialize(derived, 0))

    @classmethod
    def _make_elements_data(cls):
        """Create Elements blinding data for a confidential output"""
        ret = SimpleNamespace()
        ret.asset = tx_elements_issuance_calculate_asset(ENTROPY)
        bkey = asset_blinding_key_from_seed(SEED)
        ret.blinding_pubkey = asset_blinding_key_to_ec_public_key(bkey, P2WPKH)
        # The blinding factors of the input and output must differ, or
        # Elements refuses to create a surjection proof
        hash_prevouts = sha256(b'hash_prevouts')
        in_abf = asset_blinding_key_to_abf(bkey, hash_prevouts, 0)
        in_generator = asset_generator_from_bytes(ret.asset, in_abf)
        ret.abf = asset_blinding_key_to_abf(bkey, hash_prevouts, 1)
        ret.vbf = asset_blinding_key_to_vbf(bkey, hash_prevouts, 1)
        ret.asset_commitment = asset_generator_from_bytes(ret.asset, ret.abf)
        ret.value_commitment = asset_value_commitment(VALUE, ret.vbf, ret.asset_commitment)
        # The output nonce is the sender's ephemeral public key
        eph_privkey = sha256(b'ephemeral')
        ret.nonce = ec_public_key_from_private_key(eph_privkey)
        ret.rangeproof = asset_rangeproof(VALUE, ret.blinding_pubkey, eph_privkey,
                                          ret.asset, ret.abf, ret.vbf,
                                          ret.value_commitment, None,
                                          ret.asset_commitment, 1, 0, 52)
        ret.surjectionproof = asset_surjectionproof(ret.asset, ret.abf, ret.asset_commitment,
                                                    ENTROPY, ret.asset, in_abf, in_generator)
        # The explicit proofs prove the commitments against the unblinded
        # value and asset; PSET requires them wherever both are present
        ret.nonce_hash = ecdh_nonce_hash(ret.blinding_pubkey, eph_privkey)
        ret.explicit_rangeproof = explicit_rangeproof(VALUE, ret.nonce_hash, ret.vbf,
                                                      ret.value_commitment, ret.asset_commitment)
        ret.explicit_surjectionproof = explicit_surjectionproof(ret.asset, ret.abf, ret.asset_commitment)
        ret.scalar_offset = asset_scalar_offset(VALUE, ret.abf, ret.vbf)
        return ret

    @classmethod
    def setUpClass(cls):
        """Create keys, scripts and Elements data used by the tests"""
        cls.master = bip32_key_from_seed(SEED, BIP32_VER_MAIN_PRIVATE, 0)
        cls.path = [1234, 1234, 1234]
        cls.derived = bip32_key_from_parent_path(cls.master, cls.path, BIP32_FLAG_KEY_PRIVATE)
        cls.pubkey = bip32_key_get_pub_key(cls.derived)
        cls.fingerprint = bip32_key_get_fingerprint(cls.master)
        cls.xonly_pubkey = cls.pubkey[1:] # The P2TR key of our derived key
        cls.sig = SIG_BYTES + bytearray(b'\x01')          # SIGHASH_ALL
        cls.sig_0 = SIG_BYTES + bytearray(b'\x00')        # Invalid sighash 0
        cls.sig_none = SIG_BYTES + bytearray(b'\x02')     # SIGHASH_NONE
        cls.sig_acp = SIG_BYTES + bytearray(b'\x80')      # SIGHASH_ANYONECANPAY
        cls.sig_sacp = SIG_BYTES + bytearray(b'\x83')     # SIGHASH_SINGLE|ANYONECANPAY
        cls.sig_tap_default = TAPROOT_SIG_BYTES           # SIGHASH_DEFAULT
        cls.sig_tap_all = TAPROOT_SIG_BYTES + bytearray(b'\x01')     # SIGHASH_ALL
        cls.sig_tap_single = TAPROOT_SIG_BYTES + bytearray(b'\x03')  # SIGHASH_SINGLE
        # Real scripts, derived from our derived key
        cls.redeem_script = scriptpubkey_multisig_from_bytes(cls.pubkey, 1, 0)
        cls.witness_script = scriptpubkey_multisig_from_bytes(cls.pubkey, 1, 0)
        cls.final_scriptsig = scriptsig_p2pkh_from_sig(cls.pubkey,
                                                       ec_sig_from_der(SIG_BYTES),
                                                       WALLY_SIGHASH_ALL)
        cls.witness = tx_witness_stack_init(5)
        tx_witness_stack_add(cls.witness, cls.sig)
        tx_witness_stack_add(cls.witness, cls.witness_script)
        if is_elements_build():
            cls.e = cls._make_elements_data()

    def _make_tx(self, txhash, index, value, locktime, num_outputs=1):
        """Create a 1-in/1-out Bitcoin tx spending txhash:index"""
        tx = tx_init(2, locktime, 1, num_outputs)
        # The input is not signed yet, so it has no scriptSig or witness
        tx_add_input(tx, tx_input_init(txhash, index, 0xfffffffe, None, None))
        for _ in range(num_outputs):
            tx_add_output(tx, tx_output_init(value, P2WPKH))
        return tx

    def setUp(self):
        """Create a v0 and v2 PSBT spending a funding tx"""
        self.funding_tx = self._make_tx(sha256(b'prevout'), 0, VALUE * 2, 500, 2)
        self.funding_txid = tx_get_txid(self.funding_tx)
        self.funding_out = tx_output_init(VALUE * 2, P2WPKH)
        self.spending_tx = self._make_tx(self.funding_txid, 0, VALUE, 600)
        self.v0 = psbt_from_tx(self.spending_tx, 0, 0)
        self.v2 = psbt_from_tx(self.spending_tx, 2, 0)
        for p in [self.v0, self.v2]:
            psbt_set_input_utxo(p, 0, self.funding_tx)
            psbt_set_input_witness_utxo(p, 0, self.funding_out)
        self.pset = None
        if is_elements_build():
            e = self.e
            self.e_funding_tx = tx_init(2, 500, 1, 1)
            tx_add_input(self.e_funding_tx, tx_elements_input_init(self.funding_txid, 0,
                                                                    0xffffffff, P2WPKH))
            self.e_funding_out = tx_elements_output_init(P2WPKH, e.asset_commitment,
                                                         e.value_commitment, e.nonce,
                                                         e.surjectionproof, e.rangeproof)
            tx_add_output(self.e_funding_tx, self.e_funding_out)
            self.e_funding_txid = tx_get_txid(self.e_funding_tx)
            self.e_spending_tx = tx_init(2, 600, 1, 1)
            tx_add_input(self.e_spending_tx, tx_elements_input_init(self.e_funding_txid, 0,
                                                                    0xfffffffe, P2WPKH))
            tx_add_output(self.e_spending_tx, tx_elements_output_init(P2WPKH, b'\x01' + e.asset,
                                                                      tx_confidential_value_from_satoshi(VALUE)))
            self.pset = psbt_from_tx(self.e_spending_tx, 2, WALLY_PSBT_INIT_PSET)
            psbt_set_input_utxo(self.pset, 0, self.e_funding_tx)
            psbt_set_input_witness_utxo(self.pset, 0, self.e_funding_out)
            # The explicit proofs of the (confidential) UTXO value and asset
            psbt_set_input_amount(self.pset, 0, VALUE)
            psbt_set_input_amount_rangeproof(self.pset, 0, e.explicit_rangeproof)
            psbt_set_input_asset(self.pset, 0, e.asset)
            psbt_set_input_asset_surjectionproof(self.pset, 0, e.explicit_surjectionproof)
            psbt_set_input_utxo_rangeproof(self.pset, 0, e.rangeproof)

    #
    # Global fields
    #
    def test_global_v0(self):
        """Test the global fields of a v0 PSBT"""
        p = self.v0
        self.assertEqual(psbt_get_version(p), WALLY_PSBT_VERSION_0)
        self.assertEqual(psbt_get_num_inputs(p), 1)
        self.assertEqual(psbt_get_num_outputs(p), 1)
        self.assertEqual(psbt_is_elements(p), 0)
        self.assertTrue(psbt_get_length(p, 0) > 0)
        for func in [psbt_get_version, psbt_get_num_inputs, psbt_get_num_outputs,
                     psbt_is_elements, psbt_is_finalized]:
            self._throws(func, None)  # Null PSBT
        self._throws(psbt_get_length, None, 0)  # Null PSBT
        self._throws(psbt_get_length, p, 0xff)  # Unknown flags

        # The global tx holds the transaction to be signed
        self._throws(psbt_get_global_tx, None)  # Null PSBT
        self.assertEqual(tx_to_hex(psbt_get_global_tx(p), 0),
                         tx_to_hex(self.spending_tx, 0))
        self._throws(psbt_set_global_tx, None, self.spending_tx)     # Null PSBT
        self._throws(psbt_set_global_tx, p, None)                    # Null tx
        self._throws(psbt_set_global_tx, self.v2, self.spending_tx)  # v2 unsupported
        # Only a v0 PSBT with no tx at all can have its global tx set
        self._throws(psbt_set_global_tx, p, self.spending_tx)
        empty = psbt_init(0, 0, 0, 0, 0)
        psbt_set_global_tx(empty, self.spending_tx)
        self.assertEqual(tx_to_hex(psbt_get_global_tx(empty), 0),
                         tx_to_hex(self.spending_tx, 0))

        # Fields that only exist for v2 PSBTs
        for func in [psbt_get_tx_version, psbt_get_locktime,
                     psbt_get_fallback_locktime, psbt_has_fallback_locktime,
                     psbt_clear_fallback_locktime, psbt_get_tx_modifiable_flags]:
            self._throws(func, p)  # v0 unsupported
        self._throws(psbt_set_tx_version, p, 2)           # v0 unsupported
        self._throws(psbt_set_fallback_locktime, p, 3)    # v0 unsupported
        self._throws(psbt_clear_fallback_locktime, p)     # v0 unsupported
        self._throws(psbt_set_tx_modifiable_flags, p, 1)  # v0 unsupported

    def test_global_v2(self):
        """Test the global fields of a v2 PSBT"""
        p = self.v2
        self.assertEqual(psbt_get_version(p), WALLY_PSBT_VERSION_2)
        self.assertEqual(psbt_is_elements(p), 0)
        self.assertEqual(psbt_get_num_inputs(p), 1)
        self.assertEqual(psbt_get_num_outputs(p), 1)
        self._throws(psbt_get_global_tx, p)                    # v2 unsupported
        self._throws(psbt_set_global_tx, p, self.spending_tx)  # v2 unsupported

        # V2: Global Tx Version
        self.assertEqual(psbt_get_tx_version(p), 2)
        self._throws(psbt_set_tx_version, None, 2)  # Null PSBT
        self._throws(psbt_set_tx_version, p, 1)     # Must be >= 2
        self._try_get_set_global_int(psbt_set_tx_version, None,
                                     psbt_get_tx_version, p, 3)
        psbt_set_tx_version(p, 2)  # Restore the default

        # V2: Fallback Locktime
        self._try_get_set_global_int(psbt_set_fallback_locktime,
                                     psbt_clear_fallback_locktime,
                                     psbt_get_fallback_locktime, p, 3)
        self.assertEqual(psbt_has_fallback_locktime(p), 0)  # Cleared by the above
        self.assertEqual(psbt_get_fallback_locktime(p), 0)  # Not set
        psbt_set_fallback_locktime(p, 0xfffffffd)
        self.assertEqual(psbt_has_fallback_locktime(p), 1)
        self._throws(psbt_set_fallback_locktime, None, 3)  # Null PSBT
        self._throws(psbt_clear_fallback_locktime, None)   # Null PSBT
        # With no per-input lock times, the fallback is the PSBT locktime
        self.assertEqual(psbt_get_locktime(p), 0xfffffffd)
        self._throws(psbt_get_locktime, None)  # Null PSBT

        # V2: Modifiable flags
        self._throws(psbt_set_tx_modifiable_flags, None, 1)  # Null PSBT
        self._throws(psbt_set_tx_modifiable_flags, p, 255)  # Invalid value
        self._throws(psbt_get_tx_modifiable_flags, None)    # Null PSBT
        self._try_get_set_global_int(psbt_set_tx_modifiable_flags, None,
                                     psbt_get_tx_modifiable_flags, p, 1)

    def test_global_pset(self):
        """Test the global fields of a PSET"""
        if not is_elements_build():
            self.skipTest('Not applicable for non-elements builds')
        p = self.pset
        self.assertEqual(psbt_get_version(p), WALLY_PSBT_VERSION_2)
        self.assertEqual(psbt_is_elements(p), 1)
        self.assertEqual(psbt_get_num_inputs(p), 1)
        self.assertEqual(psbt_get_num_outputs(p), 1)

        # The v2 global fields also apply to PSETs
        self._try_get_set_global_int(psbt_set_fallback_locktime,
                                     psbt_clear_fallback_locktime,
                                     psbt_get_fallback_locktime, p, 3)
        self._try_get_set_global_int(psbt_set_tx_modifiable_flags, None,
                                     psbt_get_tx_modifiable_flags, p, 1)

        # PSET: Genesis blockhash
        genesis = sha256(b'genesis_blockhash')
        self._throws(psbt_set_global_genesis_blockhash, None, genesis)     # Null PSBT
        self._throws(psbt_set_global_genesis_blockhash, p, None)           # Null blockhash
        self._throws(psbt_set_global_genesis_blockhash, p, genesis[:-1])   # Bad length
        self._throws(psbt_set_global_genesis_blockhash, self.v0, genesis)  # Not a PSET
        self._throws(psbt_get_global_genesis_blockhash, self.v0)  # Not a PSET
        self._throws(psbt_has_global_genesis_blockhash, self.v0)  # Not a PSET
        self.assertEqual(psbt_has_global_genesis_blockhash(p), 0)
        self.assertEqual(psbt_get_global_genesis_blockhash(p), b'')  # Not set
        psbt_set_global_genesis_blockhash(p, genesis)
        self.assertEqual(psbt_has_global_genesis_blockhash(p), 1)
        self._throws(psbt_has_global_genesis_blockhash, None)  # Null PSBT
        self._throws(psbt_get_global_genesis_blockhash, None)  # Null PSBT
        self.assertEqual(psbt_get_global_genesis_blockhash(p), genesis)
        self._round_trip(p)
        self.assertEqual(psbt_get_global_genesis_blockhash(p), genesis)
        psbt_set_global_genesis_blockhash(p, bytearray(WALLY_TXHASH_LEN))  # Un-set
        self.assertEqual(psbt_has_global_genesis_blockhash(p), 0)

        # PSET: Elements transaction modifiable flags
        # Bit 0 is reserved: it is ignored and not serialized
        self._throws(psbt_set_pset_modifiable_flags, None, 1)     # Null PSBT
        self._throws(psbt_set_pset_modifiable_flags, p, 255)      # Invalid value
        self._throws(psbt_set_pset_modifiable_flags, self.v0, 1)  # Not a PSET
        self._throws(psbt_get_pset_modifiable_flags, self.v0)     # Not a PSET
        self._throws(psbt_get_pset_modifiable_flags, None)        # Null PSBT
        psbt_set_pset_modifiable_flags(p, 1)
        self.assertEqual(psbt_get_pset_modifiable_flags(p), 0)  # Reserved bit ignored
        self._round_trip(p)

        # Scalar offsets
        scalars = map_init(1, None)
        map_add(scalars, self.e.scalar_offset, None)
        self._try_get_set_global_map(psbt_set_global_scalars,
                                     psbt_get_global_scalars_size,
                                     psbt_get_global_scalar,
                                     psbt_find_global_scalar,
                                     p, scalars, self.e.scalar_offset)
        self._throws(psbt_set_global_scalars, self.v0, scalars)  # Not a PSET
        self._throws(psbt_get_global_scalars_size, self.v0)  # Not a PSET
        self.assertEqual(psbt_get_global_scalar(p, 0), self.e.scalar_offset)
        self._throws(psbt_get_global_scalar, p, 1)  # Invalid index
        self.assertEqual(psbt_find_global_scalar(p, sha256(b'other')), 0)  # Not found
        self._round_trip(p)
        self.assertEqual(psbt_get_global_scalars_size(p), 1)
        # Adding a scalar to the PSBTs own map
        psbt_set_global_scalars(p, map_init(0, None))
        self._throws(psbt_add_global_scalar, None, self.e.scalar_offset)     # Null PSBT
        self._throws(psbt_add_global_scalar, p, None)                        # Null scalar
        self._throws(psbt_add_global_scalar, p, self.e.scalar_offset[:-1])   # Bad length
        self._throws(psbt_add_global_scalar, self.v0, self.e.scalar_offset)  # Not a PSET
        psbt_add_global_scalar(p, self.e.scalar_offset)
        self.assertEqual(psbt_get_global_scalars_size(p), 1)
        self.assertEqual(psbt_get_global_scalar(p, 0), self.e.scalar_offset)

    def test_serialization(self):
        """Test parsing and serializing existing PSBTs"""
        samples = [(V0, 0, False), (V2, 2, False)]
        if is_elements_build():
            samples.append((PSET, 2, True))  # PSETs only parse with Elements
        for sample, version, is_pset in samples:
            p = psbt_from_base64(sample)
            self.assertEqual(psbt_get_version(p), version)
            self.assertEqual(psbt_is_elements(p), 1 if is_pset else 0)
            self.assertEqual(psbt_get_num_inputs(p), 1)
            self.assertEqual(psbt_get_num_outputs(p), 1)
            # Converting to base64 and bytes should round trip
            self.assertEqual(psbt_to_base64(p, 0), sample)
            self.assertEqual(psbt_to_base64(psbt_from_base64_n(sample, len(sample), 0), 0), sample)
            self._round_trip(p)
            self._throws(psbt_to_base64, None, 0)    # Null PSBT
            self._throws(psbt_to_base64, p, 0xff)    # Unknown flags
            self._throws(psbt_to_bytes, None, 0)     # Null PSBT
            self._throws(psbt_to_bytes, p, 0xff)     # Unknown flags
            self._throws(psbt_from_base64, 'zzz')    # Invalid base64
            self._throws(psbt_from_bytes, b'junk')   # Invalid PSBT
            # Combining with ourselves shouldn't change the PSBT
            psbt_combine(p, p)
            self.assertEqual(psbt_to_base64(p, 0), sample)
            self._throws(psbt_combine, None, p)      # Null PSBT
            self._throws(psbt_combine, p, None)      # Null source PSBT
            # Combining with a PSBT of another version is rejected
            self._throws(psbt_combine, p, self.v0 if version else self.v2)
            # Cloning shouldn't change the PSBT
            self._throws(psbt_clone, None, 0)  # Null PSBT
            self._throws(psbt_clone, p, 0xff)  # Invalid flags
            clone = psbt_clone(p, 0)
            self.assertEqual(psbt_to_base64(clone, 0), sample)
            # Combining a clone with the original gives the same PSBT
            psbt_combine_ex(clone, 0, p)
            self.assertEqual(psbt_to_base64(clone, 0), sample)
            self._throws(psbt_combine_ex, clone, 0xff, p)  # Unknown flags
        # Parsing rejects a PSBT whose non-witness UTXO does not match the
        # output its input spends.
        for p in [self.v2, self.v0]: # v2 checks its input, v0 the global tx
            good = psbt_to_bytes(p, 0)
            self.assertEqual(good.count(self.funding_txid), 1)
            # prevout txid does not match
            self._throws(psbt_from_bytes,
                         good.replace(self.funding_txid, sha256(b'other')), 0)
            # all-zero prevout txid does not match and is not updated
            self._throws(psbt_from_bytes,
                         good.replace(self.funding_txid, bytes(32)), 0)
        # The prevout output index must exist in the UTXO.
        good = psbt_to_bytes(self.v2, 0)
        index_key = b'\x01\x0f\x04'  # PSBT_IN_OUTPUT_INDEX
        index_field = index_key + (0).to_bytes(4, 'little')
        self.assertEqual(good.count(index_field), 1)
        self._throws(psbt_from_bytes,
                     good.replace(index_field, index_key + (2).to_bytes(4, 'little')), 0)

    def test_versions(self):
        """Test converting PSBTs between versions"""
        self._throws(psbt_set_version, None, 0, 0)     # Null PSBT
        self._throws(psbt_set_version, self.v2, 0xff, 0)  # Unknown flags
        self._throws(psbt_set_version, self.v2, 0, 3)    # Unknown version
        # Upgrading v0 to v2 moves the global tx data into the PSBT inputs
        v0 = psbt_clone(self.v0, 0)
        psbt_set_version(v0, 0, 2)
        self.assertEqual(psbt_get_version(v0), WALLY_PSBT_VERSION_2)
        self.assertEqual(psbt_get_input_previous_txid(v0, 0), self.funding_txid)
        self.assertEqual(psbt_get_input_output_index(v0, 0), 0)
        self._round_trip(v0)
        # Downgrade v2 to v0: the PSBT gains a global tx
        v2 = psbt_clone(self.v2, 0)
        psbt_set_version(v2, 0, 0)
        self.assertEqual(psbt_get_version(v2), WALLY_PSBT_VERSION_0)
        self.assertEqual(tx_to_hex(psbt_get_global_tx(v2), 0),
                         tx_to_hex(self.spending_tx, 0))
        # Downgrading a PSET is not supported
        if is_elements_build():
            self._throws(psbt_set_version, self.pset, 0, 0)

    def test_unique_id(self):
        """Test computing the unique ID of a PSBT"""
        psbt = psbt_from_base64(V0)
        psbt2 = psbt_from_base64(V2)
        psbt_set_fallback_locktime(psbt2, 0xfffffffd)
        self._throws(psbt_get_id, None, 0)      # NULL PSBT
        self._throws(psbt_get_id, psbt, 0xff)   # Unknown flags
        self._throws(psbt_get_id, psbt2, 0xff)  # Unknown flags, v2
        for p, flags, expected_id in [
            (psbt,  0x0, 'b8fa752b60d37a5f9087acbc26fe5128dc7bde4afebb94d4f5729023b31ccbf5'),
            (psbt,  0x1, 'd6929da93f26bba9aac07e6a102417c908793442aa204cdee14b12688fd23300'),
            (psbt,  0x2, 'b8fa752b60d37a5f9087acbc26fe5128dc7bde4afebb94d4f5729023b31ccbf5'),
            (psbt,  0x3, 'd6929da93f26bba9aac07e6a102417c908793442aa204cdee14b12688fd23300'),
            (psbt2, 0x0, '64776fede82963c61511d2591e341b66dd2bc1886cb4994cdebb62bf30034cc5'),
            (psbt2, 0x1, '64776fede82963c61511d2591e341b66dd2bc1886cb4994cdebb62bf30034cc5'),
            (psbt2, 0x2, '5002d028b68221039a99886442ca0b6459de328306199fa047e247847f444eb1'),
            (psbt2, 0x3, '5002d028b68221039a99886442ca0b6459de328306199fa047e247847f444eb1')
        ]:
            self.assertEqual(hex_from_bytes(psbt_get_id(p, flags)), expected_id)

    #
    # Input fields
    #
    def _check_input_utxo(self, p, spending_tx, funding_tx, funding_out):
        """Test the UTXO fields of an input"""
        funding_txid = tx_get_txid(funding_tx)
        # Non-witness UTXO: the transaction the input spends
        self._throws(psbt_set_input_utxo, p, 0, spending_tx)  # Not the prevout tx
        self._try_set(psbt_set_input_utxo, p, funding_tx)
        self.assertEqual(psbt_get_input_utxo(p, 0), None)  # Un-set by _try_set
        self._try_invalid(psbt_get_input_utxo, p)
        psbt_set_input_utxo(p, 0, funding_tx)
        self.assertEqual(tx_get_txid(psbt_get_input_utxo(p, 0)), funding_txid)
        # Witness UTXO: the output the input spends
        self._try_set(psbt_set_input_witness_utxo, p, funding_out)
        self.assertEqual(psbt_get_input_witness_utxo(p, 0), None)  # Un-set by _try_set
        self._try_invalid(psbt_get_input_witness_utxo, p)
        # Setting the witness UTXO from the output of a transaction
        self._throws(psbt_set_input_witness_utxo_from_tx, None, 0, funding_tx, 0)
        self._throws(psbt_set_input_witness_utxo_from_tx, p, 1, funding_tx, 0)
        self._throws(psbt_set_input_witness_utxo_from_tx, p, 0, funding_tx, 2)
        psbt_set_input_witness_utxo_from_tx(p, 0, funding_tx, 0)
        self.check_txout(psbt_get_input_witness_utxo(p, 0), funding_out)
        # 'best' UTXO: the witness UTXO if present, else the non-witness UTXO
        self._try_invalid(psbt_get_input_best_utxo, p)
        other_out = tx_output_init(VALUE + 1, P2WPKH)
        if psbt_is_elements(p):
            # A PSET witness UTXO must match the non-witness UTXO present
            self._throws(psbt_set_input_witness_utxo, p, 0, other_out)
            psbt_set_input_witness_utxo(p, 0, funding_out)
            self.check_txout(psbt_get_input_best_utxo(p, 0), funding_out)
        else:
            psbt_set_input_witness_utxo(p, 0, other_out)
            self.check_txout(psbt_get_input_best_utxo(p, 0), other_out)
        psbt_set_input_witness_utxo(p, 0, None)
        self.check_txout(psbt_get_input_best_utxo(p, 0), funding_out)
        psbt_set_input_utxo(p, 0, None)
        self.assertEqual(psbt_get_input_best_utxo(p, 0), None)  # No UTXO present
        # Restore the UTXOs for any checks that follow
        psbt_set_input_utxo(p, 0, funding_tx)
        psbt_set_input_witness_utxo(p, 0, funding_out)
        # The signature type is derived from the output being spent
        self.assertEqual(psbt_get_input_signature_type(p, 0), WALLY_SIGTYPE_SW_V0)
        self._throws(psbt_get_input_signature_type, None, 0)  # Null PSBT
        self._throws(psbt_get_input_signature_type, p, 1)     # Invalid index
        # The script to sign is the script of the output being spent
        self.assertEqual(psbt_get_input_signing_script_len(p, 0), len(P2WPKH))
        self.assertEqual(psbt_get_input_signing_script(p, 0), P2WPKH)
        self._throws(psbt_get_input_signing_script, None, 0)  # Null PSBT
        self._throws(psbt_get_input_signing_script, p, 1)     # Invalid index
        self._throws(psbt_get_input_signing_script_len, None, 0)  # Null PSBT
        self._throws(psbt_get_input_signing_script_len, p, 1)     # Invalid index

        # scriptCode for P2WPKH is the P2PKH script of its witness program
        scriptcode = psbt_get_input_scriptcode(p, 0, P2WPKH)
        self.assertEqual(len(scriptcode),
                         psbt_get_input_scriptcode_len(p, 0, P2WPKH))
        self.assertEqual(scriptcode,
                         scriptpubkey_p2pkh_from_bytes(P2WPKH[2:], 0))
        self._throws(psbt_get_input_scriptcode, None, 0, P2WPKH)  # Null PSBT
        self._throws(psbt_get_input_scriptcode, p, 1, P2WPKH)     # Invalid index
        self._throws(psbt_get_input_scriptcode_len, None, 0, P2WPKH)  # Null PSBT
        self._throws(psbt_get_input_scriptcode_len, p, 1, P2WPKH)     # Invalid index
        # The signature hash is taken over the transaction the PSBT signs
        sighash = psbt_get_input_signature_hash(p, 0, spending_tx,
                                                scriptcode, 0)
        self.assertEqual(len(sighash), SHA256_LEN)
        self._throws(psbt_get_input_signature_hash,
                     None, 0, spending_tx, scriptcode, 0)  # Null PSBT
        self._throws(psbt_get_input_signature_hash,
                     p, 1, spending_tx, scriptcode, 0)     # Invalid index

    def _check_input_fields(self, p, spending_tx, funding_tx, funding_out):
        """Test the input fields common to v0, v2 and PSET PSBTs"""
        self._check_input_utxo(p, spending_tx, funding_tx, funding_out)

        for field in ['redeem_script', 'witness_script', 'final_scriptsig']:
            setfn, getfn, lenfn, hasfn, clearfn = accessors('input', field)
            self._try_get_set_bytes(setfn, getfn, lenfn, p, getattr(self, field))
            self._throws(setfn, p, 0, b'')  # Empty values are not allowed

        self._try_set(psbt_set_input_final_witness, p, self.witness)
        self.assertEqual(psbt_get_input_final_witness(p, 0), None)  # Un-set by _try_set
        self._try_invalid(psbt_get_input_final_witness, p)
        psbt_set_input_final_witness(p, 0, self.witness)
        self.assertEqual(tx_witness_stack_get_num_items(psbt_get_input_final_witness(p, 0)), 2)

        # Keypaths
        keypaths = map_keypath_public_key_init(1)
        map_keypath_add(keypaths, self.pubkey, self.fingerprint, self.path)
        self.check_keypath(keypaths, self.master, self.derived, self.pubkey,
                           self.fingerprint, self.path)
        self._try_get_set_map(psbt_set_input_keypaths,
                              psbt_get_input_keypaths_size,
                              psbt_get_input_keypath_len,
                              psbt_get_input_keypath,
                              psbt_find_input_keypath,
                              p, keypaths, self.pubkey, BAD_MAP)
        # Adding keypaths to the PSBTs own map
        psbt_set_input_keypaths(p, 0, map_init(0, None))
        for bad_args in [
            (None, 0, self.pubkey,        self.fingerprint, self.path),
            (p,    1, self.pubkey,        self.fingerprint, self.path),
            (p,    0, None,               self.fingerprint, self.path),
            (p,    0, self.redeem_script, self.fingerprint, self.path),
            (p,    0, self.pubkey,        None,             self.path),
            (p,    0, self.pubkey,        self.sig,         self.path),
        ]:
            self._throws(psbt_add_input_keypath, *bad_args)
        psbt_add_input_keypath(p, 0, self.pubkey, self.fingerprint, self.path)
        self.assertEqual(psbt_get_input_keypaths_size(p, 0), 1)
        self.assertEqual(psbt_find_input_keypath(p, 0, self.pubkey), 1)
        # The key in the keypath map, derived from the master key
        key = psbt_get_input_bip32_key_from(p, 0, 0, 0, self.master)
        self.assertEqual(bip32_key_get_pub_key(key), self.pubkey)
        self.assertEqual(psbt_get_input_bip32_key_from(p, 0, 1, 0, self.master), None)
        self._throws(psbt_get_input_bip32_key_from, None, 0, 0, 0, self.master)  # Null PSBT
        self._throws(psbt_get_input_bip32_key_from, p, 1, 0, 0, self.master)     # Bad index
        self._round_trip(p)
        # Taproot keypaths use 32 byte x-only pubkeys. They are stored in a
        # separate map which has no getter, so the keypath size is unchanged
        self._throws(psbt_add_input_taproot_keypath, p, 0, 0, self.pubkey, None,
                     self.fingerprint, self.path)  # Not x-only
        psbt_add_input_taproot_keypath(p, 0, 0, self.xonly_pubkey, None,
                                       self.fingerprint, self.path)
        self.assertEqual(psbt_get_input_keypaths_size(p, 0), 1)
        self._round_trip(p)

        # Signatures
        signatures = map_init(0, None)
        map_add(signatures, self.pubkey, self.sig)
        self.assertEqual(map_find(signatures, self.pubkey), 1)
        self._try_get_set_map(psbt_set_input_signatures,
                              psbt_get_input_signatures_size,
                              psbt_get_input_signature_len,
                              psbt_get_input_signature,
                              psbt_find_input_signature,
                              p, signatures, self.pubkey, BAD_MAP)
        # Adding signatures to the PSBTs own map
        empty_signatures = map_init(0, None)
        for bad_args in [
            (None, 0, self.pubkey,        self.sig),     # Null PSBT
            (p,    1, self.pubkey,        self.sig),     # Invalid index
            (p,    0, None,               self.sig),     # Null pubkey
            (p,    0, self.redeem_script, self.sig),     # Bad pubkey
            (p,    0, self.pubkey,        None),         # Null signature
            (p,    0, self.pubkey,        self.pubkey),  # Bad signature
            (p,    0, self.pubkey,        self.sig_0),   # Bad sighash
        ]:
            self._throws(psbt_add_input_signature, *bad_args)

        psbt_set_input_signatures(p, 0, empty_signatures)
        self.assertEqual(psbt_get_input_signatures_size(p, 0), 0)
        # The signature must match the sighash selected for the input
        psbt_set_input_sighash(p, 0, WALLY_SIGHASH_SINGLE)
        self._throws(psbt_add_input_signature, p, 0, self.pubkey, self.sig)  # Incompatible sighash
        psbt_set_input_sighash(p, 0, 0x0)
        psbt_add_input_signature(p, 0, self.pubkey, self.sig)                # Compatible
        self.assertEqual(psbt_get_input_signatures_size(p, 0), 1)
        psbt_set_input_signatures(p, 0, empty_signatures)
        # The type of the added signature updates the modifiable flags of v2
        if psbt_get_version(p) != WALLY_PSBT_VERSION_0:
            for sig, modflags in [
                (self.sig,      0),                         # ALL -> Neither are modifiable
                (self.sig_none, WALLY_PSBT_TXMOD_OUTPUTS),  # NONE -> Outputs remain modifiable
                (self.sig_acp,  WALLY_PSBT_TXMOD_INPUTS),   # ANYONECANPAY -> Inputs remain modifiable
                # SINGLE | ANYONECANPAY -> Inputs remain modifiable and SINGLE flags set
                (self.sig_sacp, TXMOD_INP_SINGLE),
            ]:
                psbt_set_input_signatures(p, 0, empty_signatures)
                psbt_set_tx_modifiable_flags(p, TXMOD_BOTH)
                psbt_add_input_signature(p, 0, self.pubkey, sig)
                self.assertEqual(psbt_get_tx_modifiable_flags(p), modflags)
            psbt_set_input_signatures(p, 0, empty_signatures)
            psbt_set_tx_modifiable_flags(p, TXMOD_BOTH)
        # FIXME: the setter accepts any value, so 0x100 cannot be used as
        # an invalid_value here
        self._try_get_set_int(psbt_set_input_sighash, None,
                              psbt_get_input_sighash, None, p, 0xff)
        psbt_set_input_sighash(p, 0, 0)  # Un-set for the checks that follow

        # Taproot signatures and internal keys
        for sig_type in [self.sig_tap_default, self.sig_tap_all, self.sig_tap_single]:
            psbt_set_input_taproot_signature(p, 0, sig_type)
            self.assertEqual(psbt_get_input_taproot_signature(p, 0), sig_type)
        self._try_get_set_bytes(psbt_set_input_taproot_signature,
                                psbt_get_input_taproot_signature,
                                psbt_get_input_taproot_signature_len,
                                p, self.sig_tap_default)
        self.assertEqual(psbt_get_input_taproot_signature_len(p, 0), len(self.sig_tap_default))
        self._throws(psbt_set_input_taproot_signature, p, 0, self.sig_tap_default[:-1])   # Too short
        self._throws(psbt_set_input_taproot_signature, p, 0, self.sig_tap_all + b'\0\0')  # Too long
        self._try_get_set_bytes(psbt_set_input_taproot_internal_key,
                                psbt_get_input_taproot_internal_key,
                                psbt_get_input_taproot_internal_key_len,
                                p, self.xonly_pubkey)
        self.assertEqual(psbt_get_input_taproot_internal_key_len(p, 0), len(self.xonly_pubkey))
        self._throws(psbt_set_input_taproot_internal_key, p, 0, self.pubkey)  # Not x-only

        # Unknowns
        unknowns = map_init(1, None)
        unknown_key = sha256(b'unknown_key')
        map_add(unknowns, unknown_key, self.fingerprint)
        self.assertEqual(map_find(unknowns, unknown_key), 1)
        self._try_get_set_map(psbt_set_input_unknowns,
                              psbt_get_input_unknowns_size,
                              psbt_get_input_unknown_len,
                              psbt_get_input_unknown,
                              psbt_find_input_unknown,
                              p, unknowns, unknown_key)

        # Finding the UTXO an input spends by txid and output index
        funding_txid = tx_get_txid(funding_tx)
        for txhash, out_idx, expected in [
            (funding_txid, 2,                    0),  # vout not found
            (sha256(b'other'),  0,               0),  # txid not found
            (funding_txid, 0,                    1)   # Found
        ]:
            ret = psbt_find_input_spending_utxo(p, txhash, out_idx)
            self.assertEqual(ret, expected)
        self._throws(psbt_find_input_spending_utxo, None, self.funding_txid, 0)
        self._throws(psbt_find_input_spending_utxo, p, self.funding_txid[:-1], 0)

    def test_input_v0(self):
        """Test the input fields of a v0 PSBT"""
        p = self.v0
        self._check_input_fields(p, self.spending_tx, self.funding_tx, self.funding_out)
        # Fields that only exist for v2 PSBTs
        for field, value in [
            ('previous_txid', self.funding_txid),
            ('output_index', 1),
            ('sequence', 1),
            ('required_locktime', 1),
            ('required_lockheight', 1)
        ]:
            setfn, getfn, lenfn, hasfn, clearfn = accessors('input', field)
            self._throws(setfn, p, 0, value)  # v0 unsupported
            if clearfn:
                self._throws(clearfn, p, 0)   # v0 unsupported
            if hasfn:
                self._throws(hasfn, p, 0)     # v0 unsupported
        for func in [psbt_get_input_required_locktime,
                     psbt_get_input_required_lockheight]:
            self._throws(func, p, 0)          # v0 unsupported
        # For v0 PSBTs, fetching the previous txid, output index and sequence
        # returns the values from the global tx; setting them is unsupported.
        self.assertEqual(psbt_get_input_previous_txid(p, 0), self.funding_txid)
        self.assertEqual(psbt_get_input_output_index(p, 0), 0)
        self.assertEqual(psbt_get_input_sequence(p, 0), 0xfffffffe)

    def test_input_v2(self):
        """Test the input fields of a v2 PSBT"""
        p = self.v2
        self._check_input_fields(p, self.spending_tx, self.funding_tx, self.funding_out)

        # V2: Previous txid
        self._throws(psbt_set_input_previous_txid, p, 0, self.sig)  # Bad length
        self._try_get_set_bytes(psbt_set_input_previous_txid,
                                psbt_get_input_previous_txid,
                                None, p, self.funding_txid, mandatory=True)

        # V2: Output Index
        self._try_get_set_int(psbt_set_input_output_index, None,
                              psbt_get_input_output_index, None, p, 1)
        # The index must be an output of the UTXO set on the input
        self._throws(psbt_set_input_output_index, p, 0, 2)  # Past the UTXO's outputs
        # With no UTXO the index can be set freely, and the UTXO is then
        # rejected because it has no such output
        bad = psbt_clone(p, 0)
        psbt_set_input_utxo(bad, 0, None)
        psbt_set_input_output_index(bad, 0, 2)
        self._throws(psbt_set_input_utxo, bad, 0, self.funding_tx)

        # V2: Sequence
        self._try_get_set_int(psbt_set_input_sequence, psbt_clear_input_sequence,
                              psbt_get_input_sequence, None, p, 1234)
        # If no sequence is present, it defaults to final
        psbt_clear_input_sequence(p, 0)
        self.assertEqual(psbt_get_input_sequence(p, 0), 0xffffffff)

        # V2: Required Lock Height/Time
        heightfns = (psbt_get_input_required_lockheight, psbt_set_input_required_lockheight,
            psbt_has_input_required_lockheight, psbt_clear_input_required_lockheight)
        timefns = (psbt_get_input_required_locktime, psbt_set_input_required_locktime,
            psbt_has_input_required_locktime, psbt_clear_input_required_locktime)
        for g_fn, s_fn, h_fn, c_fn, v in [(*heightfns, 1234), (*timefns, 500000001)]:
            self._throws(s_fn, p, 0, 0)       # Zero value
            self._try_get_set_int(s_fn, c_fn, g_fn, h_fn, p, v)

        # The PSBT locktime is the highest lock of all of its inputs
        psbt_set_input_required_locktime(p, 0, 500000001)
        self.assertEqual(psbt_get_locktime(p), 500000001)
        psbt_set_input_required_lockheight(p, 0, 1234)
        # A lock height is used when an input has both types of lock
        self.assertEqual(psbt_get_locktime(p), 1234)
        psbt_clear_input_required_lockheight(p, 0)
        self.assertEqual(psbt_get_locktime(p), 500000001)
        psbt_clear_input_required_locktime(p, 0)
        # With no input locks, the fallback locktime is used
        self.assertEqual(psbt_get_locktime(p), 600)

    def test_input_pset(self):
        """Test the input fields of a PSET"""
        if not is_elements_build():
            self.skipTest('Not applicable for non-elements builds')
        p = self.pset
        e = self.e
        # The utxo checks attach outputs with no commitment for the input's
        # explicit proofs to verify against, so they are set aside here. The
        # restore below relies on the setters accepting a missing proof.
        value = psbt_get_input_amount(p, 0)
        value_proof = psbt_get_input_amount_rangeproof(p, 0)
        asset = psbt_get_input_asset(p, 0)
        asset_proof = psbt_get_input_asset_surjectionproof(p, 0)
        psbt_clear_input_amount(p, 0)
        psbt_clear_input_asset(p, 0)
        self._check_input_fields(p, self.e_spending_tx, self.e_funding_tx, self.e_funding_out)
        psbt_set_input_amount(p, 0, value)
        psbt_set_input_amount_rangeproof(p, 0, value_proof)
        psbt_set_input_asset(p, 0, asset)
        psbt_set_input_asset_surjectionproof(p, 0, asset_proof)
        # The v2 input fields also apply to PSETs
        self._try_get_set_bytes(psbt_set_input_previous_txid,
                                psbt_get_input_previous_txid,
                                None, p, self.e_funding_txid, mandatory=True)

        # PSET: Explicit amount/issuance amount/inflation keys/pegin amount
        for setfn, clearfn, getfn, hasfn in [
            (psbt_set_input_amount, psbt_clear_input_amount,
             psbt_get_input_amount, psbt_has_input_amount),
            (psbt_set_input_issuance_amount, None,
             psbt_get_input_issuance_amount, None),
            (psbt_set_input_inflation_keys, None,
             psbt_get_input_inflation_keys, None),
            (psbt_set_input_pegin_amount, None,
             psbt_get_input_pegin_amount, None)
        ]:
            self._try_get_set_int(setfn, clearfn, getfn, hasfn, p, VALUE)

        # Explicit amount
        self._throws(psbt_clear_input_amount, p, 1)       # Invalid index
        psbt_clear_input_amount(p, 0)
        # An explicit amount can only be set if the UTXO amount is not explicit.
        psbt_clear_input_asset(p, 0)
        explicit_out = tx_elements_output_init(P2WPKH, b'\x01' + e.asset,
                                               tx_confidential_value_from_satoshi(VALUE))
        # A witness UTXO must match the non-witness UTXO, so remove the latter
        psbt_set_input_utxo(p, 0, None)
        for txout, is_ok in [
            (None,                True),  # Missing, OK
            (self.funding_out,    True),  # No UTXO value, OK
            (self.e_funding_out,  True),  # Confidential UTXO value, OK
            (explicit_out,        False)  # Explicit UTXO value, Not allowed
        ]:
            # Set the amount when the UTXO is present
            psbt_set_input_witness_utxo(p, 0, txout)
            if is_ok:
                psbt_set_input_amount(p, 0, 1234)
            else:
                self._throws(psbt_set_input_amount, p, 0, 1234)
            # Set the UTXO when the amount is present
            psbt_clear_input_amount(p, 0)
            psbt_set_input_witness_utxo(p, 0, None)
            psbt_set_input_amount(p, 0, 1234)
            if is_ok:
                psbt_set_input_witness_utxo(p, 0, txout)
            else:
                self._throws(psbt_set_input_witness_utxo, p, 0, txout)
            psbt_clear_input_amount(p, 0)
            psbt_set_input_witness_utxo(p, 0, None)
        # Restore the UTXOs and the explicit proofs
        psbt_set_input_utxo(p, 0, self.e_funding_tx)
        psbt_set_input_witness_utxo(p, 0, self.e_funding_out)
        psbt_set_input_amount(p, 0, VALUE)

        # PSET: commitments, proofs, issuance and pegin fields. These are
        # tested on a clone as they are only valid in groups, so setting or
        # clearing one on its own can make the PSET unparseable.
        p2 = psbt_clone(p, 0)
        cases = [
            ('amount_rangeproof',                   e.explicit_rangeproof,   b''),
            ('asset',                               e.asset,                 e.asset[:-1]),
            ('asset_surjectionproof',               e.explicit_surjectionproof, b''),
            ('issuance_amount_commitment',          e.value_commitment,      e.value_commitment[:-1]),
            ('issuance_amount_rangeproof',          e.explicit_rangeproof,   b''),
            ('issuance_blinding_nonce',             e.nonce_hash,            e.nonce_hash[:-1]),
            ('issuance_asset_entropy',              ENTROPY,                 e.asset[:-1]),
            ('issuance_amount_blinding_rangeproof', e.rangeproof,            b''),
            ('pegin_claim_script',                  P2WPKH,                  b''),
            ('pegin_genesis_blockhash',             sha256(b'genesis'),      P2WPKH),
            ('pegin_txout_proof',                   sha256(b'txout_proof'),  b''),
            ('inflation_keys_commitment',           e.value_commitment,      e.value_commitment[:-1]),
            ('inflation_keys_rangeproof',           e.explicit_rangeproof,   b''),
            ('inflation_keys_blinding_rangeproof',  e.rangeproof,            b''),
            ('utxo_rangeproof',                     e.rangeproof,            b''),
        ]
        self._try_pset_fields('input', p, p2, cases)

        # Issuance and pegin data round-trips when given in complete groups
        psbt_set_input_issuance_amount(p, 0, VALUE)
        psbt_set_input_issuance_amount_commitment(p, 0, e.value_commitment)
        psbt_set_input_issuance_amount_rangeproof(p, 0, e.explicit_rangeproof)
        psbt_set_input_issuance_blinding_nonce(p, 0, e.nonce_hash)
        psbt_set_input_issuance_asset_entropy(p, 0, ENTROPY)
        self._round_trip(p)
        psbt_set_input_pegin_amount(p, 0, VALUE)
        psbt_set_input_pegin_genesis_blockhash(p, 0, sha256(b'genesis'))
        psbt_set_input_pegin_claim_script(p, 0, P2WPKH)
        psbt_set_input_pegin_txout_proof(p, 0, sha256(b'txout_proof'))
        self._round_trip(p)
        psbt_set_input_inflation_keys(p, 0, VALUE)
        psbt_set_input_inflation_keys_commitment(p, 0, e.value_commitment)
        psbt_set_input_inflation_keys_rangeproof(p, 0, e.explicit_rangeproof)
        psbt_set_input_inflation_keys_blinding_rangeproof(p, 0, e.rangeproof)
        self._round_trip(p)

    def test_pset_explicit_values(self):
        """Test PSET explicit asset/value, their proofs and utxo validation"""
        if not is_elements_build():
            self.skipTest('Not applicable for non-elements builds')
        # The explicit value and asset of the input, and their proofs
        p = self.pset
        value = psbt_get_input_amount(p, 0)
        value_proof = psbt_get_input_amount_rangeproof(p, 0)
        asset = psbt_get_input_asset(p, 0)
        asset_proof = psbt_get_input_asset_surjectionproof(p, 0)
        witness_utxo = psbt_get_input_witness_utxo(p, 0)
        non_witness_utxo = psbt_get_input_utxo_alloc(p, 0)
        base64_in = psbt_to_base64(p, 0)

        def detached():
            """A copy of the input above, with neither UTXO attached"""
            p = psbt_from_base64(base64_in)
            psbt_set_input_utxo(p, 0, None)
            psbt_set_input_witness_utxo(p, 0, None)
            return p

        def mismatched(bad_value=False, bad_asset=False):
            """A detached input whose value and/or asset proof no longer matches"""
            p = detached()
            psbt_set_input_amount(p, 0, 21 * 10 ** 8 if bad_value else value)
            psbt_set_input_amount_rangeproof(p, 0, value_proof)
            # A different asset under the original surjection proof
            psbt_set_input_asset(p, 0, bytes(b + 1 for b in asset) if bad_asset else asset)
            psbt_set_input_asset_surjectionproof(p, 0, asset_proof)
            return p

        def halves():
            """Whether each explicit input field and its proof is set"""
            return (psbt_has_input_amount(p, 0),
                    psbt_get_input_amount_rangeproof_len(p, 0) > 0,
                    psbt_get_input_asset_len(p, 0) > 0,
                    psbt_get_input_asset_surjectionproof_len(p, 0) > 0)

        def set_pair(q):
            """Set the explicit value and asset of q, and their proofs"""
            psbt_set_input_amount(q, 0, value)
            psbt_set_input_amount_rangeproof(q, 0, value_proof)
            psbt_set_input_asset(q, 0, asset)
            psbt_set_input_asset_surjectionproof(q, 0, asset_proof)

        set_pair(p)
        self.assertEqual(halves(), (True,) * 4)
        self.assertEqual(psbt_to_base64(p, 0), base64_in)

        # Clearing either half of a pair clears the other
        for clearfn, expected in [
            (psbt_clear_input_amount,                 (False, False, True,  True)),
            (psbt_clear_input_amount_rangeproof,      (False, False, True,  True)),
            (psbt_clear_input_asset,                  (True,  True,  False, False)),
            (psbt_clear_input_asset_surjectionproof,  (True,  True,  False, False))
        ]:
            set_pair(p)
            clearfn(p, 0)
            self.assertEqual(halves(), expected)
            self._round_trip(p)

        # Setters are permissive: fields can be set in any order. Incomplete
        # pairs are dropped on serialize to avoid creating invalid output.
        for clearfn, setfn, half_value, getlenfn in (
                (psbt_clear_input_amount, psbt_set_input_amount_rangeproof,
                 value_proof, psbt_get_input_amount_rangeproof_len),
                (psbt_clear_input_asset_surjectionproof, psbt_set_input_asset,
                 asset, psbt_get_input_asset_len),
                (psbt_clear_input_asset, psbt_set_input_asset_surjectionproof,
                 asset_proof, psbt_get_input_asset_surjectionproof_len)):
            set_pair(p)
            clearfn(p, 0)  # Clears both halves of the pair
            setfn(p, 0, half_value)  # Leaves only one of them
            self._round_trip(p)
            reparsed = psbt_from_bytes(psbt_to_bytes(p, 0))
            self.assertEqual(getlenfn(reparsed, 0), 0,
                             f'{setfn.__name__} serialized a lone half of a pair')

        # A proof that does not verify against the UTXO being attached is
        # rejected. Each half is broken on its own, so neither check can be
        # satisfied by the other.
        for bad_value, bad_asset in ((True, False), (False, True)):
            self._throws(psbt_set_input_witness_utxo,
                         mismatched(bad_value, bad_asset), 0, witness_utxo)
            self._throws(psbt_set_input_utxo,
                         mismatched(bad_value, bad_asset), 0, non_witness_utxo)

        # The matching proofs are accepted, in either order.
        p = detached()
        psbt_set_input_witness_utxo(p, 0, witness_utxo)
        psbt_set_input_utxo(p, 0, non_witness_utxo)
        self.assertEqual(psbt_get_input_amount(p, 0), VALUE)
        self.assertEqual(psbt_to_base64(p, 0), base64_in)

        # An unproven explicit value (no proof at all) is not the UTXO setter's
        # to reject - parse and combine enforce the pairing - so attaching a
        # UTXO succeeds. Cloning is exempt too (a clone copies this same
        # input), so that also succeeds; combining the input elsewhere is what
        # fails, tested below.
        p = detached()
        psbt_clear_input_amount(p, 0)  # A reference input still holds one
        psbt_set_input_amount(p, 0, 21 * 10 ** 8)
        psbt_set_input_witness_utxo(p, 0, witness_utxo)
        self.assertEqual(psbt_get_input_amount(p, 0), 21 * 10 ** 8)
        self.assertEqual(psbt_get_input_amount(psbt_clone(p, 0), 0), 21 * 10 ** 8)
        # The value the combine must refuse is one it actually imports: a
        # destination with no value of its own, and a source whose unproven
        # value has no UTXO to be checked against.
        dst = detached()
        psbt_clear_input_amount(dst, 0)
        psbt_clear_input_asset(dst, 0)
        psbt_set_input_witness_utxo(dst, 0, witness_utxo)
        unproven = detached()
        psbt_clear_input_amount(unproven, 0)
        psbt_clear_input_asset(unproven, 0)
        psbt_set_input_amount(unproven, 0, 21 * 10 ** 8)
        self._throws(psbt_combine, dst, unproven)

        # Combining attaches the source's UTXO to a destination input that
        # already holds a proven pair with no UTXO of its own: the setter
        # checks against the output being attached, so this succeeds.
        dst = detached()
        psbt_combine(dst, psbt_from_base64(base64_in))
        self.assertEqual(psbt_get_input_amount(dst, 0), VALUE)
        self.assertEqual(psbt_to_base64(dst, 0), base64_in)

    #
    # Output fields
    #
    def _check_output_fields(self, p):
        """Test the output fields common to v0, v2 and PSET PSBTs"""
        for field in ['redeem_script', 'witness_script']:
            setfn, getfn, lenfn, hasfn, clearfn = accessors('output', field)
            self._try_get_set_bytes(setfn, getfn, lenfn, p, getattr(self, field))
            self._throws(setfn, p, 0, b'')  # Empty values are not allowed

        keypaths = map_keypath_public_key_init(1)
        map_keypath_add(keypaths, self.pubkey, self.fingerprint, self.path)
        self._try_get_set_map(psbt_set_output_keypaths,
                              psbt_get_output_keypaths_size,
                              psbt_get_output_keypath_len,
                              psbt_get_output_keypath,
                              psbt_find_output_keypath,
                              p, keypaths, self.pubkey, BAD_MAP)
        # Adding keypaths to the PSBTs own map
        psbt_set_output_keypaths(p, 0, map_init(0, None))
        for bad_args in [
            (None, 0, self.pubkey,        self.fingerprint, self.path),
            (p,    1, self.pubkey,        self.fingerprint, self.path),
            (p,    0, None,               self.fingerprint, self.path),
            (p,    0, self.redeem_script, self.fingerprint, self.path),
            (p,    0, self.pubkey,        self.sig,         self.path),
        ]:
            self._throws(psbt_add_output_keypath, *bad_args)
        psbt_add_output_keypath(p, 0, self.pubkey, self.fingerprint, self.path)
        self.assertEqual(psbt_get_output_keypaths_size(p, 0), 1)
        self._throws(psbt_add_output_taproot_keypath, p, 0, 0, self.pubkey, None,
                     self.fingerprint, self.path)  # Not x-only
        psbt_add_output_taproot_keypath(p, 0, 0, self.xonly_pubkey, None,
                                        self.fingerprint, self.path)
        # Taproot keypaths are stored in a separate map which has no getter
        self.assertEqual(psbt_get_output_keypaths_size(p, 0), 1)

        unknowns = map_init(1, None)
        unknown_key = sha256(b'unknown_key')
        map_add(unknowns, unknown_key, self.fingerprint)
        self._try_get_set_map(psbt_set_output_unknowns,
                              psbt_get_output_unknowns_size,
                              psbt_get_output_unknown_len,
                              psbt_get_output_unknown,
                              psbt_find_output_unknown,
                              p, unknowns, unknown_key)

        self._try_get_set_bytes(psbt_set_output_taproot_internal_key,
                                psbt_get_output_taproot_internal_key,
                                psbt_get_output_taproot_internal_key_len,
                                p, self.xonly_pubkey)
        self.assertEqual(psbt_get_output_taproot_internal_key_len(p, 0), len(self.xonly_pubkey))
        self._throws(psbt_set_output_taproot_internal_key, p, 0, self.pubkey)  # Not x-only

    def test_output_v0(self):
        """Test the output fields of a v0 PSBT"""
        p = self.v0
        self._check_output_fields(p)

        # These fields do not exist for a v0 PSBT, so they are rejected
        self._throws(psbt_set_output_amount, p, 0, 1234)    # v0 unsupported
        self._throws(psbt_get_output_amount, p, 0)          # v0 unsupported
        self._throws(psbt_has_output_amount, p, 0)          # v0 unsupported
        self._throws(psbt_clear_output_amount, p, 0)        # v0 unsupported
        self._throws(psbt_set_output_script, p, 0, P2WPKH)  # v0 unsupported
        self._throws(psbt_get_output_amount, None, 0)       # Null PSBT
        self._throws(psbt_has_output_amount, None, 0)       # Null PSBT

        # For v0 PSBTs, the script comes from the global tx
        self.assertEqual(psbt_get_output_script(p, 0), P2WPKH)
        self.assertEqual(psbt_get_output_script_len(p, 0), len(P2WPKH))

    def test_output_v2(self):
        """Test the output fields of a v2 PSBT"""
        p = self.v2
        self._check_output_fields(p)

        # V2: Amount
        self._try_get_set_int(psbt_set_output_amount, psbt_clear_output_amount,
                              psbt_get_output_amount, psbt_has_output_amount,
                              p, 1234, mandatory=True)

        # V2: Script
        self._try_get_set_bytes(psbt_set_output_script,
                                psbt_get_output_script,
                                psbt_get_output_script_len, p, P2WPKH, mandatory=True)
        self._throws(psbt_set_output_script, p, 0, b'')  # Empty scripts are not allowed

    def test_output_pset(self):
        """Test the output fields of a PSET"""
        if not is_elements_build():
            self.skipTest('Not applicable for non-elements builds')
        p = self.pset
        e = self.e
        self._check_output_fields(p)
        # The v2 output fields also apply to PSETs
        self._try_get_set_int(psbt_set_output_amount, psbt_clear_output_amount,
                              psbt_get_output_amount, psbt_has_output_amount,
                              p, VALUE, mandatory=True)
        self._try_get_set_bytes(psbt_set_output_script, psbt_get_output_script,
                                psbt_get_output_script_len, p, P2WPKH, mandatory=True)

        # PSET: Blinder index
        self._try_get_set_int(psbt_set_output_blinder_index, None,
                              psbt_get_output_blinder_index, psbt_has_output_blinder_index,
                              p, 1)
        psbt_clear_output_blinder_index(p, 0)
        self.assertEqual(psbt_has_output_blinder_index(p, 0), 0)
        self._round_trip(p)

        # PSET: commitments and proofs. These are tested on a clone as they
        # are only valid in groups, so setting or clearing one on its own can
        # make the PSET unparseable.
        p2 = psbt_clone(p, 0)
        cases = [
            ('value_commitment',               e.value_commitment, e.value_commitment[:-1]),
            ('asset',                          e.asset,            e.asset[:-1]),
            ('asset_commitment',               e.asset_commitment, e.asset_commitment[:-1]),
            ('value_rangeproof',               e.rangeproof,       b''),
            ('asset_surjectionproof',          e.surjectionproof,  b''),
            ('blinding_public_key',            e.blinding_pubkey,  self.pubkey[:-1]),
            ('ecdh_public_key',                e.nonce,            self.pubkey[:-1]),
            ('value_blinding_rangeproof',      e.explicit_rangeproof, b''),
            ('asset_blinding_surjectionproof', e.explicit_surjectionproof, b''),
        ]
        self._try_pset_fields('output', p, p2, cases)

        # A blinded output round-trips when given the complete set of
        # commitments and proofs
        psbt_set_output_value_commitment(p, 0, e.value_commitment)
        psbt_set_output_asset_commitment(p, 0, e.asset_commitment)
        psbt_set_output_value_rangeproof(p, 0, e.rangeproof)
        psbt_set_output_asset_surjectionproof(p, 0, e.surjectionproof)
        psbt_set_output_blinding_public_key(p, 0, e.blinding_pubkey)
        psbt_set_output_ecdh_public_key(p, 0, e.nonce)
        psbt_set_output_value_blinding_rangeproof(p, 0, e.explicit_rangeproof)
        psbt_set_output_asset_blinding_surjectionproof(p, 0, e.explicit_surjectionproof)
        self._round_trip(p)

        # Blinding status
        self._throws(psbt_get_output_blinding_status, p, 1, 0)        # Bad output index
        self._throws(psbt_get_output_blinding_status, p, 0, 1)        # Unknown flag
        self.assertEqual(psbt_get_output_blinding_status(p, 0, 0), WALLY_PSET_BLINDED_FULL)
        # Without the blinding public key the output is not blinded
        p2 = psbt_clone(p, 0)
        psbt_clear_output_blinding_public_key(p2, 0)
        self.assertEqual(psbt_get_output_blinding_status(p2, 0, 0), WALLY_PSET_BLINDED_NONE)
        # With only the blinding public key, blinding is required
        p3 = psbt_clone(p, 0)
        for clearfn in [
            psbt_clear_output_value_commitment,
            psbt_clear_output_asset_commitment,
            psbt_clear_output_value_rangeproof,
            psbt_clear_output_asset_surjectionproof,
            psbt_clear_output_ecdh_public_key,
            psbt_clear_output_value_blinding_rangeproof,
            psbt_clear_output_asset_blinding_surjectionproof
        ]:
            clearfn(p3, 0)
        self.assertEqual(psbt_get_output_blinding_status(p3, 0, 0), WALLY_PSET_BLINDED_REQUIRED)
        # Some but not all of the blinding data
        psbt_set_output_ecdh_public_key(p3, 0, e.nonce)
        self.assertEqual(psbt_get_output_blinding_status(p3, 0, 0), WALLY_PSET_BLINDED_PARTIAL)

    def test_add_remove(self):
        """Test removing inputs and outputs"""
        for p in [self.v0, self.v2, self.pset]:
            if p is None:
                continue
            self._throws(psbt_remove_input, None, 0)  # NULL PSBT
            self._throws(psbt_remove_input, p, 1)     # Invalid index
            if psbt_get_version(p) == WALLY_PSBT_VERSION_2:
                # Removing the last SIGHASH_SINGLE input removes PSBT_TXMOD_SINGLE
                psbt_set_tx_modifiable_flags(p, TXMOD_BOTH | WALLY_PSBT_TXMOD_SINGLE)
                psbt_set_input_sighash(p, 0, WALLY_SIGHASH_SINGLE)
            psbt_remove_input(p, 0)
            if psbt_get_version(p) == WALLY_PSBT_VERSION_2:
                self.assertEqual(psbt_get_tx_modifiable_flags(p), TXMOD_BOTH)
            self.assertEqual(psbt_get_num_inputs(p), 0)
            self._throws(psbt_remove_input, p, 0)      # Invalid index
            self._throws(psbt_remove_output, None, 0)  # NULL PSBT
            self._throws(psbt_remove_output, p, 1)     # Invalid index
            psbt_remove_output(p, 0)
            self.assertEqual(psbt_get_num_outputs(p), 0)
            self._throws(psbt_remove_output, p, 0)     # Invalid index

    def test_add_remove_tx_items(self):
        """Test adding transaction inputs and outputs to a PSBT"""
        # Inputs: BTC
        psbt2 = psbt_init(2, 0, 0, 0, 0)
        tx_input = tx_input_init(self.funding_txid, 1, 0xffffffff, None, None)
        psbt_add_tx_input_at(psbt2, 0, 0, tx_input)
        self.assertEqual(psbt_get_input_previous_txid(psbt2, 0), self.funding_txid)
        self.assertEqual(psbt_get_input_output_index(psbt2, 0), 1)
        self.assertEqual(psbt_get_input_sequence(psbt2, 0), 0xffffffff)
        for bad_args in [
            (None,  0, 0,    tx_input),  # Null PSBT
            (psbt2, 2, 0,    tx_input),  # Invalid index
            (psbt2, 0, 0xff, tx_input),  # Unknown flags
            (psbt2, 0, 0,    None),      # Null input
        ]:
            self._throws(psbt_add_tx_input_at, *bad_args)

        # Outputs: BTC
        psbt2 = psbt_init(2, 0, 0, 0, 0)
        tx_output = tx_output_init(VALUE, P2WPKH)
        psbt_add_tx_output_at(psbt2, 0, 0, tx_output)
        self.assertEqual(psbt_get_output_amount(psbt2, 0), VALUE)
        self.assertEqual(psbt_get_output_script(psbt2, 0), P2WPKH)
        for bad_args in [
            (None, 0, 0, tx_output),      # Null PSBT
            (psbt2, 2, 0, tx_output),     # Invalid index
            (psbt2, 0, 0xff, tx_output),  # Unknown flags
            (psbt2, 0, 0, None),          # Null output
        ]:
            self._throws(psbt_add_tx_output_at, *bad_args)

        if is_elements_build():
            # Outputs: Elements
            # Unblinded
            pset = psbt_init(2, 0, 0, 0, WALLY_PSBT_INIT_PSET)
            tx_output = tx_elements_output_init(P2WPKH, b'\x01' + self.e.asset,
                                                tx_confidential_value_from_satoshi(VALUE))
            psbt_add_tx_output_at(pset, 0, 0, tx_output)
            # txout has explicit value/asset: Expect the values
            # set and no commitments in the PSET
            self.assertEqual(psbt_has_output_amount(pset, 0), 1)
            self.assertEqual(psbt_get_output_amount(pset, 0), VALUE)
            self.assertEqual(psbt_get_output_value_commitment_len(pset, 0), 0)
            self.assertTrue(not psbt_get_output_value_commitment(pset, 0))
            self.assertEqual(psbt_get_output_script(pset, 0), P2WPKH)
            self.assertEqual(psbt_get_output_asset(pset, 0), self.e.asset)
            self.assertEqual(psbt_get_output_asset_commitment_len(pset, 0), 0)
            self.assertTrue(not psbt_get_output_asset_commitment(pset, 0))

            # Blinded
            pset = psbt_init(2, 0, 0, 0, WALLY_PSBT_INIT_PSET)
            psbt_add_tx_output_at(pset, 0, 0, self.e_funding_out)
            # txout has blinded value/asset, expect no values
            # and the commitments set in the PSET
            self.assertEqual(psbt_has_output_amount(pset, 0), 0)
            self._throws(psbt_get_output_amount, pset, 0)
            self.assertEqual(psbt_get_output_value_commitment_len(pset, 0),
                             len(self.e.value_commitment))
            self.assertEqual(psbt_get_output_value_commitment(pset, 0), self.e.value_commitment)
            self.assertEqual(psbt_get_output_script(pset, 0), P2WPKH)
            self.assertTrue(not psbt_get_output_asset(pset, 0))
            self.assertEqual(psbt_get_output_asset_commitment_len(pset, 0),
                             len(self.e.asset_commitment))
            self.assertEqual(psbt_get_output_asset_commitment(pset, 0), self.e.asset_commitment)

    def test_from_tx_extract(self):
        """Test creating a PSBT from a transaction and extracting it again"""
        tx = self.spending_tx
        tx_hex = tx_to_hex(tx, 0)
        self._throws(psbt_from_tx, None, 0, 0)     # NULL tx
        self._throws(psbt_from_tx, tx,   1, 0)     # Invalid version
        self._throws(psbt_from_tx, tx,   0, 0xff)  # Unknown flag
        for ver in [0, 2]:
            # Creating a PSBT from a tx then extracting it should return
            # the same tx
            p = psbt_from_tx(tx, ver, 0)
            self.assertEqual(psbt_is_finalized(p), 0)
            self.assertEqual(psbt_is_input_finalized(p, 0), 0)
            for flags in [WALLY_PSBT_EXTRACT_NON_FINAL, WALLY_PSBT_EXTRACT_OPT_FINAL]:
                # tx isn't finalized, so excluding or optionally
                # including finalization data both result in the same tx
                extracted = psbt_extract(p, flags)
                self.assertEqual(tx_to_hex(extracted, 0), tx_hex)
            # tx isn't finalized, so EXTRACT_FINAL fails
            self._throws(psbt_extract, p, WALLY_PSBT_EXTRACT_FINAL)
            self._throws(psbt_extract, None, 0)  # NULL PSBT
            self._throws(psbt_extract, p, 0xff)  # Unknown flag
            # Set a scriptsig to finalize the input.
            # We can then extract with EXTRACT_FINAL
            psbt_set_input_final_scriptsig(p, 0, self.final_scriptsig)
            self.assertEqual(psbt_is_input_finalized(p, 0), 1)
            self.assertEqual(psbt_is_finalized(p), 1)
            final_tx = psbt_extract(p, WALLY_PSBT_EXTRACT_FINAL)
            # And EXTRACT_OPT_FINAL gives us the same tx
            final_opt_tx = psbt_extract(p, WALLY_PSBT_EXTRACT_OPT_FINAL)
            self.assertEqual(tx_to_hex(final_tx, 0), tx_to_hex(final_opt_tx, 0))

    def test_taproot_control_block(self):
        """Test the taproot control block helper"""
        # BIP-0341 control block
        parity = hex_to_bytes('55')
        xonly = hex_to_bytes('22' * 32)
        bad_xonly = hex_to_bytes('04' + '22' * 32)
        path_elem = hex_to_bytes('00' * 32)
        bip341_control_block_verify(parity + xonly)              # No path, OK
        bip341_control_block_verify(parity + xonly + path_elem)  # 1 path element, OK
        for args in [
            None,                                  # Null control block
            parity + bad_xonly + path_elem,        # Bad x-only pubkey
            parity + bad_xonly + path_elem[:-1],   # Path length not modulo 32
            parity + bad_xonly + path_elem * 129,  # Path length too long
        ]:
            self.assertRaises(ValueError, lambda: bip341_control_block_verify(args))


if __name__ == '__main__':
    unittest.main()
