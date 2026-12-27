import json
import unittest
from util import *

USE_WITNESS   = 0x01  # WALLY_TX_FLAG_USE_WITNESS
USE_ELEMENTS  = 0x02  # WALLY_TX_FLAG_USE_ELEMENTS
ALLOW_PARTIAL = 0x04  # WALLY_TX_FLAG_ALLOW_PARTIAL
PRE_BIP144    = 0x08  # WALLY_TX_FLAG_PRE_BIP144
COMPLETE      = 0x10  # WALLY_TX_FLAG_COMPLETE

MAX_SATOSHI = 21000000 * 100000000

TX_MAX_LEN = 1000
TX_MAX_VERSION = 2

TX_FAKE_HEX = utf8('010000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000')
TX_HEX = utf8('0100000001be66e10da854e7aea9338c1f91cd489768d1d6d7189f586d7a3613f2a24d5396000000008b483045022100da43201760bda697222002f56266bf65023fef2094519e13077f777baed553b102205ce35d05eabda58cd50a67977a65706347cc25ef43153e309ff210a134722e9e0141042daa93315eebbe2cb9b5c3505df4c6fb6caca8b756786098567550d4820c09db988fe9997d049d687292f815ccd6e7fb5c1b1a91137999818d17c73d0f80aef9ffffffff0123ce0100000000001976a9142bc89c2702e0e618db7d59eb5ce2f0f147b4075488ac00000000')
TX_WITNESS_HEX = utf8('020000000001012f94ddd965758445be2dfac132c5e75c517edf5ea04b745a953d0bc04c32829901000000006aedc98002a8c500000000000022002009246bbe3beb48cf1f6f2954f90d648eb04d68570b797e104fead9e6c3c87fd40544020000000000160014c221cdfc1b867d82f19d761d4e09f3b6216d8a8304004830450221008aaa56e4f0efa1f7b7ed690944ac1b59f046a59306fcd1d09924936bd500046d02202b22e13a2ad7e16a0390d726c56dfc9f07647f7abcfac651e35e5dc9d830fc8a01483045022100e096ad0acdc9e8261d1cdad973f7f234ee84a6ee68e0b89ff0c1370896e63fe102202ec36d7554d1feac8bc297279f89830da98953664b73d38767e81ee0763b9988014752210390134e68561872313ba59e56700732483f4a43c2de24559cb8c7039f25f7faf821039eb59b267a78f1020f27a83dc5e3b1e4157e4a517774040a196e9f43f08ad17d52ae89a3b720')
# Has a single output of MAX_SATOSHI + 1
TX_MAX_SATOSHI_HEX = utf8('010000000100000000000000000000000000000000000000000000000000000000000000000000000000ffffffff010140075af0750700015100000000')
SIGTYPE_PRE_SW = 1
SIGTYPE_SW_V0 = 2
SIGTYPE_SW_V1 = 3

# Test vectors from:
# https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
with open(root_dir + 'src/data/bip341_vectors.json', 'r') as f:
    JSON = json.load(f)


def tx_witness_stack_create(items):
    """Create a witness stack from a list of hex witness items"""
    wit_p = pointer(wally_tx_witness_stack())
    assert wally_tx_witness_stack_init_alloc(len(items), wit_p) == WALLY_OK
    for i in items:
        item, item_len = make_cbuffer(i)
        assert wally_tx_witness_stack_add(wit_p.contents, item, item_len) == WALLY_OK
    return wit_p


class TransactionTests(unittest.TestCase):

    def tx_deserialize_hex(self, hex_, is_elements=False):
        tx_p = pointer(wally_tx())
        flags = USE_ELEMENTS if is_elements else 0
        self.assertEqual(WALLY_OK, wally_tx_from_hex(hex_, flags, tx_p))
        return tx_p[0]

    def tx_serialize_hex(self, tx):
        ret, hex_ = wally_tx_to_hex(tx, USE_WITNESS)
        self.assertEqual(ret, WALLY_OK)
        return hex_

    def test_serialization(self):
        """Testing serialization and deserialization"""
        tx_out = pointer(wally_tx())
        tx_copy = pointer(wally_tx())

        # Invalid arguments
        for args in [
            (None,         0,  tx_out),  # Null hex
            (utf8(''),     0,  tx_out),  # Empty hex
            (utf8('00'*5), 0,  tx_out),  # Short hex
            (TX_FAKE_HEX,  0,  None),    # Empty output
            (TX_FAKE_HEX,  32, tx_out),  # Unsupported flag
            # Invalid witness flag
            (TX_WITNESS_HEX[:11]+utf8('0')+TX_WITNESS_HEX[12:], 0, tx_out),
            # Non-canonical input count and scriptSig length
            (TX_FAKE_HEX[:8]+utf8('fd0100')+TX_FAKE_HEX[10:], 0, tx_out),
            (TX_FAKE_HEX[:82]+utf8('fd0000')+TX_FAKE_HEX[84:], 0, tx_out),
            ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_from_hex(*args))

        # No-input/no-output transactions. A tx with no inputs must be
        # decoded as a legacy tx: its zero input count is also the BIP 144
        # marker, and Core rejects the resulting witness serialization as
        # having a "Superfluous witness record" (no witnesses to write).
        for tx_hex, tx_flags in [
             (TX_FAKE_HEX[:9]+utf8('0')+TX_FAKE_HEX[92:],   PRE_BIP144), # No inputs
             (TX_FAKE_HEX[:93]+utf8('0')+TX_FAKE_HEX[112:], 0),          # No outputs
            ]:
            self.assertEqual(WALLY_OK, wally_tx_from_hex(tx_hex, tx_flags, tx_out))
            # Partial transactions cannot be dumped by default
            self.assertEqual(WALLY_EINVAL, wally_tx_to_hex(tx_out, 0)[0])
            # Check the partial transaction can be cloned
            self.assertEqual(WALLY_OK, wally_tx_clone_alloc(tx_out, 0, tx_copy))
            if tx_out.contents.num_inputs != 0:
                # Partial txs with inputs can be dumped with ALLOW_PARTIAL
                ret, hex_ = wally_tx_to_hex(tx_out, USE_WITNESS|ALLOW_PARTIAL)
                self.assertEqual(WALLY_OK, ret)
                self.assertEqual(tx_hex, utf8(hex_))

        # Valid transactions
        for tx_hex in [ TX_HEX,
                        utf8('00')+TX_HEX[2:],
                        utf8('ff')+TX_FAKE_HEX[2:],
                        TX_FAKE_HEX,
                        TX_WITNESS_HEX ]:

            # Parsing with extra data fails when COMPLETE is given
            ret = wally_tx_from_hex(tx_hex + utf8('0001'), COMPLETE, tx_out)
            self.assertEqual(ret, WALLY_EINVAL)

            # Without extra data, COMPLETE is optional
            for flags in [0, COMPLETE]:
                self.assertEqual(WALLY_OK, wally_tx_from_hex(tx_hex, flags, tx_out))
                hex_ = utf8(self.tx_serialize_hex(tx_out))
                self.assertEqual(tx_hex, hex_)

            # Check the transaction can be cloned and serializes to the same hex
            self.assertEqual(WALLY_OK, wally_tx_clone_alloc(tx_out, 0, tx_copy))
            self.assertEqual(hex_, utf8(self.tx_serialize_hex(tx_copy)))
            # Check that the txid can be computed
            txid, txid_len = make_cbuffer('00' * 32)
            self.assertEqual(WALLY_OK, wally_tx_get_txid(tx_out, txid, txid_len))
            # Check the transaction can be cloned without finalization data
            tx_nf, flag_nf = pointer(wally_tx()), 0x1
            self.assertEqual(WALLY_OK, wally_tx_clone_alloc(tx_out, flag_nf, tx_nf))
            for i in range(tx_copy.contents.num_inputs):
                wally_tx_set_input_script(tx_copy, i, None, 0)
                wally_tx_set_input_witness(tx_copy, i, None)
            self.assertEqual(utf8(self.tx_serialize_hex(tx_copy)),
                             utf8(self.tx_serialize_hex(tx_nf)))

    def test_serialization_malloc_fail(self):
        """Testing deserialization when allocations fail"""
        # Failing any allocation, including the input, output and
        # witness item arrays, must fail cleanly with WALLY_ENOMEM
        results = set()
        max_mallocs = 10

        @malloc_fail(range(max_mallocs))
        def check_from_hex():
            tx = pointer(wally_tx())
            ret = wally_tx_from_hex(TX_WITNESS_HEX, 0, tx)
            if ret == WALLY_OK:
                wally_tx_free(tx)
            results.add(ret)

        num_mallocs = check_from_hex()
        self.assertEqual(num_mallocs, max_mallocs)
        self.assertEqual(results, {WALLY_OK, WALLY_ENOMEM})

    def test_lengths(self):
        """Testing functions measuring different lengths for a tx"""
        for tx_hex, length in [
            (TX_FAKE_HEX, 60),
            (TX_HEX, 224),
            (TX_WITNESS_HEX, 125),
            ]:
            tx = self.tx_deserialize_hex(tx_hex)
            length_with_witness = len(tx_hex) // 2
            witness_len = length_with_witness - length
            weight = witness_len + length * 4
            vsize = (weight + 3) // 4
            self.assertEqual((WALLY_OK, length), wally_tx_get_length(byref(tx), 0))
            self.assertEqual((WALLY_OK, length_with_witness), wally_tx_get_length(byref(tx), 1))
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_length(byref(tx), 32)) # Unsupported flag
            self.assertEqual((WALLY_OK, weight), wally_tx_get_weight(byref(tx)))
            self.assertEqual((WALLY_OK, vsize), wally_tx_get_vsize(byref(tx)))
            self.assertEqual((WALLY_OK, vsize), wally_tx_vsize_from_weight(weight))
            if witness_len > 0:
                ret, count = wally_tx_get_witness_count(byref(tx))
                self.assertEqual(WALLY_OK, ret)
                self.assertTrue(count > 0)

    def test_outputs(self):
        """Testing functions manipulating outputs"""
        # Add
        script, script_len = make_cbuffer('00')
        for args in [
            (None, 1, script, script_len, 0), # Invalid tx
            (wally_tx(), -1, script, script_len, 0), # Invalid amount
            (wally_tx(), MAX_SATOSHI+1, script, script_len, 0), # Invalid amount
            (self.tx_deserialize_hex(TX_HEX), MAX_SATOSHI, script, script_len, 0), # Invalid total amount
            (wally_tx(), 1, None, script_len, 0), # Empty script
            (wally_tx(), 1, script, 0, 0), # Invalid script length
            (wally_tx(), 1, script, script_len, 1), # Invalid flag
            ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_add_raw_output(*args))
            # Testing only wally_tx_add_raw_output, because it calls wally_tx_add_output and
            # wally_tx_get_total_output_satoshi
        self.assertEqual(WALLY_EINVAL, wally_tx_add_output(wally_tx(), None)) # NULL output
        self.assertEqual(WALLY_EINVAL, wally_tx_add_output_at(wally_tx(), 0, None)) # NULL output

        # Remove
        for args in [
            (None, 0), # Invalid tx
            (wally_tx(), 0), # Remove from empty tx
            (self.tx_deserialize_hex(TX_FAKE_HEX), 1), # Invalid index
            ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_remove_output(*args))

        # Add and remove inputs and outputs, test that serialization remains the same
        script2, script2_len = make_cbuffer('77' * 16)
        tx = self.tx_deserialize_hex(TX_FAKE_HEX)
        self.assertEqual(WALLY_OK, wally_tx_add_raw_output(tx, 55, script2, script2_len, 0))
        before_hex = self.tx_serialize_hex(tx)
        num_outputs = tx.num_outputs

        def remove_and_test(idx):
            self.assertNotEqual(before_hex, self.tx_serialize_hex(tx))
            self.assertEqual(WALLY_OK, wally_tx_remove_output(tx, idx))
            self.assertEqual(before_hex, self.tx_serialize_hex(tx))

        self.assertEqual(WALLY_OK, wally_tx_add_raw_output(tx, 1, script, script_len, 0))
        remove_and_test(num_outputs)
        for idx in range(0, num_outputs + 1):
            ret = wally_tx_add_raw_output_at(tx, idx, 1, script, script_len, 0)
            self.assertEqual(ret, WALLY_OK)
            remove_and_test(idx)

        ret = wally_tx_add_raw_output_at(tx, num_outputs + 1, 1, script, script_len, 0)
        self.assertEqual(ret, WALLY_EINVAL) # Invalid index

        # Test outputs with amounts over the total BTC supply
        script, script_len = make_cbuffer('51')  # OP_TRUE

        for amount, expected in [
            (MAX_SATOSHI,     WALLY_OK),
            (MAX_SATOSHI + 1, WALLY_EINVAL), # Invalid amount
        ]:
            # Can't init an output with an invalid amount
            output = pointer(wally_tx_output())
            self.assertEqual(expected, wally_tx_output_init_alloc(amount, script, script_len, output))
            wally_tx_output_free(output)

            # Can't set an invalid amount on an existing output
            output = pointer(wally_tx_output())
            self.assertEqual(WALLY_OK, wally_tx_output_init_alloc(1, script, script_len, output))
            self.assertEqual(expected, wally_tx_output_set_satoshi(output, amount))
            if expected == WALLY_OK:
                self.assertEqual((WALLY_OK, amount), wally_tx_output_get_satoshi(output))
            wally_tx_output_free(output)

        # Can't parse a tx with an invalid amount
        tx = pointer(wally_tx())
        self.assertEqual(WALLY_EINVAL, wally_tx_from_hex(TX_MAX_SATOSHI_HEX, 0, tx))

        # Can't serialize a tx with an invalid amount
        tx = self.tx_deserialize_hex(TX_FAKE_HEX)
        tx.outputs[0].satoshi = MAX_SATOSHI + 1  # Write directly
        self.assertEqual(WALLY_EINVAL, wally_tx_to_hex(byref(tx), 1)[0])
        # Can't get the weight or vsize of a tx with an invalid amount
        self.assertEqual(WALLY_EINVAL, wally_tx_get_weight(byref(tx))[0])
        self.assertEqual(WALLY_EINVAL, wally_tx_get_vsize(byref(tx))[0])

        # Can't serialize a tx where the total of the output amounts is invalid
        tx = self.tx_deserialize_hex(TX_FAKE_HEX)
        self.assertEqual(WALLY_OK, wally_tx_add_raw_output(tx, 1, script, script_len, 0))
        tx.outputs[0].satoshi = MAX_SATOSHI  # Write directly
        self.assertEqual(WALLY_EINVAL, wally_tx_to_hex(byref(tx), 1)[0])

    def test_inputs(self):
        """Testing functions manipulating inputs"""
        # Add
        txhash, txhash_len = make_cbuffer('00'*32)
        script, script_len = make_cbuffer('00')
        for args in [
            (None, txhash, txhash_len, 0, 0xffffffff, script, script_len, None, 0), # Empty tx
            (wally_tx(), None, txhash_len, 0, 0xffffffff, script, script_len, None, 0), # Empty hash
            (wally_tx(), txhash, txhash_len-1, 0, 0xffffffff, script, script_len, None, 0), # Invalid hash length
            (wally_tx(), txhash, txhash_len, 0, 0xffffffff, None, script_len, None, 0), # Empty script
            (wally_tx(), txhash, txhash_len, 0, 0xffffffff, script, 0, None, 0), # Invalid script length
            (wally_tx(), txhash, txhash_len, 0, 0xffffffff, script, script_len, None, 1), # Unsupported flags
            ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_add_raw_input(*args))
            # Testing only wally_tx_add_raw_input, because it calls wally_tx_add_input

        # Remove
        for args in [
            (None, 0), # Invalid tx
            (wally_tx(), 0), # Remove from empty tx
            (self.tx_deserialize_hex(TX_FAKE_HEX), 1), # Invalid index
            ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_remove_input(*args))

        # Add and then remove, then test that serialization remains the same
        wit = wally_tx_witness_stack()
        for args, expected in [
            ((self.tx_deserialize_hex(TX_FAKE_HEX), txhash, txhash_len, 0, 0xffffffff, script, script_len, wit, 0),
             None),
            ((self.tx_deserialize_hex(TX_WITNESS_HEX), txhash, txhash_len, 0, 0xffffffff, script, script_len, wit, 0),
             TX_WITNESS_HEX[:13]+utf8('2')+TX_WITNESS_HEX[14:96]+utf8('00'*36)+utf8('0100ffffffff')+TX_WITNESS_HEX[96:-8]+utf8('00')+TX_WITNESS_HEX[-8:]),
            ]:
            before = self.tx_serialize_hex(args[0])
            self.assertEqual(WALLY_OK, wally_tx_add_raw_input(*args))
            if expected:
                self.assertEqual(utf8(self.tx_serialize_hex(args[0])), expected)
            self.assertEqual(WALLY_OK, wally_tx_remove_input(byref(args[0]), args[0].num_inputs-1))
            self.assertEqual(before, self.tx_serialize_hex(args[0]))

        script2, script2_len = make_cbuffer('77' * 16)
        tx = self.tx_deserialize_hex(TX_FAKE_HEX)
        ret = wally_tx_add_raw_input(tx, txhash, txhash_len, 1, 0xfffffffe, script2, script2_len, wit, 0)
        self.assertEqual(ret, WALLY_OK)
        before_hex = self.tx_serialize_hex(tx)
        num_inputs = tx.num_inputs

        def remove_and_test(idx):
            self.assertNotEqual(before_hex, self.tx_serialize_hex(tx))
            self.assertEqual(WALLY_OK, wally_tx_remove_input(tx, idx))
            self.assertEqual(before_hex, self.tx_serialize_hex(tx))

        for idx in range(0, num_inputs + 1):
            ret = wally_tx_add_raw_input_at(tx, idx, txhash, txhash_len,
                                            2, 0xfffffffd, script, script_len, wit, 0)
            self.assertEqual(ret, WALLY_OK)
            remove_and_test(idx)

        ret = wally_tx_add_raw_input_at(tx, num_inputs + 1, txhash, txhash_len,
                                        2, 0xfffffffd, script, script_len, wit, 0)
        self.assertEqual(ret, WALLY_EINVAL) # Invalid index

    def test_witness(self):
        """Testing functions manipulating witness stacks"""
        witness = wally_tx_witness_stack()
        item, item_len = make_cbuffer('00')
        out, out_len = make_cbuffer('00'*128)

        for args in [
            (None,    item, item_len), # NULL stack
            (witness, None, item_len), # NULL stack item
            ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_witness_stack_add(*args))
            # Testing only wally_tx_witness_stack_add, because it calls wally_tx_witness_stack_set

        for fn in [wally_tx_witness_stack_get_num_items, wally_tx_witness_stack_get_length]:
            self.assertEqual((WALLY_EINVAL, 0), fn(None)) # NULL stack

        # Indices that would overflow the size of the witness array fail
        w = pointer(wally_tx_witness_stack())
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_init_alloc(2, w))
        size_max = 2 ** (8 * sizeof(c_size_t)) - 1
        for index in [size_max // sizeof(wally_tx_witness_item), size_max]:
            ret = wally_tx_witness_stack_set(w, index, item, item_len)
            self.assertEqual(ret, WALLY_ENOMEM)
        self.assertEqual((WALLY_OK, 0), wally_tx_witness_stack_get_num_items(w))
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_free(w))
        # An empty stack has no items and is serialized as a single 0x00 byte
        self.assertEqual((WALLY_OK, 0), wally_tx_witness_stack_get_num_items(witness))
        self.assertEqual((WALLY_OK, 1), wally_tx_witness_stack_get_length(witness))

        for args in [
            (witness, None, 0),        # Empty stack items are allowed
            (witness, item, 0),        # Zero-length stack items are allowed
            (witness, item, item_len), # Add a single byte item
            ]:
            self.assertEqual(WALLY_OK, wally_tx_witness_stack_add(*args))

        # Witness stack now contains 3 items (2 empty, 1 single byte)
        self.assertEqual((WALLY_OK, 3), wally_tx_witness_stack_get_num_items(witness))
        # 03 (num_items) 00 (0-length item) 00 (0-length item) 0100 (1-length zero byte item)
        expected, expected_len = make_cbuffer('0300000100')
        self.assertEqual((WALLY_OK, expected_len), wally_tx_witness_stack_get_length(witness))

        for args in [
            (None,    out,  out_len),      # NULL stack
            (witness, None, out_len),      # NULL output
            (witness, None, expected_len), # output too small
            ]:
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_witness_stack_to_bytes(*args))

        # Witness functions on inputs
        out, out_len = make_cbuffer('00' * 128)
        tx = pointer(wally_tx())
        self.assertEqual(WALLY_OK, wally_tx_from_hex(TX_WITNESS_HEX, 0, tx))
        for wit_tx, wit_index, expected_len in [
            (None, 0, 0), # NULL tx
            (tx,   1, 0), # Invalid input index
            (tx,   0, 4), # Valid input index
            ]:
            # num items
            ret, num_items = wally_tx_get_input_witness_num_items(wit_tx, wit_index)
            self.assertEqual(ret, WALLY_OK if expected_len else WALLY_EINVAL)
            self.assertEqual(num_items, expected_len)
            item_index = expected_len - 1 if expected_len else 0
            # item length
            ret, item_len = wally_tx_get_input_witness_len(wit_tx, wit_index, item_index)
            self.assertEqual(ret, WALLY_OK if expected_len else WALLY_EINVAL)
            self.assertTrue(ret == WALLY_EINVAL or item_len > 0)
            # item
            ret, item_len = wally_tx_get_input_witness(wit_tx, wit_index, item_index, out, out_len)
            self.assertEqual(ret, WALLY_OK if expected_len else WALLY_EINVAL)
            self.assertTrue(ret == WALLY_EINVAL or item_len > 0)

        # Round-trip serialization
        def check_witness_to_bytes(w, expected, expected_len):
            out, out_len = make_cbuffer('00' * 64)
            ret, written = wally_tx_witness_stack_to_bytes(w, out, out_len)
            self.assertEqual((ret, written), (WALLY_OK, expected_len))
            self.assertEqual(h(out[:written]), utf8(expected[:expected_len * 2]))
        def witness_roundtrip(src, expected_len, num_items):
            w = pointer(wally_tx_witness_stack())
            b, b_len = make_cbuffer(src)
            ret = wally_tx_witness_stack_from_bytes(b, b_len, w)
            self.assertEqual(ret, WALLY_OK)
            self.assertEqual((WALLY_OK, num_items), wally_tx_witness_stack_get_num_items(w))
            check_witness_to_bytes(w, src, expected_len)

        for src, expected_len, num_items in [
            ('00',           1, 0),
            ('0100',         2, 1),
            ('0300000100',   5, 3),
            ('030000010000', 5, 3), # Note trailing bytes are ignored
            ]:
            witness_roundtrip(src, expected_len, num_items)

    def test_get_signature_hash(self):
        """Testing function to get the signature hash"""
        tx = self.tx_deserialize_hex(TX_FAKE_HEX)
        script, script_len = make_cbuffer('00')
        out, out_len = make_cbuffer('00'*32)
        MAX_S = MAX_SATOSHI + 1
        for args in [
            # Empty tx
            (None, 0, script, script_len, 1,     1,     0,  out,  out_len),
            # Empty script
            (tx,   0, None,   script_len, 1,     1,     0,  out,  out_len),
            # Invalid script length
            (tx,   0, script, 0,          1,     1,     0,  out,  out_len),
            # Invalid amount (only with segwit)
            (tx,   0, script, script_len, MAX_S, 1,     1,  out,  out_len),
            # Invalid sighash
            (tx,   0, script, script_len, 1,     0x100, 0,  out,  out_len),
            # SIGHASH_FORKID (i.e SIGHASH_RANGEPROOF) is invalid for BTC
            (tx,   0, script, script_len, 1,     0x41,  0,  out,  out_len),
            # Invalid flags
            (tx,   0, script, script_len, 1,     1,     32, out,  out_len),
            # Empty bytes
            (tx,   0, script, script_len, 1,     1,     0,  None, out_len),
            # Short len
            (tx,   0, script, script_len, 1,     1,     0,  out,  31),
            # Invalid index (only with segwit)
            (tx,   1, script, script_len, 1,     1,     1,  out,  out_len),
        ]:
            self.assertEqual(WALLY_EINVAL, wally_tx_get_btc_signature_hash(*args))

        script, script_len = make_cbuffer('00')
        out, out_len = make_cbuffer('00'*32)
        for args, expected in [
            ((tx, 0, script, script_len, 1, 1, 0, out, out_len),
             utf8('1bcf681d585c3cbbc64b30a69e60b721fc0aacc57132dfbe43af6df8f4797a80')),
            ((tx, 1, script, script_len, 1, 1, 0, out, out_len),
             utf8('01'+'00'*31)),
            ((tx, 0, script, script_len, 1, 0, 0, out, out_len),
             utf8('882630e74173c928fc18236b99e25ffd15643faabc65c010e9ca27b8db29278a')),
            ((tx, 0, script, script_len, 1, 1, 1, out, out_len),
             utf8('5dad88b42332e3559950b325bba69eedb64b9330e55585fc1098964572f9c45d')),
            ((tx, 0, script, script_len, 0, 1, 1, out, out_len),
             utf8('bb30f5feed35b2591eedd8e778d507236a756e8c2eff8cf72ef0afa83abdea31')),
        ]:
            self.assertEqual(WALLY_OK, wally_tx_get_btc_signature_hash(*args))
            self.assertEqual(expected, h(out[:out_len]))

    def test_hash_prevouts(self):
        """Test functions computing hash_prevouts"""
        out, out_len = make_cbuffer('00'*32)
        # The first sample tx from BIP-0143
        bip143_tx = '0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000'
        for tx_hex, expected in [
            # Note this test case must be last for the invalid tests below
            (bip143_tx, utf8('96b827c8483d4e9b96712b6713a7b68d6e8003a781feba36c31143470b4efd37'))
            ]:
            # Compute from the tx
            tx = self.tx_deserialize_hex(tx_hex)
            # Can be called with 'all inputs marker' 0xffffffff or the actual num_inputs
            for start, count in [(0, 0xffffffff), (0, tx.num_inputs)]:
                ret = wally_tx_get_hash_prevouts(tx, start, count, out, out_len)
                self.assertEqual(ret, WALLY_OK)
                self.assertEqual(h(out[:out_len]), expected)
            # Can be called with a subset of inputs (although we have no vectors for this)
            ret = wally_tx_get_hash_prevouts(tx, 0, 1, out, out_len) # Just the first input
            self.assertEqual(ret, WALLY_OK)
            self.assertNotEqual(h(out[:out_len]), expected)

            # Compute from the underlying data
            txhashes, indices = bytearray(), (c_uint * tx.num_inputs)()
            for i in range(tx.num_inputs):
                txhash, txhash_len = make_cbuffer('00' * 32)
                ret = wally_tx_get_input_txhash(tx, i, txhash, txhash_len)
                self.assertEqual(ret, WALLY_OK)
                txhashes.extend(txhash)
                ret, txin = wally_tx_get_input_index(tx, i)
                self.assertEqual(ret, WALLY_OK)
                indices[i] = txin
            txhashes = bytes(txhashes)
            ret = wally_get_hash_prevouts(txhashes, len(txhashes),
                                          indices, len(indices), out, out_len)
            self.assertEqual(ret, WALLY_OK)
            self.assertEqual(h(out[:out_len]), expected)

        # Invalid args
        cases = [
            (None, 0, 0xffffffff, out,  out_len),     # NULL tx
            (tx,   2, 1,          out,  out_len),     # Start index >= num tx inputs
            (tx,   1, 0xffffffff, out,  out_len),     # Non-zero start index + all inputs marker
            (tx,   1, 2,          out,  out_len),     # Start index + num_inputs > num tx inputs
            (tx,   0, 0,          out,  out_len),     # Zero num_inputs
            (tx,   0, 3,          out,  out_len),     # num_inputs > num tx inputs
            (tx,   0, 0xffffffff, None, out_len),     # Null output
            (tx,   0, 0xffffffff, out,  out_len - 1), # Invalid output length
        ]
        for args in cases:
            self.assertEqual(WALLY_EINVAL, wally_tx_get_hash_prevouts(*args))

        cases = [
            (None,     len(txhashes), indices, len(indices), out,  out_len), # NULL txhashes
            (txhashes, 0,             indices, len(indices), out,  out_len), # Zero hash len
            (txhashes, 16,            indices, len(indices), out,  out_len), # Incorrect hash len
            (txhashes, len(txhashes), None,    len(indices), out,  out_len), # NULL indices
            (txhashes, len(txhashes), indices, 0,            out,  out_len), # Zero num indices
            (txhashes, len(txhashes), indices, 1,            out,  out_len), # Num indices != num hashes
            (txhashes, len(txhashes), indices, len(indices) + 2**(8 * sizeof(c_size_t)) // 32,
             out, out_len), # Num indices * hash len overflows to the hash len
            (txhashes, len(txhashes), indices, len(indices), None, out_len), # NULL output
            (txhashes, len(txhashes), indices, len(indices), out,  out_len - 1), # Invalid output length
        ]
        for args in cases:
            self.assertEqual(WALLY_EINVAL, wally_get_hash_prevouts(*args))

    def test_bip341_tweak(self):
        """Tests for computing a public/private bip341 key tweak"""
        _, is_elements_build = wally_is_elements_build()

        pubkey_cases = []
        mc = lambda h: (None, 0) if h is None else make_cbuffer(h)
        for i in range(len(JSON['scriptPubKey'])):
            case = JSON['scriptPubKey'][i]
            inter = case['intermediary']
            pubkey_cases.append((mc(case['given']['internalPubkey']),
                mc(inter['merkleRoot']), utf8(inter['tweakedPubkey'])))

        bytes_out, out_len = make_cbuffer('00'*33)
        for case in pubkey_cases:
            ((pub_key, pub_key_len), (merkle, merkle_len), expected) = case
            args = [pub_key, pub_key_len, merkle, merkle_len, 0, bytes_out, out_len]
            ret = wally_ec_public_key_bip341_tweak(*args)
            self.assertEqual(ret, WALLY_OK)
            self.assertEqual(expected, h(bytes_out[1:out_len]))
            if is_elements_build:
                # Verify that Elements tweaking produces a different tweak.
                # We don't have test vectors; the actual values are tested
                # by taproot signing tests elsewhere.
                args[4] = 0x10  # EC_FLAG_ELEMENTS
                ret = wally_ec_public_key_bip341_tweak(*args)
                self.assertEqual(ret, WALLY_OK)
                self.assertNotEqual(expected, h(bytes_out[1:out_len]))

        # Invalid args
        ((k, k_len), (m, m_len), _) = pubkey_cases[1]
        self.assertTrue(m_len != 0)  # We require a test case with merkle data
        invalid_args = [
            [None, k_len, m,    m_len, 0, bytes_out, out_len],  # NULL pubkey
            [k,    0,     m,    m_len, 0, bytes_out, out_len],  # Empty pubkey
            [k,    65,    m,    m_len, 0, bytes_out, out_len],  # Uncompressed pubkey
            [k,    15,    m,    m_len, 0, bytes_out, out_len],  # Invalid pubkey length
            [k,    k_len, None, m_len, 0, bytes_out, out_len],  # NULL merkle
            [k,    k_len, m,    0,     0, bytes_out, out_len],  # Empty merkle
            [k,    k_len, m,    15,    0, bytes_out, out_len],  # Invalid merkle length
            [k,    k_len, m,    m_len, 3, bytes_out, out_len],  # Unknown flags
            [k,    k_len, m,    m_len, 0, None,      out_len],  # NULL output
            [k,    k_len, m,    m_len, 0, bytes_out, 0],        # Empty output
            [k,    k_len, m,    m_len, 0, bytes_out, 15],       # Invalid output length
        ]
        for args in invalid_args:
            ret = wally_ec_public_key_bip341_tweak(*args)
            self.assertEqual(ret, WALLY_EINVAL)

        privkey_cases = []
        mc = lambda h: (None, 0) if h is None else make_cbuffer(h)
        for i in range(len(JSON['keyPathSpending'][0]['inputSpending'])):
            case = JSON['keyPathSpending'][0]['inputSpending'][i]
            inter, given = case['intermediary'], case['given']
            privkey_cases.append((mc(given['internalPrivkey']),
                mc(given['merkleRoot']), utf8(inter['tweakedPrivkey'])))

        bytes_out, out_len = make_cbuffer('00'*32)
        for case in privkey_cases:
            ((priv_key, priv_key_len), (merkle, merkle_len), expected) = case
            args = [priv_key, priv_key_len, merkle, merkle_len, 0, bytes_out, out_len]
            ret = wally_ec_private_key_bip341_tweak(*args)
            self.assertEqual(ret, WALLY_OK)
            self.assertEqual(expected, h(bytes_out[:out_len]))
            if is_elements_build:
                # Verify that Elements tweaking produces a different tweak, as above
                args[4] = 0x10  # EC_FLAG_ELEMENTS
                ret = wally_ec_private_key_bip341_tweak(*args)
                self.assertEqual(ret, WALLY_OK)
                self.assertNotEqual(expected, h(bytes_out[:out_len]))

        # Invalid args
        ((k, k_len), (m, m_len), _) = privkey_cases[1]
        self.assertTrue(m_len != 0)  # We require a test case with merkle data
        invalid_args = [
            [None, k_len, m,    m_len, 0, bytes_out, out_len],  # NULL private key
            [k,    0,     m,    m_len, 0, bytes_out, out_len],  # Empty private key
            [k,    15,    m,    m_len, 0, bytes_out, out_len],  # Invalid private key length
            [k,    k_len, None, m_len, 0, bytes_out, out_len],  # NULL merkle
            [k,    k_len, m,    0,     0, bytes_out, out_len],  # Empty merkle
            [k,    k_len, m,    15,    0, bytes_out, out_len],  # Invalid merkle length
            [k,    k_len, m,    m_len, 3, bytes_out, out_len],  # Unknown flags
            [k,    k_len, m,    m_len, 0, None,      out_len],  # NULL output
            [k,    k_len, m,    m_len, 0, bytes_out, 0],        # Empty output
            [k,    k_len, m,    m_len, 0, bytes_out, 15],       # Invalid output length
        ]
        for args in invalid_args:
            ret = wally_ec_private_key_bip341_tweak(*args)
            self.assertEqual(ret, WALLY_EINVAL)

    def test_get_btc_taproot_signature_hash(self):
        """Tests for computing the BTC taproot signature hash"""

        keyspend_case = JSON['keyPathSpending'][0]
        input_spending = keyspend_case['inputSpending']
        utxos = keyspend_case['given']['utxosSpent']
        num_utxos = len(utxos)

        scripts = pointer(wally_map())
        wally_map_init_alloc(num_utxos, None, scripts)
        values = (c_uint64 * num_utxos)()
        num_values = num_utxos
        # Bad/Faked data for invalid parameter checks
        empty_map = pointer(wally_map())
        non_tr_scripts = pointer(wally_map())
        wally_map_init_alloc(num_utxos, None, non_tr_scripts)
        fake_script, fake_script_len = make_cbuffer('00')
        fake_annex, fake_annex_len = make_cbuffer('5000')
        bad_annex, bad_annex_len = make_cbuffer('00')

        for i, utxo in enumerate(utxos):
            script, script_len = make_cbuffer(utxo['scriptPubKey'])
            wally_map_add_integer(scripts, i, script, script_len)
            wally_map_add_integer(non_tr_scripts, i, fake_script, fake_script_len)
            values[i] = int(utxo['amountSats'])

        tx = self.tx_deserialize_hex(keyspend_case['given']['rawUnsignedTx'])
        bytes_out, out_len = make_cbuffer('00'*32)

        for input_index in range(len(input_spending)):
            sighash = input_spending[input_index]['given']['hashType']
            index = input_spending[input_index]['given']['txinIndex']
            expected = utf8(input_spending[input_index]['intermediary']['sigHash'])

            # Unused in these tests
            tapleaf_script = None
            tapleaf_script_len = 0
            key_version = 0
            codesep_pos = 0xFFFFFFFF
            flags = 0
            annex = None
            annex_len = 0

            args = [tx, index, scripts, values, num_values, tapleaf_script, tapleaf_script_len,
                    key_version, codesep_pos, annex, annex_len, sighash, flags, bytes_out, out_len]

            self.assertEqual(wally_tx_get_btc_taproot_signature_hash(*args), WALLY_OK)
            self.assertEqual(out_len, 32)
            self.assertEqual(expected, h(bytes_out[:out_len]))

        # Test that signing with a provided tapleaf script/annex works
        args[5] = fake_script
        args[6] = fake_script_len
        self.assertEqual(wally_tx_get_btc_taproot_signature_hash(*args), WALLY_OK)
        args[9] = fake_annex
        args[10] = fake_annex_len
        self.assertEqual(wally_tx_get_btc_taproot_signature_hash(*args), WALLY_OK)

        # Invalid args
        invalid_cases = [
            [(0,  None)],            # NULL tx
            [(1,  50)],              # Invalid index
            [(2,  None)],            # NULL scripts
            [(2,  empty_map)],       # Missing script(s)
            [(2,  non_tr_scripts)],  # Non-taproot script (for the input being signed)
            [(3,  None)],            # NULL values
            [(4,  0)],               # Missing values
            [(4,  1)],               # Too few values
            [(5,  fake_script)],     # Zero-length tapleaf script
            [(6,  fake_script_len)], # NULL tapleaf script
            [(7,  2)],               # Invalid key version (only 0/1 are allowed)
            [(9,  fake_annex)],      # Zero length annex
            [(10, fake_annex_len)],  # NULL annex
            [(9,  bad_annex), (10, bad_annex_len)], # Missing 0x50 annex prefix
            [(11, 0xffffffff)],      # Invalid sighash
            [(12, 0x1)],             # Unknown flag(s)
            [(13, None)],            # NULL output
            [(14, 0)],               # Zero length output
            [(14, 33)],              # Incorrect length output
        ]
        for case in invalid_cases:
            args = [tx, index, scripts, values, num_values, tapleaf_script, tapleaf_script_len,
                    key_version, codesep_pos, annex, annex_len, sighash, flags, bytes_out, out_len]
            for i, arg in case:
                args[i] = arg
            ret = wally_tx_get_btc_taproot_signature_hash(*args)
            self.assertEqual(ret, WALLY_EINVAL)

        # Too many values: the allocation size would overflow
        args = [tx, index, scripts, values, num_values, tapleaf_script, tapleaf_script_len,
                key_version, codesep_pos, annex, annex_len, sighash, flags, bytes_out, out_len]
        args[4] = (2 ** (8 * sizeof(c_size_t)) - 1) // sizeof(wally_map_item) + 1
        ret = wally_tx_get_btc_taproot_signature_hash(*args)
        self.assertEqual(ret, WALLY_ENOMEM)

    def test_taproot_signature_hash_cache(self):
        """Test that caching doesn't change taproot signature hashes"""
        keyspend_case = JSON['keyPathSpending'][0]
        utxos = keyspend_case['given']['utxosSpent']
        tx = self.tx_deserialize_hex(keyspend_case['given']['rawUnsignedTx'])

        def make_map(n):
            m = pointer(wally_map())
            self.assertEqual(wally_map_init_alloc(n, None, m), WALLY_OK)
            return m

        scripts, values = make_map(len(utxos)), make_map(len(utxos))
        for i, utxo in enumerate(utxos):
            script, script_len = make_cbuffer(utxo['scriptPubKey'])
            wally_map_add_integer(scripts, i, script, script_len)
            value = int(utxo['amountSats']).to_bytes(8, 'little')
            wally_map_add_integer(values, i, value, len(value))

        def get_sighash(tapleaf_hex, annex_hex, cache):
            tapleaf, tapleaf_len = make_cbuffer(tapleaf_hex) if tapleaf_hex else (None, 0)
            annex, annex_len = make_cbuffer(annex_hex) if annex_hex else (None, 0)
            bytes_out, out_len = make_cbuffer('00'*32)
            ret = wally_tx_get_input_signature_hash(tx, 0, scripts, None, values,
                                                    tapleaf, tapleaf_len, 0, 0xffffffff,
                                                    annex, annex_len, None, 0,
                                                    0, SIGTYPE_SW_V1, cache,
                                                    bytes_out, out_len)
            self.assertEqual(ret, WALLY_OK)
            return h(bytes_out[:out_len])

        # A tapleaf script can have the same bytes as an annex
        colliding = '5051'
        for calls in [
            [(colliding, colliding)],
            [(colliding, colliding), (colliding, colliding)],
            [(None, colliding), (colliding, None), (colliding, colliding)],
            [(colliding, None), (None, colliding), (colliding, colliding)],
        ]:
            cache = make_map(0)
            for tapleaf_hex, annex_hex in calls:
                expected = get_sighash(tapleaf_hex, annex_hex, None)
                self.assertEqual(get_sighash(tapleaf_hex, annex_hex, cache), expected)
            wally_map_free(cache)

    def test_get_elements_taproot_signature_hash(self):
        """Tests for computing the Elements taproot signature hash"""
        _, is_elements_build = wally_is_elements_build()
        if not is_elements_build:
            self.skipTest('Elements support is disabled')

        keyspend_case = JSON['keyPathSpending'][1]
        input_spending = keyspend_case['inputSpending']
        utxos = keyspend_case['given']['utxosSpent']
        genesis = bytes.fromhex(keyspend_case['given']['genesisBlockhash'])
        genesis, genesis_len = make_cbuffer(bytes(reversed(genesis)).hex())
        num_utxos = len(utxos)

        def make_map(n):
            m = pointer(wally_map())
            wally_map_init_alloc(n, None, m)
            return m

        scripts, values, assets = [make_map(num_utxos) for i in range(3)]
        # Bad/Faked data for invalid parameter checks
        empty_map = pointer(wally_map())
        non_tr_scripts = pointer(wally_map())
        wally_map_init_alloc(num_utxos, None, non_tr_scripts)
        fake_script, fake_script_len = make_cbuffer('00')
        fake_annex, fake_annex_len = make_cbuffer('5000')
        bad_annex, bad_annex_len = make_cbuffer('00')

        for i, utxo in enumerate(utxos):
            for k, m in [
                ('scriptPubKey',    scripts),
                ('assetCommitment', assets),
                ('valueCommitment', values)
            ]:
                v, v_len = make_cbuffer(utxo[k])
                wally_map_add_integer(m, i, v, v_len)

            wally_map_add_integer(non_tr_scripts, i, fake_script, fake_script_len)

        tx = self.tx_deserialize_hex(keyspend_case['given']['rawUnsignedTx'], True)
        bytes_out, out_len = make_cbuffer('00'*32)

        # Segwit v0 signature hashes require a valid input index
        ret, num_inputs = wally_tx_get_num_inputs(tx)
        self.assertEqual(ret, WALLY_OK)
        value, value_len = make_cbuffer('010000000000001388')
        ret = wally_tx_get_elements_signature_hash(tx, num_inputs, fake_script, fake_script_len,
                                                   value, value_len, 1, 1,
                                                   bytes_out, out_len)
        self.assertEqual(ret, WALLY_EINVAL)

        for input_index in range(len(input_spending)):
            sighash = input_spending[input_index]['given']['hashType']
            index = input_spending[input_index]['given']['txinIndex']
            expected = utf8(input_spending[input_index]['intermediary']['sigHash'])

            # Unused in these tests
            tapleaf_script = None
            tapleaf_script_len = 0
            key_version = 0
            codesep_pos = 0xFFFFFFFF
            flags = SIGTYPE_SW_V1
            annex = None
            annex_len = 0
            cache = None

            args = [tx, index, scripts, assets, values, tapleaf_script, tapleaf_script_len,
                    key_version, codesep_pos, annex, annex_len, genesis, genesis_len,
                    sighash, flags, cache, bytes_out, out_len]

            self.assertEqual(wally_tx_get_input_signature_hash(*args), WALLY_OK)
            self.assertEqual(out_len, 32)
            self.assertEqual(expected, h(bytes_out[:out_len]))

        # Test that signing with a provided tapleaf script/annex works
        for calls in [
            [('00',   None)],    # tapleaf script only
            [(None,   '5000')],  # annex only
            [('00',   '5000')],  # tapleaf script and annex
            # Permutations of identical tapleaf script and annex
            [('5051', '5051')],
            [('5051', '5051'), ('5051', '5051')],
            [(None,   '5051'), ('5051', None),   ('5051', '5051')],
            [('5051',  None),  (None,   '5051'), ('5051', '5051')],
        ]:
            cache = make_map(0)
            for tapleaf_script, annex in calls:
                args[5], args[6] = make_cbuffer(tapleaf_script) if tapleaf_script else (None, 0)
                args[9], args[10] = make_cbuffer(annex) if annex else (None, 0)
                args[15] = None
                self.assertEqual(wally_tx_get_input_signature_hash(*args), WALLY_OK)
                uncached = h(bytes_out[:out_len])
                args[15] = cache
                self.assertEqual(wally_tx_get_input_signature_hash(*args), WALLY_OK)
                cached = h(bytes_out[:out_len])
                self.assertEqual(uncached, cached)
            wally_map_free(cache)

        # Script path signing commits to the Elements tapscript leaf version
        # 0xc4 (not 0xc0). Expected values are computed independently of wally
        # following Elements' TaprootSignatureHash() (test_framework/script.py).
        leaf_script, leaf_script_len = make_cbuffer(
            '208bc7431d9285a064b0328b6333f3a20b86664437b6de8f4e26e6bbdee258f048ac')
        cache = make_map(0)
        for sp_index, sp_sighash, sp_expected in [
            (0, 0x00, '1389dc115dd1623be501bd1c4dc1558f66b767b4e48b91b0185ff3d315fbff15'),
            (1, 0x83, '9b9afc640a736c82867ef0143d9adb93fd738bfa81ca342c06a2ef681ac0a4e4'),
        ]:
            for sp_cache in [None, cache, cache]:
                sp_args = [tx, sp_index, scripts, assets, values,
                           leaf_script, leaf_script_len, 0, 0xFFFFFFFF,
                           None, 0, genesis, genesis_len,
                           sp_sighash, SIGTYPE_SW_V1, sp_cache, bytes_out, out_len]
                self.assertEqual(wally_tx_get_input_signature_hash(*sp_args), WALLY_OK)
                self.assertEqual(utf8(sp_expected), h(bytes_out[:out_len]))

        # Invalid args
        invalid_cases = [
            [(0,  None)],            # NULL tx
            [(1,  50)],              # Invalid index
            [(2,  None)],            # NULL scripts
            [(2,  empty_map)],       # Missing script(s)
            [(2,  non_tr_scripts)],  # Non-taproot script (for the input being signed)
            [(3,  None)],            # NULL assets
            [(3,  empty_map)],       # Missing asset(s)
            [(3,  scripts)],         # Invalid asset(s)
            [(4,  None)],            # NULL values
            [(4,  empty_map)],       # Missing values(s)
            [(4,  scripts)],         # Invalid values(s)
            [(5,  fake_script)],     # Zero-length tapleaf script
            [(6,  fake_script_len)], # NULL tapleaf script
            [(7,  2)],               # Invalid key version (only 0/1 are allowed)
            [(8,  1)],               # Code separator position given (TODO: Implement)
            [(9,  fake_annex)],      # Zero length annex
            [(10, fake_annex_len)],  # NULL annex
            [(9,  bad_annex), (10, bad_annex_len)], # Missing 0x50 annex prefix
            [(11, None)],            # NULL genesis blockhash
            [(12, 0)],               # Empty genesis blockhash
            [(12, 16)],              # Invalid genesis blockhash len
            [(13, 0xffffffff)],      # Invalid sighash
            [(14, 0xff)],            # Unknown flag(s)
            [(16, None)],            # NULL output
            [(17, 0)],               # Zero length output
            [(17, 33)],              # Incorrect length output
        ]
        for case in invalid_cases:
            args = [tx, index, scripts, assets, values, tapleaf_script, tapleaf_script_len,
                    key_version, codesep_pos, annex, annex_len, genesis, genesis_len,
                    sighash, flags, None, bytes_out, out_len]

            for i, arg in case:
                args[i] = arg
            ret = wally_tx_get_input_signature_hash(*args)
            self.assertEqual(ret, WALLY_EINVAL)

    def test_elements_taproot_non_issuance_rangeproofs(self):
        """Tests taproot signature hashes commit to all issuance rangeproofs"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        # Input 1 is not an issuance, but has issuance amount and inflation
        # keys rangeproofs in its witness. Elements commits to these in
        # sha_issuance_rangeproofs regardless (GetIssuanceRangeproofsSHA256).
        # Expected hashes are from TaprootSignatureHash() in the Elements
        # functional test framework (test_framework/script.py).
        tx_hex = '0200000001021d4a79f38eff9c3c258ea1a98000d94707d5f57f2ccad03081ffd5632e54521e0100000000fdffffffd833b28fe67098b4891319d6cdfbb5bd36be54d916189376d314eac8c889f91b0200000000fdffffff010159ef870ed4d7c5f967c095f29b873f38927867bc23c4cd6203f2fc080d7ea10a014571a0c6eb8df91f0001510000000000000108cc4053323d31d2f00005168dc742880678343931121400000000'
        tx = self.tx_deserialize_hex(tx_hex, True)
        self.assertEqual(0, tx.inputs[1].features & 0x2) # Not an issuance
        self.assertEqual(5, tx.inputs[1].issuance_amount_rangeproof_len)
        self.assertEqual(6, tx.inputs[1].inflation_keys_rangeproof_len)

        scripts, assets, values = [pointer(wally_map()) for i in range(3)]
        for m in (scripts, assets, values):
            self.assertEqual(WALLY_OK, wally_map_init_alloc(2, None, m))
        for i, (script, asset, value) in enumerate([
            ('5120ab80c561f7fb93b6bb996a7d814499d6e21a789f6a4b8a464974df3004977c12',
             '010904bc240217a8e01b8234ad15c76c2a1bf3aa624875e07d88b1d1c46631e0d4',
             '01292a26060cf5de3b'),
            ('512016db865250e931c647f85ec1b9ffae7afcbfc4c7a78664818866f8de4160f8bf',
             '01e08fd7b4a84fec1446ac1a25235cedc8b20c36e9d3969f8f9aad940e8705dbb8',
             '01a66dd84048dde6df'),
        ]):
            for m, v in ((scripts, script), (assets, asset), (values, value)):
                v, v_len = make_cbuffer(v)
                self.assertEqual(WALLY_OK, wally_map_add_integer(m, i, v, v_len))

        genesis, genesis_len = make_cbuffer('44' * 32)
        out, out_len = make_cbuffer('00' * 32)
        for index, sighash, expected in [
            (0, 0x00, '5cf0b803f86b14bef6582562dbef667d1ae8fc2fc1e8f3eb676e0346d5ec124f'),
            (0, 0x01, '88a70eb8532b52acc6f5bae3ff5d2eb24e6e5b7f78bb18b445bbfef91c40e7be'),
            (0, 0x02, 'ee5d9211588c49c2b12fbd457bc808d124ca11a0c9bd65deff706d98785fa9a5'),
            (0, 0x03, 'e06dbe2803e4a009d52e7bf3e2bdcffcf89812077a84b9c4146e3fdb88495476'),
            (0, 0x81, '83fc35bd2fe885eb5d1c43ba6743648d52e3827de2de7705ab5218cb03071aaf'),
            (1, 0x00, '53cd48c1ed5a88a9d1734114ff7c037364fbc26fab86958cde285dd9dbb3d7d0'),
            (1, 0x01, '1492765d4c81b1a9cfc0a85d25f6c9acc0e63a12818618e208c495566f01ffe4'),
            (1, 0x02, '0daab043fbe098257a6d2d319f17236710013e7f63a40485bcce7406cd0a8be4'),
            (1, 0x81, 'a345c693d429a1af72bb4f993119cba771a5364fed435c483a7f31845dad99b3'),
        ]:
            ret = wally_tx_get_input_signature_hash(
                tx, index, scripts, assets, values, None, 0, 0, 0xffffffff,
                None, 0, genesis, genesis_len, sighash, SIGTYPE_SW_V1,
                None, out, out_len)
            self.assertEqual((ret, h(out[:out_len])), (WALLY_OK, utf8(expected)))

        for m in (scripts, assets, values):
            self.assertEqual(WALLY_OK, wally_map_free(m))

    def test_get_elements_legacy_signature_hash(self):
        """Tests for computing pre-segwit Elements signature hashes"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        tx_hex = '02000000010211111111111111111111111111111111111111111111111111111111111111110000000000fdffffff44111111111111111111111111111111111111111111111111111111111111110100008000feffffff00000000000000000000000000000000000000000000000000000000000000002222222222222222222222222222222222222222222222222222222222222222010000000001406f400100000000000003e8030a555555555555555555555555555555555555555555555555555555555555555508666666666666666666666666666666666666666666666666666666666666666602777777777777777777777777777777777777777777777777777777777777777716001433333333333333333333333333333333333333330125b251070e29ca19043cf33ccd7324e2ddab03ecc4ae0b5e77c4fc0e5cf6c95a01000000000000138800066a04010203040125b251070e29ca19043cf33ccd7324e2ddab03ecc4ae0b5e77c4fc0e5cf6c95a0100000000000000fa00000000000000000000000000000501000102030860230000aabbccdd0001ee0000'
        tx = self.tx_deserialize_hex(tx_hex, True)
        script, script_len = make_cbuffer('76a914' + '33' * 20 + '88ac')
        values = pointer(wally_map()) # Unused for pre-segwit signing
        self.assertEqual(wally_map_init_alloc(1, None, values), WALLY_OK)
        out, out_len = make_cbuffer('00' * 32)

        # Computed following Elements' CTransactionSignatureSerializer,
        # matching the results from release_1.3.1
        for index, sighash, expected in [
            (0, 0x01, 'a4a6cba4653dcef253e4770dd1bb9590b411d28bf66468334b5c9881c0cc8bef'),
            (0, 0x41, 'e053bfc2f83196574dafec1f68737fc29daab3a83455943ddeb45a153727c9b9'),
            (0, 0x42, '7cee69e46d40ff4cbaa50dd62cfeea6a29be5a3e080c2b7878ddb4ece9428c73'),
            (0, 0x43, '37623d55121cd04861f8894c67f92c7f9df78198e43c997db46b7e0f324f4df6'),
            (0, 0xc1, '04e671e3f4b573d36b368653f9af348286988b3c48ba2953c5b49e37519bfd49'),
            (0, 0xc2, 'ddbf2edd2096db5b53e9e0e9968cb9bbae79ab79e5e3ab4733a5d198aa4afd38'),
            (0, 0xc3, '46014e4e1e5f502eaabaae2f970eeb51fc99a0a34e73e4a682f1a520cb96ff74'),
            (1, 0x41, 'd6fbed522c70fd474401e232c4b8adffe99996adeeae1ae576f61da005cbd875'),
            (1, 0x42, '442d3e2ba33f5a9aba423026996ae7eb958b4f11984fbaf4d3a313f3570b3610'),
            (1, 0xc1, 'cf1291ba1b27689770d525d95d2a9754a32e9b9b2060a8aa044e97eab17ddc70'),
            (1, 0xc2, '695985760a92832d5b4e5578f412eb80002ee5f0625ec0c7375f70108eee8ce1'),
            # SIGHASH_SINGLE: the output before the index is an Elements
            # null CTxOut(), which release_1.3.1 hashed incorrectly
            (1, 0x03, '2a927100f235136a859502d86b8388fef8ecb2d9621bd6a57d99bf638e523470'),
            (1, 0x43, '920c8f57793dcb56760b891f1fc8e5499d2958e894ee0080fd5e71176464dae6'),
            (1, 0x83, '896563e9828bfb1443ab082e634cd7ce987c4fa8a76471d47a186d3c5e59d922'),
            (1, 0xc3, 'd77344fcaa3bd87ebcc3becb04e11453d402bb53ab0d17d137607b80dd8b34bb'),
        ]:
            ret = wally_tx_get_elements_signature_hash(tx, index, script, script_len,
                                                       None, 0, sighash, 0,
                                                       out, out_len)
            self.assertEqual((ret, h(out[:out_len])), (WALLY_OK, utf8(expected)))

            args = [tx, index, None, None, values, script, script_len,
                    0, 0xffffffff, None, 0, None, 0,
                    sighash, SIGTYPE_PRE_SW, None, out, out_len]
            ret = wally_tx_get_input_signature_hash(*args)
            self.assertEqual((ret, h(out[:out_len])), (WALLY_OK, utf8(expected)))

    def test_elip203(self):
        """Tests for deserializing ELIP203 test vectors"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        # From https://github.com/ElementsProject/ELIPs/blob/main/elip-0203.mediawiki
        with open(root_dir + 'src/data/elip203_vectors.json', 'r') as f:
           ELIP203_TEST_VECTORS = json.load(f)

        for case in ELIP203_TEST_VECTORS['cases']:
            tx_hex = case['tx']
            tx = self.tx_deserialize_hex(tx_hex, is_elements=True)
            self.assertEqual(tx_hex, self.tx_serialize_hex(tx))

    def test_elements_issuance_commitments(self):
        """Tests for setting Elements input issuance and output commitments"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        nonce, nonce_len = make_cbuffer('11' * 32)
        asset, asset_len = make_cbuffer('01' + '22' * 32)
        value, value_len = make_cbuffer('01' + '00' * 7 + '01')

        # NULL input/output
        self.assertEqual(WALLY_EINVAL, wally_tx_elements_input_issuance_set(
            None, nonce, nonce_len, nonce, nonce_len, value, value_len,
            None, 0, None, 0, None, 0))
        self.assertEqual(WALLY_EINVAL, wally_tx_elements_output_commitment_set(
            None, asset, asset_len, value, value_len, None, 0, None, 0, None, 0))

        # Setting twice replaces (and frees) the previously set values
        txin = wally_tx_input()
        txout = wally_tx_output()
        for _ in range(2):
            ret = wally_tx_elements_input_issuance_set(
                txin, nonce, nonce_len, nonce, nonce_len, value, value_len,
                None, 0, None, 0, None, 0)
            self.assertEqual(ret, WALLY_OK)
            self.assertEqual(txin.issuance_amount_len, value_len)
            ret = wally_tx_elements_output_commitment_set(
                txout, asset, asset_len, value, value_len, None, 0, None, 0, None, 0)
            self.assertEqual(ret, WALLY_OK)
            self.assertEqual((txout.asset_len, txout.value_len), (asset_len, value_len))
        self.assertEqual(WALLY_OK, wally_tx_elements_input_issuance_free(txin))
        self.assertEqual(WALLY_OK, wally_tx_elements_output_commitment_free(txout))

        # value/asset/nonce commitments + validity
        values = (('08' + 'aa' * 32, True),  ('09' + 'aa' * 32, True),
                  ('01' + 'aa' * 8,  True),  (None,             True), ('00', False),
                  ('08' + 'aa' * 8,  False), ('09' + 'aa' * 8,  False),
                  ('01' + 'aa' * 32, False), ('08',             False),
                  ('01' + 'aa' * 9,  False))
        assets = (('0a' + 'aa' * 32, True),  ('0b' + 'aa' * 32, True),
                  ('01' + 'aa' * 32, True),  (None,             True), ('00', False),
                  ('0a' + 'aa' * 8,  False), ('0a',             False),
                  ('08' + 'aa' * 32, False), ('00' + 'aa' * 32, False))
        nonces = (('02' + 'aa' * 32, True),  ('03' + 'aa' * 32, True),
                  ('01' + 'aa' * 32, True),  (None,             True), ('00', False),
                  ('02' + 'aa' * 8,  False), ('02',             False),
                  ('0a' + 'aa' * 32, False), ('00' + 'aa' * 32, False))

        script, script_len = make_cbuffer('51')
        txhash, txhash_len = make_cbuffer('00' * 32)
        out_p, in_p = pointer(wally_tx_output()), pointer(wally_tx_input())
        self.assertEqual(WALLY_OK, wally_tx_elements_output_init_alloc(
            script, script_len, None, 0, None, 0, None, 0, None, 0, None, 0, out_p))
        # Pass a blinding nonce so the input is an issuance, i.e. its
        # issuance amount and inflation keys commitments are serialized
        self.assertEqual(WALLY_OK, wally_tx_elements_input_init_alloc(
            txhash, txhash_len, 0, 0xffffffff, script, script_len, None,
            txhash, txhash_len, None, 0, None, 0, None, 0, None, 0, None, 0, None, in_p))
        txout, txin = out_p.contents, in_p.contents
        flags = USE_ELEMENTS | ALLOW_PARTIAL
        raw_tx = pointer(wally_tx())
        self.assertEqual(WALLY_OK, wally_tx_init_alloc(TX_MAX_VERSION, 0, 0, 0, raw_tx))

        def check_tx_serializes(ct, num_ct, txin=None, txout=None):
            """Check that a tx holding the given input and/or output serializes"""
            tx = pointer(wally_tx())
            self.assertEqual(WALLY_OK, wally_tx_init_alloc(TX_MAX_VERSION, 0, 0, 0, tx))
            if txin is not None:
                self.assertEqual(WALLY_OK, wally_tx_add_input(tx, txin))
            if txout is not None:
                self.assertEqual(WALLY_OK, wally_tx_add_output(tx, txout))
            ret, length = wally_tx_get_length(tx, flags)
            self.assertEqual(WALLY_OK, ret)
            self.assertTrue(length)
            # Serialization must fill exactly the calculated length
            out, out_len = make_cbuffer('00' * length)
            self.assertEqual((WALLY_OK, length),
                             wally_tx_to_bytes(tx, flags, out, out_len))
            if ct:
                # Each commitment that was set must have been serialized
                self.assertEqual(num_ct, out.count(ct))
            # The tx has no witness data, so its weight is 4x its length
            self.assertEqual((WALLY_OK, length * 4), wally_tx_get_weight(tx))
            self.assertEqual(WALLY_OK, wally_tx_free(tx))

        def check_tx_unserializable(txin=None, txout=None):
            """Check that a tx holding the given input/output cannot be written"""
            tx = pointer(wally_tx())
            self.assertEqual(WALLY_OK, wally_tx_init_alloc(TX_MAX_VERSION, 0, 0, 0, tx))
            if txin is not None:
                self.assertEqual(WALLY_OK, wally_tx_add_input(tx, txin))
            if txout is not None:
                self.assertEqual(WALLY_OK, wally_tx_add_output(tx, txout))
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_length(tx, flags))
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_weight(tx))
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_to_bytes(tx, flags, None, 0))
            self.assertEqual(WALLY_OK, wally_tx_free(tx))

        for hex_in, valid in values:
            ct, ct_len = make_cbuffer(hex_in)
            expected = WALLY_OK if valid else WALLY_EINVAL
            self.assertEqual(expected, wally_tx_output_set_value(txout, ct, ct_len))
            self.assertEqual(expected, wally_tx_input_set_issuance_amount(txin, ct, ct_len))
            self.assertEqual(expected, wally_tx_input_set_inflation_keys(txin, ct, ct_len))
            self.assertEqual(expected, wally_tx_elements_output_commitment_set(
                txout, None, 0, ct, ct_len, None, 0, None, 0, None, 0))
            self.assertEqual(expected, wally_tx_add_elements_raw_output(
                raw_tx, script, script_len, None, 0, ct, ct_len, None, 0, None, 0, None, 0, 0))
            # Issuance amount only, inflation keys only, then both
            for amount, keys in ((ct, None), (None, ct), (ct, ct)):
                amount_len, keys_len = ct_len if amount else 0, ct_len if keys else 0
                self.assertEqual(expected, wally_tx_elements_input_issuance_set(
                    txin, None, 0, None, 0, amount, amount_len, keys, keys_len,
                    None, 0, None, 0))
                self.assertEqual(expected, wally_tx_add_elements_raw_input(
                    raw_tx, txhash, txhash_len, 0, 0xffffffff, None, 0, None,
                    None, 0, None, 0, amount, amount_len, keys, keys_len,
                    None, 0, None, 0, None, 0))
            if valid:
                if ct is not None:
                    check_tx_serializes(ct, 3, txin=txin, txout=txout)
                else:
                    # With both issuance amounts null serializing fails
                    check_tx_unserializable(txin=txin, txout=txout)

        for hex_in, valid in assets:
            ct, ct_len = make_cbuffer(hex_in)
            expected = WALLY_OK if valid else WALLY_EINVAL
            self.assertEqual(expected, wally_tx_output_set_asset(txout, ct, ct_len))
            self.assertEqual(expected, wally_tx_elements_output_commitment_set(
                txout, ct, ct_len, None, 0, None, 0, None, 0, None, 0))
            self.assertEqual(expected, wally_tx_add_elements_raw_output(
                raw_tx, script, script_len, ct, ct_len, None, 0, None, 0, None, 0, None, 0, 0))
            if valid:
                check_tx_serializes(ct, 1, txout=txout)

        for hex_in, valid in nonces:
            ct, ct_len = make_cbuffer(hex_in)
            expected = WALLY_OK if valid else WALLY_EINVAL
            self.assertEqual(expected, wally_tx_output_set_nonce(txout, ct, ct_len))
            self.assertEqual(expected, wally_tx_elements_output_commitment_set(
                txout, None, 0, None, 0, ct, ct_len, None, 0, None, 0))
            self.assertEqual(expected, wally_tx_add_elements_raw_output(
                raw_tx, script, script_len, None, 0, None, 0, ct, ct_len, None, 0, None, 0, 0))
            if valid:
                check_tx_serializes(ct, 1, txout=txout)
        wally_tx_free(raw_tx)

        # Callers can modify tx structs directly, so adding and serializing
        # must reject commitments with a length that doesn't match their
        # prefix, or with a mismatched pointer/length pair
        self.assertEqual(WALLY_OK, wally_tx_init_alloc(TX_MAX_VERSION, 0, 0, 0, raw_tx))
        self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_input(
            raw_tx, txhash, txhash_len, 0, 0xffffffff, None, 0, None,
            txhash, txhash_len, None, 0, *make_cbuffer(values[0][0]),
            *make_cbuffer(values[0][0]), None, 0, None, 0, None, 0))
        self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_output(
            raw_tx, script, script_len, *make_cbuffer(assets[0][0]),
            *make_cbuffer(values[0][0]), *make_cbuffer(nonces[0][0]), None, 0, None, 0, 0))
        tx_in, tx_out = raw_tx.contents.inputs[0], raw_tx.contents.outputs[0]
        ret, length = wally_tx_get_length(raw_tx, flags)
        self.assertEqual(WALLY_OK, ret)
        out_buf, out_buf_len = make_cbuffer('00' * length)

        def assert_invalid():
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_length(raw_tx, flags))
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_weight(raw_tx))
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_to_bytes(raw_tx, flags,
                                                                  out_buf, out_buf_len))
            self.assertEqual(WALLY_EINVAL, add_fn(raw_tx, obj))

        for obj, field, add_fn, bad_prefix in (
            (tx_in,  'issuance_amount', wally_tx_add_input,  0x01),
            (tx_in,  'inflation_keys',  wally_tx_add_input,  0x01),
            (tx_out, 'asset',           wally_tx_add_output, 0x00),
            (tx_out, 'value',           wally_tx_add_output, 0x01),
            (tx_out, 'nonce',           wally_tx_add_output, 0x00),
        ):
            good_ptr, good_len = getattr(obj, field), getattr(obj, field + '_len')
            prefix = cast(good_ptr, POINTER(c_ubyte))
            good_prefix = prefix[0]

            # A 33 byte commitment marked as explicit (9 bytes) or null (1 byte)
            prefix[0] = bad_prefix
            assert_invalid()
            prefix[0] = good_prefix

            # NULL pointer with non-zero length (len == 1 matches NULL commitment len)
            setattr(obj, field, None)
            setattr(obj, field + '_len', 1)
            assert_invalid()

            # Non-NULL pointer with zero length
            setattr(obj, field, good_ptr)
            setattr(obj, field + '_len', 0)
            assert_invalid()

            # Put the good value back
            setattr(obj, field, good_ptr)
            setattr(obj, field + '_len', good_len)
            self.assertEqual((WALLY_OK, length), wally_tx_get_length(raw_tx, flags))

        wally_tx_free(raw_tx)
        wally_tx_output_free(out_p)
        wally_tx_input_free(in_p)

    def test_elements_input_clone_malloc_fail(self):
        """Test that allocation failures when cloning inputs return WALLY_ENOMEM"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        txhash, txhash_len = make_cbuffer('00' * 32)
        script, script_len = make_cbuffer('51')
        witness = tx_witness_stack_create(['aa' * 4])
        pegin_witness = tx_witness_stack_create(['aa' * 4] * 2)
        src = pointer(wally_tx_input())
        ret = wally_tx_elements_input_init_alloc(txhash, txhash_len, 0, 0xffffffff,
                                                 script, script_len, witness,
                                                 None, 0, None, 0, None, 0, None, 0,
                                                 None, 0, None, 0, pegin_witness, src)
        self.assertEqual(ret, WALLY_OK)
        wally_tx_witness_stack_free(witness)
        wally_tx_witness_stack_free(pegin_witness)

        def check_clone():
            clone = pointer(wally_tx_input())
            ret = wally_tx_input_clone_alloc(src, clone)
            if ret != WALLY_ENOMEM:
                self.assertEqual(clone.contents.witness.contents.num_items, 1)
                self.assertEqual(clone.contents.pegin_witness.contents.num_items, 2)
                wally_tx_input_free(clone)
            return ret

        self.assertEqual(malloc_fail_loop(check_clone), WALLY_OK)
        wally_tx_input_free(src)

    def test_elements_raw_input_features(self):
        """Tests that adding raw Elements inputs sets issuance/peg-in features"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        IS_ISSUANCE, IS_PEGIN = 0x02, 0x04 # WALLY_TX_IS_ISSUANCE/WALLY_TX_IS_PEGIN
        ISSUANCE_FLAG, PEGIN_FLAG = 0x80000000, 0x40000000
        txhash, txhash_len = make_cbuffer('11' * 32)
        nonce, nonce_len = make_cbuffer('22' * 32)
        value, value_len = make_cbuffer('010000000000000001')
        pegin_witness = pointer(wally_tx_witness_stack())
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_init_alloc(1, pegin_witness))
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_add(pegin_witness, value, value_len))
        empty_witness = pointer(wally_tx_witness_stack())
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_init_alloc(0, empty_witness))

        # The issuance feature is set from the issuance data given: the
        # issuance flag does not need to be passed in the utxo index, but
        # is respected if it is. The peg-in feature is only set from the
        # peg-in flag: passing a peg-in witness does not make the input a
        # peg-in. Both flags are always masked out of the index.
        for flags in [0, ISSUANCE_FLAG, PEGIN_FLAG, ISSUANCE_FLAG | PEGIN_FLAG]:
            for amount, keys, pegin, expected in [
                (False, False, None,          0),
                (True,  False, None,          IS_ISSUANCE),
                (False, True,  None,          IS_ISSUANCE),
                (True,  True,  None,          IS_ISSUANCE),
                (False, False, pegin_witness, 0),
                (True,  False, pegin_witness, IS_ISSUANCE),
                (False, False, empty_witness, 0),
            ]:
                if flags & ISSUANCE_FLAG:
                    expected |= IS_ISSUANCE
                if flags & PEGIN_FLAG:
                    expected |= IS_PEGIN
                tx = pointer(wally_tx())
                self.assertEqual(WALLY_OK, wally_tx_init_alloc(2, 0, 1, 1, tx))
                self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_input(
                    tx, txhash, txhash_len, 5 | flags, 0xffffffff, None, 0, None,
                    nonce, nonce_len, nonce, nonce_len,
                    value if amount else None, value_len if amount else 0,
                    value if keys else None, value_len if keys else 0,
                    None, 0, None, 0, pegin, 0))
                txin = tx.contents.inputs[0]
                self.assertEqual(5, txin.index)
                self.assertEqual(expected, txin.features & (IS_ISSUANCE | IS_PEGIN))
                self.assertEqual(WALLY_OK, wally_tx_free(tx))

        self.assertEqual(WALLY_OK, wally_tx_witness_stack_free(pegin_witness))
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_free(empty_witness))

    def test_empty_witness_stack(self):
        """Tests that empty witness stacks are not treated as witnesses"""
        USE_WITNESS = 0x1
        txhash, txhash_len = make_cbuffer('11' * 32)
        script, script_len = make_cbuffer('51')
        asset, asset_len = make_cbuffer('01' + '22' * 32)
        value, value_len = make_cbuffer('010000000000000001')
        item, item_len = make_cbuffer('aa')

        def make_stack(num_items):
            stack = pointer(wally_tx_witness_stack())
            self.assertEqual(WALLY_OK, wally_tx_witness_stack_init_alloc(num_items, stack))
            for i in range(num_items):
                self.assertEqual(WALLY_OK, wally_tx_witness_stack_add(stack, item, item_len))
            return stack

        empty, non_empty = make_stack(0), make_stack(1)

        def make_tx(is_elements, witness, pegin_witness):
            tx = pointer(wally_tx())
            self.assertEqual(WALLY_OK, wally_tx_init_alloc(2, 0, 1, 1, tx))
            if is_elements:
                self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_input(
                    tx, txhash, txhash_len, 0, 0xffffffff, None, 0, witness,
                    None, 0, None, 0, None, 0, None, 0, None, 0, None, 0, pegin_witness, 0))
                self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_output(
                    tx, script, script_len, asset, asset_len, value, value_len,
                    None, 0, None, 0, None, 0, 0))
            else:
                self.assertEqual(WALLY_OK, wally_tx_add_raw_input(
                    tx, txhash, txhash_len, 0, 0xffffffff, None, 0, witness, 0))
                self.assertEqual(WALLY_OK, wally_tx_add_raw_output(tx, 1, script, script_len, 0))
            return tx

        cases = [(False, None, None)]
        if wally_is_elements_build()[1]:
            cases.extend([(True, None, None), (True, None, empty), (True, empty, empty)])

        for is_elements, _, pegin_witness in cases:
            # A tx without any witness stacks
            no_wit_tx = make_tx(is_elements, None, None)
            ret, no_wit_hex = wally_tx_to_hex(no_wit_tx, USE_WITNESS)
            self.assertEqual(WALLY_OK, ret)
            ret, no_wit_weight = wally_tx_get_weight(no_wit_tx)
            self.assertEqual(WALLY_OK, ret)
            ret, no_wit_len = wally_tx_get_length(no_wit_tx, USE_WITNESS)
            self.assertEqual(WALLY_OK, ret)

            # The same tx with empty witness stacks does not have a witness:
            # it is counted, serialized and weighed identically
            tx = make_tx(is_elements, empty, pegin_witness)
            self.assertEqual((WALLY_OK, 0), wally_tx_get_witness_count(tx))
            self.assertEqual((WALLY_OK, no_wit_hex), wally_tx_to_hex(tx, USE_WITNESS))
            self.assertEqual((WALLY_OK, no_wit_len), wally_tx_get_length(tx, USE_WITNESS))
            self.assertEqual((WALLY_OK, no_wit_weight), wally_tx_get_weight(tx))
            self.assertEqual(WALLY_OK, wally_tx_free(tx))

            # A non-empty witness stack is a witness
            tx = make_tx(is_elements, non_empty, pegin_witness)
            self.assertEqual((WALLY_OK, 1), wally_tx_get_witness_count(tx))
            ret, wit_hex = wally_tx_to_hex(tx, USE_WITNESS)
            self.assertEqual(WALLY_OK, ret)
            self.assertNotEqual(no_wit_hex, wit_hex)
            ret, wit_weight = wally_tx_get_weight(tx)
            self.assertEqual(WALLY_OK, ret)
            self.assertTrue(wit_weight > no_wit_weight)
            self.assertEqual(WALLY_OK, wally_tx_free(tx))
            self.assertEqual(WALLY_OK, wally_tx_free(no_wit_tx))

        self.assertEqual(WALLY_OK, wally_tx_witness_stack_free(empty))
        self.assertEqual(WALLY_OK, wally_tx_witness_stack_free(non_empty))

    def elements_tx_hex(self, flag='00', index='00000000', txhash='11' * 32,
                        issuance='', asset='01' + '22' * 32,
                        value='010000000000000001', witness=''):
        """Make a serialized 1 input, 1 output Elements tx"""
        return ('02000000' + flag +
                '01' + txhash + index + '00' + 'ffffffff' + issuance +
                '01' + asset + value + '00' + '0151' +
                '00000000' + witness)

    def test_elements_superfluous_witness(self):
        """Tests for Elements txs with a witness flag but no witnesses"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        flags = USE_ELEMENTS | USE_WITNESS
        # Input: issuance amount/inflation keys rangeproofs, script witness
        # and peg-in witness. Output: surjection proof and rangeproof.
        empty_in, empty_out = '00000000', '0000'

        # With the witness flag set, at least one witness must be non-empty
        tx_hex = self.elements_tx_hex(flag='01', witness=empty_in + empty_out)
        self.assertEqual(WALLY_EINVAL, wally_tx_from_hex(utf8(tx_hex), flags, pointer(wally_tx())))
        raw, raw_len = make_cbuffer(tx_hex)
        self.assertEqual(WALLY_EINVAL, wally_tx_from_bytes(raw, raw_len, flags, pointer(wally_tx())))

        for witness in [
            '01aa' + '00' + '00' + '00' + empty_out,     # Issuance amount rangeproof
            '00' + '01aa' + '00' + '00' + empty_out,     # Inflation keys rangeproof
            '00' + '00' + '0101aa' + '00' + empty_out,   # Script witness
            '00' + '00' + '00' + '0101aa' + empty_out,   # Peg-in witness
            empty_in + '01aa' + '00',                    # Surjection proof
            empty_in + '00' + '01aa',                    # Rangeproof
        ]:
            tx_hex = self.elements_tx_hex(flag='01', witness=witness)
            tx = pointer(wally_tx())
            self.assertEqual(WALLY_OK, wally_tx_from_hex(utf8(tx_hex), flags, tx))
            self.assertEqual((WALLY_OK, tx_hex), wally_tx_to_hex(tx, USE_WITNESS))
            self.assertEqual(WALLY_OK, wally_tx_free(tx))

        # Without the witness flag, there is no witness section
        tx_hex = self.elements_tx_hex()
        tx = pointer(wally_tx())
        self.assertEqual(WALLY_OK, wally_tx_from_hex(utf8(tx_hex), flags, tx))
        self.assertEqual((WALLY_OK, tx_hex), wally_tx_to_hex(tx, USE_WITNESS))
        self.assertEqual(WALLY_OK, wally_tx_free(tx))

    def test_elements_null_output_commitments(self):
        """Tests for parsing Elements outputs with null assets/values"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        flags = USE_ELEMENTS | USE_WITNESS
        asset, value = '01' + '22' * 32, '010000000000000001'
        # Null output assets and values cannot be parsed. The nonce may be null.
        for asset, value, expected in [
            (asset, value, WALLY_OK),
            ('00',  value, WALLY_EINVAL),
            (asset, '00',  WALLY_EINVAL),
            ('00',  '00',  WALLY_EINVAL),
        ]:
            tx_hex = self.elements_tx_hex(asset=asset, value=value)
            for extra_flags in [0, 0x4]: # WALLY_TX_FLAG_ALLOW_PARTIAL
                tx = pointer(wally_tx())
                self.assertEqual(expected, wally_tx_from_hex(utf8(tx_hex), flags | extra_flags, tx))
                raw, raw_len = make_cbuffer(tx_hex)
                self.assertEqual(expected, wally_tx_from_bytes(raw, raw_len, flags | extra_flags, pointer(wally_tx())))
                if expected == WALLY_OK:
                    self.assertEqual((WALLY_OK, tx_hex), wally_tx_to_hex(tx, USE_WITNESS))
                    self.assertEqual(WALLY_OK, wally_tx_free(tx))

    def test_elements_null_outpoint_index(self):
        """Tests for Elements inputs with an outpoint index of 0xffffffff"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        flags = USE_ELEMENTS | USE_WITNESS
        IS_ISSUANCE, IS_PEGIN, IS_COINBASE = 0x2, 0x4, 0x8
        script, script_len = make_cbuffer('51')
        asset, asset_len = make_cbuffer('01' + '22' * 32)
        value, value_len = make_cbuffer('010000000000000001')

        # An index of 0xffffffff is never interpreted as holding issuance or
        # peg-in flags, whether or not the txhash is all zeros (a coinbase)
        for txhash_hex, expected_features in [('11' * 32, 0), ('00' * 32, IS_COINBASE)]:
            tx_hex = self.elements_tx_hex(txhash=txhash_hex, index='ffffffff')
            # Parsed
            tx = pointer(wally_tx())
            self.assertEqual(WALLY_OK, wally_tx_from_hex(utf8(tx_hex), flags, tx))
            # Built
            built = pointer(wally_tx())
            self.assertEqual(WALLY_OK, wally_tx_init_alloc(2, 0, 1, 1, built))
            txhash, txhash_len = make_cbuffer(txhash_hex)
            self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_input(
                built, txhash, txhash_len, 0xffffffff, 0xffffffff, None, 0, None,
                None, 0, None, 0, None, 0, None, 0, None, 0, None, 0, None, 0))
            self.assertEqual(WALLY_OK, wally_tx_add_elements_raw_output(
                built, script, script_len, asset, asset_len, value, value_len,
                None, 0, None, 0, None, 0, 0))
            # Initialized
            txin = pointer(wally_tx_input())
            self.assertEqual(WALLY_OK, wally_tx_elements_input_init_alloc(
                txhash, txhash_len, 0xffffffff, 0xffffffff, None, 0, None,
                None, 0, None, 0, None, 0, None, 0, None, 0, None, 0, None, txin))

            for t in (tx, built):
                self.assertEqual((WALLY_OK, tx_hex), wally_tx_to_hex(t, USE_WITNESS))
                self.assertEqual(WALLY_OK, wally_tx_get_txid(t, *make_cbuffer('00' * 32)))
            for i in (tx.contents.inputs[0], built.contents.inputs[0], txin.contents):
                self.assertEqual(0xffffffff, i.index)
                self.assertEqual(expected_features,
                                 i.features & (IS_ISSUANCE | IS_PEGIN | IS_COINBASE))
            self.assertEqual(WALLY_OK, wally_tx_free(tx))
            self.assertEqual(WALLY_OK, wally_tx_free(built))
            self.assertEqual(WALLY_OK, wally_tx_input_free(txin))

        # Other indices with the top bits set do hold flags
        issuance = '00' * 32 + '33' * 32 + '010000000000000001' + '00'
        tx_hex = self.elements_tx_hex(index='feffffff', issuance=issuance)
        tx = pointer(wally_tx())
        self.assertEqual(WALLY_OK, wally_tx_from_hex(utf8(tx_hex), flags, tx))
        self.assertEqual(0x3ffffffe, tx.contents.inputs[0].index)
        self.assertEqual(IS_ISSUANCE | IS_PEGIN,
                         tx.contents.inputs[0].features & (IS_ISSUANCE | IS_PEGIN | IS_COINBASE))
        self.assertEqual((WALLY_OK, tx_hex), wally_tx_to_hex(tx, USE_WITNESS))
        self.assertEqual(WALLY_OK, wally_tx_free(tx))

    def test_elements_superfluous_issuance(self):
        """Tests for Elements inputs with the issuance flag but no amounts"""
        if not wally_is_elements_build()[1]:
            self.skipTest('Elements support not enabled')

        IS_ISSUANCE = 0x02 # WALLY_TX_IS_ISSUANCE

        # Tx: the input has issuance flag and null issuance_amount/inflation_keys
        tx_hex = (
            '0200000000'            +  # version, witness flag
            '01'                    +  # 1 input
            '00' * 32               +  # prevout hash
            '00000080'              +  # index 0 with OUTPOINT_ISSUANCE_FLAG
            '0151'                  +  # scriptSig OP_TRUE
            'ffffffff'              +  # sequence
            '11' * 32               +  # assetBlindingNonce
            '22' * 32               +  # assetEntropy
            '00'                    +  # issuance amount: null
            '00'                    +  # inflation keys: null
            '01'                    +  # 1 output
            '01' + 'aa' * 32        +  # explicit asset
            '01' + '00' * 7 + '2a'  +  # explicit value 42
            '00'                    +  # output nonce: null
            '0151'                  +  # scriptPubKey OP_TRUE
            '00000000')                # locktime
        raw, raw_len = make_cbuffer(tx_hex)

        # Must not parse
        self.assertEqual(WALLY_EINVAL,
                         wally_tx_from_hex(tx_hex, USE_ELEMENTS, pointer(wally_tx())))
        self.assertEqual(WALLY_EINVAL,
                         wally_tx_from_bytes(raw, raw_len, USE_ELEMENTS, pointer(wally_tx())))

        # Same tx with a non-null issuance amount is valid and must round-trip.
        # replace the null issuance amount with explicit 42.
        issued_hex = tx_hex.replace('22' * 32 + '00',
                                    '22' * 32 + '01' + '00' * 7 + '2a')
        tx = self.tx_deserialize_hex(issued_hex, True)
        txin = tx.inputs[0]
        self.assertEqual(IS_ISSUANCE, txin.features & IS_ISSUANCE)
        self.assertEqual(9, txin.issuance_amount_len)
        self.assertEqual(0, txin.inflation_keys_len)
        self.assertEqual((WALLY_OK, issued_hex), wally_tx_to_hex(tx, USE_ELEMENTS))

        # Building the bad input programmatically is allowed.
        # The bad input can't be serialized, however.
        txhash, txhash_len = make_cbuffer('00' * 32)
        script, script_len = make_cbuffer('51')
        nonce, nonce_len = make_cbuffer('11' * 32)
        entropy, entropy_len = make_cbuffer('22' * 32)
        asset, asset_len = make_cbuffer('01' + 'aa' * 32)
        value, value_len = make_cbuffer('01' + '00' * 7 + '2a')
        in_p = pointer(wally_tx_input())
        out_p = pointer(wally_tx_output())
        self.assertEqual(WALLY_OK, wally_tx_elements_input_init_alloc(
            txhash, txhash_len, 0, 0xffffffff, script, script_len, None,
            nonce, nonce_len, entropy, entropy_len,
            None, 0, None, 0, None, 0, None, 0, None, in_p))
        self.assertEqual(WALLY_OK, wally_tx_elements_output_init_alloc(
            script, script_len, asset, asset_len, value, value_len,
            None, 0, None, 0, None, 0, out_p))
        bad_tx = pointer(wally_tx())
        self.assertEqual(WALLY_OK, wally_tx_init_alloc(2, 0, 0, 0, bad_tx))
        self.assertEqual(WALLY_OK, wally_tx_add_input(bad_tx[0], in_p[0]))
        self.assertEqual(WALLY_OK, wally_tx_add_output(bad_tx[0], out_p[0]))
        for flags in (USE_ELEMENTS, USE_ELEMENTS | ALLOW_PARTIAL):
            self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_length(bad_tx[0], flags))
            self.assertEqual((WALLY_EINVAL, 0),
                             wally_tx_to_bytes(bad_tx[0], flags, raw, raw_len))
        self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_weight(bad_tx[0]))
        self.assertEqual((WALLY_EINVAL, 0), wally_tx_get_vsize(bad_tx[0]))

        # Signing must also fail
        sig_out, sig_len = make_cbuffer('00' * 32)
        for flags in (0, USE_WITNESS):
            self.assertEqual(WALLY_EINVAL, wally_tx_get_elements_signature_hash(
                bad_tx[0], 0, script, script_len, value, value_len,
                0x01, flags, sig_out, sig_len))

        values = pointer(wally_map())
        self.assertEqual(WALLY_OK, wally_map_init_alloc(1, None, values))
        self.assertEqual(WALLY_OK, wally_map_add_integer(values, 0, value, value_len))
        self.assertEqual(WALLY_EINVAL, wally_tx_get_input_signature_hash(
            bad_tx[0], 0, None, None, values, script, script_len,
            0, 0xffffffff, None, 0, None, 0, 0x01, SIGTYPE_PRE_SW,
            None, sig_out, sig_len))

        # Filling in one issuance amount makes the input a valid
        # (re-)issuance: the very same transaction becomes writable
        # again, and matches the issued_hex vector above
        self.assertEqual(WALLY_OK,
                         wally_tx_input_set_issuance_amount(bad_tx[0].inputs[0], value, value_len))
        self.assertEqual((WALLY_OK, issued_hex), wally_tx_to_hex(bad_tx[0], USE_ELEMENTS))

        # … and it can be signed again: the resulting signature hash
        # must match the one for the identical parsed transaction
        self.assertEqual(WALLY_OK, wally_tx_get_elements_signature_hash(
            bad_tx[0], 0, script, script_len, value, value_len, 0x01, 0, sig_out, sig_len))
        issued_tx = self.tx_deserialize_hex(issued_hex, True)
        other_out, other_len = make_cbuffer('00' * 32)
        self.assertEqual(WALLY_OK, wally_tx_get_elements_signature_hash(
            issued_tx, 0, script, script_len, value, value_len, 0x01, 0, other_out, other_len))
        self.assertEqual(sig_out[:sig_len], other_out[:other_len])

        # … and once completed, the engine produces that same hash
        self.assertEqual(WALLY_OK, wally_tx_get_input_signature_hash(
            bad_tx[0], 0, None, None, values, script, script_len,
            0, 0xffffffff, None, 0, None, 0, 0x01, SIGTYPE_PRE_SW,
            None, sig_out, sig_len))
        self.assertEqual(sig_out[:sig_len], other_out[:other_len])
        self.assertEqual(WALLY_OK, wally_map_free(values))
        self.assertEqual(WALLY_OK, wally_tx_free(bad_tx))

        # Coinbase inputs never carry an issuance and are unaffected
        cb_in_p = pointer(wally_tx_input())
        self.assertEqual(WALLY_OK, wally_tx_elements_input_init_alloc(
            txhash, txhash_len, 0xffffffff, 0xffffffff, script, script_len, None,
            None, 0, None, 0, None, 0, None, 0, None, 0, None, 0, None, cb_in_p))
        self.assertEqual(8, cb_in_p[0].features & 0x8) # WALLY_TX_IS_COINBASE
        self.assertEqual(0, cb_in_p[0].features & IS_ISSUANCE)
        cb_tx = pointer(wally_tx())
        self.assertEqual(WALLY_OK, wally_tx_init_alloc(2, 0, 0, 0, cb_tx))
        self.assertEqual(WALLY_OK, wally_tx_add_input(cb_tx[0], cb_in_p[0]))
        self.assertEqual(WALLY_OK, wally_tx_add_output(cb_tx[0], out_p[0]))
        ret, cb_hex = wally_tx_to_hex(cb_tx[0], USE_ELEMENTS)
        self.assertEqual(WALLY_OK, ret)
        self.assertEqual((WALLY_OK, cb_hex), wally_tx_to_hex(self.tx_deserialize_hex(cb_hex, True), USE_ELEMENTS))
        self.assertEqual(WALLY_OK, wally_tx_free(cb_tx))


if __name__ == '__main__':
    unittest.main()
