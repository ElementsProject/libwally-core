import unittest
import copy
from util import *

VER_MAIN_PUBLIC = 0x0488B21E
VER_MAIN_PRIVATE = 0x0488ADE4
VER_TEST_PUBLIC = 0x043587CF
VER_TEST_PRIVATE = 0x04358394

FLAG_KEY_PRIVATE, FLAG_KEY_PUBLIC, FLAG_SKIP_HASH, = 0x0, 0x1, 0x2
FLAG_KEY_TWEAK_SUM, FLAG_STR_WILDCARD, FLAG_STR_BARE = 0x4, 0x8, 0x10
FLAG_ALLOW_UPPER, FLAG_STR_MULTIPATH = 0x20, 0x40
ALL_DEFINED_FLAGS = FLAG_KEY_PRIVATE | FLAG_KEY_PUBLIC | FLAG_SKIP_HASH | \
    FLAG_KEY_TWEAK_SUM | FLAG_STR_WILDCARD | FLAG_STR_BARE | \
    FLAG_ALLOW_UPPER | FLAG_STR_MULTIPATH
BIP32_SERIALIZED_LEN = 78
BIP32_FLAG_SKIP_HASH = 0x2
EMPTY_PRIV_KEY = utf8('01' + ('00') * 32)

# These vectors are expressed in binary rather than base 58. The spec base 58
# representation just obfuscates the data we are validating. For example, the
# chain codes in pub/priv results can be seen as equal in the hex data only.
#
# The vector results are the serialized resulting extended key using either the
# contained public or private key. This is not to be confused with private or
# public derivation - these vectors only derive privately.
vec_1 = {
    'seed':               '000102030405060708090a0b0c0d0e0f',

    'm': {
        FLAG_KEY_PUBLIC:  '0488B21E000000000000000000873DFF'
                          '81C02F525623FD1FE5167EAC3A55A049'
                          'DE3D314BB42EE227FFED37D5080339A3'
                          '6013301597DAEF41FBE593A02CC513D0'
                          'B55527EC2DF1050E2E8FF49C85C2AB473B21',

        FLAG_KEY_PRIVATE: '0488ADE4000000000000000000873DFF'
                          '81C02F525623FD1FE5167EAC3A55A049'
                          'DE3D314BB42EE227FFED37D50800E8F3'
                          '2E723DECF4051AEFAC8E2C93C9C5B214'
                          '313817CDB01A1494B917C8436B35E77E9D71'
    },

    'm/0H': {
        FLAG_KEY_PUBLIC:  '0488B21E013442193E8000000047FDAC'
                          'BD0F1097043B78C63C20C34EF4ED9A11'
                          '1D980047AD16282C7AE6236141035A78'
                          '4662A4A20A65BF6AAB9AE98A6C068A81'
                          'C52E4B032C0FB5400C706CFCCC56B8B9C580',

        FLAG_KEY_PRIVATE: '0488ADE4013442193E8000000047FDAC'
                          'BD0F1097043B78C63C20C34EF4ED9A11'
                          '1D980047AD16282C7AE623614100EDB2'
                          'E14F9EE77D26DD93B4ECEDE8D16ED408'
                          'CE149B6CD80B0715A2D911A0AFEA0A794DEC'
    },

    'm/0H/1': {
        FLAG_KEY_PUBLIC:  '0488B21E025C1BD648000000012A7857'
                          '631386BA23DACAC34180DD1983734E44'
                          '4FDBF774041578E9B6ADB37C1903501E'
                          '454BF00751F24B1B489AA925215D66AF'
                          '2234E3891C3B21A52BEDB3CD711C6F6E2AF7',

        FLAG_KEY_PRIVATE: '0488ADE4025C1BD648000000012A7857'
                          '631386BA23DACAC34180DD1983734E44'
                          '4FDBF774041578E9B6ADB37C19003C6C'
                          'B8D0F6A264C91EA8B5030FADAA8E538B'
                          '020F0A387421A12DE9319DC93368B34BC442'
    },

    'm/0H/1/2H': {
        FLAG_KEY_PUBLIC:  '0488B21E03BEF5A2F98000000204466B'
                          '9CC8E161E966409CA52986C584F07E9D'
                          'C81F735DB683C3FF6EC7B1503F0357BF'
                          'E1E341D01C69FE5654309956CBEA5168'
                          '22FBA8A601743A012A7896EE8DC2A5162AFA',

        FLAG_KEY_PRIVATE: '0488ADE403BEF5A2F98000000204466B'
                          '9CC8E161E966409CA52986C584F07E9D'
                          'C81F735DB683C3FF6EC7B1503F00CBCE'
                          '0D719ECF7431D88E6A89FA1483E02E35'
                          '092AF60C042B1DF2FF59FA424DCA25814A3A'
    }
}

vec_3 = {
    'seed':               '4B381541583BE4423346C643850DA4B3'
                          '20E46A87AE3D2A4E6DA11EBA819CD4AC'
                          'BA45D239319AC14F863B8D5AB5A0D0C6'
                          '4D2E8A1E7D1457DF2E5A3C51C73235BE',

    'm': {
        FLAG_KEY_PUBLIC:  '0488B21E00000000000000000001D28A'
                          '3E53CFFA419EC122C968B3259E16B650'
                          '76495494D97CAE10BBFEC3C36F03683A'
                          'F1BA5743BDFC798CF814EFEEAB2735EC'
                          '52D95ECED528E692B8E34C4E56696541E136',

        FLAG_KEY_PRIVATE: '0488ADE400000000000000000001D28A'
                          '3E53CFFA419EC122C968B3259E16B650'
                          '76495494D97CAE10BBFEC3C36F0000DD'
                          'B80B067E0D4993197FE10F2657A844A3'
                          '84589847602D56F0C629C81AAE3233C0C6BF'
    },

    'm/0H': {
        FLAG_KEY_PUBLIC:  '0488B21E0141D63B5080000000E5FEA1'
                          '2A97B927FC9DC3D2CB0D1EA1CF50AA5A'
                          '1FDC1F933E8906BB38DF3377BD026557'
                          'FDDA1D5D43D79611F784780471F086D5'
                          '8E8126B8C40ACB82272A7712E7F20158D8FD',

        FLAG_KEY_PRIVATE: '0488ADE40141D63B5080000000E5FEA1'
                          '2A97B927FC9DC3D2CB0D1EA1CF50AA5A'
                          '1FDC1F933E8906BB38DF3377BD00491F'
                          '7A2EEBC7B57028E0D3FAA0ACDA02E75C'
                          '33B03C48FB288C41E2EA44E1DAEF7332BB35'
    }
}

def get_test_master_key(vec):
    seed, seed_len = make_cbuffer(vec['seed'])
    master = ext_key()
    ret = bip32_key_from_seed(seed, seed_len,
                              VER_MAIN_PRIVATE, 0, byref(master))
    assert(ret == WALLY_OK)
    return master

class BIP32Tests(unittest.TestCase):

    NULL_HASH160 = '00' * 20
    SERIALIZED_LEN = 4 + 1 + 4 + 4 + 32 + 33

    def unserialize_key(self, buf, buf_len):
        key_out = ext_key()
        ret = bip32_key_unserialize(buf, buf_len, byref(key_out))
        return ret, key_out

    def get_test_key(self, vec, path, flags):
        buf, buf_len = make_cbuffer(vec[path][flags])
        ret, key_out = self.unserialize_key(buf, self.SERIALIZED_LEN)
        self.assertEqual(ret, WALLY_OK)
        return key_out

    def derive_key(self, parent, child_num, flags):
        key_out = ext_key()
        ret = bip32_key_from_parent(byref(parent), child_num,
                                    flags, byref(key_out))
        self.assertEqual(ret, WALLY_OK)

        # Verify that path derivation matches also
        p_key_out, p_str_key_out = self.derive_key_by_path(parent, [child_num], flags)
        self.compare_keys(p_key_out, key_out, flags)
        self.compare_keys(p_str_key_out, key_out, flags)
        return key_out

    def child_num_to_str(self, child_num):
        indicator, v = '', child_num
        if child_num >= 0x80000000:
            indicator, v = 'h', child_num - 0x80000000
        return '/' + str(v) + indicator

    def path_to_str(self, path):
        return utf8('m' + ''.join(self.child_num_to_str(v) for v in path))

    def path_to_c(self, path):
        c_path = (c_uint * len(path))()
        for i, n in enumerate(path):
            c_path[i] = n
        return c_path

    def str_to_path(self, path_str, wildcard):
        path = path_str.replace('1h', '2147483649')
        path = path.replace('*h', str(2147483648 + wildcard))
        path = path.replace('*', str(wildcard)).replace('m/', '').split('/')
        return [int(v) for v in path]

    def derive_key_by_path(self, parent, path, flags, expected=WALLY_OK):
        key_out, str_key_out = ext_key(), ext_key()
        c_path = self.path_to_c(path)
        ret = bip32_key_from_parent_path(byref(parent), c_path, len(path),
                                         flags, byref(key_out))
        self.assertEqual(ret, expected)
        str_path = self.path_to_str(path)
        ret = bip32_key_from_parent_path_str(byref(parent), str_path, 0,
                                             flags, byref(str_key_out))
        self.assertEqual(ret, expected)
        if expected == WALLY_OK:
            # Verify that upper case is allowed with FLAG_ALLOW_UPPER
            str_path = str_path.upper()
            flags |= FLAG_ALLOW_UPPER
            ret = bip32_key_from_parent_path_str(byref(parent), str_path, 0,
                                                 flags, byref(str_key_out))
            self.assertEqual(ret, expected)
            # The padding must not be filled with uninitialized memory
            for k in [key_out, str_key_out]:
                self.assertEqual(bytes(k.pad1) + bytes(k.pad2), bytes(13))
        return key_out, str_key_out

    def compare_keys(self, key, expected, flags):
        self.assertEqual(h(key.chain_code), h(expected.chain_code))
        key_name = 'pub_key' if (flags & FLAG_KEY_PUBLIC) else 'priv_key'
        expected_cmp = getattr(expected, key_name)
        key_cmp = getattr(key, key_name)
        self.assertEqual(h(key_cmp), h(expected_cmp))
        self.assertEqual(key.depth, expected.depth)
        self.assertEqual(key.child_num, expected.child_num)
        self.assertEqual(h(key.chain_code), h(expected.chain_code))
        # These would be more useful tests if there were any public
        # derivation test vectors
        # We can only compare the first 4 bytes of the parent fingerprint
        # Since that is all thats serialized.
        # FIXME: Implement bip32_key_set_parent and test it here
        b32 = lambda k: h(k)[0:8]
        if flags & FLAG_SKIP_HASH:
            self.assertEqual(h(key.hash160), utf8(self.NULL_HASH160))
            self.assertEqual(b32(key.parent160), utf8(self.NULL_HASH160[0:8]))
        else:
            self.assertEqual(h(key.hash160), h(expected.hash160))
            self.assertEqual(b32(key.parent160), b32(expected.parent160))


    def test_serialization(self):

        # Try short, correct, long lengths. Trimming 8 chars is the correct
        # length because the vector value contains 4 check bytes at the end.
        for trim, expected in [(0, WALLY_EINVAL), (8, WALLY_OK), (16, WALLY_EINVAL)]:
            serialized_hex = vec_1['m'][FLAG_KEY_PRIVATE][0:-trim]
            buf, buf_len = make_cbuffer(serialized_hex)
            ret, key_out = self.unserialize_key(buf, buf_len)
            self.assertEqual(ret, expected)
            if ret == WALLY_OK:
                # Check this key serializes back to the same representation
                buf, buf_len = make_cbuffer('0' * len(serialized_hex))
                ret = bip32_key_serialize(key_out, FLAG_KEY_PRIVATE,
                                          buf, buf_len)
                self.assertEqual(ret, WALLY_OK)
                self.assertEqual(h(buf).upper(), utf8(serialized_hex))

        # Check correct and incorrect version numbers as well
        # as mismatched key types and versions
        ver_cases = [(VER_MAIN_PUBLIC,  FLAG_KEY_PUBLIC,  WALLY_OK),
                     (VER_MAIN_PUBLIC,  FLAG_KEY_PRIVATE, WALLY_EINVAL),
                     (VER_MAIN_PRIVATE, FLAG_KEY_PUBLIC,  WALLY_EINVAL),
                     (VER_MAIN_PRIVATE, FLAG_KEY_PRIVATE, WALLY_OK),
                     (VER_TEST_PUBLIC,  FLAG_KEY_PUBLIC,  WALLY_OK),
                     (VER_TEST_PUBLIC , FLAG_KEY_PRIVATE, WALLY_EINVAL),
                     (VER_TEST_PRIVATE, FLAG_KEY_PUBLIC,  WALLY_EINVAL),
                     (VER_TEST_PRIVATE, FLAG_KEY_PRIVATE, WALLY_OK),
                     (0x01111111,       FLAG_KEY_PUBLIC,  WALLY_EINVAL),
                     (0x01111111,       FLAG_KEY_PRIVATE, WALLY_EINVAL)]

        for ver, flags, expected in ver_cases:
            no_ver = vec_1['m'][flags][8:-8]
            v_str = '0' + hex(ver)[2:]
            buf, buf_len = make_cbuffer(v_str + no_ver)
            ret, _ = self.unserialize_key(buf, buf_len)
            self.assertEqual(ret, expected)

        # Check invalid arguments fail
        master = get_test_master_key(vec_1)
        pub = self.derive_key(master, 1, FLAG_KEY_PUBLIC)
        key_out = ext_key()
        cases = [
            [~ALL_DEFINED_FLAGS, BIP32_SERIALIZED_LEN],
            [FLAG_KEY_PRIVATE, BIP32_SERIALIZED_LEN],
            [FLAG_KEY_PUBLIC, BIP32_SERIALIZED_LEN + 1],
        ]
        for (flags, len_out) in cases:
            ret = bip32_key_serialize(byref(pub), flags, byref(key_out), len_out)
            self.assertEqual(WALLY_EINVAL, ret)

    def test_key_from_seed(self):

        seed, seed_len = make_cbuffer(vec_1['seed'])
        key_out = ext_key()

        # Only private key versions can be used
        ver_cases = [(VER_MAIN_PUBLIC,   0,               WALLY_EINVAL),
                     (VER_MAIN_PRIVATE,  0,               WALLY_OK),
                     (VER_TEST_PUBLIC,   0,               WALLY_EINVAL),
                     (VER_TEST_PRIVATE,  0,               WALLY_OK),
                     (VER_TEST_PRIVATE,  FLAG_KEY_PUBLIC, WALLY_EINVAL),
                     (VER_TEST_PRIVATE,  FLAG_SKIP_HASH,  WALLY_OK)]
        for ver, flags, expected in ver_cases:
            ret = bip32_key_from_seed(seed, seed_len, ver, flags, byref(key_out))
            self.assertEqual(ret, expected)
            ret = bip32_key_from_seed_custom(seed, seed_len, ver, None, 0, flags, byref(key_out))
            self.assertEqual(ret, expected)

        # Other invalid args
        ver, flags = VER_MAIN_PRIVATE, FLAG_SKIP_HASH
        cases = [
            (None, seed_len, ver, None, 0, flags, byref(key_out)), # NULL seed
            (seed, 0,        ver, None, 0, flags, byref(key_out)), # Empty seed
            (seed, seed_len, 0x1, None, 0, flags, byref(key_out)), # Invalid version
            (seed, seed_len, ver, seed, 0, flags, byref(key_out)), # 0-length hmac key
            (seed, seed_len, ver, None, 1, flags, byref(key_out)), # NULL hmac key
            (seed, seed_len, ver, None, 0, 0x1,   byref(key_out)), # Invalid flags
            (seed, seed_len, ver, None, 0, flags, None)]           # NULL output
        for case in cases:
            if not case[3] and not case[4]:
                # Not testing hmac key, test non-custom call
                ret = bip32_key_from_seed(case[0], case[1], case[2], case[5], case[6])
                self.assertEqual(ret, WALLY_EINVAL)
            ret = bip32_key_from_seed_custom(*case)
            self.assertEqual(ret, WALLY_EINVAL)

    def test_key_from_seed_custom(self):
        seed_hex = ('1EBF38D0B1FC10AC12059141276C1B8B'
                    '7A410BA43D04BBE9F3A371D884A30440'
                    '0B6A39FDA34E5B282A3717663FB33795'
                    '4DF3DADF802A4CBA3D008D5E2988F70A')
        seed, seed_len = make_cbuffer(seed_hex)
        key_out = ext_key()

        ver, flags = VER_MAIN_PRIVATE, 0
        cases = [('Bitcoin seed',   '0488ADE40000000000000000002FB77E25CD3E2'
                                    'E034BCBAFA1F81EC7E4CAF927B06C87DB296F11'
                                    '86208315525E00CA18C524148649DFD1126D8D9'
                                    '8B2DDB696181F25F4A6031713783B541AA14D02'),

                 ('Nist256p1 seed', '0488ADE400000000000000000075C34EB4C3F4E'
                                    'BC771C8A431B8F5516D6B5881DE5200898CCABF'
                                    '93ACF877A57C00607D6DF3D1C7FC3371FA0CA34'
                                    'E3D1F52E87885A74A3E21A991CBDB67EFA34803'),

                 ('ed25519 seed',   '0488ADE400000000000000000041A8BB1828138'
                                    '6DC1E958E481A2577C111893D66BB5790F91065'
                                    'E1E56BEFAD7500EF2D5DA0A37454A826131CF57'
                                    'A5B97ECD0DCD18F0D1B74C7678617F873749C77')]

        # cases[0] should match the default, as should passing 'None'
        custom_data = cases[0][0].encode()
        default_key_out = ext_key()
        ret = bip32_key_from_seed(seed, seed_len, ver, flags, byref(default_key_out))
        self.assertEqual(ret, WALLY_OK)

        for data, len_ in [(custom_data, len(custom_data)), (None, 0)]:
            ret = bip32_key_from_seed_custom(seed, seed_len, ver, custom_data, len(custom_data), flags, byref(key_out))
            self.assertEqual(ret, WALLY_OK)
            self.compare_keys(key_out, default_key_out, flags)

        for case in cases:
            custom_data = case[0].encode()
            ret = bip32_key_from_seed_custom(seed, seed_len, ver, custom_data, len(custom_data), flags, byref(key_out))
            self.assertEqual(ret, WALLY_OK)

            expected, expected_len = make_cbuffer(case[1])
            ret, expected_key = self.unserialize_key(expected, expected_len)
            self.assertEqual(ret, WALLY_OK)
            self.compare_keys(key_out, expected_key, flags)

    def test_key_init(self):
        # Note we test bip32_key_init_alloc: it calls bip32_key_init internally
        master, _, priv = self.create_master_pub_priv()

        ver, depth, num = priv.version, priv.depth, priv.child_num
        cc, cc_len = make_cbuffer(h(priv.chain_code))
        pub_key, pub_key_len = make_cbuffer(h(priv.pub_key))
        priv_key, priv_key_len = make_cbuffer(h(priv.priv_key)[2:])
        h160, h160_len = make_cbuffer(h(priv.hash160))
        p160, p160_len = make_cbuffer(h(priv.parent160))
        key_out = POINTER(ext_key)()
        valid_args = [ver, depth, num, cc, cc_len, pub_key, pub_key_len,
                      priv_key, priv_key_len, h160, h160_len, p160, p160_len]

        # Test cases
        arg_diffs = [
            (True,  12, p160_len),  # No change
            (True,  12, 4),         # 4 byte fingerprint only
            (False, 1,  256),       # Depth > 255
            (False, 3,  None),      # Null chaincode, valid length
            (False, 4,  15),        # Invalid chaincode length
            (False, 5,  None),      # Null pub key, valid length
            (False, 6,  15),        # Invalid pub key length
            (False, 7,  None),      # Null priv key, valid length
            (False, 8,  15),        # Invalid priv key length
            (False, 9,  None),      # Null hash160, valid length
            (False, 10, 15),        # Invalid hash160 length
            (False, 11, None),      # Null parent160, valid length
            (False, 12, 15),        # Invalid parent160 length
        ]
        for ok, idx, new_val in arg_diffs:
            call_args = copy.deepcopy(valid_args) + [byref(key_out)]
            call_args[idx] = new_val
            ret = bip32_key_init_alloc(*call_args)
            self.assertEqual(ret, WALLY_OK if ok else WALLY_EINVAL)
            if ok:
                bip32_key_free(key_out)

        # The private key is authoritative: a non-zero pub key or hash160 that
        # does not match it must be rejected, as must an invalid private key
        master_pub, _ = make_cbuffer(h(master.pub_key))
        master_h160, _ = make_cbuffer(h(master.hash160))
        zero_pub, _ = make_cbuffer('00' * 33)
        zero_h160, _ = make_cbuffer('00' * 20)
        zero_priv, _ = make_cbuffer('00' * 32)
        # secp256k1 group order G and G + 5, both invalid keys
        G = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141'
        g_priv, _ = make_cbuffer(G)
        over_priv, _ = make_cbuffer(G[:-1] + '6')
        # pubkey for (over_priv % G) == 5, to ensure it isn't silently reduced.
        five_pub, five_pub_len = make_cbuffer('00' * 33)
        wally_ec_public_key_from_private_key('00' * 31 + '05', 32,
                                             five_pub, five_pub_len)
        key_diffs = [
            (5, master_pub),   # Pub key of a different private key
            (9, master_h160),  # Hash160 of a different pub key
            (7, zero_priv),    # All-zero private key
            (7, g_priv),       # Private key equal to the group order
            (7, over_priv),    # Private key equal to the group order + 5
        ]
        for idx, new_val in key_diffs:
            call_args = copy.deepcopy(valid_args) + [byref(key_out)]
            call_args[idx] = new_val
            self.assertEqual(bip32_key_init_alloc(*call_args), WALLY_EINVAL)

        # An all-zero pub key or hash160 is treated as absent and computed
        for idx, zero_val in ((5, zero_pub), (9, zero_h160)):
            call_args = copy.deepcopy(valid_args) + [byref(key_out)]
            call_args[idx] = zero_val
            self.assertEqual(bip32_key_init_alloc(*call_args), WALLY_OK)
            self.assertEqual(h(key_out.contents.pub_key), h(priv.pub_key))
            self.assertEqual(h(key_out.contents.hash160), h(priv.hash160))
            bip32_key_free(key_out)

        # Public key versions:
        off_curve, _ = make_cbuffer('02' + '00' * 31 + '05') # x=5 has no point on the curve
        pub_cases = [
            (pub_key,    h160,        None,        WALLY_OK),     # Valid pub key and hash
            (pub_key,    master_h160, None,        WALLY_EINVAL), # Hash160 of a different pub key
            (off_curve,  None,        None,        WALLY_EINVAL), # Not a point on the curve
            (zero_pub,   None,        None,        WALLY_EINVAL), # Nothing to use or compute
            (None,       None,        None,        WALLY_EINVAL), # No key material given
            (None,       None,        priv_key,    WALLY_OK),     # Pub key derived from the private key
            (None,       None,        over_priv,   WALLY_EINVAL), # Private key equal to the group order + 5
            (five_pub,   None,        over_priv,   WALLY_EINVAL), # Not reduced to the key '5'
            (pub_key,    h160,        priv_key,    WALLY_OK),     # Private key agrees with the pub key
            (master_pub, master_h160, priv_key,    WALLY_EINVAL), # Private key disagrees with the pub key
            (pub_key,    h160,        zero_priv,   WALLY_OK),     # zero private key is ignored
            (zero_pub,   None,        priv_key,    WALLY_OK),     # Zero pub key is computed from private key
            (zero_pub,   None,        zero_priv,   WALLY_EINVAL), # No pub key to use or compute
        ]
        for pb, hh, pv, expected in pub_cases:
            call_args = copy.deepcopy(valid_args) + [byref(key_out)]
            call_args[0] = VER_MAIN_PUBLIC
            call_args[5], call_args[6] = pb, 0 if pb is None else 33
            call_args[7], call_args[8] = pv, 0 if pv is None else 32
            call_args[9], call_args[10] = hh, 0 if hh is None else 20
            ret = bip32_key_init_alloc(*call_args)
            self.assertEqual(ret, expected)
            if ret == WALLY_OK:
                # Private key must be zeroed out
                self.assertEqual(h(key_out.contents.priv_key), EMPTY_PRIV_KEY)
                self.assertEqual(h(key_out.contents.pub_key), h(priv.pub_key))
                self.assertEqual(h(key_out.contents.hash160), h(priv.hash160))
                bip32_key_free(key_out)

    def test_bip32_vectors(self):
        self.do_test_vector(vec_1)
        self.do_test_vector(vec_3)

    def test_vector_5_invalid_keys(self):
        """BIP32 Test Vector 5: invalid extended keys must be rejected"""
        invalid_keys = [
            # pubkey version / prvkey mismatch
            'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3'
            'zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm',
            # prvkey version / pubkey mismatch
            'xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63o'
            'StZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH',
            # invalid pubkey prefix 04
            'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3'
            'zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn',
            # invalid prvkey prefix 04
            'xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63o'
            'StZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ',
            # invalid pubkey prefix 01
            'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3'
            'zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4',
            # invalid prvkey prefix 01
            'xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63o'
            'StZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J',
            # Note we don't currently fail keys where the fingerprint
            # and index are inconsistent, as some implementations do
            # not set them correctly (but nonetheless work for their
            # intended purpose(s)).
            # zero depth with non-zero parent fingerprint (xprv)
            #'xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNT'
            #'uLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv',
            # zero depth with non-zero parent fingerprint (xpub)
            #'xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgi'
            #'T91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ',
            # zero depth with non-zero index (xprv)
            #'xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF4'
            #'2acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN',
            # zero depth with non-zero index (xpub)
            #'xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJ'
            #'aNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8',
            # unknown extended key version (1)
            'DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8X'
            'nmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4',
            # unknown extended key version (2)
            'DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8X'
            'nmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9',
            # private key 0 not in 1..n-1
            'xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63o'
            'StZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx',
            # private key n not in 1..n-1
            'xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63o'
            'StZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G',
            # invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007
            'xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3'
            'zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY',
            # invalid checksum
            'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPP'
            'qjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL',
        ]

        key_out = POINTER(ext_key)()
        for base58_key in invalid_keys:
            ret = bip32_key_from_base58_alloc(utf8(base58_key), byref(key_out))
            self.assertEqual(ret, WALLY_EINVAL)

    def do_test_vector(self, vec):

        # BIP32 Test vector 1
        master = get_test_master_key(vec)

        # Chain m:
        for flags in [FLAG_KEY_PUBLIC, FLAG_KEY_PRIVATE]:
            expected = self.get_test_key(vec, 'm', flags)
            self.compare_keys(master, expected, flags)

        derived = master
        for path, patharray in [('m/0H', [0x80000000]),
                                ('m/0H/1', [0x80000000, 1]),
                                ('m/0H/1/2H', [0x80000000, 1, 0x80000002])]:

            if path not in vec:
                continue

            # Derive a public and private child. Verify that the private child
            # contains the public and private published vectors. Verify that
            # the public child matches the public vector and has no private
            # key. Finally, check that the child holds the correct parent hash.
            child = patharray[-1]
            parent160 = derived.hash160
            derived_pub = self.derive_key(derived, child, FLAG_KEY_PUBLIC)
            derived = self.derive_key(derived, child, FLAG_KEY_PRIVATE)

            # Derive by full path from the master key, and check that yields the
            # same result as the explicitly stepwise derivation
            path_derived_pub, _ = self.derive_key_by_path(master, patharray, FLAG_KEY_PUBLIC)
            path_derived, _ = self.derive_key_by_path(master, patharray, FLAG_KEY_PRIVATE)

            for flags in [FLAG_KEY_PUBLIC, FLAG_KEY_PRIVATE]:
                expected = self.get_test_key(vec, path, flags)
                self.compare_keys(derived, expected, flags)
                self.compare_keys(derived, path_derived, flags)
                if flags & FLAG_KEY_PUBLIC:
                    self.compare_keys(derived_pub, expected, flags)
                    self.compare_keys(derived_pub, path_derived_pub, flags)
                    # A neutered private key is indicated by
                    # BIP32_FLAG_KEY_PUBLIC (0x1) as its first byte.
                    self.assertEqual(h(derived_pub.priv_key), utf8('01' + '00' * 32))
                self.assertEqual(h(derived.parent160), h(parent160))

    def create_master_pub_priv(self):

        # Start with BIP32 Test vector 1
        master = get_test_master_key(vec_1)
        # Derive the same child public and private keys from master
        priv = self.derive_key(master, 1, FLAG_KEY_PRIVATE)
        pub = self.derive_key(master, 1, FLAG_KEY_PUBLIC)
        # Verify both derviation types resulted in the same pubkey
        self.assertEqual(h(priv.pub_key), h(pub.pub_key))
        # Verify that the public derivation does not contain a private key
        self.assertEqual(h(pub.priv_key), EMPTY_PRIV_KEY)
        return master, pub, priv

    def test_public_derivation_identities(self):

        master, pub, priv = self.create_master_pub_priv()
        # From the private child we can derive public and private keys
        priv_pub = self.derive_key(priv, 1, FLAG_KEY_PUBLIC)
        priv_priv = self.derive_key(priv, 1, FLAG_KEY_PRIVATE)
        # From the public child we can only derive a public key
        pub_pub = self.derive_key(pub, 1, FLAG_KEY_PUBLIC)

        # Verify that trying to derive a private key doesn't work
        key_out = ext_key()
        ret = bip32_key_from_parent(byref(pub), 1,
                                    FLAG_KEY_PRIVATE, byref(key_out))
        self.assertEqual(ret, WALLY_EINVAL)

        # Now our identities:
        # The children share the same public key
        self.assertEqual(h(pub.pub_key), h(priv.pub_key))
        # The grand-children share the same public key
        self.assertEqual(h(priv_pub.pub_key), h(priv_priv.pub_key))
        self.assertEqual(h(priv_pub.pub_key), h(pub_pub.pub_key))
        # The children and grand-children do not share the same public key
        self.assertNotEqual(h(pub.pub_key), h(priv_pub.pub_key))

        # Test path derivation with multiple child elements
        for flags, expected in [(FLAG_KEY_PUBLIC,                   pub_pub),
                                (FLAG_KEY_PRIVATE,                  priv_priv),
                                (FLAG_KEY_PUBLIC  | FLAG_SKIP_HASH, pub_pub),
                                (FLAG_KEY_PRIVATE | FLAG_SKIP_HASH, priv_priv)]:
            path_derived, str_derived = self.derive_key_by_path(master, [1, 1], flags)
            self.compare_keys(path_derived, expected, flags)
            self.compare_keys(str_derived, expected, flags)

    def test_key_from_parent_invalid(self):
        master, pub, priv = self.create_master_pub_priv()
        key_out = byref(ext_key())

        cases = [[None,        FLAG_KEY_PRIVATE,   key_out],  # Null parent
                 [byref(priv), FLAG_KEY_PRIVATE,   None],     # Null output key
                 [byref(pub),  ~ALL_DEFINED_FLAGS, key_out],  # Invalid flags (pub)
                 [byref(priv), ~ALL_DEFINED_FLAGS, key_out]]  # Invalid flags (priv)

        for key, flags, key_out in cases:
            ret = bip32_key_from_parent(key, 1, flags, key_out)
            self.assertEqual(ret, WALLY_EINVAL)

        m, path_, long_ = byref(master), [1, 1], [1] * 256
        def get_paths(path):
            return (self.path_to_c(path), self.path_to_str(path)) if path else (None, None)

        cases = [(None, path_, len(path_), FLAG_KEY_PRIVATE,   key_out), # Null parent
                 (m,    path_, len(path_), FLAG_KEY_PRIVATE,   None),    # Null output key
                 (m,    path_, len(path_), ~ALL_DEFINED_FLAGS, key_out), # Invalid flags
                 (m,    None,  len(path_), FLAG_KEY_PRIVATE,   key_out), # NULL path
                 (m,    path_, 0,          FLAG_KEY_PRIVATE,   key_out), # Bad path length
                 (m,    long_, len(long_), FLAG_KEY_PRIVATE,   key_out)] # Path too long

        for key, path, plen, flags, key_out in cases:
            c_path, str_path = get_paths(path)
            ret = bip32_key_from_parent_path(key, c_path, plen, flags, key_out)
            self.assertEqual(ret, WALLY_EINVAL)
            plen = len(str_path) if str_path and plen else plen
            ret = bip32_key_from_parent_path_str_n(key, str_path, plen, 0, flags, key_out)
            self.assertEqual(ret, WALLY_EINVAL)

        c_path, str_path = get_paths(path_)
        master.depth = 0xff # Can't derive from a parent of depth 255
        ret = bip32_key_from_parent(m, 5, FLAG_KEY_PUBLIC, key_out)
        self.assertEqual(ret, WALLY_EINVAL)
        ret = bip32_key_from_parent_path(m, c_path, len(c_path), FLAG_KEY_PUBLIC, key_out)
        self.assertEqual(ret, WALLY_EINVAL)
        ret = bip32_key_from_parent_path_str_n(m, str_path, len(str_path), 0, FLAG_KEY_PUBLIC, key_out)
        self.assertEqual(ret, WALLY_EINVAL)

        # String paths: Invalid cases
        c_path = (c_uint * 256)()
        master.depth = 0
        B, W, M = FLAG_STR_BARE, FLAG_STR_WILDCARD, FLAG_STR_MULTIPATH
        cases = [(None,           0, 0),          # NULL path
                 ('',             0, 0),          # Empty path
                 ('m',            0, 0),          # Empty resulting path (1)
                 ('m/',           0, 0),          # Empty resulting path (2)
                 ('/',            0, 0),          # Empty resulting path (3)
                 ('m*',           0, 0),          # Wildcard without path
                 ('m0',           0, 0),          # M without seperator
                 ('M/1',          0, 0),          # Uppercase M without flag
                 ('m/1H',         0, 0),          # Uppercase H without flag
                 ('//',           0, 0),          # Trailing slash (1)
                 ('/1/',          0, 0),          # Trailing slash (2)
                 ('m/1',          B, 0),          # Non-bare path (1)
                 ('/1',           B, 0),          # Non-bare path (2)
                 ('/1//1',        0, 0),          # Missing number (1)
                 ('/1/h',         0, 0),          # Missing number (2)
                 ('/h',           0, 0),          # Missing number (3)
                 ('h',            B, 0),          # Missing number (bare)
                 ('/h1',          0, 0),          # Invalid hardened indicator position
                 ('/1h2',         0, 0),          # Missing slash after hardened (1)
                 ("/1'2'",        0, 0),          # Missing slash after hardened (2)
                 ('1h2',          B, 0),          # Missing slash after hardened (bare)
                 ('m/2147483648', 0, 0),          # Child num too large
                 ('/*',           0, 0),          # Wildcard without flag
                 ('/*/*',         W, 0),          # More than one wildcard
                 ('/1*',          W, 0),          # Invalid wildcard position (1)
                 ('/*1',          W, 0),          # Invalid wildcard position (2)
                 ('m/1',          W, 1),          # Non-zero wildcard given for non-wildcard path
                 ('/*',           W, 2147483648), # Hardened wildcard
                 ('1',            0xff, 0),       # Invalid flags
                 ('/1/<0;1>',     0, 0),          # Multi-path present without flag
                 ('/1/<0;1>',     M, 0)]          # Multi-path flag present

        for path, flags, wildcard in cases:
            flags = flags | FLAG_KEY_PRIVATE
            ret = bip32_key_from_parent_path_str_n(m, path, len(path or ''),
                                                   wildcard, flags, key_out)
            self.assertEqual(ret, WALLY_EINVAL)
            if flags == M:
                continue # Multi-path for bip32_path_from_str is tested below
            ret, written = bip32_path_from_str(path, wildcard, 0, flags,
                                               c_path, len(c_path))
            self.assertEqual((ret, written), (WALLY_EINVAL, 0))

        # Hardened derivation is possible from a full key
        fn = lambda f: bip32_key_from_parent_path_str_n(m, 'm/1h/1h', 7, 0, f, key_out)
        self.assertEqual(fn(FLAG_KEY_PRIVATE), WALLY_OK)
        self.assertEqual(fn(FLAG_KEY_PUBLIC), WALLY_OK)
        # After stripping the parents' private key, hardened derivation fails
        self.assertEqual(bip32_key_strip_private_key(m), WALLY_OK)
        self.assertEqual(fn(FLAG_KEY_PRIVATE), WALLY_EINVAL)
        self.assertEqual(fn(FLAG_KEY_PUBLIC), WALLY_EINVAL)

        # path_from_str invalid args (that aren't covered above)
        cases = [
            ('1',      0, 1, 0,   c_path, len(c_path)), # Non-zero multi_index without flag
            ('1',      0, 1, M,   c_path, len(c_path)), # Non-zero multi_index with no multi element
            ('<0;1>',  0, 0, 0,   c_path, len(c_path)), # Multi-path without flag
            ('<0;1>',  0, 2, M,   c_path, len(c_path)), # Invalid multi_index
            ('<0;1>2', 0, 0, M,   c_path, len(c_path)), # Missing slash after multi-path (1)
            ('<0;1>*', 0, 0, W|M, c_path, len(c_path)), # Missing slash after multi-path (2)
            ('1',      0, 0, 0,   None,   len(c_path)), # NULL output
            ('1',      0, 0, 0,   c_path, 0),           # Empty output
        ]
        for path, child_num, multi_index, flags, out, out_len in cases:
            ret, written = bip32_path_from_str(path, child_num, multi_index, flags, out, out_len)
            self.assertEqual((ret, written), (WALLY_EINVAL, 0))

    def test_wildcard(self):
        master, pub, priv = self.create_master_pub_priv()
        m = byref(master)
        key_out, int_key_out = ext_key(), ext_key()
        cases = [('m/1/*',     55),
                 ('m/*',       55),
                 ('m/1/*/1',   55),
                 ('m/1h/*',    55),
                 ('m/1h/*/1',  55),
                 ('m/1h/*/1h', 55),
                 ('m/1/*h',    55),
                 ('m/*h',      55),
                 ('m/1/*h/1',  55),
                 ('m/1/*h/1h', 55),
                 ('m/*h/1h/1h/1/1', 55)]

        for path, wildcard in cases:
            pub_key_hex = ''
            for flag in [FLAG_KEY_PRIVATE, FLAG_KEY_PUBLIC]:
                flags = flag | FLAG_STR_WILDCARD | FLAG_SKIP_HASH
                ret = bip32_key_from_parent_path_str(m, path, wildcard, flags, byref(key_out))
                self.assertEqual(ret, WALLY_OK)
                if flag == FLAG_KEY_PRIVATE:
                    pub_key_hex = h(key_out.pub_key)
                else:
                    # Check that public derivation computed the same pubkey
                    # that private derivation did.
                    self.assertEqual(pub_key_hex, h(key_out.pub_key))
                    # Check that public derivation did not return a private key
                    self.assertEqual(h(key_out.priv_key), EMPTY_PRIV_KEY)
                # Verify the result matches a key derived using the non-string version
                int_path = self.str_to_path(path, wildcard)
                path_len = len(int_path)
                c_path = self.path_to_c(int_path)
                ret = bip32_key_from_parent_path(m, c_path, path_len, flags, byref(int_key_out))
                self.assertEqual(ret, WALLY_OK)
                self.compare_keys(key_out, int_key_out, flags)
                self.assertEqual(pub_key_hex, h(key_out.pub_key))
                if flag != FLAG_KEY_PRIVATE:
                    self.assertEqual(h(key_out.priv_key), EMPTY_PRIV_KEY)

    def test_free_invalid(self):
        self.assertEqual(WALLY_EINVAL, bip32_key_free(None))

    def test_base58(self):
        key = self.create_master_pub_priv()[2]
        buf, buf_len = make_cbuffer('00' * 78)

        for flag in [FLAG_KEY_PRIVATE, FLAG_KEY_PUBLIC]:
            self.assertEqual(bip32_key_serialize(key, flag, buf, buf_len), WALLY_OK)
            exp_hex = h(buf).upper()

            ret, out = bip32_key_to_base58(key, flag)
            self.assertEqual(ret, WALLY_OK)
            out = utf8(out)

            key_out = POINTER(ext_key)()
            self.assertEqual(bip32_key_from_base58_alloc(out, byref(key_out)), WALLY_OK)
            self.assertEqual(bip32_key_serialize(key_out, flag, buf, buf_len), WALLY_OK)
            self.assertEqual(h(buf).upper(), exp_hex)

            self.assertEqual(bip32_key_from_base58_n_alloc(out, len(out), byref(key_out)), WALLY_OK)

            # Bad args: _n
            bad_args = [
                (None, len(out), byref(key_out)), # NULL input
                (out,  0,        byref(key_out)), # 0 length input
                (out,  0,        None),           # NULL output
            ]
            for base58, base58_len, output in bad_args:
                ret = bip32_key_from_base58_n_alloc(base58, base58_len, output)
                self.assertEqual(ret, WALLY_EINVAL) # 0 length Input

    def test_strip_private_key(self):
        self.assertEqual(bip32_key_strip_private_key(None), WALLY_EINVAL)

        _, pub, priv = self.create_master_pub_priv()

        self.assertEqual(priv.priv_key[0], FLAG_KEY_PRIVATE)
        self.assertEqual(bip32_key_strip_private_key(priv), WALLY_OK)
        self.assertEqual(priv.priv_key[0], FLAG_KEY_PUBLIC)
        self.assertEqual(priv.priv_key[1:], [0] * 32)

        self.assertEqual(bip32_key_strip_private_key(pub), WALLY_OK)
        self.assertEqual(pub.priv_key[0], FLAG_KEY_PUBLIC)
        self.assertEqual(pub.priv_key[1:], [0] * 32)

    def test_get_fingerprint(self):
        key = self.create_master_pub_priv()[2]
        buf, buf_len = make_cbuffer('00' * 4)

        self.assertEqual(bip32_key_get_fingerprint(key, buf, buf_len), WALLY_OK)
        self.assertEqual(h(buf), b'bbe06d6a')

        # As a sanity check, derive a child and ask for its parent fingerprint
        child = self.derive_key(key, 0, FLAG_KEY_PUBLIC)
        b32 = lambda k: h(k)[0:8]
        self.assertEqual(b32(child.parent160), b'bbe06d6a')

        # Check fingerprint when hash calculation was skipped during derivation
        child = self.derive_key(key, 0, FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH)
        self.assertEqual(bip32_key_get_fingerprint(child, buf, buf_len), WALLY_OK)
        self.assertEqual(h(buf), b'f09cb160')

    def test_tweak(self):
        _, is_elements = wally_is_elements_build()
        if not is_elements:
            return
        pub, priv = get_test_master_key(vec_1), get_test_master_key(vec_1)
        self.assertEqual(bip32_key_strip_private_key(pub), WALLY_OK)

        path_1 = self.path_to_c([1])
        tweak_1 = '6505fd0f948587ff19ecb8d9b3892125897eb445e28e0ba23086a888daeb00aa'
        for flags, expected in [
            (FLAG_KEY_PUBLIC,                      '00' * 32),
            (FLAG_KEY_PUBLIC | FLAG_KEY_TWEAK_SUM, tweak_1)
        ]:
            pub_out, priv_out = ext_key(), ext_key()
            for parent, key_out in [ (pub, pub_out), (priv, priv_out) ]:
                ret = bip32_key_from_parent(byref(parent), 1, flags, byref(key_out))
                self.assertEqual(ret, WALLY_OK)
                self.assertEqual(h(key_out.pub_key_tweak_sum), utf8(expected))
                ret = bip32_key_from_parent_path(byref(parent), path_1, 1,
                                                 flags, byref(key_out))
                self.assertEqual(ret, WALLY_OK)
                self.assertEqual(h(key_out.pub_key_tweak_sum), utf8(expected))


if __name__ == '__main__':
    unittest.main()
