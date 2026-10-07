#include "config.h"

#include <wally_core.h>
#include <wally_script.h>
#include <stdio.h>
#include <string.h>
#include "../script_iter.h"

#define NUM_ELEMS(a) (sizeof(a) / sizeof(a[0]))

static bool check(bool ok, const char *what)
{
    if (!ok)
        printf("FAIL: %s\n", what);
    return ok;
}

/* Iterate a script, returning the number of opcodes or -1 if malformed */
static int count_opcodes(const unsigned char *script, size_t script_len)
{
    script_iter si;
    int n = 0;

    si_init(&si, script, script_len);
    while (si_next(&si))
        ++n;
    return si_is_error(&si) ? -1 : n;
}

static bool test_iterate(void)
{
    static const unsigned char script[] = {
        OP_DUP, OP_HASH160, 0x02, 0xaa, 0xbb, OP_EQUALVERIFY,
        OP_PUSHDATA1, 0x01, 0xcc, OP_PUSHDATA2, 0x01, 0x00, 0xdd,
        OP_PUSHDATA4, 0x01, 0x00, 0x00, 0x00, 0xee, OP_0, OP_16
    };
    static const struct {
        unsigned char opcode;
        size_t data_len;
        unsigned char data;
    } expected[] = {
        { OP_DUP, 0, 0 }, { OP_HASH160, 0, 0 }, { 0x02, 2, 0xaa },
        { OP_EQUALVERIFY, 0, 0 }, { OP_PUSHDATA1, 1, 0xcc },
        { OP_PUSHDATA2, 1, 0xdd }, { OP_PUSHDATA4, 1, 0xee },
        { OP_0, 0, 0 }, { OP_16, 0, 0 }
    };
    /* Truncated push lengths and push data */
    static const unsigned char bad[][3] = {
        { 0x02, 0xaa, 0 }, { OP_PUSHDATA1, 0, 0 }, { OP_PUSHDATA2, 0x01, 0 },
        { OP_PUSHDATA1, 0x02, 0xaa }
    };
    static const size_t bad_len[] = { 2, 1, 2, 3 };
    script_iter si;
    size_t i;
    bool ok = true;

    si_init(&si, script, sizeof(script));
    for (i = 0; i < NUM_ELEMS(expected); ++i) {
        ok &= check(si_next(&si), "iterate: next");
        ok &= check(si.opcode == expected[i].opcode, "iterate: opcode");
        ok &= check(si.data_len == expected[i].data_len, "iterate: data_len");
        if (expected[i].data_len)
            ok &= check(si.data[0] == expected[i].data, "iterate: data");
    }
    ok &= check(!si_next(&si) && !si_is_error(&si), "iterate: end");

    ok &= check(count_opcodes(NULL, 0) == 0, "iterate: empty");
    for (i = 0; i < NUM_ELEMS(bad); ++i)
        ok &= check(count_opcodes(bad[i], bad_len[i]) == -1, "iterate: truncated");
    si_init(&si, NULL, 1);
    ok &= check(!si_next(&si) && si_is_error(&si), "iterate: NULL script");
    si_init(&si, script, 0);
    ok &= check(!si_next(&si) && si_is_error(&si), "iterate: script with no length");
    return ok;
}

/* The accessors must not report a current opcode before si_next() is called */
static bool test_no_opcode(void)
{
    static const unsigned char script[] = { OP_DUP, 0x02, 0xaa, 0xbb };
    script_iter si;
    int64_t v = 1234;
    bool ok = true;

    /* si_init() leaves opcode set to OP_0, which looks like a push */
    si_init(&si, script, sizeof(script));
    ok &= check(!si_is_push(&si), "no opcode: is_push");
    ok &= check(!si_is_minimal_push(&si), "no opcode: is_minimal_push");
    ok &= check(!si_get_number(&si, &v) && !v, "no opcode: get_number");
    ok &= check(si_next(&si) && si.opcode == OP_DUP, "no opcode: first next");
    ok &= check(!si_is_push(&si), "no opcode: OP_DUP is not a push");
    ok &= check(si_next(&si) && si.opcode == 0x02, "no opcode: second next");
    ok &= check(si_is_push(&si) && si_is_minimal_push(&si), "no opcode: push after next");
    /* A malformed script has no current opcode either */
    si_init(&si, NULL, 1);
    ok &= check(si_is_error(&si) && !si_get_number(&si, &v), "no opcode: error state");
    return ok;
}

static bool is_minimal(const unsigned char *script, size_t script_len)
{
    script_iter si;
    si_init(&si, script, script_len);
    return si_next(&si) && si_is_minimal_push(&si);
}

static bool test_minimal_push(void)
{
    unsigned char buf[300];
    bool ok = true;

    memset(buf, 0x11, sizeof(buf));
    buf[0] = OP_0;
    ok &= check(is_minimal(buf, 1), "minimal: OP_0");
    buf[0] = OP_PUSHDATA1; buf[1] = 0;
    ok &= check(!is_minimal(buf, 2), "minimal: empty PUSHDATA1");
    buf[0] = 0x01; buf[1] = 0x05;
    ok &= check(!is_minimal(buf, 2), "minimal: push of 5");
    buf[1] = 0x81;
    ok &= check(!is_minimal(buf, 2), "minimal: push of -1");
    buf[1] = 0x11;
    ok &= check(is_minimal(buf, 2), "minimal: push of 17");
    buf[0] = 0x20;
    ok &= check(is_minimal(buf, 33), "minimal: 32 byte push");
    buf[0] = OP_PUSHDATA1; buf[1] = 0x20;
    ok &= check(!is_minimal(buf, 34), "minimal: 32 byte PUSHDATA1");
    buf[1] = 0x4c;
    ok &= check(is_minimal(buf, 2 + 0x4c), "minimal: 76 byte PUSHDATA1");
    buf[0] = OP_PUSHDATA2; buf[1] = 0x4c; buf[2] = 0;
    ok &= check(!is_minimal(buf, 3 + 0x4c), "minimal: 76 byte PUSHDATA2");
    buf[1] = 0x00; buf[2] = 0x01;
    ok &= check(is_minimal(buf, 3 + 0x100), "minimal: 256 byte PUSHDATA2");
    buf[0] = OP_DUP;
    ok &= check(!is_minimal(buf, 1), "minimal: not a push");
    return ok;
}

static bool get_number(const unsigned char *script, size_t script_len, int64_t *v)
{
    script_iter si;
    si_init(&si, script, script_len);
    return si_next(&si) && si_get_number(&si, v);
}

static bool test_number(void)
{
    static const struct {
        unsigned char script[6];
        size_t len;
        bool valid;
        int64_t value;
    } cases[] = {
        { { OP_0 }, 1, true, 0 },
        { { OP_1NEGATE }, 1, true, -1 },
        { { OP_1 }, 1, true, 1 },
        { { OP_16 }, 1, true, 16 },
        { { 0x01, 0x11 }, 2, true, 17 },
        { { 0x01, 0x91 }, 2, true, -17 },
        { { 0x02, 0x80, 0x00 }, 3, true, 128 },
        { { 0x02, 0x80, 0x80 }, 3, true, -128 },
        { { 0x04, 0xff, 0xff, 0xff, 0x7f }, 5, true, 0x7fffffff },
        { { 0x01, 0x10 }, 2, false, 0 },               /* Should be OP_16 */
        { { 0x01, 0x00 }, 2, false, 0 },               /* Should be OP_0 */
        { { 0x01, 0x80 }, 2, false, 0 },               /* Negative zero */
        { { 0x02, 0x11, 0x00 }, 3, false, 0 },         /* Non-minimal */
        { { 0x05, 1, 2, 3, 4, 5 }, 6, false, 0 },      /* Too long */
        { { OP_PUSHDATA1, 0x01, 0x11 }, 3, false, 0 }, /* Non-minimal push */
        { { OP_DUP }, 1, false, 0 }                    /* Not a number */
    };
    size_t i;
    bool ok = true;

    for (i = 0; i < NUM_ELEMS(cases); ++i) {
        int64_t v = 1234;
        bool ret = get_number(cases[i].script, cases[i].len, &v);
        ok &= check(ret == cases[i].valid, "number: validity");
        ok &= check(v == cases[i].value, "number: value");
    }
    return ok;
}

static bool si_equal(const script_iter *a, const script_iter *b)
{
    return a->script == b->script && a->script_len == b->script_len &&
           a->next == b->next && a->data == b->data &&
           a->data_len == b->data_len && a->opcode == b->opcode;
}

/* Match 'pattern' against the first opcodes of a script */
static bool match_first(const unsigned char *script, size_t script_len,
                        const uint32_t *pattern, size_t pattern_len)
{
    script_iter si;

    si_init(&si, script, script_len);
    return si_next(&si) && si_match(&si, pattern, pattern_len, NULL, 0, NULL);
}

static bool test_pubkey(void)
{
    /* The secp256k1 generator point G as a compressed and uncompressed pubkey */
    static const unsigned char pk_c[] = {
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62,
        0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28,
        0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98
    };
    static const unsigned char pk_u[] = {
        0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62,
        0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28,
        0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98, 0x48, 0x3a, 0xda,
        0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
        0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0,
        0x8f, 0xfb, 0x10, 0xd4, 0xb8
    };
    static const uint32_t push_33[] = { SI_PUSH, sizeof(pk_c) };
    static const uint32_t pk_33[] = { SI_PUBKEY, sizeof(pk_c) };
    static const uint32_t pk_65[] = { SI_PUBKEY, sizeof(pk_u) };
    static const uint32_t no_len[] = { SI_PUBKEY }; /* Pattern is missing its length */
    static const uint32_t multisig[] = {
        OP_1, SI_PUBKEY, sizeof(pk_c), OP_1, OP_CHECKMULTISIG
    };
    unsigned char script[sizeof(pk_u) + 5];
    size_t i;
    bool ok = true;

    /* A minimal push of a compressed pubkey */
    script[0] = sizeof(pk_c);
    memcpy(script + 1, pk_c, sizeof(pk_c));
    ok &= check(match_first(script, 1 + sizeof(pk_c), pk_33, NUM_ELEMS(pk_33)),
                "pubkey: compressed");
    ok &= check(!match_first(script, 1 + sizeof(pk_c), pk_65, NUM_ELEMS(pk_65)),
                "pubkey: wrong length");
    ok &= check(!match_first(script, 1 + sizeof(pk_c), no_len, NUM_ELEMS(no_len)),
                "pubkey: pattern has no length");
    /* The same key in a 1of1 multisig script */
    script[0] = OP_1;
    script[1] = sizeof(pk_c);
    memcpy(script + 2, pk_c, sizeof(pk_c));
    script[2 + sizeof(pk_c)] = OP_1;
    script[3 + sizeof(pk_c)] = OP_CHECKMULTISIG;
    ok &= check(match_first(script, 4 + sizeof(pk_c), multisig, NUM_ELEMS(multisig)),
                "pubkey: in a longer pattern");
    /* The same key pushed non-minimally is not matched */
    script[0] = OP_PUSHDATA1;
    script[1] = sizeof(pk_c);
    memcpy(script + 2, pk_c, sizeof(pk_c));
    ok &= check(!match_first(script, 2 + sizeof(pk_c), pk_33, NUM_ELEMS(pk_33)),
                "pubkey: non-minimal push");
    /* Bytes of the correct length that are not valid pubkeys */
    for (i = 0; i < 2; ++i) {
        script[0] = sizeof(pk_c);
        memset(script + 1, i ? 0x00 : 0x11, sizeof(pk_c));
        if (!i)
            script[1] = 0x02; /* Valid prefix, x coordinate not on the curve */
        ok &= check(!match_first(script, 1 + sizeof(pk_c), pk_33, NUM_ELEMS(pk_33)),
                    "pubkey: invalid key");
        ok &= check(match_first(script, 1 + sizeof(pk_c), push_33, NUM_ELEMS(push_33)),
                    "pubkey: SI_PUSH ignores key validity");
    }
    /* A minimal push of an uncompressed pubkey */
    script[0] = sizeof(pk_u);
    memcpy(script + 1, pk_u, sizeof(pk_u));
    ok &= check(match_first(script, 1 + sizeof(pk_u), pk_65, NUM_ELEMS(pk_65)),
                "pubkey: uncompressed");
    ok &= check(!match_first(script, 1 + sizeof(pk_u), pk_33, NUM_ELEMS(pk_33)),
                "pubkey: uncompressed as compressed");
    return ok;
}

static bool test_match(void)
{
    /* DUP HASH160 <20 bytes> EQUALVERIFY CHECKSIG 144 CSV */
    unsigned char script[29] = { OP_DUP, OP_HASH160, 0x14 };
    const uint32_t pkh[] = {
        OP_DUP, OP_HASH160, SI_PUSH, 20, OP_EQUALVERIFY, OP_CHECKSIG
    };
    const uint32_t older[] = { SI_NUMBER, 1, 0x7fffffff, OP_CHECKSEQUENCEVERIFY };
    const uint32_t older_range[] = { SI_NUMBER, 145, 200, OP_CHECKSEQUENCEVERIFY };
    const uint32_t wrong_len[] = { OP_DUP, OP_HASH160, SI_PUSH, 32 };
    const uint32_t too_long[] = { SI_NUMBER, 1, 1000, OP_CHECKSEQUENCEVERIFY, OP_DROP };
    const uint32_t bad_pattern[] = { OP_DUP, SI_PUSH };
    enum { PKH_OPS = 5, OLDER_OPS = 2 }; /* match length for 'pkh'/'older' */
    script_iter si, start, tmp;
    size_t matched[NUM_ELEMS(pkh)];
    size_t written;
    int64_t v;
    bool ok = true;

    memset(script + 3, 0xab, 20);
    script[23] = OP_EQUALVERIFY;
    script[24] = OP_CHECKSIG;
    script[25] = 0x02;
    script[26] = 0x90;
    script[27] = 0x00;
    script[28] = OP_CHECKSEQUENCEVERIFY;

    si_init(&si, script, sizeof(script));
    written = NUM_ELEMS(matched);
    ok &= check(!si_match(&si, pkh, NUM_ELEMS(pkh), NULL, 0, &written) && !written,
                "match: before first opcode");
    ok &= check(si_next(&si), "match: first opcode");
    start = si;
    ok &= check(!si_match(&si, wrong_len, NUM_ELEMS(wrong_len), NULL, 0, NULL) &&
                si_equal(&si, &start), "match: failure leaves iterator unchanged");
    ok &= check(!si_match(&si, bad_pattern, NUM_ELEMS(bad_pattern), NULL, 0, NULL),
                "match: truncated pattern");
    /* 'matched' with no room for every matched opcode: fails, unchanged */
    written = NUM_ELEMS(matched);
    ok &= check(!si_match(&si, pkh, NUM_ELEMS(pkh), matched, PKH_OPS - 1, &written) &&
                !written && si_equal(&si, &start), "match: matched too small");
    /* A NULL 'matched' records nothing and ignores 'matched_len' */
    ok &= check(si_match(&si, pkh, NUM_ELEMS(pkh), NULL, 0, &written) && !written,
                "match: NULL matched");
    ok &= check(si.opcode == OP_CHECKSIG, "match: NULL matched still matches");
    /* Rewind and match again, recording the position of each matched opcode */
    si = start;
    memset(matched, 0xff, sizeof(matched));
    written = NUM_ELEMS(matched);
    ok &= check(si_match(&si, pkh, NUM_ELEMS(pkh), matched, PKH_OPS, &written) &&
                written == PKH_OPS, "match: pkh");
    ok &= check(si.opcode == OP_CHECKSIG, "match: left at last opcode");
    /* The pushed hash is the third matched opcode, at the start of the push */
    si_init(&tmp, script + matched[2], sizeof(script) - matched[2]);
    ok &= check(matched[2] == 2 && si_next(&tmp) &&
                tmp.data_len == 20 && tmp.data == script + 3,
                "match: matched push");
    ok &= check(matched[written] == SIZE_MAX, "match: no entries beyond 'written'");
    ok &= check(si_next(&si), "match: next");
    start = si;
    ok &= check(!si_match(&si, older_range, NUM_ELEMS(older_range), NULL, 0, NULL),
                "match: number out of range");
    ok &= check(!si_match(&si, too_long, NUM_ELEMS(too_long), NULL, 0, NULL),
                "match: script ends before pattern");
    /* 'older' has 4 pattern elements but matches only 2 opcodes */
    memset(matched, 0xff, sizeof(matched));
    written = NUM_ELEMS(matched);
    ok &= check(si_match(&si, older, NUM_ELEMS(older), matched, NUM_ELEMS(matched),
                         &written) && written == OLDER_OPS, "match: older");
    si_init(&tmp, script + matched[0], sizeof(script) - matched[0]);
    ok &= check(matched[0] == 25 && si_next(&tmp) &&
                si_get_number(&tmp, &v) && v == 144, "match: matched number");
    ok &= check(matched[written] == SIZE_MAX, "match: no entries beyond 'written'");
    ok &= check(!si_next(&si) && !si_is_error(&si), "match: end");
    /* Positions include the length bytes of a push opcode */
    {
        static const uint32_t pattern[] = { SI_PUSH, 76, OP_DROP };
        unsigned char pushdata[79];
        size_t at[2] = { SIZE_MAX, SIZE_MAX }; /* The pattern matches 2 opcodes */

        pushdata[0] = OP_PUSHDATA1;
        pushdata[1] = 76; /* The minimal push of 76 bytes */
        memset(pushdata + 2, 0x11, 76);
        pushdata[sizeof(pushdata) - 1] = OP_DROP;
        si_init(&si, pushdata, sizeof(pushdata));
        ok &= check(si_next(&si) &&
                    si_match(&si, pattern, NUM_ELEMS(pattern), at, NUM_ELEMS(at), NULL) &&
                    at[0] == 0 && at[1] == sizeof(pushdata) - 1,
                    "match: push opcode positions");
    }
    return ok;
}

int main(void)
{
    bool ok = test_iterate();
    ok &= test_no_opcode();
    ok &= test_minimal_push();
    ok &= test_number();
    ok &= test_pubkey();
    ok &= test_match();
    return ok ? 0 : 1;
}
