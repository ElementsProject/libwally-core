#ifndef LIBWALLY_CORE_SCRIPT_ITER_H
#define LIBWALLY_CORE_SCRIPT_ITER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ccan/ccan/compiler/compiler.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A const iterator over the opcodes of a script */
typedef struct script_iter {
    const unsigned char *script; /* The script, or NULL if it is malformed */
    size_t script_len;           /* Length of 'script' */
    size_t next;                 /* Position of the next opcode in 'script' */
    const unsigned char *data;   /* The data pushed by the current opcode */
    size_t data_len;             /* Length of 'data' (0 for non-pushes) */
    unsigned char opcode;        /* The current opcode */
} script_iter;

/* Pattern elements for si_match(). Each element of a pattern is an opcode,
 * or one of the following followed by its arguments:
 * SI_PUSH, len: A minimal push of exactly 'len' bytes.
 * SI_PUBKEY, len: A minimal valid public key push of exactly 'len' bytes.
 * SI_NUMBER, min, max: A uint32_t number from 'min' to 'max' inclusive.
 */
#define SI_PUSH   0x100
#define SI_PUBKEY 0x200
#define SI_NUMBER 0x400

/* Prepare to iterate a script. Use si_next() to read the first opcode */
void si_init(script_iter *si, const unsigned char *script, size_t script_len);

/* Move to the next opcode. Returns false at the end of the script, or if the
 * script is malformed (see si_is_error()).
 */
bool si_next(script_iter *si) WARN_UNUSED_RESULT;

/* Whether an error was encountered while iterating */
bool si_is_error(const script_iter *si);

/* Whether the current opcode pushes data (OP_0 to OP_PUSHDATA4) */
bool si_is_push(const script_iter *si);

/* Whether the current opcode pushes its data using the minimal encoding */
bool si_is_minimal_push(const script_iter *si);

/* Get the number pushed by the current opcode: OP_0, OP_1NEGATE, OP_1 to OP_16,
 * or a minimally encoded number push of up to 4 bytes. Returns false with
 * *value_out set to 0 if there is no current opcode or it is not a number.
 */
bool si_get_number(const script_iter *si, int64_t *value_out) WARN_UNUSED_RESULT;

/* Match opcodes from the current opcode onwards against a pattern.
 * 'si' is left at the last matched opcode on success, unchanged on failure.
 * 'matched' and 'written' are ignored if NULL, otherwise 'matched' holds the
 * position of each matched opcode in the script and 'written' the number of
 * matches. note 'written' can only be <= 'matched_len' on return.
 */
bool si_match(script_iter *si, const uint32_t *pattern, size_t pattern_len,
              size_t *matched, size_t matched_len, size_t *written)
    WARN_UNUSED_RESULT;

#ifdef __cplusplus
}
#endif

#endif /* LIBWALLY_CORE_SCRIPT_ITER_H */
