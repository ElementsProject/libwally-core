#ifndef LIBWALLY_CORE_PULLPUSH_H
#define LIBWALLY_CORE_PULLPUSH_H 1

#include <stdbool.h>

struct wally_tx_witness_stack;

/**
 * Safely copy @len bytes from @src into @cursor.
 *
 * If @cursor is NULL or *@cursor is NULL, then nothing will be
 * written to it (obv), but *@max will be increased @len.
 *
 * Otherwise, if @len > *@max, *@max bytes will be copied from @src to
 * *@cursor if @src is not NULL, then *@cursor will be set to NULL and
 * @max will be set to the remainder.
 *
 * Otherwise, @len bytes will be copied from @src to *@cursor if @src
 * is not NULL, *@max decreased by @len and @cursor increased by @len.
 *
 * This means you can call it repeatedly, and if it fails, *@cursor will be
 * NULL, and *@max will indicate how many additional bytes you need.
 *
 * On success, this returns *@cursor before it was updated, otherwise NULL.
 */
unsigned char *push_bytes(unsigned char **cursor, size_t *max,
                          const void *src, size_t len);

/**
 * Safely copy @len bytes from @cursor into @dst.
 *
 * If @len > *@max, *@max bytes will be copied from *@cursor, the
 * remainder of @dst will be zeroed, then *@cursor will be set to NULL
 * and @max will be set to 0.
 * Otherwise, @len bytes will be copied from @cursor, *@max decreased
 * by @len and @cursor increased by @len.
 */
void pull_bytes(void *dst, size_t len,
                const unsigned char **cursor, size_t *max);


/**
 * Return a pointer to (and skip over) some bytes.
 *
 * Returns NULL (and maybe calls pull_failed()) if there are not enough left.
 */
const unsigned char *pull_skip(const unsigned char **cursor, size_t *max,
                               size_t len);


/**
 * Convenience function to indicate a pull failed (eg. type decode failed)
 *
 * Sets *cursor to NULL, *max to 0.
 */
void pull_failed(const unsigned char **cursor, size_t *max);

/**
 * Convenience functions to push the text representation of bytes/numbers.
 *
 * push_as_hex() writes two lower case hex characters per byte of @bytes,
 * ie. twice @bytes_len characters in total.
 *
 * push_as_number() writes @v as decimal text, without leading zeroes.
 *
 * Like push_bytes(), these do nothing to a NULL cursor, so calling them
 * with a NULL cursor and 0 max calculates the length of the text.
 */
void push_as_hex(unsigned char **cursor, size_t *max,
                 const void *bytes, size_t bytes_len);
void push_as_number(unsigned char **cursor, size_t *max, uint64_t v);

/**
 * Convenience functions.
 */
void push_le64(unsigned char **cursor, size_t *max, uint64_t v);
uint64_t pull_le64(const unsigned char **cursor, size_t *max);
void push_le32(unsigned char **cursor, size_t *max, uint32_t v);
uint32_t pull_le32(const unsigned char **cursor, size_t *max);
void push_u8(unsigned char **cursor, size_t *max, uint8_t v);
uint8_t pull_u8(const unsigned char **cursor, size_t *max);
uint8_t peek_u8(const unsigned char **cursor, size_t *max);

void push_varint(unsigned char **cursor, size_t *max, uint64_t v);
uint64_t pull_varint(const unsigned char **cursor, size_t *max);

void push_varint_varbuff(unsigned char **cursor, size_t *max, uint64_t v);

void push_varbuff(unsigned char **cursor, size_t *max,
                  const unsigned char *bytes, size_t bytes_len);

/* Calls pull_failed() (and returns 0) if length would exceed remaining *max */
size_t pull_varlength(const unsigned char **cursor, size_t *max);

void push_witness_stack(unsigned char **cursor, size_t *max,
                        const struct wally_tx_witness_stack *witness);

/* Pull a buffer prefixed by its varlength length */
void pull_varlength_buff(const unsigned char **cursor, size_t *max,
                         const unsigned char **dst, size_t *len);

/* Pull a buffer prefixed by its var_int length */
void pull_varint_buff(const unsigned char **cursor, size_t *max,
                      const unsigned char **dst, size_t *len);

/* Pull a witness stack from its BIP 144 serialization */
int pull_witness(const unsigned char **cursor, size_t *max,
                 struct wally_tx_witness_stack **witness_out,
                 bool for_psbt);

/**
 * Functions to parse a subfield within an area.
 *
 * pull_subfield_start: initializes subcursor/submax to subfield_len at
 * cursor.  These can then be used with pull_ methods like normal.
 *
 * pull_subfield_end: updates *cursor and *max to point after the subfield has
 * been parsed.  If *subcursor is NULL, it's equivalent to pull_failed.
 */
void pull_subfield_start(const unsigned char *const *cursor, const size_t *max,
                         uint64_t subfield_len,
                         const unsigned char **subcursor, size_t *submax);

void pull_subfield_end(const unsigned char **cursor, size_t *max,
                       const unsigned char *subcursor, size_t submax);

/* Stricter version of pull_subfield_end which insists there's nothing left. */
void subfield_nomore_end(const unsigned char **cursor, size_t *max,
                         const unsigned char *subcursor,
                         const size_t submax);

#endif /* LIBWALLY_CORE_PULLPUSH_H */
