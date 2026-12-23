#include "internal.h"
#include <include/wally_crypto.h>
#include "ccan/ccan/build_assert/build_assert.h"
#include "ccan/ccan/crypto/ripemd160/ripemd160.h"
#include "ccan/ccan/crypto/sha256/sha256.h"
#include "ccan/ccan/crypto/sha512/sha512.h"
#include "ccan/ccan/endian/endian.h"

#undef malloc
#undef free

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#undef WIN32_LEAN_AND_MEAN
#endif

/* Caller is responsible for thread safety */
static secp256k1_context *global_ctx = NULL;
/* Global extended error code. Not thread-safe unless caller-overridden */
static int global_error = WALLY_OK;

int wally_get_build_version(uint32_t *value_out)
{
    if (value_out)
        *value_out = WALLY_BUILD_VER;
    return value_out ? WALLY_OK : WALLY_EINVAL;
}

int pubkey_combine(secp256k1_pubkey *pubnonce, const secp256k1_pubkey *const *pubnonces, size_t n)
{
    return secp256k1_ec_pubkey_combine(secp256k1_context_static, pubnonce, pubnonces, n);
}

int pubkey_negate(secp256k1_pubkey *pubkey)
{
    return secp256k1_ec_pubkey_negate(secp256k1_context_static, pubkey);
}

int pubkey_parse(secp256k1_pubkey *pubkey, const unsigned char *input, size_t input_len)
{
    return secp256k1_ec_pubkey_parse(secp256k1_context_static, pubkey, input, input_len);
}

int pubkey_serialize(unsigned char *output, size_t *outputlen, const secp256k1_pubkey *pubkey, unsigned int flags)
{
    return secp256k1_ec_pubkey_serialize(secp256k1_context_static, output, outputlen, pubkey, flags);
}

int xpubkey_parse(secp256k1_xonly_pubkey *xpubkey, const unsigned char *input, size_t input_len)
{
    const secp256k1_context *ctx = secp256k1_context_static;
    if (input_len == EC_PUBLIC_KEY_UNCOMPRESSED_LEN)
        return 0;
    if (input_len == EC_PUBLIC_KEY_LEN) {
        secp256k1_pubkey pubkey;
        if (!pubkey_parse(&pubkey, input, input_len))
            return 0;
        return secp256k1_xonly_pubkey_from_pubkey(ctx, xpubkey, NULL, &pubkey);
    }
    if (input_len == EC_XONLY_PUBLIC_KEY_LEN)
        return secp256k1_xonly_pubkey_parse(ctx, xpubkey, input);
    return 0;
}

int xpubkey_tweak_add(secp256k1_pubkey *pubkey,
                      const secp256k1_xonly_pubkey *xpubkey,
                      const unsigned char *tweak)
{
    return secp256k1_xonly_pubkey_tweak_add(secp256k1_context_static,
                                            pubkey, xpubkey, tweak);
}

int xpubkey_serialize(unsigned char *output, const secp256k1_xonly_pubkey *xpubkey)
{
    return secp256k1_xonly_pubkey_serialize(secp256k1_context_static, output, xpubkey);
}

int seckey_verify(const unsigned char *seckey)
{
    return secp256k1_ec_seckey_verify(secp256k1_context_static, seckey);
}

int seckey_negate(unsigned char *seckey)
{
    return secp256k1_ec_seckey_negate(secp256k1_context_static, seckey);
}

int seckey_tweak_add(unsigned char *seckey, const unsigned char *tweak)
{
    return secp256k1_ec_seckey_tweak_add(secp256k1_context_static, seckey, tweak);
}

int seckey_tweak_mul(unsigned char *seckey, const unsigned char *tweak)
{
    return secp256k1_ec_seckey_tweak_mul(secp256k1_context_static, seckey, tweak);
}

int keypair_create(secp256k1_keypair *keypair, const unsigned char *priv_key)
{
    return secp256k1_keypair_create(secp_ctx(), keypair, priv_key);
}

int keypair_xonly_pub(secp256k1_xonly_pubkey *xpubkey, const secp256k1_keypair *keypair)
{
    return secp256k1_keypair_xonly_pub(secp256k1_context_static, xpubkey, NULL, keypair);
}

int keypair_sec(unsigned char *output, const secp256k1_keypair *keypair)
{
    return secp256k1_keypair_sec(secp256k1_context_static, output, keypair);
}

int keypair_xonly_tweak_add(secp256k1_keypair *keypair, const unsigned char *tweak)
{
    return secp256k1_keypair_xonly_tweak_add(secp256k1_context_static, keypair, tweak);
}

bool ecdsa_post_verify(const secp256k1_context *ctx, const unsigned char *msg32,
                       const unsigned char *priv_key, const unsigned char *sig)
{
    secp256k1_ecdsa_signature sig_secp;
    secp256k1_pubkey pub;
    bool ret = pubkey_create(ctx, &pub, priv_key) &&
               secp256k1_ecdsa_signature_parse_compact(ctx, &sig_secp, sig) &&
               secp256k1_ecdsa_verify(ctx, &sig_secp, msg32, &pub);

    wally_clear_2(&pub, sizeof(pub), &sig_secp, sizeof(sig_secp));
    return ret;
}

#ifndef SWIG
struct secp256k1_context_struct *wally_get_secp_context(void)
{
    return (struct secp256k1_context_struct *)secp_ctx();
}
#endif

int wally_secp_randomize(const unsigned char *bytes, size_t bytes_len)
{
    secp256k1_context *ctx;

    if (!bytes || bytes_len != WALLY_SECP_RANDOMIZE_LEN)
        return WALLY_EINVAL;

    if (!(ctx = (secp256k1_context *)secp_ctx()))
        return WALLY_ENOMEM;

    if (!secp256k1_context_randomize(ctx, bytes))
        return WALLY_ERROR;

    return WALLY_OK;
}

int wally_free_string(char *str)
{
    if (!str)
        return WALLY_EINVAL;
    wally_clear(str, strlen(str));
    wally_free(str);
    return WALLY_OK;
}

int wally_bzero(void *bytes, size_t len)
{
    if (!bytes)
        return WALLY_EINVAL;
    wally_clear(bytes, len);
    return WALLY_OK;
}

int wally_bip340_tagged_hash(const unsigned char *bytes, size_t bytes_len,
                             const char *tag, unsigned char *bytes_out, size_t len)
{
    struct sha256 sha;
    struct sha256_ctx ctx;
    int ret = WALLY_ERROR;

    if (!bytes || !bytes_len || !tag || !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

    /* SHA256(SHA256(tag) || SHA256(tag) || msg) */
    /* TODO: Add optimised impls for Taproot fixed tags */
    if (sha256(&sha, tag, strlen(tag))) {
        sha256_init(&ctx);
        sha256_update(&ctx, &sha, sizeof(sha));
        sha256_update(&ctx, &sha, sizeof(sha));
        sha256_update(&ctx, bytes, bytes_len);
        if (sha256_done(&ctx, &sha)) {
            memcpy(bytes_out, &sha, sizeof(sha));
            ret = WALLY_OK;
        }
    }
    wally_clear_2(&sha, sizeof(sha), &ctx, sizeof(ctx));
    return ret;
}

int wally_sha256(const unsigned char *bytes, size_t bytes_len,
                 unsigned char *bytes_out, size_t len)
{
    struct sha256 sha;
    const bool aligned = alignment_ok(bytes_out, sizeof(sha.u.u32[0]));
    bool ok;

    if ((!bytes && bytes_len != 0) || !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

    ok = sha256(aligned ? (void *)bytes_out : (void *)&sha, bytes, bytes_len);
    if (!aligned) {
        memcpy(bytes_out, &sha, sizeof(sha));
        wally_clear(&sha, sizeof(sha));
    }
    if (!ok) {
        wally_clear(bytes_out, len);
        return WALLY_ERROR;
    }
    return WALLY_OK;
}

#if defined(CCAN_CRYPTO_SHA256_USE_MBEDTLS) || defined(CCAN_CRYPTO_SHA256_USE_PSA)
/* The running state of an mbedtls context is not always readable: hardware
 * implementations may hold it elsewhere or only update it later, and may hold
 * resources until the context is finished or freed. PSA contexts are opaque.
 * Compute the midstate with the software transform instead. Only whole
 * 64-byte blocks contribute, as with the builtin implementation.
 */
static void sha256_midstate_sw(const unsigned char *bytes, size_t bytes_len,
                               struct sha256 *res)
{
    uint32_t s[8] = { 0x6a09e667ul, 0xbb67ae85ul, 0x3c6ef372ul, 0xa54ff53aul,
                      0x510e527ful, 0x9b05688cul, 0x1f83d9abul, 0x5be0cd19ul };
    const size_t num_blocks = bytes_len / 64;
    size_t i;

    if (num_blocks && alignment_ok(bytes, sizeof(uint32_t)))
        sha256_sw_transform(s, (const uint32_t *)(const void *)bytes, num_blocks);
    else if (num_blocks) {
        union { uint32_t u32[16]; unsigned char u8[64]; } buf;
        for (i = 0; i < num_blocks; ++i) {
            memcpy(buf.u8, bytes + i * 64, sizeof(buf));
            sha256_sw_transform(s, buf.u32, 1);
        }
        wally_clear(&buf, sizeof(buf));
    }
    for (i = 0; i < NUM_ELEMS(s); ++i)
        res->u.u32[i] = cpu_to_be32(s[i]);
    wally_clear(s, sizeof(s));
}
#else
static void sha256_midstate(struct sha256_ctx *ctx, struct sha256 *res)
{
    for (size_t i = 0; i < NUM_ELEMS(ctx->s); i++)
        res->u.u32[i] = cpu_to_be32(ctx->s[i]);
    ctx->bytes = (size_t)-1;
}
#endif /* CCAN_CRYPTO_SHA256_USE_MBEDTLS || CCAN_CRYPTO_SHA256_USE_PSA */

int wally_sha256_midstate(const unsigned char *bytes, size_t bytes_len,
                          unsigned char *bytes_out, size_t len)
{
    struct sha256 sha;
    const bool aligned = alignment_ok(bytes_out, sizeof(sha.u.u32[0]));

    if ((!bytes && bytes_len != 0) || !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

#if defined(CCAN_CRYPTO_SHA256_USE_MBEDTLS) || defined(CCAN_CRYPTO_SHA256_USE_PSA)
    sha256_midstate_sw(bytes, bytes_len, aligned ? (void *)bytes_out : (void *)&sha);
#else
    {
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, bytes, bytes_len);
        sha256_midstate(&ctx, aligned ? (void *)bytes_out : (void *)&sha);
        wally_clear(&ctx, sizeof(ctx));
    }
#endif

    if (!aligned) {
        memcpy(bytes_out, &sha, sizeof(sha));
        wally_clear(&sha, sizeof(sha));
    }
    return WALLY_OK;
}

int wally_sha256d(const unsigned char *bytes, size_t bytes_len,
                  unsigned char *bytes_out, size_t len)
{
    struct sha256 sha_1, sha_2;
    const bool aligned = alignment_ok(bytes_out, sizeof(sha_1.u.u32[0]));
    bool ok;

    if ((!bytes && bytes_len != 0) || !bytes_out || len != SHA256_LEN)
        return WALLY_EINVAL;

    ok = sha256(&sha_1, bytes, bytes_len) &&
         sha256(aligned ? (void *)bytes_out : (void *)&sha_2, &sha_1, sizeof(sha_1));
    if (!aligned) {
        memcpy(bytes_out, &sha_2, sizeof(sha_2));
        wally_clear(&sha_2, sizeof(sha_2));
    }
    wally_clear(&sha_1, sizeof(sha_1));
    if (!ok) {
        wally_clear(bytes_out, len);
        return WALLY_ERROR;
    }
    return WALLY_OK;
}

int wally_sha512(const unsigned char *bytes, size_t bytes_len,
                 unsigned char *bytes_out, size_t len)
{
    struct sha512 sha;
    const bool aligned = alignment_ok(bytes_out, sizeof(sha.u.u64[0]));
    bool ok;

    if ((!bytes && bytes_len != 0) || !bytes_out || len != SHA512_LEN)
        return WALLY_EINVAL;

    ok = sha512(aligned ? (void *)bytes_out : (void *)&sha, bytes, bytes_len);
    if (!aligned) {
        memcpy(bytes_out, &sha, sizeof(sha));
        wally_clear(&sha, sizeof(sha));
    }
    if (!ok) {
        wally_clear(bytes_out, len);
        return WALLY_ERROR;
    }
    return WALLY_OK;
}

int wally_ripemd160(const unsigned char *bytes, size_t bytes_len,
                    unsigned char *bytes_out, size_t len)
{
    struct ripemd160 ripemd;
    const bool aligned = alignment_ok(bytes_out, sizeof(ripemd.u.u32[0]));

    if ((!bytes && bytes_len != 0) || !bytes_out || len != RIPEMD160_LEN)
        return WALLY_EINVAL;

    BUILD_ASSERT(sizeof(ripemd) == RIPEMD160_LEN);

    ripemd160(aligned ? (void *)bytes_out : (void *)&ripemd, bytes, bytes_len);
    if (!aligned) {
        memcpy(bytes_out, &ripemd, sizeof(ripemd));
        wally_clear(&ripemd, sizeof(ripemd));
    }
    return WALLY_OK;
}

int wally_hash160(const unsigned char *bytes, size_t bytes_len,
                  unsigned char *bytes_out, size_t len)
{
    unsigned char buff[SHA256_LEN];
    struct ripemd160 ripemd;
    const bool aligned = alignment_ok(bytes_out, sizeof(ripemd.u.u32[0]));
    int ret;

    if (!bytes_out || len != HASH160_LEN)
        return WALLY_EINVAL;

    BUILD_ASSERT(sizeof(ripemd) == HASH160_LEN);

    if ((ret = wally_sha256(bytes, bytes_len, buff, sizeof(buff))) != WALLY_OK)
        return ret;

    ripemd160(aligned ? (void *)bytes_out : (void *)&ripemd, &buff, sizeof(buff));
    if (!aligned) {
        memcpy(bytes_out, &ripemd, sizeof(ripemd));
        wally_clear(&ripemd, sizeof(ripemd));
    }
    wally_clear(&buff, sizeof(buff));
    return WALLY_OK;
}

/*
 * For clang 7.0.1 and up it may be useful to disable the memset builtin for this code to not be elided when on -O3.
 * The following program can be used to check what your compiler is doing.
 * printf "#include <string.h> \n int main() { unsigned char s[10]; memset(s, 0, sizeof(s)); }" | clang -O3 -fno-builtin-memset -o memset.ll -S -emit-llvm -x c -
 */
static void wally_internal_bzero(void *dest, size_t len)
{
#ifdef _WIN32
    SecureZeroMemory(dest, len);
#elif defined(HAVE_MEMSET_S)
    memset_s(dest, len, 0, len);
#elif defined(HAVE_EXPLICIT_BZERO)
    explicit_bzero(dest, len);
#elif defined(HAVE_EXPLICIT_MEMSET)
    explicit_memset(dest, 0, len);
#else
    memset(dest, 0, len);
#endif
#if defined(HAVE_INLINE_ASM)
    /* This is used by boringssl to prevent memset from being elided. It
     * works by forcing a memory barrier and so can be slow.
     */
    __asm__ __volatile__ ("" : : "r" (dest) : "memory");
#endif
}

static void *wally_internal_malloc(size_t size)
{
    return malloc(size);
}

static void wally_internal_free(void *ptr)
{
    if (ptr)
        free(ptr);
}

static int wally_internal_ec_nonce_fn(unsigned char *nonce32,
                                      const unsigned char *msg32, const unsigned char *key32,
                                      const unsigned char *algo16, void *data, unsigned int attempt)
{
    return secp256k1_nonce_function_default(nonce32, msg32, key32, algo16, data, attempt);
}

static void wally_secp_illegal_callback(const char *str, void *data)
{
    /* secp256k1's default illegal-argument callback calls abort(), which would
     * crash the host process when an API precondition is violated - e.g. when a
     * malformed keyagg_cache/session parsed from untrusted bytes is later loaded.
     * Ignore it instead so the calling wally_ function returns WALLY_ERROR. */
    (void)str;
    (void)data;
}

struct secp256k1_context_struct *wally_get_new_secp_context(void)
{
    struct secp256k1_context_struct *ctx;
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY | SECP256K1_CONTEXT_SIGN);
    if (ctx)
        secp256k1_context_set_illegal_callback(ctx, wally_secp_illegal_callback, NULL);
    return ctx;
}

struct secp256k1_context_struct *wally_internal_secp_context(void)
{
    /* Default implementation uses a lazy-initialized global context,
     * this should be fetched or set by the caller before any threads
     * are created in order to be thread-safe. */
    if (!global_ctx)
        global_ctx = wally_get_new_secp_context();

    return global_ctx;
}

int wally_internal_get_error(void) {
    return global_error;
}

int wally_internal_set_error(int error_code)
{
    global_error = error_code;
    return error_code;
}

static struct wally_operations _ops = {
    sizeof(struct wally_operations),
    wally_internal_malloc,
    wally_internal_free,
    wally_internal_bzero,
    wally_internal_ec_nonce_fn,
    wally_internal_secp_context,
    wally_internal_get_error,
    wally_internal_set_error,
    NULL,
    NULL
};

const secp256k1_context *secp_ctx(void)
{
    return (const secp256k1_context *)_ops.secp_context_fn();
}

void *wally_malloc(size_t size)
{
    return _ops.malloc_fn(size);
}

void *wally_calloc(size_t size)
{
    void *p = _ops.malloc_fn(size);
    (void) wally_bzero(p, size);
    return p;
}

void wally_free(void *ptr)
{
    _ops.free_fn(ptr);
}

#if (defined(__x86_64__) || defined(__i386__)) && !defined(_WIN32)
/* On x86, optimized memcpy in libc can use SSE/AVX registers,
 * leaving copied data in registers of up to 512 bits in size.
 * In shared library builds if a call though the PLT is made before
 * something else overwites these registers, they are spilled to the
 * stack and not later cleared.
 * Use an unoptimized, byte-by-byte impl to prevent this (we only
 * need this for secret/potentially secret data which is usually small).
 */
void wally_memcpy(void *dest, const void *src, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        ((unsigned char*)dest)[i] = ((const unsigned char*)src)[i];
    }
}
#else
void wally_memcpy(void *dest, const void *src, size_t n)
{
    memcpy(dest, src, n);
}
#endif

char *wally_strdup_n(const char *str, size_t str_len)
{
    char *new_str = (char *)wally_malloc(str_len + 1);
    if (new_str) {
        if (str_len) {
            wally_memcpy(new_str, str, str_len);
        }
        new_str[str_len] = '\0';
    }
    return new_str;
}

char *wally_strdup(const char *str)
{
    return wally_strdup_n(str, strlen(str));
}

int wally_get_error(void) {
    return _ops.get_error_fn();
}

int wally_set_error(int error_code)
{
    return _ops.set_error_fn(error_code);
}

const struct wally_operations *wally_ops(void)
{
    return &_ops;
}

int wally_get_operations(struct wally_operations *output)
{
    if (!output || output->struct_size != sizeof(struct wally_operations))
        return WALLY_EINVAL;
    memcpy(output, &_ops, sizeof(_ops));
    return WALLY_OK;
}

int wally_set_operations(const struct wally_operations *ops)
{
    if (!ops || ops->struct_size != sizeof(struct wally_operations))
        return WALLY_EINVAL; /* Null or invalid version of ops */
    /* Reserved pointers must be null so they can be enabled in the
     * future without breaking back compatibility */
    if (ops->reserved_3 || ops->reserved_4)
        return WALLY_EINVAL;

#define COPY_FN_PTR(name) if (ops->name) _ops.name = ops->name
    COPY_FN_PTR(malloc_fn);
    COPY_FN_PTR(free_fn);
    COPY_FN_PTR (bzero_fn);
    COPY_FN_PTR (ec_nonce_fn);
    COPY_FN_PTR (secp_context_fn);
    COPY_FN_PTR (get_error_fn);
    COPY_FN_PTR (set_error_fn);
#undef COPY_FN_PTR
    return WALLY_OK;
}

int wally_is_elements_build(size_t *written)
{
    if (!written)
        return WALLY_EINVAL;
#ifdef BUILD_ELEMENTS
    *written = 1;
#else
    *written = 0;
#endif
    return WALLY_OK;
}

void wally_clear(void *p, size_t len){
    _ops.bzero_fn(p, len);
}

void wally_clear_2(void *p, size_t len, void *p2, size_t len2){
    _ops.bzero_fn(p, len);
    _ops.bzero_fn(p2, len2);
}

void wally_clear_3(void *p, size_t len, void *p2, size_t len2,
                   void *p3, size_t len3){
    _ops.bzero_fn(p, len);
    _ops.bzero_fn(p2, len2);
    _ops.bzero_fn(p3, len3);
}

void wally_clear_4(void *p, size_t len, void *p2, size_t len2,
                   void *p3, size_t len3, void *p4, size_t len4){
    _ops.bzero_fn(p, len);
    _ops.bzero_fn(p2, len2);
    _ops.bzero_fn(p3, len3);
    _ops.bzero_fn(p4, len4);
}

void clear_and_free(void *p, size_t len)
{
    if (p) {
        wally_clear(p, len);
        wally_free(p);
    }
}

void clear_and_free_bytes(unsigned char **p, size_t *len)
{
    if (p && len) {
        clear_and_free(*p, *len);
        *p = NULL;
        *len = 0;
    }
}

bool mem_is_zero(const void *mem, size_t len)
{
    const volatile unsigned char *p = mem;
    unsigned char bits = 0;
    size_t i;
    for (i = 0; i < len; ++i)
        bits |= p[i];
    return bits == 0;
}

bool mem_is_equal(const void *a, const void *b, size_t len)
{
    const volatile unsigned char *pa = a, *pb = b;
    unsigned char diff = 0;
    size_t i;
    for (i = 0; i < len; ++i)
        diff |= pa[i] ^ pb[i];
    return diff == 0;
}

static bool wally_init_done = false;

int wally_init(uint32_t flags)
{
    if (flags)
        return WALLY_EINVAL;

    if (!wally_init_done) {
#if defined(CCAN_CRYPTO_SHA256_USE_PSA) || defined(CCAN_CRYPTO_SHA512_USE_PSA)
        /* Idempotent; ESP-IDF calls this at boot but other platforms may not */
        if (psa_crypto_init() != PSA_SUCCESS)
            return WALLY_ERROR;
#endif
        sha256_optimize();
        wally_init_done = true;
    }

    return WALLY_OK;
}

int wally_cleanup(uint32_t flags)
{
    if (flags)
        return WALLY_EINVAL;
    if (global_ctx) {
        wally_secp_context_free(global_ctx);
        global_ctx = NULL;
    }
    return WALLY_OK;
}

void wally_secp_context_free(struct secp256k1_context_struct *ctx)
{
#undef secp256k1_context_destroy
    if (ctx)
        secp256k1_context_destroy(ctx);
}

bool clone_data(void **dst, const void *src, size_t len)
{
    if (!len) {
        *dst = NULL;
        return true;
    }
    *dst = wally_malloc(len);
    if (*dst)
        wally_memcpy(*dst, src, len);
    return *dst != NULL;
}

bool clone_bytes(unsigned char **dst, const unsigned char *src, size_t len)
{
    return clone_data((void **)dst, src, len);
}

int replace_bytes(const unsigned char *bytes, size_t bytes_len,
                  unsigned char **bytes_out, size_t *bytes_len_out)
{
    unsigned char *new_bytes = NULL;

    if (BYTES_INVALID(bytes, bytes_len) || BYTES_INVALID(*bytes_out, *bytes_len_out))
        return WALLY_EINVAL;

    /* TODO: Avoid reallocation if new bytes is smaller than the existing one */
    if (!clone_bytes(&new_bytes, bytes, bytes_len))
        return WALLY_ENOMEM;

    clear_and_free(*bytes_out, *bytes_len_out);
    *bytes_out = new_bytes;
    *bytes_len_out = bytes_len;
    return WALLY_OK;
}

void *array_calloc(size_t n, size_t size)
{
    if (size && n > SIZE_MAX / size)
        return NULL; /* Overflow */
    return wally_calloc(n * size);
}

void *array_realloc(const void *src, size_t old_n, size_t new_n, size_t size)
{
    unsigned char *p;
    if (new_n <= old_n || new_n > SIZE_MAX / size)
        return NULL; /* Not growing, or overflow */
    if (!(p = wally_malloc(new_n * size)))
        return NULL;
    if (src)
        wally_memcpy(p, src, old_n * size);
    wally_clear(p + old_n * size, (new_n - old_n) * size);
    return p;
}

int array_grow(void **src, size_t num_items, size_t *allocation_len,
               size_t item_size)
{
    if (num_items == *allocation_len) {
        /* Array is full, allocate more space */
        const size_t n = (*allocation_len == 0 ? 1 : *allocation_len) * 2;
        void *p = array_realloc(*src, *allocation_len, n, item_size);
        if (!p)
            return WALLY_ENOMEM;
        /* Free and replace the old array with the new enlarged copy */
        clear_and_free(*src, num_items * item_size);
        *src = p;
        *allocation_len = n;
    }
    return WALLY_OK;
}


#ifdef __ANDROID__
#define malloc(size) wally_malloc(size)
#define free(ptr) wally_free(ptr)
#include "cpufeatures/cpu-features.c"
#endif
