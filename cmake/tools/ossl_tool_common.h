/*
 * Shared pure-C99 helpers for OpenSSL CMake host code-generation tools.
 * Strict ISO C99 (no POSIX/GNU extensions).
 */

#ifndef OSSL_TOOL_COMMON_H
#define OSSL_TOOL_COMMON_H

#ifdef _MSC_VER
# define _CRT_SECURE_NO_WARNINGS
#endif

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "out of memory (%lu bytes)\n", (unsigned long)n);
        exit(1);
    }
    return p;
}

static inline void *xcalloc(size_t nmemb, size_t size)
{
    void *p = calloc(nmemb ? nmemb : 1, size ? size : 1);
    if (!p) {
        fprintf(stderr, "out of memory (%lu x %lu bytes)\n",
                (unsigned long)nmemb, (unsigned long)size);
        exit(1);
    }
    return p;
}

static inline void *xrealloc(void *ptr, size_t n)
{
    void *p = realloc(ptr, n ? n : 1);
    if (!p) {
        fprintf(stderr, "out of memory (%lu bytes)\n", (unsigned long)n);
        exit(1);
    }
    return p;
}

static inline char *xstrdup(const char *s)
{
    size_t n = strlen(s);
    char *p = (char *)xmalloc(n + 1);
    memcpy(p, s, n + 1);
    return p;
}

static inline char *xstrndup(const char *s, size_t n)
{
    char *p = (char *)xmalloc(n + 1);
    if (n > 0)
        memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static inline void safe_qsort(void *base, size_t nmemb, size_t size,
                              int (*compar)(const void *, const void *))
{
    if (base != NULL && nmemb > 1)
        qsort(base, nmemb, size, compar);
}

static inline void strip_eol(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

static inline char *trim_inplace(char *s)
{
    char *end;
    while (*s && isspace((unsigned char)*s))
        s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

/*
 * Read an entire file into a NUL-terminated heap buffer.
 * Normalizes CRLF to LF when normalize_lf != 0.
 * Returns NULL on error (printing diagnostics to stderr).
 */
static inline char *read_entire_file(const char *path, size_t *out_len, int normalize_lf)
{
    FILE *f = fopen(path, "rb");
    long sz;
    size_t nread;
    char *buf;

    if (!f) {
        fprintf(stderr, "error: cannot open '%s' for reading\n", path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "error: fseek failed on '%s'\n", path);
        fclose(f);
        return NULL;
    }
    sz = ftell(f);
    if (sz < 0) {
        fprintf(stderr, "error: ftell failed on '%s'\n", path);
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "error: fseek(0) failed on '%s'\n", path);
        fclose(f);
        return NULL;
    }
    buf = (char *)xmalloc((size_t)sz + 1);
    nread = (sz > 0) ? fread(buf, 1, (size_t)sz, f) : 0;
    if (nread != (size_t)sz && ferror(f)) {
        fprintf(stderr, "error: fread failed on '%s'\n", path);
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    if (normalize_lf) {
        size_t r, w = 0;
        for (r = 0; r < nread; r++) {
            if (buf[r] == '\r' && r + 1 < nread && buf[r + 1] == '\n')
                continue;
            buf[w++] = buf[r];
        }
        nread = w;
    }
    buf[nread] = '\0';
    if (out_len)
        *out_len = nread;
    return buf;
}

/*
 * Close output FILE cleanly; if any write/close error occurred, delete the
 * partial output file so incremental builds never see a corrupt artifact.
 * Returns 0 on success, -1 on failure.
 */
static inline int safe_close_output(FILE *f, const char *path)
{
    int had_err = 0;
    if (f) {
        if (ferror(f))
            had_err = 1;
        if (fclose(f) != 0)
            had_err = 1;
    }
    if (had_err) {
        fprintf(stderr, "error: failed writing '%s'\n", path);
        remove(path);
        return -1;
    }
    return 0;
}

/* Dynamic growable string buffer */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static inline void sb_init(StrBuf *sb)
{
    sb->cap = 4096;
    sb->len = 0;
    sb->data = (char *)xmalloc(sb->cap);
    sb->data[0] = '\0';
}

static inline void sb_reserve(StrBuf *sb, size_t extra)
{
    size_t need = sb->len + extra + 1;
    if (need > sb->cap) {
        size_t ncap = sb->cap ? sb->cap : 4096;
        while (ncap < need)
            ncap *= 2;
        sb->data = (char *)xrealloc(sb->data, ncap);
        sb->cap = ncap;
    }
}

static inline void sb_append_mem(StrBuf *sb, const char *s, size_t n)
{
    if (n == 0)
        return;
    sb_reserve(sb, n);
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static inline void sb_append_str(StrBuf *sb, const char *s)
{
    sb_append_mem(sb, s, strlen(s));
}

static inline void sb_printf(StrBuf *sb, const char *fmt, ...)
{
    va_list ap, ap2;
    int need;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap2);
        fprintf(stderr, "error: vsnprintf formatting failed\n");
        exit(1);
    }
    sb_reserve(sb, (size_t)need);
    vsnprintf(sb->data + sb->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)need;
}

static inline void sb_free(StrBuf *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

/* Write a StrBuf atomically (no partial output left on error). */
static inline int write_buf_to_file(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "error: cannot open '%s' for writing\n", path);
        return -1;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        remove(path);
        fprintf(stderr, "error: write failed on '%s'\n", path);
        return -1;
    }
    return safe_close_output(f, path);
}

/*
 * Shared {- ... -} template expander used by stackhash, dergen, and paramgen.
 * Callback receives (block_start, block_len, out_buf, user_ctx) and returns
 * 1 on success, 0 on error.
 */
typedef int (*TemplateBlockFn)(const char *block, size_t len, StrBuf *out, void *ctx);

static inline int expand_template_file(const char *in_path, const char *out_path,
                                       TemplateBlockFn fn, void *ctx)
{
    size_t in_len = 0;
    char *input = read_entire_file(in_path, &in_len, 1);
    StrBuf out;
    const char *p;
    int ok = 1;

    if (!input)
        return -1;

    sb_init(&out);
    p = input;
    while (*p) {
        const char *open = strstr(p, "{-");
        const char *close;
        if (!open) {
            sb_append_str(&out, p);
            break;
        }
        sb_append_mem(&out, p, (size_t)(open - p));
        close = strstr(open + 2, "-}");
        if (!close) {
            fprintf(stderr, "error: unclosed '{-' block in '%s'\n", in_path);
            ok = 0;
            break;
        }
        if (!fn(open + 2, (size_t)(close - (open + 2)), &out, ctx)) {
            ok = 0;
            break;
        }
        p = close + 2;
    }

    free(input);
    if (!ok) {
        sb_free(&out);
        return -1;
    }
    if (write_buf_to_file(out_path, out.data, out.len) != 0) {
        sb_free(&out);
        return -1;
    }
    sb_free(&out);
    return 0;
}

#endif /* OSSL_TOOL_COMMON_H */
