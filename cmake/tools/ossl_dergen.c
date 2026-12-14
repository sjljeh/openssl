/*
 * Pure-C replacement for providers/common/der/oids_to_c.pm + OpenSSL::OID.
 * Expands providers/common/der/NAME.c.in and providers/common/include/prov/NAME.h.in
 * directly from the .asn1 files without Perl.
 *
 * Usage:
 *   ossl_dergen <src_root> <input.in> <output>
 */

#include "ossl_tool_common.h"
#include <stdint.h>

typedef struct {
    char name[128];
    char comment[512];
    uint64_t arcs[64];
    int narcs;
    int is_leaf;
} OidEntry;

static OidEntry *g_oids = NULL;
static int g_noids = 0;
static int g_oids_cap = 0;

static OidEntry *alloc_oid(void)
{
    if (g_noids == g_oids_cap) {
        g_oids_cap = g_oids_cap ? g_oids_cap * 2 : 256;
        g_oids = (OidEntry *)xrealloc(g_oids, (size_t)g_oids_cap * sizeof(OidEntry));
    }
    return &g_oids[g_noids++];
}

static OidEntry *find_oid(const char *name)
{
    int i;
    for (i = 0; i < g_noids; i++) {
        if (strcmp(g_oids[i].name, name) == 0)
            return &g_oids[i];
    }
    return NULL;
}

static int well_known_root(const char *id, uint64_t *val)
{
    if (strcmp(id, "itu-t") == 0 || strcmp(id, "ccitt") == 0) { *val = 0; return 1; }
    if (strcmp(id, "iso") == 0) { *val = 1; return 1; }
    if (strcmp(id, "joint-iso-itu-t") == 0 || strcmp(id, "joint-iso-ccitt") == 0) { *val = 2; return 1; }
    return 0;
}

static void parse_oid_value(const char *val_str, uint64_t *arcs, int *narcs)
{
    const char *p = val_str;
    *narcs = 0;

    while (*p && *p != '{') p++;
    if (*p == '{') p++;

    while (*p && *p != '}') {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p || *p == '}') break;

        if (isdigit((unsigned char)*p)) {
            char *end = NULL;
            uint64_t v = strtoull(p, &end, 10);
            if (end == p) {
                fprintf(stderr, "ossl_dergen: malformed OID arc\n");
                exit(1);
            }
            p = end;
            if (*narcs < 64)
                arcs[(*narcs)++] = v;
        } else if (isalpha((unsigned char)*p)) {
            char ident[128];
            size_t n = 0;
            while (*p && (isalnum((unsigned char)*p) || *p == '-' || *p == '_')) {
                if (n + 1 < sizeof(ident))
                    ident[n++] = *p;
                p++;
            }
            ident[n] = '\0';
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p == '(') {
                char *end = NULL;
                uint64_t v;
                p++;
                v = strtoull(p, &end, 10);
                if (end == p) {
                    fprintf(stderr, "ossl_dergen: malformed parenthesized OID arc\n");
                    exit(1);
                }
                p = end;
                while (*p && *p != ')') p++;
                if (*p == ')') p++;
                if (*narcs < 64)
                    arcs[(*narcs)++] = v;
            } else {
                OidEntry *ref = find_oid(ident);
                uint64_t root_v;
                if (ref) {
                    int k;
                    ref->is_leaf = 0;
                    for (k = 0; k < ref->narcs && *narcs < 64; k++)
                        arcs[(*narcs)++] = ref->arcs[k];
                } else if (*narcs == 0 && well_known_root(ident, &root_v)) {
                    arcs[(*narcs)++] = root_v;
                } else {
                    fprintf(stderr, "ossl_dergen: unresolved OID identifier '%s'\n", ident);
                    exit(1);
                }
            }
        } else {
            p++;
        }
    }
}

static int parse_asn1_file(const char *path)
{
    char *raw = read_entire_file(path, NULL, 1);
    char *clean, *dst;
    const char *p;

    if (!raw)
        return 0;

    /* Strip ASN.1 -- comments to end of line */
    clean = (char *)xmalloc(strlen(raw) + 1);
    dst = clean;
    p = raw;
    while (*p) {
        if (p[0] == '-' && p[1] == '-') {
            while (*p && *p != '\r' && *p != '\n')
                p++;
        } else {
            *dst++ = *p++;
        }
    }
    *dst = '\0';
    free(raw);

    /* Scan for: <name> OBJECT IDENTIFIER ::= { ... } */
    p = clean;
    while (*p) {
        const char *start;
        char name[128];
        size_t n = 0;
        const char *q, *lbrace, *rbrace;

        while (*p && !islower((unsigned char)*p))
            p++;
        if (!*p)
            break;
        /* Must be at word boundary */
        if (p > clean && (isalnum((unsigned char)p[-1]) || p[-1] == '-' || p[-1] == '_')) {
            p++;
            continue;
        }
        start = p;
        while (*p && (isalnum((unsigned char)*p) || *p == '-' || *p == '_')) {
            if (n + 1 < sizeof(name))
                name[n++] = *p;
            p++;
        }
        name[n] = '\0';

        q = p;
        while (*q && isspace((unsigned char)*q)) q++;
        if (strncmp(q, "OBJECT", 6) != 0 || !isspace((unsigned char)q[6]))
            continue;
        q += 6;
        while (*q && isspace((unsigned char)*q)) q++;
        if (strncmp(q, "IDENTIFIER", 10) != 0)
            continue;
        q += 10;
        while (*q && isspace((unsigned char)*q)) q++;
        if (strncmp(q, "::=", 3) != 0)
            continue;
        q += 3;
        while (*q && isspace((unsigned char)*q)) q++;
        if (*q != '{')
            continue;
        lbrace = q;
        rbrace = strchr(lbrace, '}');
        if (!rbrace)
            break;

        {
            OidEntry *e = find_oid(name);
            size_t clen = (size_t)((rbrace + 1) - start);
            if (!e) {
                e = alloc_oid();
                memset(e, 0, sizeof(*e));
                snprintf(e->name, sizeof(e->name), "%s", name);
                e->is_leaf = 1;
            }
            if (clen >= sizeof(e->comment))
                clen = sizeof(e->comment) - 1;
            memcpy(e->comment, start, clen);
            e->comment[clen] = '\0';
            parse_oid_value(lbrace, e->arcs, &e->narcs);
        }
        p = rbrace + 1;
    }

    free(clean);
    return 1;
}

static int encode_oid_bytes(const OidEntry *e, unsigned char *out, int max_out)
{
    int pos = 0, i;
    if (e->narcs < 2 || e->arcs[0] > 2 || (e->arcs[0] < 2 && e->arcs[1] > 39))
        return -1;
    if (e->arcs[0] * 40 + e->arcs[1] > 255 || pos >= max_out)
        return -1;
    out[pos++] = (unsigned char)(e->arcs[0] * 40 + e->arcs[1]);
    for (i = 2; i < e->narcs; i++) {
        uint64_t v = e->arcs[i];
        unsigned char tmp[16];
        int k = 0;
        tmp[k++] = (unsigned char)(v & 0x7F);
        v >>= 7;
        while (v > 0) {
            tmp[k++] = (unsigned char)((v & 0x7F) | 0x80);
            v >>= 7;
        }
        while (k > 0) {
            if (pos >= max_out)
                return -1;
            out[pos++] = tmp[--k];
        }
    }
    return pos;
}

static void emit_comment(StrBuf *out, const char *comment)
{
    const char *p = comment;
    if (!comment[0])
        return;
    sb_append_str(out, "\n/*\n");
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        while (len > 0 && p[len - 1] == '\r')
            len--;
        sb_printf(out, " * %.*s\n", (int)len, p);
        if (!nl)
            break;
        p = nl + 1;
    }
    sb_append_str(out, " */\n");
}

static int emit_leaves(StrBuf *out, int is_header)
{
    int i, j;
    for (i = 0; i < g_noids; i++) {
        unsigned char bytes[128];
        int nbytes;
        char cname[128];
        size_t k;

        if (!g_oids[i].is_leaf)
            continue;
        nbytes = encode_oid_bytes(&g_oids[i], bytes, 127);
        if (nbytes <= 0 || nbytes > 127) {
            fprintf(stderr, "ossl_dergen: invalid or oversized OID '%s' (%d bytes)\n",
                    g_oids[i].name, nbytes);
            return 0;
        }
        for (k = 0; g_oids[i].name[k] && k + 1 < sizeof(cname); k++)
            cname[k] = (g_oids[i].name[k] == '-') ? '_' : g_oids[i].name[k];
        cname[k] = '\0';

        emit_comment(out, g_oids[i].comment);
        if (is_header) {
            sb_printf(out, "#define DER_OID_V_%s DER_P_OBJECT, %d", cname, nbytes);
            for (j = 0; j < nbytes; j++)
                sb_printf(out, ", 0x%02X", bytes[j]);
            sb_printf(out, "\n#define DER_OID_SZ_%s %d\n", cname, nbytes + 2);
            sb_printf(out, "extern const unsigned char ossl_der_oid_%s[DER_OID_SZ_%s];\n", cname, cname);
        } else {
            sb_printf(out,
                "const unsigned char ossl_der_oid_%s[DER_OID_SZ_%s] = {\n"
                "    DER_OID_V_%s\n"
                "};\n", cname, cname, cname);
        }
    }
    return 1;
}

typedef struct {
    const char *src_root;
    const char *in_path;
} DerCtx;

static int process_block(const char *block, size_t len, StrBuf *out, void *vctx)
{
    const DerCtx *ctx = (const DerCtx *)vctx;
    char *tmp = xstrndup(block, len);
    const char *p;
    int is_header = 0;

    if (strstr(tmp, "autowarntext") != NULL) {
        sb_printf(out, "WARNING: do not edit!\n * Generated by ossl_dergen from %s", ctx->in_path);
        free(tmp);
        return 1;
    }
    if (strstr(tmp, "process_leaves") == NULL) {
        free(tmp);
        return 1;
    }

    is_header = (strstr(tmp, "filter_to_H") != NULL);
    g_noids = 0;

    p = strstr(tmp, "process_leaves");
    while (p && *p) {
        const char *q = strchr(p, '\'');
        const char *q2;
        char rel[256], full[2048];
        size_t rlen;
        if (!q)
            break;
        q2 = strchr(q + 1, '\'');
        if (!q2)
            break;
        rlen = (size_t)(q2 - (q + 1));
        if (rlen > 5 && memcmp(q2 - 5, ".asn1", 5) == 0 && rlen < sizeof(rel)) {
            int n;
            memcpy(rel, q + 1, rlen);
            rel[rlen] = '\0';
            n = snprintf(full, sizeof(full), "%s/%s", ctx->src_root, rel);
            if (n < 0 || (size_t)n >= sizeof(full)) {
                fprintf(stderr, "ossl_dergen: path too long: %s/%s\n", ctx->src_root, rel);
                free(tmp);
                return 0;
            }
            if (!parse_asn1_file(full)) {
                free(tmp);
                return 0;
            }
        }
        p = q2 + 1;
    }

    if (!emit_leaves(out, is_header)) {
        free(tmp);
        return 0;
    }
    free(tmp);
    return 1;
}

int main(int argc, char **argv)
{
    DerCtx ctx;
    int rc;

    if (argc != 4) {
        fprintf(stderr, "Usage: %s <src_root> <input.in> <output>\n", argv[0]);
        return 1;
    }
    ctx.src_root = argv[1];
    ctx.in_path = argv[2];
    rc = expand_template_file(argv[2], argv[3], process_block, &ctx);
    free(g_oids);
    return rc == 0 ? 0 : 1;
}
