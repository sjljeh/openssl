/*
 * Pure-C replacement for util/perl/OpenSSL/paramnames.pm and fipsparams.pm.
 * Reads %params directly from util/perl/OpenSSL/paramnames.pm and expands:
 *   - include/openssl/core_names.h.in -> include/openssl/core_names.h
 *   - crypto/core_names.c.in          -> crypto/core_names.c
 *   - include/crypto/ec_params.h.in   -> include/crypto/ec_params.h
 *   - include/crypto/rsa_params.h.in  -> include/crypto/rsa_params.h
 *   - providers/fips/fipsparams.inc.in -> providers/fips/fipsparams.inc
 *   - All *.inc.in param decoder files -> *.inc
 *
 * Usage:
 *   ossl_paramgen <paramnames.pm> <input.in> <output>
 */

#include "ossl_tool_common.h"

#define sb_append   sb_append_str
#define sb_append_n sb_append_mem
#define sbf         sb_printf

typedef struct {
    char name[128];
    char raw_val[128];     /* may start with '*' */
    char resolved[128];    /* dereferenced string literal */
    char symbol[128];      /* parameter_name_symbol() */
    int position;
    int dup;
} ParamDef;

static ParamDef *g_params = NULL;
static int g_nparams = 0;
static int g_params_cap = 0;
static int g_total_chars = 0;

static int is_kw(const char *p, const char *kw, size_t len)
{
    return strncmp(p, kw, len) == 0 && !isalnum((unsigned char)p[len]) && p[len] != '_';
}

/* Matches parameter_name_symbol() in paramnames.pm */
static void make_param_symbol(const char *name, char *out, size_t sz)
{
    const char *split = NULL;
    const char *p;
    size_t pref_len, i;

    p = strstr(name, "_PARAM_");
    if (p) {
        /* Last occurrence (regex is greedy ^.+_PARAM_) */
        const char *q;
        while ((q = strstr(p + 1, "_PARAM_")) != NULL)
            p = q;
        split = p + 7;
    } else if (strncmp(name, "OSSL_KDF_PURPOSE_", 17) == 0) {
        split = name + 17;
    } else if (strncmp(name, "OSSL_CAPABILITY_TLS_GROUP_", 26) == 0) {
        split = name + 26;
    } else if (strncmp(name, "OSSL_CAPABILITY_TLS_SIGALG_", 27) == 0) {
        split = name + 27;
    } else if (strncmp(name, "OSSL_LIBSSL_RECORD_LAYER_", 25) == 0) {
        split = name + 25;
    } else {
        fprintf(stderr, "ossl_paramgen: unknown parameter namespace '%s'\n", name);
        exit(1);
    }

    pref_len = (size_t)(split - name);
    if (pref_len >= sz)
        pref_len = sz - 1;
    memcpy(out, name, pref_len);
    for (i = 0; split[i] && pref_len + i + 1 < sz; i++)
        out[pref_len + i] = (char)tolower((unsigned char)split[i]);
    out[pref_len + i] = '\0';
}

static ParamDef *find_param(const char *name)
{
    int i;
    for (i = 0; i < g_nparams; i++) {
        if (strcmp(g_params[i].name, name) == 0)
            return &g_params[i];
    }
    return NULL;
}

static int cmp_param_by_name(const void *a, const void *b)
{
    return strcmp(((const ParamDef *)a)->name, ((const ParamDef *)b)->name);
}

static int cmp_idx_by_len_desc(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    size_t la = strlen(g_params[ia].resolved);
    size_t lb = strlen(g_params[ib].resolved);
    if (la != lb)
        return (lb > la) ? 1 : -1;
    return strcmp(g_params[ia].name, g_params[ib].name);
}

static int cmp_idx_by_pos(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    if (g_params[ia].position != g_params[ib].position)
        return g_params[ia].position - g_params[ib].position;
    return strcmp(g_params[ia].name, g_params[ib].name);
}

static void load_paramnames(const char *pm_path)
{
    char *src = read_entire_file(pm_path, NULL, 1);
    const char *p, *end;
    int i;
    int *order;
    /* Suffix pool: maps resolved strings/suffixes to offsets */
    typedef struct { char *s; int pos; } SufRec;
    SufRec *sufs = NULL;
    size_t nsufs = 0, scap = 0;

    if (!src)
        exit(1);

    p = strstr(src, "my %params = (");
    if (!p) {
        fprintf(stderr, "ossl_paramgen: cannot find 'my %%params = (' in %s\n", pm_path);
        exit(1);
    }
    p += 14;
    end = strstr(p, "\n);");
    if (!end)
        end = src + strlen(src);

    while (p < end) {
        char key[128], val[128];
        char q1, q2;
        size_t n;

        while (p < end && isspace((unsigned char)*p)) p++;
        if (p >= end) break;
        if (*p == '#') {
            while (p < end && *p != '\n') p++;
            continue;
        }
        if (*p != '\'' && *p != '"') {
            p++;
            continue;
        }
        q1 = *p++;
        n = 0;
        while (p < end && *p != q1) {
            if (n + 1 < sizeof(key)) key[n++] = *p;
            p++;
        }
        key[n] = '\0';
        if (p < end) p++;

        while (p < end && isspace((unsigned char)*p)) p++;
        if (p + 1 >= end || p[0] != '=' || p[1] != '>')
            continue;
        p += 2;
        while (p < end && isspace((unsigned char)*p)) p++;
        if (p >= end || (*p != '\'' && *p != '"'))
            continue;
        q2 = *p++;
        n = 0;
        while (p < end && *p != q2) {
            if (n + 1 < sizeof(val)) val[n++] = *p;
            p++;
        }
        val[n] = '\0';
        if (p < end) p++;

        /* Overwrite if duplicate key (just like Perl hash!) */
        {
            ParamDef *ex = find_param(key);
            if (!ex) {
                if (g_nparams == g_params_cap) {
                    g_params_cap = g_params_cap ? g_params_cap * 2 : 1024;
                    g_params = (ParamDef *)xrealloc(g_params, (size_t)g_params_cap * sizeof(ParamDef));
                }
                ex = &g_params[g_nparams++];
                memset(ex, 0, sizeof(*ex));
                snprintf(ex->name, sizeof(ex->name), "%s", key);
                make_param_symbol(key, ex->symbol, sizeof(ex->symbol));
            }
            snprintf(ex->raw_val, sizeof(ex->raw_val), "%s", val);
        }
    }
    free(src);

    safe_qsort(g_params, (size_t)g_nparams, sizeof(ParamDef), cmp_param_by_name);

    /* Dereference '*' aliases with cycle detection */
    for (i = 0; i < g_nparams; i++) {
        const char *cur = g_params[i].raw_val;
        int hops = 0;
        while (cur[0] == '*') {
            ParamDef *ref;
            if (++hops > 32) {
                fprintf(stderr, "ossl_paramgen: cyclic param alias at '%s'\n", g_params[i].name);
                exit(1);
            }
            ref = find_param(cur + 1);
            if (!ref) {
                fprintf(stderr, "ossl_paramgen: unknown param alias '%s'\n", cur + 1);
                exit(1);
            }
            cur = ref->raw_val;
        }
        snprintf(g_params[i].resolved, sizeof(g_params[i].resolved), "%s", cur);
    }

    /* Compute suffix-shared offsets identically to calculate_name_offsets() */
    order = (int *)xmalloc((size_t)g_nparams * sizeof(int));
    for (i = 0; i < g_nparams; i++)
        order[i] = i;
    safe_qsort(order, (size_t)g_nparams, sizeof(int), cmp_idx_by_len_desc);

    g_total_chars = 0;
    for (i = 0; i < g_nparams; i++) {
        ParamDef *pd = &g_params[order[i]];
        size_t j, slen = strlen(pd->resolved);
        int found = -1;
        for (j = 0; j < nsufs; j++) {
            if (strcmp(sufs[j].s, pd->resolved) == 0) {
                found = sufs[j].pos;
                break;
            }
        }
        if (found >= 0) {
            pd->position = found;
            pd->dup = 1;
        } else {
            pd->position = g_total_chars;
            pd->dup = 0;
            for (j = 0; j <= slen; j++) {
                const char *suf = pd->resolved + j;
                size_t k;
                int exists = 0;
                for (k = 0; k < nsufs; k++) {
                    if (strcmp(sufs[k].s, suf) == 0) {
                        exists = 1;
                        break;
                    }
                }
                if (!exists) {
                    if (nsufs == scap) {
                        scap = scap ? scap * 2 : 4096;
                        sufs = (SufRec *)xrealloc(sufs, scap * sizeof(SufRec));
                    }
                    sufs[nsufs].s = xstrdup(suf);
                    sufs[nsufs].pos = g_total_chars + (int)j;
                    nsufs++;
                }
            }
            g_total_chars += (int)slen + 1;
        }
    }

    for (i = 0; (size_t)i < nsufs; i++)
        free(sufs[i].s);
    free(sufs);
    free(order);
}

/* ---------- String Builder helper ---------- */

static void sb_replace_all(StrBuf *sb, const char *from, const char *to)
{
    size_t flen = strlen(from);
    size_t tlen = strlen(to);
    StrBuf out;
    const char *p = sb->data;

    sb_init(&out);
    while (*p) {
        const char *hit = strstr(p, from);
        if (!hit) {
            sb_append(&out, p);
            break;
        }
        sb_append_n(&out, p, (size_t)(hit - p));
        sb_append_n(&out, to, tlen);
        p = hit + flen;
    }
    free(sb->data);
    *sb = out;
}

/* ---------- core_names.h / core_names.c emitters ---------- */

static void emit_public_macros(StrBuf *out)
{
    int i;
    for (i = 0; i < g_nparams; i++) {
        if (g_params[i].raw_val[0] == '*')
            sbf(out, "# define %s %s\n", g_params[i].name, g_params[i].raw_val + 1);
        else
            sbf(out, "# define %s \"%s\"\n", g_params[i].name, g_params[i].raw_val);
    }
    sb_append(out, "\n/* Parameter names in shared private storage. */\n");
    for (i = 0; i < g_nparams; i++)
        sbf(out, "OSSL_PARAM_NAME_EXTERN const char *const %s;\n", g_params[i].symbol);
}

static void emit_param_name_array(StrBuf *out)
{
    int *order = (int *)xmalloc((size_t)g_nparams * sizeof(int));
    int i;

    for (i = 0; i < g_nparams; i++)
        order[i] = i;
    safe_qsort(order, (size_t)g_nparams, sizeof(int), cmp_idx_by_pos);

    sbf(out, "static const char ossl_parameter_names_storage[%d] = {\n", g_total_chars);
    for (i = 0; i < g_nparams; i++) {
        const ParamDef *pd = &g_params[order[i]];
        if (!pd->dup) {
            const char *s;
            sbf(out, "    /* %4d */ ", pd->position);
            for (s = pd->resolved; *s; s++)
                sbf(out, "'%c', ", *s);
            sb_append(out, "'\\0',\n");
        }
    }
    sb_append(out, "};\n\n");
    for (i = 0; i < g_nparams; i++) {
        sbf(out, "const char *const %s = ossl_parameter_names_storage + %d;\n",
            g_params[i].symbol, g_params[i].position);
    }
    free(order);
}

static void emit_param_name_imports(StrBuf *out)
{
    int i;
    for (i = 0; i < g_nparams; i++) {
        sbf(out,
            "extern const char *const *const OSSL_PARAM_NAME_IMPORT(%s);\n"
            "const char *const *const OSSL_PARAM_NAME_IMPORT(%s) = &%s;\n",
            g_params[i].symbol, g_params[i].symbol, g_params[i].symbol);
    }
}

/* ---------- Trie-based Param Decoder Emitter ---------- */

typedef struct {
    char macro[128];
    char field[128];
    char type[64];
    char opt4[256];
    int has_opt4;
} DecoderParam;

typedef struct {
    char name[64];
    DecoderParam items[128];
    int count;
} NamedArray;

static NamedArray g_arrays[64];
static int g_narrays = 0;
static int g_headers_included = 0;
static int g_need_break = 0;
static int g_ssl_err_mode = 0;

static NamedArray *find_array(const char *name)
{
    int i;
    for (i = 0; i < g_narrays; i++) {
        if (strcmp(g_arrays[i].name, name) == 0)
            return &g_arrays[i];
    }
    return NULL;
}

typedef struct TrieNode {
    struct TrieNode *children[128];
    char *val_macro;    /* if a key terminates here */
    char *suffix;       /* collapsed unique suffix */
    char *suffix_macro;
} TrieNode;

static TrieNode *trie_new(void)
{
    return (TrieNode *)xcalloc(1, sizeof(TrieNode));
}

static void trie_free(TrieNode *t)
{
    int i;
    if (!t) return;
    for (i = 0; i < 128; i++)
        trie_free(t->children[i]);
    free(t->val_macro);
    free(t->suffix);
    free(t->suffix_macro);
    free(t);
}

static void trie_insert(TrieNode *root, const char *str, const char *macro)
{
    TrieNode *cur = root;
    const char *p;
    for (p = str; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c >= 128) continue;
        if (!cur->children[c])
            cur->children[c] = trie_new();
        cur = cur->children[c];
    }
    free(cur->val_macro);
    cur->val_macro = xstrdup(macro);
}

static int trie_collapse(TrieNode *t, char *out_suf, size_t suf_sz, char **out_macro)
{
    int nchild = 0, single_ch = -1, i;
    for (i = 0; i < 128; i++) {
        if (t->children[i]) {
            nchild++;
            single_ch = i;
        }
    }
    if (nchild == 0 && t->val_macro) {
        out_suf[0] = '\0';
        *out_macro = t->val_macro;
        return 1;
    }
    if (nchild == 1 && !t->val_macro) {
        char sub[256];
        char *m = NULL;
        if (trie_collapse(t->children[single_ch], sub, sizeof(sub), &m)) {
            size_t sub_len = strlen(sub);
            if (sub_len + 2 <= suf_sz) {
                out_suf[0] = (char)single_ch;
                memcpy(out_suf + 1, sub, sub_len + 1);
            } else {
                out_suf[0] = '\0';
            }
            t->suffix = xstrdup(out_suf);
            t->suffix_macro = xstrdup(m);
            *out_macro = m;
            return 1;
        }
        return 0;
    }
    for (i = 0; i < 128; i++) {
        if (t->children[i]) {
            char sub[256];
            char *m = NULL;
            trie_collapse(t->children[i], sub, sizeof(sub), &m);
        }
    }
    return 0;
}

typedef struct {
    char field[128];
    char ifdef[256];
    char concat_num[64];
    int dup_first;
} FieldMeta;

static FieldMeta *find_or_add_fmeta(FieldMeta *arr, int *n, int max_n, const char *field)
{
    int i;
    for (i = 0; i < *n; i++) {
        if (strcmp(arr[i].field, field) == 0)
            return &arr[i];
    }
    if (*n >= max_n) {
        fprintf(stderr, "ossl_paramgen: too many FieldMeta entries (>%d)\n", max_n);
        exit(1);
    }
    memset(&arr[*n], 0, sizeof(FieldMeta));
    snprintf(arr[*n].field, sizeof(arr[*n].field), "%s", field);
    return &arr[(*n)++];
}

static void sb_indent(StrBuf *sb, int depth)
{
    int i;
    for (i = 0; i < depth; i++)
        sb_append(sb, "    ");
}

static void emit_ifdef(StrBuf *sb, const char *cond)
{
    if (cond && cond[0])
        sbf(sb, "# if%s\n", cond);
}

static void emit_endifdef(StrBuf *sb, const char *cond)
{
    if (cond && cond[0]) {
        sb_append(sb, "# endif\n");
        g_need_break = 1;
    }
}

static void emit_trie_matched(StrBuf *sb, const char *macro, int with_count,
                              const FieldMeta *fm, int depth)
{
    char lmacro[128];
    size_t k;
    for (k = 0; macro[k] && k + 1 < sizeof(lmacro); k++)
        lmacro[k] = (char)tolower((unsigned char)macro[k]);
    lmacro[k] = '\0';

    sb_indent(sb, depth); sbf(sb, "/* %s */\n", macro);
    sbf(sb, "%s:\n", lmacro);

    if (strcmp(fm->field, "invalid param") == 0) {
        sb_indent(sb, depth); sb_append(sb, "ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,\n");
        sb_indent(sb, depth); sb_append(sb, "               \"param %s is unsupported\", s);\n");
        sb_indent(sb, depth); sb_append(sb, "return 0;\n");
    } else if (strcmp(fm->field, "fips indicator") == 0) {
        sb_indent(sb, depth); sb_append(sb, "if (!OSSL_PARAM_set_int((OSSL_PARAM *)p, 1))\n");
        sb_indent(sb, depth + 1); sb_append(sb, "return 0;\n");
    } else if (fm->concat_num[0]) {
        sb_indent(sb, depth); sbf(sb, "if (ossl_unlikely(r->num_%s >= %s)) {\n", fm->field, fm->concat_num);
        sb_indent(sb, depth + 1); sb_append(sb, "ERR_raise_data(ERR_LIB_PROV, PROV_R_TOO_MANY_RECORDS,\n");
        sb_indent(sb, depth + 1); sbf(sb, "               \"param %%s present >%%d times\", s, %s);\n", fm->concat_num);
        sb_indent(sb, depth + 1); sb_append(sb, "return 0;\n");
        sb_indent(sb, depth); sb_append(sb, "}\n");
        if (with_count) { sb_indent(sb, depth); sb_append(sb, "++*count;\n"); }
        sb_indent(sb, depth); sbf(sb, "r->%s[r->num_%s++] = (OSSL_PARAM *)p;\n", fm->field, fm->field);
    } else {
        sb_indent(sb, depth); sbf(sb, "if (ossl_unlikely(r->%s != NULL)) {\n", fm->field);
        if (fm->dup_first) {
            sb_indent(sb, depth + 1); sb_append(sb, "continue;\n");
        } else {
            sb_indent(sb, depth + 1); sb_append(sb, "ERR_raise_data(ERR_LIB_PROV, PROV_R_REPEATED_PARAMETER,\n");
            sb_indent(sb, depth + 1); sb_append(sb, "               \"param %s is repeated\", s);\n");
            sb_indent(sb, depth + 1); sb_append(sb, "return 0;\n");
        }
        sb_indent(sb, depth); sb_append(sb, "}\n");
        if (with_count) { sb_indent(sb, depth); sb_append(sb, "++*count;\n"); }
        sb_indent(sb, depth); sbf(sb, "r->%s = (OSSL_PARAM *)p;\n", fm->field);
    }
}

static const FieldMeta *lookup_macro_fmeta(const char *macro, const DecoderParam *dp, int ndp,
                                           const FieldMeta *fms, int nfm)
{
    int i;
    const char *field = NULL;
    for (i = 0; i < ndp; i++) {
        if (strcmp(dp[i].macro, macro) == 0) {
            field = dp[i].field;
            break;
        }
    }
    if (!field) return NULL;
    for (i = 0; i < nfm; i++) {
        if (strcmp(fms[i].field, field) == 0)
            return &fms[i];
    }
    return NULL;
}

static void emit_trie_node(StrBuf *sb, int with_count, int n, const TrieNode *t,
                           const DecoderParam *dp, int ndp, const FieldMeta *fms, int nfm)
{
    int depth = n + 3;
    int i;

    if (t->suffix && t->suffix[0]) {
        const FieldMeta *fm = lookup_macro_fmeta(t->suffix_macro, dp, ndp, fms, nfm);
        if (!fm) {
            fprintf(stderr, "ossl_paramgen: internal error: missing FieldMeta for '%s'\n", t->suffix_macro);
            exit(1);
        }
        emit_ifdef(sb, fm->ifdef);
        sb_indent(sb, depth); sbf(sb, "if (ossl_likely(strcmp(\"%s\", s + %d) == 0)) {\n", t->suffix, n);
        emit_trie_matched(sb, t->suffix_macro, with_count, fm, depth + 1);
        sb_indent(sb, depth); sb_append(sb, "}\n");
        if (n == 0 && fm->ifdef[0]) {
            sb_append(sb, "# else\n");
            sb_indent(sb, depth); sb_append(sb, ";\n");
        }
        emit_endifdef(sb, fm->ifdef);
        return;
    }

    sb_indent(sb, depth); sbf(sb, "switch(s[%d]) {\n", n);
    sb_indent(sb, depth); sb_append(sb, "default:\n");
    g_need_break = 1;

    for (i = 0; i < 128; i++) {
        if (t->children[i]) {
            g_need_break = 0;
            sb_indent(sb, depth + 1); sb_append(sb, "break;\n");
            sb_indent(sb, depth); sbf(sb, "case '%c':\n", (char)i);
            emit_trie_node(sb, with_count, n + 1, t->children[i], dp, ndp, fms, nfm);
        }
    }
    if (t->val_macro) {
        const FieldMeta *fm = lookup_macro_fmeta(t->val_macro, dp, ndp, fms, nfm);
        if (!fm) {
            fprintf(stderr, "ossl_paramgen: internal error: missing FieldMeta for '%s'\n", t->val_macro);
            exit(1);
        }
        g_need_break = 0;
        sb_indent(sb, depth + 1); sb_append(sb, "break;\n");
        sb_indent(sb, depth); sb_append(sb, "case '\\0':\n");
        emit_ifdef(sb, fm->ifdef);
        emit_trie_matched(sb, t->val_macro, with_count, fm, depth + 1);
        emit_endifdef(sb, fm->ifdef);
    }
    if (g_need_break) {
        sb_indent(sb, depth + 1); sb_append(sb, "break;\n");
    }
    sb_indent(sb, depth); sb_append(sb, "}\n");
}

static int cmp_dp_by_macro(const void *a, const void *b)
{
    return strcmp(((const DecoderParam *)a)->macro, ((const DecoderParam *)b)->macro);
}

static int cmp_str_ptr(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void generate_decoder(StrBuf *sb, int with_count, int flavor,
                             const char *base_name, const DecoderParam *items, int nitems)
{
    FieldMeta fms[256];
    int nfm = 0;
    DecoderParam uniq[256];
    int nuniq = 0;
    int i, j;
    StrBuf tmp;
    TrieNode *root;

    sb_init(&tmp);

    if (!g_headers_included) {
        g_headers_included = 1;
        sb_append(&tmp,
            "/* Machine generated by ossl_paramgen */\n"
            "#include <string.h>\n"
            "#include <openssl/core_names.h>\n"
            "#include <openssl/params.h>\n"
            "#include <openssl/e_os2.h>\n"
            "#include \"internal/common.h\"\n"
            "#include \"prov/proverr.h\"\n\n");
    }

    sbf(&tmp, "#ifndef %s_list\n", base_name);
    sbf(&tmp, "static ossl_unused const OSSL_PARAM %s_list[] = {\n", base_name);

    for (i = 0; i < nitems; i++) {
        const DecoderParam *it = &items[i];
        FieldMeta *fm = find_or_add_fmeta(fms, &nfm, 256, it->field);
        int hidden = 0;

        /* Track unique macro -> item map (last wins, matching Perl hash %prms) */
        {
            int found = 0;
            for (j = 0; j < nuniq; j++) {
                if (strcmp(uniq[j].macro, it->macro) == 0) {
                    uniq[j] = *it;
                    found = 1;
                    break;
                }
            }
            if (!found) {
                if (nuniq >= 256) {
                    fprintf(stderr, "ossl_paramgen: too many unique params (>256) in %s\n", base_name);
                    exit(1);
                }
                uniq[nuniq++] = *it;
            }
        }

        if (strcmp(it->field, "invalid param") == 0)
            continue;
        if (strcmp(it->field, "fips indicator") == 0)
            snprintf(fm->ifdef, sizeof(fm->ifdef), " defined(FIPS_MODULE)");

        if (it->has_opt4) {
            const char *o4 = it->opt4;
            if (strcmp(o4, "hidden") == 0) {
                hidden = 1;
            } else if (strcmp(o4, "fips") == 0) {
                snprintf(fm->ifdef, sizeof(fm->ifdef), " defined(FIPS_MODULE)");
            } else if (strcmp(o4, "!fips") == 0) {
                snprintf(fm->ifdef, sizeof(fm->ifdef), " !defined(FIPS_MODULE)");
            } else if (strncmp(o4, "#if", 3) == 0) {
                snprintf(fm->ifdef, sizeof(fm->ifdef), "%s", o4 + 3);
            } else if (strncmp(o4, "duplicate:", 10) == 0) {
                fm->dup_first = 1;
            } else if (!fm->concat_num[0]) {
                snprintf(fm->concat_num, sizeof(fm->concat_num), "%s", o4);
            }
        }
        if (hidden)
            continue;

        emit_ifdef(&tmp, fm->ifdef);
        sbf(&tmp, "    OSSL_PARAM_%s(%s, NULL", it->type, it->macro);
        if (strcmp(it->type, "octet_string") == 0 || strcmp(it->type, "octet_ptr") == 0 ||
            strcmp(it->type, "utf8_string") == 0 || strcmp(it->type, "utf8_ptr") == 0 ||
            strcmp(it->type, "BN") == 0)
            sb_append(&tmp, ", 0");
        sb_append(&tmp, "),\n");
        emit_endifdef(&tmp, fm->ifdef);
    }
    sb_append(&tmp, "    OSSL_PARAM_END\n};\n#endif\n\n");

    /* Param pointer struct */
    sbf(&tmp, "#ifndef %s_st\nstruct %s_st {\n", base_name, base_name);
    {
        char *fields[256];
        int nf = 0, have_field = 0;
        for (i = 0; i < nuniq; i++)
            fields[nf++] = uniq[i].field;
        safe_qsort(fields, (size_t)nf, sizeof(char *), cmp_str_ptr);
        for (i = 0; i < nf; i++) {
            const FieldMeta *fm;
            if (i > 0 && strcmp(fields[i], fields[i - 1]) == 0)
                continue;
            if (strcmp(fields[i], "invalid param") == 0 || strcmp(fields[i], "fips indicator") == 0)
                continue;
            fm = find_or_add_fmeta(fms, &nfm, 256, fields[i]);
            have_field = 1;
            emit_ifdef(&tmp, fm->ifdef);
            if (fm->concat_num[0]) {
                sbf(&tmp, "    OSSL_PARAM *%s[%s];\n", fm->field, fm->concat_num);
                sbf(&tmp, "    int num_%s;\n", fm->field);
            } else {
                sbf(&tmp, "    OSSL_PARAM *%s;\n", fm->field);
            }
            if (nuniq == 1 && fm->ifdef[0])
                sb_append(&tmp, "# else\n    int dummy; /* unused */\n");
            emit_endifdef(&tmp, fm->ifdef);
        }
        if (!have_field)
            sb_append(&tmp, "    int dummy; /* unused */\n");
    }
    sb_append(&tmp, "};\n#endif\n\n");

    /* Build trie */
    safe_qsort(uniq, (size_t)nuniq, sizeof(DecoderParam), cmp_dp_by_macro);
    root = trie_new();
    for (i = 0; i < nuniq; i++) {
        ParamDef *pd = find_param(uniq[i].macro);
        if (!pd) {
            fprintf(stderr, "ossl_paramgen: unknown parameter '%s'\n", uniq[i].macro);
            exit(1);
        }
        trie_insert(root, pd->resolved, uniq[i].macro);
    }
    {
        char dummy_suf[256];
        char *dummy_m = NULL;
        trie_collapse(root, dummy_suf, sizeof(dummy_suf), &dummy_m);
    }

    sbf(&tmp, "#ifndef %s_decoder\nstatic ossl_unused int %s_decoder\n    (const OSSL_PARAM *p, struct %s_st *r%s)\n{\n",
        base_name, base_name, base_name, with_count ? ", int *count" : "");
    sb_append(&tmp, "    const char *s;\n\n");
    if (with_count)
        sb_append(&tmp, "    *count = 0;\n");
    sb_append(&tmp, "    memset(r, 0, sizeof(*r));\n");
    sb_append(&tmp, "    if (p != NULL)\n");
    sb_append(&tmp, "        for (; (s = p->key) != NULL; p++) {\n");
    sb_append(&tmp, "            if (OSSL_PARAM_is_internal_name(s))\n");
    sb_append(&tmp, "                switch (\n");
    for (i = 0; i < nuniq; i++) {
        ParamDef *pd = find_param(uniq[i].macro);
        const FieldMeta *fm = find_or_add_fmeta(fms, &nfm, 256, uniq[i].field);
        emit_ifdef(&tmp, fm->ifdef);
        sbf(&tmp, "                    s == %s ? %d :\n", pd->symbol, pd->position);
        emit_endifdef(&tmp, fm->ifdef);
    }
    sb_append(&tmp, "                    -1) {\n                default:\n                    break;\n");
    for (i = 0; i < nuniq; i++) {
        ParamDef *pd = find_param(uniq[i].macro);
        const FieldMeta *fm = find_or_add_fmeta(fms, &nfm, 256, uniq[i].field);
        char lmacro[128];
        size_t k;
        for (k = 0; uniq[i].macro[k] && k + 1 < sizeof(lmacro); k++)
            lmacro[k] = (char)tolower((unsigned char)uniq[i].macro[k]);
        lmacro[k] = '\0';
        emit_ifdef(&tmp, fm->ifdef);
        sbf(&tmp, "                case %d:\n                    goto %s;\n", pd->position, lmacro);
        emit_endifdef(&tmp, fm->ifdef);
    }
    sb_append(&tmp, "                }\n");

    emit_trie_node(&tmp, with_count, 0, root, uniq, nuniq, fms, nfm);
    sb_append(&tmp, "        }\n    return 1;\n}\n#endif\n");

    trie_free(root);

    /* Flavor 1 = evp, Flavor 2 = ssl */
    if (flavor == 1) {
        sb_replace_all(&tmp, "#include \"prov/proverr.h\"", "#include <openssl/err.h>");
        sb_replace_all(&tmp, "ERR_LIB_PROV", "ERR_LIB_EVP");
        sb_replace_all(&tmp, "PROV_R_REPEATED_PARAMETER", "ERR_R_PASSED_INVALID_ARGUMENT");
    } else if (flavor == 2) {
        if (g_ssl_err_mode) {
            sb_replace_all(&tmp, "#include \"prov/proverr.h\"", "#include <openssl/err.h>");
            sb_replace_all(&tmp, "ERR_LIB_PROV", "ERR_LIB_SSL");
            sb_replace_all(&tmp, "PROV_R_REPEATED_PARAMETER", "ERR_R_PASSED_INVALID_ARGUMENT");
        } else {
            sb_replace_all(&tmp, "#include \"prov/proverr.h\"", "");
        }
    }

    sb_append(sb, tmp.data);
    free(tmp.data);
}

/* ---------- fipsparams.inc emitter ---------- */

typedef struct {
    char field[64];
    char name[64];
    char type[64];
    char defval[64];
    char use[32];
} FipsParam;

static void emit_fips_params(StrBuf *out, const FipsParam *fps, int n)
{
    int i, first;
    sb_append(out, "/* Machine generated by ossl_paramgen */\n\n");
    sb_append(out, "#ifdef FIPSPARAMS_AS_HEADER\nenum fips_config_id {\n");
    first = 1;
    for (i = 0; i < n; i++) {
        if (strcmp(fps[i].use, "indicator") == 0) {
            sbf(out, "    FIPS_CONFIG_%s%s,\n", fps[i].name, first ? " = 1" : "");
            first = 0;
        }
    }
    sb_append(out, "};\n#else /* FIPSPARAMS_AS_HEADER */\n\ntypedef struct fips_params_st {\n");
    for (i = 0; i < n; i++) {
        size_t tlen = strlen(fps[i].type);
        const char *sep = (tlen > 0 && fps[i].type[tlen - 1] == '*') ? "" : " ";
        sbf(out, "    %s%s%s;\n", fps[i].type, sep, fps[i].field);
    }
    sb_append(out, "} FIPS_PARAMS;\n\nstatic void init_fips_params(FIPS_PARAMS *fp)\n{\n");
    for (i = 0; i < n; i++)
        sbf(out, "    fp->%s = %s;\n", fps[i].field, fps[i].defval);
    sb_append(out,
        "}\n\n"
        "static int fips_get_params_from_core(\n"
        "    const OSSL_CORE_HANDLE *handle, FIPS_PARAMS *fp)\n{\n");
    for (i = 0; i < n; i++)
        sbf(out, "    const char *%s = NULL;\n", fps[i].field);
    sb_append(out, "    OSSL_PARAM core_params[] = {\n");
    for (i = 0; i < n; i++) {
        if (strcmp(fps[i].use, "indicator") == 0)
            sbf(out, "        OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_%s,\n            (char **)&%s, 0),\n",
                fps[i].name, fps[i].field);
        else
            sbf(out, "        OSSL_PARAM_construct_utf8_ptr(%s,\n            (char **)&%s, 0),\n",
                fps[i].name, fps[i].field);
    }
    sb_append(out,
        "        OSSL_PARAM_construct_end()\n    };\n    OSSL_PARAM *p = core_params;\n\n"
        "    if (!c_get_params(handle, core_params)) {\n        return 0;\n    }\n\n"
        "    for (;p->key != NULL; p++) {\n        if (OSSL_PARAM_modified(p)) {\n");
    for (i = 0; i < n; i++) {
        char pname[96];
        if (strcmp(fps[i].use, "indicator") == 0)
            snprintf(pname, sizeof(pname), "OSSL_PROV_PARAM_%s", fps[i].name);
        else
            snprintf(pname, sizeof(pname), "%s", fps[i].name);
        sbf(out, "            if (strcmp(%s, p->key) == 0) {\n", pname);
        if (strcmp(fps[i].type, "const char *") == 0) {
            sbf(out, "                fp->%s = %s;\n", fps[i].field, fps[i].field);
        } else if (strcmp(fps[i].type, "unsigned char") == 0) {
            sbf(out,
                "                if (%s != NULL\n                    && strcmp(%s, \"1\") == 0)\n"
                "                    fp->%s = 1;\n"
                "                else if (%s != NULL\n                    && strcmp(%s, \"0\") == 0)\n"
                "                    fp->%s = 0;\n"
                "                else\n                    return 0;\n",
                fps[i].field, fps[i].field, fps[i].field,
                fps[i].field, fps[i].field, fps[i].field);
        }
        sb_append(out, "            }\n");
    }
    sb_append(out, "        }\n    }\n    return 1;\n}\n\n#define OSSL_FIPS_PARAMS_DEFN_TYPES \\\n");
    first = 1;
    for (i = 0; i < n; i++) {
        if (strcmp(fps[i].use, "indicator") == 0) {
            if (!first) sb_append(out, ", \\\n");
            sbf(out, "    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_%s, OSSL_PARAM_INTEGER, NULL, 0)", fps[i].name);
            first = 0;
        }
    }
    sb_append(out,
        "\n\nstatic int return_fips_params(OSSL_PARAM *params, FIPS_PARAMS *fp)\n{\n"
        "    OSSL_PARAM *p = params;\n\n    for (;p->key != NULL; p++) {\n");
    for (i = 0; i < n; i++) {
        if (strcmp(fps[i].use, "indicator") == 0) {
            sbf(out,
                "        if (strcmp(OSSL_PROV_PARAM_%s, p->key) == 0)\n"
                "            if (!OSSL_PARAM_set_int(p, fp->%s))\n"
                "               return 0;\n",
                fps[i].name, fps[i].field);
        }
    }
    sb_append(out,
        "    }\n    return 1;\n}\n\n"
        "struct fips_global_st;\n"
        "static FIPS_PARAMS *get_fips_params(struct fips_global_st *fgbl);\n"
        "int ossl_fips_config(OSSL_LIB_CTX *libctx, enum fips_config_id id)\n{\n"
        "    struct fips_global_st *fgbl = ossl_lib_ctx_get_data(libctx, OSSL_LIB_CTX_FIPS_PROV_INDEX);\n"
        "    FIPS_PARAMS *params = get_fips_params(fgbl);\n"
        "    switch (id) {\n");
    for (i = 0; i < n; i++) {
        if (strcmp(fps[i].use, "indicator") == 0) {
            sbf(out, "    case FIPS_CONFIG_%s:\n        return params->%s;\n",
                fps[i].name, fps[i].field);
        }
    }
    sb_append(out, "    default:\n        return -1;\n    }\n}\n\n#endif /* FIPSPARAMS_AS_HEADER */\n");
}

/* ---------- Template Block Parser ---------- */

static void skip_ws_and_comments(const char **pp)
{
    const char *p = *pp;
    for (;;) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '#') {
            while (*p && *p != '\n') p++;
        } else {
            break;
        }
    }
    *pp = p;
}

static int parse_string_lit(const char **pp, char *dst, size_t sz)
{
    const char *p = *pp;
    char q;
    size_t n = 0;
    skip_ws_and_comments(&p);
    if (*p != '\'' && *p != '"')
        return 0;
    q = *p++;
    while (*p && *p != q) {
        if (*p == '\\' && p[1])
            p++;
        if (n + 1 < sz)
            dst[n++] = *p;
        p++;
    }
    if (*p != q)
        return 0;
    p++;
    dst[n] = '\0';
    *pp = p;
    return 1;
}

static int parse_atom_or_string(const char **pp, char *dst, size_t sz)
{
    const char *p = *pp;
    size_t n = 0;
    skip_ws_and_comments(&p);
    if (*p == '\'' || *p == '"')
        return parse_string_lit(pp, dst, sz);
    while (*p && (isalnum((unsigned char)*p) || *p == '_')) {
        if (n + 1 < sz)
            dst[n++] = *p;
        p++;
    }
    if (n == 0)
        return 0;
    dst[n] = '\0';
    *pp = p;
    return 1;
}

static int parse_param_tuple(const char **pp, DecoderParam *out)
{
    const char *p = *pp;
    memset(out, 0, sizeof(*out));
    skip_ws_and_comments(&p);
    if (*p != '[')
        return 0;
    p++;
    if (!parse_string_lit(&p, out->macro, sizeof(out->macro))) return 0;
    skip_ws_and_comments(&p); if (*p == ',') p++;
    if (!parse_string_lit(&p, out->field, sizeof(out->field))) return 0;
    skip_ws_and_comments(&p);
    if (*p == ',') {
        p++;
        skip_ws_and_comments(&p);
        if (*p != ']') {
            if (!parse_string_lit(&p, out->type, sizeof(out->type))) return 0;
            skip_ws_and_comments(&p);
            if (*p == ',') {
                p++;
                skip_ws_and_comments(&p);
                if (*p != ']') {
                    if (!parse_atom_or_string(&p, out->opt4, sizeof(out->opt4)))
                        return 0;
                    out->has_opt4 = 1;
                }
            }
        }
    }
    skip_ws_and_comments(&p);
    if (*p == ',') { p++; skip_ws_and_comments(&p); }
    if (*p != ']')
        return 0;
    p++;
    *pp = p;
    return 1;
}

/* Parses a list of [ ... ] tuples and @ARRAY_NAME splices up to matching ')' */
static int parse_param_list(const char **pp, DecoderParam *items, int *nitems, int max_items)
{
    const char *p = *pp;
    for (;;) {
        skip_ws_and_comments(&p);
        if (*p == '\0' || *p == ')')
            break;
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '(') {
            p++;
            if (!parse_param_list(&p, items, nitems, max_items))
                return 0;
            skip_ws_and_comments(&p);
            if (*p == ')') p++;
            continue;
        }
        if (*p == '[') {
            DecoderParam dp;
            if (!parse_param_tuple(&p, &dp))
                return 0;
            if (*nitems >= max_items) {
                fprintf(stderr, "ossl_paramgen: param list exceeds max %d\n", max_items);
                return 0;
            }
            items[(*nitems)++] = dp;
            continue;
        }
        if (*p == '@') {
            char aname[64];
            size_t n = 0;
            NamedArray *na;
            int k;
            p++;
            while (*p && (isalnum((unsigned char)*p) || *p == '_')) {
                if (n + 1 < sizeof(aname)) aname[n++] = *p;
                p++;
            }
            aname[n] = '\0';
            na = find_array(aname);
            if (!na) {
                fprintf(stderr, "ossl_paramgen: unknown array @%s\n", aname);
                return 0;
            }
            for (k = 0; k < na->count; k++) {
                if (*nitems >= max_items) {
                    fprintf(stderr, "ossl_paramgen: expanded @%s exceeds max %d\n", aname, max_items);
                    return 0;
                }
                items[(*nitems)++] = na->items[k];
            }
            continue;
        }
        fprintf(stderr, "ossl_paramgen: unexpected token in param list: %.40s\n", p);
        return 0;
    }
    *pp = p;
    return 1;
}

static int process_block(const char *block, size_t len, StrBuf *out, void *ctx)
{
    const char *in_path = (const char *)ctx;
    char *tmp = xstrndup(block, len);
    const char *p;

    if (strstr(tmp, "autowarntext") != NULL) {
        sbf(out, "WARNING: do not edit!\n * Generated by ossl_paramgen from %s", in_path);
        free(tmp);
        return 1;
    }

    /* Special case: ec_params.h.in 15-combination imexport loop */
    if (strstr(tmp, "ec_imexport_types_") != NULL) {
        NamedArray *priv = find_array("EC_PRIVATE_KEY_TYPES");
        NamedArray *pub = find_array("EC_PUBLIC_KEY_TYPES");
        NamedArray *dom = find_array("EC_DOMAIN_TYPES");
        NamedArray *oth = find_array("EC_OTHER_TYPES");
        int sel;
        for (sel = 1; sel <= 15; sel++) {
            DecoderParam items[256];
            int nitems = 0, k;
            char name[64];
            if ((sel & 1) && priv) for (k = 0; k < priv->count && nitems < 256; k++) items[nitems++] = priv->items[k];
            if ((sel & 2) && pub)  for (k = 0; k < pub->count && nitems < 256; k++)  items[nitems++] = pub->items[k];
            if ((sel & 4) && dom)  for (k = 0; k < dom->count && nitems < 256; k++)  items[nitems++] = dom->items[k];
            if ((sel & 8) && oth)  for (k = 0; k < oth->count && nitems < 256; k++)  items[nitems++] = oth->items[k];
            snprintf(name, sizeof(name), "ec_imexport_types_%d", sel);
            sbf(out, "#define %s_st ec_params_st\n", name);
            g_need_break = 0;
            generate_decoder(out, 0, 0, name, items, nitems);
            sb_append(out, "\n");
        }
        free(tmp);
        return 1;
    }

    p = tmp;
    while (*p) {
        skip_ws_and_comments(&p);
        if (!*p) break;

        if (strncmp(p, "use ", 4) == 0 || strncmp(p, "return ", 7) == 0) {
            const char *semi = strchr(p, ';');
            p = semi ? semi + 1 : p + strlen(p);
            continue;
        }
        if (strncmp(p, "sub ", 4) == 0) {
            /* Skip inline helper sub definition (produce_evp_param_decoder / produce_ssl_param_decoder) */
            const char *brace = strchr(p, '{');
            const char *sub_start = p;
            int depth = 1;
            if (!brace) break;
            p = brace + 1;
            while (*p && depth > 0) {
                if (*p == '{') depth++;
                else if (*p == '}') depth--;
                p++;
            }
            if (strstr(sub_start, "ERR_LIB_SSL") != NULL && strstr(sub_start, "ERR_LIB_SSL") < p)
                g_ssl_err_mode = 1;
            continue;
        }
        if (strncmp(p, "our @", 5) == 0) {
            NamedArray *na;
            size_t n = 0;
            if (g_narrays >= 64) {
                fprintf(stderr, "ossl_paramgen: too many named arrays (>64) in %s\n", in_path);
                free(tmp);
                return 0;
            }
            na = &g_arrays[g_narrays++];
            p += 5;
            memset(na, 0, sizeof(*na));
            while (*p && (isalnum((unsigned char)*p) || *p == '_')) {
                if (n + 1 < sizeof(na->name)) na->name[n++] = *p;
                p++;
            }
            na->name[n] = '\0';
            while (*p && *p != '(') p++;
            if (*p == '(') p++;
            if (!parse_param_list(&p, na->items, &na->count, 128)) {
                free(tmp);
                return 0;
            }
            if (*p == ')') p++;
            if (*p == ';') p++;
            continue;
        }
        if (is_kw(p, "generate_public_macros", 22)) {
            emit_public_macros(out);
            p = strchr(p, ';');
            p = p ? p + 1 : tmp + len;
            continue;
        }
        if (is_kw(p, "generate_param_name_array", 25)) {
            emit_param_name_array(out);
            p = strchr(p, ';');
            p = p ? p + 1 : tmp + len;
            continue;
        }
        if (is_kw(p, "generate_param_name_imports", 27)) {
            emit_param_name_imports(out);
            p = strchr(p, ';');
            p = p ? p + 1 : tmp + len;
            continue;
        }
        if (is_kw(p, "produce_fips_params", 19)) {
            FipsParam fps[128];
            int nfps = 0;
            p += 19;
            skip_ws_and_comments(&p);
            if (*p == '(') p++;
            for (;;) {
                skip_ws_and_comments(&p);
                if (!*p || *p == ')') break;
                if (*p == ',') { p++; continue; }
                if (*p == '[') {
                    FipsParam *fp;
                    if (nfps >= 128) {
                        fprintf(stderr, "ossl_paramgen: too many FIPS params (>128) in %s\n", in_path);
                        free(tmp);
                        return 0;
                    }
                    fp = &fps[nfps++];
                    memset(fp, 0, sizeof(*fp));
                    p++;
                    if (!parse_string_lit(&p, fp->field, sizeof(fp->field))) { free(tmp); return 0; }
                    skip_ws_and_comments(&p); if (*p == ',') p++;
                    if (!parse_string_lit(&p, fp->name, sizeof(fp->name))) { free(tmp); return 0; }
                    skip_ws_and_comments(&p); if (*p == ',') p++;
                    if (!parse_string_lit(&p, fp->type, sizeof(fp->type))) { free(tmp); return 0; }
                    skip_ws_and_comments(&p); if (*p == ',') p++;
                    if (!parse_string_lit(&p, fp->defval, sizeof(fp->defval))) { free(tmp); return 0; }
                    skip_ws_and_comments(&p); if (*p == ',') p++;
                    if (!parse_string_lit(&p, fp->use, sizeof(fp->use))) { free(tmp); return 0; }
                    skip_ws_and_comments(&p); if (*p == ',') p++;
                    if (*p == ']') p++;
                } else {
                    p++;
                }
            }
            if (*p == ')') p++;
            if (*p == ';') p++;
            emit_fips_params(out, fps, nfps);
            continue;
        }

        /* produce_[evp_|ssl_]param_decoder[_with_count](...) */
        {
            int with_count = 0, flavor = 0;
            size_t kwlen = 0;
            if (is_kw(p, "produce_param_decoder_with_count", 32)) {
                with_count = 1; kwlen = 32;
            } else if (is_kw(p, "produce_param_decoder", 21)) {
                kwlen = 21;
            } else if (is_kw(p, "produce_evp_param_decoder", 25)) {
                flavor = 1; kwlen = 25;
            } else if (is_kw(p, "produce_ssl_param_decoder", 25)) {
                flavor = 2; kwlen = 25;
            }
            if (kwlen > 0) {
                char base_name[128];
                DecoderParam items[256];
                int nitems = 0;

                p += kwlen;
                skip_ws_and_comments(&p);
                if (*p != '(') { free(tmp); return 0; }
                p++;
                if (!parse_string_lit(&p, base_name, sizeof(base_name))) {
                    fprintf(stderr, "ossl_paramgen: bad decoder name in %s\n", in_path);
                    free(tmp);
                    return 0;
                }
                if (!parse_param_list(&p, items, &nitems, 256)) {
                    free(tmp);
                    return 0;
                }
                if (*p == ')') p++;
                if (*p == ';') p++;

                g_need_break = 0;
                generate_decoder(out, with_count, flavor, base_name, items, nitems);
                continue;
            }
        }

        if (*p == ';') { p++; continue; }
        fprintf(stderr, "ossl_paramgen: unrecognized block content in %s: %.60s\n", in_path, p);
        free(tmp);
        return 0;
    }

    free(tmp);
    return 1;
}

int main(int argc, char **argv)
{
    int rc;

    if (argc != 4) {
        fprintf(stderr, "Usage: %s <paramnames.pm> <input.in> <output>\n", argv[0]);
        return 1;
    }

    load_paramnames(argv[1]);
    rc = expand_template_file(argv[2], argv[3], process_block, argv[2]);
    free(g_params);
    return rc == 0 ? 0 : 1;
}
