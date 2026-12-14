/*
 * Pure-C replacement for crypto/objects/{objects.pl,obj_dat.pl,objxref.pl}.
 *
 * Modes:
 *   ossl_objgen mac  <objects.txt> <obj_mac.num> <obj_compat.h> <out_obj_mac.h>
 *   ossl_objgen dat  <obj_mac.h> <out_obj_dat.h>
 *   ossl_objgen xref <obj_mac.num> <obj_xref.txt> <out_obj_xref.h>
 */

#include "ossl_tool_common.h"
#include <stdint.h>

static void replace_chars(char *s, char from, char to)
{
    for (; *s; s++) {
        if (*s == from)
            *s = to;
    }
}

/* ---------- Simple hash table (string -> int index) ---------- */

typedef struct {
    char *key;
    int val;
} StrIntEntry;

typedef struct {
    StrIntEntry *buckets;
    size_t cap;
    size_t count;
} StrIntMap;

static uint64_t hash_str(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    return h;
}

static void sim_init(StrIntMap *m, size_t cap)
{
    m->cap = cap;
    m->count = 0;
    m->buckets = (StrIntEntry *)xcalloc(cap, sizeof(StrIntEntry));
}

static void sim_grow(StrIntMap *m)
{
    StrIntEntry *old = m->buckets;
    size_t old_cap = m->cap, i;
    m->cap *= 2;
    m->count = 0;
    m->buckets = (StrIntEntry *)xcalloc(m->cap, sizeof(StrIntEntry));
    for (i = 0; i < old_cap; i++) {
        if (old[i].key) {
            size_t idx = (size_t)(hash_str(old[i].key) & (m->cap - 1));
            while (m->buckets[idx].key)
                idx = (idx + 1) & (m->cap - 1);
            m->buckets[idx] = old[i];
            m->count++;
        }
    }
    free(old);
}

static int sim_get(const StrIntMap *m, const char *key, int *out_val)
{
    size_t idx = (size_t)(hash_str(key) & (m->cap - 1));
    while (m->buckets[idx].key) {
        if (strcmp(m->buckets[idx].key, key) == 0) {
            if (out_val)
                *out_val = m->buckets[idx].val;
            return 1;
        }
        idx = (idx + 1) & (m->cap - 1);
    }
    return 0;
}

static void sim_put(StrIntMap *m, const char *key, int val)
{
    size_t idx;
    if ((m->count + 1) * 2 >= m->cap)
        sim_grow(m);
    idx = (size_t)(hash_str(key) & (m->cap - 1));
    while (m->buckets[idx].key) {
        if (strcmp(m->buckets[idx].key, key) == 0) {
            m->buckets[idx].val = val;
            return;
        }
        idx = (idx + 1) & (m->cap - 1);
    }
    m->buckets[idx].key = xstrdup(key);
    m->buckets[idx].val = val;
    m->count++;
}

static void sim_free(StrIntMap *m)
{
    size_t i;
    for (i = 0; i < m->cap; i++)
        free(m->buckets[i].key);
    free(m->buckets);
}

/* ======================== MODE 1: mac (objects.pl) ======================== */

typedef struct {
    char *cname;
    char *sn;
    char *ln;
    char *obj;
    int nid;
} ObjRec;

static int is_valid_ident_ln(const char *s)
{
    if (!(*s == '_' || isalpha((unsigned char)*s)))
        return 0;
    for (s++; *s; s++) {
        if (!(isalnum((unsigned char)*s) || *s == '_' || *s == '.' || *s == '-'))
            return 0;
    }
    return 1;
}

static char *process_oid_expr(const char *expr, const StrIntMap *obj_map)
{
    char buf[2048];
    char out[4096];
    char *toks[128];
    int ntoks = 0, i = 0;
    char *p;

    snprintf(buf, sizeof(buf), "%s", expr);
    p = buf;
    while (*p && ntoks < 128) {
        while (*p && isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        toks[ntoks++] = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        if (*p)
            *p++ = '\0';
    }
    if (ntoks == 0)
        return xstrdup("");

    out[0] = '\0';
    /* Check if first token is non-numeric identifier */
    {
        int all_digits = 1;
        const char *q;
        for (q = toks[0]; *q; q++) {
            if (!isdigit((unsigned char)*q)) {
                all_digits = 0;
                break;
            }
        }
        if (!all_digits) {
            char ref[256];
            snprintf(ref, sizeof(ref), "%s", toks[0]);
            replace_chars(ref, '-', '_');
            if (!sim_get(obj_map, ref, NULL)) {
                fprintf(stderr, "ossl_objgen: undefined OID identifier '%s'\n", ref);
                exit(1);
            }
            snprintf(out, sizeof(out), "OBJ_%s", ref);
            i = 1;
        }
    }
    for (; i < ntoks; i++) {
        if (out[0] != '\0')
            strcat(out, ",");
        strcat(out, toks[i]);
        strcat(out, "L");
    }
    return xstrdup(out);
}

static void fprint_expanded(FILE *out, const char *s)
{
    int col = 0;
    for (; *s; s++) {
        if (*s == '\t') {
            int sp = 8 - (col % 8);
            int k;
            for (k = 0; k < sp; k++) {
                fputc(' ', out);
                col++;
            }
        } else {
            fputc(*s, out);
            col = (*s == '\n') ? 0 : col + 1;
        }
    }
}

static int run_mac(const char *objects_txt, const char *obj_mac_num,
                   const char *obj_compat_h, const char *out_path)
{
    StrIntMap nid_map, obj_defined;
    ObjRec *recs = NULL;
    size_t nrecs = 0, cap = 0, i;
    int max_nid = 0;
    FILE *f, *out;
    char line[4096];
    char module[256] = "";
    char cname_override[256] = "";

    sim_init(&nid_map, 4096);
    sim_init(&obj_defined, 4096);

    f = fopen(obj_mac_num, "rb");
    if (!f) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", obj_mac_num);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        char *hash, *s, *name, *num_s;
        int num;
        strip_eol(line);
        hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        s = trim_inplace(line);
        if (!*s)
            continue;
        name = s;
        while (*s && !isspace((unsigned char)*s))
            s++;
        if (!*s)
            continue;
        *s++ = '\0';
        num_s = trim_inplace(s);
        num = atoi(num_s);
        sim_put(&nid_map, name, num);
        if (num > max_nid)
            max_nid = num;
    }
    fclose(f);

    f = fopen(objects_txt, "rb");
    if (!f) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", objects_txt);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        char *hash, *excl, *s;
        strip_eol(line);

        if (strncmp(line, "!module", 7) == 0 && isspace((unsigned char)line[7])) {
            char *m = trim_inplace(line + 7);
            snprintf(module, sizeof(module), "%s_", m);
            replace_chars(module, '.', '_');
            replace_chars(module, '-', '_');
            continue;
        }
        if (strcmp(line, "!global") == 0) {
            module[0] = '\0';
            continue;
        }
        if (strncmp(line, "!Cname", 6) == 0 && isspace((unsigned char)line[6])) {
            snprintf(cname_override, sizeof(cname_override), "%s", trim_inplace(line + 6));
            continue;
        }
        if (strncmp(line, "!Alias", 6) == 0 && isspace((unsigned char)line[6])) {
            char *p = trim_inplace(line + 6);
            char *aname = p;
            char *aoid;
            char full_cname[512];
            char *oid_expr;
            while (*p && !isspace((unsigned char)*p))
                p++;
            if (*p)
                *p++ = '\0';
            aoid = trim_inplace(p);
            snprintf(full_cname, sizeof(full_cname), "%s%s", module, aname);
            replace_chars(full_cname, '-', '_');
            oid_expr = process_oid_expr(aoid, &obj_defined);
            if (nrecs == cap) {
                cap = cap ? cap * 2 : 2048;
                recs = (ObjRec *)xrealloc(recs, cap * sizeof(ObjRec));
            }
            recs[nrecs].cname = xstrdup(full_cname);
            recs[nrecs].sn = xstrdup("");
            recs[nrecs].ln = xstrdup("");
            recs[nrecs].obj = oid_expr;
            if (!sim_get(&nid_map, full_cname, &recs[nrecs].nid))
                recs[nrecs].nid = -1;
            sim_put(&obj_defined, full_cname, 1);
            nrecs++;
            cname_override[0] = '\0';
            continue;
        }

        excl = strchr(line, '!');
        if (excl)
            *excl = '\0';
        hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        s = trim_inplace(line);
        if (!*s)
            continue;

        {
            char *c1 = strchr(s, ':');
            char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            const char *myoid, *mysn, *myln;
            char cname[512], full_cname[512];
            char *oid_expr;
            int nid_val;

            if (c1) *c1 = '\0';
            if (c2) *c2 = '\0';
            myoid = trim_inplace(s);
            mysn = c1 ? trim_inplace(c1 + 1) : "";
            myln = c2 ? trim_inplace(c2 + 1) : "";

            oid_expr = (*myoid) ? process_oid_expr(myoid, &obj_defined) : xstrdup("");

            if (cname_override[0] != '\0') {
                snprintf(cname, sizeof(cname), "%s", cname_override);
            } else if (*myln && is_valid_ident_ln(myln)) {
                snprintf(cname, sizeof(cname), "%s", myln);
            } else if (*mysn) {
                snprintf(cname, sizeof(cname), "%s", mysn);
            } else {
                snprintf(cname, sizeof(cname), "%s", myln);
                replace_chars(cname, ' ', '_');
            }
            replace_chars(cname, '.', '_');
            replace_chars(cname, '-', '_');
            snprintf(full_cname, sizeof(full_cname), "%s%s", module, cname);

            if (!sim_get(&nid_map, full_cname, &nid_val)) {
                nid_val = ++max_nid;
                sim_put(&nid_map, full_cname, nid_val);
            }
            if (nrecs == cap) {
                cap = cap ? cap * 2 : 2048;
                recs = (ObjRec *)xrealloc(recs, cap * sizeof(ObjRec));
            }
            recs[nrecs].cname = xstrdup(full_cname);
            recs[nrecs].sn = xstrdup(mysn);
            recs[nrecs].ln = xstrdup(myln);
            recs[nrecs].obj = oid_expr;
            recs[nrecs].nid = nid_val;
            if (oid_expr[0] != '\0')
                sim_put(&obj_defined, full_cname, 1);
            nrecs++;
            cname_override[0] = '\0';
        }
    }
    fclose(f);

    out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", out_path);
        return 1;
    }

    fprintf(out,
        "/*\n"
        " * WARNING: do not edit!\n"
        " * Generated by ossl_objgen\n"
        " *\n"
        " * Copyright 2000-2026 The OpenSSL Project Authors. All Rights Reserved.\n"
        " * Licensed under the Apache License 2.0 (the \"License\").  You may not use\n"
        " * this file except in compliance with the License.  You can obtain a copy\n"
        " * in the file LICENSE in the source distribution or at\n"
        " * https://www.openssl.org/source/license.html\n"
        " */\n\n"
        "#ifndef OPENSSL_OBJ_MAC_H\n"
        "#define OPENSSL_OBJ_MAC_H\n"
        "#pragma once\n\n"
        "/* clang-format off */\n"
        "#define SN_undef                        \"UNDEF\"\n"
        "#define LN_undef                        \"undefined\"\n"
        "#define NID_undef                       0\n"
        "#define OBJ_undef                       0L\n");

    for (i = 0; i < nrecs; i++) {
        char buf[4096];
        fprintf(out, "\n");
        if (recs[i].sn[0] != '\0') {
            snprintf(buf, sizeof(buf), "#define SN_%s\t\t\"%s\"\n", recs[i].cname, recs[i].sn);
            fprint_expanded(out, buf);
        }
        if (recs[i].ln[0] != '\0') {
            snprintf(buf, sizeof(buf), "#define LN_%s\t\t\"%s\"\n", recs[i].cname, recs[i].ln);
            fprint_expanded(out, buf);
        }
        if (recs[i].nid > 0) {
            snprintf(buf, sizeof(buf), "#define NID_%s\t\t%d\n", recs[i].cname, recs[i].nid);
            fprint_expanded(out, buf);
        }
        if (recs[i].obj[0] != '\0') {
            snprintf(buf, sizeof(buf), "#define OBJ_%s\t\t%s\n", recs[i].cname, recs[i].obj);
            fprint_expanded(out, buf);
        }
    }

    fprintf(out, "/* clang-format on */\n\n#endif /* OPENSSL_OBJ_MAC_H */\n");

    /* Append obj_compat.h skipping first 8 lines (normalized to LF) */
    if (obj_compat_h && obj_compat_h[0] != '\0') {
        FILE *cf = fopen(obj_compat_h, "rb");
        int ln = 0;
        if (!cf) {
            fprintf(stderr, "ossl_objgen: cannot open '%s'\n", obj_compat_h);
            fclose(out);
            remove(out_path);
            return 1;
        }
        while (fgets(line, sizeof(line), cf)) {
            if (++ln > 8) {
                strip_eol(line);
                fprintf(out, "%s\n", line);
            }
        }
        fclose(cf);
    }

    if (safe_close_output(out, out_path) != 0)
        return 1;
    for (i = 0; i < nrecs; i++) {
        free(recs[i].cname);
        free(recs[i].sn);
        free(recs[i].ln);
        free(recs[i].obj);
    }
    free(recs);
    sim_free(&nid_map);
    sim_free(&obj_defined);
    return 0;
}

/* ======================== MODE 2: dat (obj_dat.pl) ======================== */

typedef struct {
    char *cname;
    char *sn;
    char *ln;
    char *obj_name;  /* "OBJ_xxx" */
    char *obj_expr;  /* expanded numeric arcs */
    unsigned char der[128];
    int der_len;
    int so_offset;
} DatRec;

static DatRec *g_dat_recs = NULL;

static int cmp_sn(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    int c = strcmp(g_dat_recs[ia].sn, g_dat_recs[ib].sn);
    return c != 0 ? c : (ia - ib);
}

static int cmp_ln(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    int c = strcmp(g_dat_recs[ia].ln, g_dat_recs[ib].ln);
    return c != 0 ? c : (ia - ib);
}

static int cmp_obj(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    int la = g_dat_recs[ia].der_len, lb = g_dat_recs[ib].der_len;
    int c;
    if (la != lb)
        return la - lb;
    if (la == 0)
        return ia - ib;
    c = memcmp(g_dat_recs[ia].der, g_dat_recs[ib].der, (size_t)la);
    return c != 0 ? c : (ia - ib);
}

static int encode_der_oid(const char *arcs_str, unsigned char *out, int max_out)
{
    uint64_t vals[64];
    int nvals = 0, pos = 0, i;
    const char *p = arcs_str;

    while (*p && nvals < 64) {
        char *end = NULL;
        while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == 'L'))
            p++;
        if (!*p)
            break;
        vals[nvals++] = strtoull(p, &end, 10);
        if (end == p)
            return -1;
        p = end;
    }
    if (nvals < 2)
        return 0;
    if (vals[0] > 2 || (vals[0] < 2 && vals[1] > 39) || vals[0] * 40 + vals[1] > 255)
        return -1;
    if (pos >= max_out)
        return -1;
    out[pos++] = (unsigned char)(vals[0] * 40 + vals[1]);
    for (i = 2; i < nvals; i++) {
        uint64_t v = vals[i];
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

typedef struct {
    char *key;
    char *val;
} StrStrEntry;

typedef struct {
    StrStrEntry *buckets;
    size_t cap;
    size_t count;
} StrStrMap;

static void ssm_init(StrStrMap *m, size_t cap)
{
    m->cap = cap;
    m->count = 0;
    m->buckets = (StrStrEntry *)xcalloc(cap, sizeof(StrStrEntry));
}

static void ssm_grow(StrStrMap *m)
{
    StrStrEntry *old = m->buckets;
    size_t old_cap = m->cap, i;
    m->cap *= 2;
    m->count = 0;
    m->buckets = (StrStrEntry *)xcalloc(m->cap, sizeof(StrStrEntry));
    for (i = 0; i < old_cap; i++) {
        if (old[i].key) {
            size_t idx = (size_t)(hash_str(old[i].key) & (m->cap - 1));
            while (m->buckets[idx].key)
                idx = (idx + 1) & (m->cap - 1);
            m->buckets[idx] = old[i];
            m->count++;
        }
    }
    free(old);
}

static const char *ssm_get(const StrStrMap *m, const char *key)
{
    size_t idx = (size_t)(hash_str(key) & (m->cap - 1));
    while (m->buckets[idx].key) {
        if (strcmp(m->buckets[idx].key, key) == 0)
            return m->buckets[idx].val;
        idx = (idx + 1) & (m->cap - 1);
    }
    return NULL;
}

static void ssm_put(StrStrMap *m, const char *key, const char *val)
{
    size_t idx;
    if ((m->count + 1) * 2 >= m->cap)
        ssm_grow(m);
    idx = (size_t)(hash_str(key) & (m->cap - 1));
    while (m->buckets[idx].key) {
        if (strcmp(m->buckets[idx].key, key) == 0) {
            free(m->buckets[idx].val);
            m->buckets[idx].val = xstrdup(val);
            return;
        }
        idx = (idx + 1) & (m->cap - 1);
    }
    m->buckets[idx].key = xstrdup(key);
    m->buckets[idx].val = xstrdup(val);
    m->count++;
}

static void ssm_free(StrStrMap *m)
{
    size_t i;
    for (i = 0; i < m->cap; i++) {
        free(m->buckets[i].key);
        free(m->buckets[i].val);
    }
    free(m->buckets);
}

static void resolve_obj_expr(const StrStrMap *objd, const char *expr, char *out, size_t out_sz)
{
    char cur[4096], next[4096];
    int changed;
    snprintf(cur, sizeof(cur), "%s", expr);
    do {
        char *p = strstr(cur, "OBJ_");
        changed = 0;
        if (p) {
            char *comma = strchr(p, ',');
            char key[256];
            size_t klen;
            const char *rep;
            if (!comma)
                break;
            klen = (size_t)(comma - p);
            if (klen < sizeof(key)) {
                memcpy(key, p, klen);
                key[klen] = '\0';
                rep = ssm_get(objd, key);
                if (rep) {
                    size_t pref = (size_t)(p - cur);
                    snprintf(next, sizeof(next), "%.*s%s%s",
                             (int)pref, cur, rep, p + klen);
                    snprintf(cur, sizeof(cur), "%s", next);
                    changed = 1;
                }
            }
        }
    } while (changed);
    snprintf(out, out_sz, "%s", cur);
}

static int run_dat(const char *obj_mac_h, const char *out_path)
{
    StrStrMap sn_map, ln_map, obj_map, objd_map;
    char **nid_to_cname = NULL;
    int max_nid = 0, i;
    FILE *f, *out;
    char line[4096];
    int total_so = 0;
    int *sn_idx, *ln_idx, *obj_idx;
    int n_sn = 0, n_ln = 0, n_obj = 0;

    ssm_init(&sn_map, 4096);
    ssm_init(&ln_map, 4096);
    ssm_init(&obj_map, 4096);
    ssm_init(&objd_map, 4096);

    f = fopen(obj_mac_h, "rb");
    if (!f) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", obj_mac_h);
        return 1;
    }

    int nid_cap = 8192;
    nid_to_cname = (char **)xcalloc((size_t)nid_cap, sizeof(char *));
    while (fgets(line, sizeof(line), f)) {
        char *p, *v, *d;
        strip_eol(line);
        if (strstr(line, "#endif") && strstr(line, "OPENSSL_OBJ_MAC_H"))
            break;
        if (strncmp(line, "#define", 7) != 0 || !isspace((unsigned char)line[7]))
            continue;
        p = line + 7;
        while (*p && isspace((unsigned char)*p)) p++;
        v = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        if (!*p) continue;
        *p++ = '\0';
        d = trim_inplace(p);
        if (d[0] == '"' && d[strlen(d) - 1] == '"') {
            d[strlen(d) - 1] = '\0';
            d++;
        }
        if (strncmp(v, "SN_", 3) == 0) {
            ssm_put(&sn_map, v + 3, d);
        } else if (strncmp(v, "LN_", 3) == 0) {
            ssm_put(&ln_map, v + 3, d);
        } else if (strncmp(v, "NID_", 4) == 0) {
            int n = atoi(d);
            if (n >= 0) {
                if (n >= nid_cap) {
                    int new_cap = nid_cap;
                    while (n >= new_cap)
                        new_cap *= 2;
                    nid_to_cname = (char **)xrealloc(nid_to_cname, (size_t)new_cap * sizeof(char *));
                    memset(nid_to_cname + nid_cap, 0, (size_t)(new_cap - nid_cap) * sizeof(char *));
                    nid_cap = new_cap;
                }
                free(nid_to_cname[n]);
                nid_to_cname[n] = xstrdup(v + 4);
                if (n > max_nid)
                    max_nid = n;
            }
        } else if (strncmp(v, "OBJ_", 4) == 0) {
            ssm_put(&obj_map, v + 4, v);
            ssm_put(&objd_map, v, d);
        }
    }
    fclose(f);

    max_nid++; /* NUM_NID */
    g_dat_recs = (DatRec *)xcalloc((size_t)max_nid, sizeof(DatRec));

    for (i = 0; i < max_nid; i++) {
        const char *cn = nid_to_cname[i];
        const char *sn, *ln, *on;
        if (!cn)
            continue;
        g_dat_recs[i].cname = xstrdup(cn);
        sn = ssm_get(&sn_map, cn);
        ln = ssm_get(&ln_map, cn);
        if (!sn && ln) sn = ln;
        if (!ln && sn) ln = sn;
        if (!sn) sn = "NULL";
        if (!ln) ln = "NULL";
        g_dat_recs[i].sn = xstrdup(sn);
        g_dat_recs[i].ln = xstrdup(ln);
        on = ssm_get(&obj_map, cn);
        if (on) {
            const char *raw = ssm_get(&objd_map, on);
            char expanded[4096];
            g_dat_recs[i].obj_name = xstrdup(on);
            resolve_obj_expr(&objd_map, raw, expanded, sizeof(expanded));
            g_dat_recs[i].obj_expr = xstrdup(expanded);
            if (strchr(expanded, ',') != NULL) {
                int dl = encode_der_oid(expanded, g_dat_recs[i].der,
                                        (int)sizeof(g_dat_recs[i].der));
                if (dl < 0) {
                    fprintf(stderr, "ossl_objgen: failed to encode DER OID for '%s'\n", on);
                    return 1;
                }
                g_dat_recs[i].der_len = dl;
                g_dat_recs[i].so_offset = total_so;
                total_so += dl;
            }
        }
    }

    out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", out_path);
        return 1;
    }

    fprintf(out,
        "/*\n"
        " * WARNING: do not edit!\n"
        " * Generated by ossl_objgen\n"
        " *\n"
        " * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.\n"
        " * Licensed under the Apache License 2.0 (the \"License\").  You may not use\n"
        " * this file except in compliance with the License.  You can obtain a copy\n"
        " * in the file LICENSE in the source distribution or at\n"
        " * https://www.openssl.org/source/license.html\n"
        " */\n\n"
        "#if !defined(OSSL_LIBCRYPTO_OBJECTS_OBJ_DAT_H)\n"
        "#define OSSL_LIBCRYPTO_OBJECTS_OBJ_DAT_H\n\n"
        "/* clang-format off */\n\n"
        "#include <openssl/asn1.h>\n"
        "#include <openssl/objects.h>\n\n"
        "#include <crypto/asn1.h>\n\n"
        "/* Serialized OID's */\n"
        "static const unsigned char so[%d] = {\n", total_so + 1);

    for (i = 0; i < max_nid; i++) {
        if (g_dat_recs[i].der_len > 0) {
            char hex[128 * 5 + 1];
            int j, pos = 0;
            for (j = 0; j < g_dat_recs[i].der_len; j++) {
                int w = snprintf(hex + pos, sizeof(hex) - (size_t)pos, "0x%02X,", g_dat_recs[i].der[j]);
                if (w < 0 || (size_t)w >= sizeof(hex) - (size_t)pos) {
                    fprintf(stderr, "ossl_objgen: OID hex formatting overflow for '%s'\n", g_dat_recs[i].obj_name);
                    fclose(out);
                    remove(out_path);
                    return 1;
                }
                pos += w;
            }
            fprintf(out, "    %-45s  /* [%5d] %s */\n",
                    hex, g_dat_recs[i].so_offset, g_dat_recs[i].obj_name);
        }
    }
    fprintf(out, "};\n\n#define NUM_NID %d\nstatic const ASN1_OBJECT nid_objs[NUM_NID] = {\n", max_nid);

    for (i = 0; i < max_nid; i++) {
        if (!g_dat_recs[i].cname) {
            fprintf(out, "    { NULL, NULL, NID_undef },\n");
        } else if (g_dat_recs[i].der_len > 0) {
            fprintf(out, "    {\"%s\", \"%s\", NID_%s, %d, &so[%d]},\n",
                    g_dat_recs[i].sn ? g_dat_recs[i].sn : "NULL",
                    g_dat_recs[i].ln ? g_dat_recs[i].ln : "NULL",
                    g_dat_recs[i].cname, g_dat_recs[i].der_len, g_dat_recs[i].so_offset);
        } else {
            fprintf(out, "    {\"%s\", \"%s\", NID_%s},\n",
                    g_dat_recs[i].sn ? g_dat_recs[i].sn : "NULL",
                    g_dat_recs[i].ln ? g_dat_recs[i].ln : "NULL",
                    g_dat_recs[i].cname);
        }
    }
    fprintf(out, "};\n\n");

    sn_idx = (int *)xmalloc((size_t)max_nid * sizeof(int));
    ln_idx = (int *)xmalloc((size_t)max_nid * sizeof(int));
    obj_idx = (int *)xmalloc((size_t)max_nid * sizeof(int));
    for (i = 0; i < max_nid; i++) {
        if (!g_dat_recs[i].cname) continue;
        if (g_dat_recs[i].sn) sn_idx[n_sn++] = i;
        if (g_dat_recs[i].ln) ln_idx[n_ln++] = i;
        if (g_dat_recs[i].obj_name) obj_idx[n_obj++] = i;
    }

    safe_qsort(sn_idx, (size_t)n_sn, sizeof(int), cmp_sn);
    fprintf(out, "#define NUM_SN %d\nstatic const unsigned int sn_objs[NUM_SN] = {\n", n_sn);
    for (i = 0; i < n_sn; i++)
        fprintf(out, "    %4d,    /* \"%s\" */\n", sn_idx[i], g_dat_recs[sn_idx[i]].sn);
    fprintf(out, "};\n\n");

    safe_qsort(ln_idx, (size_t)n_ln, sizeof(int), cmp_ln);
    fprintf(out, "#define NUM_LN %d\nstatic const unsigned int ln_objs[NUM_LN] = {\n", n_ln);
    for (i = 0; i < n_ln; i++)
        fprintf(out, "    %4d,    /* \"%s\" */\n", ln_idx[i], g_dat_recs[ln_idx[i]].ln);
    fprintf(out, "};\n\n");

    safe_qsort(obj_idx, (size_t)n_obj, sizeof(int), cmp_obj);
    fprintf(out, "#define NUM_OBJ %d\nstatic const unsigned int obj_objs[NUM_OBJ] = {\n", n_obj);
    for (i = 0; i < n_obj; i++) {
        char pretty[1024];
        const char *p = g_dat_recs[obj_idx[i]].obj_expr;
        size_t k = 0;
        for (; *p && k + 1 < sizeof(pretty); p++) {
            if (*p == 'L') continue;
            pretty[k++] = (*p == ',') ? ' ' : *p;
        }
        pretty[k] = '\0';
        fprintf(out, "    %4d,    /* %-32s %s */\n",
                obj_idx[i], g_dat_recs[obj_idx[i]].obj_name, pretty);
    }
    fprintf(out, "};\n/* clang-format on */\n\n#endif /* !defined(OSSL_LIBCRYPTO_OBJECTS_OBJ_DAT_H) */\n");

    if (safe_close_output(out, out_path) != 0)
        return 1;
    free(sn_idx);
    free(ln_idx);
    free(obj_idx);
    for (i = 0; i < max_nid; i++) {
        free(g_dat_recs[i].cname);
        free(g_dat_recs[i].sn);
        free(g_dat_recs[i].ln);
        free(g_dat_recs[i].obj_name);
        free(g_dat_recs[i].obj_expr);
    }
    for (i = 0; i < nid_cap; i++)
        free(nid_to_cname[i]);
    free(nid_to_cname);
    free(g_dat_recs);
    ssm_free(&sn_map);
    ssm_free(&ln_map);
    ssm_free(&obj_map);
    ssm_free(&objd_map);
    return 0;
}

/* ======================== MODE 3: xref (objxref.pl) ======================== */

typedef struct {
    char *xr;
    char *p1;
    char *p2;
    int xr_nid;
    int p1_nid;
    int p2_nid;
    int srt1_idx;
} XrefRec;

static int cmp_xref1(const void *a, const void *b)
{
    return ((const XrefRec *)a)->xr_nid - ((const XrefRec *)b)->xr_nid;
}

static XrefRec *g_xrefs = NULL;

static int cmp_xref2(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    if (g_xrefs[ia].p1_nid != g_xrefs[ib].p1_nid)
        return g_xrefs[ia].p1_nid - g_xrefs[ib].p1_nid;
    if (g_xrefs[ia].p2_nid != g_xrefs[ib].p2_nid)
        return g_xrefs[ia].p2_nid - g_xrefs[ib].p2_nid;
    return g_xrefs[ia].xr_nid - g_xrefs[ib].xr_nid;
}

static int run_xref(const char *obj_mac_num, const char *obj_xref_txt, const char *out_path)
{
    StrIntMap oid_tbl;
    XrefRec *recs = NULL;
    size_t nrecs = 0, cap = 0, i;
    int *srt2;
    FILE *f, *out;
    char line[1024];

    sim_init(&oid_tbl, 4096);
    sim_put(&oid_tbl, "undef", 0);

    f = fopen(obj_mac_num, "rb");
    if (!f) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", obj_mac_num);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        char name[256];
        int num;
        strip_eol(line);
        if (sscanf(line, "%255s %d", name, &num) == 2)
            sim_put(&oid_tbl, name, num);
    }
    fclose(f);

    f = fopen(obj_xref_txt, "rb");
    if (!f) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", obj_xref_txt);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        char *hash, xr[256], p1[256], p2[256];
        int n_xr, n_p1, n_p2;
        strip_eol(line);
        hash = strchr(line, '#');
        if (hash) *hash = '\0';
        if (sscanf(line, "%255s %255s %255s", xr, p1, p2) != 3)
            continue;
        if (!sim_get(&oid_tbl, xr, &n_xr) || !sim_get(&oid_tbl, p1, &n_p1) || !sim_get(&oid_tbl, p2, &n_p2)) {
            fprintf(stderr, "ossl_objgen: unknown OID in obj_xref.txt: %s %s %s\n", xr, p1, p2);
            return 1;
        }
        if (nrecs == cap) {
            cap = cap ? cap * 2 : 256;
            recs = (XrefRec *)xrealloc(recs, cap * sizeof(XrefRec));
        }
        recs[nrecs].xr = xstrdup(xr);
        recs[nrecs].p1 = xstrdup(p1);
        recs[nrecs].p2 = xstrdup(p2);
        recs[nrecs].xr_nid = n_xr;
        recs[nrecs].p1_nid = n_p1;
        recs[nrecs].p2_nid = n_p2;
        recs[nrecs].srt1_idx = 0;
        nrecs++;
    }
    fclose(f);

    safe_qsort(recs, nrecs, sizeof(XrefRec), cmp_xref1);
    srt2 = (int *)xmalloc(nrecs * sizeof(int));
    for (i = 0; i < nrecs; i++) {
        recs[i].srt1_idx = (int)i;
        srt2[i] = (int)i;
    }
    g_xrefs = recs;
    safe_qsort(srt2, nrecs, sizeof(int), cmp_xref2);

    out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "ossl_objgen: cannot open '%s'\n", out_path);
        return 1;
    }

    fprintf(out,
        "/*\n"
        " * WARNING: do not edit!\n"
        " * Generated by ossl_objgen\n"
        " *\n"
        " * Copyright 1998-2026 The OpenSSL Project Authors. All Rights Reserved.\n"
        " *\n"
        " * Licensed under the Apache License 2.0 (the \"License\").  You may not use\n"
        " * this file except in compliance with the License.  You can obtain a copy\n"
        " * in the file LICENSE in the source distribution or at\n"
        " * https://www.openssl.org/source/license.html\n"
        " */\n\n"
        "#if !defined(OSSL_LIBCRYPTO_OBJECTS_OBJ_XREF_H)\n"
        "#define OSSL_LIBCRYPTO_OBJECTS_OBJ_XREF_H\n\n"
        "/* clang-format off */\n\n"
        "#include <openssl/objects.h>\n\n"
        "typedef struct {\n"
        "    int sign_id;\n"
        "    int hash_id;\n"
        "    int pkey_id;\n"
        "} nid_triple;\n\n"
        "DEFINE_STACK_OF(nid_triple)\n\n"
        "static const nid_triple sigoid_srt[] = {\n");

    for (i = 0; i < nrecs; i++) {
        char o1[512], o2[256];
        snprintf(o1, sizeof(o1), "    {NID_%s, NID_%s,", recs[i].xr, recs[i].p1);
        snprintf(o2, sizeof(o2), "NID_%s},", recs[i].p2);
        if (strlen(o1) + 1 + strlen(o2) < 78)
            fprintf(out, "%s %s\n", o1, o2);
        else
            fprintf(out, "%s\n     %s\n", o1, o2);
    }
    fprintf(out, "};\n\nstatic const nid_triple *const sigoid_srt_xref[] = {\n");
    for (i = 0; i < nrecs; i++) {
        int idx = srt2[i];
        if (strcmp(recs[idx].p1, "undef") == 0 || strcmp(recs[idx].p2, "undef") == 0)
            continue;
        fprintf(out, "    &sigoid_srt[%d],\n", recs[idx].srt1_idx);
    }
    fprintf(out, "};\n/* clang-format on */\n\n#endif /* !defined(OSSL_LIBCRYPTO_OBJECTS_OBJ_XREF_H) */\n");

    if (safe_close_output(out, out_path) != 0)
        return 1;
    free(srt2);
    for (i = 0; i < nrecs; i++) {
        free(recs[i].xr);
        free(recs[i].p1);
        free(recs[i].p2);
    }
    free(recs);
    sim_free(&oid_tbl);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <mac|dat|xref> ...\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "mac") == 0 && argc == 6)
        return run_mac(argv[2], argv[3], argv[4], argv[5]);
    if (strcmp(argv[1], "dat") == 0 && argc == 4)
        return run_dat(argv[2], argv[3]);
    if (strcmp(argv[1], "xref") == 0 && argc == 5)
        return run_xref(argv[2], argv[3], argv[4]);
    fprintf(stderr, "ossl_objgen: invalid arguments\n");
    return 1;
}
