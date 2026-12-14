/*
 * Pure-C replacement for util/mkdef.pl.
 * Generates symbol export definitions from util/{libcrypto,libssl,providers}.num
 * for Windows (.def), ELF/Linux/BSD/Solaris (.map), AIX (.exp), OpenVMS (.opt),
 * and NonStop (-export).
 *
 * Usage:
 *   ossl_defgen --os <windows|elf|aix|vms|nonstop>
 *               --name <shared_lib_name>
 *               --ordinals <file.num>
 *               --output <out_file>
 *               [--version <ver>]
 *               [--shlib-variant <var>]
 *               [--api <40200>]
 *               [--case-insensitive]
 *               [--disabled <disabled_features.txt>]
 */

#include "ossl_tool_common.h"

typedef enum {
    OS_WINDOWS,
    OS_ELF,
    OS_AIX,
    OS_VMS,
    OS_NONSTOP
} TargetOS;

typedef struct {
    char name[256];
    int number;
    char version[64];
    int is_variable;
} SymRec;

static char **g_disabled = NULL;
static size_t g_ndisabled = 0;
static int g_deprecated_disabled = 0;
static int g_api_level = 40200;

static void add_disabled(const char *feat)
{
    char up[128];
    size_t i;
    for (i = 0; feat[i] && i + 1 < sizeof(up); i++)
        up[i] = (feat[i] == '-') ? '_' : (char)toupper((unsigned char)feat[i]);
    up[i] = '\0';
    if (!up[0])
        return;
    if (strcmp(up, "DEPRECATED") == 0)
        g_deprecated_disabled = 1;
    g_disabled = (char **)xrealloc(g_disabled, (g_ndisabled + 1) * sizeof(char *));
    g_disabled[g_ndisabled++] = xstrdup(up);
}

static int is_disabled_feat(const char *feat)
{
    size_t i;
    for (i = 0; i < g_ndisabled; i++) {
        if (strcmp(g_disabled[i], feat) == 0)
            return 1;
    }
    return 0;
}

static int os_matches_platform_tag(TargetOS os, const char *tag)
{
    switch (os) {
    case OS_WINDOWS:
        return strcmp(tag, "WIN32") == 0 || strcmp(tag, "_WIN32") == 0;
    case OS_ELF:
    case OS_AIX:
        return strcmp(tag, "UNIX") == 0;
    case OS_VMS:
        return strcmp(tag, "VMS") == 0;
    case OS_NONSTOP:
        return strcmp(tag, "TANDEM") == 0;
    }
    return 0;
}

static int platform_filter(TargetOS os, const char *platforms)
{
    char buf[256];
    char *p, *tok;
    if (!platforms[0])
        return 1;
    snprintf(buf, sizeof(buf), "%s", platforms);
    p = buf;
    while ((tok = p) != NULL && *tok) {
        char *comma = strchr(p, ',');
        int negated = 0;
        if (comma) {
            *comma = '\0';
            p = comma + 1;
        } else {
            p = NULL;
        }
        if (tok[0] == '!') {
            negated = 1;
            tok++;
        }
        if (os_matches_platform_tag(os, tok))
            return negated ? 0 : 1;
        if (!negated)
            return 0;
    }
    return 1;
}

static int feature_filter(const char *features)
{
    char buf[512];
    char *p, *tok;
    int verdict = 1;

    if (!features[0])
        return 1;
    snprintf(buf, sizeof(buf), "%s", features);
    p = buf;
    while ((tok = p) != NULL && *tok) {
        char *comma = strchr(p, ',');
        if (comma) {
            *comma = '\0';
            p = comma + 1;
        } else {
            p = NULL;
        }
        if (is_disabled_feat(tok))
            verdict = 0;
        if (g_deprecated_disabled && strncmp(tok, "DEPRECATEDIN_", 13) == 0) {
            int maj = 0, min = 0, pat = 0;
            int n = sscanf(tok + 13, "%d_%d_%d", &maj, &min, &pat);
            if (n >= 2) {
                int symdep = maj * 10000 + min * 100 + pat;
                if (g_api_level >= symdep)
                    verdict = 0;
            }
        }
    }
    return verdict;
}

static int cmp_by_name(const void *a, const void *b)
{
    return strcmp(((const SymRec *)a)->name, ((const SymRec *)b)->name);
}

static int cmp_by_number(const void *a, const void *b)
{
    int na = ((const SymRec *)a)->number;
    int nb = ((const SymRec *)b)->number;
    if (na != nb)
        return na - nb;
    return strcmp(((const SymRec *)a)->name, ((const SymRec *)b)->name);
}

static int cmp_by_unix(const void *a, const void *b)
{
    const SymRec *sa = (const SymRec *)a;
    const SymRec *sb = (const SymRec *)b;
    if (sa->is_variable != sb->is_variable)
        return sa->is_variable - sb->is_variable;
    return strcmp(sa->name, sb->name);
}

static int parse_ver_tuple(const char *v, int *a, int *b, int *c, char suf[4])
{
    *a = *b = *c = 0;
    suf[0] = '\0';
    if (strcmp(v, "*") == 0)
        return -1;
    if (sscanf(v, "%d.%d.%d%2[a-z]", a, b, c, suf) < 1)
        sscanf(v, "%d_%d_%d%2[a-z]", a, b, c, suf);
    return 0;
}

static int cmp_by_elf(const void *a, const void *b)
{
    const SymRec *sa = (const SymRec *)a;
    const SymRec *sb = (const SymRec *)b;
    int a1, a2, a3, b1, b2, b3;
    char sa_suf[4], sb_suf[4];
    int ra = parse_ver_tuple(sa->version, &a1, &a2, &a3, sa_suf);
    int rb = parse_ver_tuple(sb->version, &b1, &b2, &b3, sb_suf);
    int sc;
    if (ra != rb) return ra - rb;
    if (a1 != b1) return a1 - b1;
    if (a2 != b2) return a2 - b2;
    if (a3 != b3) return a3 - b3;
    sc = strcmp(sa_suf, sb_suf);
    if (sc != 0) return sc;
    return cmp_by_unix(a, b);
}

static void write_windows(FILE *out, const char *libname, const SymRec *syms, size_t n)
{
    size_t i;
    fprintf(out,
        ";\n"
        "; Definition file for the DLL version of the %s library from OpenSSL\n"
        ";\n\n"
        "LIBRARY         \"%s\"\n\n"
        "EXPORTS\n", libname, libname);
    for (i = 0; i < n; i++) {
        fprintf(out, "    %s%s\n", syms[i].name, syms[i].is_variable ? " DATA" : "");
    }
}

static int write_elf(FILE *out, const char *so_variant, const SymRec *syms, size_t n)
{
    char this_ver[64] = "";
    char prev_ver_s[128] = "";
    int saw_star = 0, saw_ver = 0;
    size_t i;

    if (n == 0) {
        fprintf(out, "{\n    local: *;\n};\n");
        return 0;
    }

    for (i = 0; i < n; i++) {
        if (strcmp(syms[i].version, "*") == 0)
            saw_star = 1;
        else
            saw_ver = 1;
        if (saw_star && saw_ver) {
            fprintf(stderr, "ossl_defgen: cannot mix '*' and versioned symbols in ELF map\n");
            return -1;
        }
        if (this_ver[0] && strcmp(syms[i].version, this_ver) != 0) {
            fprintf(out, "}%s;\n", prev_ver_s);
            snprintf(prev_ver_s, sizeof(prev_ver_s), " OPENSSL%s_%s", so_variant, this_ver);
            this_ver[0] = '\0';
        }
        if (!this_ver[0]) {
            snprintf(this_ver, sizeof(this_ver), "%s", syms[i].version);
            if (strcmp(this_ver, "*") != 0)
                fprintf(out, "OPENSSL%s_%s {\n    global:\n", so_variant, this_ver);
            else
                fprintf(out, "{\n    global:\n");
        }
        fprintf(out, "        %s;\n", syms[i].name);
    }
    fprintf(out, "    local: *;\n}%s;\n", prev_ver_s);
    return 0;
}

static void write_aix(FILE *out, const SymRec *syms, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        fprintf(out, "%s\n", syms[i].name);
}

static void write_nonstop(FILE *out, const SymRec *syms, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        fprintf(out, "-export %s\n", syms[i].name);
}

static void write_vms(FILE *out, const char *version, int case_insensitive,
                      const SymRec *syms, size_t n)
{
    int last_num = 0;
    size_t i;
    int symv_len = 16;

    if (version && version[0])
        fprintf(out, "IDENTIFICATION=%s\n", version);
    if (!case_insensitive)
        fprintf(out, "CASE_SENSITIVE=YES\n");
    fprintf(out, "SYMBOL_VECTOR=(-\n");

    for (i = 0; i < n; i++) {
        int this_num = syms[i].number;
        const char *type_s = syms[i].is_variable ? "DATA" : "PROCEDURE";
        char s1[600], s2[600];
        int slots = 0;

        /* Fill ordinal gaps with SPARE slots */
        while (++last_num < this_num) {
            int need = case_insensitive ? 9 : 19;
            if (symv_len + need > 1024) {
                fprintf(out, ")\nSYMBOL_VECTOR=(-\n");
                symv_len = 16;
            }
            fprintf(out, " %sSPARE -\n", (symv_len == 16) ? "" : ",");
            symv_len += (symv_len == 16) ? 8 : 9;
            if (!case_insensitive) {
                fprintf(out, "  ,SPARE -\n");
                symv_len += 10;
            }
        }

        if (case_insensitive) {
            char uc[256];
            size_t k;
            for (k = 0; syms[i].name[k] && k + 1 < sizeof(uc); k++)
                uc[k] = (char)toupper((unsigned char)syms[i].name[k]);
            uc[k] = '\0';
            snprintf(s1, sizeof(s1), "%s=%s", uc, type_s);
            slots = 1;
        } else {
            char uc[256];
            size_t k;
            for (k = 0; syms[i].name[k] && k + 1 < sizeof(uc); k++)
                uc[k] = (char)toupper((unsigned char)syms[i].name[k]);
            uc[k] = '\0';
            if (strcmp(uc, syms[i].name) == 0) {
                snprintf(s1, sizeof(s1), "%s=%s", syms[i].name, type_s);
                snprintf(s2, sizeof(s2), "SPARE");
            } else {
                snprintf(s1, sizeof(s1), "%s/%s=%s", uc, syms[i].name, type_s);
                snprintf(s2, sizeof(s2), "%s=%s", syms[i].name, type_s);
            }
            slots = 2;
        }

        {
            int set_len = (int)strlen(s1) + 4 + (slots == 2 ? (int)strlen(s2) + 5 : 0);
            if (symv_len + set_len > 1024) {
                fprintf(out, ")\nSYMBOL_VECTOR=(-\n");
                symv_len = 16;
            }
            fprintf(out, " %s%s -\n", (symv_len == 16) ? "" : ",", s1);
            symv_len += (int)strlen(s1) + ((symv_len == 16) ? 3 : 4);
            if (slots == 2) {
                fprintf(out, "  ,%s -\n", s2);
                symv_len += (int)strlen(s2) + 5;
            }
        }
    }
    fprintf(out, ")\n");

    if (version && version[0]) {
        int maj = 0, min = 0, pat = 0;
        if (sscanf(version, "%d.%d.%d", &maj, &min, &pat) >= 2)
            fprintf(out, "GSMATCH=LEQUAL,%d,%d\n", maj, min * 100 + pat);
    }
}

int main(int argc, char **argv)
{
    TargetOS os = OS_WINDOWS;
    const char *libname = NULL;
    const char *ord_path = NULL;
    const char *out_path = NULL;
    const char *version = NULL;
    const char *disabled_path = NULL;
    char so_variant[64] = "";
    int case_insensitive = 0;
    SymRec *syms = NULL;
    size_t nsyms = 0, cap = 0;
    FILE *f, *out;
    char line[2048];
    int i, max_num = 0, write_rc = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--os") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "windows") == 0 || strcmp(v, "mingw") == 0) os = OS_WINDOWS;
            else if (strcmp(v, "elf") == 0 || strcmp(v, "linux") == 0 || strcmp(v, "solaris") == 0 || strcmp(v, "bsd") == 0) os = OS_ELF;
            else if (strcmp(v, "aix") == 0) os = OS_AIX;
            else if (strcmp(v, "vms") == 0 || strcmp(v, "VMS") == 0) os = OS_VMS;
            else if (strcmp(v, "nonstop") == 0) os = OS_NONSTOP;
            else { fprintf(stderr, "ossl_defgen: unknown --os '%s'\n", v); return 1; }
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            libname = argv[++i];
        } else if (strcmp(argv[i], "--ordinals") == 0 && i + 1 < argc) {
            ord_path = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--version") == 0 && i + 1 < argc) {
            version = argv[++i];
        } else if (strcmp(argv[i], "--shlib-variant") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            size_t k;
            for (k = 0; v[k] && k + 1 < sizeof(so_variant); k++)
                so_variant[k] = isalnum((unsigned char)v[k]) ? (char)toupper((unsigned char)v[k]) : '_';
            so_variant[k] = '\0';
        } else if (strcmp(argv[i], "--api") == 0 && i + 1 < argc) {
            g_api_level = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--case-insensitive") == 0) {
            case_insensitive = 1;
        } else if (strcmp(argv[i], "--disabled") == 0 && i + 1 < argc) {
            disabled_path = argv[++i];
        } else {
            fprintf(stderr, "ossl_defgen: unknown or incomplete option '%s'\n", argv[i]);
            return 1;
        }
    }

    if (!libname || !ord_path || !out_path) {
        fprintf(stderr, "ossl_defgen: --name, --ordinals, and --output are required\n");
        return 1;
    }

    if (disabled_path) {
        f = fopen(disabled_path, "rb");
        if (!f) {
            fprintf(stderr, "ossl_defgen: cannot open disabled list '%s'\n", disabled_path);
            return 1;
        }
        while (fgets(line, sizeof(line), f)) {
            strip_eol(line);
            add_disabled(line);
        }
        fclose(f);
    }

    f = fopen(ord_path, "rb");
    if (!f) {
        fprintf(stderr, "ossl_defgen: cannot open ordinals '%s'\n", ord_path);
        return 1;
    }
    while (fgets(line, sizeof(line), f)) {
        char name[256], num_s[32], ver[64], info[1024];
        char *hash, *c1, *c2, *c3, *status, *plats, *type_s, *feats;
        int intnum;
        SymRec rec;

        strip_eol(line);
        hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        if (!line[0])
            continue;
        if (sscanf(line, "%255s %31s %63s %1023s", name, num_s, ver, info) != 4)
            continue;
        /* Assign ordinals BEFORE EXIST/platform/feature filtering (matches Ordinals.pm) */
        if (strcmp(num_s, "?") == 0) {
            intnum = ++max_num;
        } else if (strcmp(num_s, "?+") == 0) {
            intnum = max_num;
        } else {
            intnum = atoi(num_s);
            if (intnum > max_num)
                max_num = intnum;
        }
        c1 = strchr(info, ':');
        if (!c1) continue;
        c2 = strchr(c1 + 1, ':');
        if (!c2) continue;
        c3 = strchr(c2 + 1, ':');
        if (!c3) continue;
        *c1 = *c2 = *c3 = '\0';
        status = info;
        plats = c1 + 1;
        type_s = c2 + 1;
        feats = c3 + 1;

        if (strcmp(status, "EXIST") != 0)
            continue;
        if (!platform_filter(os, plats))
            continue;
        if (!feature_filter(feats))
            continue;

        memset(&rec, 0, sizeof(rec));
        snprintf(rec.name, sizeof(rec.name), "%s", name);
        rec.number = intnum;
        /* OpenSSL Ordinals converts 4_0_0 -> 4.0.0 in version labels */
        {
            size_t k;
            for (k = 0; ver[k] && k + 1 < sizeof(rec.version); k++)
                rec.version[k] = (ver[k] == '_') ? '.' : ver[k];
            rec.version[k] = '\0';
        }
        rec.is_variable = (strcmp(type_s, "VARIABLE") == 0);

        if (nsyms == cap) {
            cap = cap ? cap * 2 : 4096;
            syms = (SymRec *)xrealloc(syms, cap * sizeof(SymRec));
        }
        syms[nsyms++] = rec;
    }
    fclose(f);

    switch (os) {
    case OS_WINDOWS:
    case OS_NONSTOP:
        safe_qsort(syms, nsyms, sizeof(SymRec), cmp_by_name);
        break;
    case OS_ELF:
        safe_qsort(syms, nsyms, sizeof(SymRec), cmp_by_elf);
        break;
    case OS_AIX:
        safe_qsort(syms, nsyms, sizeof(SymRec), cmp_by_unix);
        break;
    case OS_VMS:
        safe_qsort(syms, nsyms, sizeof(SymRec), cmp_by_number);
        break;
    }

    out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "ossl_defgen: cannot open '%s'\n", out_path);
        return 1;
    }
    switch (os) {
    case OS_WINDOWS: write_windows(out, libname, syms, nsyms); break;
    case OS_ELF:     write_rc = write_elf(out, so_variant, syms, nsyms); break;
    case OS_AIX:     write_aix(out, syms, nsyms); break;
    case OS_VMS:     write_vms(out, version, case_insensitive, syms, nsyms); break;
    case OS_NONSTOP: write_nonstop(out, syms, nsyms); break;
    }
    if (write_rc != 0) {
        fclose(out);
        remove(out_path);
        return 1;
    }
    if (safe_close_output(out, out_path) != 0)
        return 1;

    free(syms);
    for (i = 0; (size_t)i < g_ndisabled; i++)
        free(g_disabled[i]);
    free(g_disabled);
    return 0;
}
