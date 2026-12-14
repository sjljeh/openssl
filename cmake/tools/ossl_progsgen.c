/*
 * Pure-C replacement for apps/progs.pl.
 * Scans apps C sources for *_main(int argc, ...) and generates progs.h / progs.c.
 */

#include "ossl_tool_common.h"

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void to_upper_copy(const char *src, char *dst, size_t sz)
{
    size_t i;
    for (i = 0; src[i] && i + 1 < sz; i++) {
        char c = src[i];
        dst[i] = (c == '-') ? '_' : (char)toupper((unsigned char)c);
    }
    dst[i] = '\0';
}

/* OpenSSL disablables relevant to apps/progs.pl */
static int is_disablable(const char *name)
{
    static const char *const list[] = {
        "argon2", "aria", "ascon128", "bf", "blake2", "brotli", "camellia",
        "cast", "chacha", "cmac", "cmp", "cms", "comp", "crmf", "ct", "des",
        "dh", "dsa", "ec", "ec2m", "ech", "ecx", "gost", "http", "idea", "md2",
        "md4", "md5", "mdc2", "ml-dsa", "ml-kem", "ocb", "ocsp", "poly1305",
        "psk", "rc2", "rc4", "rc5", "rmd160", "scrypt", "seed", "siphash",
        "siv", "slh-dsa", "sm2", "sm3", "sm4", "sock", "srp", "srtp", "ts",
        "whirlpool", "zlib", "zstd", NULL
    };
    int i;
    for (i = 0; list[i]; i++) {
        if (strcmp(name, list[i]) == 0)
            return 1;
    }
    return 0;
}

static const char *cmd_disabler(const char *cmd)
{
    if (strcmp(cmd, "ciphers") == 0) return "sock";
    if (strcmp(cmd, "gendsa") == 0 || strcmp(cmd, "dsaparam") == 0) return "dsa";
    if (strcmp(cmd, "gendh") == 0 || strcmp(cmd, "dhparam") == 0) return "dh";
    if (strcmp(cmd, "ecparam") == 0) return "ec";
    return NULL;
}

static const char *md_disabler(const char *cmd)
{
    if (strcmp(cmd, "blake2b512") == 0 || strcmp(cmd, "blake2s256") == 0)
        return "blake2";
    return NULL;
}

static const char *cipher_disabler(const char *cmd, char algo[64])
{
    const char *dash = strchr(cmd, '-');
    size_t len = dash ? (size_t)(dash - cmd) : strlen(cmd);
    if (len >= 64)
        len = 63;
    memcpy(algo, cmd, len);
    algo[len] = '\0';
    if (strcmp(algo, "des3") == 0 || strcmp(algo, "desx") == 0)
        return "des";
    if (strcmp(algo, "cast5") == 0)
        return "cast";
    return is_disablable(algo) ? algo : NULL;
}

static void scan_file(const char *path, char ***cmds, size_t *ncmds, size_t *cap)
{
    FILE *f = fopen(path, "rb");
    char line[4096];

    if (!f) {
        fprintf(stderr, "ossl_progsgen: cannot open '%s'\n", path);
        exit(1);
    }
    while (fgets(line, sizeof(line), f)) {
        const char *p = line;
        const char *start, *end;
        size_t len, i;
        char name[128];

        while (*p && isspace((unsigned char)*p))
            p++;
        if (strncmp(p, "int", 3) == 0 && isspace((unsigned char)p[3])) {
            p += 3;
            while (*p && isspace((unsigned char)*p))
                p++;
        }
        if (!(islower((unsigned char)*p) || *p == '_'))
            continue;
        start = p;
        while (*p && (islower((unsigned char)*p) || isdigit((unsigned char)*p) || *p == '_'))
            p++;
        end = p;
        if (end - start <= 5 || memcmp(end - 5, "_main", 5) != 0)
            continue;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p != '(')
            continue;
        p++;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (strncmp(p, "int", 3) != 0 || !isspace((unsigned char)p[3]))
            continue;
        p += 3;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (strncmp(p, "argc", 4) != 0)
            continue;
        p += 4;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p != ',')
            continue;

        len = (size_t)((end - 5) - start);
        if (len >= sizeof(name))
            continue;
        memcpy(name, start, len);
        name[len] = '\0';

        for (i = 0; i < *ncmds; i++) {
            if (strcmp((*cmds)[i], name) == 0)
                break;
        }
        if (i == *ncmds) {
            if (*ncmds == *cap) {
                *cap = *cap ? *cap * 2 : 64;
                *cmds = (char **)xrealloc(*cmds, *cap * sizeof(char *));
            }
            (*cmds)[(*ncmds)++] = xstrdup(name);
        }
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    int mode_h = 0;
    const char *out_path;
    char **cmds = NULL;
    size_t ncmds = 0, cap = 0, i;
    FILE *out;

    if (argc < 4 || (strcmp(argv[1], "-H") != 0 && strcmp(argv[1], "-C") != 0)) {
        fprintf(stderr, "Usage: %s <-H|-C> <output> <src1.c> [src2.c ...]\n", argv[0]);
        return 1;
    }
    mode_h = (strcmp(argv[1], "-H") == 0);
    out_path = argv[2];

    for (i = 3; i < (size_t)argc; i++)
        scan_file(argv[i], &cmds, &ncmds, &cap);

    safe_qsort(cmds, ncmds, sizeof(char *), cmp_str);

    out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "ossl_progsgen: cannot open '%s'\n", out_path);
        return 1;
    }

    if (mode_h) {
        fprintf(out,
            "/*\n"
            " * WARNING: do not edit!\n"
            " * Generated by ossl_progsgen\n"
            " *\n"
            " * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.\n"
            " *\n"
            " * Licensed under the Apache License 2.0 (the \"License\").  You may not use\n"
            " * this file except in compliance with the License.  You can obtain a copy\n"
            " * in the file LICENSE in the source distribution or at\n"
            " * https://www.openssl.org/source/license.html\n"
            " */\n\n"
            "#if !defined(OSSL_APPS_PROGS_H)\n"
            "#define OSSL_APPS_PROGS_H\n\n"
            "#include \"function.h\"\n\n");
        for (i = 0; i < ncmds; i++)
            fprintf(out, "extern int %s_main(int argc, char *argv[]);\n", cmds[i]);
        fprintf(out, "\n");
        for (i = 0; i < ncmds; i++)
            fprintf(out, "extern const OPTIONS %s_options[];\n", cmds[i]);
        fprintf(out, "\nextern FUNCTION functions[];\n\n#endif /* !defined(OSSL_APPS_PROGS_H) */\n");
    } else {
        static const char *const md_cmds[] = {
            "md2", "md4", "md5",
            "sha1", "sha224", "sha256", "sha384",
            "sha512", "sha512-224", "sha512-256",
            "sha3-224", "sha3-256", "sha3-384", "sha3-512",
            "shake128", "shake256",
            "mdc2", "rmd160", "blake2b512", "blake2s256",
            "sm3", NULL
        };
        static const char *const cipher_cmds[] = {
            "aes-128-cbc", "aes-128-ecb",
            "aes-192-cbc", "aes-192-ecb",
            "aes-256-cbc", "aes-256-ecb",
            "aria-128-cbc", "aria-128-cfb",
            "aria-128-ctr", "aria-128-ecb", "aria-128-ofb",
            "aria-128-cfb1", "aria-128-cfb8",
            "aria-192-cbc", "aria-192-cfb",
            "aria-192-ctr", "aria-192-ecb", "aria-192-ofb",
            "aria-192-cfb1", "aria-192-cfb8",
            "aria-256-cbc", "aria-256-cfb",
            "aria-256-ctr", "aria-256-ecb", "aria-256-ofb",
            "aria-256-cfb1", "aria-256-cfb8",
            "camellia-128-cbc", "camellia-128-ecb",
            "camellia-192-cbc", "camellia-192-ecb",
            "camellia-256-cbc", "camellia-256-ecb",
            "base64", "zlib", "brotli", "zstd",
            "des", "des3", "desx", "idea", "seed", "rc4", "rc4-40",
            "rc2", "bf", "cast", "rc5",
            "des-ecb", "des-ede", "des-ede3",
            "des-cbc", "des-ede-cbc", "des-ede3-cbc",
            "des-cfb", "des-ede-cfb", "des-ede3-cfb",
            "des-ofb", "des-ede-ofb", "des-ede3-ofb",
            "idea-cbc", "idea-ecb", "idea-cfb", "idea-ofb",
            "seed-cbc", "seed-ecb", "seed-cfb", "seed-ofb",
            "rc2-cbc", "rc2-ecb", "rc2-cfb", "rc2-ofb", "rc2-64-cbc", "rc2-40-cbc",
            "bf-cbc", "bf-ecb", "bf-cfb", "bf-ofb",
            "cast5-cbc", "cast5-ecb", "cast5-cfb", "cast5-ofb",
            "cast-cbc", "rc5-cbc", "rc5-ecb", "rc5-cfb", "rc5-ofb",
            "sm4-cbc", "sm4-ecb", "sm4-cfb", "sm4-ofb", "sm4-ctr",
            NULL
        };
        char up[64];

        fprintf(out,
            "/*\n"
            " * WARNING: do not edit!\n"
            " * Generated by ossl_progsgen\n"
            " *\n"
            " * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.\n"
            " *\n"
            " * Licensed under the Apache License 2.0 (the \"License\").  You may not use\n"
            " * this file except in compliance with the License.  You can obtain a copy\n"
            " * in the file LICENSE in the source distribution or at\n"
            " * https://www.openssl.org/source/license.html\n"
            " */\n\n"
            "#include \"progs.h\"\n\n"
            "FUNCTION functions[] = {\n");

        for (i = 0; i < ncmds; i++) {
            const char *cmd = cmds[i];
            const char *dis = cmd_disabler(cmd);
            if (strncmp(cmd, "s_", 2) == 0) {
                fprintf(out, "#ifndef OPENSSL_NO_SOCK\n"
                             "    {FT_general, \"%s\", %s_main, %s_options, NULL, NULL},\n"
                             "#endif\n", cmd, cmd, cmd);
            } else if (strcmp(cmd, "rsautl") == 0) {
                fprintf(out, "#if !defined(OPENSSL_NO_DEPRECATED_3_0)\n"
                             "    {FT_general, \"rsautl\", rsautl_main, rsautl_options, \"pkeyutl\", \"3.0\"},\n"
                             "#endif\n");
            } else if (is_disablable(cmd)) {
                to_upper_copy(cmd, up, sizeof(up));
                fprintf(out, "#ifndef OPENSSL_NO_%s\n"
                             "    {FT_general, \"%s\", %s_main, %s_options, NULL, NULL},\n"
                             "#endif\n", up, cmd, cmd, cmd);
            } else if (dis != NULL) {
                to_upper_copy(dis, up, sizeof(up));
                fprintf(out, "#ifndef OPENSSL_NO_%s\n"
                             "    {FT_general, \"%s\", %s_main, %s_options, NULL, NULL},\n"
                             "#endif\n", up, cmd, cmd, cmd);
            } else {
                fprintf(out, "    {FT_general, \"%s\", %s_main, %s_options, NULL, NULL},\n",
                        cmd, cmd, cmd);
            }
        }

        for (i = 0; md_cmds[i]; i++) {
            const char *cmd = md_cmds[i];
            const char *dis = md_disabler(cmd);
            if (is_disablable(cmd)) {
                to_upper_copy(cmd, up, sizeof(up));
                fprintf(out, "#ifndef OPENSSL_NO_%s\n"
                             "    {FT_md, \"%s\", dgst_main, NULL, NULL, NULL},\n"
                             "#endif\n", up, cmd);
            } else if (dis != NULL) {
                to_upper_copy(dis, up, sizeof(up));
                fprintf(out, "#ifndef OPENSSL_NO_%s\n"
                             "    {FT_md, \"%s\", dgst_main, NULL, NULL, NULL},\n"
                             "#endif\n", up, cmd);
            } else {
                fprintf(out, "    {FT_md, \"%s\", dgst_main, NULL, NULL, NULL},\n", cmd);
            }
        }

        for (i = 0; cipher_cmds[i]; i++) {
            const char *cmd = cipher_cmds[i];
            char algo_buf[64];
            const char *dis = cipher_disabler(cmd, algo_buf);
            if (dis != NULL) {
                to_upper_copy(dis, up, sizeof(up));
                fprintf(out, "#ifndef OPENSSL_NO_%s\n"
                             "    {FT_cipher, \"%s\", enc_main, enc_options, NULL, NULL},\n"
                             "#endif\n", up, cmd);
            } else {
                fprintf(out, "    {FT_cipher, \"%s\", enc_main, enc_options, NULL, NULL},\n", cmd);
            }
        }

        fprintf(out, "    {0, NULL, NULL, NULL, NULL, NULL}\n};\n");
    }

    if (safe_close_output(out, out_path) != 0)
        return 1;
    for (i = 0; i < ncmds; i++)
        free(cmds[i]);
    free(cmds);
    return 0;
}
