/*
 * Pure-C replacement for OpenSSL::stackhash template expansion.
 * Expands include/openssl/NAME.h.in -> include/openssl/NAME.h without Perl.
 */

#include "ossl_tool_common.h"

static void emit_stack_macros(StrBuf *out, const char *nametype,
                              const char *realtype, const char *plaintype)
{
    sb_printf(out,
        "SKM_DEFINE_STACK_OF_INTERNAL(%s, %s, %s)\n"
        "#define sk_%s_num(sk) OPENSSL_sk_num(ossl_check_const_%s_sk_type(sk))\n"
        "#define sk_%s_value(sk, idx) ((%s *)OPENSSL_sk_value(ossl_check_const_%s_sk_type(sk), (idx)))\n"
        "#define sk_%s_new(cmp) \\\n"
        "    ((STACK_OF(%s) *)OPENSSL_sk_set_thunks( \\\n"
        "        OPENSSL_sk_set_copy_thunks( \\\n"
        "            OPENSSL_sk_set_cmp_thunks( \\\n"
        "                OPENSSL_sk_new(ossl_check_%s_compfunc_type(cmp)), \\\n"
        "                sk_%s_cmpfunc_thunk), \\\n"
        "            sk_%s_copyfunc_thunk), \\\n"
        "        sk_%s_freefunc_thunk))\n"
        "#define sk_%s_new_null() \\\n"
        "    ((STACK_OF(%s) *)OPENSSL_sk_set_thunks( \\\n"
        "        OPENSSL_sk_set_copy_thunks( \\\n"
        "            OPENSSL_sk_set_cmp_thunks( \\\n"
        "                OPENSSL_sk_new_null(), \\\n"
        "                sk_%s_cmpfunc_thunk), \\\n"
        "            sk_%s_copyfunc_thunk), \\\n"
        "        sk_%s_freefunc_thunk))\n"
        "#define sk_%s_new_reserve(cmp, n) \\\n"
        "    ((STACK_OF(%s) *)OPENSSL_sk_set_thunks( \\\n"
        "        OPENSSL_sk_set_copy_thunks( \\\n"
        "            OPENSSL_sk_set_cmp_thunks( \\\n"
        "                OPENSSL_sk_new_reserve(ossl_check_%s_compfunc_type(cmp), (n)), \\\n"
        "                sk_%s_cmpfunc_thunk), \\\n"
        "            sk_%s_copyfunc_thunk), \\\n"
        "        sk_%s_freefunc_thunk))\n"
        "#define sk_%s_reserve(sk, n) OPENSSL_sk_reserve(ossl_check_%s_sk_type(sk), (n))\n"
        "#define sk_%s_free(sk) OPENSSL_sk_free(ossl_check_%s_sk_type(sk))\n"
        "#define sk_%s_zero(sk) OPENSSL_sk_zero(ossl_check_%s_sk_type(sk))\n"
        "#define sk_%s_delete(sk, i) ((%s *)OPENSSL_sk_delete(ossl_check_%s_sk_type(sk), (i)))\n"
        "#define sk_%s_delete_ptr(sk, ptr) ((%s *)OPENSSL_sk_delete_ptr(ossl_check_%s_sk_type(sk), ossl_check_%s_type(ptr)))\n"
        "#define sk_%s_push(sk, ptr) OPENSSL_sk_push(ossl_check_%s_sk_type(sk), ossl_check_%s_type(ptr))\n"
        "#define sk_%s_unshift(sk, ptr) OPENSSL_sk_unshift(ossl_check_%s_sk_type(sk), ossl_check_%s_type(ptr))\n"
        "#define sk_%s_pop(sk) ((%s *)OPENSSL_sk_pop(ossl_check_%s_sk_type(sk)))\n"
        "#define sk_%s_shift(sk) ((%s *)OPENSSL_sk_shift(ossl_check_%s_sk_type(sk)))\n"
        "#define sk_%s_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_%s_sk_type(sk), ossl_check_%s_freefunc_type(freefunc))\n"
        "#define sk_%s_insert(sk, ptr, idx) OPENSSL_sk_insert(ossl_check_%s_sk_type(sk), ossl_check_%s_type(ptr), (idx))\n"
        "#define sk_%s_set(sk, idx, ptr) ((%s *)OPENSSL_sk_set(ossl_check_%s_sk_type(sk), (idx), ossl_check_%s_type(ptr)))\n"
        "#define sk_%s_find(sk, ptr) OPENSSL_sk_find(ossl_check_const_%s_sk_type(sk), ossl_check_%s_type(ptr))\n"
        "#define sk_%s_find_ex(sk, ptr) OPENSSL_sk_find_ex(ossl_check_const_%s_sk_type(sk), ossl_check_%s_type(ptr))\n"
        "#define sk_%s_find_all(sk, ptr, pnum) OPENSSL_sk_find_all(ossl_check_const_%s_sk_type(sk), ossl_check_%s_type(ptr), pnum)\n"
        "#define sk_%s_sort(sk) OPENSSL_sk_sort(ossl_check_%s_sk_type(sk))\n"
        "#define sk_%s_is_sorted(sk) OPENSSL_sk_is_sorted(ossl_check_const_%s_sk_type(sk))\n"
        "#define sk_%s_dup(sk) \\\n"
        "    ((STACK_OF(%s) *)OPENSSL_sk_set_thunks( \\\n"
        "        OPENSSL_sk_set_copy_thunks( \\\n"
        "            OPENSSL_sk_set_cmp_thunks( \\\n"
        "                OPENSSL_sk_dup(ossl_check_const_%s_sk_type(sk)), \\\n"
        "                sk_%s_cmpfunc_thunk), \\\n"
        "            sk_%s_copyfunc_thunk), \\\n"
        "        sk_%s_freefunc_thunk))\n"
        "#define sk_%s_deep_copy(sk, copyfunc, freefunc) \\\n"
        "    ((STACK_OF(%s) *)OPENSSL_sk_set_thunks( \\\n"
        "        OPENSSL_sk_set_copy_thunks( \\\n"
        "            OPENSSL_sk_set_cmp_thunks( \\\n"
        "                OPENSSL_sk_deep_copy( \\\n"
        "                    ossl_check_const_%s_sk_type(sk), \\\n"
        "                    ossl_check_%s_copyfunc_type(copyfunc), \\\n"
        "                    ossl_check_%s_freefunc_type(freefunc)), \\\n"
        "                sk_%s_cmpfunc_thunk), \\\n"
        "            sk_%s_copyfunc_thunk), \\\n"
        "        sk_%s_freefunc_thunk))\n"
        "#define sk_%s_set_cmp_func(sk, cmp) ((sk_%s_compfunc)OPENSSL_sk_set_cmp_func(ossl_check_%s_sk_type(sk), ossl_check_%s_compfunc_type(cmp)))\n",
        nametype, realtype, plaintype,
        nametype, nametype,
        nametype, realtype, nametype,
        nametype, nametype, nametype, nametype, nametype, nametype,
        nametype, nametype, nametype, nametype, nametype,
        nametype, nametype, nametype, nametype, nametype, nametype,
        nametype, nametype,
        nametype, nametype,
        nametype, nametype,
        nametype, realtype, nametype,
        nametype, realtype, nametype, nametype,
        nametype, nametype, nametype,
        nametype, nametype, nametype,
        nametype, realtype, nametype,
        nametype, realtype, nametype,
        nametype, nametype, nametype,
        nametype, nametype, nametype,
        nametype, realtype, nametype, nametype,
        nametype, nametype, nametype,
        nametype, nametype, nametype,
        nametype, nametype, nametype,
        nametype, nametype,
        nametype, nametype,
        nametype, nametype, nametype, nametype, nametype, nametype,
        nametype, nametype, nametype, nametype, nametype, nametype, nametype, nametype,
        nametype, nametype, nametype, nametype);
}

static void emit_lhash_macros(StrBuf *out, const char *t)
{
    sb_printf(out,
        "DEFINE_LHASH_OF_INTERNAL(%s);\n"
        "#define lh_%s_new(hfn, cmp) ((LHASH_OF(%s) *)OPENSSL_LH_set_thunks(OPENSSL_LH_new(ossl_check_%s_lh_hashfunc_type(hfn), ossl_check_%s_lh_compfunc_type(cmp)), lh_%s_hash_thunk, lh_%s_comp_thunk, lh_%s_doall_thunk, lh_%s_doall_arg_thunk))\n"
        "#define lh_%s_free(lh) OPENSSL_LH_free(ossl_check_%s_lh_type(lh))\n"
        "#define lh_%s_flush(lh) OPENSSL_LH_flush(ossl_check_%s_lh_type(lh))\n"
        "#define lh_%s_insert(lh, ptr) ((%s *)OPENSSL_LH_insert(ossl_check_%s_lh_type(lh), ossl_check_%s_lh_plain_type(ptr)))\n"
        "#define lh_%s_delete(lh, ptr) ((%s *)OPENSSL_LH_delete(ossl_check_%s_lh_type(lh), ossl_check_const_%s_lh_plain_type(ptr)))\n"
        "#define lh_%s_retrieve(lh, ptr) ((%s *)OPENSSL_LH_retrieve(ossl_check_%s_lh_type(lh), ossl_check_const_%s_lh_plain_type(ptr)))\n"
        "#define lh_%s_error(lh) OPENSSL_LH_error(ossl_check_%s_lh_type(lh))\n"
        "#define lh_%s_num_items(lh) OPENSSL_LH_num_items(ossl_check_%s_lh_type(lh))\n"
        "#define lh_%s_node_stats_bio(lh, out) OPENSSL_LH_node_stats_bio(ossl_check_const_%s_lh_type(lh), out)\n"
        "#define lh_%s_node_usage_stats_bio(lh, out) OPENSSL_LH_node_usage_stats_bio(ossl_check_const_%s_lh_type(lh), out)\n"
        "#define lh_%s_stats_bio(lh, out) OPENSSL_LH_stats_bio(ossl_check_const_%s_lh_type(lh), out)\n"
        "#define lh_%s_get_down_load(lh) OPENSSL_LH_get_down_load(ossl_check_%s_lh_type(lh))\n"
        "#define lh_%s_set_down_load(lh, dl) OPENSSL_LH_set_down_load(ossl_check_%s_lh_type(lh), dl)\n"
        "#define lh_%s_doall(lh, dfn) OPENSSL_LH_doall(ossl_check_%s_lh_type(lh), ossl_check_%s_lh_doallfunc_type(dfn))\n",
        t,
        t, t, t, t, t, t, t, t,
        t, t,
        t, t,
        t, t, t, t,
        t, t, t, t,
        t, t, t, t,
        t, t,
        t, t,
        t, t,
        t, t,
        t, t,
        t, t,
        t, t,
        t, t, t);
}

static int parse_quoted_arg(const char **pp, char *dst, size_t dst_sz)
{
    const char *p = *pp;
    char quote;
    size_t n = 0;

    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != '(')
        return 0;
    p++;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != '"' && *p != '\'')
        return 0;
    quote = *p++;
    while (*p && *p != quote) {
        if (n + 1 >= dst_sz)
            return 0;
        dst[n++] = *p++;
    }
    if (*p != quote || n == 0)
        return 0;
    p++;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != ')')
        return 0;
    p++;
    dst[n] = '\0';
    *pp = p;
    return 1;
}

static int parse_empty_parens(const char **pp)
{
    const char *p = *pp;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != '(')
        return 0;
    p++;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != ')')
        return 0;
    *pp = p + 1;
    return 1;
}

static int process_block(const char *block, size_t len, StrBuf *out, void *ctx)
{
    const char *in_path = (const char *)ctx;
    char *tmp = xstrndup(block, len);
    const char *p;

    if (strstr(tmp, "autowarntext") != NULL) {
        sb_printf(out, "WARNING: do not edit!\n * Generated by ossl_stackhash from %s", in_path);
        free(tmp);
        return 1;
    }

    p = tmp;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == '.' || *p == ';'))
            p++;
        if (*p == '#') {
            while (*p && *p != '\n')
                p++;
            continue;
        }
        if (!*p)
            break;
        if (strncmp(p, "use ", 4) == 0) {
            const char *semi = strchr(p, ';');
            if (!semi)
                break;
            p = semi + 1;
            continue;
        }
        if (strncmp(p, "generate_stack_macros", 21) == 0 && !isalnum((unsigned char)p[21]) && p[21] != '_') {
            char arg[128];
            p += 21;
            if (!parse_quoted_arg(&p, arg, sizeof(arg))) {
                fprintf(stderr, "ossl_stackhash: bad generate_stack_macros call in %s\n", in_path);
                free(tmp);
                return 0;
            }
            emit_stack_macros(out, arg, arg, arg);
        } else if (strncmp(p, "generate_const_stack_macros", 27) == 0 && !isalnum((unsigned char)p[27]) && p[27] != '_') {
            char arg[128], realt[160];
            p += 27;
            if (!parse_quoted_arg(&p, arg, sizeof(arg))) {
                fprintf(stderr, "ossl_stackhash: bad generate_const_stack_macros call in %s\n", in_path);
                free(tmp);
                return 0;
            }
            snprintf(realt, sizeof(realt), "const %s", arg);
            emit_stack_macros(out, arg, realt, arg);
        } else if (strncmp(p, "generate_lhash_macros", 21) == 0 && !isalnum((unsigned char)p[21]) && p[21] != '_') {
            char arg[128];
            p += 21;
            if (!parse_quoted_arg(&p, arg, sizeof(arg))) {
                fprintf(stderr, "ossl_stackhash: bad generate_lhash_macros call in %s\n", in_path);
                free(tmp);
                return 0;
            }
            emit_lhash_macros(out, arg);
        } else if (strncmp(p, "generate_stack_string_macros", 28) == 0 && !isalnum((unsigned char)p[28]) && p[28] != '_') {
            p += 28;
            if (!parse_empty_parens(&p)) {
                free(tmp);
                return 0;
            }
            emit_stack_macros(out, "OPENSSL_STRING", "char", "char");
        } else if (strncmp(p, "generate_stack_const_string_macros", 34) == 0 && !isalnum((unsigned char)p[34]) && p[34] != '_') {
            p += 34;
            if (!parse_empty_parens(&p)) {
                free(tmp);
                return 0;
            }
            emit_stack_macros(out, "OPENSSL_CSTRING", "const char", "char");
        } else if (strncmp(p, "generate_stack_block_macros", 27) == 0 && !isalnum((unsigned char)p[27]) && p[27] != '_') {
            p += 27;
            if (!parse_empty_parens(&p)) {
                free(tmp);
                return 0;
            }
            emit_stack_macros(out, "OPENSSL_BLOCK", "void", "void");
        } else {
            fprintf(stderr, "ossl_stackhash: unrecognized directive in %s: %.60s\n", in_path, p);
            free(tmp);
            return 0;
        }
    }

    free(tmp);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input.h.in> <output.h>\n", argv[0]);
        return 1;
    }
    return expand_template_file(argv[1], argv[2], process_block, argv[1]) == 0 ? 0 : 1;
}
