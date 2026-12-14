# OpenSSL assembly selection and build-time perlasm generation.
# Generates .asm/.S files out-of-tree into ${PROJECT_BINARY_DIR}/asm/ from
# OpenSSL's in-tree crypto/*/asm/*.pl scripts when Perl and a compatible
# assembler (NASM or GAS) are available; falls back cleanly to portable C
# (OPENSSL_NO_ASM, zero Perl required) otherwise.

include(CheckLanguage)

set(OPENSSL_ASM_ACTIVE FALSE)
set(OPENSSL_ASM_FLAVOR "")
set(OPENSSL_PERLASM_SCHEME "")
set(OPENSSL_PERLASM_EXTRA_ARGS "")
set(OPENSSL_PERLASM_ENV "")
set(OPENSSL_ASM_DIR "${PROJECT_BINARY_DIR}/asm")
set(OPENSSL_ASM_EXT "")
set(OPENSSL_ASM_DEFINES "")
set(OPENSSL_ASM_SOURCES "")
set(OPENSSL_ASM_C_SOURCES "")
set(OPENSSL_ASM_UPLINK_SOURCES "")

# Native path for $ENV{CC} inside Perl backticks (Windows cmd.exe splits on '/')
file(TO_NATIVE_PATH "${CMAKE_C_COMPILER}" _ossl_perlasm_cc)
if(_ossl_perlasm_cc MATCHES " ")
    set(_ossl_perlasm_cc "\"${_ossl_perlasm_cc}\"")
endif()

if(OPENSSL_ENABLE_ASM AND NOT OPENSSL_IS_VMS)
    find_package(Perl QUIET)
    if(NOT PERL_FOUND)
        message(STATUS "OpenSSL: Perl not found; falling back to portable C (OPENSSL_NO_ASM)")
    elseif(OPENSSL_ARCH STREQUAL "x86_64")
        if(MSVC)
            check_language(ASM_NASM)
            if(CMAKE_ASM_NASM_COMPILER)
                enable_language(ASM_NASM)
                set(OPENSSL_ASM_FLAVOR "x86_64-nasm")
                set(OPENSSL_PERLASM_SCHEME "nasm")
                set(OPENSSL_PERLASM_ENV "ASM=nasm" "CC=rem")
                set(OPENSSL_ASM_EXT ".asm")
                set(OPENSSL_ASM_ACTIVE TRUE)
                set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -Ox -DNEAR")
            else()
                message(STATUS "OpenSSL: NASM not found; falling back to portable C (OPENSSL_NO_ASM)")
            endif()
        elseif(MINGW OR CYGWIN)
            enable_language(ASM)
            set(OPENSSL_ASM_FLAVOR "x86_64-mingw64")
            set(OPENSSL_PERLASM_SCHEME "mingw64")
            set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
            set(OPENSSL_ASM_EXT ".S")
            set(OPENSSL_ASM_ACTIVE TRUE)
        elseif(APPLE)
            enable_language(ASM)
            set(OPENSSL_ASM_FLAVOR "x86_64-macosx")
            set(OPENSSL_PERLASM_SCHEME "macosx")
            set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
            set(OPENSSL_ASM_EXT ".S")
            set(OPENSSL_ASM_ACTIVE TRUE)
        else()
            enable_language(ASM)
            set(OPENSSL_ASM_FLAVOR "x86_64-elf")
            set(OPENSSL_PERLASM_SCHEME "elf")
            set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
            set(OPENSSL_ASM_EXT ".S")
            set(OPENSSL_ASM_ACTIVE TRUE)
        endif()

    elseif(OPENSSL_ARCH STREQUAL "x86")
        if(MSVC)
            check_language(ASM_NASM)
            if(CMAKE_ASM_NASM_COMPILER)
                enable_language(ASM_NASM)
                set(OPENSSL_ASM_FLAVOR "x86-win32n")
                set(OPENSSL_PERLASM_SCHEME "win32n")
                set(OPENSSL_PERLASM_ENV "ASM=nasm" "CC=rem")
                if(OPENSSL_ENABLE_SSE2)
                    list(APPEND OPENSSL_PERLASM_EXTRA_ARGS "-DOPENSSL_IA32_SSE2")
                endif()
                set(OPENSSL_ASM_EXT ".asm")
                set(OPENSSL_ASM_ACTIVE TRUE)
                set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -Ox -DNEAR")
            else()
                message(STATUS "OpenSSL: NASM not found; falling back to portable C (OPENSSL_NO_ASM)")
            endif()
        elseif(NOT APPLE AND NOT MINGW AND NOT CYGWIN AND NOT ANDROID)
            enable_language(ASM)
            set(OPENSSL_ASM_FLAVOR "x86-elf")
            set(OPENSSL_PERLASM_SCHEME "elf")
            set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
            if(OPENSSL_ENABLE_PIC)
                list(APPEND OPENSSL_PERLASM_EXTRA_ARGS "-fPIC")
            endif()
            if(OPENSSL_ENABLE_SSE2)
                list(APPEND OPENSSL_PERLASM_EXTRA_ARGS "-DOPENSSL_IA32_SSE2")
            endif()
            set(OPENSSL_ASM_EXT ".S")
            set(OPENSSL_ASM_ACTIVE TRUE)
        endif()

    elseif(OPENSSL_ARCH STREQUAL "aarch64")
        if(APPLE)
            enable_language(ASM)
            set(OPENSSL_ASM_FLAVOR "aarch64-ios64")
            set(OPENSSL_PERLASM_SCHEME "ios64")
            set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
            set(OPENSSL_ASM_EXT ".S")
            set(OPENSSL_ASM_ACTIVE TRUE)
        elseif(WIN32)
            # aarch64-win64 perlasm emits GAS syntax (.S); only Clang/MinGW assemble it
            if(NOT MSVC OR CMAKE_C_COMPILER_ID MATCHES "Clang")
                check_language(ASM)
                if(CMAKE_ASM_COMPILER)
                    enable_language(ASM)
                    set(OPENSSL_ASM_FLAVOR "aarch64-win64")
                    set(OPENSSL_PERLASM_SCHEME "win64")
                    set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
                    set(OPENSSL_ASM_EXT ".S")
                    set(OPENSSL_ASM_ACTIVE TRUE)
                endif()
            endif()
        else()
            enable_language(ASM)
            set(OPENSSL_ASM_FLAVOR "aarch64-linux64")
            set(OPENSSL_PERLASM_SCHEME "linux64")
            set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
            set(OPENSSL_ASM_EXT ".S")
            set(OPENSSL_ASM_ACTIVE TRUE)
        endif()

    elseif(OPENSSL_ARCH STREQUAL "armv4" AND NOT WIN32 AND NOT APPLE)
        enable_language(ASM)
        set(OPENSSL_ASM_FLAVOR "armv4-linux32")
        set(OPENSSL_PERLASM_SCHEME "linux32")
        set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
        set(OPENSSL_ASM_EXT ".S")
        set(OPENSSL_ASM_ACTIVE TRUE)

    elseif(OPENSSL_ARCH STREQUAL "ppc64le" AND NOT APPLE AND NOT CMAKE_SYSTEM_NAME STREQUAL "AIX")
        enable_language(ASM)
        set(OPENSSL_ASM_FLAVOR "ppc64-linux64le")
        set(OPENSSL_PERLASM_SCHEME "linux64le")
        set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
        set(OPENSSL_ASM_EXT ".S")
        set(OPENSSL_ASM_ACTIVE TRUE)

    elseif(OPENSSL_ARCH STREQUAL "riscv64")
        enable_language(ASM)
        set(OPENSSL_ASM_FLAVOR "riscv64-linux64")
        set(OPENSSL_PERLASM_SCHEME "linux64")
        set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
        set(OPENSSL_ASM_EXT ".S")
        set(OPENSSL_ASM_ACTIVE TRUE)

    elseif(OPENSSL_ARCH STREQUAL "s390x")
        enable_language(ASM)
        set(OPENSSL_ASM_FLAVOR "s390x-64")
        set(OPENSSL_PERLASM_SCHEME "64")
        set(OPENSSL_PERLASM_ENV "CC=${_ossl_perlasm_cc}")
        set(OPENSSL_ASM_EXT ".S")
        set(OPENSSL_ASM_ACTIVE TRUE)
    endif()
endif()

if(NOT OPENSSL_ASM_ACTIVE)
    # Ensure configuration.h gets OPENSSL_NO_ASM, and disable UPLINK when its asm stub is unavailable
    set(OPENSSL_ENABLE_ASM OFF)
    if(OPENSSL_ENABLE_UPLINK)
        set(OPENSSL_ENABLE_UPLINK OFF)
        set(OPENSSL_UPLINK_ARCH "")
    endif()
    if(OPENSSL_ARCH STREQUAL "riscv64")
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_AES_CONST_TIME)
    endif()
    return()
endif()

# Non-executable stack for ELF assemblers
if(NOT WIN32 AND NOT APPLE)
    check_c_compiler_flag("-Wa,--noexecstack" OPENSSL_HAVE_NOEXECSTACK)
    if(OPENSSL_HAVE_NOEXECSTACK)
        set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -Wa,--noexecstack")
    endif()
endif()

file(MAKE_DIRECTORY "${OPENSSL_ASM_DIR}")
set(_ossl_all_generated_asm "")

# Helper: register an out-of-tree perlasm generation rule and append the output path
function(openssl_perlasm _list_var _script_rel _out_base)
    set(_script "${PROJECT_SOURCE_DIR}/${_script_rel}")
    set(_out "${OPENSSL_ASM_DIR}/${_out_base}${OPENSSL_ASM_EXT}")
    set(_cmd "${PERL_EXECUTABLE}" "${_script}" "${OPENSSL_PERLASM_SCHEME}" ${OPENSSL_PERLASM_EXTRA_ARGS} ${ARGN} "${_out}")
    if(OPENSSL_PERLASM_ENV)
        set(_cmd "${CMAKE_COMMAND}" -E env ${OPENSSL_PERLASM_ENV} ${_cmd})
    endif()
    add_custom_command(
        OUTPUT "${_out}"
        COMMAND ${_cmd}
        DEPENDS "${_script}"
        COMMENT "Generating asm/${_out_base}${OPENSSL_ASM_EXT}"
        VERBATIM
    )
    set_source_files_properties("${_out}" PROPERTIES GENERATED TRUE)
    set(_cur "${${_list_var}}")
    list(APPEND _cur "${_out}")
    set(${_list_var} "${_cur}" PARENT_SCOPE)
    set(_all "${_ossl_all_generated_asm}")
    list(APPEND _all "${_out}")
    set(_ossl_all_generated_asm "${_all}" PARENT_SCOPE)
endfunction()

# ============================================================================
# Populate perlasm rules, assembly sources, & compile defines per architecture
# ============================================================================
if(OPENSSL_ARCH STREQUAL "x86_64")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        AES_ASM
        VPAES_ASM
        BSAES_ASM
        OPENSSL_BN_ASM_MONT
        OPENSSL_BN_ASM_MONT5
        OPENSSL_BN_ASM_GF2m
        GHASH_ASM
        SHA1_ASM
        SHA256_ASM
        SHA512_ASM
        KECCAK1600_ASM
    )
    if(OPENSSL_ENABLE_SSE2)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_IA32_SSE2)
    endif()

    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/x86_64cpuid.pl x86_64cpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-x86_64.pl aes-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/vpaes-x86_64.pl vpaes-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/bsaes-x86_64.pl bsaes-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesni-x86_64.pl aesni-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesni-sha1-x86_64.pl aesni-sha1-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesni-sha256-x86_64.pl aesni-sha256-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesni-mb-x86_64.pl aesni-mb-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesni-xts-avx512.pl aesni-xts-avx512)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-cfb-avx512.pl aes-cfb-avx512)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-vaes-x86_64.pl aes-vaes-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/x86_64-mont.pl x86_64-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/x86_64-mont5.pl x86_64-mont5)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/x86_64-gf2m.pl x86_64-gf2m)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-x86_64.pl rsaz-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-avx2.pl rsaz-avx2)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-2k-avx512.pl rsaz-2k-avx512)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-3k-avx512.pl rsaz-3k-avx512)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-4k-avx512.pl rsaz-4k-avx512)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-2k-avxifma.pl rsaz-2k-avxifma)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-3k-avxifma.pl rsaz-3k-avxifma)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/rsaz-4k-avxifma.pl rsaz-4k-avxifma)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-x86_64.pl ghash-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/aesni-gcm-x86_64.pl aesni-gcm-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/aes-gcm-avx512.pl aes-gcm-avx512)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-x86_64.pl sha1-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-x86_64.pl sha256-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-x86_64.pl sha512-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-mb-x86_64.pl sha1-mb-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha256-mb-x86_64.pl sha256-mb-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/keccak1600-x86_64.pl keccak1600-x86_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/keccak1600x4-avx512vl.pl keccak1600x4-avx512vl)

    list(APPEND OPENSSL_ASM_C_SOURCES
        crypto/bn/rsaz_exp.c
        crypto/bn/rsaz_exp_x2.c
        crypto/sha/sha3_x4_avx512vl.c
    )
    if(MSVC)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/bn/bn_asm.c)
    else()
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/bn/asm/x86_64-gcc.c)
    endif()
    if(OPENSSL_ENABLE_CAMELLIA)
        list(APPEND OPENSSL_ASM_DEFINES CMLL_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/camellia/asm/cmll-x86_64.pl cmll-x86_64)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/camellia/cmll_misc.c)
    endif()
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-x86_64.pl chacha-x86_64)
    endif()
    if(OPENSSL_ENABLE_EC)
        list(APPEND OPENSSL_ASM_DEFINES ECP_NISTZ256_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistz256-x86_64.pl ecp_nistz256-x86_64)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_nistz256.c)
    endif()
    if(OPENSSL_ENABLE_ECX)
        list(APPEND OPENSSL_ASM_DEFINES X25519_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/x25519-x86_64.pl x25519-x86_64)
    endif()
    if(OPENSSL_ENABLE_MD5)
        list(APPEND OPENSSL_ASM_DEFINES MD5_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/md5/asm/md5-x86_64.pl md5-x86_64)
    endif()
    if(OPENSSL_ENABLE_ML_DSA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ml_dsa/asm/ml_dsa_ntt-x86_64.pl ml_dsa_ntt-x86_64)
    endif()
    if(OPENSSL_ENABLE_ML_KEM)
        list(APPEND OPENSSL_ASM_DEFINES MLKEM_AVX2_X86_64_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ml_kem/asm/ml_kem_avx2.pl ml_kem_avx2)
    endif()
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND OPENSSL_ASM_DEFINES POLY1305_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-x86_64.pl poly1305-x86_64)
    endif()
    if(OPENSSL_ENABLE_RC4)
        list(APPEND OPENSSL_ASM_DEFINES RC4_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/rc4/asm/rc4-x86_64.pl rc4-x86_64)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/rc4/asm/rc4-md5-x86_64.pl rc4-md5-x86_64)
    endif()
    if(OPENSSL_ENABLE_SM3)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_SM3_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm3/asm/sm3-x86_64.pl sm3-x86_64)
    endif()
    if(OPENSSL_ENABLE_SM4)
        list(APPEND OPENSSL_ASM_DEFINES SM4_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm4/asm/sm4-x86_64.pl sm4-x86_64)
    endif()
    if(OPENSSL_ENABLE_WHIRLPOOL)
        list(APPEND OPENSSL_ASM_DEFINES WHIRLPOOL_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/whrlpool/asm/wp-x86_64.pl wp-x86_64)
    endif()
    if(OPENSSL_UPLINK_ARCH STREQUAL "x86_64")
        openssl_perlasm(OPENSSL_ASM_UPLINK_SOURCES ms/uplink-x86_64.pl uplink-x86_64)
    endif()

elseif(OPENSSL_ARCH STREQUAL "x86")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        AES_ASM
        VPAES_ASM
        OPENSSL_BN_ASM_PART_WORDS
        OPENSSL_BN_ASM_MONT
        OPENSSL_BN_ASM_GF2m
        GHASH_ASM
        SHA1_ASM
        SHA256_ASM
        SHA512_ASM
    )
    if(OPENSSL_ENABLE_SSE2)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_IA32_SSE2)
    endif()

    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/x86cpuid.pl x86cpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-586.pl aes-586)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/vpaes-x86.pl vpaes-x86)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesni-x86.pl aesni-x86)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/bn-586.pl bn-586)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/co-586.pl co-586)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/x86-mont.pl x86-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/x86-gf2m.pl x86-gf2m)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-x86.pl ghash-x86)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-586.pl sha1-586)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha256-586.pl sha256-586)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-586.pl sha512-586)

    if(OPENSSL_ENABLE_BF)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bf/asm/bf-586.pl bf-586)
    endif()
    if(OPENSSL_ENABLE_CAMELLIA)
        list(APPEND OPENSSL_ASM_DEFINES CMLL_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/camellia/asm/cmll-x86.pl cmll-x86)
    endif()
    if(OPENSSL_ENABLE_CAST AND NOT OPENSSL_ENABLE_PIC)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/cast/asm/cast-586.pl cast-586)
        set(OPENSSL_X86_CAST_ASM TRUE)
    endif()
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-x86.pl chacha-x86)
    endif()
    if(OPENSSL_ENABLE_DES)
        list(APPEND OPENSSL_ASM_DEFINES DES_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/des/asm/des-586.pl des-586)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/des/asm/crypt586.pl crypt586)
    endif()
    if(OPENSSL_ENABLE_EC)
        list(APPEND OPENSSL_ASM_DEFINES ECP_NISTZ256_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistz256-x86.pl ecp_nistz256-x86)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_nistz256.c)
    endif()
    if(OPENSSL_ENABLE_MD5)
        list(APPEND OPENSSL_ASM_DEFINES MD5_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/md5/asm/md5-586.pl md5-586)
    endif()
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND OPENSSL_ASM_DEFINES POLY1305_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-x86.pl poly1305-x86)
    endif()
    if(OPENSSL_ENABLE_RC4)
        list(APPEND OPENSSL_ASM_DEFINES RC4_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/rc4/asm/rc4-586.pl rc4-586)
    endif()
    if(OPENSSL_ENABLE_RC5)
        list(APPEND OPENSSL_ASM_DEFINES RC5_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/rc5/asm/rc5-586.pl rc5-586)
    endif()
    if(OPENSSL_ENABLE_RMD160)
        list(APPEND OPENSSL_ASM_DEFINES RMD160_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ripemd/asm/rmd-586.pl rmd-586)
    endif()
    if(OPENSSL_ENABLE_WHIRLPOOL)
        list(APPEND OPENSSL_ASM_DEFINES WHIRLPOOL_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/whrlpool/asm/wp-mmx.pl wp-mmx)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/whrlpool/wp_block.c)
    endif()
    if(OPENSSL_UPLINK_ARCH STREQUAL "x86" OR OPENSSL_UPLINK_ARCH STREQUAL "common")
        openssl_perlasm(OPENSSL_ASM_UPLINK_SOURCES ms/uplink-x86.pl uplink-x86)
    endif()

elseif(OPENSSL_ARCH STREQUAL "aarch64")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        BSAES_ASM
        VPAES_ASM
        OPENSSL_BN_ASM_MONT
        SHA1_ASM
        SHA256_ASM
        SHA512_ASM
        KECCAK1600_ASM
    )
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/arm64cpuid.pl arm64cpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesv8-armx.pl aesv8-armx)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/bsaes-armv8.pl bsaes-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/vpaes-armv8.pl vpaes-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-sha1-armv8.pl aes-sha1-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-sha256-armv8.pl aes-sha256-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-sha512-armv8.pl aes-sha512-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/armv8-mont.pl armv8-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghashv8-armx.pl ghashv8-armx)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/aes-gcm-armv8_64.pl aes-gcm-armv8_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/aes-gcm-armv8-unroll8_64.pl aes-gcm-armv8-unroll8_64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-armv8.pl sha1-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-armv8.pl sha256-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-armv8.pl sha512-armv8)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/keccak1600-armv8.pl keccak1600-armv8)

    list(APPEND OPENSSL_ASM_C_SOURCES
        crypto/armcap.c
        crypto/aes/aes_core.c
        crypto/aes/aes_cbc.c
        crypto/bn/bn_asm.c
    )
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-armv8.pl chacha-armv8)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-armv8-sve.pl chacha-armv8-sve)
    endif()
    if(OPENSSL_ENABLE_EC)
        list(APPEND OPENSSL_ASM_DEFINES ECP_NISTZ256_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistz256-armv8.pl ecp_nistz256-armv8)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_nistz256.c)
        if(OPENSSL_ENABLE_SM2)
            list(APPEND OPENSSL_ASM_DEFINES ECP_SM2P256_ASM)
            openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_sm2p256-armv8.pl ecp_sm2p256-armv8)
            list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_sm2p256.c)
            if(OPENSSL_ENABLE_SM2_PRECOMP)
                list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_sm2p256_table.c)
            endif()
        endif()
    endif()
    if(OPENSSL_ENABLE_MD5)
        list(APPEND OPENSSL_ASM_DEFINES MD5_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/md5/asm/md5-aarch64.pl md5-aarch64)
    endif()
    if(OPENSSL_ENABLE_ML_DSA)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_ML_DSA_AARCH64)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ml_dsa/asm/ml_dsa_ntt-armv8.pl ml_dsa_ntt-armv8)
    endif()
    if(OPENSSL_ENABLE_ML_KEM)
        list(APPEND OPENSSL_ASM_DEFINES MLKEM_NTT_ARMV8_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ml_kem/asm/mlkem-armv8.pl mlkem-armv8)
    endif()
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND OPENSSL_ASM_DEFINES POLY1305_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-armv8.pl poly1305-armv8)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-armv9-sve2.pl poly1305-armv9-sve2)
    endif()
    if(OPENSSL_ENABLE_SM3)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_SM3_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm3/asm/sm3-armv8.pl sm3-armv8)
    endif()
    if(OPENSSL_ENABLE_SM4)
        list(APPEND OPENSSL_ASM_DEFINES SM4_ASM VPSM4_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm4/asm/sm4-armv8.pl sm4-armv8)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm4/asm/vpsm4-armv8.pl vpsm4-armv8)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm4/asm/vpsm4_ex-armv8.pl vpsm4_ex-armv8)
    endif()

elseif(OPENSSL_ARCH STREQUAL "armv4")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        AES_ASM
        BSAES_ASM
        OPENSSL_BN_ASM_MONT
        GHASH_ASM
        SHA1_ASM
        SHA256_ASM
        SHA512_ASM
        KECCAK1600_ASM
    )
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/armv4cpuid.pl armv4cpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-armv4.pl aes-armv4)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/bsaes-armv7.pl bsaes-armv7)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesv8-armx.pl aesv8-armx)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/armv4-mont.pl armv4-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-armv4.pl ghash-armv4)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghashv8-armx.pl ghashv8-armx)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-armv4-large.pl sha1-armv4-large)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha256-armv4.pl sha256-armv4)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-armv4.pl sha512-armv4)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/keccak1600-armv4.pl keccak1600-armv4)
    list(APPEND OPENSSL_ASM_C_SOURCES crypto/armcap.c crypto/aes/aes_cbc.c crypto/bn/bn_asm.c)
    if(OPENSSL_ENABLE_EC2M)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_BN_ASM_GF2m)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/armv4-gf2m.pl armv4-gf2m)
    endif()
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-armv4.pl chacha-armv4)
    endif()
    if(OPENSSL_ENABLE_EC)
        list(APPEND OPENSSL_ASM_DEFINES ECP_NISTZ256_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistz256-armv4.pl ecp_nistz256-armv4)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_nistz256.c)
    endif()
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND OPENSSL_ASM_DEFINES POLY1305_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-armv4.pl poly1305-armv4)
    endif()

elseif(OPENSSL_ARCH STREQUAL "ppc64le")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        AES_ASM
        VPAES_ASM
        OPENSSL_BN_ASM_MONT
        SHA1_ASM
        SHA256_ASM
        SHA512_ASM
        KECCAK1600_ASM
    )
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ppccpuid.pl ppccpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-ppc.pl aes-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/vpaes-ppc.pl vpaes-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aesp8-ppc.pl aesp8-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/ppc.pl bn-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/ppc-mont.pl ppc-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/ppc64-mont-fixed.pl ppc64-mont-fixed)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghashp8-ppc.pl ghashp8-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/aes-gcm-ppc.pl aes-gcm-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-ppc.pl sha1-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-ppc.pl sha256-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-ppc.pl sha512-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512p8-ppc.pl sha256p8-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512p8-ppc.pl sha512p8-ppc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/keccak1600-ppc64.pl keccak1600-ppc64)
    list(APPEND OPENSSL_ASM_C_SOURCES
        crypto/ppccap.c
        crypto/aes/aes_core.c
        crypto/aes/aes_cbc.c
        crypto/bn/bn_ppc.c
        crypto/sha/sha_ppc.c
    )
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-ppc.pl chacha-ppc)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chachap10-ppc.pl chachap10-ppc)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/chacha/chacha_ppc.c)
    endif()
    if(OPENSSL_ENABLE_EC)
        list(APPEND OPENSSL_ASM_DEFINES ECP_NISTZ256_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistz256-ppc64.pl ecp_nistz256-ppc64)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_nistz256.c crypto/ec/ecp_ppc.c)
        if(OPENSSL_ENABLE_EC_NISTP_64_GCC_128)
            list(APPEND OPENSSL_ASM_DEFINES ECP_NISTP384_ASM ECP_NISTP521_ASM)
            openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistp384-ppc64.pl ecp_nistp384-ppc64)
            openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_nistp521-ppc64.pl ecp_nistp521-ppc64)
        endif()
    endif()
    if(OPENSSL_ENABLE_ECX)
        list(APPEND OPENSSL_ASM_DEFINES X25519_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/x25519-ppc64.pl x25519-ppc64)
    endif()
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND OPENSSL_ASM_DEFINES POLY1305_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-ppc.pl poly1305-ppc)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-ppcfp.pl poly1305-ppcfp)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/poly1305/poly1305_ppc.c)
    endif()
    if(OPENSSL_ENABLE_ML_DSA)
        list(APPEND OPENSSL_ASM_SOURCES
            "${PROJECT_SOURCE_DIR}/crypto/ml_dsa/asm/mldsa_ntt_ppc64le.S"
            "${PROJECT_SOURCE_DIR}/crypto/ml_dsa/asm/mldsa_intt_ppc64le.S"
        )
    endif()
    if(OPENSSL_ENABLE_ML_KEM)
        list(APPEND OPENSSL_ASM_DEFINES MLKEM_NTT_PPC_ASM)
        list(APPEND OPENSSL_ASM_SOURCES
            "${PROJECT_SOURCE_DIR}/crypto/ml_kem/asm/mlkem_ntt_ppc64le.S"
            "${PROJECT_SOURCE_DIR}/crypto/ml_kem/asm/mlkem_intt_ppc64le.S"
        )
    endif()

elseif(OPENSSL_ARCH STREQUAL "riscv64")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        OPENSSL_AES_CONST_TIME
        OPENSSL_BN_ASM_MONT
        INCLUDE_C_CHACHA20
        GHASH_ASM
        SHA256_ASM
        INCLUDE_C_SHA256
        SHA512_ASM
        INCLUDE_C_SHA512
    )
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/riscv64cpuid.pl riscv64cpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-riscv64-zkn.pl aes-riscv64-zkn)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-riscv64-zvkb-zvkned.pl aes-riscv64-zvkb-zvkned)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-riscv64-zvkned.pl aes-riscv64-zvkned)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-riscv64-zvbb-zvkg-zvkned.pl aes-riscv64-zvbb-zvkg-zvkned)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/riscv64-mont.pl riscv64-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-riscv64.pl ghash-riscv64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-riscv64-zvkb-zvbc.pl ghash-riscv64-zvkb-zvbc)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-riscv64-zvkg.pl ghash-riscv64-zvkg)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/aes-gcm-riscv64-zvkb-zvkg-zvkned.pl aes-gcm-riscv64-zvkb-zvkg-zvkned)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha256-riscv64-zbb.pl sha256-riscv64)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha256-riscv64-zbb.pl sha256-riscv64-zbb zbb)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha256-riscv64-zvkb-zvknha_or_zvknhb.pl sha256-riscv64-zvkb-zvknha_or_zvknhb)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-riscv64-zbb.pl sha512-riscv64-zbb)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-riscv64-zvkb-zvknhb.pl sha512-riscv64-zvkb-zvknhb)
    list(APPEND OPENSSL_ASM_C_SOURCES
        crypto/riscvcap.c
        crypto/aes/aes_core.c
        crypto/aes/aes_cbc.c
        crypto/bn/bn_asm.c
        crypto/sha/sha_riscv.c
    )
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-riscv64-v-zbb.pl chacha-riscv64-v-zbb)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-riscv64-v-zbb.pl chacha-riscv64-v-zbb-zvkb zvkb)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/chacha/chacha_riscv.c crypto/chacha/chacha_enc.c)
    endif()
    if(OPENSSL_ENABLE_EC AND OPENSSL_ENABLE_SM2)
        list(APPEND OPENSSL_ASM_DEFINES ECP_SM2P256_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/ec/asm/ecp_sm2p256-riscv64.pl ecp_sm2p256-riscv64)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_sm2p256.c)
        if(OPENSSL_ENABLE_SM2_PRECOMP)
            list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_sm2p256_table.c)
        endif()
    endif()
    if(OPENSSL_ENABLE_MD5)
        list(APPEND OPENSSL_ASM_DEFINES MD5_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/md5/asm/md5-riscv64-zbb.pl md5-riscv64)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/md5/asm/md5-riscv64-zbb.pl md5-riscv64-zbb zbb)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/md5/md5_riscv.c)
    endif()
    if(OPENSSL_ENABLE_SM3)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_SM3_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm3/asm/sm3-riscv64-zbb.pl sm3-riscv64-zbb)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm3/asm/sm3-riscv64-zvksh.pl sm3-riscv64-zvksh)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/sm3/sm3_riscv.c)
    endif()
    if(OPENSSL_ENABLE_SM4)
        list(APPEND OPENSSL_ASM_DEFINES SM4_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sm4/asm/sm4-riscv64-zvksed.pl sm4-riscv64-zvksed)
    endif()

elseif(OPENSSL_ARCH STREQUAL "s390x")
    list(APPEND OPENSSL_ASM_DEFINES
        OPENSSL_CPUID_OBJ
        AES_ASM
        AES_CTR_ASM
        AES_XTS_ASM
        AES_XTS_S390X
        OPENSSL_BN_ASM_MONT
        GHASH_ASM
        SHA1_ASM
        SHA256_ASM
        SHA512_ASM
        KECCAK1600_ASM
        OPENSSL_HMAC_S390X
    )
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/s390xcpuid.pl s390xcpuid)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/aes/asm/aes-s390x.pl aes-s390x)
    list(APPEND OPENSSL_ASM_SOURCES "${PROJECT_SOURCE_DIR}/crypto/bn/asm/s390x.S")
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/s390x-mont.pl s390x-mont)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/modes/asm/ghash-s390x.pl ghash-s390x)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha1-s390x.pl sha1-s390x)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-s390x.pl sha256-s390x)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/sha512-s390x.pl sha512-s390x)
    openssl_perlasm(OPENSSL_ASM_SOURCES crypto/sha/asm/keccak1600-s390x.pl keccak1600-s390x)
    list(APPEND OPENSSL_ASM_C_SOURCES
        crypto/s390xcap.c
        crypto/bn/bn_s390x.c
        crypto/hmac/hmac_s390x.c
    )
    if(OPENSSL_ENABLE_EC2M)
        list(APPEND OPENSSL_ASM_DEFINES OPENSSL_BN_ASM_GF2m)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/bn/asm/s390x-gf2m.pl s390x-gf2m)
    endif()
    if(OPENSSL_ENABLE_CHACHA)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/chacha/asm/chacha-s390x.pl chacha-s390x)
    endif()
    if(OPENSSL_ENABLE_EC)
        list(APPEND OPENSSL_ASM_DEFINES S390X_EC_ASM)
        list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecp_s390x_nistp.c)
        if(OPENSSL_ENABLE_ECX)
            list(APPEND OPENSSL_ASM_C_SOURCES crypto/ec/ecx_s390x.c)
        endif()
    endif()
    if(OPENSSL_ENABLE_POLY1305)
        list(APPEND OPENSSL_ASM_DEFINES POLY1305_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/poly1305/asm/poly1305-s390x.pl poly1305-s390x)
    endif()
    if(OPENSSL_ENABLE_RC4)
        list(APPEND OPENSSL_ASM_DEFINES RC4_ASM)
        openssl_perlasm(OPENSSL_ASM_SOURCES crypto/rc4/asm/rc4-s390x.pl rc4-s390x)
    endif()
endif()

if(_ossl_all_generated_asm)
    add_custom_target(openssl_asm_generated DEPENDS ${_ossl_all_generated_asm})
endif()

# Disable UPLINK if the selected arch lacks its uplink asm table stub
if(OPENSSL_ENABLE_UPLINK AND NOT OPENSSL_ASM_UPLINK_SOURCES)
    set(OPENSSL_ENABLE_UPLINK OFF)
    set(OPENSSL_UPLINK_ARCH "")
endif()
