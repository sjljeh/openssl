cmake_minimum_required(VERSION 3.20)

# Honor CMAKE_MSVC_RUNTIME_LIBRARY when using MSVC
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

# ============================================================================
# Parse OpenSSL version metadata directly from VERSION.dat
# ============================================================================
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION.dat" _ossl_ver_lines)
set(OPENSSL_VERSION_MAJOR 0)
set(OPENSSL_VERSION_MINOR 0)
set(OPENSSL_VERSION_PATCH 0)
set(OPENSSL_VERSION_PRE_RELEASE "")
set(OPENSSL_VERSION_BUILD_METADATA "")
set(OPENSSL_RELEASE_DATE "")
set(OPENSSL_SHLIB_VERSION 4)

foreach(_line IN LISTS _ossl_ver_lines)
    if(_line MATCHES "^MAJOR=(.*)$")
        set(OPENSSL_VERSION_MAJOR "${CMAKE_MATCH_1}")
    elseif(_line MATCHES "^MINOR=(.*)$")
        set(OPENSSL_VERSION_MINOR "${CMAKE_MATCH_1}")
    elseif(_line MATCHES "^PATCH=(.*)$")
        set(OPENSSL_VERSION_PATCH "${CMAKE_MATCH_1}")
    elseif(_line MATCHES "^PRE_RELEASE_TAG=(.*)$")
        set(_pre "${CMAKE_MATCH_1}")
        string(REGEX REPLACE "^\"(.*)\"$" "\\1" _pre "${_pre}")
        if(NOT _pre STREQUAL "")
            set(OPENSSL_VERSION_PRE_RELEASE "-${_pre}")
        endif()
    elseif(_line MATCHES "^BUILD_METADATA=(.*)$")
        set(_meta "${CMAKE_MATCH_1}")
        string(REGEX REPLACE "^\"(.*)\"$" "\\1" _meta "${_meta}")
        if(NOT _meta STREQUAL "")
            set(OPENSSL_VERSION_BUILD_METADATA "+${_meta}")
        endif()
    elseif(_line MATCHES "^RELEASE_DATE=(.*)$")
        set(_rdate "${CMAKE_MATCH_1}")
        string(REGEX REPLACE "^\"(.*)\"$" "\\1" _rdate "${_rdate}")
        set(OPENSSL_RELEASE_DATE "${_rdate}")
    elseif(_line MATCHES "^SHLIB_VERSION=(.*)$")
        set(OPENSSL_SHLIB_VERSION "${CMAKE_MATCH_1}")
    endif()
endforeach()

set(OPENSSL_VERSION_STR "${OPENSSL_VERSION_MAJOR}.${OPENSSL_VERSION_MINOR}.${OPENSSL_VERSION_PATCH}")
set(OPENSSL_FULL_VERSION_STR "${OPENSSL_VERSION_STR}${OPENSSL_VERSION_PRE_RELEASE}${OPENSSL_VERSION_BUILD_METADATA}")

project(OpenSSL
    VERSION ${OPENSSL_VERSION_STR}
    DESCRIPTION "OpenSSL Cryptography and SSL/TLS Toolkit"
    LANGUAGES C
)

list(PREPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(OPENSSL_IS_TOP_LEVEL TRUE)
else()
    set(OPENSSL_IS_TOP_LEVEL FALSE)
endif()

if(OPENSSL_IS_TOP_LEVEL)
    include(CTest)
    # Default to Release if single-config generator and no build type specified
    if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
        set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type (Debug, Release, RelWithDebInfo, MinSizeRel)" FORCE)
    endif()
endif()
include(CMakePackageConfigHelpers)

# Core configuration modules
include(OpenSSLOptions)
include(OpenSSLPlatform)
include(OpenSSLAssembly)
include(OpenSSLCodegen)

# Ensure static libraries are also built when needed by internal tests
if(BUILD_SHARED_LIBS AND (OPENSSL_BUILD_STATIC OR (OPENSSL_BUILD_TESTS AND BUILD_TESTING)))
    set(OPENSSL_NEED_STATIC_LIBS TRUE)
elseif(NOT BUILD_SHARED_LIBS)
    set(OPENSSL_NEED_STATIC_LIBS TRUE)
else()
    set(OPENSSL_NEED_STATIC_LIBS FALSE)
endif()

# Enable PIC globally when building shared libraries or loadable modules
if(OPENSSL_ENABLE_PIC AND (BUILD_SHARED_LIBS OR OPENSSL_ENABLE_MODULE))
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

# Common internal include directories for building OpenSSL itself
set(OPENSSL_INTERNAL_INCLUDE_DIRS
    "${PROJECT_BINARY_DIR}"
    "${PROJECT_BINARY_DIR}/include"
    "${PROJECT_BINARY_DIR}/crypto"
    "${PROJECT_BINARY_DIR}/providers/common/include"
    "${PROJECT_BINARY_DIR}/providers/implementations/include"
    "${PROJECT_BINARY_DIR}/providers/fips"
    "${PROJECT_SOURCE_DIR}"
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/crypto"
    "${PROJECT_SOURCE_DIR}/crypto/include"
    "${PROJECT_SOURCE_DIR}/providers/common/include"
    "${PROJECT_SOURCE_DIR}/providers/implementations/include"
    "${PROJECT_SOURCE_DIR}/providers/fips/include"
)

# Common library compile definitions (matching OpenSSL's LIB_CPPFLAGS)
file(TO_CMAKE_PATH "${OPENSSL_OPENSSLDIR}" _ossl_openssldir_c)
file(TO_CMAKE_PATH "${OPENSSL_MODULESDIR}" _ossl_modulesdir_c)
set(OPENSSL_LIB_DEFINES
    ${OPENSSL_GLOBAL_DEFINES}
    "OPENSSLDIR=\"${_ossl_openssldir_c}\""
    "MODULESDIR=\"${_ossl_modulesdir_c}\""
)
if(OPENSSL_ENABLE_PIC)
    list(APPEND OPENSSL_LIB_DEFINES OPENSSL_PIC)
endif()

# Shared internal interface target for building OpenSSL itself
add_library(openssl_internal_interface INTERFACE)
target_include_directories(openssl_internal_interface INTERFACE ${OPENSSL_INTERNAL_INCLUDE_DIRS})
target_compile_definitions(openssl_internal_interface INTERFACE ${OPENSSL_LIB_DEFINES})
target_compile_options(openssl_internal_interface INTERFACE ${OPENSSL_GLOBAL_C_FLAGS})
add_dependencies(openssl_internal_interface openssl_generated)

# ============================================================================
# Subdirectories
# ============================================================================
add_subdirectory(providers)
add_subdirectory(crypto)
add_subdirectory(ssl)

if(OPENSSL_BUILD_APPS)
    add_subdirectory(apps)
endif()

if(OPENSSL_BUILD_TESTS AND BUILD_TESTING)
    add_subdirectory(test)
endif()

# ============================================================================
# Installation, FindOpenSSL-compatible OpenSSLConfig.cmake, and pkg-config
# ============================================================================
if(OPENSSL_INSTALL)
    # Install static public headers from include/openssl/*.h, excluding any
    # headers that are generated in the build tree (protects against dirty
    # in-source Configure artifacts).
    file(GLOB _ossl_static_pub_headers "${PROJECT_SOURCE_DIR}/include/openssl/*.h")
    set(_ossl_gen_hdr_names "")
    foreach(_gh IN LISTS OPENSSL_GENERATED_PUBLIC_HEADERS)
        get_filename_component(_gh_name "${_gh}" NAME)
        list(APPEND _ossl_gen_hdr_names "${_gh_name}")
    endforeach()
    set(_ossl_install_static_headers "")
    foreach(_sh IN LISTS _ossl_static_pub_headers)
        get_filename_component(_sh_name "${_sh}" NAME)
        if(NOT _sh_name IN_LIST _ossl_gen_hdr_names)
            list(APPEND _ossl_install_static_headers "${_sh}")
        endif()
    endforeach()
    install(FILES ${_ossl_install_static_headers}
            DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/openssl")

    # Install generated public headers
    install(FILES ${OPENSSL_GENERATED_PUBLIC_HEADERS}
            DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/openssl")

    # Install Windows applink.c when uplink is enabled
    if(OPENSSL_ENABLE_UPLINK)
        install(FILES "${PROJECT_SOURCE_DIR}/ms/applink.c"
                DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/openssl")
    endif()

    # Export CMake targets separately for shared, static, and applink so
    # OPENSSL_USE_STATIC_LIBS works seamlessly in find_package(OpenSSL)
    if(BUILD_SHARED_LIBS)
        install(EXPORT OpenSSLSharedTargets
                FILE OpenSSLSharedTargets.cmake
                NAMESPACE OpenSSL::
                DESTINATION "${OPENSSL_INSTALL_CMAKEDIR}")
        set(OPENSSL_INSTALL_SHARED TRUE)
    else()
        set(OPENSSL_INSTALL_SHARED FALSE)
    endif()

    if(OPENSSL_BUILD_STATIC OR NOT BUILD_SHARED_LIBS)
        install(EXPORT OpenSSLStaticTargets
                FILE OpenSSLStaticTargets.cmake
                NAMESPACE OpenSSL::
                DESTINATION "${OPENSSL_INSTALL_CMAKEDIR}")
        set(OPENSSL_INSTALL_STATIC TRUE)
    else()
        set(OPENSSL_INSTALL_STATIC FALSE)
    endif()

    if(OPENSSL_ENABLE_UPLINK)
        install(EXPORT OpenSSLApplinkTargets
                FILE OpenSSLApplinkTargets.cmake
                NAMESPACE OpenSSL::
                DESTINATION "${OPENSSL_INSTALL_CMAKEDIR}")
    endif()

    configure_package_config_file(
        "${PROJECT_SOURCE_DIR}/cmake/OpenSSLConfig.cmake.in"
        "${PROJECT_BINARY_DIR}/OpenSSLConfig.cmake"
        INSTALL_DESTINATION "${OPENSSL_INSTALL_CMAKEDIR}"
        PATH_VARS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_BINDIR OPENSSL_INSTALL_MODULESDIR
    )
    write_basic_package_version_file(
        "${PROJECT_BINARY_DIR}/OpenSSLConfigVersion.cmake"
        VERSION ${OPENSSL_VERSION_STR}
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
            "${PROJECT_BINARY_DIR}/OpenSSLConfig.cmake"
            "${PROJECT_BINARY_DIR}/OpenSSLConfigVersion.cmake"
            DESTINATION "${OPENSSL_INSTALL_CMAKEDIR}")

    # Install pkg-config files
    file(TO_CMAKE_PATH "${CMAKE_INSTALL_PREFIX}" OPENSSL_PC_PREFIX)
    if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
        set(OPENSSL_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
    else()
        set(OPENSSL_PC_LIBDIR "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
    endif()
    if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
        set(OPENSSL_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
    else()
        set(OPENSSL_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
    endif()
    if(MSVC)
        set(OPENSSL_PC_CRYPTO_LIB "libcrypto")
        set(OPENSSL_PC_SSL_LIB "libssl")
    else()
        set(OPENSSL_PC_CRYPTO_LIB "crypto")
        set(OPENSSL_PC_SSL_LIB "ssl")
    endif()
    string(STRIP "${OPENSSL_PC_PRIVATE_LIBS}" OPENSSL_PC_PRIVATE_LIBS)
    configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/libcrypto.pc.in"
                   "${PROJECT_BINARY_DIR}/libcrypto.pc" @ONLY)
    configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/libssl.pc.in"
                   "${PROJECT_BINARY_DIR}/libssl.pc" @ONLY)
    configure_file("${PROJECT_SOURCE_DIR}/cmake/OpenSSLTemplates/openssl.pc.in"
                   "${PROJECT_BINARY_DIR}/openssl.pc" @ONLY)
    install(FILES
            "${PROJECT_BINARY_DIR}/libcrypto.pc"
            "${PROJECT_BINARY_DIR}/libssl.pc"
            "${PROJECT_BINARY_DIR}/openssl.pc"
            DESTINATION "${OPENSSL_INSTALL_PKGCONFIGDIR}")

    # Install default openssl.cnf
    if(OPENSSL_IS_VMS)
        install(FILES "${PROJECT_SOURCE_DIR}/apps/openssl-vms.cnf"
                RENAME "openssl.cnf"
                DESTINATION "${OPENSSL_INSTALL_CONFDIR}")
    else()
        install(FILES "${PROJECT_SOURCE_DIR}/apps/openssl.cnf"
                DESTINATION "${OPENSSL_INSTALL_CONFDIR}")
    endif()
endif()

# ============================================================================
# Configuration Summary
# ============================================================================
message(STATUS "============================================================")
message(STATUS "OpenSSL ${OPENSSL_FULL_VERSION_STR} (CMake port)")
message(STATUS "  Platform      : ${CMAKE_SYSTEM_NAME} (${OPENSSL_ARCH})")
message(STATUS "  Compiler      : ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION}")
message(STATUS "  Shared libs   : ${BUILD_SHARED_LIBS} (static: ${OPENSSL_NEED_STATIC_LIBS})")
message(STATUS "  Assembly      : ${OPENSSL_ASM_ACTIVE} (${OPENSSL_ASM_FLAVOR})")
message(STATUS "  DSO / Exports : ${OPENSSL_DSO_SCHEME} (${OPENSSL_DSO_EXTENSION}) / ${OPENSSL_EXPORT_OS}")
message(STATUS "  Modules       : legacy=${OPENSSL_ENABLE_LEGACY} fips=${OPENSSL_ENABLE_FIPS}")
message(STATUS "  Apps / Tests  : apps=${OPENSSL_BUILD_APPS} tests=${OPENSSL_BUILD_TESTS}")
message(STATUS "  PQC Hybrids   : sntrup761=ON slh-dsa-hybrid=${OPENSSL_ENABLE_SLH_DSA_HYBRID}")
message(STATUS "============================================================")
