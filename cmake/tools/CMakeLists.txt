# Host code-generation tools for OpenSSL (pure C99, zero Perl).
# When cross-compiling, users can build this directory standalone for the host
# and pass -DOPENSSL_HOST_TOOLS_DIR=<dir> to the target CMake build.

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    cmake_minimum_required(VERSION 3.20)
    project(OpenSSLHostTools LANGUAGES C)
endif()

set(_ossl_host_tools
    ossl_stackhash
    ossl_tablegen
    ossl_objgen
    ossl_errgen
    ossl_dergen
    ossl_paramgen
    ossl_progsgen
    ossl_defgen
)

foreach(_tool IN LISTS _ossl_host_tools)
    add_executable(${_tool} "${CMAKE_CURRENT_SOURCE_DIR}/${_tool}.c")
    set_target_properties(${_tool} PROPERTIES
        C_STANDARD 99
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    if(MSVC)
        target_compile_options(${_tool} PRIVATE /W4 /wd4100 /wd4244)
    elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${_tool} PRIVATE -Wall -Wextra -Wstrict-prototypes -Wcast-qual -Wshadow)
    endif()
endforeach()
