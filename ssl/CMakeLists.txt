# OpenSSL libssl (TLS 1.0–1.3, DTLS 1.0–1.3, QUIC, ECH).

set(_ossl_ssl_sources
    bio_ssl.c
    methods.c
    pqueue.c
    priority_queue.c
    s3_enc.c
    s3_lib.c
    s3_msg.c
    ssl_asn1.c
    ssl_cert.c
    ssl_cert_comp.c
    ssl_ciph.c
    ssl_conf.c
    ssl_err_legacy.c
    ssl_init.c
    ssl_lib.c
    ssl_mcnf.c
    ssl_rsa.c
    ssl_sess.c
    ssl_stat.c
    ssl_txt.c
    ssl_utst.c
    t1_enc.c
    t1_lib.c
    t1_trce.c
    tls_depr.c
    tls13_enc.c
    record/rec_layer_s3.c
    record/methods/tls_common.c
    record/methods/tls_multib.c
    record/methods/tls1_meth.c
    record/methods/tls13_meth.c
    record/methods/tlsany_meth.c
    rio/poll_builder.c
    rio/poll_immediate.c
    rio/rio_notifier.c
    statem/extensions.c
    statem/extensions_clnt.c
    statem/extensions_cust.c
    statem/extensions_srvr.c
    statem/statem.c
    statem/statem_clnt.c
    statem/statem_lib.c
    statem/statem_srvr.c
    # QUIC TLS API is available even when OPENSSL_ENABLE_QUIC=OFF
    quic/quic_tls.c
    quic/quic_tls_api.c
)

if(OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000)
    list(APPEND _ossl_ssl_sources ssl_rsa_legacy.c)
endif()

if(OPENSSL_ENABLE_SRP)
    list(APPEND _ossl_ssl_sources tls_srp.c)
endif()

if(OPENSSL_ENABLE_KTLS)
    list(APPEND _ossl_ssl_sources record/methods/ktls_meth.c)
endif()

if(OPENSSL_ENABLE_DGRAM OR OPENSSL_ENABLE_DTLS)
    list(APPEND _ossl_ssl_sources
        d1_lib.c
        d1_msg.c
        d1_srtp.c
        d1_transcript.c
        dgram_demux.c
        dtls_conn_lookup.c
        dtls_record_rx.c
        record/rec_layer_d1.c
        record/methods/dtls_meth.c
        statem/statem_dtls.c
    )
endif()

if(OPENSSL_ENABLE_ECH)
    list(APPEND _ossl_ssl_sources
        ech/ech_helper.c
        ech/ech_internal.c
        ech/ech_ssl_apis.c
        ech/ech_store.c
    )
endif()

if(OPENSSL_ENABLE_QUIC)
    list(APPEND _ossl_ssl_sources
        quic/cc_newreno.c
        quic/qlog_event_helpers.c
        quic/quic_ackm.c
        quic/quic_cfq.c
        quic/quic_channel.c
        quic/quic_demux.c
        quic/quic_engine.c
        quic/quic_fc.c
        quic/quic_fifd.c
        quic/quic_impl.c
        quic/quic_lcidm.c
        quic/quic_method.c
        quic/quic_obj.c
        quic/quic_port.c
        quic/quic_rcidm.c
        quic/quic_reactor.c
        quic/quic_reactor_wait_ctx.c
        quic/quic_record_rx.c
        quic/quic_record_shared.c
        quic/quic_record_tx.c
        quic/quic_record_util.c
        quic/quic_rstream.c
        quic/quic_rx_depack.c
        quic/quic_srt_gen.c
        quic/quic_srtm.c
        quic/quic_sstream.c
        quic/quic_statm.c
        quic/quic_stream_map.c
        quic/quic_strm_reas.c
        quic/quic_thread_assist.c
        quic/quic_trace.c
        quic/quic_tserver.c
        quic/quic_txp.c
        quic/quic_txpim.c
        quic/quic_types.c
        quic/quic_wire.c
        quic/quic_wire_pkt.c
        quic/uint_set.c
    )
    if(OPENSSL_ENABLE_QLOG)
        list(APPEND _ossl_ssl_sources
            quic/json_enc.c
            quic/qlog.c
        )
    endif()
endif()

# Compile libssl objects once
add_library(ssl_objects OBJECT ${_ossl_ssl_sources})
add_dependencies(ssl_objects openssl_generated)
target_include_directories(ssl_objects PRIVATE
    ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    "${PROJECT_BINARY_DIR}/ssl"
    "${PROJECT_BINARY_DIR}/ssl/record/methods"
    "${PROJECT_SOURCE_DIR}/ssl"
)
target_compile_definitions(ssl_objects PRIVATE ${OPENSSL_LIB_DEFINES})
if(OPENSSL_ASM_ACTIVE AND (OPENSSL_ARCH STREQUAL "x86_64" OR OPENSSL_ARCH STREQUAL "x86"))
    target_compile_definitions(ssl_objects PRIVATE AES_ASM)
endif()
target_compile_options(ssl_objects PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})

# Shared-library-only copies of unexported internal crypto helpers (faithful to ssl/build.info)
set(_ossl_ssl_shared_internal_sources
    "${PROJECT_SOURCE_DIR}/crypto/asprintf.c"
    "${PROJECT_SOURCE_DIR}/crypto/packet.c"
    "${PROJECT_SOURCE_DIR}/crypto/quic_vlint.c"
    "${PROJECT_SOURCE_DIR}/crypto/rbtree/rbtree.c"
    "${PROJECT_SOURCE_DIR}/crypto/rcu/ptr.c"
    "${PROJECT_SOURCE_DIR}/crypto/thread/arch.c"
    "${PROJECT_SOURCE_DIR}/crypto/thread/arch/thread_none.c"
    "${PROJECT_SOURCE_DIR}/crypto/thread/arch/thread_posix.c"
    "${PROJECT_SOURCE_DIR}/crypto/thread/arch/thread_win.c"
    "${PROJECT_SOURCE_DIR}/crypto/time.c"
)
if(OPENSSL_ENABLE_DEPRECATED OR OPENSSL_CONFIGURED_API LESS 30000)
    list(APPEND _ossl_ssl_shared_internal_sources record/methods/ssl3_cbc.c)
endif()
if(OPENSSL_ENABLE_DGRAM OR OPENSSL_ENABLE_DTLS OR OPENSSL_ENABLE_QUIC)
    list(APPEND _ossl_ssl_shared_internal_sources
        "${PROJECT_SOURCE_DIR}/crypto/hashtable/hashfunc.c"
        "${PROJECT_SOURCE_DIR}/crypto/siphash/siphash.c"
    )
endif()
if(OPENSSL_ENABLE_QUIC AND OPENSSL_ENABLE_QLOG)
    list(APPEND _ossl_ssl_shared_internal_sources
        "${PROJECT_SOURCE_DIR}/crypto/ctype.c"
        "${PROJECT_SOURCE_DIR}/crypto/getenv.c"
    )
endif()

# Shared libssl
if(BUILD_SHARED_LIBS)
    add_library(ssl_shared SHARED
        $<TARGET_OBJECTS:ssl_objects>
        ${_ossl_ssl_shared_internal_sources}
    )
    add_dependencies(ssl_shared openssl_generated)
    set_target_properties(ssl_shared PROPERTIES
        EXPORT_NAME SSL
        PREFIX "${OPENSSL_SSL_SHARED_PREFIX}"
        OUTPUT_NAME "${OPENSSL_SSL_SHARED_NAME}"
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
        LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
        ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    )
    if(OPENSSL_USE_SOVERSION AND NOT ANDROID)
        set_target_properties(ssl_shared PROPERTIES
            VERSION "${OPENSSL_SHLIB_VERSION}"
            SOVERSION "${OPENSSL_SHLIB_VERSION}"
        )
    endif()
    if(DEFINED OPENSSL_SSL_IMPORT_NAME)
        set_target_properties(ssl_shared PROPERTIES ARCHIVE_OUTPUT_NAME "${OPENSSL_SSL_IMPORT_NAME}")
    endif()
    if(ANDROID)
        set_target_properties(ssl_shared PROPERTIES NO_SONAME ON)
    endif()
    target_include_directories(ssl_shared
        PUBLIC
            $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
            $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE
            ${OPENSSL_INTERNAL_INCLUDE_DIRS}
    )
    target_compile_definitions(ssl_shared PRIVATE ${OPENSSL_LIB_DEFINES})
    target_compile_options(ssl_shared PRIVATE ${OPENSSL_GLOBAL_C_FLAGS})
    target_link_libraries(ssl_shared PUBLIC crypto_shared PRIVATE ${OPENSSL_PLATFORM_LIBS})
    target_link_options(ssl_shared PRIVATE ${OPENSSL_SHARED_LINK_OPTIONS})
    openssl_apply_symbol_exports(ssl_shared "${PROJECT_SOURCE_DIR}/util/libssl.num" "${OPENSSL_SSL_SHARED_NAME}" FALSE)
    openssl_add_windows_rc(ssl_shared "OpenSSL SSL/TLS library" "${OPENSSL_SSL_SHARED_NAME}" "${OPENSSL_SSL_SHARED_NAME}.dll" "VFT_DLL")

    if(OPENSSL_INSTALL)
        install(TARGETS ssl_shared
                EXPORT OpenSSLSharedTargets
                RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
                LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
                ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    endif()
endif()

# Static libssl
if(OPENSSL_NEED_STATIC_LIBS)
    add_library(ssl_static STATIC $<TARGET_OBJECTS:ssl_objects>)
    add_dependencies(ssl_static openssl_generated)
    set_target_properties(ssl_static PROPERTIES
        EXPORT_NAME SSL
        OUTPUT_NAME "${OPENSSL_SSL_STATIC_NAME}"
        ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    )
    if(MSVC)
        set_target_properties(ssl_static PROPERTIES PREFIX "")
    endif()
    target_include_directories(ssl_static
        PUBLIC
            $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
            $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_link_libraries(ssl_static PUBLIC crypto_static)

    if(OPENSSL_INSTALL AND (OPENSSL_BUILD_STATIC OR NOT BUILD_SHARED_LIBS))
        install(TARGETS ssl_static
                EXPORT OpenSSLStaticTargets
                ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    endif()
endif()

# Canonical in-tree alias (FindOpenSSL / FetchContent / add_subdirectory compatible)
if(OPENSSL_USE_STATIC_LIBS AND TARGET ssl_static)
    add_library(OpenSSL::SSL ALIAS ssl_static)
elseif(BUILD_SHARED_LIBS)
    add_library(OpenSSL::SSL ALIAS ssl_shared)
else()
    add_library(OpenSSL::SSL ALIAS ssl_static)
endif()
if(TARGET ssl_static)
    add_library(OpenSSL::SSLInternal ALIAS ssl_static)
endif()
