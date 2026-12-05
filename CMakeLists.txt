
cmake_minimum_required(VERSION 3.15)

project(NativeGateway LANGUAGES CXX)

add_library(NativeGateway SHARED native_gateway.cpp)
target_compile_features(NativeGateway PRIVATE cxx_std_17)

# Boost dependencies
find_package(Boost 1.75 CONFIG REQUIRED COMPONENTS json)
find_package(Threads REQUIRED)

# Native HTTP / WebSocket / RPC runtime
add_executable(NativeGatewayHost native_host.cpp)

target_compile_features(NativeGatewayHost PRIVATE cxx_std_17)

target_link_libraries(NativeGatewayHost PRIVATE
    Boost::headers
    Boost::json
    Threads::Threads
)

target_compile_definitions(NativeGatewayHost PRIVATE
    BOOST_ERROR_CODE_HEADER_ONLY
    BOOST_ALL_NO_LIB
)

if(WIN32)
    target_compile_definitions(NativeGatewayHost PRIVATE
        _WIN32_WINNT=0x0A00
        NOMINMAX
    )

    target_link_libraries(NativeGatewayHost PRIVATE
        ws2_32
        mswsock
    )
endif()

# Native HTTPS / TLS / HTTP2 / JSON-RPC runtime
option(NG_BUILD_TLS "Build OpenSSL/nghttp2 native TLS host" ON)

if(NG_BUILD_TLS)

    find_package(OpenSSL REQUIRED)

    find_path(NGHTTP2_INCLUDE_DIR
        nghttp2/nghttp2.h
        REQUIRED
    )

    find_library(NGHTTP2_LIBRARY
        NAMES nghttp2 nghttp2_static
        REQUIRED
    )

    add_executable(NativeGatewayTLS native_tls.cpp)

    target_compile_features(NativeGatewayTLS PRIVATE cxx_std_17)

    target_include_directories(NativeGatewayTLS PRIVATE
        ${NGHTTP2_INCLUDE_DIR}
    )

    # Required for V12 HTTPS RPC and JSON telemetry
    target_link_libraries(NativeGatewayTLS PRIVATE
        Boost::headers
        Boost::json
        Threads::Threads
        OpenSSL::SSL
        OpenSSL::Crypto
        ${NGHTTP2_LIBRARY}
    )

    target_compile_definitions(NativeGatewayTLS PRIVATE
        BOOST_ERROR_CODE_HEADER_ONLY
        BOOST_ALL_NO_LIB
    )

    if(WIN32)
        target_compile_definitions(NativeGatewayTLS PRIVATE
            _WIN32_WINNT=0x0A00
            NOMINMAX
        )

        target_link_libraries(NativeGatewayTLS PRIVATE
            ws2_32
            mswsock
            crypt32
        )
    endif()

endif()
