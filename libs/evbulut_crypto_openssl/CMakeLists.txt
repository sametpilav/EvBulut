if(EVBULUT_BUILD_SHARED)
    add_library(evbulut_crypto_openssl SHARED src/openssl_crypto_provider.cpp)
else()
    add_library(evbulut_crypto_openssl STATIC src/openssl_crypto_provider.cpp)
endif()

add_library(evbulut::crypto_openssl ALIAS evbulut_crypto_openssl)

generate_export_header(evbulut_crypto_openssl
    BASE_NAME EVBULUT_CRYPTO
    EXPORT_FILE_NAME "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/crypto/export.hpp"
)

target_include_directories(evbulut_crypto_openssl
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(evbulut_crypto_openssl
    PUBLIC
        evbulut::core
    PRIVATE
        OpenSSL::Crypto
)

if(TARGET BLAKE3::blake3)
    target_link_libraries(evbulut_crypto_openssl PRIVATE BLAKE3::blake3)
    target_compile_definitions(evbulut_crypto_openssl PRIVATE EVBULUT_HAS_BLAKE3=1)
    message(STATUS "evbulut_crypto_openssl: using official BLAKE3 (BLAKE3::blake3)")
elseif(TARGET PkgConfig::BLAKE3)
    target_link_libraries(evbulut_crypto_openssl PRIVATE PkgConfig::BLAKE3)
    target_compile_definitions(evbulut_crypto_openssl PRIVATE EVBULUT_HAS_BLAKE3=1)
    message(STATUS "evbulut_crypto_openssl: using official BLAKE3 (PkgConfig::BLAKE3)")
else()
    message(STATUS "BLAKE3 not found; evbulut_crypto_openssl will use OpenSSL SHA-256 for hash().")
    target_compile_definitions(evbulut_crypto_openssl PRIVATE EVBULUT_HAS_BLAKE3=0)
endif()

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/crypto/export.hpp"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/evbulut/crypto
)
