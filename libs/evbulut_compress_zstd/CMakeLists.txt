if(EVBULUT_BUILD_SHARED)
    add_library(evbulut_compress_zstd SHARED src/zstd_compression_codec.cpp)
else()
    add_library(evbulut_compress_zstd STATIC src/zstd_compression_codec.cpp)
endif()

add_library(evbulut::compress_zstd ALIAS evbulut_compress_zstd)

target_include_directories(evbulut_compress_zstd
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(evbulut_compress_zstd
    PUBLIC
        evbulut::core
)

if(TARGET zstd::libzstd)
    target_link_libraries(evbulut_compress_zstd PRIVATE zstd::libzstd)
elseif(TARGET zstd::libzstd_shared)
    target_link_libraries(evbulut_compress_zstd PRIVATE zstd::libzstd_shared)
elseif(TARGET zstd::libzstd_static)
    target_link_libraries(evbulut_compress_zstd PRIVATE zstd::libzstd_static)
elseif(TARGET PkgConfig::ZSTD)
    target_link_libraries(evbulut_compress_zstd PRIVATE PkgConfig::ZSTD)
endif()

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
