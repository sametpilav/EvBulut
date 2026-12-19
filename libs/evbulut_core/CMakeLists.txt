set(EVBULUT_CORE_SOURCES
    src/core/path_sanitizer.cpp
    src/core/platform_fs.cpp
    src/core/case_collision_resolver.cpp
    src/protocol/wire_codec.cpp
    src/protocol/manifest_codec.cpp
    src/protocol/local_chunk_index.cpp
    src/protocol/transfer_journal.cpp
    src/protocol/transfer_session.cpp
    src/math/fastcdc.cpp
    src/math/entropy_gate.cpp
    src/math/merkle_tree.cpp
    src/math/gf256_rs_fec.cpp
    src/security/noise_session.cpp
    src/security/handshake_rate_limiter.cpp
    src/transport/bdp_controller.cpp
)

if(EVBULUT_BUILD_SHARED)
    add_library(evbulut_core SHARED ${EVBULUT_CORE_SOURCES})
else()
    add_library(evbulut_core STATIC ${EVBULUT_CORE_SOURCES})
endif()

add_library(evbulut::core ALIAS evbulut_core)

generate_export_header(evbulut_core
    BASE_NAME EVBULUT_CORE
    EXPORT_FILE_NAME "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/core/export.hpp"
)

target_include_directories(evbulut_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(evbulut_core
    PUBLIC
        evbulut_compile_options
        Threads::Threads
)

# Check if we need explicit atomic/socket libs on Unix
if(UNIX AND NOT APPLE)
    target_link_libraries(evbulut_core PRIVATE)
endif()

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/core/export.hpp"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/evbulut/core
)
