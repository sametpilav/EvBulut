set(EVBULUT_SYNC_SOURCES
    src/vector_clock.cpp
    src/cas_chunk_store.cpp
    src/sync_catalog.cpp
    src/conflict_resolver.cpp
    src/cas_gc.cpp
)

if(EVBULUT_BUILD_SHARED)
    add_library(evbulut_sync SHARED ${EVBULUT_SYNC_SOURCES})
else()
    add_library(evbulut_sync STATIC ${EVBULUT_SYNC_SOURCES})
endif()

add_library(evbulut::sync ALIAS evbulut_sync)

generate_export_header(evbulut_sync
    BASE_NAME EVBULUT_SYNC
    EXPORT_FILE_NAME "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/sync/export.hpp"
)

target_include_directories(evbulut_sync
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(evbulut_sync
    PUBLIC
        evbulut::core
)

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/sync/export.hpp"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/evbulut/sync
)
