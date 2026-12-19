set(CMAKE_AUTOMOC ON)

set(EVBULUT_QT_HEADERS
    include/evbulut/qt/qt_monotonic_clock.hpp
    include/evbulut/qt/qt_file_byte_source.hpp
    include/evbulut/qt/folder_scanner.hpp
    include/evbulut/qt/qt_file_block_store.hpp
    include/evbulut/qt/stream_attach_registry.hpp
    include/evbulut/qt/qt_udp_discovery.hpp
    include/evbulut/qt/qt_tcp_transport.hpp
    include/evbulut/qt/transfer_handle.hpp
    include/evbulut/qt/evbulut_node.hpp
)

set(EVBULUT_QT_SOURCES
    src/qt_file_byte_source.cpp
    src/folder_scanner.cpp
    src/qt_file_block_store.cpp
    src/qt_udp_discovery.cpp
    src/qt_tcp_transport.cpp
    src/transfer_handle.cpp
    src/evbulut_node.cpp
)

if(EVBULUT_BUILD_SHARED)
    add_library(evbulut_qt SHARED ${EVBULUT_QT_HEADERS} ${EVBULUT_QT_SOURCES})
else()
    add_library(evbulut_qt STATIC ${EVBULUT_QT_HEADERS} ${EVBULUT_QT_SOURCES})
endif()

add_library(evbulut::qt ALIAS evbulut_qt)

generate_export_header(evbulut_qt
    BASE_NAME EVBULUT_QT
    EXPORT_FILE_NAME "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/qt/export.hpp"
)

target_include_directories(evbulut_qt
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(evbulut_qt
    PUBLIC
        evbulut::core
        Qt6::Core
        Qt6::Network
)

if(TARGET evbulut::crypto_openssl)
    target_link_libraries(evbulut_qt PRIVATE evbulut::crypto_openssl)
    target_compile_definitions(evbulut_qt PRIVATE EVBULUT_QT_HAS_OPENSSL=1)
endif()

if(TARGET evbulut::compress_zstd)
    target_link_libraries(evbulut_qt PRIVATE evbulut::compress_zstd)
    target_compile_definitions(evbulut_qt PRIVATE EVBULUT_QT_HAS_ZSTD=1)
endif()

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/evbulut/qt/export.hpp"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/evbulut/qt
)
