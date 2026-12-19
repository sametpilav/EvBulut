set(CMAKE_AUTOMOC ON)

add_library(evbulut_hub_lib STATIC
    src/hub_server.hpp
    src/hub_server.cpp
)

target_include_directories(evbulut_hub_lib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(evbulut_hub_lib
    PUBLIC
        evbulut::core
        evbulut::sync
        evbulut::qt
        evbulut::crypto_openssl
        Qt6::Core
        Qt6::Network
)

if(TARGET evbulut::compress_zstd)
    target_link_libraries(evbulut_hub_lib PRIVATE evbulut::compress_zstd)
    target_compile_definitions(evbulut_hub_lib PRIVATE EVBULUT_HUB_HAS_ZSTD=1)
endif()

add_executable(evbulut_hub
    src/main.cpp
)

target_link_libraries(evbulut_hub
    PRIVATE
        evbulut_hub_lib
)

install(TARGETS evbulut_hub
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
