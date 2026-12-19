add_executable(evbulut_cli main.cpp)

target_link_libraries(evbulut_cli
    PRIVATE
        evbulut::core
        evbulut::qt
        evbulut::crypto_openssl
        Qt6::Core
        Qt6::Network
)

install(TARGETS evbulut_cli
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
