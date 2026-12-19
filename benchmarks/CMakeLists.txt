if(TARGET evbulut::crypto_openssl)
    add_executable(bench_core bench_core.cpp)
    target_link_libraries(bench_core PRIVATE evbulut::core evbulut::crypto_openssl)
endif()

if(TARGET evbulut::qt AND TARGET evbulut::crypto_openssl)
    add_executable(bench_multistream bench_multistream.cpp)
    target_link_libraries(bench_multistream PRIVATE evbulut::core evbulut::qt evbulut::crypto_openssl Qt6::Core Qt6::Network)
endif()
