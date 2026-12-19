if(TARGET evbulut::crypto_openssl)
    add_executable(bench_core bench_core.cpp)
    target_link_libraries(bench_core PRIVATE evbulut::core evbulut::crypto_openssl)
endif()
