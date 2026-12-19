cmake_minimum_required(VERSION 3.25)

project(EvBulut
    VERSION 0.1.0
    DESCRIPTION "EvBulut LAN File Transfer Protocol Library (EBP/1)"
    LANGUAGES C CXX
)

# ---------------------------------------------------------------------------
# Global build options
# ---------------------------------------------------------------------------
option(EVBULUT_BUILD_OPENSSL "Build OpenSSL 4.x/3.x + BLAKE3 crypto backend" ON)
option(EVBULUT_BUILD_QT "Build Qt 6.8 LTS facade and adapters" ON)
option(EVBULUT_ENABLE_ZSTD "Build adaptive Zstd compression backend" ON)
option(EVBULUT_BUILD_TESTS "Build unit and integration test suites" ON)
option(EVBULUT_BUILD_BENCHMARKS "Build micro-benchmarks" ON)
option(EVBULUT_BUILD_CLI "Build evbulut_cli diagnostic and transfer tool" ON)
option(EVBULUT_BUILD_HUB "Build evbulut_hub headless home sync server" ON)
option(EVBULUT_BUILD_APP "Build evbulut_app Qt 6.8 QML desktop application" ON)
option(EVBULUT_BUILD_SHARED "Build libraries as shared libraries" OFF)
option(EVBULUT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(EVBULUT_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(EVBULUT_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer" OFF)

# Portable C++20 across MSVC 14.x, GCC 11+, Clang 15+, Apple Clang (macOS 12+)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

if(APPLE AND NOT CMAKE_OSX_DEPLOYMENT_TARGET)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS deployment target for Qt 6.8 LTS")
endif()

include(GenerateExportHeader)
include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

# RPATH / @rpath configuration for Linux and macOS
if(APPLE)
    set(CMAKE_MACOSX_RPATH ON)
    set(CMAKE_INSTALL_RPATH "@loader_path;@loader_path/../lib")
elseif(UNIX)
    set(CMAKE_INSTALL_RPATH "$ORIGIN;$ORIGIN/../lib")
endif()

# ---------------------------------------------------------------------------
# Common compiler warning and sanitizer interface target
# ---------------------------------------------------------------------------
add_library(evbulut_compile_options INTERFACE)

if(MSVC)
    target_compile_options(evbulut_compile_options INTERFACE
        /W4
        /permissive-
        /utf-8
        /Zc:__cplusplus
        /Zc:inline
        /Zc:preprocessor
        /EHsc
        $<$<BOOL:${EVBULUT_WARNINGS_AS_ERRORS}>:/WX>
        $<$<BOOL:${EVBULUT_ENABLE_ASAN}>:/fsanitize=address>
    )
    target_compile_definitions(evbulut_compile_options INTERFACE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _CRT_SECURE_NO_WARNINGS
    )
else()
    target_compile_options(evbulut_compile_options INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
        -Wnon-virtual-dtor
        $<$<BOOL:${EVBULUT_WARNINGS_AS_ERRORS}>:-Werror>
        $<$<BOOL:${EVBULUT_ENABLE_ASAN}>:-fsanitize=address>
        $<$<BOOL:${EVBULUT_ENABLE_ASAN}>:-fno-omit-frame-pointer>
        $<$<BOOL:${EVBULUT_ENABLE_UBSAN}>:-fsanitize=undefined>
    )
    target_link_options(evbulut_compile_options INTERFACE
        $<$<BOOL:${EVBULUT_ENABLE_ASAN}>:-fsanitize=address>
        $<$<BOOL:${EVBULUT_ENABLE_UBSAN}>:-fsanitize=undefined>
    )
endif()

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# Libraries
# ---------------------------------------------------------------------------
set(EVBULUT_EXPORTED_TARGETS evbulut_core evbulut_compile_options)

add_subdirectory(libs/evbulut_core)
add_subdirectory(libs/evbulut_sync)
list(APPEND EVBULUT_EXPORTED_TARGETS evbulut_sync)

if(EVBULUT_BUILD_OPENSSL)
    find_package(OpenSSL REQUIRED)
    find_package(blake3 CONFIG QUIET)
    if(NOT blake3_FOUND)
        find_package(BLAKE3 CONFIG QUIET)
    endif()
    if(NOT blake3_FOUND AND NOT BLAKE3_FOUND)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(BLAKE3 IMPORTED_TARGET libblake3)
        endif()
    endif()
    add_subdirectory(libs/evbulut_crypto_openssl)
    list(APPEND EVBULUT_EXPORTED_TARGETS evbulut_crypto_openssl)
endif()

if(EVBULUT_ENABLE_ZSTD)
    find_package(zstd CONFIG QUIET)
    if(NOT zstd_FOUND)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(ZSTD IMPORTED_TARGET libzstd)
        endif()
    endif()
    if(zstd_FOUND OR TARGET PkgConfig::ZSTD)
        add_subdirectory(libs/evbulut_compress_zstd)
        list(APPEND EVBULUT_EXPORTED_TARGETS evbulut_compress_zstd)
        set(EVBULUT_HAS_ZSTD ON)
    else()
        message(WARNING "EVBULUT_ENABLE_ZSTD=ON but zstd was not found; building without Zstd backend.")
        set(EVBULUT_HAS_ZSTD OFF)
    endif()
endif()

if(EVBULUT_BUILD_QT)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
    add_subdirectory(libs/evbulut_qt)
    list(APPEND EVBULUT_EXPORTED_TARGETS evbulut_qt)
endif()

# ---------------------------------------------------------------------------
# Tests & Benchmarks
# ---------------------------------------------------------------------------
if(EVBULUT_BUILD_CLI AND EVBULUT_BUILD_QT AND TARGET evbulut::crypto_openssl)
    add_subdirectory(apps/evbulut_cli)
endif()

if(EVBULUT_BUILD_HUB AND EVBULUT_BUILD_QT AND TARGET evbulut::sync AND TARGET evbulut::crypto_openssl)
    add_subdirectory(apps/evbulut_hub)
endif()

if(EVBULUT_BUILD_APP AND EVBULUT_BUILD_QT AND TARGET evbulut::crypto_openssl)
    find_package(Qt6 6.8 QUIET COMPONENTS Gui Qml Quick QuickControls2 Widgets)
    if(Qt6Gui_FOUND AND Qt6Qml_FOUND AND Qt6Quick_FOUND AND Qt6QuickControls2_FOUND AND Qt6Widgets_FOUND)
        add_subdirectory(apps/evbulut_app)
    else()
        message(STATUS "Qt 6.8 QML/Widgets components not found; skipping evbulut_app.")
    endif()
endif()

if(EVBULUT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(EVBULUT_BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif()

# ---------------------------------------------------------------------------
# CMake Package Export / Install
# ---------------------------------------------------------------------------
install(TARGETS ${EVBULUT_EXPORTED_TARGETS}
    EXPORT EvBulutTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT EvBulutTargets
    FILE EvBulutTargets.cmake
    NAMESPACE evbulut::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/EvBulut
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/EvBulutConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/EvBulutConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/EvBulut
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/EvBulutConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/EvBulutConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/EvBulutConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/EvBulut
)
