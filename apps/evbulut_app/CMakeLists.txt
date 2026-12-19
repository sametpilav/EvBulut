set(CMAKE_AUTOMOC ON)

qt_policy(SET QTP0001 NEW)
qt_policy(SET QTP0004 NEW)

add_library(evbulut_app_core STATIC
    src/format_utils.hpp
    src/trusted_peer_store.hpp
    src/trusted_peer_store.cpp
    src/app_settings.hpp
    src/app_settings.cpp
    src/peer_list_model.hpp
    src/peer_list_model.cpp
    src/transfer_list_model.hpp
    src/transfer_list_model.cpp
)

target_include_directories(evbulut_app_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(evbulut_app_core
    PUBLIC
        evbulut::core
        Qt6::Core
)

set_source_files_properties(qml/Theme.qml PROPERTIES
    QT_QML_SINGLETON_TYPE TRUE
    QT_RESOURCE_ALIAS Theme.qml
)
set_source_files_properties(qml/Main.qml PROPERTIES QT_RESOURCE_ALIAS Main.qml)
set_source_files_properties(qml/SettingsSheet.qml PROPERTIES QT_RESOURCE_ALIAS SettingsSheet.qml)
set_source_files_properties(qml/IncomingOfferDialog.qml PROPERTIES QT_RESOURCE_ALIAS IncomingOfferDialog.qml)

qt_add_executable(evbulut_app
    src/tray_manager.hpp
    src/tray_manager.cpp
    src/app_controller.hpp
    src/app_controller.cpp
    src/main.cpp
)

qt_add_qml_module(evbulut_app
    URI EvBulutApp
    VERSION 1.0
    QML_FILES
        qml/Theme.qml
        qml/Main.qml
        qml/SettingsSheet.qml
        qml/IncomingOfferDialog.qml
)

target_link_libraries(evbulut_app
    PRIVATE
        evbulut_app_core
        evbulut::qt
        evbulut::crypto_openssl
        Qt6::Gui
        Qt6::Qml
        Qt6::Quick
        Qt6::QuickControls2
        Qt6::Widgets
)

if(WIN32)
    set_target_properties(evbulut_app PROPERTIES
        WIN32_EXECUTABLE $<NOT:$<CONFIG:Debug>>
    )
elseif(APPLE)
    set_target_properties(evbulut_app PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/macos/Info.plist.in"
    )
endif()

install(TARGETS evbulut_app
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    BUNDLE DESTINATION .
)
