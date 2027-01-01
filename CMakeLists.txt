cmake_minimum_required(VERSION 3.16)

project(
    veiled
    VERSION 0.1.0
    DESCRIPTION "Official C11 SDK for Veiled (REST v10, Gateway zlib-stream, Ed25519, Concord compat)"
    LANGUAGES C
)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CTest)

option(VEILED_BUILD_EXAMPLES "Build veiled-c example executables" ON)
option(VEILED_BUILD_TESTS "Build veiled-c test suite" ON)
option(VEILED_ENABLE_SANITIZERS "Enable ASan + UBSan on GCC/Clang" OFF)
option(VEILED_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

find_package(CURL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_library(veiled
    src/veiled.c
    src/gateway.c
    src/ws.c
    src/ed25519.c
    src/compat_concord.c
)
add_library(veiled::veiled ALIAS veiled)

target_compile_features(veiled PUBLIC c_std_11)
set_target_properties(veiled PROPERTIES
    C_EXTENSIONS OFF
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

target_include_directories(veiled
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(veiled
    PRIVATE
        CURL::libcurl
        ZLIB::ZLIB
        OpenSSL::SSL
        OpenSSL::Crypto
)

if(UNIX AND NOT APPLE)
    target_link_libraries(veiled PRIVATE m)
endif()

function(veiled_apply_flags target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4)
        if(VEILED_WARNINGS_AS_ERRORS)
            target_compile_options(${target_name} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra)
        if(VEILED_WARNINGS_AS_ERRORS)
            target_compile_options(${target_name} PRIVATE -Werror)
        endif()
        if(VEILED_ENABLE_SANITIZERS)
            target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
            target_link_options(${target_name} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endfunction()

veiled_apply_flags(veiled)

if(VEILED_BUILD_EXAMPLES)
    add_executable(veiled-reference-bot examples/reference-bot/main.c)
    target_compile_features(veiled-reference-bot PRIVATE c_std_11)
    set_target_properties(veiled-reference-bot PROPERTIES C_EXTENSIONS OFF)
    target_link_libraries(veiled-reference-bot PRIVATE veiled::veiled)
    veiled_apply_flags(veiled-reference-bot)
endif()

if(VEILED_BUILD_TESTS AND BUILD_TESTING)
    add_executable(test_veiled tests/test_veiled.c)
    target_compile_features(test_veiled PRIVATE c_std_11)
    set_target_properties(test_veiled PROPERTIES C_EXTENSIONS OFF)
    target_link_libraries(test_veiled PRIVATE
        veiled::veiled
        ZLIB::ZLIB
        OpenSSL::Crypto
        Threads::Threads
    )
    veiled_apply_flags(test_veiled)
    add_test(NAME veiled_unit_and_loopback COMMAND test_veiled)
endif()

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/veiled.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/veiled.pc
    @ONLY
)

install(TARGETS veiled
    EXPORT veiledTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY include/veiled
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/veiled.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)

install(EXPORT veiledTargets
    FILE veiledTargets.cmake
    NAMESPACE veiled::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/veiled
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/veiledConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/veiled
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/veiledConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/veiled
)

install(FILES LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/veiled
)
