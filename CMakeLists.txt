cmake_minimum_required(VERSION 3.16)
project(altcha VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Emit build/compile_commands.json for editor tooling (VS Code C/C++, clangd)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------------------------------------------
# Compiler flags
# ---------------------------------------------------------------------------

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

if(MSVC)
    add_compile_options(/W4 /wd4100 /wd4267 /wd4244)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
    if(CMAKE_BUILD_TYPE STREQUAL "Release")
        add_compile_options(-O3)
    endif()
endif()

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

find_package(OpenSSL REQUIRED)

# Argon2 – try pkg-config first, then fall back to manual search
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(ARGON2 QUIET libargon2)
endif()

if(NOT ARGON2_FOUND)
    find_library(ARGON2_LIBRARIES NAMES argon2 libargon2
        HINTS
            /usr/local/lib
            /opt/homebrew/lib
            /opt/homebrew/Cellar/argon2/20190702_1/lib
            /usr/lib
            /usr/lib/x86_64-linux-gnu
            /usr/lib/aarch64-linux-gnu)
    find_path(ARGON2_INCLUDE_DIRS argon2.h
        HINTS
            /usr/local/include
            /opt/homebrew/include
            /opt/homebrew/Cellar/argon2/20190702_1/include
            /usr/include)
    if(ARGON2_LIBRARIES AND ARGON2_INCLUDE_DIRS)
        set(ARGON2_FOUND TRUE)
    endif()
endif()

if(NOT ARGON2_FOUND)
    message(FATAL_ERROR
        "libargon2 not found.\n"
        "  macOS:  brew install argon2\n"
        "  Debian: apt install libargon2-dev\n")
endif()

message(STATUS "OpenSSL:  ${OPENSSL_VERSION} (${OPENSSL_INCLUDE_DIR})")
message(STATUS "Argon2 libs:    ${ARGON2_LIBRARIES}")
message(STATUS "Argon2 libdirs: ${ARGON2_LIBRARY_DIRS}")
message(STATUS "Argon2 incdirs: ${ARGON2_INCLUDE_DIRS}")

# ---------------------------------------------------------------------------
# Library target: altcha
# ---------------------------------------------------------------------------

add_library(altcha STATIC
    src/altcha.cpp
    src/algorithms.cpp
    src/helpers.cpp
    src/json_utils.cpp
)

target_include_directories(altcha
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party
        ${OPENSSL_INCLUDE_DIR}
        ${ARGON2_INCLUDE_DIRS}
)

find_package(Threads REQUIRED)

# Build full argon2 link flags from dirs + libs
set(ARGON2_LINK_LIBS "")
foreach(_lib ${ARGON2_LIBRARIES})
    # If it's already a full path, use it directly
    if(IS_ABSOLUTE "${_lib}")
        list(APPEND ARGON2_LINK_LIBS "${_lib}")
    else()
        # Try to find the actual file in the reported dirs
        find_library(_argon2_full "${_lib}"
            HINTS ${ARGON2_LIBRARY_DIRS}
            NO_DEFAULT_PATH)
        if(_argon2_full)
            list(APPEND ARGON2_LINK_LIBS "${_argon2_full}")
        else()
            list(APPEND ARGON2_LINK_LIBS "${_lib}")
        endif()
        unset(_argon2_full CACHE)
    endif()
endforeach()
message(STATUS "Argon2 link: ${ARGON2_LINK_LIBS}")

target_link_libraries(altcha
    PUBLIC
        OpenSSL::Crypto
    PRIVATE
        ${ARGON2_LINK_LIBS}
        Threads::Threads
)

# ---------------------------------------------------------------------------
# CLI executable: altcha
# ---------------------------------------------------------------------------

add_executable(altcha-cli cli/main.cpp)
set_target_properties(altcha-cli PROPERTIES OUTPUT_NAME altcha)

target_include_directories(altcha-cli PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

target_link_libraries(altcha-cli PRIVATE altcha)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

enable_testing()

add_executable(test_altcha tests/test_altcha.cpp)

target_include_directories(test_altcha PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(test_altcha PRIVATE altcha)

add_test(NAME altcha_tests COMMAND test_altcha)

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS altcha altcha-cli
    EXPORT altchaTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY include/altcha
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

# Export targets for find_package(altcha)
install(EXPORT altchaTargets
    FILE        altchaTargets.cmake
    NAMESPACE   altcha::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/altcha
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/altchaConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/altchaConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/altcha
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/altchaConfigVersion.cmake
    VERSION       ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/altchaConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/altchaConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/altcha
)
