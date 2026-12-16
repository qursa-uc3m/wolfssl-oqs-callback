cmake_minimum_required(VERSION 3.20)
project(wolfssl_oqs_callback LANGUAGES C)

find_package(PkgConfig REQUIRED)
list(PREPEND CMAKE_PREFIX_PATH "${CMAKE_CURRENT_SOURCE_DIR}/.deps/local")
pkg_check_modules(WOLFSSL REQUIRED IMPORTED_TARGET wolfssl>=5.9.4)
pkg_check_modules(OQS REQUIRED IMPORTED_TARGET liboqs>=0.17.0)

add_library(woqs STATIC src/woqs.c)
target_compile_features(woqs PUBLIC c_std_11)
target_include_directories(woqs PUBLIC include)
target_link_libraries(woqs PUBLIC PkgConfig::WOLFSSL PkgConfig::OQS)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    include(CTest)
    if(BUILD_TESTING)
        add_subdirectory(tests)
    endif()
endif()
