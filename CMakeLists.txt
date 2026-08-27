cmake_minimum_required(VERSION 3.10)
project(dll_injector C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(PLATFORM_SRC src/platform/win32_injector.c)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(PLATFORM_SRC src/platform/linux_injector.c)
else()
    message(FATAL_ERROR "Only x64 Windows or x64 Linux is supported")
endif()

add_library(injector STATIC
    src/error.c
    ${PLATFORM_SRC}
)
target_include_directories(injector PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

option(INJECTOR_BUILD_EXAMPLES "Build examples" ON)
option(INJECTOR_BUILD_TESTS "Build tests" OFF)

if(INJECTOR_BUILD_EXAMPLES)
    add_executable(example_inject examples/example_inject.c)
    target_link_libraries(example_inject injector)
endif()

if(INJECTOR_BUILD_TESTS)
    enable_testing()
    add_executable(unit_test tests/test_injector.c)
    target_link_libraries(unit_test injector)
    add_test(NAME unit_test COMMAND unit_test)
endif()