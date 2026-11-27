cmake_minimum_required(VERSION 3.20)
project(AURA VERSION 1.5 LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    message(FATAL_ERROR "AURA V1.5 targets Linux x86_64")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
set(core "${CMAKE_CURRENT_SOURCE_DIR}/../v1.4")

add_library(aura_semantics STATIC
    "${core}/value.cpp" "${core}/model.cpp" "${core}/execution.cpp"
    "${core}/validation.cpp" "${core}/development.cpp" "${core}/run.cpp")
target_include_directories(aura_semantics PUBLIC "${core}")
target_compile_options(aura_semantics PRIVATE -Wall -Wextra -Wpedantic)

add_executable(aura linux/main.cpp linux/channel.cpp linux/store.cpp linux/identity.cpp)
target_link_libraries(aura PRIVATE aura_semantics OpenSSL::Crypto)
target_compile_options(aura PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS aura RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
    add_executable(aura_engine_tests "${core}/tests/engine.cpp")
    target_link_libraries(aura_engine_tests PRIVATE aura_semantics)
    add_test(NAME engine-v14 COMMAND aura_engine_tests)

    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME linux-integration COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/linux_integration.py" $<TARGET_FILE:aura>)

    add_test(NAME linux-channel-lifecycle COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/channel_lifecycle.py" $<TARGET_FILE:aura>
        "${core}/demo/analytics-template.json")

    option(AURA_REQUIRE_PWSH_TESTS "Require the original V1.4 PowerShell test suites" OFF)
    find_program(AURA_PWSH NAMES pwsh)
    if(AURA_PWSH)
        function(add_original_test name script)
            add_test(NAME "${name}" COMMAND "${AURA_PWSH}" -NoLogo -NoProfile -NonInteractive
                -File "${core}/${script}" -Exe $<TARGET_FILE:aura> ${ARGN})
        endfunction()
        add_original_test(acceptance-v14 test.ps1 -EvidenceDirectory "${CMAKE_CURRENT_BINARY_DIR}/acceptance")
        add_original_test(validation-v14 tests/validation.ps1)
        add_original_test(recovery-v14 tests/recovery.ps1)
        add_original_test(ai-targets-v14 tests/ai-targets.ps1)
        add_original_test(archived-ai-v14 test-live.ps1)
    elseif(AURA_REQUIRE_PWSH_TESTS)
        message(FATAL_ERROR "PowerShell 7.4+ is required for all original tests. Set AURA_PWSH to the Linux pwsh path.")
    else()
        message(STATUS "Linux integration and engine tests enabled. Set AURA_PWSH for the five original PowerShell suites.")
    endif()
endif()
