cmake_minimum_required(VERSION 3.20)
project(AURA VERSION 2.4 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    message(FATAL_ERROR "AURA V2.4 requires x86_64")
endif()
if(MSVC AND WIN32)
    set(platform windows)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    add_compile_options(/utf-8 /W4 /EHsc)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(platform linux)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    add_compile_options(-Wall -Wextra -Wpedantic)
else()
    message(FATAL_ERROR "Supported platforms are Linux x86_64 and MSVC Windows x64")
endif()

find_package(Threads REQUIRED)
add_library(aura_core STATIC
    src/data_store.cpp src/data_contract.cpp src/data_api.cpp src/data_model.cpp src/data_query.cpp
    src/parallel.cpp src/parallel_validation.cpp src/obligation_validation.cpp src/resolution_validation.cpp src/resolution.cpp src/late_query.cpp src/owner.cpp ${platform}/owner_crypto.cpp src/service_model.cpp src/lifecycle.cpp src/service_execute.cpp
    src/value.cpp src/model.cpp src/execution.cpp src/validation.cpp src/run.cpp
    src/development.cpp src/inspection.cpp src/effects.cpp src/process_adapter.cpp src/registry.cpp src/adapters.cpp src/authority.cpp src/capability_catalog.cpp
    ${platform}/identity.cpp ${platform}/store.cpp ${platform}/channel.cpp ${platform}/adapter_process.cpp)
target_include_directories(aura_core PUBLIC src)
target_link_libraries(aura_core PUBLIC Threads::Threads)
if(WIN32)
    target_link_libraries(aura_core PUBLIC bcrypt advapi32 userenv)
else()
    target_link_libraries(aura_core PUBLIC OpenSSL::Crypto)
endif()
add_executable(aura src/main.cpp)
target_link_libraries(aura PRIVATE aura_core)
install(TARGETS aura RUNTIME DESTINATION bin/${platform})

include(CTest)
option(AURA_BUILD_ADAPTERS "Build the example adapter processes" ON)
if(AURA_BUILD_ADAPTERS)
    add_subdirectory(adapters)
endif()
if(BUILD_TESTING)
    foreach(suite IN ITEMS engine operators catalog plans service_model lifecycle_integrity obligation_integrity)
        add_executable(aura_${suite}_tests tests/${suite}.cpp)
        target_link_libraries(aura_${suite}_tests PRIVATE aura_core)
        add_test(NAME ${suite} COMMAND aura_${suite}_tests)
    endforeach()
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    foreach(suite IN ITEMS validation development parallel_limits)
        add_test(NAME ${suite} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/${suite}.py" $<TARGET_FILE:aura>)
    endforeach()
    foreach(suite IN ITEMS data_model data_query_tests data_bench)
        add_executable(aura_${suite} tests/${suite}.cpp)
        target_link_libraries(aura_${suite} PRIVATE aura_core)
        if(NOT suite STREQUAL "data_bench")
            add_test(NAME ${suite} COMMAND aura_${suite})
        endif()
    endforeach()
    install(TARGETS aura_data_bench RUNTIME DESTINATION bin/${platform})
    if(WIN32)
        target_link_libraries(aura_data_bench PRIVATE psapi)
    endif()
    foreach(suite IN ITEMS data_acceptance data_ai data_storage)
        add_test(NAME ${suite} COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${suite}.py" $<TARGET_FILE:aura>)
    endforeach()
    if(AURA_BUILD_ADAPTERS)
        add_test(NAME service_workers COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/service_workers.py" $<TARGET_FILE:aura>
            $<TARGET_FILE:aura-file-slow> $<TARGET_FILE:aura-record-db>)
        add_test(NAME shop_service COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/shop_service.py" $<TARGET_FILE:aura>
            $<TARGET_FILE:aura-payment> $<TARGET_FILE:aura-payment-stall> $<TARGET_FILE:aura-payment-before>)
        add_test(NAME late_cases COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/late_cases.py" $<TARGET_FILE:aura> $<TARGET_FILE:aura-payment-delayed> $<TARGET_FILE:aura-payment>)
        add_test(NAME long_review COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/long_review.py" $<TARGET_FILE:aura> $<TARGET_FILE:aura-payment-delayed>)
        add_test(NAME obligation_archive COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/obligation_archive.py" $<TARGET_FILE:aura>
            $<TARGET_FILE:aura-payment> $<TARGET_FILE:aura-payment-before>)
        add_test(NAME recovery_frontier COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/recovery_frontier.py" $<TARGET_FILE:aura> $<TARGET_FILE:aura-payment-delayed>)
        add_test(NAME resolution_integrity COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/resolution_integrity.py" $<TARGET_FILE:aura> $<TARGET_FILE:aura-payment-delayed>)
        add_test(NAME ai_resolution COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/ai_resolution.py" $<TARGET_FILE:aura> $<TARGET_FILE:aura-payment-delayed>)
        add_test(NAME obligations COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/obligations.py" $<TARGET_FILE:aura>
            $<TARGET_FILE:aura-payment> $<TARGET_FILE:aura-payment-stall> $<TARGET_FILE:aura-payment-before>)
        add_test(NAME orders_parallel COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/parallel_acceptance.py" $<TARGET_FILE:aura>
            --db $<TARGET_FILE:aura-record-db> --file $<TARGET_FILE:aura-file-reader>
            --slowdb $<TARGET_FILE:aura-db-slow> --slowfile $<TARGET_FILE:aura-file-slow>
            --crash $<TARGET_FILE:aura-db-crash> --timeout $<TARGET_FILE:aura-db-timeout>)
        foreach(suite IN ITEMS acceptance)
            add_test(NAME ${suite} COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/${suite}.py" $<TARGET_FILE:aura>
                $<TARGET_FILE:aura-record-db> $<TARGET_FILE:aura-file-reader>
                $<TARGET_FILE:aura-db-crash> $<TARGET_FILE:aura-db-timeout> $<TARGET_FILE:aura-isolation-check>)
        endforeach()
    endif()
endif()
