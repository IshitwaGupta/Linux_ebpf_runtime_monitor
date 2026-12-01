cmake_minimum_required(VERSION 3.20)

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_CURRENT_BINARY_DIR)
    message(FATAL_ERROR "Use an out-of-source build such as cmake -S . -B build")
endif()

project(runtime_security_monitor LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf>=0.8)
find_path(UTHASH_INCLUDE_DIR NAMES uthash.h REQUIRED)
find_program(BPF_CLANG NAMES clang REQUIRED)
find_program(BPFTOOL NAMES bpftool REQUIRED)

set(BPF_BTF_FILE "/sys/kernel/btf/vmlinux" CACHE FILEPATH "Kernel BTF input")
if(NOT EXISTS "${BPF_BTF_FILE}")
    message(FATAL_ERROR "Kernel BTF input is missing: ${BPF_BTF_FILE}")
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    set(bpf_arch x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(bpf_arch arm64)
else()
    message(FATAL_ERROR "Unsupported BPF target architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

set(shared_include_dir "${CMAKE_CURRENT_SOURCE_DIR}/include")
set(bpf_generated_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(vmlinux_header "${bpf_generated_dir}/vmlinux.h")
set(bpf_output_dir "${CMAKE_CURRENT_BINARY_DIR}/bpf")
file(MAKE_DIRECTORY "${bpf_generated_dir}" "${bpf_output_dir}")

add_custom_command(
    OUTPUT "${vmlinux_header}"
    COMMAND "${CMAKE_COMMAND}" "-DBPFTOOL=${BPFTOOL}" "-DBTF_FILE=${BPF_BTF_FILE}"
            "-DOUTPUT=${vmlinux_header}" -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/GenerateVmlinux.cmake"
    DEPENDS "${BPF_BTF_FILE}" "${BPFTOOL}" cmake/GenerateVmlinux.cmake
    COMMENT "Generating vmlinux.h from ${BPF_BTF_FILE}"
    VERBATIM
)

set(bpf_libbpf_include_flags)
foreach(include_dir IN LISTS LIBBPF_INCLUDE_DIRS)
    list(APPEND bpf_libbpf_include_flags "-I${include_dir}")
endforeach()

set(bpf_objects)
foreach(monitor IN ITEMS process filesystem network privilege)
    set(source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/${monitor}_monitor.bpf.c")
    set(object "${bpf_output_dir}/${monitor}_monitor.bpf.o")
    add_custom_command(
        OUTPUT "${object}"
        COMMAND "${BPF_CLANG}" -target bpfel -mcpu=v2 -O2 -g -Wall "-D__TARGET_ARCH_${bpf_arch}"
                "-I${shared_include_dir}" -isystem "${bpf_generated_dir}"
                ${bpf_libbpf_include_flags}
                "-ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=."
                "-ffile-prefix-map=${bpf_generated_dir}=./generated"
                -fdebug-compilation-dir=.
                -MD -MF "${object}.d" -MT "${object}"
                -c "${source}" -o "${object}"
        DEPENDS "${source}" "${vmlinux_header}" "${BPF_CLANG}"
        DEPFILE "${object}.d"
        COMMENT "Compiling ${monitor} BPF program"
        VERBATIM
    )
    list(APPEND bpf_objects "${object}")
endforeach()

set(linked_bpf_object "${bpf_output_dir}/monitor.bpf.o")
add_custom_command(
    OUTPUT "${linked_bpf_object}"
    COMMAND "${BPFTOOL}" gen object "${linked_bpf_object}.tmp" ${bpf_objects}
    COMMAND "${CMAKE_COMMAND}" -E rename "${linked_bpf_object}.tmp" "${linked_bpf_object}"
    DEPENDS ${bpf_objects} "${BPFTOOL}"
    COMMENT "Linking the BPF programs and merging their shared maps"
    VERBATIM
)
add_custom_target(monitor_bpf ALL DEPENDS "${linked_bpf_object}")

add_library(monitor_userspace STATIC
    src/loader.c
    src/collector.c
    src/event_decoder.c
    src/event_processor.c
    src/process_tracker.c
    src/network_activity.c
    src/terminal.c
)
target_include_directories(monitor_userspace PUBLIC "${shared_include_dir}")
target_include_directories(monitor_userspace SYSTEM PRIVATE "${UTHASH_INCLUDE_DIR}")
target_link_libraries(monitor_userspace PUBLIC PkgConfig::LIBBPF)

pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET json-c>=0.15)
pkg_check_modules(LIBYAML REQUIRED IMPORTED_TARGET yaml-0.1)

add_library(monitor_rules STATIC
    src/rules/rule_loader.c
    src/rules/rule_engine.c
    src/rules/detector.c
)
target_include_directories(monitor_rules PUBLIC "${shared_include_dir}")
target_include_directories(monitor_rules SYSTEM PRIVATE "${UTHASH_INCLUDE_DIR}")
target_link_libraries(monitor_rules PUBLIC monitor_userspace PkgConfig::LIBYAML)

add_library(monitor_alerts STATIC
    src/alerts/alert_types.c
    src/alerts/alert_manager.c
    src/alerts/alert_formatter.c
    src/alerts/finding_adapter.c
)
target_include_directories(monitor_alerts PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/alerts")
target_link_libraries(monitor_alerts PUBLIC monitor_userspace)

add_library(monitor_logging STATIC
    src/logging/json_writer.c
    src/logging/jsonl_writer.c
    src/logging/event_logger.c
    src/logging/alert_logger.c
    src/logging/logger_adapter.c
)
target_include_directories(monitor_logging PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/logging")
target_link_libraries(monitor_logging PUBLIC monitor_alerts PRIVATE PkgConfig::JSONC)

add_library(monitor_containment STATIC src/containment.c src/process_identity.c)
target_include_directories(monitor_containment PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(monitor_containment PRIVATE monitor_logging PkgConfig::JSONC)

add_library(monitor_config STATIC src/config.c)
target_link_libraries(monitor_config PUBLIC monitor_rules monitor_logging)

add_executable(runtime-monitor src/main.c src/prototype_output.c src/dashboard_policy.c src/live_risk.c)
target_link_libraries(runtime-monitor PRIVATE monitor_config monitor_containment)
target_compile_definitions(runtime-monitor PRIVATE MON_DEFAULT_BPF_OBJECT="${linked_bpf_object}")
target_compile_definitions(runtime-monitor PRIVATE MON_DEFAULT_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/rules")
add_dependencies(runtime-monitor monitor_bpf)

add_library(monitor_sandbox STATIC sandbox/sandbox.c)
target_include_directories(monitor_sandbox PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/sandbox")
add_executable(monitor-academic-workload demo/academic_workload.c)
target_link_options(monitor-academic-workload PRIVATE -static)
target_compile_options(monitor-academic-workload PRIVATE -Wall -Wextra -Werror -pedantic-errors)
add_dependencies(runtime-monitor monitor-academic-workload)
add_executable(monitor-sandbox-demo sandbox/demo_workload.c)
target_link_options(monitor-sandbox-demo PRIVATE -static)
add_executable(runtime-monitor-sandbox sandbox/sandbox_test.c)
target_link_libraries(runtime-monitor-sandbox PRIVATE monitor_sandbox monitor_logging)
target_compile_definitions(runtime-monitor-sandbox PRIVATE MON_SANDBOX_DEMO_PATH="$<TARGET_FILE:monitor-sandbox-demo>")
add_dependencies(runtime-monitor-sandbox monitor-sandbox-demo)
add_dependencies(runtime-monitor runtime-monitor-sandbox)
foreach(target IN ITEMS monitor_sandbox monitor-sandbox-demo runtime-monitor-sandbox)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -pedantic-errors)
endforeach()

foreach(target IN ITEMS monitor_userspace monitor_alerts monitor_logging monitor_rules monitor_containment monitor_config runtime-monitor)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -pedantic-errors)
endforeach()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    find_program(BASH_EXECUTABLE NAMES bash REQUIRED)
    find_program(LLVM_READELF NAMES llvm-readelf REQUIRED)

    add_executable(test_event_abi tests/unit_tests/test_event_abi.c)
    add_executable(test_monitor_headers tests/unit_tests/test_monitor_headers.c)
    add_executable(test_event_decoder tests/unit_tests/test_event_decoder.c)
    add_executable(test_process_tracker tests/unit_tests/test_process_tracker.c)
    add_executable(test_event_processor tests/unit_tests/test_event_processor.c)
    add_executable(test_rule_engine tests/unit_tests/test_rule_engine.c)
    add_executable(test_network_activity tests/unit_tests/test_network_activity.c)
    add_executable(test_loader_failures tests/unit_tests/test_loader_failures.c)
    add_executable(test_bpf_object tests/bpf_tests/test_bpf_object.c)
    foreach(test_target IN ITEMS test_event_abi test_monitor_headers test_event_decoder test_process_tracker test_event_processor test_rule_engine test_network_activity test_loader_failures test_bpf_object)
        target_include_directories(${test_target} PRIVATE "${shared_include_dir}")
        target_compile_options(${test_target} PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
    endforeach()
    target_link_libraries(test_bpf_object PRIVATE PkgConfig::LIBBPF)
    target_link_libraries(test_event_decoder PRIVATE monitor_userspace)
    target_link_libraries(test_process_tracker PRIVATE monitor_userspace)
    target_link_libraries(test_event_processor PRIVATE monitor_userspace)
    target_link_libraries(test_rule_engine PRIVATE monitor_rules)
    target_link_libraries(test_network_activity PRIVATE monitor_userspace)
    target_link_libraries(test_loader_failures PRIVATE monitor_userspace)
    target_link_options(test_loader_failures PRIVATE
        "LINKER:--wrap=bpf_object__load" "LINKER:--wrap=bpf_map__update_elem"
        "LINKER:--wrap=bpf_program__attach" "LINKER:--wrap=bpf_link__destroy")
    target_compile_definitions(test_rule_engine PRIVATE MON_TEST_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/rules")
    add_dependencies(test_bpf_object monitor_bpf)
    add_dependencies(test_loader_failures monitor_bpf)

    add_test(NAME event_abi COMMAND test_event_abi)
    add_test(NAME monitor_headers COMMAND test_monitor_headers)
    add_test(NAME event_decoder COMMAND test_event_decoder)
    add_test(NAME process_tracker COMMAND test_process_tracker)
    add_test(NAME event_processor COMMAND test_event_processor)
    add_test(NAME rule_engine COMMAND test_rule_engine)
    add_executable(test_detector tests/unit_tests/test_detector.c)
    target_link_libraries(test_detector PRIVATE monitor_config)
    target_compile_definitions(test_detector PRIVATE MON_TEST_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/rules")
    target_compile_options(test_detector PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
    add_test(NAME detector COMMAND test_detector)
    add_test(NAME network_activity COMMAND test_network_activity)
    add_test(NAME daemon_help COMMAND runtime-monitor --help)
    add_test(NAME daemon_check_process COMMAND runtime-monitor --check-object --scope process)
    add_test(NAME daemon_check_all COMMAND runtime-monitor --check-object --scope all)
    add_test(NAME daemon_missing_object COMMAND runtime-monitor --check-object
             --object "${CMAKE_CURRENT_BINARY_DIR}/absent.bpf.o")
    add_test(NAME daemon_rejects_standalone COMMAND runtime-monitor --check-object
             --object "${bpf_output_dir}/process_monitor.bpf.o")
    set_tests_properties(daemon_missing_object daemon_rejects_standalone PROPERTIES WILL_FAIL TRUE)
    add_test(NAME bpf_object COMMAND test_bpf_object "${linked_bpf_object}")
    add_test(NAME loader_failures COMMAND test_loader_failures "${linked_bpf_object}")
    add_test(NAME bpf_map_relocations
             COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/bpf_tests/check_linked_maps.sh"
                     "${LLVM_READELF}" "${linked_bpf_object}")

    foreach(suite IN ITEMS alerts logging alert_logging event_logging interface_adapters)
        add_executable(test_${suite} tests/unit_tests/test_${suite}.c)
        target_compile_options(test_${suite} PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
        target_link_libraries(test_${suite} PRIVATE monitor_logging)
    endforeach()
    target_link_options(test_logging PRIVATE "LINKER:--wrap=write" "LINKER:--wrap=fsync" "LINKER:--wrap=close")
    add_test(NAME alerts COMMAND test_alerts)
    add_test(NAME logging COMMAND test_logging)
    add_test(NAME alert_logging COMMAND test_alert_logging)
    add_test(NAME event_logging COMMAND Python3::Interpreter
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit_tests/test_event_logging.py" $<TARGET_FILE:test_event_logging>)
    add_test(NAME interface_adapters COMMAND test_interface_adapters)
    add_test(NAME monitor_cli COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/test_monitor_cli.sh")
    add_test(NAME sandbox_cli COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_sandbox_cli.py"
             $<TARGET_FILE:runtime-monitor-sandbox> $<TARGET_FILE:monitor-sandbox-demo>)
    add_executable(test_sandbox tests/unit_tests/test_sandbox.c)
    target_compile_options(test_sandbox PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
    target_link_libraries(test_sandbox PRIVATE monitor_sandbox)
    target_link_options(test_sandbox PRIVATE "LINKER:--wrap=clone" "LINKER:--wrap=geteuid")
    add_dependencies(test_sandbox monitor-sandbox-demo)
    add_test(NAME sandbox_fail_closed COMMAND test_sandbox $<TARGET_FILE:monitor-sandbox-demo>)
    set_tests_properties(sandbox_fail_closed PROPERTIES SKIP_RETURN_CODE 77)
    add_test(NAME managed_dashboard COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_managed_dashboard.py"
             "${CMAKE_CURRENT_SOURCE_DIR}/dashboard")
    set_tests_properties(managed_dashboard PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 35)
    add_test(NAME network_dashboard COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_network_dashboard.py"
             "${CMAKE_CURRENT_SOURCE_DIR}/dashboard/server.py")
    add_test(NAME quarantine_dashboard COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_quarantine_dashboard.py"
             "${CMAKE_CURRENT_SOURCE_DIR}/dashboard/server.py")
    add_executable(test_containment tests/unit_tests/test_containment.c)
    target_compile_options(test_containment PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
    target_link_libraries(test_containment PRIVATE monitor_containment monitor_logging)
    target_link_options(test_containment PRIVATE "LINKER:--wrap=mon_containment_admin_context"
                        "LINKER:--wrap=openat" "LINKER:--wrap=mon_process_signal")
    add_test(NAME containment COMMAND test_containment)
    add_test(NAME containment_rejection_path COMMAND test_containment --rejection-path)
    set_tests_properties(containment containment_rejection_path PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 20)
    add_executable(test_prototype_output tests/unit_tests/test_prototype_output.c src/prototype_output.c)
    target_include_directories(test_prototype_output PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(test_prototype_output PRIVATE monitor_config monitor_containment)
    target_compile_options(test_prototype_output PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
    add_test(NAME prototype_output COMMAND Python3::Interpreter
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_prototype_demo.py"
             --fixture $<TARGET_FILE:test_prototype_output>)
    add_executable(test_live_detection tests/unit_tests/test_live_detection.c src/prototype_output.c src/dashboard_policy.c src/live_risk.c)
    target_include_directories(test_live_detection PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(test_live_detection PRIVATE monitor_config monitor_containment)
    target_link_options(test_live_detection PRIVATE "LINKER:--wrap=mon_containment_host_context")
    target_compile_definitions(test_live_detection PRIVATE MON_TEST_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/rules")
    target_compile_options(test_live_detection PRIVATE -Wall -Wextra -Werror -pedantic-errors -UNDEBUG)
    add_test(NAME live_yaml_detection COMMAND Python3::Interpreter
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_live_detection.py"
             $<TARGET_FILE:test_live_detection>)
    add_test(NAME correlated_alert_pipeline COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_correlated_detection.py"
             $<TARGET_FILE:test_live_detection> "${CMAKE_CURRENT_SOURCE_DIR}/dashboard/server.py")
    add_test(NAME japtej_detection_patterns COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_detection_patterns.py"
             $<TARGET_FILE:test_live_detection> "${CMAKE_CURRENT_SOURCE_DIR}/dashboard/server.py")
    add_test(NAME academic_live_ranking COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_academic_ranking.py"
             $<TARGET_FILE:test_live_detection> $<TARGET_FILE:runtime-monitor> "${CMAKE_CURRENT_SOURCE_DIR}/dashboard")
    add_test(NAME academic_review COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_academic_review.py"
             $<TARGET_FILE:test_containment> "${CMAKE_CURRENT_SOURCE_DIR}/dashboard")
    set_tests_properties(academic_live_ranking academic_review PROPERTIES TIMEOUT 25)
    set_tests_properties(academic_review PROPERTIES SKIP_RETURN_CODE 77)
    add_test(NAME academic_watchdog COMMAND Python3::Interpreter -B
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_tests/check_academic_watchdog.py"
             "${CMAKE_CURRENT_SOURCE_DIR}/dashboard/demo_watchdog.py")
    set_tests_properties(academic_watchdog PROPERTIES TIMEOUT 10)
endif()
