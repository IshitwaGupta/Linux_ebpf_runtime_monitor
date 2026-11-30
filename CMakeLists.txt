cmake_minimum_required(VERSION 3.20)

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_CURRENT_BINARY_DIR)
    message(FATAL_ERROR "Use an out-of-source build such as cmake -S . -B build")
endif()

project(runtime_security_monitor LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)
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

include(CTest)
if(BUILD_TESTING)
    find_program(BASH_EXECUTABLE NAMES bash REQUIRED)
    find_program(LLVM_READELF NAMES llvm-readelf REQUIRED)

    add_executable(test_event_abi tests/unit_tests/test_event_abi.c)
    add_executable(test_bpf_object tests/bpf_tests/test_bpf_object.c)
    foreach(test_target IN ITEMS test_event_abi test_bpf_object)
        target_include_directories(${test_target} PRIVATE "${shared_include_dir}")
        target_compile_options(${test_target} PRIVATE -Wall -Wextra -Werror -pedantic-errors)
    endforeach()
    target_link_libraries(test_bpf_object PRIVATE PkgConfig::LIBBPF)
    add_dependencies(test_bpf_object monitor_bpf)

    add_test(NAME event_abi COMMAND test_event_abi)
    add_test(NAME bpf_object COMMAND test_bpf_object "${linked_bpf_object}")
    add_test(NAME bpf_map_relocations
             COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/bpf_tests/check_linked_maps.sh"
                     "${LLVM_READELF}" "${linked_bpf_object}")
endif()
