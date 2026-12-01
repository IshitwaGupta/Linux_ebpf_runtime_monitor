execute_process(
    COMMAND "${BPFTOOL}" btf dump file "${BTF_FILE}" format c
    OUTPUT_FILE "${OUTPUT}.tmp"
    RESULT_VARIABLE status
)
if(NOT status STREQUAL "0")
    file(REMOVE "${OUTPUT}.tmp")
    message(FATAL_ERROR "bpftool failed to read ${BTF_FILE}: ${status}")
endif()
file(RENAME "${OUTPUT}.tmp" "${OUTPUT}")
