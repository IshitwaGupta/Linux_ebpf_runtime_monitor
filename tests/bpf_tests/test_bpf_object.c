#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <bpf/libbpf.h>

#include "shared/event.h"

struct map_spec {
    const char *name;
    enum bpf_map_type type;
    mon_u32 max_entries;
    mon_u32 key_size;
    mon_u32 value_size;
};

static int check_maps(const struct bpf_object *object)
{
    const struct map_spec expected[] = {
        {"mon_events", BPF_MAP_TYPE_RINGBUF, 4 * 1024 * 1024, 0, 0},
        {"mon_stats_map", BPF_MAP_TYPE_PERCPU_ARRAY, MON_EVENT_TYPE_MAX,
         sizeof(mon_u32), sizeof(struct mon_stats)},
        {"mon_config_map", BPF_MAP_TYPE_ARRAY, 1, sizeof(mon_u32),
         sizeof(struct mon_config)},
    };
    const struct bpf_map *map;
    size_t count = 0;

    bpf_object__for_each_map(map, object)
        ++count;
    if (count != sizeof(expected) / sizeof(expected[0])) {
        fprintf(stderr, "Expected three maps, found %zu\n", count);
        return 1;
    }

    for (size_t i = 0; i < count; ++i) {
        const struct map_spec *spec = &expected[i];

        map = bpf_object__find_map_by_name(object, spec->name);
        if (!map || bpf_map__type(map) != spec->type ||
            bpf_map__max_entries(map) != spec->max_entries ||
            bpf_map__key_size(map) != spec->key_size ||
            bpf_map__value_size(map) != spec->value_size) {
            fprintf(stderr, "Unexpected map definition for %s\n", spec->name);
            return 1;
        }
    }

    return 0;
}

static int check_programs(const struct bpf_object *object)
{
    const char *const expected[] = {
        "tp_btf/sys_enter",
        "tp_btf/sched_process_exec",
        "tp_btf/sched_process_fork",
        "tp_btf/sched_process_exit",
        "tracepoint/syscalls/sys_enter_openat",
        "tracepoint/syscalls/sys_enter_openat2",
        "tracepoint/syscalls/sys_enter_connect",
        "tracepoint/syscalls/sys_enter_setuid",
        "tracepoint/syscalls/sys_enter_setgid",
        "tracepoint/syscalls/sys_enter_setreuid",
        "tracepoint/syscalls/sys_enter_setregid",
        "tracepoint/syscalls/sys_enter_setresuid",
        "tracepoint/syscalls/sys_enter_setresgid",
    };
    unsigned int seen[sizeof(expected) / sizeof(expected[0])] = {0};
    struct bpf_program *program;

    bpf_object__for_each_program(program, object) {
        const char *section = bpf_program__section_name(program);
        size_t i;

        for (i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
            if (strcmp(section, expected[i]) == 0)
                break;
        }
        if (i == sizeof(expected) / sizeof(expected[0]) || seen[i]) {
            fprintf(stderr, "Unexpected or duplicate BPF section %s\n", section);
            return 1;
        }
        seen[i] = 1;
    }

    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        if (!seen[i]) {
            fprintf(stderr, "Missing BPF section %s\n", expected[i]);
            return 1;
        }
    }

    return 0;
}

int main(int argc, char **argv)
{
    struct bpf_object *object;
    int status;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s LINKED_BPF_OBJECT\n", argv[0]);
        return 2;
    }

    object = bpf_object__open_file(argv[1], NULL);
    if (!object || libbpf_get_error(object)) {
        fprintf(stderr, "Could not open %s with libbpf\n", argv[1]);
        return 1;
    }

    status = check_maps(object) || check_programs(object);
    bpf_object__close(object);
    if (status == 0)
        puts("libbpf opened an ELF containing the 13 expected programs and 3 maps");
    return status;
}
