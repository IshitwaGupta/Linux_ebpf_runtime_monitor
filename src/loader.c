#include "monitor/loader.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/libbpf.h>

#include "monitor/event_decoder.h"

static const struct program_spec {
    const char *section;
    bool process;
    bool optional;
} program_specs[] = {
    {"tp_btf/sys_enter", true, false},
    {"tp_btf/sched_process_exec", true, false},
    {"tp_btf/sched_process_fork", true, false},
    {"tp_btf/sched_process_exit", true, false},
    {"raw_tp/sys_enter", false, false},
    {"tracepoint/syscalls/sys_enter_openat2", false, true},
    {"tracepoint/syscalls/sys_enter_connect", false, false},
    {"tracepoint/syscalls/sys_enter_setuid", false, true},
    {"tracepoint/syscalls/sys_enter_setgid", false, true},
    {"tracepoint/syscalls/sys_enter_setreuid", false, true},
    {"tracepoint/syscalls/sys_enter_setregid", false, true},
    {"tracepoint/syscalls/sys_enter_setresuid", false, true},
    {"tracepoint/syscalls/sys_enter_setresgid", false, true},
};

enum program_scope {
    SCOPE_PROCESS,
    SCOPE_ALL,
    SCOPE_REQUIRED_ONLY,
};

static const struct program_spec *program_spec(const char *section)
{
    for (size_t i = 0; i < sizeof(program_specs) / sizeof(program_specs[0]); ++i) {
        if (strcmp(section, program_specs[i].section) == 0)
            return &program_specs[i];
    }
    return NULL;
}

static int open_programs(struct mon_loader *loader, const char *path, enum program_scope scope)
{
    struct bpf_object *object = bpf_object__open_file(path, NULL);
    int status = (int)libbpf_get_error(object);
    if (!object || status) {
        fprintf(stderr, "Open BPF object %s failed: %s\n", path,
                strerror(status < 0 ? -status : EINVAL));
        return -1;
    }
    loader->object = object;

    loader->config = bpf_object__find_map_by_name(object, "mon_config_map");
    const struct bpf_map *config = loader->config;
    loader->events = bpf_object__find_map_by_name(object, "mon_events");
    loader->stats = bpf_object__find_map_by_name(object, "mon_stats_map");
    if (!config || bpf_map__type(config) != BPF_MAP_TYPE_ARRAY ||
        bpf_map__max_entries(config) != 1 || bpf_map__key_size(config) != sizeof(mon_u32) ||
        bpf_map__value_size(config) != sizeof(struct mon_config) ||
        !loader->events || bpf_map__type(loader->events) != BPF_MAP_TYPE_RINGBUF ||
        !loader->stats || bpf_map__type(loader->stats) != BPF_MAP_TYPE_PERCPU_ARRAY ||
        bpf_map__max_entries(loader->stats) != MON_EVENT_TYPE_MAX ||
        bpf_map__key_size(loader->stats) != sizeof(mon_u32) ||
        bpf_map__value_size(loader->stats) != sizeof(struct mon_stats)) {
        fputs("BPF object does not have the expected config, ring buffer and stats maps\n", stderr);
        return -1;
    }

    struct bpf_program *program;
    unsigned int count = 0;
    bool seen[sizeof(program_specs) / sizeof(program_specs[0])] = {0};
    bpf_object__for_each_program(program, object) {
        const char *section = bpf_program__section_name(program);
        const struct program_spec *spec = program_spec(section);
        if (!spec || seen[spec - program_specs]) {
            fprintf(stderr, "Unexpected or duplicate BPF program section %s\n", section);
            return -1;
        }
        seen[spec - program_specs] = true;
        bool selected = scope == SCOPE_ALL ||
                        (scope == SCOPE_PROCESS ? spec->process : !spec->optional);
        status = bpf_program__set_autoload(program, selected);
        if (status < 0) {
            fprintf(stderr, "Set autoload for %s failed: %s\n", section, strerror(-status));
            return -1;
        }
        if (selected)
            ++count;
    }
    for (size_t i = 0; i < sizeof(seen) / sizeof(seen[0]); ++i) {
        if (!seen[i]) {
            fprintf(stderr, "Combined object lacks %s. Rebuild it.\n", program_specs[i].section);
            return -1;
        }
    }
    loader->links = calloc(count, sizeof(*loader->links));
    if (!loader->links) {
        perror("Allocate BPF links");
        return -1;
    }
    return 0;
}

int mon_loader_open(struct mon_loader *loader, const char *path, bool process_only)
{
    if (open_programs(loader, path, process_only ? SCOPE_PROCESS : SCOPE_ALL) < 0) {
        mon_loader_close(loader);
        return -1;
    }
    if (!process_only) {
        size_t path_size = strlen(path) + 1;
        loader->optional_retry_path = malloc(path_size);
        if (!loader->optional_retry_path) {
            perror("Copy BPF object path");
            mon_loader_close(loader);
            return -1;
        }
        memcpy(loader->optional_retry_path, path, path_size);
    }
    return 0;
}

static bool retryable_program_load_error(int status)
{
    switch (status) {
    case -EINVAL:
    case -ENOENT:
    case -EOPNOTSUPP:
    case -LIBBPF_ERRNO__RELOC:
    case -LIBBPF_ERRNO__LOAD:
    case -LIBBPF_ERRNO__VERIFY:
    case -LIBBPF_ERRNO__PROGTYPE:
        return true;
    default:
        return false;
    }
}

static int load_object(struct bpf_object *object)
{
    int status = bpf_object__load(object);
    if (status < 0) {
        char reason[128];
        fprintf(stderr, "Load BPF object failed: %s (%d)\n",
                libbpf_strerror(status, reason, sizeof(reason)) == 0 ? reason : strerror(-status),
                status);
    }
    return status;
}

static int load_without_optional_programs(struct mon_loader *loader)
{
    /* libbpf load is one-shot per object. Reopen before the caller uses map FDs. */
    char *path = loader->optional_retry_path;
    loader->optional_retry_path = NULL;
    mon_loader_close(loader);
    fputs("Retrying BPF load with optional openat2 and credential hooks disabled\n", stderr);
    int status = open_programs(loader, path, SCOPE_REQUIRED_ONLY);
    free(path);
    if (status < 0) {
        mon_loader_close(loader);
        return status;
    }
    return load_object(loader->object);
}

int mon_loader_load(struct mon_loader *loader, mon_u32 tgid)
{
    int status = load_object(loader->object);
    if (loader->optional_retry_path && retryable_program_load_error(status))
        status = load_without_optional_programs(loader);
    if (status < 0)
        return -1;

    const mon_u32 key = 0;
    const struct mon_config value = {.monitor_tgid = tgid};
    status = bpf_map__update_elem(loader->config, &key, sizeof(key), &value, sizeof(value), BPF_ANY);
    if (status < 0) {
        fprintf(stderr, "Configure BPF self-filter failed: %s\n", strerror(-status));
        return -1;
    }
    return 0;
}

int mon_loader_attach(struct mon_loader *loader)
{
    if (loader->link_count) {
        fputs("BPF programs already attached\n", stderr);
        return -1;
    }

    struct bpf_program *program;
    bpf_object__for_each_program(program, loader->object) {
        if (!bpf_program__autoload(program))
            continue;

        const char *section = bpf_program__section_name(program);
        const struct program_spec *spec = program_spec(section);
        struct bpf_link *link = bpf_program__attach(program);
        int status = (int)libbpf_get_error(link);
        if (!link && status == 0)
            status = -EINVAL;
        if (!status) {
            loader->links[loader->link_count++] = link;
            fprintf(stderr, "Attached %s\n", section);
        } else if (spec->optional && (status == -ENOENT || status == -EOPNOTSUPP)) {
            fprintf(stderr, "Optional hook unavailable %s: %s\n", section, strerror(-status));
        } else {
            fprintf(stderr, "Attach %s failed: %s (%d)\n", section, strerror(-status), status);
            mon_loader_detach(loader);
            return -1;
        }
    }
    return 0;
}

int mon_loader_detach(struct mon_loader *loader)
{
    int result = 0;
    while (loader->link_count) {
        unsigned int index = --loader->link_count;
        int status = bpf_link__destroy(loader->links[index]);
        loader->links[index] = NULL;
        if (status < 0) {
            fprintf(stderr, "Destroy BPF link failed: %s\n", strerror(-status));
            result = -1;
        }
    }
    return result;
}

void mon_loader_report_stats(const struct mon_loader *loader)
{
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        fputs("Kernel stats unavailable: could not determine possible CPU count\n", stderr);
        return;
    }

    /* mon_stats is 8-byte aligned and sized, as required for per-CPU map values. */
    struct mon_stats *per_cpu = calloc((size_t)ncpus, sizeof(*per_cpu));
    if (!per_cpu) {
        perror("Allocate kernel stats");
        return;
    }

    for (mon_u32 type = 1; type < MON_EVENT_TYPE_MAX; ++type) {
        const char *name = mon_event_name((mon_u16)type);
        if (!name)
            continue;
        int status = bpf_map__lookup_elem(loader->stats, &type, sizeof(type), per_cpu,
                                         (size_t)ncpus * sizeof(*per_cpu), 0);
        if (status < 0) {
            fprintf(stderr, "Kernel stats unavailable for %s: %s\n", name, strerror(-status));
            break;
        }

        struct mon_stats total = {0};
        for (int cpu = 0; cpu < ncpus; ++cpu)
            for (unsigned int index = 0; index < MON_STAT_MAX; ++index)
                total.c[index] += per_cpu[cpu].c[index];
        fprintf(stderr, "Kernel %s seen=%" PRIu64 " submitted=%" PRIu64 " dropped=%" PRIu64
                " read_failed=%" PRIu64 " unsupported=%" PRIu64 "\n", name,
                total.c[MON_STAT_SEEN], total.c[MON_STAT_SUBMITTED], total.c[MON_STAT_DROPPED],
                total.c[MON_STAT_READ_FAILED], total.c[MON_STAT_UNSUPPORTED]);
    }

    free(per_cpu);
}

void mon_loader_close(struct mon_loader *loader)
{
    mon_loader_detach(loader);
    free(loader->links);
    free(loader->optional_retry_path);
    if (loader->object)
        bpf_object__close(loader->object);
    *loader = (struct mon_loader){0};
}
