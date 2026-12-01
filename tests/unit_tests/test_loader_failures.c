#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <bpf/libbpf.h>

#include "monitor/loader.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

/* The linker wraps every loading, config-write and link operation. Open and
 * selection still use libbpf against the actual combined ELF. */
static struct {
    int load_results[2];
    unsigned int load_calls;
    unsigned int selected_counts[2];
    unsigned int optional_counts[2];
    int config_result;
    unsigned int config_calls;
    const char *failed_section;
    int attach_error;
    unsigned int attached;
    unsigned int destroyed;
    bool wrong_destroy_order;
} fixture;

static int fake_links[13];

int __wrap_bpf_object__load(struct bpf_object *object)
{
    unsigned int call = fixture.load_calls++;
    if (call >= sizeof(fixture.load_results) / sizeof(fixture.load_results[0]))
        return -ELOOP;
    struct bpf_program *program;
    bpf_object__for_each_program(program, object) {
        if (!bpf_program__autoload(program))
            continue;
        const char *section = bpf_program__section_name(program);
        if (strcmp(section, "tracepoint/syscalls/sys_enter_openat2") == 0 ||
            strncmp(section, "tracepoint/syscalls/sys_enter_set",
                    sizeof("tracepoint/syscalls/sys_enter_set") - 1) == 0)
            ++fixture.optional_counts[call];
        ++fixture.selected_counts[call];
    }
    return fixture.load_results[call];
}

int __wrap_bpf_map__update_elem(const struct bpf_map *map, const void *key, size_t key_size,
                                const void *value, size_t value_size, __u64 flags)
{
    ++fixture.config_calls;
    if (strcmp(bpf_map__name(map), "mon_config_map") != 0 || key_size != sizeof(mon_u32) ||
        *(const mon_u32 *)key != 0 || value_size != sizeof(struct mon_config) ||
        ((const struct mon_config *)value)->monitor_tgid != 123 || flags != BPF_ANY)
        return -EINVAL;
    return fixture.config_result;
}

struct bpf_link *__wrap_bpf_program__attach(const struct bpf_program *program)
{
    if (fixture.failed_section &&
        strcmp(fixture.failed_section, bpf_program__section_name(program)) == 0) {
        errno = fixture.attach_error;
        return NULL;
    }
    if (fixture.attached == sizeof(fake_links) / sizeof(fake_links[0])) {
        errno = EOVERFLOW;
        return NULL;
    }
    return (void *)&fake_links[fixture.attached++];
}

int __wrap_bpf_link__destroy(struct bpf_link *link)
{
    if (fixture.destroyed >= fixture.attached ||
        (void *)link != &fake_links[fixture.attached - fixture.destroyed - 1])
        fixture.wrong_destroy_order = true;
    ++fixture.destroyed;
    return 0;
}

static int fallback_success(const char *object)
{
    struct mon_loader loader = {0};
    fixture.load_results[0] = -EINVAL;
    CHECK(mon_loader_open(&loader, object, false) == 0);
    CHECK(mon_loader_load(&loader, 123) == 0);
    CHECK(fixture.load_calls == 2);
    CHECK(fixture.selected_counts[0] == 13 && fixture.selected_counts[1] == 6);
    CHECK(fixture.optional_counts[0] == 7 && fixture.optional_counts[1] == 0);
    CHECK(fixture.config_calls == 1);
    CHECK(mon_loader_attach(&loader) == 0 && loader.link_count == 6);
    CHECK(mon_loader_attach(&loader) < 0 && loader.link_count == 6 && fixture.attached == 6);
    mon_loader_close(&loader);
    CHECK(fixture.destroyed == 6 && !fixture.wrong_destroy_order);
    return 0;
}

static int load_failures(const char *object)
{
    struct mon_loader loader = {0};
    memset(&fixture, 0, sizeof(fixture));
    fixture.load_results[0] = -EINVAL;
    fixture.load_results[1] = -EACCES;
    CHECK(mon_loader_open(&loader, object, false) == 0);
    CHECK(mon_loader_load(&loader, 123) < 0 && fixture.load_calls == 2 && !fixture.config_calls);
    mon_loader_close(&loader);

    memset(&fixture, 0, sizeof(fixture));
    fixture.load_results[0] = -EPERM;
    CHECK(mon_loader_open(&loader, object, false) == 0);
    CHECK(mon_loader_load(&loader, 123) < 0 && fixture.load_calls == 1 && !fixture.config_calls);
    mon_loader_close(&loader);

    memset(&fixture, 0, sizeof(fixture));
    fixture.load_results[0] = -EINVAL;
    CHECK(mon_loader_open(&loader, object, true) == 0);
    CHECK(mon_loader_load(&loader, 123) < 0 && fixture.load_calls == 1 && !fixture.config_calls);
    CHECK(fixture.selected_counts[0] == 4);
    mon_loader_close(&loader);

    memset(&fixture, 0, sizeof(fixture));
    fixture.config_result = -EINVAL;
    CHECK(mon_loader_open(&loader, object, false) == 0);
    CHECK(mon_loader_load(&loader, 123) < 0 && fixture.load_calls == 1 && fixture.config_calls == 1);
    mon_loader_close(&loader);
    return 0;
}

static int attach_failures(const char *object)
{
    struct mon_loader loader = {0};
    memset(&fixture, 0, sizeof(fixture));
    fixture.failed_section = "tracepoint/syscalls/sys_enter_openat2";
    fixture.attach_error = ENOENT;
    CHECK(mon_loader_open(&loader, object, false) == 0);
    CHECK(mon_loader_load(&loader, 123) == 0 && fixture.load_calls == 1);
    CHECK(mon_loader_attach(&loader) == 0 && loader.link_count == 12);
    mon_loader_close(&loader);
    CHECK(fixture.destroyed == 12 && !fixture.wrong_destroy_order);

    memset(&fixture, 0, sizeof(fixture));
    fixture.failed_section = "tp_btf/sched_process_exit";
    fixture.attach_error = ENOENT;
    CHECK(mon_loader_open(&loader, object, true) == 0);
    CHECK(mon_loader_load(&loader, 123) == 0);
    CHECK(mon_loader_attach(&loader) < 0 && !loader.link_count);
    CHECK(fixture.attached == 3 && fixture.destroyed == 3 && !fixture.wrong_destroy_order);
    mon_loader_close(&loader);
    CHECK(fixture.destroyed == 3);

    memset(&fixture, 0, sizeof(fixture));
    fixture.failed_section = "tracepoint/syscalls/sys_enter_openat2";
    fixture.attach_error = EACCES;
    CHECK(mon_loader_open(&loader, object, false) == 0);
    CHECK(mon_loader_load(&loader, 123) == 0);
    CHECK(mon_loader_attach(&loader) < 0 && !loader.link_count);
    CHECK(fixture.attached > 0 && fixture.attached == fixture.destroyed && !fixture.wrong_destroy_order);
    mon_loader_close(&loader);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s LINKED_BPF_OBJECT\n", argv[0]);
        return 2;
    }
    return fallback_success(argv[1]) || load_failures(argv[1]) || attach_failures(argv[1]);
}
