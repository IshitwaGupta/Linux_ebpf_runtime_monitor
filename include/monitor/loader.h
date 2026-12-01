#ifndef MON_LOADER_H
#define MON_LOADER_H

#include <stdbool.h>

#include "shared/event.h"

struct bpf_object;
struct bpf_map;
struct bpf_link;

struct mon_loader {
    struct bpf_object *object;
    struct bpf_map *config;
    struct bpf_map *events;
    struct bpf_map *stats;
    struct bpf_link **links;
    char *optional_retry_path;
    unsigned int link_count;
};

int mon_loader_open(struct mon_loader *loader, const char *path, bool process_only);
int mon_loader_load(struct mon_loader *loader, mon_u32 tgid);
int mon_loader_attach(struct mon_loader *loader);
int mon_loader_detach(struct mon_loader *loader);
void mon_loader_report_stats(const struct mon_loader *loader);
void mon_loader_close(struct mon_loader *loader);

#endif /* MON_LOADER_H */
