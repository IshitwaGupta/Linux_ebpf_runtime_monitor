#include <stdio.h>
#include <string.h>

#include "shared/event.h"

_Static_assert(MON_SCHEMA_VERSION == 2, "unexpected wire version");
_Static_assert(MON_EVENT_PROCESS_EXEC == 1 && MON_EVENT_PROCESS_FORK == 2 &&
               MON_EVENT_PROCESS_EXIT == 3 && MON_EVENT_PROCESS_EXEC_ATTEMPT == 4 &&
               MON_EVENT_FILE_OPEN == 10 &&
               MON_EVENT_NET_CONNECT == 20 && MON_EVENT_CRED_CHANGE == 30,
               "existing event IDs must stay stable");
_Static_assert(MON_EVENT_TYPE_MAX == 40, "stats must fit the reserved event IDs");
_Static_assert(MON_STAT_SEEN == 0 && MON_STAT_SUBMITTED == 1 &&
               MON_STAT_DROPPED == 2 && MON_STAT_READ_FAILED == 3 &&
               MON_STAT_UNSUPPORTED == 4 && MON_STAT_MAX == 5,
               "stats indexes must stay stable");

static int check_fork_fixture(void)
{
    const struct mon_process_fork_event event = {
        .hdr = {
            .schema_version = MON_SCHEMA_VERSION,
            .event_type = MON_EVENT_PROCESS_FORK,
            .event_size = sizeof(struct mon_process_fork_event),
            .start_time_ns = 5000000000ULL,
            .pid = 41,
            .tid = 42,
            .ppid = 1,
            .flags = MON_FLAG_START_TIME_VALID | MON_FLAG_PPID_VALID |
                     MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID,
        },
        .creator_tgid = 41,
        .creator_tid = 42,
        .child_tgid = 43,
        .child_tid = 43,
        .child_start_time_ns = 6000000000ULL,
        .child_ppid = 1,
    };
    const unsigned char *wire = (const unsigned char *)&event;
    mon_u16 schema_version, type;
    mon_u32 size, creator, creator_tid, child, child_ppid, flags;
    mon_u64 creator_start, child_start;

    memcpy(&schema_version, wire, sizeof(schema_version));
    memcpy(&type, wire + 2, sizeof(type));
    memcpy(&size, wire + 4, sizeof(size));
    memcpy(&creator_start, wire + 16, sizeof(creator_start));
    memcpy(&flags, wire + 44, sizeof(flags));
    memcpy(&creator, wire + 64, sizeof(creator));
    memcpy(&creator_tid, wire + 68, sizeof(creator_tid));
    memcpy(&child, wire + 72, sizeof(child));
    memcpy(&child_start, wire + 80, sizeof(child_start));
    memcpy(&child_ppid, wire + 88, sizeof(child_ppid));

    if (schema_version != 2 || type != 2 || size != 96 || flags != 0x3018 ||
        creator_start != 5000000000ULL || creator != 41 || creator_tid != 42 ||
        child != 43 || child_start != 6000000000ULL || child_ppid != 1) {
        fputs("Fork fixture does not match the schema 2 wire contract\n", stderr);
        return 1;
    }
    return 0;
}

static int check_file_fixture(void)
{
    const struct mon_file_open_event event = {
        .hdr = {
            .schema_version = MON_SCHEMA_VERSION,
            .event_type = MON_EVENT_FILE_OPEN,
            .event_size = sizeof(struct mon_file_open_event),
            .flags = MON_FLAG_READ_FAILED | MON_FLAG_OPEN_FLAGS_VALID |
                     MON_FLAG_RESOLVE_VALID | MON_FLAG_PATH_VALID,
        },
        .open_flags = 0x100000001ULL,
        .resolve = 0x200000002ULL,
        .dfd = -100,
        .path_len = 6,
        .syscall_kind = MON_FILE_SYSCALL_OPENAT2,
        .path = "sample",
    };
    const unsigned char *wire = (const unsigned char *)&event;
    mon_u32 flags, size;
    mon_u64 open_flags, resolve;
    mon_s32 dfd;
    mon_u16 path_len;

    memcpy(&size, wire + 4, sizeof(size));
    memcpy(&flags, wire + 44, sizeof(flags));
    memcpy(&open_flags, wire + 64, sizeof(open_flags));
    memcpy(&resolve, wire + 80, sizeof(resolve));
    memcpy(&dfd, wire + 88, sizeof(dfd));
    memcpy(&path_len, wire + 96, sizeof(path_len));

    if (size != 360 || flags != 0x02c2 || open_flags != 0x100000001ULL ||
        resolve != 0x200000002ULL || dfd != -100 || path_len != 6 ||
        wire[98] != 2 || memcmp(wire + 104, "sample", 7) != 0) {
        fputs("File fixture does not match the schema 2 wire contract\n", stderr);
        return 1;
    }
    return 0;
}

int main(void)
{
    return check_fork_fixture() || check_file_fixture();
}
