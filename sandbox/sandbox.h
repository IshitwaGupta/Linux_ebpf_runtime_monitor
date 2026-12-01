#ifndef MON_SANDBOX_H
#define MON_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <sys/types.h>

/* Maximum path length for sandbox configuration */
#define MON_SANDBOX_PATH_MAX 4096
#define MON_SANDBOX_OUTPUT_MAX 4096

/* Sandbox resource limits */
struct mon_sandbox_limits {
    uint64_t cpu_time_seconds;    /* CPU time limit (RLIMIT_CPU) */
    uint64_t wall_time_seconds;   /* Wall clock timeout */
    uint64_t memory_bytes;        /* Memory limit (RLIMIT_AS) */
    uint64_t file_size_bytes;     /* File size limit (RLIMIT_FSIZE) */
    uint64_t open_files;          /* Open file descriptors limit (RLIMIT_NOFILE) */
    uint64_t processes;           /* Max child processes (RLIMIT_NPROC) */
};

/* Filesystem access rule */
struct mon_sandbox_fs_rule {
    char path[MON_SANDBOX_PATH_MAX];
    bool read_only;
    bool allow_create;
    bool recursive;
};

/* Network isolation mode */
enum mon_sandbox_network_mode {
    MON_SANDBOX_NET_NONE = 0,        /* No network access (CLONE_NEWNET) */
    MON_SANDBOX_NET_LOOPBACK = 1,    /* Loopback only */
    MON_SANDBOX_NET_RESTRICTED = 2,  /* Restricted by nftables (admin-configured) */
};

/* Sandbox configuration */
struct mon_sandbox_config {
    char executable[MON_SANDBOX_PATH_MAX];
    char *const *argv;
    char *const *envp;
    char working_dir[MON_SANDBOX_PATH_MAX];

    struct mon_sandbox_limits limits;
    enum mon_sandbox_network_mode network_mode;
    struct mon_sandbox_fs_rule *fs_rules;
    size_t fs_rule_count;

    char log_path[MON_SANDBOX_PATH_MAX];
    bool capture_stdio;
    bool approved;               /* Required before execution. Defaults to false. */
    uid_t target_uid;        /* Explicit non-root host UID, or 65534 when zero. */
    gid_t target_gid;        /* Explicit non-root host GID, or 65534 when zero. */
    const volatile sig_atomic_t *stop_requested;
};

/* Sandbox execution result */
struct mon_sandbox_result {
    int exit_code;
    int signal;
    bool timed_out;
    bool memory_exceeded;
    uint64_t cpu_time_us;
    uint64_t wall_time_us;
    uint64_t peak_memory_bytes;
    bool isolation_ready;
    bool output_truncated;
    size_t output_size;
    char output[MON_SANDBOX_OUTPUT_MAX];
    char error[256];
};

/* Initialize default configuration */
void mon_sandbox_config_init(struct mon_sandbox_config *config);

/* Validate configuration and check kernel support */
int mon_sandbox_validate(const struct mon_sandbox_config *config, char *error, size_t error_size);

/* Execute workload in sandbox */
int mon_sandbox_execute(const struct mon_sandbox_config *config, struct mon_sandbox_result *result);

/* Check if sandbox prerequisites are available (no side effects) */
bool mon_sandbox_prerequisites_available(void);

/* Get human-readable prerequisite status */
const char *mon_sandbox_prerequisites_status(void);

#endif
