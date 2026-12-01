#define _GNU_SOURCE

#include "containment.h"
#include "process_identity.h"
#include "alert_types.h"
#include "alert_logger.h"
#include "jsonl_writer.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <locale.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ALERT_FILE_LIMIT (16u * 1024u * 1024u)
#define AUDIT_SCHEMA 1

enum action { STATUS, QUARANTINE, RELEASE, TERMINATE, KEEP };
enum custody {
    UNMANAGED, STOP_PENDING, STOP_REQUESTED, RELEASE_PENDING, RELEASED,
    TERMINATE_PENDING, TERMINATE_REQUESTED,
};
enum audit_stage { INTENT, FAILED, SIGNAL_SENT, REJECTED, VERIFIED, UNCONFIRMED };

static const char *const actions[] = {"status", "quarantine", "release", "terminate", "keep"};
static const char *const custody_names[] = {
    "unmanaged", "stop_pending", "stop_requested", "release_pending", "released",
    "terminate_pending", "terminate_requested",
};
static const char *const stages[] = {"intent", "failed", "signal_sent", "rejected", "verified", "unconfirmed"};
static const int action_signals[] = {0, SIGSTOP, SIGCONT, SIGKILL};

struct target {
    struct mon_process_identity identity;
    const char *alert_id;
    enum custody custody;
    bool verify;
    bool signal_accepted;
    const char *check;
    uint32_t operator_uid;
};

static struct json_object *member(struct json_object *object, const char *key, enum json_type type)
{
    struct json_object *value;
    if (json_object_object_get_ex(object, key, &value) && json_object_is_type(value, type))
        return value;
    return NULL;
}

static const char *string(struct json_object *object, const char *key)
{
    struct json_object *value = member(object, key, json_type_string);
    const char *text = value ? json_object_get_string(value) : "";
    return value && strlen(text) != (size_t)json_object_get_string_len(value) ? "" : text;
}

static bool number(struct json_object *object, const char *key, uint64_t *out)
{
    struct json_object *value = member(object, key, json_type_int);
    if (!value || json_object_get_int64(value) < 0)
        return false;
    *out = json_object_get_uint64(value);
    return true;
}

static bool valid_alert_id(const char *id)
{
    return strspn(id, "0123456789abcdef") == 16 && id[16] == ':' &&
           id[17] >= '1' && id[17] <= '9' && strlen(id) < MON_ALERT_ID_BYTES &&
           !id[17 + strspn(id + 17, "0123456789")];
}

static bool identity_from_json(struct mon_process_identity *identity, struct json_object *process,
                               struct json_object *proof)
{
    uint64_t pid, ticks;
    const char *boot = string(proof, "boot_id");
    if (!number(process, "tgid", &pid) || !pid || pid > INT32_MAX ||
        !number(proof, "start_ticks", &ticks) || strlen(boot) != MON_BOOT_ID_BYTES - 1)
        return false;
    *identity = (struct mon_process_identity){.pid = (pid_t)pid, .start_ticks = ticks};
    memcpy(identity->boot_id, boot, sizeof(identity->boot_id));
    return true;
}

/* A concurrent alert writer can leave the final record temporarily incomplete.
 * The action ledger is locked and requires every record to be complete. */
static int next_record(FILE *stream, struct json_tokener *parser, bool alerts,
                       struct json_object **record)
{
    char line[MON_JSONL_MAX_LINE_BYTES + 1];
    if (!fgets(line, sizeof(line), stream))
        return ferror(stream) ? -EIO : 0;
    size_t length = strlen(line);
    if (!length || line[length - 1] != '\n')
        return alerts && feof(stream) ? 0 : -EBADMSG;
    json_tokener_reset(parser);
    *record = json_tokener_parse_ex(parser, line, (int)length);
    if (json_tokener_get_error(parser) != json_tokener_success ||
        !json_object_is_type(*record, json_type_object)) {
        json_object_put(*record);
        return -EBADMSG;
    }
    return 1;
}

static int find_alert(int directory, struct target *target)
{
    int fd = openat(directory, "alerts.jsonl", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -errno;
    struct stat info;
    int result = 0;
    if (fstat(fd, &info) < 0)
        result = -errno;
    else if (!S_ISREG(info.st_mode) || info.st_uid != geteuid() || info.st_nlink != 1 ||
             (info.st_mode & 07177) || info.st_size > ALERT_FILE_LIMIT)
        result = -EPERM;
    FILE *stream = result ? NULL : fdopen(fd, "r");
    if (!stream) {
        if (!result)
            result = -errno;
        close(fd);
        return result;
    }

    struct json_tokener *parser = json_tokener_new();
    if (!parser) {
        fclose(stream);
        return -ENOMEM;
    }
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT);
    bool found = false;
    struct json_object *record;
    while ((result = next_record(stream, parser, true, &record)) > 0) {
        if (!strcmp(string(record, "alert_id"), target->alert_id)) {
            uint64_t version, start_ns;
            struct json_object *process = member(record, "process", json_type_object);
            struct json_object *proof = member(record, "containment_identity", json_type_object);
            if (found)
                result = -EBADMSG;
            else if (!number(record, "schema_version", &version) || version != MON_ALERT_JSON_SCHEMA_VERSION ||
                     !number(process, "start_ns", &start_ns) || !start_ns ||
                     !identity_from_json(&target->identity, process, proof))
                result = -ENODATA;
            found = true;
        }
        json_object_put(record);
        if (result < 0)
            break;
    }
    json_tokener_free(parser);
    fclose(stream);
    return result < 0 ? result : found ? 0 : -ENOENT;
}

static bool same_identity(const struct mon_process_identity *a, const struct mon_process_identity *b)
{
    return a->pid == b->pid && a->start_ticks == b->start_ticks && !strcmp(a->boot_id, b->boot_id);
}

static int replay_transition(struct target *target, const char *action, const char *stage,
                             struct json_object *record)
{
    static const enum custody pending[] = {UNMANAGED, STOP_PENDING, RELEASE_PENDING, TERMINATE_PENDING, STOP_REQUESTED};
    static const enum custody sent[] = {UNMANAGED, STOP_REQUESTED, RELEASED, TERMINATE_REQUESTED, STOP_REQUESTED};
    size_t index = 1;
    while (index < sizeof(actions) / sizeof(actions[0]) && strcmp(action, actions[index]))
        ++index;
    if (index == sizeof(actions) / sizeof(actions[0]))
        return -EBADMSG;
    if (!strcmp(stage, stages[INTENT])) {
        target->custody = pending[index];
    } else if (!strcmp(stage, stages[UNCONFIRMED])) {
        target->custody = pending[index];
    } else if (!strcmp(stage, stages[SIGNAL_SENT]) || !strcmp(stage, stages[VERIFIED])) {
        target->custody = sent[index];
    } else if (!strcmp(stage, stages[FAILED])) {
        uint64_t prior;
        if (!number(record, "prior_custody", &prior) || prior > TERMINATE_REQUESTED)
            return -EBADMSG;
        target->custody = (enum custody)prior;
    } else {
        return -EBADMSG;
    }
    return 1;
}

/* Without an identity installed, recover it from the exact alert ID in the
 * ledger. With an identity installed, also find holds under other alerts. */
static int replay(struct mon_jsonl *journal, struct target *target, bool by_identity)
{
    FILE *stream;
    int result = mon_jsonl_reader(journal, &stream);
    if (result)
        return result;
    struct json_tokener *parser = json_tokener_new();
    if (!parser) {
        fclose(stream);
        return -ENOMEM;
    }
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT);
    struct json_object *record;
    while ((result = next_record(stream, parser, false, &record)) > 0) {
        uint64_t version;
        const char *id = string(record, "alert_id");
        const char *stage = string(record, "stage");
        const char *action = string(record, "action");
        struct mon_process_identity identity;
        if (!number(record, "schema_version", &version) || version != AUDIT_SCHEMA || !valid_alert_id(id)) {
            result = -EBADMSG;
        } else if (strcmp(stage, stages[REJECTED])) {
            if (!identity_from_json(&identity, record, record))
                result = -EBADMSG;
            else if (by_identity ? same_identity(&target->identity, &identity) : !strcmp(id, target->alert_id)) {
                if (!by_identity && target->identity.pid && !same_identity(&target->identity, &identity))
                    result = -EBADMSG;
                else {
                    target->identity = identity;
                    result = replay_transition(target, action, stage, record);
                }
            }
        }
        json_object_put(record);
        if (result < 0)
            break;
    }
    json_tokener_free(parser);
    fclose(stream);
    return result;
}

static int audit(struct mon_jsonl *journal, const struct target *target, enum action action,
                 enum audit_stage stage, uint64_t request_id, int error)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) < 0)
        return -errno;
    char request[17];
    snprintf(request, sizeof(request), "%016" PRIx64, request_id);
    struct mon_json_record *record = NULL;
    int result = mon_json_record_create(&record, AUDIT_SCHEMA);
    if (!result)
        result = mon_json_add_text(record, "request_id", request, strlen(request));
    if (!result)
        result = mon_json_add_text(record, "alert_id", target->alert_id, strlen(target->alert_id));
    if (!result)
        result = mon_json_add_text(record, "action", actions[action], strlen(actions[action]));
    if (!result)
        result = mon_json_add_text(record, "stage", stages[stage], strlen(stages[stage]));
    if (!result)
        result = mon_json_add_uint(record, "wall_time_unix_ns",
                                   (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec);
    if (!result)
        result = mon_json_add_uint(record, "actor_uid", getuid());
    if (!result)
        result = mon_json_add_uint(record, "actor_euid", geteuid());
    if (!result && target->verify)
        result = mon_json_add_uint(record, "operator_uid", target->operator_uid);
    if (!result && stage == VERIFIED) {
        const char *observed = action == RELEASE ? "resumed" :
                               action == TERMINATE ? "exited" : "leader_stopped";
        result = mon_json_add_text(record, "observation", observed, strlen(observed));
    }
    FILE *login = fopen("/proc/self/loginuid", "re");
    if (login) {
        uint32_t login_uid;
        if (!result && fscanf(login, "%" SCNu32, &login_uid) == 1 && login_uid != UINT32_MAX)
            result = mon_json_add_uint(record, "actor_login_uid", login_uid);
        fclose(login);
    }
    if (!result)
        result = mon_json_add_int(record, "signal", action_signals[action]);
    if (!result)
        result = mon_json_add_uint(record, "prior_custody", target->custody);
    if (!result)
        result = mon_json_add_int(record, "errno", -error);
    if (!result && error && target->check)
        result = mon_json_add_text(record, "failure_check", target->check, strlen(target->check));
    if (!result && target->identity.pid)
        result = mon_json_add_uint(record, "tgid", (uint64_t)target->identity.pid);
    if (!result && target->identity.pid)
        result = mon_json_add_uint(record, "start_ticks", target->identity.start_ticks);
    if (!result && target->identity.pid)
        result = mon_json_add_text(record, "boot_id", target->identity.boot_id, MON_BOOT_ID_BYTES - 1);
    if (!result)
        result = mon_jsonl_append(journal, record);
    if (!result)
        result = mon_jsonl_flush(journal);
    mon_json_record_destroy(record);
    return result;
}

static int eligible(const struct mon_process_handle *handle, struct target *target, enum action action)
{
    char state;
    int result = mon_process_verify(handle, target->identity.start_ticks, true, &state, &target->check);
    if (result)
        return result;
    target->check = "target_stop_state";
    if (action == QUARANTINE)
        return state == 'T' || state == 't' ? -EBUSY : 0;
    return state == 'T' ? 0 : -EAGAIN;
}

static int verify_outcome(const struct mon_process_handle *handle,
                          const struct target *target, enum action action)
{
    if (action == TERMINATE) {
        struct pollfd exit = {.fd = handle->pidfd, .events = POLLIN};
        int ready = poll(&exit, 1, 1000);
        return ready > 0 && (exit.revents & POLLIN) ? 0 : -ETIMEDOUT;
    }
    for (int i = 0; i < 50; ++i) {
        char state;
        int result = mon_process_verify(handle, target->identity.start_ticks, false, &state, NULL);
        if (result)
            return result;
        if (action == RELEASE ? state != 'T' && state != 't' : state == 'T')
            return 0;
        const struct timespec pause = {.tv_nsec = 20000000};
        nanosleep(&pause, NULL);
    }
    return -ETIMEDOUT;
}

static int send_action(struct mon_jsonl *journal, struct target *target, enum action action,
                       const struct mon_process_handle *handle, int result)
{
    uint64_t request;
    ssize_t size;
    do {
        size = getrandom(&request, sizeof(request), 0);
    } while (size < 0 && errno == EINTR);
    if (size != sizeof(request))
        return size < 0 ? -errno : -EIO;
    if (result) {
        int logged = audit(journal, target, action, REJECTED, request, result);
        return logged ? logged : result;
    }
    result = audit(journal, target, action, INTENT, request, 0);
    if (result) {
        target->check = "intent_journal";
        return result;
    }
    /* Disk sync can block. Recheck the pinned task immediately before signaling. */
    result = mon_process_check_target(target->identity.pid, &target->check);
    if (!result)
        result = eligible(handle, target, action);
    if (!result && action != KEEP) {
        target->check = "pidfd_send_signal";
        result = mon_process_signal(handle, action_signals[action]);
    }
    target->signal_accepted = !result && action != KEEP;
    enum audit_stage stage = result ? FAILED : SIGNAL_SENT;
    if (!result && (target->verify || action == KEEP)) {
        target->check = "observe_signal_outcome";
        result = verify_outcome(handle, target, action);
        stage = result ? UNCONFIRMED : VERIFIED;
    }
    int logged = audit(journal, target, action, stage, request, result);
    if (logged) {
        fprintf(stderr, "Containment outcome could not be persisted (signal accepted: %s): %s\n",
                target->signal_accepted ? "yes" : "no", strerror(-logged));
        target->check = "outcome_journal";
        return logged;
    }
    if (!result)
        printf("%s: %s for alert %s (TGID %jd)\n", actions[action],
               stage == VERIFIED ? "outcome verified" : "signal accepted", target->alert_id,
               (intmax_t)target->identity.pid);
    return result;
}

static int run_action(const char *path, struct target *target, enum action action, const char *boot_id)
{
    int directory = mon_log_open_private_directory(path);
    if (directory < 0)
        return directory;
    struct mon_jsonl *journal = NULL;
    /* A local size cap could strand a stopped process by blocking its
     * release record. Replay uses bounded per-record storage. */
    int result = mon_jsonl_open_private_at(&journal, directory, "quarantine.jsonl", INT64_MAX);
    if (result) {
        close(directory);
        return result;
    }

    target->check = "custody_journal";
    if (action == QUARANTINE) {
        target->check = "alert_identity";
        result = find_alert(directory, target);
        if (!result) {
            target->check = "custody_journal";
            result = replay(journal, target, true);
        }
    } else {
        result = replay(journal, target, false);
        if (!result && !target->identity.pid)
            result = action == STATUS ? find_alert(directory, target) : -ENOENT;
        if (!result && action == STATUS)
            result = replay(journal, target, true);
    }
    close(directory);

    struct mon_process_handle handle = {.pidfd = -1, .procfd = -1};
    if (!result && strcmp(target->identity.boot_id, boot_id)) {
        target->check = "boot_identity";
        result = -ESTALE;
    }
    if (!result && action != STATUS) {
        target->check = "custody_state";
        if (action == QUARANTINE && target->custody != UNMANAGED && target->custody != RELEASED)
            result = -EALREADY;
        if (action == RELEASE && target->custody != STOP_PENDING && target->custody != STOP_REQUESTED)
            result = -EPERM;
        if ((action == TERMINATE || action == KEEP) && target->custody != STOP_REQUESTED)
            result = -EPERM;
        if (!result)
            result = mon_process_check_target(target->identity.pid, &target->check);
    }
    if (!result) {
        target->check = "pin_target";
        result = mon_process_open(target->identity.pid, &handle);
    }
    if (action == STATUS) {
        char state = '?';
        if (!result)
            result = mon_process_verify(&handle, target->identity.start_ticks, false, &state, &target->check);
        if (target->identity.pid) {
            const char *observation = result == -ESTALE ? "stale" :
                result == -ESRCH || result == -ENOENT ? "exited" : result ? "unknown" :
                state == 'T' ? "leader_stopped" : state == 't' ? "tracing_stop" : "leader_not_stopped";
            printf("%s TGID=%jd custody=%s observation=%s\n", target->alert_id,
                   (intmax_t)target->identity.pid, custody_names[target->custody], observation);
            if (result == -ESTALE || result == -ESRCH || result == -ENOENT)
                result = 0;
        }
    } else {
        if (!result)
            result = eligible(&handle, target, action);
        result = send_action(journal, target, action, &handle, result);
    }

    mon_process_close(&handle);
    int closed = mon_jsonl_close(&journal);
    if (!result && closed)
        target->check = "custody_journal_close";
    return result ? result : closed;
}

int mon_containment_command(int argc, char **argv)
{
    enum action action = STATUS;
    if (argc > 0) {
        for (size_t i = 1; i < sizeof(actions) / sizeof(actions[0]); ++i)
            if (!strcmp(argv[0], actions[i]))
                action = (enum action)i;
    }
    const bool verify = argc == 7 && action != STATUS && !strcmp(argv[6], "--verify");
    if (argc != (action == STATUS ? 5 : verify ? 7 : 6) ||
        strcmp(argv[0], actions[action]) || strcmp(argv[1], "--log-dir") || !argv[2][0] ||
        strcmp(argv[3], "--alert") || !valid_alert_id(argv[4]) ||
        (action != STATUS && strcmp(argv[5], "--approve"))) {
        fputs("Usage: monitor containment ACTION --log-dir DIR --alert ID [--approve]\n"
              "Actions: status, quarantine, release, terminate, keep. Mutating actions require --approve.\n", stderr);
        return 2;
    }
    char boot_id[MON_BOOT_ID_BYTES];
    int result = mon_containment_admin_context(boot_id);
    if (result == -EACCES && geteuid() != 0) {
        fputs("Containment requires an administrator-run command.\n", stderr);
        return 1;
    }
    if (result) {
        fprintf(stderr, "Containment requires host procfs and initial PID, user and time namespaces: %s\n",
                strerror(-result));
        return 1;
    }
    struct target target = {.alert_id = argv[4], .verify = verify};
    const char *operator_uid = verify ? getenv("MONITOR_CONTAINMENT_OPERATOR_UID") : NULL;
    if (operator_uid) {
        char *end;
        errno = 0;
        unsigned long value = strtoul(operator_uid, &end, 10);
        if (errno || !*operator_uid || *end || value >= UINT32_MAX)
            return 2;
        target.operator_uid = (uint32_t)value;
    }
    /* The on-disk format uses C numeric syntax. A concrete locale also
     * avoids per-record libc locale allocations in json-c 0.18. */
    locale_t numeric = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    if (!numeric) {
        perror("Initialize containment locale");
        return 1;
    }
    locale_t previous = uselocale(numeric);
    if (!previous) {
        perror("Set containment locale");
        freelocale(numeric);
        return 1;
    }
    result = run_action(argv[2], &target, action, boot_id);
    uselocale(previous);
    freelocale(numeric);
    if (result)
        fprintf(stderr, "%s alert %s (%s): %s\n", actions[action], target.alert_id,
                target.check ? target.check : "containment_io", strerror(-result));
    if (result && verify && target.signal_accepted)
        return 3;
    return result ? 1 : 0;
}
