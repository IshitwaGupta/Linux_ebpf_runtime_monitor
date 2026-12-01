#define _POSIX_C_SOURCE 200809L

#include "live_risk.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "jsonl_writer.h"
#include "monitor/detector.h"

#define RANK_LIMIT 64

struct rank {
    struct mon_process_id id;
    mon_u32 score;
    struct mon_process_snapshot process;
};

struct ranking {
    const struct mon_prototype_output *output;
    struct rank rows[RANK_LIMIT];
    size_t count;
};

int mon_live_risk_descriptor(void)
{
    const char *text = getenv("MONITOR_LIVE_RISK_FD");
    if (!text || !*text)
        return -1;
    char *tail;
    errno = 0;
    long fd = strtol(text, &tail, 10);
    struct stat info;
    if (errno || *tail || fd < 3 || fd > INT_MAX || fstat((int)fd, &info) ||
        !S_ISREG(info.st_mode) || info.st_nlink || info.st_uid != geteuid())
        return -1;
    return (int)fd;
}

static void rank_process(void *context, struct mon_process_id id, const struct mon_risk_assessment *assessment)
{
    struct ranking *ranking = context;
    size_t slot = 0;
    while (slot < ranking->count &&
           (ranking->rows[slot].score > assessment->total_score ||
            (ranking->rows[slot].score == assessment->total_score && ranking->rows[slot].id.tgid < id.tgid)))
        ++slot;
    if (slot == RANK_LIMIT)
        return;
    struct mon_process_snapshot process;
    if (!mon_event_processor_process_lookup(ranking->output->processor, id, &process) ||
        process.lifecycle == MON_PROCESS_LEADER_EXITED)
        return;
    if (ranking->count < RANK_LIMIT)
        ++ranking->count;
    memmove(&ranking->rows[slot + 1], &ranking->rows[slot],
            (ranking->count - slot - 1) * sizeof(ranking->rows[0]));
    ranking->rows[slot] = (struct rank){id, assessment->total_score, process};
}

static int add_factor(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_score_factor *factor = &((const struct mon_risk_assessment *)context)->factors[index];
    int result = mon_json_add_uint(record, "event_id", factor->event_id);
    if (!result) result = mon_json_add_uint(record, "points", factor->points);
    if (!result) result = mon_json_add_bool(record, "capped", factor->capped);
    if (!result) result = mon_json_add_text(record, "rule_id", factor->rule_id, strlen(factor->rule_id));
    if (!result) result = mon_json_add_text(record, "reason", factor->reason, strlen(factor->reason));
    return result;
}

static int add_process(struct mon_json_record *record, size_t index, const void *context)
{
    const struct ranking *ranking = context;
    const struct rank *row = &ranking->rows[index];
    struct mon_risk_assessment score;
    if (!mon_detector_process_score(ranking->output->detector, row->id, &score))
        return -EINVAL;
    const char *severity = mon_severity_name(score.severity);
    int result = mon_json_add_uint(record, "tgid", row->id.tgid);
    if (!result) result = mon_json_add_uint(record, "start_ns", row->id.start_ns);
    if (!result) result = mon_json_add_uint(record, "score", score.total_score);
    if (!result) result = mon_json_add_text(record, "severity", severity, strlen(severity));
    if (!result && row->process.comm_valid) {
        const char *comm = row->process.comm;
        size_t length = strnlen(comm, sizeof(row->process.comm));
        result = mon_json_add_text_or_hex(record, "comm", "comm_hex", comm, length);
    }
    if (!result) result = mon_json_add_object_array(record, "score_factors", score.factor_count, add_factor, &score);
    return result;
}

int mon_live_risk_publish(int fd, const struct mon_prototype_output *output, mon_u64 now)
{
    struct ranking ranking = {.output = output};
    mon_detector_visit_scores(output->detector, rank_process, &ranking);
    struct mon_json_record *record = NULL;
    const char *text;
    size_t length;
    int result = mon_json_record_create(&record, 1);
    if (!result) result = mon_log_add_run_id(record, output->run_id);
    if (!result) result = mon_json_add_uint(record, "sample_ns", now);
    if (!result) result = mon_json_add_object_array(record, "processes", ranking.count, add_process, &ranking);
    if (!result) result = mon_json_serialize(record, &text, &length);
    if (!result) {
        struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        if (fcntl(fd, F_SETLK, &lock) < 0) {
            /* A reader already has the previous complete snapshot. */
            result = errno == EACCES || errno == EAGAIN ? 0 : -errno;
        } else {
            if (pwrite(fd, text, length, 0) != (ssize_t)length || ftruncate(fd, (off_t)length))
                result = -EIO;
            lock.l_type = F_UNLCK;
            if (fcntl(fd, F_SETLK, &lock) < 0 && !result)
                result = -errno;
        }
    }
    mon_json_record_destroy(record);
    return result;
}
