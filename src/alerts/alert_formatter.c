#define _POSIX_C_SOURCE 200809L

#include "alert_formatter.h"

#include <errno.h>
#include <inttypes.h>
#include <time.h>

#define NS_PER_SECOND UINT64_C(1000000000)

static void print_quoted(FILE *stream, const char *text)
{
    fputc('"', stream);
    for (const unsigned char *byte = (const unsigned char *)text; *byte; ++byte) {
        if (*byte < 0x20 || *byte >= 0x7f) {
            fprintf(stream, "\\x%02x", (unsigned int)*byte);
        } else {
            if (*byte == '"' || *byte == '\\')
                fputc('\\', stream);
            fputc(*byte, stream);
        }
    }
    fputc('"', stream);
}

static void print_process(FILE *stream, const struct mon_alert_process *process)
{
    if (!process->tgid) {
        fputs(" process=unknown", stream);
        return;
    }
    fprintf(stream, " tgid=%" PRIu32, process->tgid);
    if (process->generation_known)
        fprintf(stream, " start_ns=%" PRIu64, process->start_ns);
    if (process->parent_tgid)
        fprintf(stream, " parent_tgid=%" PRIu32, process->parent_tgid);
    if (process->parent_generation_known)
        fprintf(stream, " parent_start_ns=%" PRIu64, process->parent_start_ns);
    if (process->comm[0]) {
        fputs(" comm=", stream);
        print_quoted(stream, process->comm);
    }
    if (process->executable[0]) {
        fputs(" executable=", stream);
        print_quoted(stream, process->executable);
    }
}

int mon_alert_print(FILE *stream, const struct mon_dispatched_alert *alert)
{
    if (!stream || !alert || !mon_alert_details_valid(&alert->details))
        return -EINVAL;
    char id[MON_ALERT_ID_BYTES];
    int result = mon_alert_id_format(id, sizeof(id), alert->id);
    if (result)
        return result;
    const struct mon_alert_details *details = &alert->details;
    char utc[32];
    if (details->wall_time_known) {
        uint64_t seconds = details->wall_time_unix_ns / NS_PER_SECOND;
        time_t time = (time_t)seconds;
        struct tm parts;
        if (time < 0 || (uint64_t)time != seconds || !gmtime_r(&time, &parts) ||
            !strftime(utc, sizeof(utc), "%Y-%m-%dT%H:%M:%S", &parts))
            return -EOVERFLOW;
    }

    fprintf(stream, "ALERT severity=%s id=%s score=%" PRIu32
                    " emitted_monotonic_ns=%" PRIu64,
            mon_alert_severity_name(details->severity), id, details->score, alert->emitted_monotonic_ns);
    if (details->wall_time_known)
        fprintf(stream, " wall_time=%s.%09" PRIu64 "Z", utc, details->wall_time_unix_ns % NS_PER_SECOND);
    else
        fputs(" wall_time=unknown", stream);
    print_process(stream, &details->process);

    for (size_t i = 0; i < details->rule_count; ++i) {
        const struct mon_alert_rule *rule = &details->rules[i];
        fputs(" rule=", stream);
        print_quoted(stream, rule->id);
        if (rule->name[0]) {
            fputs(" name=", stream);
            print_quoted(stream, rule->name);
        }
        if (rule->description[0]) {
            fputs(" description=", stream);
            print_quoted(stream, rule->description);
        }
    }
    fputs(" evidence=[", stream);
    for (size_t i = 0; i < details->evidence_count; ++i) {
        const struct mon_alert_evidence *evidence = &details->evidence[i];
        fprintf(stream, "%s%" PRIu64 ":%s", i ? "," : "", evidence->event_id,
                mon_alert_observation_name(evidence->observation));
    }
    fputs("] explanation=", stream);
    print_quoted(stream, details->explanation);
    return fputc('\n', stream) == EOF || ferror(stream) ? -EIO : 0;
}
