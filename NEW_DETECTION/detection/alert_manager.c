#define _POSIX_C_SOURCE 200809L

#include "detection/alert_manager.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SECOND UINT64_C(1000000000)

enum sink_kind {
    SINK_CALLBACK,
    SINK_TEXT,
    SINK_JSONL,
};

struct sink {
    enum sink_kind kind;
    mon_alert_sink_fn callback;
    void *context;
    FILE *stream;
    enum mon_severity min_severity;
};

struct slot {
    struct mon_alert alert;
    mon_u32 published_count;
    enum mon_severity published_severity;
};

struct mon_alert_manager {
    struct mon_alert_manager_config config;
    struct slot *slots;
    mon_u64 created; /* highest ID handed out */
    struct sink sinks[MON_ALERT_MAX_SINKS];
    size_t sink_count;
    struct mon_alert_manager_stats stats;
};

static mon_u64 realtime_ns(void *context)
{
    struct timespec now;
    (void)context;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0)
        return 0;
    return (mon_u64)now.tv_sec * SECOND + (mon_u64)now.tv_nsec;
}

void mon_alert_manager_config_default(struct mon_alert_manager_config *config)
{
    *config = (struct mon_alert_manager_config){
        .capacity = 512,
        .dedup_window_ns = 30 * SECOND,
        .wall_clock_ns = realtime_ns,
    };
}

struct mon_alert_manager *mon_alert_manager_create(const struct mon_alert_manager_config *config)
{
    struct mon_alert_manager_config effective;
    mon_alert_manager_config_default(&effective);
    if (config) {
        if (config->capacity)
            effective.capacity = config->capacity;
        if (config->dedup_window_ns)
            effective.dedup_window_ns = config->dedup_window_ns;
        if (config->wall_clock_ns) {
            effective.wall_clock_ns = config->wall_clock_ns;
            effective.clock_context = config->clock_context;
        }
    }
    if (effective.capacity > SIZE_MAX / sizeof(struct slot))
        return NULL;

    struct mon_alert_manager *manager = calloc(1, sizeof(*manager));
    if (!manager)
        return NULL;
    manager->config = effective;
    manager->slots = calloc(effective.capacity, sizeof(*manager->slots));
    if (!manager->slots) {
        free(manager);
        return NULL;
    }
    return manager;
}

void mon_alert_manager_destroy(struct mon_alert_manager *manager)
{
    if (!manager)
        return;
    free(manager->slots);
    free(manager);
}

int mon_alert_manager_add_sink(struct mon_alert_manager *manager, mon_alert_sink_fn fn, void *context,
                               enum mon_severity min_severity)
{
    if (!fn || manager->sink_count >= MON_ALERT_MAX_SINKS)
        return -1;
    manager->sinks[manager->sink_count++] = (struct sink){
        .kind = SINK_CALLBACK, .callback = fn, .context = context, .min_severity = min_severity,
    };
    return 0;
}

static int add_stream_sink(struct mon_alert_manager *manager, enum sink_kind kind, FILE *stream,
                           enum mon_severity min_severity)
{
    if (!stream || manager->sink_count >= MON_ALERT_MAX_SINKS)
        return -1;
    manager->sinks[manager->sink_count++] = (struct sink){
        .kind = kind, .stream = stream, .min_severity = min_severity,
    };
    return 0;
}

int mon_alert_manager_add_text_sink(struct mon_alert_manager *manager, FILE *stream,
                                    enum mon_severity min_severity)
{
    return add_stream_sink(manager, SINK_TEXT, stream, min_severity);
}

int mon_alert_manager_add_jsonl_sink(struct mon_alert_manager *manager, FILE *stream,
                                     enum mon_severity min_severity)
{
    return add_stream_sink(manager, SINK_JSONL, stream, min_severity);
}

static void publish(struct mon_alert_manager *manager, struct slot *slot, enum mon_alert_phase phase)
{
    const struct mon_alert *alert = &slot->alert;
    for (size_t i = 0; i < manager->sink_count; ++i) {
        const struct sink *sink = &manager->sinks[i];
        if (alert->severity < sink->min_severity)
            continue;
        switch (sink->kind) {
        case SINK_CALLBACK:
            sink->callback(sink->context, alert, phase);
            break;
        case SINK_TEXT:
            if (mon_alert_write_text(sink->stream, alert, phase) < 0)
                ++manager->stats.sink_errors;
            break;
        case SINK_JSONL:
            if (mon_alert_write_json(sink->stream, alert, phase) < 0)
                ++manager->stats.sink_errors;
            break;
        }
    }
    slot->published_count = alert->count;
    slot->published_severity = alert->severity;
}

/* An ID is retained while it is within the last `capacity` created. */
static struct slot *slot_for(const struct mon_alert_manager *manager, mon_u64 id)
{
    if (id == 0 || id > manager->created || manager->created - id >= manager->config.capacity)
        return NULL;
    return &manager->slots[(id - 1) % manager->config.capacity];
}

static bool same_process(struct mon_process_id a, struct mon_process_id b)
{
    return a.tgid == b.tgid && a.start_ns == b.start_ns;
}

static struct slot *find_duplicate(struct mon_alert_manager *manager, const struct mon_alert *candidate)
{
    mon_u64 oldest = manager->created > manager->config.capacity
                         ? manager->created - manager->config.capacity + 1 : 1;
    for (mon_u64 id = manager->created; id >= oldest && id > 0; --id) {
        struct slot *slot = slot_for(manager, id);
        const struct mon_alert *existing = &slot->alert;
        if (existing->kind != candidate->kind || strcmp(existing->rule_id, candidate->rule_id) != 0 ||
            !same_process(existing->origin, candidate->origin))
            continue;
        if (candidate->last_ns <= existing->last_ns ||
            candidate->last_ns - existing->last_ns <= manager->config.dedup_window_ns)
            return slot;
    }
    return NULL;
}

static void merge(struct slot *slot, const struct mon_alert *candidate)
{
    struct mon_alert *alert = &slot->alert;

    alert->count += candidate->count ? candidate->count : 1;
    if (candidate->last_ns > alert->last_ns)
        alert->last_ns = candidate->last_ns;
    if (candidate->first_ns < alert->first_ns)
        alert->first_ns = candidate->first_ns;
    if (candidate->score > alert->score) {
        alert->score = candidate->score;
        memcpy(alert->reasons, candidate->reasons, sizeof(alert->reasons));
        alert->reason_count = candidate->reason_count;
    }
    if (candidate->severity > alert->severity)
        alert->severity = candidate->severity;
    for (size_t i = 0; i < candidate->evidence_count && alert->evidence_count < MON_ALERT_MAX_EVIDENCE; ++i) {
        bool known = false;
        for (size_t j = 0; j < alert->evidence_count; ++j)
            known = known || alert->evidence[j].event_id == candidate->evidence[i].event_id;
        if (!known)
            alert->evidence[alert->evidence_count++] = candidate->evidence[i];
    }
}

enum mon_alert_submit_result mon_alert_manager_submit(struct mon_alert_manager *manager,
                                                      const struct mon_alert *candidate,
                                                      mon_u64 *out_id)
{
    if (!candidate || !candidate->rule_id[0] || candidate->severity <= MON_SEVERITY_NONE ||
        candidate->severity >= MON_SEVERITY_COUNT)
        return MON_ALERT_SUBMIT_ERROR;
    ++manager->stats.submitted;

    struct slot *duplicate = find_duplicate(manager, candidate);
    if (duplicate) {
        merge(duplicate, candidate);
        ++manager->stats.merged;
        if (out_id)
            *out_id = duplicate->alert.id;
        if (duplicate->alert.severity > duplicate->published_severity) {
            publish(manager, duplicate, MON_ALERT_UPDATE);
            ++manager->stats.updates_published;
        }
        return MON_ALERT_SUBMIT_MERGED;
    }

    mon_u64 id = manager->created + 1;
    struct slot *slot = &manager->slots[(id - 1) % manager->config.capacity];
    if (manager->created >= manager->config.capacity)
        ++manager->stats.overwritten;
    manager->created = id;

    memset(slot, 0, sizeof(*slot));
    slot->alert = *candidate;
    slot->alert.id = id;
    snprintf(slot->alert.id_text, sizeof(slot->alert.id_text), "ALR-%06" PRIu64, id);
    if (!slot->alert.count)
        slot->alert.count = 1;
    slot->alert.wall_time_ns = manager->config.wall_clock_ns(manager->config.clock_context);
    ++manager->stats.created;
    ++manager->stats.by_severity[slot->alert.severity];
    if (out_id)
        *out_id = id;
    publish(manager, slot, MON_ALERT_NEW);
    return MON_ALERT_SUBMIT_NEW;
}

void mon_alert_manager_flush(struct mon_alert_manager *manager)
{
    mon_u64 oldest = manager->created > manager->config.capacity
                         ? manager->created - manager->config.capacity + 1 : 1;
    for (mon_u64 id = oldest; id <= manager->created && id > 0; ++id) {
        struct slot *slot = slot_for(manager, id);
        if (slot && slot->alert.count > slot->published_count) {
            publish(manager, slot, MON_ALERT_UPDATE);
            ++manager->stats.updates_published;
        }
    }
}

mon_u64 mon_alert_manager_total(const struct mon_alert_manager *manager)
{
    return manager->created;
}

const struct mon_alert *mon_alert_manager_peek(const struct mon_alert_manager *manager, mon_u64 id)
{
    const struct slot *slot = slot_for(manager, id);
    return slot ? &slot->alert : NULL;
}

void mon_alert_manager_stats_get(const struct mon_alert_manager *manager,
                                 struct mon_alert_manager_stats *stats)
{
    *stats = manager->stats;
}

/* ========================================================================= */
/* Text writer                                                               */
/* ========================================================================= */

/* Terminal-safe: control and non-ASCII bytes are shown as \xNN, as the event printer does. */
static void put_escaped(FILE *stream, const char *text, size_t length)
{
    fputc('"', stream);
    for (size_t i = 0; i < length; ++i) {
        unsigned char byte = (unsigned char)text[i];
        if (byte == '"' || byte == '\\')
            fprintf(stream, "\\%c", byte);
        else if (byte < 32 || byte > 126)
            fprintf(stream, "\\x%02x", byte);
        else
            fputc(byte, stream);
    }
    fputc('"', stream);
}

static void format_wall_time(char *out, size_t size, mon_u64 wall_ns)
{
    time_t seconds = (time_t)(wall_ns / SECOND);
    unsigned micros = (unsigned)((wall_ns % SECOND) / 1000u);
    struct tm parts;
    if (wall_ns == 0 || !gmtime_r(&seconds, &parts)) {
        snprintf(out, size, "unknown");
        return;
    }
    size_t used = strftime(out, size, "%Y-%m-%dT%H:%M:%S", &parts);
    if (used == 0 || used + 9 > size) {
        snprintf(out, size, "unknown");
        return;
    }
    snprintf(out + used, size - used, ".%06uZ", micros);
}

int mon_alert_write_text(FILE *stream, const struct mon_alert *alert, enum mon_alert_phase phase)
{
    char when[40];

    format_wall_time(when, sizeof(when), alert->wall_time_ns);
    fprintf(stream, "[%s %u] %s %s %s%s", mon_severity_name(alert->severity), alert->score,
            alert->id_text, alert->rule_id, alert->name,
            alert->kind == MON_ALERT_CORRELATION ? " (correlated)" : "");
    if (phase == MON_ALERT_UPDATE)
        fprintf(stream, " [update: %" PRIu32 " occurrences]", alert->count);
    else if (alert->count > 1)
        fprintf(stream, " [x%" PRIu32 "]", alert->count);
    fprintf(stream, "\n  time    : %s\n  process : pid=%" PRIu32 " uid=%" PRIu32 " comm=",
            when, alert->process.tgid, alert->uid);
    put_escaped(stream, alert->comm, strnlen(alert->comm, sizeof(alert->comm)));
    if (alert->image_valid) {
        fputs(" image=", stream);
        put_escaped(stream, alert->image, strnlen(alert->image, sizeof(alert->image)));
    }
    if (alert->kind == MON_ALERT_CORRELATION && alert->origin.tgid != alert->process.tgid)
        fprintf(stream, " (chain started at pid=%" PRIu32 ")", alert->origin.tgid);
    fputc('\n', stream);
    if (alert->description[0])
        fprintf(stream, "  what    : %s\n", alert->description);
    for (size_t i = 0; i < alert->reason_count; ++i)
        fprintf(stream, "  %s : %s\n", i == 0 ? "why    " : "       ", alert->reasons[i].text);
    for (size_t i = 0; i < alert->evidence_count; ++i)
        fprintf(stream, "  %s : #%" PRIu64 " %s\n", i == 0 ? "evidence" : "        ",
                alert->evidence[i].event_id, alert->evidence[i].summary);
    fputc('\n', stream);
    return fflush(stream) == EOF || ferror(stream) ? -1 : 0;
}

/* ========================================================================= */
/* JSON Lines writer                                                         */
/* ========================================================================= */

/* Length of a valid UTF-8 sequence starting at s (1-4), or 0 if invalid. */
static size_t utf8_length(const unsigned char *s, size_t remaining)
{
    if (s[0] < 0x80)
        return 1;
    size_t need;
    unsigned code;
    if (s[0] >= 0xC2 && s[0] <= 0xDF) {
        need = 2;
        code = s[0] & 0x1Fu;
    } else if (s[0] >= 0xE0 && s[0] <= 0xEF) {
        need = 3;
        code = s[0] & 0x0Fu;
    } else if (s[0] >= 0xF0 && s[0] <= 0xF4) {
        need = 4;
        code = s[0] & 0x07u;
    } else {
        return 0;
    }
    if (remaining < need)
        return 0;
    for (size_t i = 1; i < need; ++i) {
        if ((s[i] & 0xC0u) != 0x80u)
            return 0;
        code = (code << 6) | (s[i] & 0x3Fu);
    }
    if ((need == 3 && (code < 0x800u || (code >= 0xD800u && code <= 0xDFFFu))) ||
        (need == 4 && (code < 0x10000u || code > 0x10FFFFu)))
        return 0;
    return need;
}

/* Valid UTF-8 passes through; any other byte becomes U+FFFD, so the output is always valid JSON text. */
static void json_string(FILE *stream, const char *text, size_t length)
{
    const unsigned char *s = (const unsigned char *)text;
    fputc('"', stream);
    for (size_t i = 0; i < length;) {
        unsigned char byte = s[i];
        if (byte == '"' || byte == '\\') {
            fprintf(stream, "\\%c", byte);
            ++i;
        } else if (byte < 0x20 || byte == 0x7F) {
            fprintf(stream, "\\u%04x", byte);
            ++i;
        } else if (byte < 0x80) {
            fputc(byte, stream);
            ++i;
        } else {
            size_t n = utf8_length(s + i, length - i);
            if (n == 0) {
                fputs("\\ufffd", stream);
                ++i;
            } else {
                fwrite(s + i, 1, n, stream);
                i += n;
            }
        }
    }
    fputc('"', stream);
}

static void json_cstr(FILE *stream, const char *text, size_t max)
{
    json_string(stream, text, strnlen(text, max));
}

int mon_alert_write_json(FILE *stream, const struct mon_alert *alert, enum mon_alert_phase phase)
{
    char when[40];
    format_wall_time(when, sizeof(when), alert->wall_time_ns);

    /*
     * Nanosecond fields are JSON numbers. Monotonic timestamps stay below 2^53
     * for about 104 days of uptime; consumers that need exactness beyond that
     * must parse them as 64-bit integers.
     */
    fprintf(stream, "{\"schema\":\"mon.alert.v1\",\"phase\":\"%s\",\"alert_id\":\"%s\",\"kind\":\"%s\","
            "\"rule_id\":", phase == MON_ALERT_NEW ? "new" : "update", alert->id_text,
            alert->kind == MON_ALERT_RULE ? "rule" : "correlation");
    json_cstr(stream, alert->rule_id, sizeof(alert->rule_id));
    fputs(",\"name\":", stream);
    json_cstr(stream, alert->name, sizeof(alert->name));
    fputs(",\"description\":", stream);
    json_cstr(stream, alert->description, sizeof(alert->description));
    fprintf(stream, ",\"severity\":\"%s\",\"score\":%u,\"count\":%" PRIu32 ",\"time\":\"%s\","
            "\"first_ns\":%" PRIu64 ",\"last_ns\":%" PRIu64 ",\"tags\":[",
            mon_severity_name(alert->severity), alert->score, alert->count, when,
            alert->first_ns, alert->last_ns);
    for (size_t i = 0; i < alert->tag_count; ++i) {
        if (i)
            fputc(',', stream);
        json_cstr(stream, alert->tags[i], sizeof(alert->tags[i]));
    }
    fprintf(stream, "],\"process\":{\"pid\":%" PRIu32 ",\"start_ns\":%" PRIu64 ",\"uid\":%" PRIu32
            ",\"comm\":", alert->process.tgid, alert->process.start_ns, alert->uid);
    json_cstr(stream, alert->comm, sizeof(alert->comm));
    fputs(",\"image\":", stream);
    if (alert->image_valid)
        json_cstr(stream, alert->image, sizeof(alert->image));
    else
        fputs("null", stream);
    fprintf(stream, "},\"origin\":{\"pid\":%" PRIu32 ",\"start_ns\":%" PRIu64 "},\"evidence\":[",
            alert->origin.tgid, alert->origin.start_ns);
    for (size_t i = 0; i < alert->evidence_count; ++i) {
        const struct mon_evidence *evidence = &alert->evidence[i];
        const char *type = mon_event_name(evidence->event_type);
        fprintf(stream, "%s{\"event_id\":%" PRIu64 ",\"time_ns\":%" PRIu64 ",\"type\":\"%s\",\"summary\":",
                i ? "," : "", evidence->event_id, evidence->timestamp_ns, type ? type : "UNKNOWN");
        json_cstr(stream, evidence->summary, sizeof(evidence->summary));
        fputc('}', stream);
    }
    fputs("],\"reasons\":[", stream);
    for (size_t i = 0; i < alert->reason_count; ++i) {
        fprintf(stream, "%s{\"points\":%u,\"text\":", i ? "," : "", alert->reasons[i].points);
        json_cstr(stream, alert->reasons[i].text, sizeof(alert->reasons[i].text));
        fputc('}', stream);
    }
    fputs("]}\n", stream);
    return fflush(stream) == EOF || ferror(stream) ? -1 : 0;
}
