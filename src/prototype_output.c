#define _XOPEN_SOURCE 700

#include "prototype_output.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>

#include "monitor/event_processor.h"
#include "monitor/config.h"
#include "monitor/terminal.h"
#include "alert_logger.h"
#include "alert_manager.h"
#include "event_logger.h"
#include "finding_adapter.h"

#define FINDING_CAPACITY 33u

static int demo_paths(struct mon_prototype_output *output, const char *directory)
{
    char *root = realpath(directory, NULL);
    if (!root)
        return -errno;
    struct stat info;
    int result = 0;
    if (stat(root, &info) != 0)
        result = -errno;
    else if (!S_ISDIR(info.st_mode) || !strcmp(root, "/"))
        result = -EINVAL;
    int exec = snprintf(output->exec_path, sizeof(output->exec_path), "%s/exec-fixture", root);
    int file = snprintf(output->file_path, sizeof(output->file_path), "%s/file-fixture", root);
    /* A path at the wire capture limit is conservatively marked truncated. */
    if (!result && (exec < 0 || file < 0 || (size_t)exec >= sizeof(output->exec_path) - 1 ||
                    (size_t)file >= sizeof(output->file_path) - 1))
        result = -ENAMETOOLONG;
    free(root);
    return result;
}

static int load_rules(struct mon_rule_set *rules, const char *path, struct mon_rule_error *error)
{
    struct stat info;
    if (stat(path, &info) == 0 && S_ISREG(info.st_mode)) {
        int result = mon_rule_set_load_file(rules, path, error);
        return result ? result : mon_rule_set_validate(rules, error);
    }
    return mon_rule_set_load_dir(rules, path, error);
}

int mon_prototype_output_open_daemon(struct mon_prototype_output *output,
                                    const struct mon_daemon_config *config,
                                    struct mon_event_processor *processor)
{
    const char *demo_root = config->demo_root;
    const char *log_dir = config->log_dir;
    const char *rules_path = config->rules_path;
    int result = demo_root ? demo_paths(output, demo_root) : 0;
    if (result)
        return result;
    output->demo_enabled = demo_root != NULL;
    output->processor = processor;
    output->print_alerts = config->print_alerts;
    ssize_t got;
    do {
        got = getrandom(&output->run_id, sizeof(output->run_id), 0);
    } while ((got < 0 && errno == EINTR) || (got == sizeof(output->run_id) && !output->run_id));
    if (got < 0)
        return -errno;
    if (got != sizeof(output->run_id))
        return -EIO;

    if (log_dir) {
        result = mon_log_outputs_open_retained(&output->logs, log_dir, config->logger.max_file_bytes);
        if (!result && mon_containment_host_context(output->containment_boot_id) == 0 &&
            mon_process_clock_anchor(&output->containment_clock) != 0)
            output->containment_boot_id[0] = '\0';
    }
    if (!result && rules_path) {
        struct mon_rule_error error;
        output->rules = mon_rule_set_create();
        if (!output->rules)
            result = -ENOMEM;
        else if (load_rules(output->rules, rules_path, &error)) {
            fprintf(stderr, "Load YAML rules %s:%zu:%zu: %s\n", error.path, error.line, error.column, error.message);
            result = -EINVAL;
        }
    }
    if (!result && (demo_root || rules_path)) {
        struct mon_alert_manager_config manager_config = {
            output->run_id, MON_ALERT_DEFAULT_WINDOW_NS, MON_ALERT_DEFAULT_CAPACITY,
        };
        result = mon_alert_manager_create(&output->alerts, manager_config);
    }
    if (!result && output->rules) {
        output->detector = mon_detector_create(output->rules, processor, config->detector);
        output->findings = calloc(FINDING_CAPACITY, sizeof(*output->findings));
        if (!output->detector || !output->findings)
            result = -ENOMEM;
    }
    if (!result) {
        output->network_activity = mon_network_activity_store_create(4096);
        if (!output->network_activity) result = -ENOMEM;
    }
    if (result)
        mon_prototype_output_close(output);
    return result;
}

int mon_prototype_output_open_config(struct mon_prototype_output *output, const char *log_dir,
                                     const char *demo_root, const char *rules_dir,
                                     struct mon_event_processor *processor)
{
    struct mon_daemon_config config = mon_daemon_config_defaults(NULL);
    config.log_dir = log_dir;
    config.demo_root = demo_root;
    config.rules_path = rules_dir;
    return mon_prototype_output_open_daemon(output, &config, processor);
}

int mon_prototype_output_open(struct mon_prototype_output *output, const char *log_dir, const char *demo_root)
{
    return mon_prototype_output_open_config(output, log_dir, demo_root, NULL, NULL);
}

/* Temporary demo rules apply only to the selected fixtures and loopback endpoint. */
static const char *demo_match(const struct mon_prototype_output *output, const struct mon_decoded_event *event,
                              enum mon_alert_observation *observation)
{
    mon_u32 flags = event->header.flags;
    *observation = MON_ALERT_ATTEMPT;
    if (event->header.event_type == MON_EVENT_PROCESS_EXEC && (flags & MON_FLAG_PATH_VALID) &&
        !(flags & MON_FLAG_PATH_TRUNCATED) && !strcmp(event->wire.exec.filename, output->exec_path)) {
        *observation = MON_ALERT_SUCCEEDED;
        return "DEMO_EXEC";
    }
    if (event->header.event_type == MON_EVENT_FILE_OPEN && (flags & MON_FLAG_PATH_VALID) &&
        !(flags & MON_FLAG_PATH_TRUNCATED) && !strcmp(event->wire.file.path, output->file_path))
        return "DEMO_FILE";
    const unsigned char loopback[] = {127, 0, 0, 1};
    if (event->header.event_type == MON_EVENT_NET_CONNECT && (flags & MON_FLAG_ENDPOINT_VALID) &&
        event->wire.net.family == MON_AF_INET && event->wire.net.dst_port == 4444 &&
        !memcmp(event->wire.net.dst_addr, loopback, sizeof(loopback)))
        return "DEMO_CONNECT";
    return NULL;
}

static uint64_t nanoseconds(struct timespec time)
{
    return (uint64_t)time.tv_sec * UINT64_C(1000000000) + (uint64_t)time.tv_nsec;
}

static int dispatch_alert(struct mon_prototype_output *output, struct mon_dispatched_alert *alert,
                          const struct mon_event_header *header)
{
    if (output->logs) {
        struct mon_process_identity identity;
        const struct mon_alert_process *subject = &alert->details.process;
        if (subject->generation_known && subject->tgid == header->pid &&
            subject->start_ns == header->start_time_ns &&
            (header->flags & MON_FLAG_START_TIME_VALID) && header->pid <= INT32_MAX &&
            mon_process_capture((pid_t)header->pid, header->start_time_ns, header->timestamp_ns,
                                &output->containment_clock, output->containment_boot_id, &identity) == 0) {
            memcpy(alert->containment_boot_id, identity.boot_id, sizeof(identity.boot_id));
            alert->containment_start_ticks = identity.start_ticks;
        }
        int result = mon_log_structured_alert(output->logs, alert);
        if (result)
            return result;
    }
    return output->print_alerts ? mon_alert_print(stderr, alert) : 0;
}

static int submit_details(struct mon_prototype_output *output, struct mon_alert_details *details,
                          const struct mon_event_header *header)
{
    struct timespec now, wall;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -errno;
    if (clock_gettime(CLOCK_REALTIME, &wall) == 0) {
        details->wall_time_known = true;
        details->wall_time_unix_ns = nanoseconds(wall);
    }
    struct mon_dispatched_alert alert;
    int result = mon_alert_manager_submit(output->alerts, details, nanoseconds(now), &alert);
    if (result != MON_ALERT_EMITTED)
        return result < 0 ? result : 0;
    return dispatch_alert(output, &alert, header);
}

int mon_prototype_output_event(void *context, const struct mon_enriched_event *snapshot)
{
    struct mon_prototype_output *output = context;
    int result = output->logs ? mon_log_structured_event(output->logs, output->run_id, snapshot) : 0;
    if (result)
        return result;
    const struct mon_event_header *header = &snapshot->event.header;
    if (output->detector) {
        size_t count;
        result = mon_detector_evaluate(output->detector, snapshot, output->findings, FINDING_CAPACITY, &count);
        if (result)
            return result;
        struct mon_finding_sources sources = {
            .processor = output->processor, .rules = output->rules, .find_rule = mon_rule_find_by_id,
        };
        for (size_t i = 0; i < count; ++i) {
            struct mon_alert_details details;
            result = mon_finding_to_alert_details(&details, &output->findings[i], &sources);
            if (!result)
                result = submit_details(output, &details, header);
            if (result)
                return result;
        }
    }
    if (!output->alerts)
        return 0;
    if (!output->demo_enabled)
        return 0;
    enum mon_alert_observation observation;
    const char *rule = demo_match(output, &snapshot->event, &observation);
    if (!rule)
        return 0;

    struct mon_alert_details details = {
        .severity = MON_ALERT_LOW, .score = 1, .rule_count = 1,
        .evidence_count = 1, .evidence = {{snapshot->id, observation}},
        .explanation = "Matched the opt-in benign demonstration rule",
    };
    details.process.tgid = header->pid;
    details.process.generation_known = (header->flags & MON_FLAG_START_TIME_VALID) != 0;
    details.process.start_ns = header->start_time_ns;
    strcpy(details.rules[0].id, rule);
    return submit_details(output, &details, header);
}

int mon_prototype_output_close(struct mon_prototype_output *output)
{
    mon_detector_destroy(output->detector);
    output->detector = NULL;
    free(output->findings);
    output->findings = NULL;
    mon_rule_set_destroy(output->rules);
    output->rules = NULL;
    mon_network_activity_store_destroy(&output->network_activity);
    mon_alert_manager_destroy(&output->alerts);
    return output->logs ? mon_log_outputs_close(&output->logs) : 0;
}
