#define _XOPEN_SOURCE 700

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "jsonl_writer.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

ssize_t __real_write(int fd, const void *data, size_t size);
int __real_fsync(int fd);
int __real_close(int fd);
static int write_stage;
static unsigned int flush_calls;
static bool flush_error, close_error;

ssize_t __wrap_write(int fd, const void *data, size_t size)
{
    switch (write_stage) {
    case 1:
        ++write_stage;
        errno = EINTR;
        return -1;
    case 2:
        ++write_stage;
        return __real_write(fd, data, 3);
    case 3:
        write_stage = 0;
        errno = ENOSPC;
        return -1;
    default:
        return __real_write(fd, data, size);
    }
}

int __wrap_fsync(int fd)
{
    ++flush_calls;
    if (!flush_error)
        return __real_fsync(fd);
    errno = EIO;
    return -1;
}

int __wrap_close(int fd)
{
    int result = __real_close(fd);
    if (!close_error || result < 0)
        return result;
    errno = EIO;
    return -1;
}

static int serialization(void)
{
    struct mon_json_record *record = NULL;
    const char sample[] = {'\xc3', '\xa9', '\xf0', '\x9f', '\x90', '\xa7',
                           '"', '\\', '\n', '\r', '\t', '\b', '\f', '\033', '\0'};
    const char invalid[][5] = {
        "\xff", "\xc0\x80", "\xed\xa0\x80", "\xe2\x82",
        "\xf4\x90\x80\x80", "\xe0\x9f\x80", "\xe2\x28\xa1",
    };
    const size_t lengths[] = {1, 2, 3, 2, 4, 3, 3};
    const unsigned char opaque[] = {0xff, 0x00, 0x0a, 0x5c};
    CHECK(mon_json_record_create(&record, 0) == -EINVAL && !record);
    CHECK(mon_json_record_create(&record, 7) == 0);
    CHECK(mon_json_add_uint(record, "schema_version", 9) == -EEXIST);
    CHECK(mon_json_add_text(record, "text\n\"\\", sample, sizeof(sample)) == 0);
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i)
        CHECK(mon_json_add_text(record, "invalid", invalid[i], lengths[i]) == -EILSEQ);
    CHECK(mon_json_add_null(record, "\xff") == -EILSEQ);
    CHECK(mon_json_add_bytes(record, "opaque_hex", opaque, sizeof(opaque)) == 0);
    CHECK(mon_json_add_int(record, "negative", INT64_MIN) == 0);
    CHECK(mon_json_add_uint(record, "unsigned", UINT64_MAX) == 0);
    CHECK(mon_json_add_bool(record, "boolean", true) == 0);
    CHECK(mon_json_add_null(record, "empty") == 0);
    CHECK(mon_json_add_bool(record, "empty", false) == -EEXIST);

    const char *text;
    size_t size;
    CHECK(mon_json_serialize(record, &text, &size) == 0);
    for (size_t i = 0; i < size; ++i)
        CHECK((unsigned char)text[i] >= 32);
    const char expected[] =
        "{\"schema_version\":7,\"text\\n\\\"\\\\\":\""
        "\xc3\xa9\xf0\x9f\x90\xa7\\\"\\\\\\n\\r\\t\\b\\f\\u001b\\u0000\","
        "\"opaque_hex\":\"ff000a5c\",\"negative\":-9223372036854775808,"
        "\"unsigned\":18446744073709551615,\"boolean\":true,\"empty\":null}";
    CHECK(size == sizeof(expected) - 1 && memcmp(text, expected, size) == 0);
    mon_json_record_destroy(record);
    return 0;
}

static int build_child(struct mon_json_record *child, size_t index, const void *context)
{
    const size_t *fail_at = context;
    int result = mon_json_add_uint(child, "index", index);
    return !result && index == *fail_at ? -EIO : result;
}

static int nested_serialization(void)
{
    struct mon_json_record *record = NULL;
    CHECK(mon_json_record_create(&record, 1) == 0);
    const size_t fail_first = 0, fail_second = 1, no_failure = SIZE_MAX;
    CHECK(mon_json_add_object(record, "object", build_child, &fail_first) == -EIO);
    CHECK(mon_json_add_object_array(record, "items", 2, build_child, &fail_second) == -EIO);
    CHECK(mon_json_add_object(record, "object", build_child, &no_failure) == 0);
    CHECK(mon_json_add_object_array(record, "items", 2, build_child, &no_failure) == 0);
    CHECK(mon_json_add_object_array(record, "items", 2, build_child, &no_failure) == -EEXIST);
    CHECK(mon_json_add_object_array(record, "empty", 0, build_child, &fail_first) == 0);
    const char *text;
    size_t size;
    CHECK(mon_json_serialize(record, &text, &size) == 0);
    const char expected[] = "{\"schema_version\":1,\"object\":{\"index\":0},"
                            "\"items\":[{\"index\":0},{\"index\":1}],\"empty\":[]}";
    CHECK(size == sizeof(expected) - 1 && strcmp(text, expected) == 0);
    mon_json_record_destroy(record);
    return 0;
}

static int file_lifecycle(const char *path)
{
    struct mon_jsonl *file = NULL, *second = NULL;
    struct mon_json_record *record = NULL;
    CHECK(mon_json_record_create(&record, 1) == 0);
    CHECK(mon_json_add_text(record, "text", "first\nline", 10) == 0);
    const char *serialized;
    size_t size;
    CHECK(mon_json_serialize(record, &serialized, &size) == 0);
    uint64_t line_size = size + 1;
    mode_t old_mask = umask(0);
    int status = mon_jsonl_open(&file, path, line_size * 2);
    umask(old_mask);
    CHECK(status == 0);
    struct stat info;
    CHECK(stat(path, &info) == 0 && (info.st_mode & 0777) == 0600);
    status = mon_jsonl_open(&second, path, line_size * 2);
    CHECK(status == -EWOULDBLOCK && !second);
    CHECK(mon_jsonl_append(file, record) == 0);

    write_stage = 1;
    CHECK(mon_jsonl_append(file, record) == -ENOSPC && write_stage == 0);
    CHECK(stat(path, &info) == 0 && (uint64_t)info.st_size == line_size);
    flush_error = true;
    CHECK(mon_jsonl_flush(file) == -EIO);
    flush_error = false;
    CHECK(mon_jsonl_flush(file) == 0);
    CHECK(mon_jsonl_close(&file) == 0 && !file);
    CHECK(mon_jsonl_close(&file) == 0);
    CHECK(mon_jsonl_open(&file, path, line_size - 1) == -EFBIG && !file);
    CHECK(mon_jsonl_open(&file, path, line_size * 2) == 0);
    mon_json_record_destroy(record);
    record = NULL;
    CHECK(mon_json_record_create(&record, 1) == 0);
    CHECK(mon_json_add_text(record, "text", "other\nline", 10) == 0);
    CHECK(mon_jsonl_append(file, record) == 0);
    CHECK(mon_jsonl_append(file, record) == -EFBIG);
    char oversized[MON_JSONL_MAX_LINE_BYTES];
    memset(oversized, 'x', sizeof(oversized));
    CHECK(mon_json_add_text(record, "oversized", oversized, sizeof(oversized)) == 0);
    CHECK(mon_jsonl_append(file, record) == -E2BIG);
    close_error = true;
    CHECK(mon_jsonl_close(&file) == -EIO && !file);
    close_error = false;
    CHECK(mon_jsonl_open(&file, path, line_size * 2) == 0);
    flush_error = true;
    CHECK(mon_jsonl_close(&file) == -EIO && !file);
    flush_error = false;
    CHECK(mon_jsonl_open(&file, path, line_size * 2) == 0);
    CHECK(mon_jsonl_close(&file) == 0);
    mon_json_record_destroy(record);

    FILE *stream = fopen(path, "r");
    CHECK(stream);
    char line[256];
    for (int i = 0; i < 2; ++i) {
        CHECK(fgets(line, sizeof(line), stream));
        CHECK(strlen(line) == line_size && line[line_size - 1] == '\n');
        const char *expected = i == 0 ? "{\"schema_version\":1,\"text\":\"first\\nline\"}\n" :
                                       "{\"schema_version\":1,\"text\":\"other\\nline\"}\n";
        CHECK(strcmp(line, expected) == 0);
    }
    CHECK(fgetc(stream) == EOF && !ferror(stream) && fclose(stream) == 0);
    return 0;
}

static int unsafe_paths(const char *path, const char *alias)
{
    struct mon_jsonl *file = NULL;
    CHECK(mon_jsonl_open(&file, path, 0) == -EINVAL);
    CHECK(mon_jsonl_open(&file, "/dev/null/no-such-log", 1024) == -ENOTDIR);
    CHECK(chmod(path, 0644) == 0);
    CHECK(mon_jsonl_open(&file, path, 1024) == -EPERM && !file);
    CHECK(chmod(path, 0600) == 0);
    CHECK(symlink(path, alias) == 0);
    CHECK(mon_jsonl_open(&file, alias, 1024) == -ELOOP && !file);
    CHECK(unlink(alias) == 0);
    CHECK(link(path, alias) == 0);
    CHECK(mon_jsonl_open(&file, path, 1024) == -EPERM && !file);
    CHECK(unlink(alias) == 0);
    CHECK(mkfifo(alias, 0600) == 0);
    CHECK(mon_jsonl_open(&file, alias, 1024) < 0 && !file);
    CHECK(unlink(alias) == 0);
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0 && write(fd, "{", 1) == 1 && close(fd) == 0);
    CHECK(mon_jsonl_open(&file, path, 1024) == -EBADMSG && !file);
    return 0;
}

static int check_output(const char *path, const char *expected_line, size_t lines)
{
    FILE *stream = fopen(path, "r");
    CHECK(stream);
    char line[256];
    for (size_t i = 0; i < lines; ++i) {
        CHECK(fgets(line, sizeof(line), stream));
        CHECK(strcmp(line, expected_line) == 0);
    }
    CHECK(fgetc(stream) == EOF && !ferror(stream) && fclose(stream) == 0);
    return 0;
}

static int event_and_alert_outputs(const char *directory, const char *event_path,
                                   const char *alert_path)
{
    struct mon_log_outputs *outputs = NULL;
    struct mon_jsonl *single = NULL;
    struct mon_json_record *event = NULL, *alert = NULL;
    CHECK(chmod(directory, 0755) == 0);
    CHECK(mon_log_outputs_open(&outputs, directory, 1024) == -EPERM && !outputs);
    CHECK(chmod(directory, 0700) == 0);
    CHECK(symlink("events.jsonl", alert_path) == 0);
    CHECK(mon_log_outputs_open(&outputs, directory, 1024) == -ELOOP && !outputs);
    /* Failure opening the alert stream must release the event stream lock. */
    CHECK(mon_jsonl_open(&single, event_path, 1024) == 0);
    CHECK(mon_jsonl_close(&single) == 0);
    CHECK(unlink(alert_path) == 0);
    flush_error = true;
    CHECK(mon_log_outputs_open(&outputs, directory, 1024) == -EIO && !outputs);
    flush_error = false;
    CHECK(mon_log_outputs_open(&outputs, directory, 1024) == 0);
    struct stat info;
    CHECK(stat(event_path, &info) == 0 && (info.st_mode & 0777) == 0600);
    CHECK(stat(alert_path, &info) == 0 && (info.st_mode & 0777) == 0600);

    CHECK(mon_json_record_create(&event, 1) == 0);
    CHECK(mon_json_add_uint(event, "event_id", UINT64_MAX) == 0);
    CHECK(mon_json_add_text(event, "path", "a\nb", 3) == 0);
    CHECK(mon_json_record_create(&alert, 1) == 0);
    CHECK(mon_json_add_uint(alert, "evidence_id", UINT64_MAX) == 0);
    CHECK(mon_json_add_text(alert, "explanation", "a\n\"b\"", 5) == 0);
    CHECK(mon_log_event(outputs, event) == 0);
    CHECK(mon_log_alert(outputs, alert) == 0);

    unsigned int before = flush_calls;
    flush_error = true;
    CHECK(mon_log_outputs_flush(outputs) == -EIO && flush_calls == before + 2);
    flush_error = false;
    CHECK(mon_log_outputs_flush(outputs) == 0);
    before = flush_calls;
    close_error = true;
    CHECK(mon_log_outputs_close(&outputs) == -EIO && !outputs && flush_calls == before + 2);
    close_error = false;
    CHECK(mon_log_outputs_close(&outputs) == 0);
    CHECK(mon_log_outputs_open(&outputs, directory, 1024) == 0);
    CHECK(mon_log_event(outputs, event) == 0);
    CHECK(mon_log_outputs_close(&outputs) == 0);
    mon_json_record_destroy(event);
    mon_json_record_destroy(alert);

    CHECK(check_output(event_path,
                       "{\"schema_version\":1,\"event_id\":18446744073709551615,\"path\":\"a\\nb\"}\n",
                       2) == 0);
    CHECK(check_output(alert_path,
                       "{\"schema_version\":1,\"evidence_id\":18446744073709551615,"
                       "\"explanation\":\"a\\n\\\"b\\\"\"}\n", 1) == 0);
    return 0;
}

static int event_retention(const char *directory, const char *event_path, const char *archive_path)
{
    CHECK(unlink(event_path) == 0);
    struct mon_log_outputs *outputs = NULL;
    struct mon_json_record *first = NULL, *second = NULL;
    const char expected_first[] = "{\"schema_version\":1,\"event_id\":1}\n";
    const char expected_second[] = "{\"schema_version\":1,\"event_id\":2}\n";
    size_t cap = sizeof(expected_first) - 1;
    CHECK(mon_log_outputs_open_retained(&outputs, directory, cap) == -EFBIG);
    char alert_path[256];
    snprintf(alert_path, sizeof(alert_path), "%s/alerts.jsonl", directory);
    CHECK(unlink(alert_path) == 0);
    CHECK(mon_log_outputs_open_retained(&outputs, directory, cap) == 0);
    CHECK(mon_json_record_create(&first, 1) == 0 && mon_json_add_uint(first, "event_id", 1) == 0);
    CHECK(mon_json_record_create(&second, 1) == 0 && mon_json_add_uint(second, "event_id", 2) == 0);
    CHECK(mon_log_event(outputs, first) == 0 && mon_log_alert(outputs, first) == 0);
    struct stat original, active;
    int reader = open(event_path, O_RDONLY);
    CHECK(reader >= 0 && fstat(reader, &original) == 0);
    flush_error = true;
    CHECK(mon_log_event(outputs, second) == -EIO);
    flush_error = false;
    CHECK(check_output(event_path, expected_first, 1) == 0);
    CHECK(mon_log_event(outputs, second) == 0);
    CHECK(mon_log_alert(outputs, second) == -EFBIG);
    CHECK(check_output(alert_path, expected_first, 1) == 0);
    CHECK(check_output(archive_path, expected_first, 1) == 0);
    CHECK(stat(event_path, &active) == 0 && original.st_ino == active.st_ino);
    char line[sizeof(expected_second)] = {0};
    CHECK(pread(reader, line, cap, 0) == (ssize_t)cap && !strcmp(line, expected_second));
    CHECK(close(reader) == 0);
    CHECK(mon_log_event(outputs, first) == 0);
    CHECK(check_output(archive_path, expected_second, 1) == 0);
    CHECK(mon_log_outputs_close(&outputs) == 0);
    mon_json_record_destroy(first);
    mon_json_record_destroy(second);
    return 0;
}

int main(void)
{
    if (serialization() || nested_serialization())
        return 1;
    char directory[] = "/tmp/monitor-logging.XXXXXX";
    CHECK(mkdtemp(directory));
    char path[sizeof(directory) + sizeof("/records.jsonl")];
    char alias[sizeof(directory) + sizeof("/alias")];
    char event_path[sizeof(directory) + sizeof("/events.jsonl")];
    char alert_path[sizeof(directory) + sizeof("/alerts.jsonl")];
    char archive_path[sizeof(directory) + sizeof("/events.jsonl.1")];
    snprintf(path, sizeof(path), "%s/records.jsonl", directory);
    snprintf(alias, sizeof(alias), "%s/alias", directory);
    snprintf(event_path, sizeof(event_path), "%s/events.jsonl", directory);
    snprintf(alert_path, sizeof(alert_path), "%s/alerts.jsonl", directory);
    snprintf(archive_path, sizeof(archive_path), "%s/events.jsonl.1", directory);
    int result = file_lifecycle(path) || unsafe_paths(path, alias) ||
                 event_and_alert_outputs(directory, event_path, alert_path) ||
                 event_retention(directory, event_path, archive_path);
    const char *paths[] = {alias, path, event_path, alert_path, archive_path};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
        if (unlink(paths[i]) < 0 && errno != ENOENT)
            result = 1;
    if (rmdir(directory) < 0)
        result = 1;
    return result;
}
