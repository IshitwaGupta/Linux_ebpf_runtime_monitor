#ifndef MON_LOGGING_JSONL_WRITER_H
#define MON_LOGGING_JSONL_WRITER_H

#include "json_writer.h"
#include <stdio.h>

struct mon_jsonl;
struct mon_log_outputs;

#define MON_JSONL_MAX_LINE_BYTES (64u * 1024u)
#define MON_LOG_DIRECTORY "logs"

/* Adds the shared event and alert run identifier as 16 lowercase hex digits. */
int mon_log_add_run_id(struct mon_json_record *record, uint64_t run_id);

/* Use a trusted directory and one handle per file. Initialize *out to NULL.
 * Calls return zero or a negative errno. The file limit includes newlines. */
int mon_jsonl_open(struct mon_jsonl **out, const char *path, uint64_t max_file_bytes);
/* Checks that the containing directory is owner-only and syncs its entries. */
int mon_jsonl_open_private(struct mon_jsonl **out, const char *path, uint64_t max_file_bytes);
/* The caller retains the directory descriptor. */
int mon_log_open_private_directory(const char *directory);
int mon_jsonl_open_private_at(struct mon_jsonl **out, int directory_fd, const char *name,
                             uint64_t max_file_bytes);
/* Replay while holding the writer lock. Close the stream before appending. */
int mon_jsonl_reader(const struct mon_jsonl *file, FILE **out);
int mon_jsonl_append(struct mon_jsonl *file, const struct mon_json_record *record);
/* On success, *bytes_written includes the trailing newline. */
int mon_jsonl_append_counted(struct mon_jsonl *file, const struct mon_json_record *record,
                             size_t *bytes_written);
int mon_jsonl_flush(struct mon_jsonl *file);
/* Flushes, closes, and clears *file even on error. NULL handles are harmless. */
int mon_jsonl_close(struct mon_jsonl **file);

/* Opens events.jsonl and alerts.jsonl in an existing owner-only directory.
 * Initialize *out to NULL. The same cap applies independently to each file.
 * Records remain caller-owned, and calls must be serialized. */
int mon_log_outputs_open(struct mon_log_outputs **out, const char *directory,
                         uint64_t max_file_bytes);
/* Archive one capped event segment in events.jsonl.1, then reuse the active
 * inode. The alert and action sinks retain their existing policies. */
int mon_log_outputs_open_retained(struct mon_log_outputs **out, const char *directory,
                                  uint64_t max_file_bytes);
int mon_log_event(struct mon_log_outputs *outputs, const struct mon_json_record *record);
int mon_log_alert(struct mon_log_outputs *outputs, const struct mon_json_record *record);
/* Both streams are attempted even after an error. The first error is returned. */
int mon_log_outputs_flush(struct mon_log_outputs *outputs);
int mon_log_outputs_close(struct mon_log_outputs **outputs);

#endif
