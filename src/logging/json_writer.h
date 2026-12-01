#ifndef MON_LOGGING_JSON_WRITER_H
#define MON_LOGGING_JSON_WRITER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct mon_json_record;

/* Integer results are zero on success or a negative errno. */
int mon_json_record_create(struct mon_json_record **out, uint32_t schema_version);
void mon_json_record_destroy(struct mon_json_record *record);
int mon_json_add_text(struct mon_json_record *record, const char *key, const char *text, size_t size);
/* Bytes are stored as lowercase hex, two characters per input byte. */
int mon_json_add_bytes(struct mon_json_record *record, const char *key, const void *bytes, size_t size);
int mon_json_add_int(struct mon_json_record *record, const char *key, int64_t value);
int mon_json_add_uint(struct mon_json_record *record, const char *key, uint64_t value);
int mon_json_add_bool(struct mon_json_record *record, const char *key, bool value);
int mon_json_add_null(struct mon_json_record *record, const char *key);
/* Compact JSON without a newline. Borrowed until mutation, serialization or destruction. */
int mon_json_serialize(const struct mon_json_record *record, const char **text, size_t *size);

#endif
