#include "json_writer.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <json-c/json.h>

struct mon_json_record {
    struct json_object *object;
};

static bool valid_utf8(const char *text, size_t size)
{
    const unsigned char *bytes = (const unsigned char *)text;
    for (size_t i = 0; i < size;) {
        unsigned char lead = bytes[i++];
        if (lead <= 0x7f)
            continue;
        size_t tails;
        if (lead >= 0xc2 && lead <= 0xdf)
            tails = 1;
        else if (lead >= 0xe0 && lead <= 0xef)
            tails = 2;
        else if (lead >= 0xf0 && lead <= 0xf4)
            tails = 3;
        else
            return false;
        if (tails > size - i)
            return false;
        unsigned char first = bytes[i];
        if ((lead == 0xe0 && first < 0xa0) || (lead == 0xed && first > 0x9f) ||
            (lead == 0xf0 && first < 0x90) || (lead == 0xf4 && first > 0x8f))
            return false;
        for (size_t j = 0; j < tails; ++j)
            if ((bytes[i++] & 0xc0) != 0x80)
                return false;
    }
    return true;
}

static int add_value(struct mon_json_record *record, const char *key, struct json_object *value)
{
    int result = 0;
    if (!record || !key)
        result = -EINVAL;
    else if (!valid_utf8(key, strlen(key)))
        result = -EILSEQ;
    else if (json_object_object_get_ex(record->object, key, NULL))
        result = -EEXIST;
    else if (json_object_object_add(record->object, key, value) < 0)
        result = -ENOMEM;
    if (result)
        json_object_put(value);
    return result;
}

int mon_json_record_create(struct mon_json_record **out, uint32_t schema_version)
{
    if (!out || *out || !schema_version)
        return -EINVAL;
    struct mon_json_record *record = malloc(sizeof(*record));
    if (!record)
        return -ENOMEM;
    record->object = json_object_new_object();
    if (!record->object) {
        free(record);
        return -ENOMEM;
    }
    int result = mon_json_add_uint(record, "schema_version", schema_version);
    if (result) {
        mon_json_record_destroy(record);
        return result;
    }
    *out = record;
    return 0;
}

void mon_json_record_destroy(struct mon_json_record *record)
{
    if (record) {
        json_object_put(record->object);
        free(record);
    }
}

int mon_json_add_text(struct mon_json_record *record, const char *key, const char *text, size_t size)
{
    if (!text)
        return -EINVAL;
    if (size >= INT_MAX)
        return -E2BIG;
    if (!valid_utf8(text, size))
        return -EILSEQ;
    struct json_object *value = json_object_new_string_len(text, (int)size);
    return value ? add_value(record, key, value) : -ENOMEM;
}

int mon_json_add_bytes(struct mon_json_record *record, const char *key, const void *bytes, size_t size)
{
    if (!bytes && size)
        return -EINVAL;
    if (size > (INT_MAX - 1u) / 2u)
        return -E2BIG;
    if (!size)
        return mon_json_add_text(record, key, "", 0);
    char *encoded = malloc(size * 2);
    if (!encoded)
        return -ENOMEM;
    const unsigned char *input = bytes;
    const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < size; ++i) {
        encoded[i * 2] = hex[input[i] >> 4];
        encoded[i * 2 + 1] = hex[input[i] & 15];
    }
    int result = mon_json_add_text(record, key, encoded, size * 2);
    free(encoded);
    return result;
}

int mon_json_add_text_or_hex(struct mon_json_record *record, const char *key, const char *hex_key,
                             const char *text, size_t size)
{
    if (!key || !hex_key || !valid_utf8(key, strlen(key)))
        return -EINVAL;
    int result = mon_json_add_text(record, key, text, size);
    return result == -EILSEQ ? mon_json_add_bytes(record, hex_key, text, size) : result;
}

int mon_json_add_int(struct mon_json_record *record, const char *key, int64_t number)
{
    struct json_object *value = json_object_new_int64(number);
    return value ? add_value(record, key, value) : -ENOMEM;
}

int mon_json_add_uint(struct mon_json_record *record, const char *key, uint64_t number)
{
    struct json_object *value = json_object_new_uint64(number);
    return value ? add_value(record, key, value) : -ENOMEM;
}

int mon_json_add_bool(struct mon_json_record *record, const char *key, bool boolean)
{
    struct json_object *value = json_object_new_boolean(boolean);
    return value ? add_value(record, key, value) : -ENOMEM;
}

int mon_json_add_null(struct mon_json_record *record, const char *key)
{
    return add_value(record, key, NULL);
}

int mon_json_add_object(struct mon_json_record *record, const char *key,
                        mon_json_object_builder build, const void *context)
{
    if (!record || !key || !build)
        return -EINVAL;
    struct mon_json_record child = {.object = json_object_new_object()};
    if (!child.object)
        return -ENOMEM;
    int result = build(&child, 0, context);
    if (!result)
        return add_value(record, key, child.object);
    json_object_put(child.object);
    return result;
}

int mon_json_add_object_array(struct mon_json_record *record, const char *key, size_t count,
                              mon_json_object_builder build, const void *context)
{
    if (!record || !key || !build)
        return -EINVAL;
    if (count > INT_MAX)
        return -E2BIG;
    struct json_object *array = json_object_new_array_ext((int)count);
    if (!array)
        return -ENOMEM;

    int result = 0;
    for (size_t i = 0; i < count; ++i) {
        struct mon_json_record child = {.object = json_object_new_object()};
        if (!child.object) {
            result = -ENOMEM;
            break;
        }
        result = build(&child, i, context);
        if (!result && json_object_array_add(array, child.object) < 0)
            result = -ENOMEM;
        if (result) {
            json_object_put(child.object);
            break;
        }
    }
    if (!result)
        return add_value(record, key, array);
    json_object_put(array);
    return result;
}

int mon_json_serialize(const struct mon_json_record *record, const char **text, size_t *size)
{
    if (!record || !text || !size)
        return -EINVAL;
    *text = json_object_to_json_string_length(record->object, JSON_C_TO_STRING_PLAIN, size);
    return *text ? 0 : -ENOMEM;
}
