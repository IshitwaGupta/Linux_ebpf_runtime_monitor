#define _POSIX_C_SOURCE 200809L

#include "detection/rule_engine.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

struct mon_rule_engine {
    struct mon_rule *rules; /* one fixed allocation: rule pointers stay valid for the engine's life */
    size_t count;
};

/* ========================================================================= */
/* Error reporting and parser state                                          */
/* ========================================================================= */

struct yaml_line {
    unsigned number;
    size_t indent;
    char *text; /* comment-stripped and right-trimmed; points into parser->buffer */
};

struct parser {
    const char *source;
    char *error;
    size_t error_len;
    bool failed;
    char *buffer;
    struct yaml_line *lines;
    size_t line_count;
    size_t line_capacity;
    size_t position;
};

/* Records only the first error: later errors are usually fallout from it. */
static void fail(struct parser *p, unsigned line, const char *format, ...)
{
    if (p->failed)
        return;
    p->failed = true;
    if (!p->error || !p->error_len)
        return;

    int used = line ? snprintf(p->error, p->error_len, "%s:%u: ", p->source, line)
                    : snprintf(p->error, p->error_len, "%s: ", p->source);
    if (used < 0 || (size_t)used >= p->error_len)
        return;
    va_list args;
    va_start(args, format);
    vsnprintf(p->error + used, p->error_len - (size_t)used, format, args);
    va_end(args);
}

/* ========================================================================= */
/* Tokenizer: one entry per non-blank, non-comment line                       */
/* ========================================================================= */

static void strip_comment_and_trim(char *s)
{
    char quote = 0;
    for (size_t i = 0; s[i]; ++i) {
        char c = s[i];
        bool token_start = i == 0 || s[i - 1] == ' ' || s[i - 1] == '[' || s[i - 1] == ',';
        if (quote) {
            if (quote == '"' && c == '\\' && s[i + 1]) {
                ++i;
            } else if (c == quote) {
                quote = 0;
            }
        } else if ((c == '"' || c == '\'') && token_start) {
            quote = c;
        } else if (c == '#' && (i == 0 || s[i - 1] == ' ')) {
            s[i] = '\0';
            break;
        }
    }
    size_t length = strlen(s);
    while (length && s[length - 1] == ' ')
        s[--length] = '\0';
}

static bool tokenize(struct parser *p, const char *text, size_t length)
{
    if (memchr(text, '\0', length)) {
        fail(p, 0, "file contains a NUL byte");
        return false;
    }
    p->buffer = malloc(length + 1);
    if (!p->buffer) {
        fail(p, 0, "out of memory");
        return false;
    }
    memcpy(p->buffer, text, length);
    p->buffer[length] = '\0';

    size_t offset = 0;
    unsigned number = 0;
    while (offset < length) {
        char *line = p->buffer + offset;
        char *newline = memchr(line, '\n', length - offset);
        size_t line_length = newline ? (size_t)(newline - line) : length - offset;
        offset += line_length + (newline ? 1 : 0);
        ++number;
        line[line_length] = '\0';
        if (line_length && line[line_length - 1] == '\r')
            line[--line_length] = '\0';

        if (strchr(line, '\t')) {
            fail(p, number, "tab characters are not allowed; indent with spaces");
            return false;
        }
        size_t indent = 0;
        while (line[indent] == ' ')
            ++indent;
        char *content = line + indent;
        strip_comment_and_trim(content);
        if (!*content)
            continue;
        if (p->line_count == 0 && strcmp(content, "---") == 0)
            continue;

        if (p->line_count == p->line_capacity) {
            size_t capacity = p->line_capacity ? p->line_capacity * 2 : 64;
            struct yaml_line *grown = realloc(p->lines, capacity * sizeof(*grown));
            if (!grown) {
                fail(p, number, "out of memory");
                return false;
            }
            p->lines = grown;
            p->line_capacity = capacity;
        }
        p->lines[p->line_count++] = (struct yaml_line){number, indent, content};
    }
    return true;
}

/* ========================================================================= */
/* YAML-subset parser -> node tree                                            */
/* ========================================================================= */

enum node_kind { NODE_SCALAR, NODE_SEQ, NODE_MAP };

struct node {
    enum node_kind kind;
    unsigned line;
    char *text;          /* scalar */
    struct node **items; /* sequence items or map values */
    char **keys;         /* map keys */
    unsigned *key_lines; /* map key line numbers */
    size_t count;
    size_t capacity;
};

#define MAX_DEPTH 12

static void node_free(struct node *node)
{
    if (!node)
        return;
    for (size_t i = 0; i < node->count; ++i) {
        node_free(node->items[i]);
        if (node->keys)
            free(node->keys[i]);
    }
    free(node->items);
    free(node->keys);
    free(node->key_lines);
    free(node->text);
    free(node);
}

static struct node *node_new(struct parser *p, enum node_kind kind, unsigned line)
{
    struct node *node = calloc(1, sizeof(*node));
    if (!node) {
        fail(p, line, "out of memory");
        return NULL;
    }
    node->kind = kind;
    node->line = line;
    return node;
}

/* Takes ownership of owned_text. */
static struct node *scalar_node(struct parser *p, unsigned line, char *owned_text)
{
    struct node *node = node_new(p, NODE_SCALAR, line);
    if (!node) {
        free(owned_text);
        return NULL;
    }
    node->text = owned_text;
    return node;
}

static char *copy_text(struct parser *p, unsigned line, const char *text, size_t length)
{
    char *copy = malloc(length + 1);
    if (!copy) {
        fail(p, line, "out of memory");
        return NULL;
    }
    memcpy(copy, text, length);
    copy[length] = '\0';
    return copy;
}

static bool node_reserve(struct parser *p, struct node *node, unsigned line)
{
    if (node->count < node->capacity)
        return true;
    size_t capacity = node->capacity ? node->capacity * 2 : 4;
    struct node **items = realloc(node->items, capacity * sizeof(*items));
    if (items)
        node->items = items;
    bool ok = items != NULL;
    if (ok && node->kind == NODE_MAP) {
        char **keys = realloc(node->keys, capacity * sizeof(*keys));
        if (keys)
            node->keys = keys;
        unsigned *lines = realloc(node->key_lines, capacity * sizeof(*lines));
        if (lines)
            node->key_lines = lines;
        ok = keys && lines;
    }
    if (!ok) {
        fail(p, line, "out of memory");
        return false;
    }
    node->capacity = capacity;
    return true;
}

/* Takes ownership of child and key, on success and on failure. */
static bool node_push(struct parser *p, struct node *parent, char *key, unsigned key_line,
                      struct node *child)
{
    if (!node_reserve(p, parent, key_line)) {
        node_free(child);
        free(key);
        return false;
    }
    parent->items[parent->count] = child;
    if (parent->kind == NODE_MAP) {
        parent->keys[parent->count] = key;
        parent->key_lines[parent->count] = key_line;
    }
    ++parent->count;
    return true;
}

static const struct node *map_get(const struct node *map, const char *key)
{
    for (size_t i = 0; i < map->count; ++i) {
        if (strcmp(map->keys[i], key) == 0)
            return map->items[i];
    }
    return NULL;
}

static bool is_seq_item(const char *text)
{
    return text[0] == '-' && (text[1] == ' ' || text[1] == '\0');
}

/* Non-mutating. Index of the key/value colon, or -1 if the text is not "key: ...". */
static long find_key_colon(const char *text)
{
    if (text[0] == '[' || text[0] == '"' || text[0] == '\'' || is_seq_item(text))
        return -1;
    for (size_t i = 0; text[i]; ++i) {
        if (text[i] == ':' && (text[i + 1] == ' ' || text[i + 1] == '\0'))
            return (long)i;
    }
    return -1;
}

static bool is_name_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '-';
}

/* s points at the opening quote. Returns a malloc'd string and sets *end past the closing quote. */
static char *parse_quoted(struct parser *p, unsigned line, const char *s, const char **end)
{
    char quote = *s++;
    char *out = malloc(strlen(s) + 1);
    size_t length = 0;
    if (!out) {
        fail(p, line, "out of memory");
        return NULL;
    }
    for (;;) {
        char c = *s;
        if (!c) {
            fail(p, line, "unterminated quoted string");
            free(out);
            return NULL;
        }
        if (quote == '"' && c == '\\') {
            if (s[1] == '"' || s[1] == '\\') {
                out[length++] = s[1];
                s += 2;
                continue;
            }
            fail(p, line, "unsupported escape sequence in double-quoted string "
                 "(only \\\" and \\\\ are allowed)");
            free(out);
            return NULL;
        }
        if (c == quote) {
            if (quote == '\'' && s[1] == '\'') {
                out[length++] = '\'';
                s += 2;
                continue;
            }
            ++s;
            break;
        }
        out[length++] = c;
        ++s;
    }
    out[length] = '\0';
    *end = s;
    return out;
}

static struct node *parse_flow(struct parser *p, unsigned line, const char *s)
{
    struct node *seq = node_new(p, NODE_SEQ, line);
    size_t i = 1;

    if (!seq)
        return NULL;
    for (;;) {
        while (s[i] == ' ')
            ++i;
        if (!s[i]) {
            fail(p, line, "unterminated flow list: missing ']'");
            goto error;
        }
        if (s[i] == ']') {
            ++i;
            break;
        }

        char *text;
        if (s[i] == '"' || s[i] == '\'') {
            const char *end;
            text = parse_quoted(p, line, s + i, &end);
            if (!text)
                goto error;
            i = (size_t)(end - s);
        } else {
            size_t start = i;
            while (s[i] && s[i] != ',' && s[i] != ']') {
                if (s[i] == '[' || s[i] == '{') {
                    fail(p, line, "nested flow collections are not supported");
                    goto error;
                }
                ++i;
            }
            size_t length = i - start;
            while (length && s[start + length - 1] == ' ')
                --length;
            if (!length) {
                fail(p, line, "empty item in flow list");
                goto error;
            }
            text = copy_text(p, line, s + start, length);
            if (!text)
                goto error;
        }
        struct node *item = scalar_node(p, line, text);
        if (!item || !node_push(p, seq, NULL, line, item))
            goto error;

        while (s[i] == ' ')
            ++i;
        if (s[i] == ',') {
            ++i;
        } else if (s[i] == ']') {
            ++i;
            break;
        } else {
            fail(p, line, "expected ',' or ']' in flow list");
            goto error;
        }
    }
    while (s[i] == ' ')
        ++i;
    if (s[i]) {
        fail(p, line, "unexpected text after ']'");
        goto error;
    }
    return seq;

error:
    node_free(seq);
    return NULL;
}

static struct node *parse_inline_value(struct parser *p, unsigned line, const char *text)
{
    if (text[0] == '[')
        return parse_flow(p, line, text);
    if (text[0] == '"' || text[0] == '\'') {
        const char *end;
        char *value = parse_quoted(p, line, text, &end);
        if (!value)
            return NULL;
        if (*end) {
            free(value);
            fail(p, line, "unexpected text after quoted string");
            return NULL;
        }
        return scalar_node(p, line, value);
    }
    if (strchr("{&*|>!%@`", text[0])) {
        fail(p, line, "unsupported YAML syntax '%c' (anchors, tags, block scalars and "
             "flow maps are not supported)", text[0]);
        return NULL;
    }
    char *value = copy_text(p, line, text, strlen(text));
    return value ? scalar_node(p, line, value) : NULL;
}

static struct node *parse_block(struct parser *p, size_t indent, unsigned depth);

static struct node *parse_seq(struct parser *p, size_t indent, unsigned depth)
{
    if (depth > MAX_DEPTH) {
        fail(p, p->lines[p->position].number, "nesting is too deep");
        return NULL;
    }
    struct node *seq = node_new(p, NODE_SEQ, p->lines[p->position].number);
    if (!seq)
        return NULL;

    while (p->position < p->line_count) {
        struct yaml_line *line = &p->lines[p->position];
        if (line->indent < indent || (line->indent == indent && !is_seq_item(line->text)))
            break;
        if (line->indent > indent) {
            fail(p, line->number, "unexpected indentation");
            goto error;
        }

        char *rest = line->text + 1;
        size_t skipped = 0;
        while (*rest == ' ') {
            ++rest;
            ++skipped;
        }
        unsigned number = line->number;
        struct node *child;

        if (!*rest) {
            ++p->position;
            if (p->position >= p->line_count || p->lines[p->position].indent <= indent) {
                char *empty = copy_text(p, number, "", 0);
                child = empty ? scalar_node(p, number, empty) : NULL;
            } else {
                child = parse_block(p, p->lines[p->position].indent, depth + 1);
            }
        } else if (is_seq_item(rest)) {
            fail(p, number, "nested sequences are not supported");
            goto error;
        } else if (find_key_colon(rest) >= 0) {
            /* "- key: value": the mapping continues on following lines at this column. */
            line->indent = indent + 1 + skipped;
            line->text = rest;
            child = parse_block(p, line->indent, depth + 1);
        } else {
            child = parse_inline_value(p, number, rest);
            ++p->position;
        }
        if (!child || !node_push(p, seq, NULL, number, child))
            goto error;
    }
    return seq;

error:
    node_free(seq);
    return NULL;
}

static struct node *parse_map(struct parser *p, size_t indent, unsigned depth)
{
    if (depth > MAX_DEPTH) {
        fail(p, p->lines[p->position].number, "nesting is too deep");
        return NULL;
    }
    struct node *map = node_new(p, NODE_MAP, p->lines[p->position].number);
    if (!map)
        return NULL;

    while (p->position < p->line_count) {
        struct yaml_line *line = &p->lines[p->position];
        if (line->indent < indent || (line->indent == indent && is_seq_item(line->text)))
            break;
        if (line->indent > indent) {
            fail(p, line->number, "unexpected indentation");
            goto error;
        }

        long colon = find_key_colon(line->text);
        unsigned number = line->number;
        if (colon < 0) {
            fail(p, number, "expected 'key: value'");
            goto error;
        }
        char *text = line->text;
        text[colon] = '\0';
        char *value = text + colon + 1;
        while (*value == ' ')
            ++value;

        size_t key_length = strlen(text);
        if (!key_length || key_length >= 64) {
            fail(p, number, "key must be 1-63 characters");
            goto error;
        }
        for (size_t i = 0; i < key_length; ++i) {
            if (!is_name_char(text[i])) {
                fail(p, number, "invalid character in key '%s' "
                     "(letters, digits, '_', '-' and '.' only)", text);
                goto error;
            }
        }
        if (map_get(map, text)) {
            fail(p, number, "duplicate key '%s'", text);
            goto error;
        }
        char *key = copy_text(p, number, text, key_length);
        if (!key)
            goto error;

        ++p->position;
        struct node *child;
        if (*value) {
            child = parse_inline_value(p, number, value);
        } else if (p->position < p->line_count && p->lines[p->position].indent > indent) {
            child = parse_block(p, p->lines[p->position].indent, depth + 1);
        } else if (p->position < p->line_count && p->lines[p->position].indent == indent &&
                   is_seq_item(p->lines[p->position].text)) {
            child = parse_seq(p, indent, depth + 1); /* "key:" followed by "- item" at the same column */
        } else {
            char *empty = copy_text(p, number, "", 0);
            child = empty ? scalar_node(p, number, empty) : NULL;
        }
        if (!child) {
            free(key);
            goto error;
        }
        if (!node_push(p, map, key, number, child))
            goto error;
    }
    return map;

error:
    node_free(map);
    return NULL;
}

static struct node *parse_block(struct parser *p, size_t indent, unsigned depth)
{
    struct yaml_line *line = &p->lines[p->position];
    if (is_seq_item(line->text))
        return parse_seq(p, indent, depth);
    if (find_key_colon(line->text) >= 0)
        return parse_map(p, indent, depth);
    fail(p, line->number, "expected 'key: value' or '- item'");
    return NULL;
}

/* ========================================================================= */
/* Rule construction and validation                                          */
/* ========================================================================= */

#define EV(type) (UINT64_C(1) << (type))
#define EV_ANY (~UINT64_C(0))
#define EV_PATH (EV(MON_EVENT_PROCESS_EXEC) | EV(MON_EVENT_PROCESS_EXEC_ATTEMPT) | EV(MON_EVENT_FILE_OPEN))

enum value_kind {
    VALUE_ABS_PATH,
    VALUE_STRING,
    VALUE_COMM,
    VALUE_U32,
    VALUE_PORT,
    VALUE_ADDRESS,
    VALUE_OPERATION,
    VALUE_BOOL,
};

static const struct cond_spec {
    const char *name;
    enum mon_cond_op op;
    mon_u64 events;
    enum value_kind kind;
} cond_specs[MON_COND_COUNT] = {
    [MON_COND_PATH_PREFIX] = {"path_prefix", MON_COND_PATH_PREFIX, EV_PATH, VALUE_ABS_PATH},
    [MON_COND_PATH_EXACT] = {"path_exact", MON_COND_PATH_EXACT, EV_PATH, VALUE_ABS_PATH},
    [MON_COND_PATH_CONTAINS] = {"path_contains", MON_COND_PATH_CONTAINS, EV_PATH, VALUE_STRING},
    [MON_COND_COMM] = {"comm", MON_COND_COMM, EV_ANY, VALUE_COMM},
    [MON_COND_IMAGE_PREFIX] = {"image_prefix", MON_COND_IMAGE_PREFIX, EV_ANY, VALUE_ABS_PATH},
    [MON_COND_UID] = {"uid", MON_COND_UID, EV_ANY, VALUE_U32},
    [MON_COND_DEST_PORT] = {"destination_port", MON_COND_DEST_PORT, EV(MON_EVENT_NET_CONNECT), VALUE_PORT},
    [MON_COND_DEST_ADDRESS] = {"destination_address", MON_COND_DEST_ADDRESS,
                               EV(MON_EVENT_NET_CONNECT), VALUE_ADDRESS},
    [MON_COND_OPERATION] = {"operation", MON_COND_OPERATION, EV(MON_EVENT_CRED_CHANGE), VALUE_OPERATION},
    [MON_COND_REQUESTED_ID] = {"requested_id", MON_COND_REQUESTED_ID, EV(MON_EVENT_CRED_CHANGE), VALUE_U32},
    [MON_COND_OPEN_FOR_WRITE] = {"open_for_write", MON_COND_OPEN_FOR_WRITE, EV(MON_EVENT_FILE_OPEN), VALUE_BOOL},
};

static const char *const rule_keys[] = {
    "id", "name", "description", "event_type", "severity", "enabled", "conditions", "tags", NULL,
};

mon_u16 mon_event_type_from_name(const char *name)
{
    for (mon_u16 type = 1; type < MON_EVENT_TYPE_MAX; ++type) {
        const char *candidate = mon_event_name(type);
        if (candidate && strcmp(candidate, name) == 0)
            return type;
    }
    return MON_EVENT_UNKNOWN;
}

static const char *credential_names[] = {
    [MON_CRED_OP_SETUID] = "setuid",     [MON_CRED_OP_SETGID] = "setgid",
    [MON_CRED_OP_SETREUID] = "setreuid", [MON_CRED_OP_SETREGID] = "setregid",
    [MON_CRED_OP_SETRESUID] = "setresuid", [MON_CRED_OP_SETRESGID] = "setresgid",
};
#define CREDENTIAL_NAME_COUNT (sizeof(credential_names) / sizeof(credential_names[0]))

static void condition_free(struct mon_condition *cond)
{
    for (size_t i = 0; i < cond->string_count; ++i)
        free(cond->strings[i]);
    free(cond->strings);
    free(cond->numbers);
    free(cond->addresses);
}

static void rule_free(struct mon_rule *rule)
{
    for (size_t i = 0; i < rule->condition_count; ++i)
        condition_free(&rule->conditions[i]);
    free(rule->conditions);
    memset(rule, 0, sizeof(*rule));
}

static bool copy_field(struct parser *p, unsigned line, char *dest, size_t size,
                       const char *text, const char *what)
{
    size_t length = strlen(text);
    if (length >= size) {
        fail(p, line, "%s is too long (maximum %zu characters)", what, size - 1);
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        if ((unsigned char)text[i] < 32 || text[i] == 127) {
            fail(p, line, "%s contains a control character", what);
            return false;
        }
    }
    memcpy(dest, text, length + 1);
    return true;
}

static bool parse_u32(const char *text, mon_u32 *out)
{
    if (!*text || text[strspn(text, "0123456789")] || strlen(text) > 10)
        return false;
    uintmax_t value = strtoumax(text, NULL, 10);
    if (value > UINT32_MAX)
        return false;
    *out = (mon_u32)value;
    return true;
}

static bool parse_address(const char *text, struct mon_addr_match *out)
{
    char buffer[INET6_ADDRSTRLEN + 8];
    size_t length = strlen(text);
    if (length == 0 || length >= sizeof(buffer))
        return false;
    memcpy(buffer, text, length + 1);

    mon_u32 prefix = UINT32_MAX;
    char *slash = strchr(buffer, '/');
    if (slash) {
        *slash = '\0';
        if (!parse_u32(slash + 1, &prefix))
            return false;
    }
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, buffer, out->bytes) == 1) {
        out->family = MON_AF_INET;
        if (prefix == UINT32_MAX)
            prefix = 32;
        if (prefix > 32)
            return false;
    } else if (inet_pton(AF_INET6, buffer, out->bytes) == 1) {
        out->family = MON_AF_INET6;
        if (prefix == UINT32_MAX)
            prefix = 128;
        if (prefix > 128)
            return false;
        /* ::ffff:a.b.c.d is IPv4. Events are normalised the same way when matched. */
        static const mon_u8 mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(out->bytes, mapped, sizeof(mapped)) == 0 && prefix >= 96) {
            memmove(out->bytes, out->bytes + 12, 4);
            memset(out->bytes + 4, 0, 12);
            out->family = MON_AF_INET;
            prefix -= 96;
        }
    } else {
        return false;
    }
    out->prefix_bits = (mon_u8)prefix;
    return true;
}

static bool cond_reserve_strings(struct parser *p, unsigned line, struct mon_condition *cond)
{
    char **grown = realloc(cond->strings, (cond->string_count + 1) * sizeof(*grown));
    if (!grown) {
        fail(p, line, "out of memory");
        return false;
    }
    cond->strings = grown;
    return true;
}

static bool add_value(struct parser *p, unsigned line, const char *key, enum value_kind kind,
                      const char *text, struct mon_condition *cond)
{
    mon_u32 number = 0;

    switch (kind) {
    case VALUE_ABS_PATH:
    case VALUE_STRING:
    case VALUE_COMM: {
        size_t limit = kind == VALUE_COMM ? MON_TASK_COMM_LEN - 1 : MON_RULE_MAX_STRING;
        if (strlen(text) > limit) {
            fail(p, line, "'%s' value is too long (maximum %zu characters%s)", key, limit,
                 kind == VALUE_COMM ? "; longer names can never match a task name" : "");
            return false;
        }
        if (kind == VALUE_ABS_PATH && text[0] != '/') {
            fail(p, line, "'%s' value '%s' must be an absolute path (start with '/'); "
                 "paths are matched exactly as the process passed them", key, text);
            return false;
        }
        if (!cond_reserve_strings(p, line, cond))
            return false;
        char *copy = copy_text(p, line, text, strlen(text));
        if (!copy)
            return false;
        cond->strings[cond->string_count++] = copy;
        return true;
    }
    case VALUE_ADDRESS: {
        struct mon_addr_match address;
        if (!parse_address(text, &address)) {
            fail(p, line, "'%s' value '%s' is not an IPv4/IPv6 address or CIDR", key, text);
            return false;
        }
        struct mon_addr_match *grown =
            realloc(cond->addresses, (cond->address_count + 1) * sizeof(*grown));
        if (!grown) {
            fail(p, line, "out of memory");
            return false;
        }
        cond->addresses = grown;
        cond->addresses[cond->address_count++] = address;
        return true;
    }
    case VALUE_PORT:
        if (!parse_u32(text, &number) || number < 1 || number > 65535) {
            fail(p, line, "'%s' value '%s' is not a port number (1-65535)", key, text);
            return false;
        }
        break;
    case VALUE_U32:
        if (!parse_u32(text, &number)) {
            fail(p, line, "'%s' value '%s' is not an unsigned 32-bit integer", key, text);
            return false;
        }
        break;
    case VALUE_OPERATION: {
        bool found = false;
        for (size_t i = 1; i < CREDENTIAL_NAME_COUNT; ++i) {
            if (credential_names[i] && strcmp(credential_names[i], text) == 0) {
                number = (mon_u32)i;
                found = true;
            }
        }
        if (!found) {
            fail(p, line, "'%s' value '%s' is unknown (setuid, setgid, setreuid, setregid, "
                 "setresuid, setresgid)", key, text);
            return false;
        }
        break;
    }
    case VALUE_BOOL:
        return true; /* handled by the caller */
    }

    mon_u32 *grown = realloc(cond->numbers, (cond->number_count + 1) * sizeof(*grown));
    if (!grown) {
        fail(p, line, "out of memory");
        return false;
    }
    cond->numbers = grown;
    cond->numbers[cond->number_count++] = number;
    return true;
}

static bool build_condition(struct parser *p, const struct mon_rule *rule, const char *key,
                            unsigned key_line, const struct node *value, struct mon_condition *cond)
{
    const struct cond_spec *spec = NULL;
    for (size_t i = 0; i < MON_COND_COUNT; ++i) {
        if (strcmp(cond_specs[i].name, key) == 0)
            spec = &cond_specs[i];
    }
    if (!spec) {
        fail(p, key_line, "unknown condition '%s' (supported: path_prefix, path_exact, "
             "path_contains, comm, image_prefix, uid, destination_port, destination_address, "
             "operation, requested_id, open_for_write)", key);
        return false;
    }
    if (!(spec->events & EV(rule->event_type))) {
        fail(p, key_line, "condition '%s' does not apply to event_type %s", key,
             mon_event_name(rule->event_type));
        return false;
    }
    cond->op = spec->op;

    if (value->kind == NODE_MAP) {
        fail(p, key_line, "'%s' must be a value or a list of values", key);
        return false;
    }
    if (spec->kind == VALUE_BOOL) {
        if (value->kind != NODE_SCALAR ||
            (strcmp(value->text, "true") != 0 && strcmp(value->text, "false") != 0)) {
            fail(p, key_line, "'%s' must be true or false", key);
            return false;
        }
        cond->flag = strcmp(value->text, "true") == 0;
        return true;
    }

    size_t count = value->kind == NODE_SEQ ? value->count : 1;
    if (count == 0 || (value->kind == NODE_SCALAR && !value->text[0])) {
        fail(p, key_line, "'%s' needs at least one value", key);
        return false;
    }
    if (count > MON_RULE_MAX_VALUES) {
        fail(p, key_line, "'%s' has too many values (maximum %d)", key, MON_RULE_MAX_VALUES);
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        const struct node *item = value->kind == NODE_SEQ ? value->items[i] : value;
        if (item->kind != NODE_SCALAR || !item->text[0]) {
            fail(p, item->line, "'%s' values must be non-empty scalars", key);
            return false;
        }
        if (!add_value(p, item->line, key, spec->kind, item->text, cond))
            return false;
    }
    return true;
}

static bool build_tags(struct parser *p, const struct node *value, struct mon_rule *rule)
{
    size_t count = value->kind == NODE_SEQ ? value->count : 1;
    if (value->kind == NODE_MAP) {
        fail(p, value->line, "'tags' must be a list");
        return false;
    }
    if (value->kind == NODE_SCALAR && !value->text[0])
        return true;
    if (count > MON_RULE_MAX_TAGS) {
        fail(p, value->line, "too many tags (maximum %d)", MON_RULE_MAX_TAGS);
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        const struct node *item = value->kind == NODE_SEQ ? value->items[i] : value;
        if (item->kind != NODE_SCALAR || !item->text[0]) {
            fail(p, item->line, "tags must be non-empty scalars");
            return false;
        }
        for (const char *c = item->text; *c; ++c) {
            if (!is_name_char(*c)) {
                fail(p, item->line, "tag '%s' may only contain letters, digits, '_', '-' and '.'",
                     item->text);
                return false;
            }
        }
        if (!copy_field(p, item->line, rule->tags[rule->tag_count], MON_TAG_MAX, item->text, "tag"))
            return false;
        ++rule->tag_count;
    }
    return true;
}

static bool scalar_field(struct parser *p, const struct node *rule_node, const char *key,
                         bool required, const char **out)
{
    const struct node *value = map_get(rule_node, key);
    *out = NULL;
    if (!value) {
        if (required) {
            fail(p, rule_node->line, "rule is missing required key '%s'", key);
            return false;
        }
        return true;
    }
    if (value->kind != NODE_SCALAR) {
        fail(p, value->line, "'%s' must be a single value", key);
        return false;
    }
    if (required && !value->text[0]) {
        fail(p, value->line, "'%s' must not be empty", key);
        return false;
    }
    *out = value->text;
    return true;
}

static void upper_copy(char *dest, size_t size, const char *src)
{
    size_t i = 0;
    for (; src[i] && i + 1 < size; ++i)
        dest[i] = src[i] >= 'a' && src[i] <= 'z' ? (char)(src[i] - 'a' + 'A') : src[i];
    dest[i] = '\0';
}

static bool build_rule(struct parser *p, const struct node *node, struct mon_rule *rule)
{
    if (node->kind != NODE_MAP) {
        fail(p, node->line, "each rule must be a mapping of keys (start it with '- id: ...')");
        return false;
    }
    for (size_t i = 0; i < node->count; ++i) {
        bool known = false;
        for (size_t k = 0; rule_keys[k]; ++k)
            known = known || strcmp(rule_keys[k], node->keys[i]) == 0;
        if (!known) {
            fail(p, node->key_lines[i], "unknown rule key '%s' (allowed: id, name, description, "
                 "event_type, severity, enabled, conditions, tags)", node->keys[i]);
            return false;
        }
    }

    const char *text;
    if (!scalar_field(p, node, "id", true, &text))
        return false;
    for (const char *c = text; *c; ++c) {
        if (!is_name_char(*c)) {
            fail(p, node->line, "rule id '%s' may only contain letters, digits, '_', '-' and '.'", text);
            return false;
        }
    }
    if (!copy_field(p, node->line, rule->id, sizeof(rule->id), text, "id"))
        return false;

    if (!scalar_field(p, node, "name", false, &text) ||
        !copy_field(p, node->line, rule->name, sizeof(rule->name), text ? text : rule->id, "name"))
        return false;
    if (!scalar_field(p, node, "description", false, &text) ||
        !copy_field(p, node->line, rule->description, sizeof(rule->description), text ? text : "",
                    "description"))
        return false;

    char upper[32];
    if (!scalar_field(p, node, "event_type", true, &text))
        return false;
    upper_copy(upper, sizeof(upper), text);
    rule->event_type = mon_event_type_from_name(upper);
    if (!rule->event_type) {
        fail(p, map_get(node, "event_type")->line, "rule %s: unknown event_type '%s' (use "
             "PROCESS_EXEC, PROCESS_EXEC_ATTEMPT, PROCESS_FORK, PROCESS_EXIT, FILE_OPEN, "
             "NETWORK_CONNECT or CREDENTIAL_CHANGE)", rule->id, text);
        return false;
    }

    if (!scalar_field(p, node, "severity", true, &text))
        return false;
    upper_copy(upper, sizeof(upper), text);
    for (enum mon_severity s = MON_SEVERITY_LOW; s < MON_SEVERITY_COUNT; ++s) {
        if (strcmp(mon_severity_name(s), upper) == 0)
            rule->severity = s;
    }
    if (rule->severity == MON_SEVERITY_NONE) {
        fail(p, map_get(node, "severity")->line, "rule %s: unknown severity '%s' "
             "(LOW, MEDIUM, HIGH or CRITICAL)", rule->id, text);
        return false;
    }

    rule->enabled = true;
    if (!scalar_field(p, node, "enabled", false, &text))
        return false;
    if (text) {
        if (strcmp(text, "true") != 0 && strcmp(text, "false") != 0) {
            fail(p, map_get(node, "enabled")->line, "rule %s: 'enabled' must be true or false", rule->id);
            return false;
        }
        rule->enabled = strcmp(text, "true") == 0;
    }

    const struct node *conditions = map_get(node, "conditions");
    if (!conditions || conditions->kind != NODE_MAP || conditions->count == 0) {
        fail(p, conditions ? conditions->line : node->line, "rule %s: 'conditions' must be a "
             "non-empty mapping (a rule without conditions would match every %s event)",
             rule->id, mon_event_name(rule->event_type));
        return false;
    }
    rule->conditions = calloc(conditions->count, sizeof(*rule->conditions));
    if (!rule->conditions) {
        fail(p, node->line, "out of memory");
        return false;
    }
    for (size_t i = 0; i < conditions->count; ++i) {
        ++rule->condition_count; /* counted first so rule_free releases a partial condition */
        if (!build_condition(p, rule, conditions->keys[i], conditions->key_lines[i],
                             conditions->items[i], &rule->conditions[i]))
            return false;
    }

    const struct node *tags = map_get(node, "tags");
    return !tags || build_tags(p, tags, rule);
}

/* ========================================================================= */
/* Loading                                                                   */
/* ========================================================================= */

struct mon_rule_engine *mon_rule_engine_create(void)
{
    struct mon_rule_engine *engine = calloc(1, sizeof(*engine));
    if (!engine)
        return NULL;
    engine->rules = calloc(MON_RULE_MAX_RULES, sizeof(*engine->rules));
    if (!engine->rules) {
        free(engine);
        return NULL;
    }
    return engine;
}

void mon_rule_engine_destroy(struct mon_rule_engine *engine)
{
    if (!engine)
        return;
    for (size_t i = 0; i < engine->count; ++i)
        rule_free(&engine->rules[i]);
    free(engine->rules);
    free(engine);
}

static void parser_release(struct parser *p)
{
    free(p->buffer);
    free(p->lines);
}

int mon_rule_engine_load_buffer(struct mon_rule_engine *engine, const char *source_name,
                                const char *text, size_t length, char *error, size_t error_len)
{
    struct parser p = {.source = source_name ? source_name : "<rules>", .error = error,
                       .error_len = error_len};
    struct node *root = NULL;
    struct mon_rule *fresh = NULL;
    size_t fresh_count = 0;

    if (error && error_len)
        error[0] = '\0';
    if (length > MON_RULE_MAX_FILE_BYTES) {
        fail(&p, 0, "file is larger than %d bytes", MON_RULE_MAX_FILE_BYTES);
        goto done;
    }
    if (!tokenize(&p, text, length))
        goto done;
    if (p.line_count == 0) {
        fail(&p, 0, "file is empty; expected a top-level 'rules:' list");
        goto done;
    }
    if (p.lines[0].indent != 0) {
        fail(&p, p.lines[0].number, "the first line must not be indented");
        goto done;
    }
    root = parse_block(&p, 0, 0);
    if (!root)
        goto done;
    if (p.position < p.line_count) {
        fail(&p, p.lines[p.position].number, "unexpected content");
        goto done;
    }

    if (root->kind != NODE_MAP) {
        fail(&p, root->line, "expected a top-level 'rules:' mapping");
        goto done;
    }
    for (size_t i = 0; i < root->count; ++i) {
        if (strcmp(root->keys[i], "rules") != 0) {
            fail(&p, root->key_lines[i], "unknown top-level key '%s' (only 'rules' is allowed)",
                 root->keys[i]);
            goto done;
        }
    }
    const struct node *list = map_get(root, "rules");
    if (!list) {
        fail(&p, root->line, "missing top-level 'rules:' list");
        goto done;
    }
    if (list->kind == NODE_MAP || (list->kind == NODE_SCALAR && list->text[0])) {
        fail(&p, list->line, "'rules' must be a list of rules");
        goto done;
    }
    size_t count = list->kind == NODE_SEQ ? list->count : 0;
    if (engine->count + count > MON_RULE_MAX_RULES) {
        fail(&p, list->line, "too many rules (maximum %d in total)", MON_RULE_MAX_RULES);
        goto done;
    }
    if (count == 0)
        goto done;

    fresh = calloc(count, sizeof(*fresh));
    if (!fresh) {
        fail(&p, 0, "out of memory");
        goto done;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!build_rule(&p, list->items[i], &fresh[i])) {
            fresh_count = i + 1;
            goto done;
        }
        fresh_count = i + 1;
        for (size_t j = 0; j < engine->count + i; ++j) {
            const struct mon_rule *other = j < engine->count ? &engine->rules[j] : &fresh[j - engine->count];
            if (strcmp(other->id, fresh[i].id) == 0) {
                fail(&p, list->items[i]->line, "duplicate rule id '%s'", fresh[i].id);
                goto done;
            }
        }
    }

    /* Commit: move ownership of every rule into the engine. */
    memcpy(&engine->rules[engine->count], fresh, count * sizeof(*fresh));
    engine->count += count;
    fresh_count = 0;

done:
    for (size_t i = 0; i < fresh_count; ++i)
        rule_free(&fresh[i]);
    free(fresh);
    node_free(root);
    parser_release(&p);
    return p.failed ? -1 : 0;
}

int mon_rule_engine_load_file(struct mon_rule_engine *engine, const char *path,
                              char *error, size_t error_len)
{
    struct stat info;
    char *buffer = NULL;
    FILE *file = NULL;
    int status = -1;

#define FILE_ERROR(...) do { if (error && error_len) snprintf(error, error_len, __VA_ARGS__); goto out; } while (0)

    if (stat(path, &info) < 0)
        FILE_ERROR("%s: cannot read: %s", path, strerror(errno));
    if (!S_ISREG(info.st_mode))
        FILE_ERROR("%s: not a regular file", path);
    if (info.st_size < 0 || info.st_size > MON_RULE_MAX_FILE_BYTES)
        FILE_ERROR("%s: file is larger than %d bytes", path, MON_RULE_MAX_FILE_BYTES);
    file = fopen(path, "rb");
    if (!file)
        FILE_ERROR("%s: cannot open: %s", path, strerror(errno));
    buffer = malloc((size_t)info.st_size + 1);
    if (!buffer)
        FILE_ERROR("%s: out of memory", path);
    size_t got = fread(buffer, 1, (size_t)info.st_size, file);
    if (ferror(file))
        FILE_ERROR("%s: read failed", path);
    status = mon_rule_engine_load_buffer(engine, path, buffer, got, error, error_len);
out:
#undef FILE_ERROR
    if (file)
        fclose(file);
    free(buffer);
    return status;
}

static int compare_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static bool has_yaml_suffix(const char *name)
{
    size_t length = strlen(name);
    return name[0] != '.' && ((length > 5 && strcmp(name + length - 5, ".yaml") == 0) ||
                              (length > 4 && strcmp(name + length - 4, ".yml") == 0));
}

int mon_rule_engine_load_path(struct mon_rule_engine *engine, const char *path,
                              char *error, size_t error_len)
{
    struct stat info;
    if (stat(path, &info) < 0) {
        if (error && error_len)
            snprintf(error, error_len, "%s: cannot read: %s", path, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(info.st_mode))
        return mon_rule_engine_load_file(engine, path, error, error_len);

    DIR *dir = opendir(path);
    if (!dir) {
        if (error && error_len)
            snprintf(error, error_len, "%s: cannot open directory: %s", path, strerror(errno));
        return -1;
    }
    char *names[256];
    size_t count = 0;
    int status = -1;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (!has_yaml_suffix(entry->d_name))
            continue;
        if (count == sizeof(names) / sizeof(names[0])) {
            if (error && error_len)
                snprintf(error, error_len, "%s: too many rule files", path);
            goto out;
        }
        names[count] = strdup(entry->d_name);
        if (!names[count]) {
            if (error && error_len)
                snprintf(error, error_len, "%s: out of memory", path);
            goto out;
        }
        ++count;
    }
    if (count == 0) {
        if (error && error_len)
            snprintf(error, error_len, "%s: no .yaml or .yml rule files found", path);
        goto out;
    }
    qsort(names, count, sizeof(names[0]), compare_names);
    status = 0;
    for (size_t i = 0; i < count && status == 0; ++i) {
        char full[4096];
        int written = snprintf(full, sizeof(full), "%s/%s", path, names[i]);
        if (written < 0 || (size_t)written >= sizeof(full)) {
            if (error && error_len)
                snprintf(error, error_len, "%s: path too long", path);
            status = -1;
        } else {
            status = mon_rule_engine_load_file(engine, full, error, error_len);
        }
    }
out:
    for (size_t i = 0; i < count; ++i)
        free(names[i]);
    closedir(dir);
    return status;
}

size_t mon_rule_engine_rule_count(const struct mon_rule_engine *engine)
{
    return engine->count;
}

size_t mon_rule_engine_enabled_count(const struct mon_rule_engine *engine)
{
    size_t enabled = 0;
    for (size_t i = 0; i < engine->count; ++i)
        enabled += engine->rules[i].enabled;
    return enabled;
}

const struct mon_rule *mon_rule_engine_rule_at(const struct mon_rule_engine *engine, size_t index)
{
    return index < engine->count ? &engine->rules[index] : NULL;
}

const struct mon_rule *mon_rule_engine_find(const struct mon_rule_engine *engine, const char *id)
{
    for (size_t i = 0; i < engine->count; ++i) {
        if (strcmp(engine->rules[i].id, id) == 0)
            return &engine->rules[i];
    }
    return NULL;
}

/* ========================================================================= */
/* Matching                                                                  */
/* ========================================================================= */

struct path_view {
    const char *data;
    size_t length;
    bool truncated;
};

static bool event_path(const struct mon_enriched_event *event, struct path_view *view)
{
    const struct mon_event_header *header = &event->event.header;
    size_t length;

    if (!(header->flags & MON_FLAG_PATH_VALID))
        return false;
    switch (header->event_type) {
    case MON_EVENT_PROCESS_EXEC:
        view->data = event->event.wire.exec.filename;
        length = event->event.wire.exec.filename_len;
        break;
    case MON_EVENT_PROCESS_EXEC_ATTEMPT:
        view->data = event->event.wire.exec_attempt.path;
        length = event->event.wire.exec_attempt.path_len;
        break;
    case MON_EVENT_FILE_OPEN:
        view->data = event->event.wire.file.path;
        length = event->event.wire.file.path_len;
        break;
    default:
        return false;
    }
    view->length = length < MON_MAX_PATH_LEN ? length : MON_MAX_PATH_LEN - 1;
    view->truncated = (header->flags & MON_FLAG_PATH_TRUNCATED) != 0;
    return true;
}

static bool has_prefix(const char *data, size_t length, const char *prefix)
{
    size_t prefix_length = strlen(prefix);
    return length >= prefix_length && memcmp(data, prefix, prefix_length) == 0;
}

static bool contains(const char *data, size_t length, const char *needle)
{
    size_t needle_length = strlen(needle);
    if (needle_length > length)
        return false;
    for (size_t i = 0; i + needle_length <= length; ++i) {
        if (memcmp(data + i, needle, needle_length) == 0)
            return true;
    }
    return false;
}

static bool address_matches(const struct mon_addr_match *rule, mon_u8 family, const mon_u8 bytes[16])
{
    if (rule->family != family)
        return false;
    size_t whole = rule->prefix_bits / 8u;
    unsigned remainder = rule->prefix_bits % 8u;
    if (memcmp(rule->bytes, bytes, whole) != 0)
        return false;
    if (remainder) {
        unsigned mask = (0xffu << (8u - remainder)) & 0xffu;
        if ((rule->bytes[whole] & mask) != (bytes[whole] & mask))
            return false;
    }
    return true;
}

static bool number_in(const struct mon_condition *cond, mon_u32 value)
{
    for (size_t i = 0; i < cond->number_count; ++i) {
        if (cond->numbers[i] == value)
            return true;
    }
    return false;
}

#define OPEN_WRITE_MASK ((mon_u64)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))

static bool condition_matches(const struct mon_condition *cond, const struct mon_enriched_event *event)
{
    const struct mon_event_header *header = &event->event.header;
    const mon_u32 flags = header->flags;
    struct path_view path;

    switch (cond->op) {
    case MON_COND_PATH_PREFIX:
    case MON_COND_PATH_EXACT:
    case MON_COND_PATH_CONTAINS:
        if (!event_path(event, &path))
            return false;
        for (size_t i = 0; i < cond->string_count; ++i) {
            const char *value = cond->strings[i];
            if (cond->op == MON_COND_PATH_PREFIX && has_prefix(path.data, path.length, value))
                return true;
            if (cond->op == MON_COND_PATH_CONTAINS && contains(path.data, path.length, value))
                return true;
            /* A truncated path is only a prefix of the real one: never claim an exact match. */
            if (cond->op == MON_COND_PATH_EXACT && !path.truncated &&
                path.length == strlen(value) && memcmp(path.data, value, path.length) == 0)
                return true;
        }
        return false;
    case MON_COND_COMM:
        if (!(flags & MON_FLAG_COMM_VALID))
            return false;
        for (size_t i = 0; i < cond->string_count; ++i) {
            if (strncmp(header->comm, cond->strings[i], MON_TASK_COMM_LEN) == 0)
                return true;
        }
        return false;
    case MON_COND_IMAGE_PREFIX: {
        const struct mon_process_snapshot *subject = &event->process.subject;
        if (!subject->image_valid)
            return false;
        for (size_t i = 0; i < cond->string_count; ++i) {
            if (has_prefix(subject->image, subject->image_len, cond->strings[i]))
                return true;
        }
        return false;
    }
    case MON_COND_UID:
        return number_in(cond, header->uid);
    case MON_COND_DEST_PORT:
        return (flags & MON_FLAG_ENDPOINT_VALID) && number_in(cond, event->event.wire.net.dst_port);
    case MON_COND_DEST_ADDRESS: {
        const struct mon_net_connect_event *net = &event->event.wire.net;
        mon_u8 bytes[16];
        mon_u8 family = (mon_u8)net->family;
        if (!(flags & MON_FLAG_ENDPOINT_VALID))
            return false;
        memcpy(bytes, net->dst_addr, sizeof(bytes));
        static const mon_u8 mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (net->family == MON_AF_INET6 && memcmp(bytes, mapped, sizeof(mapped)) == 0) {
            family = MON_AF_INET; /* IPv4-mapped IPv6 destination is an IPv4 destination */
            memmove(bytes, bytes + 12, 4);
            memset(bytes + 4, 0, 12);
        } else if (net->family == MON_AF_INET) {
            memset(bytes + 4, 0, 12);
        }
        for (size_t i = 0; i < cond->address_count; ++i) {
            if (address_matches(&cond->addresses[i], family, bytes))
                return true;
        }
        return false;
    }
    case MON_COND_OPERATION:
        return number_in(cond, event->event.wire.credential.operation);
    case MON_COND_REQUESTED_ID: {
        const struct mon_cred_change_event *cred = &event->event.wire.credential;
        mon_u32 nargs = cred->nargs < 3 ? cred->nargs : 3;
        for (mon_u32 i = 0; i < nargs; ++i) {
            /* 0xFFFFFFFF means "leave unchanged" for the re/res variants: not a requested ID. */
            if (cred->requested[i] != UINT32_MAX && number_in(cond, cred->requested[i]))
                return true;
        }
        return false;
    }
    case MON_COND_OPEN_FOR_WRITE: {
        if (!(flags & MON_FLAG_OPEN_FLAGS_VALID))
            return false;
        bool writes = (event->event.wire.file.open_flags & OPEN_WRITE_MASK) != 0;
        return writes == cond->flag;
    }
    default:
        return false;
    }
}

static bool rule_matches(const struct mon_rule *rule, const struct mon_enriched_event *event)
{
    for (size_t i = 0; i < rule->condition_count; ++i) {
        if (!condition_matches(&rule->conditions[i], event))
            return false;
    }
    return true;
}

size_t mon_rule_engine_evaluate(const struct mon_rule_engine *engine,
                                const struct mon_enriched_event *event,
                                struct mon_rule_match *out, size_t capacity)
{
    size_t total = 0;
    for (size_t i = 0; i < engine->count; ++i) {
        const struct mon_rule *rule = &engine->rules[i];
        if (!rule->enabled || rule->event_type != event->event.header.event_type)
            continue;
        if (!rule_matches(rule, event))
            continue;
        if (out && total < capacity)
            out[total].rule = rule;
        ++total;
    }
    return total;
}

/* ========================================================================= */
/* Event summaries                                                           */
/* ========================================================================= */

static void append(char *buffer, size_t size, size_t *position, const char *format, ...)
{
    if (*position + 1 >= size)
        return;
    va_list args;
    va_start(args, format);
    int written = vsnprintf(buffer + *position, size - *position, format, args);
    va_end(args);
    if (written < 0)
        return;
    *position = (size_t)written >= size - *position ? size - 1 : *position + (size_t)written;
}

static void append_escaped(char *buffer, size_t size, size_t *position, const char *data, size_t length)
{
    append(buffer, size, position, "\"");
    for (size_t i = 0; i < length; ++i) {
        unsigned char byte = (unsigned char)data[i];
        if (byte == '"' || byte == '\\')
            append(buffer, size, position, "\\%c", byte);
        else if (byte < 32 || byte > 126)
            append(buffer, size, position, "\\x%02x", byte);
        else
            append(buffer, size, position, "%c", byte);
    }
    append(buffer, size, position, "\"");
}

void mon_event_summary(const struct mon_enriched_event *event, char *out, size_t out_len)
{
    if (!out || !out_len)
        return;
    out[0] = '\0';

    const struct mon_event_header *header = &event->event.header;
    const char *name = mon_event_name(header->event_type);
    size_t pos = 0;
    struct path_view path;

    append(out, out_len, &pos, "%s", name ? name : "UNKNOWN");
    switch (header->event_type) {
    case MON_EVENT_PROCESS_EXEC:
    case MON_EVENT_PROCESS_EXEC_ATTEMPT:
    case MON_EVENT_FILE_OPEN:
        append(out, out_len, &pos, " path=");
        if (event_path(event, &path)) {
            append_escaped(out, out_len, &pos, path.data, path.length);
            if (path.truncated)
                append(out, out_len, &pos, " (truncated)");
        } else {
            append(out, out_len, &pos, "<unavailable>");
        }
        if (header->event_type == MON_EVENT_FILE_OPEN && (header->flags & MON_FLAG_OPEN_FLAGS_VALID))
            append(out, out_len, &pos, " flags=0x%" PRIx64, event->event.wire.file.open_flags);
        break;
    case MON_EVENT_PROCESS_FORK:
        append(out, out_len, &pos, " child_pid=%" PRIu32, event->event.wire.fork.child_tgid);
        break;
    case MON_EVENT_PROCESS_EXIT:
        if (header->flags & MON_FLAG_EXIT_CODE_VALID)
            append(out, out_len, &pos, " wait_status=%" PRId32, event->event.wire.exit.exit_code);
        break;
    case MON_EVENT_NET_CONNECT: {
        const struct mon_net_connect_event *net = &event->event.wire.net;
        char address[INET6_ADDRSTRLEN];
        bool ipv6 = net->family == MON_AF_INET6;
        append(out, out_len, &pos, " attempt ");
        if ((header->flags & MON_FLAG_ENDPOINT_VALID) &&
            inet_ntop(ipv6 ? AF_INET6 : AF_INET, net->dst_addr, address, sizeof(address)))
            append(out, out_len, &pos, ipv6 ? "[%s]:%u" : "%s:%u", address, (unsigned)net->dst_port);
        else
            append(out, out_len, &pos, "<unavailable>");
        break;
    }
    case MON_EVENT_CRED_CHANGE: {
        const struct mon_cred_change_event *cred = &event->event.wire.credential;
        const char *op = mon_credential_name(cred->operation);
        mon_u32 nargs = cred->nargs < 3 ? cred->nargs : 3;
        append(out, out_len, &pos, " %s(", op ? op : "?");
        for (mon_u32 i = 0; i < nargs; ++i) {
            if (i)
                append(out, out_len, &pos, ",");
            if (cred->requested[i] == UINT32_MAX)
                append(out, out_len, &pos, "-");
            else
                append(out, out_len, &pos, "%" PRIu32, cred->requested[i]);
        }
        append(out, out_len, &pos, ")");
        break;
    }
    default:
        break;
    }
}
