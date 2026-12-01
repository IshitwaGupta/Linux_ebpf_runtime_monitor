#define _XOPEN_SOURCE 700
#define _FILE_OFFSET_BITS 64

#include "jsonl_writer.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

struct mon_jsonl {
    int fd;
    uint64_t size;
    uint64_t limit;
    bool torn;
};

struct mon_log_outputs {
    struct mon_jsonl *events;
    struct mon_jsonl *alerts;
};

int mon_log_add_run_id(struct mon_json_record *record, uint64_t run_id)
{
    if (!run_id)
        return -EINVAL;
    char text[17];
    if (snprintf(text, sizeof(text), "%016" PRIx64, run_id) != 16)
        return -EIO;
    return mon_json_add_text(record, "run_id", text, sizeof(text) - 1);
}

static int inspect_file(int fd, uint64_t limit, uint64_t *size)
{
    struct stat info;
    if (fstat(fd, &info) < 0)
        return -errno;
    if (!S_ISREG(info.st_mode))
        return -EINVAL;
    if (info.st_uid != geteuid() || info.st_nlink != 1 ||
        (info.st_mode & (S_ISUID | S_ISGID | S_ISVTX | S_IXUSR | S_IRWXG | S_IRWXO)))
        return -EPERM;
    if (info.st_size < 0 || (uint64_t)info.st_size > limit)
        return -EFBIG;

    if (info.st_size > 0) {
        char last;
        ssize_t count;
        do {
            count = pread(fd, &last, 1, info.st_size - 1);
        } while (count < 0 && errno == EINTR);
        if (count < 0)
            return -errno;
        if (count != 1 || last != '\n')
            return -EBADMSG;
    }
    *size = (uint64_t)info.st_size;
    return 0;
}

static bool valid_limit(uint64_t max_file_bytes)
{
    return max_file_bytes && max_file_bytes <= INT64_MAX;
}

static int open_at(struct mon_jsonl **out, int directory_fd, const char *path,
                   uint64_t max_file_bytes)
{
    struct mon_jsonl *file = calloc(1, sizeof(*file));
    if (!file)
        return -ENOMEM;
    int fd = openat(directory_fd, path,
                    O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) {
        int result = -errno;
        free(file);
        return result;
    }
    int result = flock(fd, LOCK_EX | LOCK_NB) < 0 ? -errno :
                 inspect_file(fd, max_file_bytes, &file->size);
    if (result) {
        close(fd);
        free(file);
        return result;
    }
    file->fd = fd;
    file->limit = max_file_bytes;
    *out = file;
    return 0;
}

int mon_jsonl_open(struct mon_jsonl **out, const char *path, uint64_t max_file_bytes)
{
    if (!out || *out || !path || !valid_limit(max_file_bytes))
        return -EINVAL;
    return open_at(out, AT_FDCWD, path, max_file_bytes);
}

int mon_jsonl_append_counted(struct mon_jsonl *file, const struct mon_json_record *record,
                             size_t *bytes_written)
{
    if (!file)
        return -EINVAL;
    if (file->torn)
        return -EIO;
    const char *text;
    size_t size;
    int result = mon_json_serialize(record, &text, &size);
    if (result)
        return result;
    if (size >= MON_JSONL_MAX_LINE_BYTES)
        return -E2BIG;
    size_t line_size = size + 1;
    if (line_size > file->limit - file->size)
        return -EFBIG;

    char *line = malloc(line_size);
    if (!line)
        return -ENOMEM;
    memcpy(line, text, size);
    line[size] = '\n';

    size_t written = 0;
    while (written < line_size) {
        ssize_t count = write(file->fd, line + written, line_size - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            result = count < 0 ? -errno : -EIO;
            break;
        }
        written += (size_t)count;
    }
    free(line);
    if (!result) {
        file->size += line_size;
        if (bytes_written)
            *bytes_written = line_size;
    } else if (written) {
        int status;
        do {
            status = ftruncate(file->fd, (off_t)file->size);
        } while (status < 0 && errno == EINTR);
        if (status < 0) {
            file->torn = true;
            result = -EIO;
        }
    }
    return result;
}

int mon_jsonl_append(struct mon_jsonl *file, const struct mon_json_record *record)
{
    return mon_jsonl_append_counted(file, record, NULL);
}

static int sync_fd(int fd)
{
    int status;
    do {
        status = fsync(fd);
    } while (status < 0 && errno == EINTR);
    return status < 0 ? -errno : 0;
}

int mon_jsonl_flush(struct mon_jsonl *file)
{
    if (!file)
        return -EINVAL;
    return file->torn ? -EIO : sync_fd(file->fd);
}

int mon_jsonl_close(struct mon_jsonl **file)
{
    if (!file || !*file)
        return 0;
    int result = mon_jsonl_flush(*file);
    if (close((*file)->fd) < 0 && !result)
        result = -errno;
    free(*file);
    *file = NULL;
    return result;
}

static int validate_directory(int fd)
{
    struct stat info;
    if (fstat(fd, &info) < 0)
        return -errno;
    if (!S_ISDIR(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & (S_IRWXG | S_IRWXO)))
        return -EPERM;
    return 0;
}

int mon_log_open_private_directory(const char *directory)
{
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    int result = validate_directory(fd);
    if (result) {
        close(fd);
        return result;
    }
    return fd;
}

int mon_jsonl_open_private_at(struct mon_jsonl **out, int directory_fd, const char *name,
                             uint64_t max_file_bytes)
{
    if (!out || *out || !name || !*name || strchr(name, '/') ||
        !strcmp(name, ".") || !strcmp(name, "..") || !valid_limit(max_file_bytes))
        return -EINVAL;
    int result = validate_directory(directory_fd);
    if (!result)
        result = open_at(out, directory_fd, name, max_file_bytes);
    if (!result)
        result = sync_fd(directory_fd);
    if (result)
        mon_jsonl_close(out);
    return result;
}

int mon_jsonl_reader(const struct mon_jsonl *file, FILE **out)
{
    int fd = fcntl(file->fd, F_DUPFD_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (lseek(fd, 0, SEEK_SET) >= 0) {
        *out = fdopen(fd, "r");
        if (*out)
            return 0;
    }
    int result = -errno;
    close(fd);
    return result;
}

int mon_jsonl_open_private(struct mon_jsonl **out, const char *path, uint64_t max_file_bytes)
{
    if (!out || *out || !path || !path[0] || !valid_limit(max_file_bytes))
        return -EINVAL;
    char *copy = strdup(path);
    if (!copy)
        return -ENOMEM;
    char *slash = strrchr(copy, '/');
    const char *directory = ".";
    const char *name = copy;
    if (slash) {
        *slash = '\0';
        directory = slash == copy ? "/" : copy;
        name = slash + 1;
    }
    int fd = *name ? mon_log_open_private_directory(directory) : -EINVAL;
    int result = fd < 0 ? fd : open_at(out, fd, name, max_file_bytes);
    if (!result)
        result = sync_fd(fd);
    if (fd >= 0 && close(fd) < 0 && !result)
        result = -errno;
    if (result)
        mon_jsonl_close(out);
    free(copy);
    return result;
}

static int open_outputs(struct mon_log_outputs *outputs, int directory_fd, uint64_t max_file_bytes)
{
    int result = open_at(&outputs->events, directory_fd, "events.jsonl", max_file_bytes);
    if (!result)
        result = open_at(&outputs->alerts, directory_fd, "alerts.jsonl", max_file_bytes);
    /* Persist the directory entries when the files are first created. */
    return result ? result : sync_fd(directory_fd);
}

int mon_log_outputs_open(struct mon_log_outputs **out, const char *directory,
                         uint64_t max_file_bytes)
{
    if (!out || *out || !directory || !valid_limit(max_file_bytes))
        return -EINVAL;
    struct mon_log_outputs *outputs = calloc(1, sizeof(*outputs));
    if (!outputs)
        return -ENOMEM;
    int directory_fd = mon_log_open_private_directory(directory);
    int result = directory_fd < 0 ? directory_fd : open_outputs(outputs, directory_fd, max_file_bytes);
    if (directory_fd >= 0 && close(directory_fd) < 0 && !result)
        result = -errno;
    if (result) {
        mon_log_outputs_close(&outputs);
        return result;
    }
    *out = outputs;
    return 0;
}

int mon_log_event(struct mon_log_outputs *outputs, const struct mon_json_record *record)
{
    return outputs ? mon_jsonl_append(outputs->events, record) : -EINVAL;
}

int mon_log_alert(struct mon_log_outputs *outputs, const struct mon_json_record *record)
{
    return outputs ? mon_jsonl_append(outputs->alerts, record) : -EINVAL;
}

int mon_log_outputs_flush(struct mon_log_outputs *outputs)
{
    if (!outputs)
        return -EINVAL;
    int events = mon_jsonl_flush(outputs->events);
    int alerts = mon_jsonl_flush(outputs->alerts);
    return events ? events : alerts;
}

int mon_log_outputs_close(struct mon_log_outputs **outputs)
{
    if (!outputs || !*outputs)
        return 0;
    int events = mon_jsonl_close(&(*outputs)->events);
    int alerts = mon_jsonl_close(&(*outputs)->alerts);
    free(*outputs);
    *outputs = NULL;
    return events ? events : alerts;
}
