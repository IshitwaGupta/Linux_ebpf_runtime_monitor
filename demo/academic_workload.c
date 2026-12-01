#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t continued;

static void resumed(int number)
{
    (void)number;
    continued = 1;
}

static bool delay(unsigned seconds)
{
    struct timespec remaining = {.tv_sec = seconds};
    while (nanosleep(&remaining, &remaining))
        if (errno != EINTR)
            return false;
    return true;
}

static bool read_fixture(const char *executable)
{
    char path[PATH_MAX];
    const char *slash = strrchr(executable, '/');
    if (!slash || (size_t)(slash - executable) >= sizeof(path) - sizeof("/sensitive"))
        return false;
    snprintf(path, sizeof(path), "%.*s/sensitive", (int)(slash - executable), executable);
    FILE *fixture = fopen(path, "r");
    if (!fixture)
        return false;
    bool read = fgetc(fixture) != EOF;
    return fclose(fixture) == 0 && read;
}

static bool connect_loopback(void)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof(address);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    bool connected = listener >= 0 && client >= 0 &&
        bind(listener, (struct sockaddr *)&address, length) == 0 &&
        getsockname(listener, (struct sockaddr *)&address, &length) == 0 &&
        listen(listener, 1) == 0 && connect(client, (struct sockaddr *)&address, length) == 0;
    if (client >= 0) close(client);
    if (listener >= 0) close(listener);
    return connected;
}

int main(int argc, char **argv)
{
    if (argc != 2 || getuid() == 0 || getuid() != geteuid() || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))
        return 2;
    bool combined = !strcmp(argv[1], "combined");
    bool file = combined || !strcmp(argv[1], "file");
    bool network = combined || !strcmp(argv[1], "network");
    if (!file && !network && strcmp(argv[1], "execution"))
        return 2;
    /* The supervisor releases a held task at its review deadline. An alarm
     * that elapsed while stopped is delivered when the task is resumed. */
    const struct sigaction action = {.sa_handler = resumed};
    if (combined && sigaction(SIGCONT, &action, NULL))
        return 1;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        return 1;
    alarm(190);
    printf("Disposable workload PID %ld (%s)\n", (long)getpid(), argv[1]);
    fflush(stdout);
    if ((file && (!delay(4) || !read_fixture(argv[0]))) ||
        (network && (!delay(4) || !connect_loopback())))
        return 1;
    if (!combined)
        return delay(5) ? 0 : 1;
    for (unsigned i = 0; i < 95 && !continued; ++i)
        if (!delay(1))
            return 1;
    if (continued) {
        printf("Workload PID %ld resumed by SIGCONT. Exiting after four seconds.\n", (long)getpid());
        fflush(stdout);
        return delay(4) ? 0 : 1;
    }
    return 0;
}
