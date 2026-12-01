/* Bounded, harmless assertions for the fixed demonstration profile. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t cpu_limit_hit;

static void cpu_limited(int signal_number)
{
    (void)signal_number;
    cpu_limit_hit = 1;
}

static bool test_network(void)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return false;
    struct ifreq loopback = {.ifr_name = "lo"};
    struct sockaddr_in endpoint = {.sin_family = AF_INET, .sin_port = htons(1),
                                   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bool down = ioctl(fd, SIOCGIFFLAGS, &loopback) == 0 && !(loopback.ifr_flags & IFF_UP);
    bool blocked = down && connect(fd, (struct sockaddr *)&endpoint, sizeof(endpoint)) == -1 &&
                   (errno == ENETUNREACH || errno == EHOSTUNREACH);
    close(fd);
    struct if_nameindex *interfaces = if_nameindex();
    bool isolated = interfaces && interfaces[0].if_index && !strcmp(interfaces[0].if_name, "lo") &&
                    !interfaces[1].if_index;
    if (interfaces)
        if_freenameindex(interfaces);
    puts(blocked && isolated ? "PASS private network with loopback down" : "FAIL network isolation");
    return blocked && isolated;
}

static bool test_filesystem(void)
{
    struct stat info;
    bool private_root = stat("/etc", &info) < 0 && errno == ENOENT;
    int outside = open("/fixture-write", O_CREAT | O_EXCL | O_WRONLY, 0600);
    bool readonly = outside < 0 && errno == EROFS;
    if (outside >= 0) {
        close(outside);
        unlink("/fixture-write");
    }
    int scratch = open("/tmp/fixture-write", O_CREAT | O_EXCL | O_WRONLY, 0600);
    bool writable = scratch >= 0 && write(scratch, "fixture\n", 8) == 8;
    if (scratch >= 0) {
        close(scratch);
        unlink("/tmp/fixture-write");
    }
    puts(private_root && readonly && writable ? "PASS private root and writable scratch" : "FAIL filesystem");
    return private_root && readonly && writable;
}

static bool test_processes(void)
{
    DIR *proc = opendir("/proc");
    if (!proc)
        return false;
    unsigned visible = 0;
    const struct dirent *entry;
    while ((entry = readdir(proc)))
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9')
            ++visible;
    closedir(proc);
    pid_t child = fork();
    if (child == 0)
        _exit(getppid() == 1 ? 0 : 1);
    int status = 0;
    bool isolated = visible == 1 && child > 1 && waitpid(child, &status, 0) == child &&
                    WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (child > 1 && visible != 1)
        (void)waitpid(child, NULL, 0);
    puts(isolated ? "PASS PID namespace and isolated procfs" : "FAIL process isolation");
    return isolated;
}

static bool test_limits(void)
{
    struct rlimit address, size, files, processes, core, cpu;
    if (getrlimit(RLIMIT_AS, &address) < 0 || getrlimit(RLIMIT_FSIZE, &size) < 0 ||
        getrlimit(RLIMIT_NOFILE, &files) < 0 || getrlimit(RLIMIT_NPROC, &processes) < 0 ||
        getrlimit(RLIMIT_CORE, &core) < 0 || getrlimit(RLIMIT_CPU, &cpu) < 0)
        return false;
    if (address.rlim_cur > 512u * 1024u * 1024u || size.rlim_cur > 16u * 1024u * 1024u ||
        files.rlim_cur > 128 || processes.rlim_cur > 64 || core.rlim_cur ||
        cpu.rlim_cur > 60)
        return false;
    size_t length = (size_t)address.rlim_cur + 4096u;
    void *memory = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bool capped_memory = memory == MAP_FAILED && errno == ENOMEM;
    if (memory != MAP_FAILED)
        munmap(memory, length);
    signal(SIGXFSZ, SIG_IGN);
    int fd = open("/tmp/resource-test", O_CREAT | O_EXCL | O_WRONLY, 0600);
    bool capped_file = fd >= 0 && ftruncate(fd, (off_t)size.rlim_cur + 1) < 0 && errno == EFBIG;
    if (fd >= 0) {
        close(fd);
        unlink("/tmp/resource-test");
    }
    puts(capped_memory && capped_file ? "PASS memory and file limits; CPU/FD/process/core limits installed" :
         "FAIL resource limits");
    return capped_memory && capped_file;
}

static bool test_credentials(void)
{
    FILE *status = fopen("/proc/self/status", "r");
    if (!status)
        return false;
    unsigned capabilities = 0;
    char line[256];
    while (fgets(line, sizeof(line), status)) {
        if (!strncmp(line, "CapInh:", 7) || !strncmp(line, "CapPrm:", 7) ||
            !strncmp(line, "CapEff:", 7) || !strncmp(line, "CapBnd:", 7) ||
            !strncmp(line, "CapAmb:", 7)) {
            unsigned long long value;
            if (sscanf(line + 7, "%llx", &value) != 1 || value) {
                fclose(status);
                return false;
            }
            ++capabilities;
        }
    }
    fclose(status);
    bool dropped = capabilities == 5 && getgroups(0, NULL) == 0;
    puts(dropped ? "PASS no capabilities or supplementary groups" : "FAIL credentials");
    return dropped;
}

int main(int argc, char **argv)
{
    struct stat scratch;
    if (argc != 2 || getpid() != 1 || geteuid() != 65534 || getegid() != 65534 ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 || stat("/workload", &scratch) != 0) {
        fputs("Run this fixture through the approved sandbox command.\n", stderr);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(argv[1], "wall")) {
        puts("Waiting for the sandbox wall timeout.");
        sleep(5);
        return 1;
    }
    if (!strcmp(argv[1], "cpu")) {
        struct rlimit cpu;
        if (getrlimit(RLIMIT_CPU, &cpu) < 0 || cpu.rlim_cur != 1 || cpu.rlim_max > 2)
            return 2;
        signal(SIGXCPU, cpu_limited);
        while (!cpu_limit_hit)
            for (volatile unsigned i = 0; i < 10000; ++i) {}
        puts("PASS CPU soft limit delivered SIGXCPU");
        return 0;
    }
    if (strcmp(argv[1], "checks"))
        return 2;
    bool fs = test_filesystem(), net = test_network(), pid = test_processes();
    bool limits = test_limits(), credentials = test_credentials();
    return fs && net && pid && limits && credentials ? 0 : 1;
}
