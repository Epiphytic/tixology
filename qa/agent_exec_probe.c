// A test workload for a disposable Linux VM. No network or writable host mounts.
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void contains(const char *file, const char *needle) {
    char line[4096];
    FILE *f = fopen(file, "r");
    assert(f);
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, needle)) {
            fclose(f);
            return;
        }
    }
    abort();
}

int main(int argc, char **argv) {
    assert(argc == 2 && getuid() == 65532);
    assert(!getenv("TIX_TEST_SENTINEL") && !getenv("TIXOLOGY_SECRET_KEY"));
    assert(!getenv("HTTPS_PROXY") && !getenv("http_proxy"));
    assert(!strcmp(getenv("LANG"), "C"));
    assert(access("/run/secrets", F_OK) && access("/app/file", W_OK));
    assert(open("/app/file", O_CREAT | O_WRONLY, 0600) == -1);
    contains("/proc/self/status", "CapEff:\t0000000000000000");
    contains("/proc/self/status", "NoNewPrivs:\t1");
    contains("/proc/self/status", "Seccomp:\t2");
    contains("/sys/fs/cgroup/memory.max", "134217728");
    contains("/sys/fs/cgroup/pids.max", "32");
    contains("/sys/fs/cgroup/cpu.max", "100000 100000");
    FILE *net = fopen("/proc/net/dev", "r");
    assert(net);
    char line[512];
    while (fgets(line, sizeof line, net))
        if (strchr(line, ':')) assert(strstr(line, "lo:"));
    fclose(net);
    fprintf(stderr, "private-log-marker\n");
    if (!strcmp(argv[1], "test")) return 0;
    if (!strcmp(argv[1], "wait")) {
        pid_t child = fork();
        assert(child >= 0);
        if (child == 0) assert(setsid() >= 0);
        sleep(120);
        return 1;
    }
    if (!strcmp(argv[1], "flood")) {
        for (int i = 0; i < 65536; i++) puts("private-log-marker");
        return 1;
    }
    return 2;
}
