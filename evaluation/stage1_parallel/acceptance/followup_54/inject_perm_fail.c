#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int matches_prefix(const char *path) {
    const char *prefix = getenv("CC_INJECT_FAIL_PREFIX");
    if (!prefix || !prefix[0] || !path) {
        return 0;
    }
    const char *exact = getenv("CC_INJECT_EXACT");
    if (exact && strcmp(exact, "1") == 0) {
        return strcmp(path, prefix) == 0;
    }
    return strncmp(path, prefix, strlen(prefix)) == 0;
}

static void record_hit(const char *fn, const char *path) {
    const char *log = getenv("CC_INJECT_LOG");
    if (!log || !log[0]) {
        return;
    }
    FILE *fp = fopen(log, "a");
    if (fp) {
        fprintf(fp, "%s:%s\n", fn, path ? path : "<null>");
        fclose(fp);
    }
}

int chmod(const char *pathname, mode_t mode) {
    static int (*real_chmod)(const char *, mode_t) = NULL;
    if (!real_chmod) {
        real_chmod = dlsym(RTLD_NEXT, "chmod");
    }
    if (matches_prefix(pathname)) {
        record_hit("chmod", pathname);
        errno = EPERM;
        return -1;
    }
    return real_chmod(pathname, mode);
}

int fchmod(int fd, mode_t mode) {
    static int (*real_fchmod)(int, mode_t) = NULL;
    if (!real_fchmod) {
        real_fchmod = dlsym(RTLD_NEXT, "fchmod");
    }
    char fdlink[64];
    char resolved[PATH_MAX];
    snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(fdlink, resolved, sizeof(resolved) - 1);
    if (n > 0) {
        resolved[n] = '\0';
        if (matches_prefix(resolved)) {
            record_hit("fchmod", resolved);
            errno = EPERM;
            return -1;
        }
    }
    return real_fchmod(fd, mode);
}

int fchmodat(int dirfd, const char *pathname, mode_t mode, int flags) {
    static int (*real_fchmodat)(int, const char *, mode_t, int) = NULL;
    if (!real_fchmodat) {
        real_fchmodat = dlsym(RTLD_NEXT, "fchmodat");
    }
    if (matches_prefix(pathname)) {
        record_hit("fchmodat", pathname);
        errno = EPERM;
        return -1;
    }
    return real_fchmodat(dirfd, pathname, mode, flags);
}
