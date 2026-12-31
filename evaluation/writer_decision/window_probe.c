/* Round 40 kernel window measurement: measures the unprotected VFS open()
 * window between path lookup / may_open and do_dentry_open -> break_lease,
 * plus the transient ENOENT gap during two-move RENAME_NOREPLACE publication.
 * Compiled into a temporary directory by window.py; never shipped.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static pthread_barrier_t start_bar, end_bar;
static int open_flags = O_RDWR;
static int n_rounds = 10000;
static char dir_path[512];
static atomic_int fire_now = 0;

struct writer_res {
    int fd;
    int err;
    ino_t ino;
    nlink_t nlink;
} wres;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void *writer_thread(void *arg) {
    (void)arg;
    char target[600];
    snprintf(target, sizeof(target), "%s/target.txt", dir_path);
    for (int r = 1; r <= n_rounds; r++) {
        pthread_barrier_wait(&start_bar);
        while (atomic_load_explicit(&fire_now, memory_order_acquire) != r) {
            /* spin for tight VFS race alignment */
        }
        int spins = (r * 7) % 180;
        for (int k = 0; k < spins; k++) {
            asm volatile("" ::: "memory");
        }
        errno = 0;
        int fd = open(target, open_flags, 0600);
        wres.fd = fd;
        wres.err = (fd < 0) ? errno : 0;
        wres.ino = 0;
        wres.nlink = 0;
        if (fd >= 0) {
            char buf[32];
            int len = snprintf(buf, sizeof(buf), "owner-%d\n", r);
            if (pwrite(fd, buf, (size_t)len, 0) < 0) {
                /* ignore short/error in probe */
            }
            struct stat st;
            if (fstat(fd, &st) == 0) {
                wres.ino = st.st_ino;
                wres.nlink = st.st_nlink;
            }
            close(fd);
        }
        pthread_barrier_wait(&end_bar);
    }
    return NULL;
}

static void run_case(const char *label, int flags, int retain_hold, int seal_before_unlock, int first) {
    open_flags = flags;
    atomic_store(&fire_now, 0);
    pthread_barrier_init(&start_bar, NULL, 2);
    pthread_barrier_init(&end_bar, NULL, 2);

    char target[600], hold[600], staged[600];
    snprintf(target, sizeof(target), "%s/target.txt", dir_path);
    snprintf(hold, sizeof(hold), "%s/hold.txt", dir_path);
    snprintf(staged, sizeof(staged), "%s/staged.txt", dir_path);

    chmod(hold, 0600);
    unlink(target);
    unlink(hold);
    unlink(staged);
    int init = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (init >= 0) {
        (void)write(init, "init\n", 5);
        close(init);
    }

    pthread_t th;
    pthread_create(&th, NULL, writer_thread, NULL);

    long eagain = 0, broken_pre = 0, broken_post = 0, compete_gap = 0, published = 0;
    long owner_ok = 0, enoent = 0, eacces = 0, lost_unlinked = 0, lost_retained = 0, lost_other = 0;

    for (int r = 1; r <= n_rounds; r++) {
        chmod(hold, 0600);
        unlink(hold);
        unlink(staged);
        int sfd = open(staged, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (sfd >= 0) {
            (void)write(sfd, "server\n", 7);
            close(sfd);
        }

        pthread_barrier_wait(&start_bar);

        int fd = open(target, O_RDONLY | O_CLOEXEC);
        struct stat orig_st;
        memset(&orig_st, 0, sizeof(orig_st));
        if (fd >= 0) {
            fstat(fd, &orig_st);
        }

        if (r % 5 == 0) atomic_store_explicit(&fire_now, r, memory_order_release);

        if (fd < 0 || fcntl(fd, F_SETLEASE, F_RDLCK) != 0) {
            if (fd >= 0 && errno == EAGAIN) eagain++;
            if (r % 5 != 0) atomic_store_explicit(&fire_now, r, memory_order_release);
            unlink(staged);
            if (fd >= 0) close(fd);
            pthread_barrier_wait(&end_bar);
        } else {
            if (r % 5 == 1) atomic_store_explicit(&fire_now, r, memory_order_release);
            if (fcntl(fd, F_GETLEASE) != F_RDLCK) {
                broken_pre++;
                if (r % 5 > 1) atomic_store_explicit(&fire_now, r, memory_order_release);
                unlink(staged);
                fcntl(fd, F_SETLEASE, F_UNLCK);
                close(fd);
                pthread_barrier_wait(&end_bar);
            } else {
                if (r % 5 == 2) atomic_store_explicit(&fire_now, r, memory_order_release);
                renameat2(AT_FDCWD, target, AT_FDCWD, hold, RENAME_NOREPLACE);
                if (r % 5 == 3) atomic_store_explicit(&fire_now, r, memory_order_release);
                if (renameat2(AT_FDCWD, staged, AT_FDCWD, target, RENAME_NOREPLACE) != 0) {
                    compete_gap++;
                    if (r % 5 > 3) atomic_store_explicit(&fire_now, r, memory_order_release);
                    if (seal_before_unlock) fchmod(fd, 0400);
                    unlink(staged);
                    if (!retain_hold) unlink(hold);
                    fcntl(fd, F_SETLEASE, F_UNLCK);
                    close(fd);
                    pthread_barrier_wait(&end_bar);
                } else {
                    if (r % 5 == 4) atomic_store_explicit(&fire_now, r, memory_order_release);
                    if (seal_before_unlock) fchmod(fd, 0400);
                    if (fcntl(fd, F_GETLEASE) != F_RDLCK) {
                        broken_post++;
                        if (seal_before_unlock) fchmod(fd, orig_st.st_mode & 07777);
                        renameat2(AT_FDCWD, target, AT_FDCWD, staged, RENAME_NOREPLACE);
                        renameat2(AT_FDCWD, hold, AT_FDCWD, target, RENAME_NOREPLACE);
                        unlink(staged);
                        fcntl(fd, F_SETLEASE, F_UNLCK);
                        close(fd);
                        pthread_barrier_wait(&end_bar);
                    } else {
                        fcntl(fd, F_SETLEASE, F_UNLCK);
                        if (!retain_hold) unlink(hold);
                        close(fd);
                        published++;
                        pthread_barrier_wait(&end_bar);
                    }
                }
            }
        }

        char live_buf[64] = {0};
        int lfd = open(target, O_RDONLY);
        if (lfd >= 0) {
            (void)read(lfd, live_buf, sizeof(live_buf) - 1);
            close(lfd);
        }
        char expected_owner[32];
        snprintf(expected_owner, sizeof(expected_owner), "owner-%d\n", r);

        if (wres.err == ENOENT) {
            enoent++;
        } else if (wres.err == EACCES) {
            eacces++;
        } else if (wres.fd >= 0) {
            if (strcmp(live_buf, expected_owner) == 0) {
                owner_ok++;
            } else if (wres.ino == orig_st.st_ino) {
                if (retain_hold) lost_retained++;
                else lost_unlinked++;
            } else {
                lost_other++;
            }
        }
    }

    pthread_join(th, NULL);
    pthread_barrier_destroy(&start_bar);
    pthread_barrier_destroy(&end_bar);

    chmod(hold, 0600);
    unlink(hold);
    unlink(staged);
    unlink(target);

    printf("%s    {\"case\": \"%s\", \"retain\": %s, \"seal\": %s, \"rounds\": %d, "
           "\"eagain\": %ld, \"broken_pre\": %ld, \"broken_post\": %ld, \"compete_gap\": %ld, \"published\": %ld, "
           "\"owner_visible\": %ld, \"enoent\": %ld, \"eacces\": %ld, "
           "\"lost_unlinked_orig\": %ld, \"lost_retained_orig\": %ld, \"lost_other\": %ld}",
           first ? "" : ",\n",
           label, retain_hold ? "true" : "false", seal_before_unlock ? "true" : "false",
           n_rounds, eagain, broken_pre, broken_post, compete_gap, published,
           owner_ok, enoent, eacces, lost_unlinked, lost_retained, lost_other);
}

static void measure_latency(int samples) {
    char target[600], hold[600], staged[600];
    snprintf(target, sizeof(target), "%s/lat_target.txt", dir_path);
    snprintf(hold, sizeof(hold), "%s/lat_hold.txt", dir_path);
    snprintf(staged, sizeof(staged), "%s/lat_staged.txt", dir_path);

    int init = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (init >= 0) { (void)write(init, "init\n", 5); close(init); }

    uint64_t *inplace_ns = malloc((size_t)samples * sizeof(uint64_t));
    uint64_t *leased_ns = malloc((size_t)samples * sizeof(uint64_t));

    for (int i = 0; i < samples; i++) {
        uint64_t t0 = now_ns();
        int fd = open(target, O_WRONLY | O_TRUNC | O_CLOEXEC);
        (void)write(fd, "server\n", 7);
        close(fd);
        inplace_ns[i] = now_ns() - t0;
    }

    for (int i = 0; i < samples; i++) {
        uint64_t t0 = now_ns();
        int fd = open(target, O_RDONLY | O_CLOEXEC);
        fcntl(fd, F_SETLEASE, F_RDLCK);
        int sfd = open(staged, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        (void)write(sfd, "server\n", 7);
        close(sfd);
        fcntl(fd, F_GETLEASE);
        renameat2(AT_FDCWD, target, AT_FDCWD, hold, RENAME_NOREPLACE);
        renameat2(AT_FDCWD, staged, AT_FDCWD, target, RENAME_NOREPLACE);
        fcntl(fd, F_GETLEASE);
        fcntl(fd, F_SETLEASE, F_UNLCK);
        unlink(hold);
        close(fd);
        leased_ns[i] = now_ns() - t0;
    }

    qsort(inplace_ns, (size_t)samples, sizeof(uint64_t), cmp_u64);
    qsort(leased_ns, (size_t)samples, sizeof(uint64_t), cmp_u64);

    int p50 = samples / 2;
    int p95 = (samples * 95) / 100;
    printf("  \"latency_us\": {\n"
           "    \"samples\": %d,\n"
           "    \"inplace_p50\": %.2f, \"inplace_p95\": %.2f, \"inplace_max\": %.2f,\n"
           "    \"leased_two_move_p50\": %.2f, \"leased_two_move_p95\": %.2f, \"leased_two_move_max\": %.2f\n"
           "  }\n",
           samples,
           inplace_ns[p50] / 1000.0, inplace_ns[p95] / 1000.0, inplace_ns[samples - 1] / 1000.0,
           leased_ns[p50] / 1000.0, leased_ns[p95] / 1000.0, leased_ns[samples - 1] / 1000.0);

    free(inplace_ns);
    free(leased_ns);
    unlink(target);
    unlink(hold);
    unlink(staged);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <dir> <rounds>\n", argv[0]);
        return 2;
    }
    snprintf(dir_path, sizeof(dir_path), "%s", argv[1]);
    n_rounds = atoi(argv[2]);
    signal(SIGIO, SIG_IGN);

    printf("{\n  \"cases\": [\n");
    run_case("O_RDWR", O_RDWR, 0, 0, 1);
    run_case("O_RDWR", O_RDWR, 0, 1, 0);
    run_case("O_RDWR", O_RDWR, 1, 0, 0);
    run_case("O_WRONLY|O_CREAT|O_TRUNC", O_WRONLY | O_CREAT | O_TRUNC, 0, 0, 0);
    run_case("O_WRONLY|O_CREAT|O_TRUNC", O_WRONLY | O_CREAT | O_TRUNC, 0, 1, 0);
    run_case("O_WRONLY|O_CREAT|O_TRUNC", O_WRONLY | O_CREAT | O_TRUNC, 1, 0, 0);
    printf("\n  ],\n");
    measure_latency(1000);
    printf("}\n");
    return 0;
}
