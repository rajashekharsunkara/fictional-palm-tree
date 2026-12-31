/* Compare two-move RENAME_NOREPLACE vs single-syscall RENAME_EXCHANGE
 * under tight concurrent non-O_CREAT O_RDWR open() contention.
 * Compiled into a disposable /var/tmp directory; never shipped.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif

static pthread_barrier_t start_bar, end_bar;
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

static int do_renameat2(const char *src, const char *dst, unsigned int flags) {
    return (int)syscall(SYS_renameat2, AT_FDCWD, src, AT_FDCWD, dst, flags);
}

static void *writer_thread(void *arg) {
    (void)arg;
    char target[600];
    snprintf(target, sizeof(target), "%s/target.txt", dir_path);
    for (int r = 1; r <= n_rounds; r++) {
        pthread_barrier_wait(&start_bar);
        while (atomic_load_explicit(&fire_now, memory_order_acquire) != r) {
        }
        int spins = (r * 7) % 120;
        for (int k = 0; k < spins; k++) {
            asm volatile("" ::: "memory");
        }
        errno = 0;
        int fd = open(target, O_RDWR, 0600);
        wres.fd = fd;
        wres.err = (fd < 0) ? errno : 0;
        wres.ino = 0;
        wres.nlink = 0;
        if (fd >= 0) {
            char buf[32];
            int len = snprintf(buf, sizeof(buf), "owner-%d\n", r);
            if (pwrite(fd, buf, (size_t)len, 0) < 0) {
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

static void run_mode(const char *label, int use_exchange, int retain_hold, int first) {
    atomic_store(&fire_now, 0);
    pthread_barrier_init(&start_bar, NULL, 2);
    pthread_barrier_init(&end_bar, NULL, 2);

    char target[600], hold[600], stage[600];
    snprintf(target, sizeof(target), "%s/target.txt", dir_path);
    snprintf(hold, sizeof(hold), "%s/hold.txt", dir_path);
    snprintf(stage, sizeof(stage), "%s/stage.txt", dir_path);

    unlink(target);
    unlink(hold);
    unlink(stage);
    int init = open(target, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (init >= 0) {
        (void)write(init, "init\n", 5);
        close(init);
    }

    pthread_t th;
    pthread_create(&th, NULL, writer_thread, NULL);

    long enoent = 0, owner_visible = 0, displaced_retained = 0, lost_unlinked = 0, other_err = 0;
    uint64_t *lats = malloc((size_t)n_rounds * sizeof(uint64_t));

    for (int r = 1; r <= n_rounds; r++) {
        unlink(hold);
        unlink(stage);
        int sfd = open(stage, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (sfd >= 0) {
            (void)write(sfd, "server\n", 7);
            close(sfd);
        }
        struct stat orig_st;
        memset(&orig_st, 0, sizeof(orig_st));
        stat(target, &orig_st);

        pthread_barrier_wait(&start_bar);
        uint64_t t0 = now_ns();
        if (use_exchange) {
            atomic_store_explicit(&fire_now, r, memory_order_release);
            do_renameat2(target, stage, RENAME_EXCHANGE);
            do_renameat2(stage, hold, RENAME_NOREPLACE);
            if (!retain_hold) unlink(hold);
        } else {
            atomic_store_explicit(&fire_now, r, memory_order_release);
            do_renameat2(target, hold, RENAME_NOREPLACE);
            do_renameat2(stage, target, RENAME_NOREPLACE);
            if (!retain_hold) unlink(hold);
        }
        lats[r - 1] = now_ns() - t0;
        pthread_barrier_wait(&end_bar);

        char live_buf[64] = {0};
        int lfd = open(target, O_RDONLY);
        if (lfd >= 0) {
            (void)read(lfd, live_buf, sizeof(live_buf) - 1);
            close(lfd);
        }
        char expected[32];
        snprintf(expected, sizeof(expected), "owner-%d\n", r);

        if (wres.err == ENOENT) {
            enoent++;
        } else if (wres.err != 0) {
            other_err++;
        } else if (strcmp(live_buf, expected) == 0) {
            owner_visible++;
        } else if (wres.ino == orig_st.st_ino) {
            if (retain_hold) displaced_retained++;
            else lost_unlinked++;
        } else {
            other_err++;
        }
    }

    pthread_join(th, NULL);
    pthread_barrier_destroy(&start_bar);
    pthread_barrier_destroy(&end_bar);
    unlink(hold);
    unlink(stage);
    unlink(target);

    qsort(lats, (size_t)n_rounds, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = lats[n_rounds / 2];
    uint64_t p95 = lats[(n_rounds * 95) / 100];
    free(lats);

    printf("%s    {\"case\": \"%s\", \"method\": \"%s\", \"retain\": %s, \"rounds\": %d, "
           "\"enoent\": %ld, \"owner_visible\": %ld, \"displaced_retained\": %ld, "
           "\"lost_unlinked\": %ld, \"other_err\": %ld, \"p50_ns\": %llu, \"p95_ns\": %llu}",
           first ? "" : ",\n",
           label,
           use_exchange ? "rename_exchange" : "two_move_noreplace",
           retain_hold ? "true" : "false",
           n_rounds, enoent, owner_visible, displaced_retained, lost_unlinked, other_err,
           (unsigned long long)p50, (unsigned long long)p95);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <dir> [rounds]\n", argv[0]);
        return 2;
    }
    snprintf(dir_path, sizeof(dir_path), "%s", argv[1]);
    if (argc >= 3) {
        n_rounds = atoi(argv[2]);
        if (n_rounds < 100) n_rounds = 100;
    }
    printf("{\n  \"rounds\": %d,\n  \"cases\": [\n", n_rounds);
    run_mode("two_move_noreplace_unretained", 0, 0, 1);
    run_mode("two_move_noreplace_retained", 0, 1, 0);
    run_mode("rename_exchange_unretained", 1, 0, 0);
    run_mode("rename_exchange_retained", 1, 1, 0);
    printf("\n  ]\n}\n");
    return 0;
}
