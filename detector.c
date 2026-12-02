#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_READ ((size_t)1024 * 1024) /* only look at the first 1 MiB */

/* Step 1: H = -sum(p * log2(p)) over every byte value that appears. */
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

/* Shared helper: safely read up to 1 MiB of a regular file (no symlinks)
 * and compute its entropy. Returns 0 on success, -1 on error.
 * *got = bytes read, *mtime = modification time (either may be NULL). */
static int read_entropy(const char *path, double *h, size_t *got_out,
                        time_t *mtime)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: a symlink makes open() fail.
     * O_NONBLOCK: opening a FIFO can't hang us (it's rejected below anyway). */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t got = 0;
    while (got < MAX_READ) {
        ssize_t n = read(fd, buf + got, MAX_READ - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break; /* EOF */
        got += (size_t)n;
    }
    close(fd);

    double e = shannon_entropy(buf, got);
    free(buf);

    if (h)
        *h = e;
    if (got_out)
        *got_out = got;
    if (mtime)
        *mtime = st.st_mtime;
    return 0;
}

/* Step 2: regular files only, first 1 MiB, compare entropy with threshold. */
int looks_encrypted(const char *path, double threshold)
{
    double h;
    size_t got;
    if (read_entropy(path, &h, &got, NULL) != 0)
        return -1;
    if (got == 0) /* empty file */
        return 0;
    return h >= threshold ? 1 : 0;
}

/* Step 3: non-recursive scan. looks_encrypted() already returns -1 for
 * symlinks, directories and unreadable entries, so only real files count. */
size_t scan_dir(const char *dir, double threshold, char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *e;
    while (count < max && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t need = strlen(dir) + 1 + strlen(e->d_name) + 1;
        char *path = malloc(need);
        if (path == NULL)
            break;
        snprintf(path, need, "%s/%s", dir, e->d_name);

        if (looks_encrypted(path, threshold) == 1)
            flagged[count++] = path; /* caller frees */
        else
            free(path);
    }
    closedir(d);
    return count;
}

/* ------------------------------------------------------------------ *
 * Bonus: flag a directory where many files jump from low to high
 * entropy within a short time window (typical ransomware behaviour).
 *
 * Usage:
 *   dir_baseline *b = baseline_take(dir);          // snapshot "before"
 *   ...time passes...
 *   if (dir_suspicious(b, dir, 5.0, 7.5, 60, 5))   // check "after"
 *       puts("ransomware-like activity!");
 *   baseline_free(b);
 * ------------------------------------------------------------------ */
typedef struct {
    char **names;    /* file names (not full paths) */
    double *entropy; /* entropy of each file at snapshot time */
    size_t count;
} dir_baseline;

void baseline_free(dir_baseline *b)
{
    if (b == NULL)
        return;
    for (size_t i = 0; i < b->count; i++)
        free(b->names[i]);
    free(b->names);
    free(b->entropy);
    free(b);
}

/* Snapshot the entropy of every regular file directly inside dir. */
dir_baseline *baseline_take(const char *dir)
{
    if (dir == NULL)
        return NULL;
    DIR *d = opendir(dir);
    if (d == NULL)
        return NULL;

    dir_baseline *b = calloc(1, sizeof *b);
    if (b == NULL) {
        closedir(d);
        return NULL;
    }

    size_t cap = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t need = strlen(dir) + 1 + strlen(e->d_name) + 1;
        char *path = malloc(need);
        if (path == NULL)
            goto fail;
        snprintf(path, need, "%s/%s", dir, e->d_name);

        double h;
        int rc = read_entropy(path, &h, NULL, NULL);
        free(path);
        if (rc != 0)
            continue; /* symlink, subdir, unreadable... */

        if (b->count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            char **nn = realloc(b->names, ncap * sizeof *nn);
            if (nn == NULL)
                goto fail;
            b->names = nn;
            double *ne = realloc(b->entropy, ncap * sizeof *ne);
            if (ne == NULL)
                goto fail;
            b->entropy = ne;
            cap = ncap;
        }
        char *name = strdup(e->d_name);
        if (name == NULL)
            goto fail;
        b->names[b->count] = name;
        b->entropy[b->count] = h;
        b->count++;
    }
    closedir(d);
    return b;

fail:
    closedir(d);
    baseline_free(b);
    return NULL;
}

static int cmp_time(const void *a, const void *b)
{
    time_t x = *(const time_t *)a, y = *(const time_t *)b;
    return (x > y) - (x < y);
}

/* Returns 1 if at least min_files files that had entropy < low in the
 * baseline now have entropy >= high AND were modified within a span of
 * window_sec seconds of each other. Otherwise 0. */
int dir_suspicious(const dir_baseline *b, const char *dir, double low,
                   double high, long window_sec, size_t min_files)
{
    if (b == NULL || dir == NULL || min_files == 0 || b->count == 0)
        return 0;
    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    /* each baseline name matches at most once, so b->count is enough */
    time_t *times = malloc(b->count * sizeof *times);
    if (times == NULL) {
        closedir(d);
        return 0;
    }

    size_t n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        size_t idx = b->count;
        for (size_t i = 0; i < b->count; i++) {
            if (strcmp(b->names[i], e->d_name) == 0) {
                idx = i;
                break;
            }
        }
        if (idx == b->count || b->entropy[idx] >= low)
            continue; /* new file, or it wasn't low-entropy before */

        size_t need = strlen(dir) + 1 + strlen(e->d_name) + 1;
        char *path = malloc(need);
        if (path == NULL)
            continue;
        snprintf(path, need, "%s/%s", dir, e->d_name);

        double h;
        size_t got;
        time_t mt;
        int rc = read_entropy(path, &h, &got, &mt);
        free(path);
        if (rc != 0 || got == 0 || h < high)
            continue;

        if (n < b->count)
            times[n++] = mt;
    }
    closedir(d);

    /* sliding window over the sorted modification times */
    qsort(times, n, sizeof *times, cmp_time);
    int found = 0;
    size_t lo = 0;
    for (size_t hi = 0; hi < n && !found; hi++) {
        while ((long)(times[hi] - times[lo]) > window_sec)
            lo++;
        if (hi - lo + 1 >= min_files)
            found = 1;
    }
    free(times);
    return found;
}
