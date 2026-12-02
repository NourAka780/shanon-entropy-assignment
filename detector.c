#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

/* Step 2: open without following symlinks, accept regular files only,
 * read at most 1 MiB, then compare the entropy with the threshold. */
int looks_encrypted(const char *path, double threshold)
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

    if (got == 0) { /* empty file */
        free(buf);
        return 0;
    }

    double h = shannon_entropy(buf, got);
    free(buf);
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
