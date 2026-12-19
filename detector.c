#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>


/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

double shannon_entropy(const uint8_t *buf, size_t len)
{
   if (buf == NULL || len == 0) {
    return 0.0;
}

size_t freq[256] = {0};

for (size_t i = 0; i < len; i++) {
    freq[buf[i]]++;
}

double entropy = 0.0;

for (size_t i = 0; i < 256; i++) {
    if (freq[i] > 0) {
        double p = (double)freq[i] / (double)len;
        entropy -= p * log2(p);
    }
}

return entropy;

}

int looks_encrypted(const char *path, double threshold)
{
    struct stat st;

    if (path == NULL) {
        return -1;
    }

    if (lstat(path, &st) == -1) {
        return -1;
    }

    if (!S_ISREG(st.st_mode)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd == -1) {
        return -1;
    }

    size_t max_size = 1024 * 1024;
    uint8_t buffer[1024 * 1024];

    ssize_t bytes_read = read(fd, buffer, max_size);

    if (bytes_read == -1) {
        close(fd);
        return -1;
    }

    close(fd);

    double entropy = shannon_entropy(buffer, (size_t)bytes_read);

    if (entropy >= threshold && bytes_read > 0) {
        return 1;
    }

    return 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *folder = opendir(dir);

    if (folder == NULL) {
        return 0;
    }

    size_t count = 0;
    struct dirent *entry;

    while ((entry = readdir(folder)) != NULL && count < max) {

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        size_t path_len = strlen(dir) + strlen(entry->d_name) + 2;

        char *full_path = malloc(path_len);

        if (full_path == NULL) {
            continue;
        }

        snprintf(full_path, path_len, "%s/%s",
                 dir, entry->d_name);

        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count] = full_path;
            count++;
        } else {
            free(full_path);
        }
    }

    closedir(folder);

    return count;
}