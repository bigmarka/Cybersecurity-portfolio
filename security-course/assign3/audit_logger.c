#define _GNU_SOURCE

#include <time.h>
#include <stdio.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <errno.h>
#include <openssl/evp.h> //install the required package

static int hash_file(const char *path, char hex[65],
	FILE *(*real_open)(const char *, const char *),
	int (*real_close)(FILE *));

static void log_event(const char *path, int operation,
                     int denied, const char *hash_text);

struct tracked_file {
    FILE *stream;
    char *absolute_path;
	struct tracked_file *next;
} typedef tracker;

static tracker *file_opener = NULL;

FILE *
fopen(const char *path, const char *mode)
{

	FILE *original_fopen_ret;
	FILE *(*original_fopen)(const char*, const char*);

	/* call the original fopen function */
	int incoming_errno = errno;
	original_fopen = dlsym(RTLD_NEXT, "fopen");


	struct stat info;
	int op_code = -1;


	int stat_result = stat(path, &info);
	int stat_error = (stat_result == -1) ? errno : 0;


	errno = incoming_errno;
	original_fopen_ret = (*original_fopen)(path, mode);
	int fopen_errno = errno;


	//op code 0: (stat_result == -1 && stat_error == ENOENT) && file != NULL
	//op code 1: start_result == 0 && file != NULL


	if (stat_result == 0) {
        	// Operation 1: opened an existing file.
		op_code = 1;
    } else if (stat_result == -1 && stat_error == ENOENT && original_fopen_ret != NULL) {
        // Operation 0 for this "w+" test: created the file.
		op_code = 0;
    }

	int denied = (original_fopen_ret == NULL && fopen_errno == EACCES);

	if (op_code != -1) {
		char *absolute_path = realpath(path, NULL);
		const char *display_path = absolute_path ? absolute_path : path;
		char hex[65];
		const char *hash_text = "NA";


		if (original_fopen_ret != NULL) {
			int (*original_fclose)(FILE *) = dlsym(RTLD_NEXT, "fclose");

			if (original_fclose != NULL &&
				hash_file(path, hex, original_fopen, original_fclose)) {
				hash_text = hex;
			}
		}
		/* Log open/create. */
		log_event(display_path, op_code, denied, hash_text);

		if (original_fopen_ret != NULL && absolute_path != NULL) {
    	tracker *entry = malloc(sizeof *entry);

    	if (entry != NULL) {
        	entry->stream = original_fopen_ret;
			entry->absolute_path = absolute_path;
			entry->next = file_opener;
			file_opener = entry;

        absolute_path = NULL; // entry now owns the pathname
    	} else {
			fprintf(stderr, "Couldn't allocate tracking entry\n");
				}
			}
			free(absolute_path);
		}

	errno = fopen_errno;
	return original_fopen_ret;
}


size_t
fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream)
{

	size_t original_fwrite_ret;
	size_t (*original_fwrite)(const void*, size_t, size_t, FILE*);
	int incoming_errno = errno;

	tracker *current = file_opener;

	while (current != NULL) {
		if (current->stream == stream){break;}//foundya.
		current = current->next;
	}
	/* call the original fwrite function */
	original_fwrite = dlsym(RTLD_NEXT, "fwrite");
	errno = incoming_errno;
	original_fwrite_ret = (*original_fwrite)(ptr, size, nmemb, stream);
	int write_errno = errno;

	int denied = (size != 0 && original_fwrite_ret < nmemb &&
		(write_errno == EACCES || write_errno == EPERM));
	int wrote = (size != 0 && original_fwrite_ret > 0);

	/* Keep denied attempts and writes that returned a positive count. */
	if (current != NULL && (wrote || denied)) {
		char hex[65];
		const char *hash_text = "NA";
		FILE *(*original_fopen)(const char *, const char *);
		int (*original_fclose)(FILE *);
		original_fopen = dlsym(RTLD_NEXT, "fopen");
		original_fclose = dlsym(RTLD_NEXT, "fclose");

		if (wrote && fflush(stream) == 0 &&
			original_fopen != NULL && original_fclose != NULL &&
			hash_file(current->absolute_path, hex,
				original_fopen, original_fclose)) {
			hash_text = hex;
		}

		/* Log write. */
		log_event(current->absolute_path, 2, denied, hash_text);
	}

	errno = write_errno;
	return original_fwrite_ret;
}


int
fclose(FILE *stream)
{

	int original_fclose_ret;
	int (*original_fclose)(FILE*);

	tracker *current = file_opener;
	tracker *previous = NULL;

	while (current != NULL) {
		if (current->stream == stream){break;}//foundya.
		previous = current;
		current = current->next;
	}

	/* call the original fclose function */
	original_fclose = dlsym(RTLD_NEXT, "fclose");
	original_fclose_ret = (*original_fclose)(stream);

	int close_errno = errno;
	if (current != NULL){


			int denied = (original_fclose_ret == EOF &&( close_errno == EACCES || close_errno == EPERM));
			char hex[65];
			const char *hash_text = "NA";
			FILE *(*original_fopen)(const char * , const char *);
			original_fopen = dlsym(RTLD_NEXT, "fopen");

		if (original_fopen != NULL &&
			hash_file(current->absolute_path, hex,
					original_fopen, original_fclose)) {
			hash_text = hex;
		}

		/* Log close. */
		log_event(current->absolute_path, 3, denied, hash_text);

		if (previous == NULL) {
			file_opener = current->next;     // Remove the first entry.
		} else {
			previous->next = current->next;  // Skip over this entry.
		}
		free(current->absolute_path);
		free(current);
	}

	errno  =close_errno;
	return original_fclose_ret;
}


static void log_event(const char *path, int operation,
                    int denied, const char *hash_text)
{
    int saved_errno = errno;
    FILE *log = NULL;
    char *record = NULL;
    FILE *(*real_open)(const char *, const char *) = dlsym(RTLD_NEXT, "fopen");
    size_t (*real_write)(const void *, size_t, size_t, FILE *) =
        dlsym(RTLD_NEXT, "fwrite");
    int (*real_close)(FILE *) = dlsym(RTLD_NEXT, "fclose");

    if (real_open == NULL || real_write == NULL || real_close == NULL) {
        goto cleanup;
    }

    time_t now = time(NULL);
    struct tm utc;
    char utc_date[11] = "NA";
    char utc_time[9] = "NA";
    if (now != (time_t)-1 && gmtime_r(&now, &utc) != NULL) {
        strftime(utc_date, sizeof utc_date, "%Y-%m-%d", &utc);
        strftime(utc_time, sizeof utc_time, "%H:%M:%S", &utc);
    }

    /* Tab-separated fields allow spaces in the pathname. */
    int length = snprintf(NULL, 0, "%u\t%d\t%s\t%s\t%s\t%d\t%d\t%s\n",
                        getuid(), getpid(), path, utc_date, utc_time,
                        operation, denied, hash_text);
    if (length < 0) {
        goto cleanup;
    }
    record = malloc((size_t)length + 1);
    if (record == NULL) {
        goto cleanup;
    }
    snprintf(record, (size_t)length + 1, "%u\t%d\t%s\t%s\t%s\t%d\t%d\t%s\n",
            getuid(), getpid(), path, utc_date, utc_time,
            operation, denied, hash_text);

    log = real_open("/tmp/access_audit.log", "a");
    if (log == NULL) {
        goto cleanup;
    }

    int fd = fileno(log);
    if (flock(fd, LOCK_EX) == -1) {
        goto cleanup;
    }
    /* Counter the creation umask so other users can append to the shared log. */
    struct stat info;
    if (fstat(fd, &info) == 0 && info.st_uid == geteuid()) {
        (void)fchmod(fd, 0666);
    }
    (void)real_write(record, 1, (size_t)length, log);

cleanup:
    if (log != NULL) {
        /* Closing flushes the row before releasing the file lock. */
        real_close(log);
    }
    free(record);
    errno = saved_errno;
}


static int hash_file(const char *path, char hex[65],
                     FILE *(*real_open)(const char *, const char *),
                     int (*real_close)(FILE *))
{
    FILE *file = real_open(path, "rb");
    if (file == NULL) {
        return 0;
    }

    unsigned char input[4096];
    size_t bytes_read = fread(input, 1, sizeof input, file);
    int read_failed = ferror(file);
    real_close(file);

    if (read_failed || bytes_read == sizeof input) {
        return 0;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length;

    if (EVP_Digest(input, bytes_read, digest, &digest_length,
                    EVP_sha256(), NULL) != 1) {
        return 0;
    }

    for (unsigned int i = 0; i < digest_length; i++) {
        snprintf(hex + 2 * i, 3, "%02x", (unsigned int)digest[i]);
    }

    return 1;
}
