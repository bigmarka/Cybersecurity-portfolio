#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int
create_file(const char *path, const char *contents)
{
	FILE *file = fopen(path, "w");
	if (file == NULL) {
		perror(path);
		return -1;
	}

	int result = 0;
	if (contents != NULL) {
		size_t length = strlen(contents);
		if (fwrite(contents, 1, length, file) != length) {
			perror(path);
			result = -1;
		}
	}
	if (fclose(file) == EOF) {
		perror(path);
		result = -1;
	}
	return result;
}

static int
test_denied_open(const char *path)
{
	if (create_file(path, NULL) != 0)
		return -1;

	struct stat info;
	if (stat(path, &info) == -1) {
		perror(path);
		return -1;
	}
	mode_t original_mode = info.st_mode & 0777;

	/* Remove write permission before trying a new open. */
	if (chmod(path, original_mode & ~(S_IWUSR | S_IWGRP | S_IWOTH)) == -1) {
		perror(path);
		return -1;
	}
	FILE *file = fopen(path, "w+");
	int open_error = errno;
	int opened = (file != NULL);
	if (opened)
		fclose(file);

	if (chmod(path, original_mode) == -1) {
		perror(path);
		return -1;
	}
	if (opened || open_error != EACCES) {
		fprintf(stderr, "%s: expected EACCES, got %s\n", path,
		        opened ? "a successful open" : strerror(open_error));
		return -1;
	}
	printf("Permission denied as expected: %s\n", path);
	return 0;
}

int
main(void)
{
	if (geteuid() == 0) {
		fputs("Run test_audit as a regular user to test permission denials.\n", stderr);
		return EXIT_FAILURE;
	}

	/* Use fresh paths so earlier runs do not affect the file reports. */
	char directory[] = "/tmp/audit-test-XXXXXX";
	if (mkdtemp(directory) == NULL || chdir(directory) == -1) {
		perror("Setting up test directory");
		return EXIT_FAILURE;
	}
	printf("Test directory: %s\n", directory);

	/* Create a read sample with zero fwrite events. */
	if (create_file("hash_sample.txt", NULL) != 0)
		return EXIT_FAILURE;
	FILE *sample = fopen("hash_sample.txt", "r");
	if (sample == NULL) {
		perror("hash_sample.txt");
		return EXIT_FAILURE;
	}
	if (fclose(sample) == EOF) {
		perror("hash_sample.txt");
		return EXIT_FAILURE;
	}

	/* Three writes produce two distinct hashes. */
	if (create_file("file_6", "first contents\n") != 0 ||
	    create_file("file_6", "first contents\n") != 0 ||
	    create_file("file_6", "different contents\n") != 0)
		return EXIT_FAILURE;

	for (int i = 1; i <= 6; i++) {
		char path[32];
		snprintf(path, sizeof path, "denied_%d.txt", i);
		if (test_denied_open(path) != 0)
			return EXIT_FAILURE;
	}

	printf("\nFrom the project directory, check the results with:\n"
	       "./audit_monitor -i %s/file_6\n"
	       "./audit_monitor -i %s/hash_sample.txt\n"
	       "./audit_monitor -s\n", directory, directory);
	return EXIT_SUCCESS;
}
