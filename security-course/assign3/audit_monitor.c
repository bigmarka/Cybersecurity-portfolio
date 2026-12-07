#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

struct log_entry {

	int uid; /* user id (positive integer) */
	pid_t pid; /* process id (positive integer) */

	char *file; /* filename (string) */

	time_t date; /* file access date - utc*/
	time_t time; /* file access time - utc*/

	int operation; /* access type values [0-3] */
	int action_denied; /* is action denied values [0-1] */

	char *filehash; /* file hash - sha256 - evp */

	/* add here other fields if necessary */

};


static void
usage(int status)
{
	fprintf(status == EXIT_SUCCESS ? stdout : stderr,
	       "\n"
	       "usage:\n"
	       "\t./audit_monitor \n"
		   "Options:\n"
		   "\t-s, Prints malicious users\n"
		   "\t-i <filename>, Lists users who accessed the file and their write counts\n"
		   "\t-h, Help message\n\n"
	       );

	exit(status);
}

static int
split_log_row(char *line, char *fields[8])
{
	fields[0] = line;
	for (size_t i = 0; i < 7; i++) {
		char *tab = strchr(fields[i], '\t');
		if (tab == NULL)
			return 0;
		/* End this field and point to the next one. */
		*tab = '\0';
		fields[i + 1] = tab + 1;
	}
	fields[7][strcspn(fields[7], "\r\n")] = '\0';
	return strchr(fields[7], '\t') == NULL;
}


void
list_unauthorized_accesses(FILE *log)
{
	struct denied_pair {
		char *uid;
		char *path;
		struct denied_pair *next;
	};
	struct denied_pair *seen = NULL;
	char *line = NULL;
	size_t capacity = 0;
	while (getline(&line, &capacity, log) != -1) {
		char *fields[8];
		if (!split_log_row(line, fields)) {
			fprintf(stderr, "Malformed audit row: expected eight fields\n");
			continue;
		}

		/* The denied flag is the seventh field. */
		if (strcmp(fields[6], "1") != 0)
			continue;

		struct denied_pair *pair = seen;
		while (pair != NULL) {
			if (strcmp(pair->uid, fields[0]) == 0 &&
			    strcmp(pair->path, fields[2]) == 0)
				break;
			pair = pair->next;
		}
		if (pair != NULL)
			continue;

		pair = malloc(sizeof *pair);
		if (pair == NULL) {
			perror("Saving denied pair");
			break;
		}
		/* Copy both fields before getline reuses the buffer. */
		pair->uid = strdup(fields[0]);
		pair->path = strdup(fields[2]);
		if (pair->uid == NULL || pair->path == NULL) {
			fprintf(stderr, "Could not copy denied pair\n");
			free(pair->uid);
			free(pair->path);
			free(pair);
			break;
		}
		pair->next = seen;
		seen = pair;
	}

	if (ferror(log))
		perror("Reading audit log");
	else if (feof(log)) {
		for (struct denied_pair *pair = seen; pair != NULL; pair = pair->next) {
			/* Report each UID at its first entry in the list. */
			struct denied_pair *other = seen;
			while (strcmp(other->uid, pair->uid) != 0)
				other = other->next;
			if (other != pair)
				continue;

			/* The list already has one entry per UID and path. */
			size_t count = 0;
			for (; other != NULL; other = other->next) {
				if (strcmp(other->uid, pair->uid) == 0)
					count++;
			}
			if (count > 5)
				printf("UID: %s, distinct denied files: %zu\n", pair->uid, count);
		}
	}
	free(line);
	while (seen != NULL) {
		struct denied_pair *next = seen->next;
		free(seen->uid);
		free(seen->path);
		free(seen);
		seen = next;
	}
}


static char *
resolve_log_path(const char *filename)
{
	char *path = realpath(filename, NULL);
	if (path != NULL)
		return path;

	/* Resolve the parent if the file was removed. */
	const char *slash = strrchr(filename, '/');
	const char *name = slash == NULL ? filename : slash + 1;
	char *parent = slash == NULL ? strdup(".") :
	               strndup(filename, slash == filename ? 1 : (size_t)(slash - filename));
	if (parent == NULL)
		return NULL;
	char *directory = realpath(parent, NULL);
	free(parent);
	if (directory == NULL)
		return filename[0] == '/' ? strdup(filename) : NULL;

	size_t size = strlen(directory) + strlen(name) + 2;
	path = malloc(size);
	if (path != NULL)
		snprintf(path, size, "%s%s%s", directory,
		         strcmp(directory, "/") == 0 ? "" : "/", name);
	free(directory);
	return path;
}

static int
list_file_modifications(FILE *log, const char *file_to_scan)
{
	struct file_user {
		char *uid;
		size_t writes;
		struct file_user *next;
	};
	struct write_hash {
		char value[65];
		struct write_hash *next;
	};
	char *path = resolve_log_path(file_to_scan);
	if (path == NULL) {
		perror("Resolving filename");
		return EXIT_FAILURE;
	}

	struct file_user *users = NULL;
	struct write_hash *hashes = NULL;
	size_t unique = 0, unknown = 0, capacity = 0;
	char *line = NULL;
	int result = EXIT_FAILURE;

	while (getline(&line, &capacity, log) != -1) {
		char *fields[8];
		if (!split_log_row(line, fields)) {
			fprintf(stderr, "Malformed audit row: expected eight fields\n");
			continue;
		}
		if (strcmp(fields[2], path) != 0 || strcmp(fields[6], "0") != 0)
			continue;

		/* Include users who accessed the file without writing. */
		struct file_user *user = users;
		while (user != NULL && strcmp(user->uid, fields[0]) != 0)
			user = user->next;
		if (user == NULL) {
			user = malloc(sizeof *user);
			if (user == NULL)
				goto out_of_memory;
			user->uid = strdup(fields[0]);
			if (user->uid == NULL) {
				free(user);
				goto out_of_memory;
			}
			user->writes = 0;
			user->next = users;
			users = user;
		}

		/* Operation 2 is a write. */
		if (strcmp(fields[5], "2") != 0)
			continue;
		user->writes++;
		if (strlen(fields[7]) != 64 || strspn(fields[7], "0123456789abcdefABCDEF") != 64) {
			unknown++;
			continue;
		}

		/* Count each known write hash once across all users. */
		struct write_hash *hash = hashes;
		while (hash != NULL && strcasecmp(hash->value, fields[7]) != 0)
			hash = hash->next;
		if (hash != NULL)
			continue;
		hash = malloc(sizeof *hash);
		if (hash == NULL)
			goto out_of_memory;
		memcpy(hash->value, fields[7], sizeof hash->value);
		hash->next = hashes;
		hashes = hash;
		unique++;
	}
	if (ferror(log) || !feof(log)) {
		perror("Reading audit log");
		goto cleanup;
	}

	printf("File: %s\n", path);
	if (users == NULL)
		puts("No recorded non-denied access.");
	for (struct file_user *user = users; user != NULL; user = user->next)
		printf("UID: %s, modifications: %zu\n", user->uid, user->writes);
	printf("Unique modifications (distinct known write hashes): %zu\n", unique);
	if (unknown > 0)
		printf("Writes with unavailable hashes: %zu\n", unknown);
	result = EXIT_SUCCESS;
	goto cleanup;

out_of_memory:
	fputs("Could not store file activity: out of memory\n", stderr);
cleanup:
	while (users != NULL) {
		struct file_user *next = users->next;
		free(users->uid);
		free(users);
		users = next;
	}
	while (hashes != NULL) {
		struct write_hash *next = hashes->next;
		free(hashes);
		hashes = next;
	}
	free(line);
	free(path);
	return result;
}


int
main(int argc, char *argv[])
{


	int ch = getopt(argc, argv, "hi:s");
	const char *filename = optarg;
	if ((ch != 's' && ch != 'i' && ch != 'h') ||
	    (ch == 'i' && (filename[0] == '\0' || filename[0] == '-')) ||
	    getopt(argc, argv, "hi:s") != -1 || optind != argc)
		usage(EXIT_FAILURE);
	if (ch == 'h')
		usage(EXIT_SUCCESS);

	FILE *log = fopen("/tmp/access_audit.log", "r");
	if (log == NULL) {
		printf("Error opening log file \"%s\"\n", "/tmp/access_audit.log");
		return 1;
	}

	int result = EXIT_SUCCESS;
	if (ch == 'i')
		result = list_file_modifications(log, filename);
	else
		list_unauthorized_accesses(log);
	fclose(log);
	return result;
}
