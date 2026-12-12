/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <linux/landlock.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ABI 3 provides both REFER and TRUNCATE. The launcher manages filesystem writes. */
static const __u64 write_access =
    LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR |
    LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
    LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |
    LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM |
    LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE;

static int restrict_writes(int directory)
{
    const struct landlock_ruleset_attr rules = {.handled_access_fs = write_access};
    const struct landlock_path_beneath_attr allowed = {
        .allowed_access = write_access,
        .parent_fd = directory,
    };
    int result = -1;
    int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);

    if (fd < 0) {
        perror("landlock_create_ruleset");
        return -1;
    }
    if (syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &allowed, 0) == -1)
        perror("landlock_add_rule");
    else if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1)
        perror("PR_SET_NO_NEW_PRIVS");
    else if (syscall(SYS_landlock_restrict_self, fd, 0) == -1)
        perror("landlock_restrict_self");
    else
        result = 0;
    close(fd);
    return result;
}

static void usage(FILE *out)
{
    fputs("Usage: landlock-run --write-dir DIR -- COMMAND [ARGS...]\n"
          "       landlock-run --dry-run --write-dir DIR\n"
          "       landlock-run --abi\n", out);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"write-dir", required_argument, NULL, 'w'},
        {"dry-run", no_argument, NULL, 'd'},
        {"abi", no_argument, NULL, 'a'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    const char *path = NULL;
    bool dry_run = false;
    bool check_abi = false;
    int option;

    while ((option = getopt_long(argc, argv, "+w:dah", options, NULL)) != -1) {
        switch (option) {
        case 'w':
            path = optarg;
            break;
        case 'd':
            dry_run = true;
            break;
        case 'a':
            check_abi = true;
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            goto invalid;
        }
    }
    if (check_abi ? (path || dry_run || optind != argc) :
        (!path || (dry_run ? optind != argc : optind == argc)))
        goto invalid;

    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        int error = errno;
        fprintf(stderr, "Landlock ABI query: %s\n", strerror(error));
        return (error == ENOSYS || error == EOPNOTSUPP) ? 77 : 1;
    }
    if (check_abi) {
        printf("%d\n", abi);
        return 0;
    }
    if (abi < 3) {
        fprintf(stderr, "Landlock ABI %d is available, but ABI 3 is required\n", abi);
        return 77;
    }

    int directory = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (directory == -1) {
        perror(path);
        return 1;
    }
    if (dry_run) {
        printf("Landlock ABI %d would allow filesystem writes under %s\n", abi, path);
        close(directory);
        return 0;
    }
    int result = restrict_writes(directory);
    close(directory);
    if (result != 0)
        return 1;
    execvp(argv[optind], &argv[optind]);
    int error = errno;
    perror(argv[optind]);
    return error == ENOENT ? 127 : 126;

invalid:
    usage(stderr);
    return 2;
}
