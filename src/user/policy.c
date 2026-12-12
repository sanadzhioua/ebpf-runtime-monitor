/* SPDX-License-Identifier: GPL-2.0-only */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <yaml.h>
#include "policy.h"

#define MAX_POLICY_BYTES (16 * 1024)

const char *const syscall_names[KIND_COUNT] = {
    [KIND_EXECVE] = "execve",
    [KIND_OPENAT] = "openat",
    [KIND_MPROTECT] = "mprotect",
    [KIND_PTRACE] = "ptrace",
};

static bool scalar_is(const yaml_node_t *node, const char *text)
{
    size_t size = strlen(text);

    return node && node->type == YAML_SCALAR_NODE &&
           node->data.scalar.length == size &&
           memcmp(node->data.scalar.value, text, size) == 0;
}

static int read_rule(yaml_document_t *doc, yaml_node_t *node,
                     enum syscall_kind kind, struct syscall_rule *rule)
{
    const yaml_node_t *match = NULL;
    const yaml_node_t *path = NULL;

    if (!node || node->type != YAML_MAPPING_NODE)
        return -1;

    for (yaml_node_pair_t *pair = node->data.mapping.pairs.start;
         pair < node->data.mapping.pairs.top; pair++) {
        const yaml_node_t *key = yaml_document_get_node(doc, pair->key);
        const yaml_node_t *value = yaml_document_get_node(doc, pair->value);

        if (scalar_is(key, "match") && !match)
            match = value;
        else if (scalar_is(key, "path") && !path)
            path = value;
        else
            return -1;
    }

    if (scalar_is(match, "disabled") && !path) {
        rule->match = MATCH_DISABLED;
        return 0;
    }
    if (kind == KIND_EXECVE || kind == KIND_OPENAT) {
        if (!scalar_is(match, "exact") || !path || path->type != YAML_SCALAR_NODE)
            return -1;
        size_t length = path->data.scalar.length;
        const unsigned char *value = path->data.scalar.value;

        if (length < 1 || length >= PATH_BYTES - 1 || value[0] != '/' ||
            memchr(value, '\0', length))
            return -1;
        rule->match = MATCH_EXACT_PATH;
        rule->path_length = length;
        memcpy(rule->path, value, length);
        return 0;
    }
    if (scalar_is(match, "any") && !path) {
        rule->match = MATCH_ANY;
        return 0;
    }
    if (kind == KIND_MPROTECT && scalar_is(match, "write_exec") && !path) {
        rule->match = MATCH_WRITE_EXEC;
        return 0;
    }
    return -1;
}

static int read_rules(yaml_document_t *doc, struct runtime_policy *policy)
{
    yaml_node_t *root = yaml_document_get_root_node(doc);
    bool seen[KIND_COUNT] = {};

    if (!root || root->type != YAML_MAPPING_NODE) {
        fprintf(stderr, "policy must be a YAML mapping of syscall names\n");
        return -1;
    }
    for (yaml_node_pair_t *pair = root->data.mapping.pairs.start;
         pair < root->data.mapping.pairs.top; pair++) {
        const yaml_node_t *key = yaml_document_get_node(doc, pair->key);
        int kind;

        for (kind = 0; kind < KIND_COUNT; kind++) {
            if (scalar_is(key, syscall_names[kind]))
                break;
        }
        if (kind == KIND_COUNT) {
            fprintf(stderr, "unknown syscall at line %zu\n", key->start_mark.line + 1);
            return -1;
        }
        if (seen[kind] || read_rule(doc, yaml_document_get_node(doc, pair->value),
                                    kind, &policy->rules[kind]) != 0) {
            fprintf(stderr, "invalid or duplicate %s rule at line %zu\n",
                    syscall_names[kind], key->start_mark.line + 1);
            return -1;
        }
        seen[kind] = true;
    }
    return 0;
}

int read_policy(const char *path, struct runtime_policy *policy)
{
    unsigned char text[MAX_POLICY_BYTES + 1];
    struct runtime_policy candidate = {
        .uid = policy->uid,
        .all_users = policy->all_users,
        .generation = policy->generation,
    };
    yaml_parser_t parser;
    yaml_document_t document;
    struct stat info;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    int result = -1;

    if (fd < 0) {
        perror(path);
        return -1;
    }
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        fprintf(stderr, "%s: policy must be a regular file\n", path);
        close(fd);
        return -1;
    }
    FILE *file = fdopen(fd, "rb");
    if (!file) {
        perror(path);
        close(fd);
        return -1;
    }
    size_t size = fread(text, 1, sizeof(text), file);
    bool read_error = ferror(file);
    fclose(file);
    if (read_error || size > MAX_POLICY_BYTES) {
        fprintf(stderr, "%s: unreadable policy or file exceeds %d bytes\n",
                path, MAX_POLICY_BYTES);
        return -1;
    }
    if (!yaml_parser_initialize(&parser)) {
        fprintf(stderr, "cannot initialize YAML parser\n");
        return -1;
    }
    yaml_parser_set_input_string(&parser, text, size);
    if (!yaml_parser_load(&parser, &document))
        goto yaml_error;

    result = read_rules(&document, &candidate);
    yaml_document_delete(&document);
    if (result != 0)
        goto done;

    if (!yaml_parser_load(&parser, &document))
        goto yaml_error;
    if (yaml_document_get_root_node(&document)) {
        fprintf(stderr, "%s: exactly one YAML document is required\n", path);
        result = -1;
    }
    yaml_document_delete(&document);
    if (result == 0)
        *policy = candidate;
    goto done;

yaml_error:
    fprintf(stderr, "%s: invalid YAML at line %zu (%s)\n", path,
            parser.problem_mark.line + 1, parser.problem ? parser.problem : "unknown error");
    result = -1;
done:
    yaml_parser_delete(&parser);
    return result;
}
