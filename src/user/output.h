/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RUNTIME_MONITOR_OUTPUT_H
#define RUNTIME_MONITOR_OUTPUT_H

#include <stddef.h>
#include <stdio.h>

int write_event(void *output, void *data, size_t size);
int publish_metrics(int map_fd, const char *path);

#endif
