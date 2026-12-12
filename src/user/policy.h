/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RUNTIME_MONITOR_POLICY_H
#define RUNTIME_MONITOR_POLICY_H

#include "common.h"

extern const char *const syscall_names[KIND_COUNT];

int read_policy(const char *path, struct runtime_policy *policy);

#endif
