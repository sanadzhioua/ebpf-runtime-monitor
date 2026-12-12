CC ?= cc
CLANG ?= clang
BPFTOOL ?= $(shell command -v bpftool)
# Ubuntu's linux-tools wrapper selects by uname and cannot resolve a WSL kernel.
UBUNTU_BPFTOOL := $(lastword $(sort $(wildcard /usr/lib/linux-tools/*/bpftool)))
ifeq ($(BPFTOOL),/usr/sbin/bpftool)
ifneq ($(UBUNTU_BPFTOOL),)
BPFTOOL := $(UBUNTU_BPFTOOL)
endif
endif
BTF ?= /sys/kernel/btf/vmlinux
BUILD := build
CPPFLAGS += -Isrc
GENERATED_HEADERS := -isystem $(BUILD)
CFLAGS ?= -O2 -g
WARNINGS := -Wall -Wextra -Werror
USER_SOURCES := src/user/monitor.c src/user/policy.c src/user/output.c
PKG_CONFIG ?= pkg-config
PYTHON ?= python3

.PHONY: all load test integration demo benchmark clean
.DELETE_ON_ERROR:

all: $(BUILD)/runtime-monitor $(BUILD)/landlock-run

load: $(BUILD)/runtime-monitor
	@exec ./$(BUILD)/runtime-monitor --uid "$${SUDO_UID:-$$(id -u)}"

$(BUILD):
	mkdir -p $@

$(BUILD)/vmlinux.h: $(BTF) | $(BUILD)
	$(BPFTOOL) btf dump file $< format c > $@

$(BUILD)/monitor.bpf.o: src/bpf/monitor.bpf.c src/common.h $(BUILD)/vmlinux.h Makefile
	$(CLANG) -target bpfel -O2 -g $(WARNINGS) $(CPPFLAGS) $(GENERATED_HEADERS) -c $< -o $@

$(BUILD)/monitor.skel.h: $(BUILD)/monitor.bpf.o
	$(BPFTOOL) gen skeleton $< name runtime_bpf > $@

$(BUILD)/runtime-monitor: $(USER_SOURCES) src/common.h src/user/policy.h src/user/output.h $(BUILD)/monitor.skel.h Makefile
	$(CC) $(CPPFLAGS) $(GENERATED_HEADERS) $(CFLAGS) $(WARNINGS) $(USER_SOURCES) -o $@ \
		$$($(PKG_CONFIG) --cflags --libs libbpf yaml-0.1)

$(BUILD)/landlock-run: src/user/landlock.c | $(BUILD)
	$(CC) $(CFLAGS) $(WARNINGS) $< -o $@

$(BUILD)/workload: tests/workload.c | $(BUILD)
	$(CC) $(CFLAGS) $(WARNINGS) $< -o $@

test: all
	$(PYTHON) tests/test_policy.py
	$(PYTHON) tests/test_landlock.py

integration: all $(BUILD)/workload
	$(PYTHON) -m tests.integration

demo: all $(BUILD)/workload
	$(PYTHON) -m tests.integration --show-events

benchmark: all $(BUILD)/workload
	$(PYTHON) -m benchmarks.run

clean:
	rm -rf -- $(BUILD)
