# Standalone post-Byepervisor module loader, retail PS5 firmware 10.60.
# Copyright (C) 2023 John Törnblom (original build setup)
# SPDX-License-Identifier: GPL-3.0-or-later

ifneq ($(strip $(PS5_PAYLOAD_SDK)),)
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
endif

ELF := module_loader.elf
BLOB := phase3_hello.blob
HOST_CC ?= cc
HOST_OBJCOPY ?= objcopy
CFLAGS := -Wall -Werror -Wno-unused-function -g -I./include
SOURCES := phase3_runtime1060.c phase3_module1060.c phase2_router1060.c \
           firmware_profile1060.c kdlsym.c paging.c util.c
HEADERS := loader_runtime_support1060.inc loader_bootstrap1060.inc \
           $(wildcard include/*.h) $(wildcard include/offsets/*.h)

.PHONY: all release clean host-smoke
all: release
release: $(ELF) $(BLOB)

$(ELF): $(SOURCES) $(HEADERS)
	@test -n "$(PS5_PAYLOAD_SDK)" || { echo "PS5_PAYLOAD_SDK is required to build $@" >&2; exit 1; }
	$(CC) $(CFLAGS) -o $@ $(SOURCES)

phase3_blob_code.o: phase3_hello_blob.S
	$(HOST_CC) -c -ffreestanding -fPIC -fno-stack-protector -o $@ $<
phase3_blob_code.bin: phase3_blob_code.o
	$(HOST_OBJCOPY) -j .text -O binary $< $@
$(BLOB): phase3_blob_code.bin build_phase3_blob.py
	python3 build_phase3_blob.py phase3_blob_code.bin $@

phase3_smoke: phase3_smoke.c phase3_module1060.c phase2_router1060.c firmware_profile1060.c $(BLOB)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -I./include -o $@ \
	  phase3_smoke.c phase3_module1060.c phase2_router1060.c firmware_profile1060.c
host-smoke: phase3_smoke
	./phase3_smoke

clean:
	rm -f $(ELF) $(BLOB) phase3_smoke phase3_blob_code.o phase3_blob_code.bin
