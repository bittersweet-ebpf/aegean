# SPDX-License-Identifier: GPL-2.0
KDIR  ?= /lib/modules/$(shell uname -r)/build
PWD   := $(shell pwd)
BUILD := $(PWD)/build
# External plugins consume: $(AEGEAN)/build/core/Module.symvers
AEGEAN_SYMVERS := $(BUILD)/core/Module.symvers

.PHONY: all core tests clean load unload status selftest

all: core tests

core:
	@mkdir -p $(BUILD)/core
	$(MAKE) -C $(KDIR) M=$(PWD)/core MO=$(BUILD)/core modules

tests: core
	@mkdir -p $(BUILD)/tests
	$(MAKE) -C $(KDIR) M=$(PWD)/tests MO=$(BUILD)/tests \
		KBUILD_EXTRA_SYMBOLS=$(AEGEAN_SYMVERS) modules

clean:
	rm -rf $(BUILD)

load: core
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) load; exit $$?; fi
	@if lsmod | awk '{print $$1}' | grep -qx aegean; then \
		echo "aegean is already loaded"; \
	else \
		insmod $(BUILD)/core/aegean.ko; \
		echo "aegean loaded"; \
	fi

unload:
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) unload; exit $$?; fi
	@if lsmod | awk '{print $$1}' | grep -qx selftest; then rmmod selftest; fi
	@if lsmod | awk '{print $$1}' | grep -qx aegean; then \
		rmmod aegean; \
		echo "aegean unloaded"; \
	else \
		echo "aegean is not loaded"; \
	fi

status:
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) status; exit $$?; fi
	@if [ -r /sys/kernel/debug/aegean/status ]; then \
		cat /sys/kernel/debug/aegean/status; \
	else \
		echo "debugfs status not available; is aegean loaded?"; \
		lsmod | grep -E "^(Module|aegean|selftest)" || true; \
	fi

selftest: all
	python3 $(PWD)/tests/selftest.py
