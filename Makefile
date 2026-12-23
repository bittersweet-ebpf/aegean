# SPDX-License-Identifier: GPL-2.0
KDIR  ?= /lib/modules/$(shell uname -r)/build
PWD   := $(shell pwd)
BUILD := $(PWD)/build
# External plugins consume: $(AEGEAN)/build/core/Module.symvers
AEGEAN_SYMVERS := $(BUILD)/core/Module.symvers
DOMAIN_MODS    := aegean_net aegean_trace aegean_sec

.PHONY: all core tests examples clean load unload status selftest

all: core tests examples

core:
	@mkdir -p $(BUILD)/core
	$(MAKE) -C $(KDIR) M=$(PWD)/core MO=$(BUILD)/core modules

tests: core
	@mkdir -p $(BUILD)/tests
	$(MAKE) -C $(KDIR) M=$(PWD)/tests MO=$(BUILD)/tests \
		KBUILD_EXTRA_SYMBOLS=$(AEGEAN_SYMVERS) modules

examples: core
	@mkdir -p $(BUILD)/examples
	$(MAKE) -C $(KDIR) M=$(PWD)/examples MO=$(BUILD)/examples \
		KBUILD_EXTRA_SYMBOLS=$(AEGEAN_SYMVERS) modules

clean:
	rm -rf $(BUILD)

load: core
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) load; exit $$?; fi
	@for m in aegean $(DOMAIN_MODS); do \
		if lsmod | awk '{print $$1}' | grep -qx $$m; then \
			echo "$$m is already loaded"; \
		else \
			insmod $(BUILD)/core/$$m.ko && echo "$$m loaded"; \
		fi; \
	done

unload:
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) unload; exit $$?; fi
	@for m in test_sec test_trace test_net test_core aegean_sec aegean_trace aegean_net aegean; do \
		if lsmod | awk '{print $$1}' | grep -qx $$m; then \
			rmmod $$m && echo "$$m unloaded"; \
		fi; \
	done

status:
	@if [ "$$(id -u)" -ne 0 ]; then sudo $(MAKE) status; exit $$?; fi
	@if [ -r /sys/kernel/debug/aegean/status ]; then \
		cat /sys/kernel/debug/aegean/status; \
	else \
		echo "debugfs status not available; is aegean loaded?"; \
		lsmod | grep -E "^(Module|aegean|test_)" || true; \
	fi

selftest: all
	python3 $(PWD)/tests/run_all.py
