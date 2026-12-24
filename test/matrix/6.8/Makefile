# Observer module: an unrelated module that resolves itself and a peer
# through the APIs the toolkit hooks. Built once on the host headers; the
# battery loads it on the target and reads OBS: markers from dmesg.
obj-m += observer.o
KDIR ?= /lib/modules/$(shell uname -r)/build

# Ubuntu 4.4 backports struct module.core_layout; probe the target headers
# instead of trusting LINUX_VERSION_CODE around the 4.5 upstream boundary.
HAS_CORE_LAYOUT := $(shell grep -qs 'core_layout' $(KDIR)/include/linux/module.h && echo 1)
ifneq ($(HAS_CORE_LAYOUT),)
ccflags-y += -DOBSERVER_HAVE_CORE_LAYOUT
endif
.PHONY: all clean
all:
	rm -f observer.ko observer.o
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
