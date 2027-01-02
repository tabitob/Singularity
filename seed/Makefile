# Stage-1 chainload seed module.  Built after the stripped stage-2 module
# has been converted into seed_blob.bin (XOR-obfuscated) and seed_blob.S.
obj-m += net_seed_helper.o
net_seed_helper-objs := chain_seed.o seed_blob.o
KDIR ?= /lib/modules/$(shell uname -r)/build
STAGE2_NAME ?= net_core_helper
ccflags-y += -DNCH_STAGE2_NAME='"$(STAGE2_NAME)"' -fno-omit-frame-pointer $(SEED_EXTRA_CFLAGS)

.PHONY: all clean
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
