# Observer module: an unrelated module that resolves itself and a peer
# through the APIs the toolkit hooks. Built once on the host headers; the
# battery loads it on the target and reads OBS: markers from dmesg.
obj-m += observer.o
KDIR ?= /lib/modules/$(shell uname -r)/build
all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules
clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
