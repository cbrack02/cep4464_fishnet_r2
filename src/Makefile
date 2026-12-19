CC = gcc
CFLAGS = -g -Wall -Werror -std=gnu11

OS = $(shell uname -s)
PROC = $(shell uname -p)
ifeq ($(PROC),unknown)
PROC = $(shell uname -m)
endif

TARGET = fishnode-$(OS)-$(PROC)
LIBFISH = $(if $(wildcard libfish-$(OS)-$(PROC).a),libfish-$(OS)-$(PROC).a,libfish.a)
IMPL_FLAGS ?= -DL2_IMPL -DL3_IMPL

ifeq ($(OS),SunOS)
OSFLAGS = -DSOLARIS -I/opt/csw/include
OSLIBS = -L/opt/csw/lib -lsocket -lnsl
else ifeq ($(OS),Darwin)
OSFLAGS = -DDARWIN
else
OSFLAGS = -DLINUX
endif

.PHONY: all clean

all: $(TARGET)

$(TARGET): fishnode.c fishnode.h fish.h smartalloc.c smartalloc.h $(LIBFISH) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) $(OSFLAGS) $(IMPL_FLAGS) $(LDFLAGS) \
		-o $@ fishnode.c smartalloc.c $(LIBFISH) $(OSLIBS) $(LDLIBS)

clean:
	rm -f fishnode-* *.o
