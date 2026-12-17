CC ?= gcc
CFLAGS ?= -O2 -g -ggdb -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -I../../src
SHOBJ_CFLAGS ?= -fPIC -fno-common
SHOBJ_LDFLAGS ?= -shared
SAN_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1

CORE_OBJS = crdt_pncounter.xo crdt_orset.xo crdt_hash.xo

.PHONY: all test-unit clean

all: valkey_aa_crdt.so

%.xo: %.c crdt_common.h ../../src/aa_contract.h
	$(CC) $(CFLAGS) $(SHOBJ_CFLAGS) -c $< -o $@

valkey_aa_crdt.xo: valkey_aa_crdt.c crdt_common.h crdt_pncounter.h crdt_orset.h crdt_hash.h ../../src/valkeymodule.h ../../src/aa_contract.h
	$(CC) $(CFLAGS) $(SHOBJ_CFLAGS) -c $< -o $@

valkey_aa_crdt.so: valkey_aa_crdt.xo $(CORE_OBJS)
	$(CC) -o $@ $^ $(SHOBJ_LDFLAGS) -lm -lc

crdt_unit_test: crdt_unit_test.c crdt_pncounter.c crdt_orset.c crdt_hash.c crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_unit_test.c crdt_pncounter.c crdt_orset.c crdt_hash.c -o $@ -lm

test-unit: crdt_unit_test
	./crdt_unit_test

clean:
	rm -f *.xo *.so crdt_unit_test
