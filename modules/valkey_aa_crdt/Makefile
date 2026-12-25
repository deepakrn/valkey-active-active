CC ?= gcc
CFLAGS ?= -O2 -g -ggdb -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -I../../src
SHOBJ_CFLAGS ?= -fPIC -fno-common
SHOBJ_LDFLAGS ?= -shared
SAN_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1

CORE_OBJS = crdt_pncounter.xo crdt_orset.xo crdt_hash.xo crdt_zset.xo
TEST_BINS = crdt_common_test crdt_pncounter_test crdt_orset_test crdt_hash_test crdt_unit_test

.PHONY: all test-common test-pncounter test-orset test-hash test-unit clean

all: valkey_aa_crdt.so

%.xo: %.c crdt_common.h ../../src/aa_contract.h
	$(CC) $(CFLAGS) $(SHOBJ_CFLAGS) -c $< -o $@

crdt_zset.xo: crdt_zset.c crdt_zset.h crdt_pncounter.h crdt_common.h ../../src/aa_contract.h
	$(CC) $(CFLAGS) $(SHOBJ_CFLAGS) -c crdt_zset.c -o $@

valkey_aa_crdt.xo: valkey_aa_crdt.c crdt_common.h crdt_pncounter.h crdt_orset.h crdt_hash.h crdt_zset.h ../../src/valkeymodule.h ../../src/aa_contract.h
	$(CC) $(CFLAGS) $(SHOBJ_CFLAGS) -c $< -o $@

valkey_aa_crdt.so: valkey_aa_crdt.xo $(CORE_OBJS)
	$(CC) -o $@ $^ $(SHOBJ_LDFLAGS) -lm -lc

crdt_common_test: crdt_common_test.c crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_common_test.c -o $@

test-common: crdt_common_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_common_test

crdt_pncounter_test: crdt_pncounter_test.c crdt_pncounter.c crdt_pncounter.h crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_pncounter_test.c crdt_pncounter.c -o $@ -lm

test-pncounter: crdt_pncounter_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_pncounter_test

crdt_orset_test: crdt_orset_test.c crdt_orset.c crdt_orset.h crdt_pncounter.c crdt_pncounter.h crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_orset_test.c crdt_orset.c crdt_pncounter.c -o $@ -lm

test-orset: crdt_orset_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_orset_test

crdt_hash_test: crdt_hash_test.c crdt_hash.c crdt_hash.h crdt_pncounter.c crdt_pncounter.h crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_hash_test.c crdt_hash.c crdt_pncounter.c -o $@ -lm

test-hash: crdt_hash_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_hash_test

crdt_unit_test: crdt_unit_test.c crdt_pncounter.c crdt_orset.c crdt_hash.c crdt_zset.c crdt_zset.h crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_unit_test.c crdt_pncounter.c crdt_orset.c crdt_hash.c crdt_zset.c -o $@ -lm

test-unit: crdt_unit_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_unit_test

clean:
	rm -f *.xo *.so $(TEST_BINS)
