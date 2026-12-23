CC ?= gcc
CFLAGS ?= -O2 -g -ggdb -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -I../../src
SAN_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1

TEST_BINS = crdt_common_test
TEST_BINS += crdt_pncounter_test
TEST_BINS += crdt_orset_test
TEST_BINS += crdt_hash_test
TEST_BINS += crdt_unit_test

.PHONY: test-common test-pncounter test-orset test-hash test-unit clean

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

crdt_unit_test: crdt_unit_test.c crdt_pncounter.c crdt_orset.c crdt_hash.c crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_unit_test.c crdt_pncounter.c crdt_orset.c crdt_hash.c -o $@ -lm

test-unit: crdt_unit_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_unit_test

clean:
	rm -f *.xo *.so $(TEST_BINS)
