CC ?= gcc
CFLAGS ?= -O2 -g -ggdb -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -I../../src
SAN_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1

TEST_BINS = crdt_common_test

.PHONY: test-common clean

crdt_common_test: crdt_common_test.c crdt_common.h ../../src/aa_contract.h
	$(CC) -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror $(SAN_FLAGS) \
		crdt_common_test.c -o $@

test-common: crdt_common_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_common_test

clean:
	rm -f *.xo *.so $(TEST_BINS)
