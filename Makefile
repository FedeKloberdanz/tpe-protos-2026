CC           := gcc
EXTRA_CFLAGS ?=
CFLAGS       := -std=c11 -D_GNU_SOURCE -Wall -Wextra -pedantic -g -pthread -Isrc $(EXTRA_CFLAGS)
CHECK_CFLAGS = $(shell pkg-config --cflags check)
CHECK_LIBS   = $(shell pkg-config --libs check)

BUILD_DIR     := build
TARGET        := socks5d
CLIENT_TARGET := socks5ctl

SERVER_OBJS := \
	$(BUILD_DIR)/main.o \
	$(BUILD_DIR)/args.o \
	$(BUILD_DIR)/config.o \
	$(BUILD_DIR)/metrics.o \
	$(BUILD_DIR)/logger.o \
	$(BUILD_DIR)/selector.o \
	$(BUILD_DIR)/stm.o \
	$(BUILD_DIR)/buffer.o \
	$(BUILD_DIR)/netutils.o \
	$(BUILD_DIR)/users.o \
	$(BUILD_DIR)/hello.o \
	$(BUILD_DIR)/auth.o \
	$(BUILD_DIR)/request.o \
	$(BUILD_DIR)/resolver.o \
	$(BUILD_DIR)/socks5nio.o \
	$(BUILD_DIR)/mgmt_parser.o \
	$(BUILD_DIR)/mgmt.o

CLIENT_OBJS := \
	$(BUILD_DIR)/socks5ctl.o

TESTS := \
	$(BUILD_DIR)/buffer_test \
	$(BUILD_DIR)/netutils_test \
	$(BUILD_DIR)/parser_test \
	$(BUILD_DIR)/parser_utils_test \
	$(BUILD_DIR)/selector_test \
	$(BUILD_DIR)/stm_test \
	$(BUILD_DIR)/users_test \
	$(BUILD_DIR)/hello_test \
	$(BUILD_DIR)/auth_test \
	$(BUILD_DIR)/request_test \
	$(BUILD_DIR)/mgmt_parser_test

.PHONY: all test clean sanitize

all: $(TARGET) $(CLIENT_TARGET)

$(TARGET): $(SERVER_OBJS)
	$(CC) $(CFLAGS) $^ -o $@

$(CLIENT_TARGET): $(CLIENT_OBJS)
	$(CC) $(CFLAGS) $^ -o $@

test: $(TESTS)
	@set -e; for t in $(TESTS); do \
		echo "=== Running $$t ==="; \
		./$$t; \
	done

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%_test.o: src/%_test.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CHECK_CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# Header dependencies
$(BUILD_DIR)/args.o: src/args.h
$(BUILD_DIR)/auth.o: src/auth.h src/buffer.h
$(BUILD_DIR)/auth_test.o: src/auth.h src/buffer.h src/tests.h
$(BUILD_DIR)/buffer.o: src/buffer.h
$(BUILD_DIR)/config.o: src/config.h
$(BUILD_DIR)/hello.o: src/hello.h src/buffer.h
$(BUILD_DIR)/hello_test.o: src/hello.h src/buffer.h src/tests.h
$(BUILD_DIR)/logger.o: src/logger.h src/buffer.h src/metrics.h src/request.h src/selector.h
$(BUILD_DIR)/main.o: src/args.h src/config.h src/logger.h src/metrics.h src/mgmt.h src/netutils.h src/selector.h src/socks5nio.h src/users.h
$(BUILD_DIR)/metrics.o: src/metrics.h
$(BUILD_DIR)/mgmt.o: src/mgmt.h src/buffer.h src/config.h src/metrics.h src/mgmt_parser.h src/selector.h src/stm.h src/users.h
$(BUILD_DIR)/mgmt_parser.o: src/mgmt_parser.h src/buffer.h
$(BUILD_DIR)/mgmt_parser_test.o: src/mgmt_parser.h src/buffer.h src/tests.h
$(BUILD_DIR)/netutils.o: src/netutils.h src/buffer.h
$(BUILD_DIR)/netutils_test.o: src/netutils.h src/buffer.h
$(BUILD_DIR)/parser.o: src/parser.h
$(BUILD_DIR)/parser_test.o: src/parser.h
$(BUILD_DIR)/parser_utils.o: src/parser_utils.h src/parser.h
$(BUILD_DIR)/parser_utils_test.o: src/parser_utils.h src/parser.h
$(BUILD_DIR)/request.o: src/request.h src/buffer.h
$(BUILD_DIR)/request_test.o: src/request.h src/buffer.h src/tests.h
$(BUILD_DIR)/resolver.o: src/resolver.h src/selector.h
$(BUILD_DIR)/selector.o: src/selector.h
$(BUILD_DIR)/socks5ctl.o: src/mgmt_parser.h src/buffer.h src/users.h
$(BUILD_DIR)/socks5nio.o: src/socks5nio.h src/auth.h src/buffer.h src/config.h src/hello.h src/logger.h src/metrics.h src/netutils.h src/request.h src/resolver.h src/selector.h src/stm.h src/users.h
$(BUILD_DIR)/stm.o: src/stm.h
$(BUILD_DIR)/stm_test.o: src/stm.h src/selector.h
$(BUILD_DIR)/users.o: src/users.h
$(BUILD_DIR)/users_test.o: src/users.h

# buffer_test.c and selector_test.c #include their respective .c files directly
$(BUILD_DIR)/buffer_test: src/buffer_test.c src/buffer.c src/buffer.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CHECK_CFLAGS) src/buffer_test.c -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/selector_test: src/selector_test.c src/selector.c src/selector.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CHECK_CFLAGS) src/selector_test.c -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/netutils_test: $(BUILD_DIR)/netutils_test.o $(BUILD_DIR)/netutils.o $(BUILD_DIR)/buffer.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/parser_test: $(BUILD_DIR)/parser_test.o $(BUILD_DIR)/parser.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/parser_utils_test: $(BUILD_DIR)/parser_utils_test.o $(BUILD_DIR)/parser_utils.o $(BUILD_DIR)/parser.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/stm_test: $(BUILD_DIR)/stm_test.o $(BUILD_DIR)/stm.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/users_test: $(BUILD_DIR)/users_test.o $(BUILD_DIR)/users.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/hello_test: $(BUILD_DIR)/hello_test.o $(BUILD_DIR)/hello.o $(BUILD_DIR)/buffer.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/auth_test: $(BUILD_DIR)/auth_test.o $(BUILD_DIR)/auth.o $(BUILD_DIR)/buffer.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/request_test: $(BUILD_DIR)/request_test.o $(BUILD_DIR)/request.o $(BUILD_DIR)/buffer.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

$(BUILD_DIR)/mgmt_parser_test: $(BUILD_DIR)/mgmt_parser_test.o $(BUILD_DIR)/mgmt_parser.o $(BUILD_DIR)/buffer.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS)

clean:
	rm -rf $(BUILD_DIR) $(TARGET) $(CLIENT_TARGET) src/*.o *_test

sanitize: clean
	$(MAKE) EXTRA_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" all test
