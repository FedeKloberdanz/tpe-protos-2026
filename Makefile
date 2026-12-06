CC           := gcc
CFLAGS       := -std=c11 -D_GNU_SOURCE -Wall -Wextra -pedantic -g -pthread -Isrc
CHECK_CFLAGS := $(shell pkg-config --cflags check)
CHECK_LIBS   := $(shell pkg-config --libs check)

BUILD_DIR    := build

TESTS := \
	$(BUILD_DIR)/buffer_test \
	$(BUILD_DIR)/netutils_test \
	$(BUILD_DIR)/parser_test \
	$(BUILD_DIR)/parser_utils_test \
	$(BUILD_DIR)/selector_test \
	$(BUILD_DIR)/stm_test

.PHONY: test clean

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
$(BUILD_DIR)/buffer.o: src/buffer.h
$(BUILD_DIR)/netutils.o: src/netutils.h src/buffer.h
$(BUILD_DIR)/netutils_test.o: src/netutils.h src/buffer.h
$(BUILD_DIR)/parser.o: src/parser.h
$(BUILD_DIR)/parser_test.o: src/parser.h
$(BUILD_DIR)/parser_utils.o: src/parser_utils.h src/parser.h
$(BUILD_DIR)/parser_utils_test.o: src/parser_utils.h src/parser.h
$(BUILD_DIR)/stm.o: src/stm.h
$(BUILD_DIR)/stm_test.o: src/stm.h src/selector.h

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

clean:
	rm -rf $(BUILD_DIR) src/*.o *_test
