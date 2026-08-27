CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2 -Wall -Wextra -std=gnu99
CPPFLAGS += -Iinclude

BUILD   := build
LIB     := $(BUILD)/libinjector.a

UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Linux)
PLATFORM_SRC := src/platform/linux_injector.c
else ifeq ($(OS),Windows_NT)
PLATFORM_SRC := src/platform/win32_injector.c
else
$(error unsupported platform $(UNAME_S))
endif

OBJS := $(BUILD)/error.o $(BUILD)/platform.o

all: $(LIB)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/error.o: src/error.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

$(BUILD)/platform.o: $(PLATFORM_SRC) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

example: $(LIB)
	$(CC) $(CFLAGS) $(CPPFLAGS) examples/example_inject.c $< -o $(BUILD)/example_inject

test: $(LIB)
	$(CC) $(CFLAGS) $(CPPFLAGS) tests/test_injector.c $< -o $(BUILD)/unit_test
	$(BUILD)/unit_test

clean:
	rm -rf $(BUILD)

.PHONY: all example test clean