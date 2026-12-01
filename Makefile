.DEFAULT_GOAL := build

BUILD_DIR ?= build
CMAKE ?= cmake
CTEST ?= ctest
CMAKE_ARGS ?=

.PHONY: configure build daemon test bpf-check clean

configure:
	$(CMAKE) -S . -B "$(BUILD_DIR)" $(CMAKE_ARGS)

build: configure
	+$(CMAKE) --build "$(BUILD_DIR)"

daemon: configure
	+$(CMAKE) --build "$(BUILD_DIR)" --target runtime-monitor

test: build
	$(CTEST) --test-dir "$(BUILD_DIR)" --output-on-failure

bpf-check: configure
	+$(CMAKE) --build "$(BUILD_DIR)" --target test_bpf_object
	$(CTEST) --test-dir "$(BUILD_DIR)" --output-on-failure -R '^bpf_'

clean:
	$(CMAKE) --build "$(BUILD_DIR)" --target clean
