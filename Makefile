.DEFAULT_GOAL := build

SHELL := /bin/bash

# GOEXPERIMENT needs to be set for 1.26 but not later.
GO_VERSION := $(shell go env GOVERSION)
ifneq ($(filter go1.26.%,$(GO_VERSION)),)
export GOEXPERIMENT := jsonv2
endif

GO111MODULE := on

GOPKG += github.com/veraison/evcli/v2/cmd/psa
GOPKG += github.com/veraison/evcli/v2/cmd/cca
GOPKG += github.com/veraison/evcli/v2/common

MOCKGEN := $(shell go env GOPATH)/bin/mockgen
INTERFACES := common/iveraisonclient.go
MOCKPKG := mocks

# the default (.) only lints the root package
GOMODS := ./...
include mk/lint.mk
include mk/cover.mk

lint-hook-pre: _mocks
coverage cover test-cover: _mocks

ifeq ($(MAKECMDGOALS),test)
GOTEST_ARGS ?= -v -race $(GOPKG)
endif

define MOCK_template
mock_$(1): $(1)
	$$(MOCKGEN) -source=$$< -destination=cmd/mocks/$$$$(basename $$@) -package=$$(MOCKPKG)
endef

$(foreach m,$(INTERFACES),$(eval $(call MOCK_template,$(m))))
MOCK_FILES := $(foreach m,$(INTERFACES),$(join mock_,$(m)))

CLEANFILES := $(MOCK_FILES)
CLEANFILES += evcli

_mocks: $(MOCK_FILES)
.PHONY: _mocks

.PHONY: build
build: evcli

evcli: $(shell find . -name \*.go)
	go build

.PHONY: test
test: _mocks; go test $(GOTEST_ARGS)

.PHONY: clean
clean: ; $(RM) $(CLEANFILES)

presubmit:
	@echo
	@echo ">>> Check that the coverage figures are above the thresholds in .testcoverage.yml"
	@echo
	$(MAKE) coverage
	@echo
	@echo ">>> Fix any lint error"
	@echo
	$(MAKE) lint

.PHONY: licenses
licenses: ; @./scripts/licenses.sh

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * build:      build evcli executable"
	@echo "  * test:       run unit tests for $(GOPKG)"
	@echo "  * coverage:   check that unit test coverage is above the thresholds in .testcoverage.yml"
	@echo "  * lint:       lint sources using .golangci.yml"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"
	@echo "  * licenses:   check licenses of dependent packages"
