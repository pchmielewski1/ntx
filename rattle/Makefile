# Proof and run targets for the Rattle module. Every Bazel call goes through fex.sh.
.PHONY: prove one dev run size katest test sabotage

FEX := ./fex.sh
CRATE ?= spike
ONLY ?=
ARGS ?=
BIN := //crates/spike_bin:spike_bin
DEVBIN := //crates/spike_bin:spike_bin_dev

prove:
	@bash -euo pipefail -c '\
	  log=$$(mktemp); \
	  $(FEX) build //crates/... | tee $$log; \
	  if grep -qi axiom $$log; then echo "AXIOM FAIL"; rm -f $$log; exit 1; fi; \
	  rm -f $$log'

one:
	$(FEX) run //crates/$(CRATE):$(CRATE).dev -- --only $(ONLY)

dev:
	$(FEX) build $(DEVBIN)
	$(FEX) run $(DEVBIN) -- $(ARGS)

run:
	$(FEX) build $(BIN)
	$(FEX) run $(BIN) -- $(ARGS)

size: 
	$(FEX) build $(DEVBIN)
	@bin=$$(./fex.sh info bazel-bin 2>/dev/null || true); \
	path=bazel-bin/crates/spike_bin/spike_bin_dev; \
	ls -l $$path; \
	sz=$$(stat -c%s $$path); \
	base=$$(cat .size-baseline); \
	echo "size $$sz baseline $$base"; \
	if [ $$sz -gt $$base ]; then echo "SIZE FAIL $$sz > $$base"; exit 1; fi

katest:
	$(FEX) build //crates/$(CRATE):$(CRATE).tests

test:
	$(FEX) test --test_output=all //crates/$(CRATE):$(CRATE)_test

sabotage:
	@echo "sabotage CRATE=$(CRATE): apply the crate's recorded mutant, then make prove (must fail)"
	@exit 2
