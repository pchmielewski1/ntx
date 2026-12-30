# Proof and run targets for the Rattle module. Every Bazel call goes through fex.sh.
.PHONY: prove one dev run size katest test sabotage needs cites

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

# A crate's mutant is recorded, not improvised: the script must fail, so a lie in the code or in the spec is
# caught by the contract or by a pin. `gate_stats` decides CAUGHT / CAUGHT-WEAKLY / SURVIVED / INCONCLUSIVE,
# and a mutant compared against a baseline that is not itself a verdict is a no-op, so the script builds one.
# `ntx_merkle`'s mutants move spec and code together; `ntx_btmsg`'s are code-only, where only the contract can
# refuse. Both rewrite source files and take the build wrapper's lock, so run them when nobody else is building.
sabotage:
	@bash -euo pipefail -c '\
	  s=tools/sabotage/$(CRATE).sh; \
	  if [ -f $$s ]; then bash $$s; \
	  else echo "sabotage CRATE=$(CRATE): no recorded mutant at $$s -- write one; this target must fail on a lie"; exit 2; fi'

# Every name a crate imports from `...crate.needs` must have an inhabitant in its proofs/, or the checker
# never checks that obligation and a contract that looks proved is not (Task 9 found two this way).
# Deliberately not a prerequisite of `prove`: six names in four crates closed before the rule existed, and
# until they are fixed, wiring it in would fail every build for defects the crate being built does not have.
needs:
	@python3 tools/needs_check.py

# Comments carry the port's whole case for fidelity -- every claim cites the C or the code -- and coordinates
# rot when lines move: a Task 9 batch shipped a cite to src/lib.rt:1510 after the clause had moved to :1520,
# labelled "verified". This checks the cites that quote, and says plainly how many quote nothing. Like
# `needs`, deliberately not a prerequisite of `prove`: it is a claim about comments, not about obligations.
cites:
	@python3 tools/cite_check.py --quiet --ratchet tools/cite-baseline.json crates/* testdata
