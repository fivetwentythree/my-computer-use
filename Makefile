.PHONY: all fixture cli daemon dmg install uninstall probe baseline test sanitizers oracle lint clean

all: fixture cli daemon

fixture:
	./scripts/build-fixture-app.sh release

cli:
	./scripts/build-cli.sh

daemon: cli
	./scripts/build-daemon-app.sh release

dmg: all
	./scripts/package-dmg.sh

install: all
	./scripts/install.sh

uninstall:
	./scripts/uninstall.sh

probe:
	swift build --package-path harness/BaselineProbe -c release -Xswiftc -warnings-as-errors

baseline: fixture probe
	@probe_bin="$$(swift build --package-path harness/BaselineProbe -c release --show-bin-path)/BaselineProbe"; \
	args=(--fixture-app dist/FixtureApp.app --out artifacts/baseline.json); \
	if [ -n "$$REFERENCE_APP" ]; then args+=(--reference-app "$$REFERENCE_APP"); fi; \
	"$$probe_bin" "$${args[@]}"

test:
	swift test --package-path daemon -Xswiftc -warnings-as-errors
	cargo test --manifest-path cli/Cargo.toml --workspace

sanitizers:
	swift test --package-path daemon --sanitize=thread -Xswiftc -warnings-as-errors
	swift test --package-path daemon --sanitize=address -Xswiftc -warnings-as-errors

oracle: all
	./scripts/run-adversarial-oracle.sh

lint:
	swift format lint --recursive --strict fixtures/FixtureApp/Sources harness/BaselineProbe/Sources daemon/Sources daemon/Tests
	cargo clippy --manifest-path cli/Cargo.toml --all-targets -- -D warnings -W clippy::pedantic

clean:
	rm -rf dist fixtures/FixtureApp/.build harness/BaselineProbe/.build daemon/.build cli/target
