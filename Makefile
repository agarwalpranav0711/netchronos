.PHONY: web build release test demo

web:
	cd web && npm ci && npm run typecheck && npm test && npm run build

build:
	cargo build --workspace

release: web
	cargo build --release -p nc-app --bin netchronos

test:
	cargo fmt --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	cd web && npm run typecheck && npm test

demo: release
	./target/release/netchronos demo --no-open

