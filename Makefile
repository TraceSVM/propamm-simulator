ifneq (,$(wildcard .env))
include .env
export
endif

RPC ?= $(RPC_URL)

.DEFAULT_GOAL := help

.PHONY: build check example soak-bisonfi docker-build docker-shell clean \
        fmt fmt-rust fmt-python fmt-check lint lint-rust lint-python help

build: ## Build all release binaries
	cargo build --release --bins

check: ## cargo check (no codegen)
	cargo check --bins

example: ## Run one bisonfi quote as a smoke test
	cargo run --release --bin simulator -- \
	  --pool pools/bisonfi/bisonfi_pool_4xke.json \
	  --input-mint So11111111111111111111111111111111111111112 \
	  --min-amount 10000000 --max-amount 10000000000 --num-points 10 \
	  --protocol bisonfi --rpc-url "$(RPC)" --output quotes.csv

soak-bisonfi: ## Soak-test bisonfi quoter (10x100)
	RPC_URL="$(RPC)" python3 scripts/bisonfi/soak_test.py -n 10 --points 100

fmt: fmt-rust fmt-python ## Format all Rust + Python source

fmt-rust: ## Format Rust with rustfmt (uses rustfmt.toml)
	cargo +nightly fmt --all

fmt-python: ## Format + auto-fix Python with ruff (uses ruff.toml)
	ruff format scripts
	ruff check --fix scripts

fmt-check: ## Verify formatting without rewriting files (CI gate)
	cargo +nightly fmt --all -- --check
	ruff format --check scripts
	ruff check scripts

lint: lint-rust lint-python ## Lint without auto-fixing

lint-rust: ## clippy on the workspace, deny warnings
	cargo clippy --all-targets --release -- -D warnings

lint-python: ## ruff lint check (no fix)
	ruff check scripts

docker-build: ## Build the docker image
	docker compose build

docker-shell: ## Drop into a dev shell inside the image
	docker compose run --rm simulator bash

clean: ## cargo clean
	cargo clean

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
