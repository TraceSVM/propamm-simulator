# propamm-simulator

A self-contained, on-chain **AMM quote simulator** and reverse-engineering
toolkit for Solana liquidity protocols. It runs real on-chain programs inside
[LiteSVM](https://github.com/LiteSVM/litesvm) (with a semantic execution
tracer) to generate swap quotes without a live validator, and ships the Python
quoters that reproduce each protocol's quoting maths exactly.

> This repo is fully self-contained — every swap is routed through Jupiter v6
> (`route_v2`), so no private arb-program dependency is required. The build
> pulls only public crates.

## What it does

The simulator loads cached/on-chain account state into LiteSVM, builds a
Jupiter v6 `route_v2` instruction, executes the swap against the genuine
protocol `.so` binary, and records the output amount plus (optionally) a full
semantic execution trace. Those traces are then mined with
`scripts/tools/trace_value.py` to recover each protocol's closed-form quoting
formula, which is implemented as a Python quoter and validated with iterative
**soak tests** against live state.

Supported protocols: **Humidifi, BisonFi, SolFi V2, AlphaQ, Tessera V, GoonFi,
ZeroFi**.

## Layout

```
propamm-simulator/
├── src/                 # Rust simulator: lib + CLI bins (LiteSVM, tracing, protocols)
│   ├── lib.rs           #   PoolSimulator, quote generation
│   ├── svm.rs           #   LiteSVM setup, account fetching/caching
│   ├── swap.rs          #   Swap execution (Jupiter v6 route_v2), CPI tracing
│   ├── jupiter.rs       #   Jupiter v6 route_v2 instruction builder
│   ├── protocol/        #   Per-protocol account/swap logic
│   ├── trace/           #   Raw trace -> semantic trace transform
│   └── bin/             #   simulator CLI
├── programs/            # On-chain program .so binaries (loaded into LiteSVM)
├── pools/               # Per-protocol pool configs (alphaq, bisonfi, goonfi_v2,
│                        #   humidifi, solfiv2, tessera_v, zerofi)
├── test_fixtures/       # Regression snapshots saved on soak-test failures
├── scripts/             # Python quoters, soak tests, trace tooling (per protocol)
├── account_cache/       # Cached on-chain accounts (generated, gitignored)
├── traces/              # Generated execution traces (generated, gitignored)
├── Dockerfile           # Reproducible build (Rust + Python in one image)
├── docker-compose.yml
└── .env / .env.example  # Secrets (RPC URL) — .env is gitignored
```

## Setup — secrets

Soak tests and account refetching need a Solana RPC endpoint. Configuration is
via a `.env` file (gitignored, never committed):

```bash
cp .env.example .env
# edit .env and set RPC_URL to your private RPC endpoint (Helius, QuickNode, etc.)
```

`RPC_URL` is consumed by every soak test and by the Rust `--rpc-url`
flag. Without it, scripts fall back to the public mainnet RPC (heavily
rate-limited — expect 403s).

## Quick start — Docker (recommended)

The image carries both the Rust simulator (release binaries pre-built) and the
Python toolchain.

```bash
docker compose build                      # first build ~10-20 min (compiles agave/litesvm)
docker compose run --rm simulator bash     # interactive shell inside the container
```

Inside the container, the simulator and quoters are ready to use:

```bash
# generate quotes for a pool
cargo run --release --bin simulator -- \
  --pool test_fixtures/bisonfi_pool.json \
  --input-mint So11111111111111111111111111111111111111112 \
  --min-amount 10000000 --max-amount 10000000000 --num-points 10 \
  --protocol bisonfi --rpc-url "$RPC_URL"

# run a protocol soak test
python3 scripts/bisonfi/soak_test.py 10 1
```

`account_cache/`, `traces/` and `trace_logs/` are bind-mounted to the host, so
generated data persists across container runs.

## Quick start — local build

The build pulls the pinned nightly toolchain automatically via
`rust-toolchain.toml`; you also need Python 3 and a C toolchain.

```bash
pip install -r requirements.txt
cargo build --release --bins         # first build is slow (fetches agave/litesvm)

# convenience targets (see `make help`)
make example                          # sample BisonFi simulation
make soak-bisonfi                      # 10-iteration BisonFi soak test
```

## Reverse-engineering workflow

1. Run the simulator with `--trace` to produce a semantic execution trace in
   `traces/`.
2. Trace an output value back to its inputs with
   `python3 scripts/tools/trace_value.py <trace.json> <value> --llm --depth 512`.
3. Implement the recovered formula in `scripts/<protocol>/quoter.py`.
4. Validate with `scripts/<protocol>/soak_test.py` — refetch live state,
   simulate, and assert the Python quoter reproduces every LiteSVM output.

## Formatting & linting

```bash
make fmt          # rustfmt + ruff format + ruff --fix
make fmt-check    # non-mutating check (CI gate)
make lint         # clippy -D warnings + ruff check
```

Configs live in `rustfmt.toml` (nightly rustfmt) and `ruff.toml`.
