FROM rust:1-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        protobuf-compiler \
        ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV VIRTUAL_ENV=/opt/venv
RUN python3 -m venv "$VIRTUAL_ENV"
ENV PATH="$VIRTUAL_ENV/bin:$PATH"
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY rust-toolchain.toml ./
RUN rustup show && rustc --version

COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bins

COPY programs ./programs
COPY test_fixtures ./test_fixtures
COPY pools ./pools
COPY scripts ./scripts
COPY Makefile README.md ./

ENV PATH="/app/target/release:$PATH"

RUN printf 'export PATH="/opt/venv/bin:/app/target/release:%s"\n' \
    '/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
    > /etc/profile.d/propamm-simulator.sh

CMD ["bash"]
