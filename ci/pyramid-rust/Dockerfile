# CI step image for pyramid's `native` Woodpecker step: Rust 1.100.1 (matching
# pyramid/crates/rust-toolchain.toml) with rustfmt, Clippy, the wasm32 target,
# sccache, and cargo-shear. The base is the same digest pyramid's .woodpecker.yml pinned
# before this image existed.
#
# sccache keeps compiled dependencies between pipelines in the agent's
# `woodpecker-sccache` volume (see docker-compose.yml). Without it, every run
# compiles all of pyramid's crates from scratch, several times over (check,
# test, release, two wasm builds).
#
# Built natively on the Mini and never pushed to a registry. The Woodpecker
# agent shares the host Docker daemon, so a local tag is directly usable in
# .woodpecker.yml `image:` fields. Rebuild after a Docker image prune or when
# the pinned Rust, sccache or cargo-shear version changes:
#
#   docker build -t greg-zone/pyramid-rust:1.100.1-sccache0.23.0-shear1.14.1 ci/pyramid-rust
#
# Keep the Rust half of the tag in lockstep with the channel pyramid pins.
# cargo-shear (unused-dependency check) is baked in so the step does not
# `cargo install` it on every run, which cost about 18 s.
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e

ARG SCCACHE_VERSION=0.23.0
ARG SCCACHE_SHA256=1fbb6f1e11cd2ffff123b448c45d4b436f79f308a7134a9f1bfb3f1138109007

RUN test "$(dpkg --print-architecture)" = arm64 \
    && rustup component add rustfmt clippy \
    && rustup target add wasm32-unknown-unknown \
    && apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL \
        "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/sccache-v${SCCACHE_VERSION}-aarch64-unknown-linux-musl.tar.gz" \
        -o /tmp/sccache.tar.gz \
    && echo "${SCCACHE_SHA256}  /tmp/sccache.tar.gz" | sha256sum --check --strict \
    && tar -xzf /tmp/sccache.tar.gz -C /tmp \
    && install -m 0755 "/tmp/sccache-v${SCCACHE_VERSION}-aarch64-unknown-linux-musl/sccache" /usr/local/bin/sccache \
    && rm -rf /tmp/sccache* \
    && sccache --version

ARG CARGO_SHEAR_VERSION=1.14.1

RUN cargo install --locked cargo-shear --version "=${CARGO_SHEAR_VERSION}" \
    && rm -rf /usr/local/cargo/registry \
    && cargo shear --version
