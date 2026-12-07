#!/bin/sh
# Release builds of infra (static musl) into objects/target-<arch>/<target>/release/infra. cargo runs in
# cross-rs's image for the target (https://github.com/cross-rs/cross), which holds that target's C
# toolchain (aws-lc is C), so even arm64 builds natively, without emulation. Rust comes from rustup,
# inside the container.
# usage: ./build.sh [--x86] [--arm]   (both when neither is given)
# objects/ (ignored by git through its own .gitignore) is the cache: the Rust toolchain (rustup/) and downloaded crates (cargo/), shared, and
# compiled code per target (target-x86/, target-arm/: the two images have different glibcs, which
# build scripts link with). Without it everything is fetched and compiled afresh; with it only what
# changed.
set -eu
cd "$(dirname "$0")"
[ $# -gt 0 ] || set -- --x86 --arm
for a in "$@"; do
	case $a in
	--x86) arch=x86 t=x86_64-unknown-linux-musl digest=sha256:48da142669b71e8a4ef9f01eec80358dd9c8b174732dd672155041fe4a0f9c2d ;;
	--arm) arch=arm t=aarch64-unknown-linux-musl digest=sha256:53a761857a806b4f73b209a15bf71eacc38a82d5a02e05b166300c4794d7ad83 ;;
	*) echo "usage: ./build.sh [--x86] [--arm]" >&2; exit 2 ;;
	esac
	mkdir -p objects
	[ -f objects/.gitignore ] || echo '*' > objects/.gitignore
	podman run --rm -v "$PWD:/src:ro" -v "$PWD/objects:/objects" -w /src \
		-e RUSTUP_HOME=/objects/rustup -e CARGO_HOME=/objects/cargo -e CARGO_TARGET_DIR=/objects/target-$arch \
		"ghcr.io/cross-rs/$t:0.2.5@$digest" sh -euc '
		export PATH=/objects/cargo/bin:$PATH
		# The C compiler links too: the arm image'"'"'s default linker is a wrapper for Rust < 1.48 that
		# traces itself to stderr, which cargo shows as a warning.
		eval "export CARGO_TARGET_$(echo "$1" | tr a-z- A-Z_)_LINKER=\$CC_$(echo "$1" | tr - _)"
		command -v rustup >/dev/null || curl -sSf https://sh.rustup.rs | sh -s -- -y -q --no-modify-path --profile minimal
		rustup -q target add "$1"
		cargo build --release --locked --target "$1"' sh "$t"
done
