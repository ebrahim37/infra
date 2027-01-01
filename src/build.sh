#!/bin/sh
# release builds of infra (static musl) into objects/target-<arch>/<target>/release/infra
# cargo runs in cross-rs's image for the target (https://github.com/cross-rs/cross), which holds
# that target's C toolchain (aws-lc is C), so even arm64 builds natively, without emulation
# rust comes from rustup, inside the container
# usage: ./build.sh [--x86] [--arm] [--publish]   (both architectures when neither is given)
# --publish also replaces the release `latest` of <token's user>/infra with them and SHA256SUMS,
# tagged at HEAD, using objects/github.token, a classic GitHub token with only public_repo
# objects/ is the cache: the rust toolchain (rustup/) and crates (cargo/), shared, and compiled code
# per target (target-x86/, target-arm/: the two images have different glibcs, which build scripts
# link with)
set -eu
cd "$(dirname "$0")"

archs='' publish=''
for a in "$@"; do
	case $a in
	--x86 | --arm) archs="$archs ${a#--}" ;;
	--publish) publish=1 ;;
	*) echo "usage: ./build.sh [--x86] [--arm] [--publish]" >&2; exit 2 ;;
	esac
done
archs=${archs:-x86 arm}

target() {
	case $1 in
	x86) t=x86_64-unknown-linux-musl digest=sha256:48da142669b71e8a4ef9f01eec80358dd9c8b174732dd672155041fe4a0f9c2d ;;
	arm) t=aarch64-unknown-linux-musl digest=sha256:53a761857a806b4f73b209a15bf71eacc38a82d5a02e05b166300c4794d7ad83 ;;
	esac
}

# the header goes through stdin so the token stays out of the process list
api() {
	printf 'Authorization: Bearer %s\n' "$token" | curl -fsS -H @- -H 'Accept: application/vnd.github+json' "$@"
}

# first, so a token put there is ignored even before a build
mkdir -p objects
[ -f objects/.gitignore ] || echo '*' > objects/.gitignore

if [ "$publish" ]; then
	[ -s objects/github.token ] || { echo "--publish needs a classic GitHub token with public_repo in src/objects/github.token" >&2; exit 1; }
	token=$(tr -d '[:space:]' <objects/github.token)
	owner=$(api https://api.github.com/user | grep -o '"login": *"[^"]*"' | head -n 1 | cut -d '"' -f 4)
	[ "$owner" ] || { echo "GitHub did not accept src/objects/github.token" >&2; exit 1; }
	[ -z "$(git status --porcelain -- .)" ] || { echo "--publish needs src/ committed" >&2; exit 1; }
	commit=$(git rev-parse HEAD)
	git branch -r --contains "$commit" | grep -q . || { echo "--publish needs HEAD pushed" >&2; exit 1; }
fi

for arch in $archs; do
	target "$arch"
	podman run --rm -v "$PWD:/src:ro" -v "$PWD/objects:/objects" -w /src \
		-e RUSTUP_HOME=/objects/rustup -e CARGO_HOME=/objects/cargo -e CARGO_TARGET_DIR=/objects/target-$arch \
		"ghcr.io/cross-rs/$t:0.2.5@$digest" sh -euc '
		export PATH=/objects/cargo/bin:$PATH
		# the C compiler links too: the arm image'"'"'s default linker is a wrapper for rust < 1.48 that
		# traces itself to stderr, which cargo shows as a warning
		eval "export CARGO_TARGET_$(echo "$1" | tr a-z- A-Z_)_LINKER=\$CC_$(echo "$1" | tr - _)"
		command -v rustup >/dev/null || curl -sSf https://sh.rustup.rs | sh -s -- -y -q --no-modify-path --profile minimal
		rustup -q target add "$1"
		cargo build --release --locked --target "$1"' sh "$t"
done

[ "$publish" ] || exit 0
repo=repos/$owner/infra
# deleted first, so the tag moves to HEAD
id=$(api "https://api.github.com/$repo/releases/tags/latest" 2>/dev/null | grep -o '"id": *[0-9]*' | head -n 1 | grep -o '[0-9]*$') || true
[ -z "$id" ] || api -X DELETE "https://api.github.com/$repo/releases/$id"
api -X DELETE "https://api.github.com/$repo/git/refs/tags/latest" 2>/dev/null || true
# a release's own id comes before its author's
id=$(api -X POST "https://api.github.com/$repo/releases" \
	-d "{\"tag_name\":\"latest\",\"target_commitish\":\"$commit\",\"name\":\"latest\",\"body\":\"Built from $commit\"}" |
	grep -o '"id": *[0-9]*' | head -n 1 | grep -o '[0-9]*$')
sums=objects/SHA256SUMS
: >"$sums"
for arch in $archs; do
	target "$arch"
	name=infra-${t%%-*}
	api -X POST -H 'Content-Type: application/octet-stream' --data-binary "@objects/target-$arch/$t/release/infra" \
		"https://uploads.github.com/$repo/releases/$id/assets?name=$name" >/dev/null
	echo "$(sha256sum <"objects/target-$arch/$t/release/infra" | cut -d ' ' -f 1)  $name" >>"$sums"
done
api -X POST -H 'Content-Type: text/plain' --data-binary "@$sums" \
	"https://uploads.github.com/$repo/releases/$id/assets?name=SHA256SUMS" >/dev/null
echo "published https://github.com/$owner/infra/releases/tag/latest"
