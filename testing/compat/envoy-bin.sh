#!/bin/sh
# Usage: ENVOY_BIN=$(testing/compat/envoy-bin.sh) cargo test -p hcm_v2_compat
#
# Prints the path of an Envoy built from the fork's checkout, for the compat suite and the bench.
# Building Envoy takes much longer than anything here, and is needed only when what Envoy is
# built from changes, which a change to HCM v2 or a bump of it in the fork's test is not: the
# binary is kept by the trees of the fork's `source`, `envoy`, `api` and `bazel` directories and
# its build files, and built with Bazel only when there is none for them.
#
#   ENVOY_SRC          the fork's checkout; ~/envoy by default.
#   ENVOY_BAZEL_FLAGS  more flags for `bazel build`; what a machine always needs goes to the
#                      checkout's user.bazelrc.
#   HCMV2_CACHE        where the binaries are kept; ~/.cache/hcmv2/envoy by default.
set -eu
src=${ENVOY_SRC:-$HOME/envoy}
cache=${HCMV2_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/hcmv2/envoy}
built_from="source envoy api bazel"
if [ -n "$(git -C "$src" status --porcelain -- $built_from)" ]; then
	# Changes that are not committed have no tree to keep a binary by: Bazel decides what to build.
	key=uncommitted
else
	# The pin of HCM v2 in MODULE.bazel changes with every bump and is not built into Envoy.
	key=$({
		for dir in $built_from; do git -C "$src" rev-parse "HEAD:$dir"; done
		git -C "$src" show HEAD:.bazelrc HEAD:.bazelversion
		git -C "$src" show HEAD:MODULE.bazel | sed '/name = "hcm_v2"/,/^)/d'
	} | sha256sum | cut -c1-16)
fi
bin=$cache/$key/envoy-static
if [ "$key" = uncommitted ] || [ ! -x "$bin" ]; then
	(cd "$src" && bazel build -c opt ${ENVOY_BAZEL_FLAGS:-} //source/exe:envoy-static) >&2
	mkdir -p "$cache/$key"
	cp -L "$src/bazel-bin/source/exe/envoy-static" "$bin.tmp"
	mv "$bin.tmp" "$bin"
fi
echo "$bin"
