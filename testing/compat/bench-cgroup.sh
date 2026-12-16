#!/bin/sh
# Usage: bench-cgroup.sh <Envoy's CPUs> <the load's CPUs> <command>...
#
# Runs the command in a cgroup v2 group of its own, for `many_workers` in tests/bench.rs:
# /sys/fs/cgroup/hcm_v2_bench/load has the load's CPUs and runs the command, the bench and the
# backend, and Envoy runs in /sys/fs/cgroup/hcm_v2_bench/envoy, which has Envoy's CPUs. The groups
# are delegated to the caller, so that the bench moves Envoy into its group, and are removed after.
# It takes sudo. For example:
#
#   ./bench-cgroup.sh 8-15 16-47 env HCM_PROFILE=release ENVOY_BIN=path/to/envoy \
#     cargo test --release -p hcm_v2_compat --test bench many_workers -- --ignored --nocapture
set -eu
if [ $# -lt 3 ]; then
	sed -n '2,3p' "$0" >&2
	exit 2
fi
envoy_cpus=$1
load_cpus=$2
shift 2
root=/sys/fs/cgroup/hcm_v2_bench
sudo mkdir -p "$root/envoy" "$root/load"
echo "+cpuset +cpu" | sudo tee "$root/cgroup.subtree_control" >/dev/null
mems=$(cat /sys/fs/cgroup/cpuset.mems.effective)
for group in envoy load; do
	echo "$mems" | sudo tee "$root/$group/cpuset.mems" >/dev/null
done
echo "$envoy_cpus" | sudo tee "$root/envoy/cpuset.cpus" >/dev/null
echo "$load_cpus" | sudo tee "$root/load/cpuset.cpus" >/dev/null
sudo chown -R "$(id -u):$(id -g)" "$root"
status=0
# The shell moves itself into the load's group, and the command takes its place.
BENCH_CGROUP=$root sh -c 'echo $$ | sudo tee "$0/load/cgroup.procs" >/dev/null && exec "$@"' \
	"$root" "$@" || status=$?
sudo rmdir "$root/envoy" "$root/load" "$root" ||
	echo "bench-cgroup.sh: $root is still in use" >&2
exit "$status"
