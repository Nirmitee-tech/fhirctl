#!/bin/sh
# Times the fast suite (go test -count=1 ./...) and prints each run's wall
# clock time and the median. It measures this machine at this moment only:
# the load on the machine moves the number, so record the machine, the date
# and the run count next to any figure you keep.
#
# Usage: scripts/time-fast-suite.sh [runs] [extra go test flags, e.g. -race]
set -eu
runs=${1:-1}
[ $# -gt 0 ] && shift
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
i=1
while [ "$i" -le "$runs" ]; do
	# time -p is POSIX and prints "real <seconds>" on stderr.
	if ! { /usr/bin/time -p go test -count=1 "$@" ./... >/dev/null; } 2>"$tmp.err"; then
		cat "$tmp.err" >&2
		echo "fast suite failed on run $i; no time recorded" >&2
		exit 1
	fi
	t=$(awk '/^real/ {print $2}' "$tmp.err")
	echo "run $i: ${t} s wall"
	echo "$t" >>"$tmp"
	i=$((i + 1))
done
rm -f "$tmp.err"
sort -n "$tmp" | awk '{a[NR]=$1} END {m = (NR % 2) ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2; printf "median of %d run(s): %.1f s wall\n", NR, m}'
echo "go test -count=1 $* ./... on $(uname -s) $(uname -m), $(date -u +%Y-%m-%d)"
