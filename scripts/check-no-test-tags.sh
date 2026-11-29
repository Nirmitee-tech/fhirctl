#!/bin/sh
# Fails if any Go binary under DIR was built with the test-only build tag
# gatewayfake (fake OS seams for tests). The release job runs it on every
# binary before anything is published.
# Usage: check-no-test-tags.sh DIR
set -u
dir=${1:?usage: check-no-test-tags.sh DIR}
found=0 bad=0
for f in $(find "$dir" -type f \( -name fhirctl -o -name fhirctl.exe \)); do
  found=$((found + 1))
  info=$(go version -m "$f") || { echo "FAIL $f: not a Go binary"; bad=1; continue; }
  if printf '%s\n' "$info" | grep -q gatewayfake; then echo "FAIL $f: built with the test-only tag gatewayfake"; bad=1
  else echo "ok   $f"; fi
done
[ "$found" -gt 0 ] || { echo "FAIL no fhirctl binary under $dir"; exit 1; }
exit "$bad"
