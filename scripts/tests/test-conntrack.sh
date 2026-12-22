#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
test_dir="$(mktemp -d /tmp/iptables-conntrack-tests.XXXXXX)"
trap 'rm -rf -- "$test_dir"' EXIT
ulimit -c 0
cd "$test_dir"

flags=(-std=c++11 -g)
if [[ "${SANITIZE:-0}" == 1 ]]; then
    flags+=(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
fi
# The full test runner installs these native development dependencies.
read -r -a nl_cflags <<< "$(pkg-config --cflags libnl-3.0)"
read -r -a nl_libs <<< "$(pkg-config --libs libnl-3.0)"
"${CXX:-c++}" "${flags[@]}" "${nl_cflags[@]}" ${CPPFLAGS:-} \
    "$repo_root/ipthelper/test/conntrack_test.cpp" "${nl_libs[@]}" ${LDFLAGS:-} \
    -o "$test_dir/conntrack-tests"
"$test_dir/conntrack-tests"
