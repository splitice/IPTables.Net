#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
test_dir="$(mktemp -d /tmp/iptables-commandline-tests.XXXXXX)"
trap 'rm -rf -- "$test_dir"' EXIT
ulimit -c 0
cd "$test_dir"

flags=(-std=c99 -Wall -Wextra -Werror -pedantic -g)
if [[ "${SANITIZE:-0}" == 1 ]]; then
    flags+=(-fsanitize=address,undefined -fno-omit-frame-pointer)
fi
"${CC:-cc}" "${flags[@]}" -I"$repo_root/ipthelper" \
    "$repo_root/ipthelper/commandline.c" "$repo_root/ipthelper/test/commandline_test.c" \
    -o "$test_dir/commandline-tests"
"$test_dir/commandline-tests"
