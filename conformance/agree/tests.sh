#!/bin/bash
# The tests of one language's own package, and the shared cases counted: bash conformance/agree/tests.sh <language>
# Every test runs, also after one has failed, and the end says which did.
set -uo pipefail
cd "$(dirname "$0")/../.."
cases="$(node conformance/count.mjs)"
python="$(command -v python || command -v python3)"; failed=()
try() { local name="$1"; shift; echo "::group::$name"; "$@"; local code=$?; echo "::endgroup::"; if [ $code -eq 0 ]; then echo "right: $name"; else echo "WRONG ($code): $name"; failed+=("$name"); fi; }
shared() { local out; out="$("$@" 2>&1)"; echo "$out" | tail -n 25; echo "$out" | grep -q "CONFORMANCE PASS: $cases checks"; }
rust() { (cd packages/guards-rs && "$@"); }
java() { (cd packages/guards-md-java && "$@"); }
# A text with letters of other scripts goes through the command as it is, apart from what is taken out.
elixir_pipe() { [ "$(printf 'Ключ 🌿 alice@company.org\n' | elixir_package guards.redact)" = 'Ключ 🌿 [EMAIL]' ]; }
# The first example of the README prints what stands below it.
elixir_readme() {
  node -e 'const fs = require("fs"), at = "packages/guards-ex/"; const [, code, out] = /```elixir\n([\s\S]*?)\n```\s+```text\n([\s\S]*?)\n```/.exec(fs.readFileSync(at + "README.md", "utf8").replace(/\r\n/g, "\n")); fs.writeFileSync(at + "readme.exs", code + "\n"); fs.writeFileSync(at + "readme.txt", out + "\n")'
  elixir_package run readme.exs | tr -d '\r' | diff - packages/guards-ex/readme.txt; local code=$?
  rm -f packages/guards-ex/readme.exs packages/guards-ex/readme.txt; return $code
}
elixir_package() { (cd packages/guards-ex && MIX_ENV=test mix "$@"); }
case "$1" in
  javascript)
    try "the $cases shared cases" shared node packages/guards-cli/guards-md.mjs verify-conformance ;;
  python)
    try "the $cases shared cases" shared "$python" packages/guards-md-py/guards_md.py verify-conformance
    try "the package's own tests" "$python" -m unittest discover -s packages/guards-md-py -p 'test_*.py' ;;
  ruby)
    try "the $cases shared cases" shared ruby packages/guards-rb/exe/guards-md verify-conformance
    try "the package's own tests" ruby packages/guards-rb/test_guards_md.rb ;;
  elixir)
    try "the formatting" elixir_package format --check-formatted
    try "compile without warnings" elixir_package compile --warnings-as-errors
    try "the package's own tests" elixir_package test
    try "a text through the command" elixir_pipe
    try "the first example of the README" elixir_readme
    try "the $cases shared cases" shared elixir_package guards.verify_conformance --fixtures ../../conformance/guards-md-v1/fixtures.json ;;
  php)
    try "the $cases shared cases and the package's own tests" shared php packages/guards-php/test_guards.php ;;
  cpp)
    built="$(mktemp -d)" || exit 1
    end=""
    case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) built="$(cygpath -m "$built")"; end=".exe";; esac
    try "configure C++" cmake -S packages/guards-cpp -B "$built" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE="$built" -DGUARDS_WARNINGS_ARE_ERRORS=ON
    try "build C++" cmake --build "$built" --config Release --parallel 2
    try "the $cases shared cases" shared "$built/guards-md$end" verify-conformance
    try "the package's own tests" ctest --test-dir "$built" -C Release --output-on-failure ;;
  go)
    try "go vet" go vet ./...
    try "the package's own tests" go test ./... -count=1
    try "the $cases shared cases" shared go run ./cmd/guards-md verify-conformance ;;
  rust)
    try "the package's own tests" rust cargo test --workspace --no-fail-fast
    try "the $cases shared cases" shared rust cargo run -q -p guards-md -- verify-conformance --fixtures ../../conformance/guards-md-v1/fixtures.json
    try "clippy" rust cargo clippy --workspace --all-targets -- -D warnings
    try "the formatting" rust cargo fmt --all -- --check ;;
  java)
    try "the package's own tests" java mvn -B -ntp verify
    try "the $cases shared cases" shared java sh -c 'command java -jar "$(ls target/guards-md-*.jar | grep -v "sources\|javadoc" | head -1)" verify-conformance' ;;
  dotnet)
    try "the $cases shared cases and the package's own tests" dotnet run --project packages/guards-dotnet/Guards.Md.Tests/Guards.Md.Tests.csproj -c Release ;;
  *) echo "No such language: $1" >&2; exit 2 ;;
esac
if [ ${#failed[@]} -gt 0 ]; then echo "$1: ${#failed[@]} wrong: $(printf '%s; ' "${failed[@]}")"; exit 1; fi
echo "$1: all right"
