#!/bin/bash
# Has one language answer every line: bash conformance/agree/run.sh <language> <folder with the lines> <folder for the answers>
# The languages: javascript python ruby elixir php go rust java dotnet cpp. What a language needs to be built is built first.
set -euo pipefail
lines="$(cd "$2" && pwd)"; mkdir -p "$3"; answers="$(cd "$3" && pwd)"
cd "$(dirname "$0")/../.."
built="$(mktemp -d)"; end=""; part=":"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) end=".exe"; part=";"; built="$(cygpath -m "$built")";; esac
case "$1" in
  javascript) ask=(node conformance/agree/answer.mjs) ;;
  python) ask=("$(command -v python || command -v python3)" conformance/agree/answer.py) ;;
  ruby) ask=(ruby conformance/agree/answer.rb) ;;
  elixir)
    cd packages/guards-ex
    export MIX_ENV=test
    mix compile
    ask=(mix run --no-compile --no-start ../../conformance/agree/answer.exs) ;;
  php) ask=(php conformance/agree/answer.php) ;;
  cpp)
    cmake -S conformance/agree/cpp -B "$built" -DCMAKE_BUILD_TYPE=Release -DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE="$built"
    cmake --build "$built" --config Release --parallel 2
    ask=("$built/agree$end") ;;
  go) go build -o "$built/agree$end" ./conformance/agree/go; ask=("$built/agree$end") ;;
  rust) cargo build -q --release -p guards --example agree --manifest-path packages/guards-rs/Cargo.toml; ask=("packages/guards-rs/target/release/examples/agree$end") ;;
  dotnet) dotnet build conformance/agree/dotnet -c Release -o "$built" --nologo -v quiet; ask=(dotnet "$built/Agree.dll") ;;
  java) (cd packages/guards-md-java && { [ -d target/classes ] || mvn -B -ntp -q -DskipTests package; } && javac -cp target/classes -d target/agree ../../conformance/agree/java/Agree.java)
    ask=(java -cp "packages/guards-md-java/target/classes${part}packages/guards-md-java/target/agree" md.guards.Agree) ;;
  *) echo "No such language: $1" >&2; exit 2 ;;
esac
for name in parse probes merge lower match fmatch mmatch; do
  if [ "$1" = elixir ]; then "${ask[@]}" "$lines/$name.txt" "$answers/$name.txt"; else "${ask[@]}" < "$lines/$name.txt" > "$answers/$name.txt"; fi
done
echo "$1 answered $(cat "$answers"/*.txt | wc -l | tr -d ' ') lines"
