#!/bin/bash
# What the lock costs Codex on Linux in a repository of 45 packages, and whether a folder that cannot be read stops it.
set -u
R=$PWD; W=$RUNNER_TEMP/probe; rm -rf "$W"; mkdir -p "$W/home/.codex" "$W/p" "$W/tmp"; export HOME=$W/home CODEX_HOME=$W/home/.codex TMPDIR=$W/tmp; cd "$W/p"
git init -q .; git config user.email a@b.c; git config user.name t
for i in $(seq 45); do mkdir -p packages/p$i/src; echo '{}' > packages/p$i/package.json; echo a > packages/p$i/src/a.js; done; echo '{}' > package.json; echo S1 > .env; echo S2 > packages/p7/.env.local; mkdir -p data/pg; echo x > data/pg/f; chmod 000 data/pg; printf '.env\n.env.*\n' > .gitignore; git add -A 2>/dev/null; git commit -qm one
printf '[projects."%s"]\ntrust_level = "trusted"\n' "$W/p" > $CODEX_HOME/config.toml
G="node $R/packages/guards-cli/guards-md.mjs"; $G init --hooks --agent codex > /dev/null
t() { local n=$1; shift; local all=(); for _ in 1 2 3 4 5 6 7; do local a=$(date +%s%N); "$@" > /dev/null 2>&1; all+=($(( ($(date +%s%N) - a) / 100000 ))); done; echo "== $n: $(printf '%s\n' "${all[@]}" | sort -n | sed -n 4p | sed 's/.$/.&/') ms"; }
t 'its own sandbox' codex sandbox -- /bin/true
$G lock --agent codex | sed -n '1,3p'; $G lock --agent codex | grep -E 'tried|NOT|not locked'
grep -c '= "deny"' .codex/config.toml; t 'with the lock, 41 places' codex sandbox -- /bin/true
cp .codex/config.toml "$W/long.toml"
# the same in two patterns for each place
python3 - <<'X'
import re
s=open('.codex/config.toml').read(); E='.[eE][nN][vV]'
def two(m):
    at,body=m.group(1),m.group(2); parts=[x for x in re.split(r',(?![^\[]*\])',body)]
    rest=[p[len(E)+1:] for p in parts if p!=E]
    rest=[r for r in rest if r]
    return '"%s%s" = "deny"\n"%s%s.{%s}" = "deny"'%(at,E,at,E,','.join(rest))
n=re.sub(r'"([^"{]*)\{(\.\[eE\]\[nN\]\[vV\][^}]*)\}" = "deny"',two,s); open('.codex/config.toml','w').write(n); print(n.count('= "deny"'),'lines in two')
X
t 'two patterns for each place' codex sandbox -- /bin/true
codex sandbox -- /bin/sh -c 'for f in .env packages/p7/.env.local; do cat $f 2>&1; done; echo S > packages/p44/.env.local; cat packages/p44/.env.local; cat packages/p3/src/a.js' 2>&1 | tr '\n' ' '; echo
cp "$W/long.toml" .codex/config.toml; t 'with the lock again' codex sandbox -- /bin/true
