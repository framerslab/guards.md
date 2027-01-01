#!/usr/bin/env python3
"""Files written by hand where two readers could differ: quotes, blanks, numbers, line ends. Writes probes.txt into the folder it is given."""
import json, sys
H = '---\nguards_spec: "1.0"\n'
def d(body):  # body lines after guards_spec
    return H + body + "\n---\n"
P = [
 # quotes
 d('deny_paths:\n  - "a"b"'), d('deny_paths:\n  - ".env", "*.pem"'), d("deny_paths:\n  - 'a'b'"), d("deny_paths:\n  - '.env' '*.pem'"),
 d('deny_paths: ["a"b"]'), d('deny_paths: ["a" "b"]'), d("deny_paths:\n  - '''"), d("deny_paths:\n  - ''''"), d('deny_paths:\n  - "a\\\\"'),
 d('deny_paths:\n  - "a\\"b"'), d('issuer: "a\\nb"'), d('issuer: "a\\\\\\"b"'), d("issuer: 'it''s'"), d('issuer: "a\\"'), d('issuer: "'), d("issuer: '"),
 d('issuer: "a" "b"'), d("issuer: 'a' 'b'"), d('issuer: "a"b"'), d("issuer: 'a'b'"), d('mode: "enforce"x"'), d('mode: "dry-run" "'),
 # nested lists, question mark
 d('deny_paths:\n  - - .env'), d('deny_paths:\n  - ? x'), d('issuer: - x'), d('issuer: ? x'), d('deny_paths: [- x]'), d('deny_paths: [? x]'),
 d('deny_paths:\n  - -'), d('deny_paths:\n  - --'), d('deny_paths:\n  - -x'), d('deny_paths:\n  -x'),
 # special first characters
 d('deny_paths:\n  - %x'), d('deny_paths:\n  - `x`'), d('deny_paths:\n  - ,x'), d('deny_paths:\n  - ]x'), d('deny_paths:\n  - }x'), d('deny_paths:\n  - @x'),
 d('deny_paths:\n  - [id]'), d('deny_paths:\n  - "[id]"'), d('deny_paths:\n  - app/[id]/key'), d('deny_paths: [app/[id]/key]'), d('deny_paths: ["app/[id]/key"]'),
 d('issuer: @x'), d('issuer: `x`'), d('issuer: %x'), d('issuer: {x}'), d('issuer: [x]'), d('issuer: [x'), d('issuer: !x'), d('issuer: "!x"'),
 d('redaction:\n  allowlist:\n    - !x'), d('redaction:\n  allowlist:\n    - "!x"'), d('redaction:\n  allowlist: [!x]'), d('redaction:\n  allowlist:\n    - *x'),
 # words that are not texts, with letters that fold to ASCII
 d('deny_paths:\n  - falſe'), d('deny_paths:\n  - .ınf'), d('deny_paths:\n  - .İnf'), d('deny_paths:\n  - nuLL'), d('deny_paths:\n  - TRUE'),
 d('deny_paths:\n  - \u212a'), d('issuer: falſe'), d('issuer: .ınf'), d('deny_paths:\n  - 0x1\u212a'), d('deny_paths:\n  - -.ınf'), d('deny_paths:\n  - .NaN'),
 d('deny_paths:\n  - off'), d('deny_paths:\n  - yes'), d('deny_paths:\n  - no'), d('deny_paths:\n  - 1.0.0'), d('deny_paths:\n  - 1.'), d('deny_paths:\n  - 1e'),
 d('deny_paths:\n  - 0x'), d('deny_paths:\n  - 0o8'), d('deny_paths:\n  - +.inf'), d('deny_paths:\n  - 1e5'), d('deny_paths:\n  - 1E5'), d('deny_paths:\n  - 0XFF'),
 d('deny_paths:\n  - ١٢٣'), d('deny_paths:\n  - １２３'),
 # numbers and booleans in settings
 d('redaction:\n  holdback_chars: ١٢٨'), d('redaction:\n  holdback_chars: １２８'), d('redaction:\n  holdback_chars: 0128'), d('redaction:\n  holdback_chars: 128.0'),
 d('redaction:\n  holdback_chars: +128'), d('redaction:\n  holdback_chars: "128"'), d('redaction:\n  holdback_chars: 99999999999999999999'),
 d('redaction:\n  holdback_chars: 64'), d('redaction:\n  holdback_chars: 63'), d('redaction:\n  holdback_chars: 1024'), d('redaction:\n  holdback_chars: 1025'),
 d('redaction:\n  max_token_chars: 64'), d('redaction:\n  max_token_chars: 16385'), d('redaction:\n  max_block_chars: 255'), d('redaction:\n  max_block_chars: 65536'),
 d('premise_guard:\n  min_confidence: -0'), d('premise_guard:\n  min_confidence: -0.0'), d('premise_guard:\n  min_confidence: 1'), d('premise_guard:\n  min_confidence: 1.0'),
 d('premise_guard:\n  min_confidence: 1.'), d('premise_guard:\n  min_confidence: .5'), d('premise_guard:\n  min_confidence: "0.5"'), d('premise_guard:\n  min_confidence: 00.5'),
 d('premise_guard:\n  min_confidence: 0.5 # c'), d('premise_guard:\n  min_confidence: ٠.٥'), d('premise_guard:\n  min_confidence: 1.0000000000000000001'),
 d('premise_guard:\n  min_confidence: 0.99999999999999999999'), d('premise_guard:\n  min_confidence: 1e0'), d('premise_guard:\n  min_confidence: [0.5]'),
 d('anti_gaslighting:\n  min_confidence: -0'), d('premise_guard:\n  min_confidence: 1.00000000000000000000000000001'),
 d('redaction:\n  enabled: "true"'), d('redaction:\n  enabled: True'), d('redaction:\n  enabled: yes'), d('allow_subdir_relax: "false"'),
 # the long denylist entry
 d('redaction:\n  denylist: ["' + "y" * 2100 + '"]'), d('redaction:\n  max_token_chars: 64\n  denylist: ["' + "y" * 70 + '"]'),
 d('redaction:\n  denylist: ["' + "y" * 70 + '"]\n  max_token_chars: 64'), d('redaction:\n  denylist: ["' + "é" * 2048 + '"]'),
 d('redaction:\n  allowlist: ["' + "y" * 2100 + '"]'), d('redaction:\n  denylist: ["' + "\U0001F600" * 1500 + '"]'),
 # the colon
 d('deny_paths:[]'), d('mode:dry-run'), d('deny_paths:["x"]'), d('boundaries:\n  tool_call:off'), d('boundaries:{}'), d('redaction:{}'),
 d('redaction:\n  vault_allow_tools:\n    billing:lookup: [email]'), d('redaction:\n  vault_allow_tools:\n    "billing:lookup": [email]'),
 d('redaction:\n  vault_allow_tools:\n    "a: b": [email]'), d('redaction:\n  vault_allow_tools:\n    a: b: [email]'), d('redaction:\n  vault_allow_tools:\n    "a": [email]'),
 d('"mode": dry-run'), d("'mode': dry-run"), d('mode : dry-run'), d('mode  :  dry-run'), d('"mode" : dry-run'), d('mode:: dry-run'), d('mode: : dry-run'),
 d('$schema: https://www.guards.md/schemas/guards-v1.schema.json'), d('"$schema": "https://www.guards.md/schemas/guards-v1.schema.json"'),
 d('$schema:https://x'), d('issuer: a:b'), d('issuer: a: b'), d('issuer: a:'), d('issuer: "a: b"'), d('issuer: :a'), d('issuer: :'),
 d('http://x: y'), d('mode:'), d('mode: '), d(':'), d(': x'), d('mode'), d('"mode"'), d('mode: dry-run: x'),
 # white space that is not a space
 d('deny_paths:\n  - secret\u00a0'), d('deny_paths:\n  - \u00a0secret'), d('deny_paths:\n  - "secret"\u00a0'), d('deny_paths:\n  - secret\u3000'),
 d('deny_paths:\n  - secret\u0000'), d('deny_paths:\n  - \u0000secret'), d('deny_paths:\n  - secret\u000c'), d('deny_paths:\n  - secret\u000b'),
 d('deny_paths:\n  - secret\u001f'), d('deny_paths:\n  - secret\u0085'), d('deny_paths:\n  - secret\u2028'), d('deny_paths:\n  - secret\ufeff'),
 d('deny_paths:\n  - secret\u200b'), d('deny_paths:\n  -\u00a0secret'), d('deny_paths:\n\u00a0\u00a0- secret'), d('deny_paths:\u00a0[]'),
 d('deny_paths: []\u00a0# c'), d('deny_paths: [] \u00a0# c'), d('deny_paths: []\u00a0'), d('mode: dry-run\u00a0'), d('mode: dry-run\u0000'), d('mode: dry-run\u000c'),
 d('mode: dry-run\u001f'), d('mode: dry-run\u000c# c'), d('mode: dry-run\u000b# c'), d('mode: dry-run\u001f# c'), d('mode: dry-run\u00a0# c'),
 d('mode: dry-run\u2028# c'), d('mode: dry-run\u3000# c'), d('mode: dry-run\r# c'), d('\u00a0mode: dry-run'), d('\u3000mode: dry-run'), d('mode:\u00a0dry-run'),
 d('mode:\u3000dry-run'), d('deny_paths: [\u00a0"x"\u00a0]'), d('deny_paths: ["\u00a0"]'), d('deny_paths:\n  - "\u00a0"'), d('deny_paths:\n  - "\u0000"'),
 d('deny_paths:\n  - "\u3000 "'), d('\u000cmode: dry-run'), d('mode: dry-run\n\u00a0'), d('mode: dry-run\n\u000c'), d('mode: dry-run\n\u0000'), d('mode: dry-run\n\u001f'),
 # lone CR
 '---\nguards_spec: "1.0" #\rdeny_paths: []\n---\n', '---\nguards_spec: "1.0"\n# note\rdeny_paths: []\n---\n', '---\nguards_spec: "1.0"\ndeny_paths: [".env"] #\rmode: dry-run\n---\n',
 '---\rguards_spec: "1.0"\r---\r', '---\r\nguards_spec: "1.0"\r\n---\r\n', '---\r\r\nguards_spec: "1.0"\r\r\n---\r\r\n', '---\nguards_spec: "1.0"\n---\r',
 '---\nguards_spec: "1.0"\r\r\n---\n', '---\nguards_spec: "1.0"\n#\r---\rdeny_paths: []\n---\n', '---\nguards_spec: "1.0"\n\r---\n',
 '---\n\rguards_spec: "1.0"\n---\n', '---\nguards_spec: "1.0"\ndeny_paths:\n  - "a"\r  - "b"\n---\n',
 # first and last line
 '\ufeff---\nguards_spec: "1.0"\n---\n', '\ufeff\ufeff---\nguards_spec: "1.0"\n---\n', '---\nguards_spec: "1.0"\n---', '---\nguards_spec: "1.0"\n--- \n',
 '--- \nguards_spec: "1.0"\n---\n', '---\nguards_spec: "1.0"\n\ufeff---\n', '---\n\ufeffguards_spec: "1.0"\n---\n', '\n---\nguards_spec: "1.0"\n---\n',
 '---\nguards_spec: "1.0"\n---\n---\ndeny_paths: []\n---\n', '---\n---\n', '---', '', '---\n', '\ufeff', '---\nguards_spec: "1.0"\n...\n', ' ---\nguards_spec: "1.0"\n---\n',
 '---\nguards_spec: "1.0"\n ---\n', '---\nguards_spec: "1.0"\n  ---\n---\n', '---\nguards_spec: "1.0"\ndeny_paths:\n  - ---\n---\n', '---\nguards_spec: "1.0"\n- ---\n---\n',
 '---\nguards_spec: "1.0"\ndeny_paths:\n---\n', '---\nguards_spec: "1.0"\n---\n\tbody with a tab\n', '---\nguards_spec: "1.0"\n# \t tab in a comment\n---\n',
 # version
 '---\nguards_spec: 1.0\n---\n', "---\nguards_spec: '1.0'\n---\n", '---\nguards_spec: "1.1"\n---\n', '---\nguards_spec: 1.10\n---\n', '---\nguards_spec: 1\n---\n',
 '---\nguards_spec: "1.0"\nguards_spec: "1.0"\n---\n', '---\nmode: enforce\n---\n', '---\nguards_spec: 1.0 # v\n---\n', '---\nguards_spec: "1.0"# v\n---\n',
 '---\nguards_spec: 1.0#v\n---\n', '---\nguards_spec: " 1.0"\n---\n', '---\nguards_spec: 1.0.\n---\n', '---\nguards_spec: +1.0\n---\n', '---\nguards_spec: [1.0]\n---\n',
 '---\nguards_spec: "1.0" x\n---\n', '---\nguards_spec: "1.0""1.0"\n---\n', '---\nguards_spec: 1.0\u00a0\n---\n', '---\nguards_spec: !!str 1.0\n---\n',
 '---\nguards_spec: &v 1.0\n---\n', '---\nguards_spec: *v\n---\n', '---\nguards_spec: |\n  1.0\n---\n', '---\nguards_spec: >1.0\n---\n', '---\nguards_spec: {}\n---\n',
 '---\nguards_spec: @1.0\n---\n', '---\nguards_spec: `1.0`\n---\n', '---\nguards_spec: "1.0\\"\n---\n', '---\nGUARDS_SPEC: "1.0"\n---\n', '---\nguards_spec: １.０\n---\n',
 # indentation
 d('deny_paths:\n- x'), d('deny_paths:\n    - x'), d('deny_paths:\n   - x'), d('deny_paths:\n  - x\n   - y'), d('deny_paths:\n  - x\n - y'), d(' mode: dry-run'), d('  mode: dry-run'),
 d('boundaries:\n    input: off'), d('boundaries:\n   input: off'), d('boundaries:\n input: off'), d('boundaries:\n  input: off\n    tool_call: off'),
 d('boundaries:\n  input: off\n mode: dry-run'), d('redaction:\n  presets:\n  - pii'), d('redaction:\n  presets:\n      - pii'), d('redaction:\n  presets:\n    - pii\n  - pii'),
 d('redaction:\n  vault_allow_tools:\n    t:\n      - a\n    u: [b]'), d('redaction:\n  vault_allow_tools:\n    t:\n    - a'), d('redaction:\n  vault_allow_tools:\n    t:\n        - a'),
 d('redaction:\n  vault_allow_tools:\n    t:\n      - a\n      u: [b]'), d('redaction:\n  vault_allow_tools:\n    t:\n      x: [b]'), d('redaction:\n  vault_allow_tools:\n  t: [a]'),
 d('redaction:\n  vault_allow_tools:\n      t: [a]'), d('redaction:\n  vault_allow_tools:\n    t: a'), d('redaction:\n  vault_allow_tools:\n    t: {}'), d('redaction:\n  vault_allow_tools:\n    t:'),
 d('redaction:\n  vault_allow_tools: []'), d('redaction:\n  vault_allow_tools:\n    - t'), d('redaction:\n  vault_allow_tools:\n    t: [a]\n    t: [b]'),
 d('redaction:\n  vault_allow_tools:\n    t: [true]'), d('redaction:\n  vault_allow_tools:\n    t:\n      - true'), d('redaction:\n  vault_allow_tools:\n    true: [a]'),
 d('redaction:\n  vault_allow_tools:\n    1: [a]'), d('redaction:\n  vault_allow_tools:\n    deny_paths: [a]'), d('redaction:\n  vault_allow_tools:\n    t: ["!a", "{b}", "..", "*"]'),
 d('redaction:\n  vault_allow_tools:\n    t:\n      - "!a"\n      - ".."'), d('redaction:\n  vault_allow_tools:\n    "": [a]'), d('redaction:\n  vault_allow_tools:\n    " ": [a]'),
 d('redaction:\n  vault_allow_tools:\n    t:\n      - a\n  enabled: true'), d('redaction:\n  vault_allow_tools:\n  enabled: true'), d('redaction:\n  vault_allow_tools:\n    t:\n  enabled: true'),
 d('redaction:\n  presets:\n  enabled: true'), d('redaction:\n  presets:\n    - pii\n\n    - secrets'), d('redaction:\n  presets:\n    - pii\n# c\n    - secrets'),
 d('redaction:\n  presets:\n    - pii\n      # c\n    - secrets'), d('redaction:\n\n  enabled: true'), d('redaction:\n# c\n  enabled: true'), d('redaction:\n  # only a comment'),
 d('redaction:'), d('redaction:\nmode: enforce'), d('boundaries:\n  input:\n  tool_call: off'), d('boundaries:\n  input:\n    - off'), d('mode:\n  - enforce'), d('mode:\n  enforce'),
 d('deny_paths:\n  x: y'), d('deny_paths:\n  - x\n  y: z'), d('deny_paths: [x]\n  - y'), d('deny_paths: []\n  - y'), d('boundaries: {}\n  input: off'), d('redaction: {}\n  enabled: true'),
 d('$schema:\n  - x'), d('issuer:\n  x: y'), d('issuer:\n  - x'), d('premise_guard:\n  enabled:\n    - true'),
 # both places, old keys
 d('deny_paths: [a]\npii_redaction:\n  deny_paths: [b, a]'), d('pii_redaction:\n  deny_paths: [b, a]\ndeny_paths: [a]'), d('redaction:\n  deny_paths: [b]'),
 d('deny_paths: [a]\nredaction:\n  deny_paths: [b]'), d('pii_redaction:\n  deny_paths: []'), d('pii_redaction:\n  deny_paths:\n    - b'), d('pii_redaction:\n  deny_paths:'),
 d('redaction:\n  enabled: true\npii_redaction:\n  enabled: true'), d('pii_redaction: {}\nredaction: {}'), d('premise_guard: {}\nanti_gaslighting: {}'),
 d('pii_redaction:\n  deny_paths: [a]\n  deny_paths: [b]'), d('deny_paths: [a]\ndeny_paths: [b]'), d('deny_paths: [a, a, A, ./a, /a, a/, "a"]'), d('deny_paths: [./a, /a]'),
 d('boundaries:\n  memory_write: verify_and_redact'), d('boundaries:\n  input: verify_and_redact'), d('boundaries:\n  tool_call: verify_and_redact'), d('boundaries:\n  input: block_secrets'),
 d('issuer: x\nstandard: y\nlicense: z\npreset: custom\nallow_subdir_relax: true'), d('preset: default'), d('issuer: ""'), d('issuer: " "'), d('issuer:'), d('issuer: 1'),
 d('issuer: true'), d('issuer: ~'), d('issuer: null'), d('issuer: off'), d('preset: "custom"'), d('premise_guard:\n  revisions: deny\n  fail_open: false\n  cue_gate: false\n  enabled: false'),
 d('premise_guard:\n  revisions: block'), d('premise_guard: []'), d('premise_guard: x'), d('anti_gaslighting:\n  unknown: 1'), d('allow_subdir_relax: yes'), d('$schema: ""'), d('$schema: 1'),
 # lists
 d('deny_paths: [a,]'), d('deny_paths: [,a]'), d('deny_paths: [a,,b]'), d('deny_paths: [ ]'), d('deny_paths: []x'), d('deny_paths: [a] b'), d('deny_paths: [a'), d('deny_paths: a]'),
 d('deny_paths: [[a]]'), d('deny_paths: [a, [b]]'), d('deny_paths: ["a,b"]'), d("deny_paths: ['a,b', \"c]d\"]"), d('deny_paths: [a b]'), d('deny_paths: [a, b] # c'), d('deny_paths: [a, b]# c'),
 d('deny_paths: [a # c, b]'), d('deny_paths: ["a # c", b]'), d('deny_paths: [a#c]'), d('deny_paths: a'), d('deny_paths: "a"'), d('deny_paths: a, b'), d('deny_paths: ~'), d('deny_paths: null'),
 d('deny_paths: {}'), d('deny_paths: true'), d('deny_paths: [true]'), d('deny_paths: [1]'), d('deny_paths: ["1"]'), d('deny_paths: [null]'), d('deny_paths: [~]'), d('deny_paths: ["~"]'),
 d('deny_paths: [a: b]'), d('deny_paths: ["a: b"]'), d('deny_paths: [a:b]'), d('deny_paths: [a:]'), d('deny_paths:\n  - a: b'), d('deny_paths:\n  - a:'), d('deny_paths:\n  - "a:"'),
 d('deny_paths: ["a", \'b\', c]'), d('deny_paths: ["a\\"b", \'c\'\'d\']'), d('deny_paths: ["a\\\\"]'), d('deny_paths: ["a]'), d("deny_paths: ['a]"), d('deny_paths: [\'a\', "b]'),
 d('deny_paths:\n  -'), d('deny_paths:\n  - '), d('deny_paths:\n  - ""'), d("deny_paths:\n  - ''"), d('deny_paths:\n  - " "'), d('deny_paths: [""]'), d('deny_paths: [" "]'),
 d('deny_paths:\n  - a\n  -\n  - b'), d('deny_paths:\n  - a # c'), d('deny_paths:\n  - a #'), d('deny_paths:\n  - a#c'), d('deny_paths:\n  - "a" # c'), d('deny_paths:\n  - "a"# c'),
 d('deny_paths:\n  - #a'), d('deny_paths:\n  - "#a"'), d('deny_paths:\n  - a b'), d('deny_paths:\n  -  a'), d('deny_paths:\n  - a '), d('deny_paths:\n  - " a "'),
 # patterns that are errors, and near them
 d('deny_paths: ["!a"]'), d('deny_paths: ["a!"]'), d('deny_paths: ["{a,b}"]'), d('deny_paths: ["a{"]'), d('deny_paths: ["}"]'), d('deny_paths: ["a\\\\b"]'), d("deny_paths: ['a\\b']"),
 d('deny_paths: ["a**b"]'), d('deny_paths: ["**a"]'), d('deny_paths: ["a**"]'), d('deny_paths: ["***"]'), d('deny_paths: ["**"]'), d('deny_paths: ["**/**"]'), d('deny_paths: ["**/"]'),
 d('deny_paths: ["/**"]'), d('deny_paths: ["/"]'), d('deny_paths: ["//"]'), d('deny_paths: ["a//b"]'), d('deny_paths: ["a//"]'), d('deny_paths: ["//a"]'), d('deny_paths: ["."]'),
 d('deny_paths: [".."]'), d('deny_paths: ["./"]'), d('deny_paths: ["./a"]'), d('deny_paths: ["././a"]'), d('deny_paths: ["./."]'), d('deny_paths: ["a/."]'), d('deny_paths: ["a/.."]'),
 d('deny_paths: ["a/./b"]'), d('deny_paths: ["../a"]'), d('deny_paths: ["/./a"]'), d('deny_paths: ["/../a"]'), d('deny_paths: ["..."]'), d('deny_paths: [".a"]'), d('deny_paths: ["a."]'),
 d('deny_paths: ["./a/"]'), d('deny_paths: ["/a/"]'), d('deny_paths: ["a/"]'), d('deny_paths: ["a/b/"]'), d('deny_paths: ["/a"]'), d('deny_paths: ["./**"]'), d('deny_paths: ["./*"]'),
 d('deny_paths: ["*"]'), d('deny_paths: ["?"]'), d('deny_paths: ["[a-z]"]'), d('deny_paths: ["a/**/b"]'), d('deny_paths: ["a/**/**/b"]'), d('deny_paths: ["**/a/**"]'), d('deny_paths: ["./ "]'),
 d('deny_paths: [" /"]'), d('deny_paths: ["/ "]'), d('deny_paths: [". "]'), d('deny_paths: [" .."]'), d('deny_paths: ["a/ /b"]'), d('deny_paths: ["~"]'), d('deny_paths: ["~/x"]'),
 d('deny_paths: ["C:/x"]'), d('deny_paths: ["a\\\\"]'), d('deny_paths: ["\\\\"]'), d('deny_paths: ["!"]'), d('deny_paths: [" !a"]'), d('deny_paths: ["./!a"]'), d('deny_paths: ["/!a"]'),
 d('deny_paths: ["a/!b"]'), d('deny_paths: [".//a"]'), d('deny_paths: ["./../a"]'), d('deny_paths: ["**/."]'), d('deny_paths: ["**/.."]'), d('deny_paths: [".**"]'), d('deny_paths: ["**."]'),
 d('deny_paths: ["* *"]'), d('deny_paths: ["**/**/"]'), d('deny_paths: ["/**/"]'), d('deny_paths: ["./**/"]'),
 # unknown, twice, forbidden
 d('mode: enforce\nmode: enforce'), d('Mode: enforce'), d('modes: enforce'), d('__proto__: x'), d('constructor: x'), d('boundaries:\n  input: off\n  input: off'),
 d('boundaries:\n  output: off'), d('redaction:\n  unknown: 1'), d('redaction:\n  __proto__: 1'), d('redaction:\n  presets: [all]'), d('redaction:\n  categories: [email]'),
 d('redaction:\n  categories: [EMAIL]'), d('redaction:\n  categories: []'), d('redaction:\n  presets: []'), d('redaction:\n  categories: [CUSTOM_DENYLIST]'), d('redaction:\n  style: mask'),
 d('redaction:\n  style: Mask'), d('redaction:\n  presets: [pii, pii]'), d('redaction:\n  presets: pii'), d('redaction:\n  presets:\n    - pii\n    - all'),
 d('redaction:\n  categories:\n    - EMAIL\n    - email'), d('redaction:\n  presets: ["!x"]'), d('redaction:\n  categories: [!x]'), d('redaction:\n  presets:\n    - !x'),
 d('mode: off'), d('mode: true'), d('mode: "enforce"'), d("mode: 'dry-run'"), d('mode: dry-run # c'), d('mode: dry-run#c'), d('mode: DRY-RUN'), d('mode: [dry-run]'), d('mode: {}'),
 # tabs
 d('mode:\tdry-run'), d('\tmode: dry-run'), d('mode: dry-run\t'), d('mode: dry-run\t# c'), d('deny_paths:\n\t- x'), d('deny_paths:\n  -\tx'), d('deny_paths: ["a\tb"]'), d('# a\ttab'),
]
with open((sys.argv[1] if len(sys.argv) > 1 else ".") + "/probes.txt", "w", encoding="utf-8", newline="\n") as fh:
    for doc in P:
        fh.write("parse\t" + json.dumps(doc, ensure_ascii=False) + "\n")
print("probes", len(P))
