#!/usr/bin/env python3
"""Writes the lines that every reader answers, always the same ones: match.txt (20,000 patterns with a path), fmatch.txt (the same
through a file), parse.txt (2,000 files, good and bad), merge.txt and lower.txt (500 files with one from a subfolder), mmatch.txt
(1,500 paths against those pairs). Every file is made up here; files travel as JSON texts.

    python3 conformance/agree/lines.py <folder>
"""
import json, random, sys

SEED = 20261231
R = random.Random(SEED)

ENDINGS = [".example", ".sample", ".template", ".defaults", ".dist", ".schema", ".d.ts", ".pub"]
NEAR_ENDINGS = [".examples", ".pubx", ".dts", ".d.tsx", "example", ".Example", ".PUB", ".D.TS", ".diſt", ".publıc", ".d.ts.bak"]
NAMES = [
    ".env", ".env.local", ".env.production", "env", "secrets", "secret", "config", "keys", "app", "apps", "pay",
    "a", "b", "c", "x", "prod.json", "a.json", "id_rsa", "my_id_ed25519_key", "a.pem", "b.key", "report1.csv",
    "report10.csv", "[id]", "[a-z]", "i", "my file", "a b.pem", " lead", "trail ", "É", "é", "ı", "I", "İ",
    "ſ", "s", "S", "\u212a", "k", "K", "straße", "STRASSE", "ſecrets", "secretſ", "ıd_rsa", "ID_RSA", "Secrets",
    "SECRETS", ".ENV", ".Env", "naïve.key", "ключ.pem", "鍵.key", "a.pem.txt", "secrets.txt", "node_modules",
    ".git", "GUARDS.md", "-", "--", "#x", "a#b", "a,b", "a:b", "a'b", 'a"b', "a;b", "~", "$HOME", "%x", "@x",
    "a&b", "a|b", "a>b", "(x)", "x=1", "+x", "..env", "...", ".a.", "a..b", "a.", ".",
]
SHOWN = [n + e for n in (".env", "a", "config", "id_rsa", "index", "secrets", "É", "x.y") for e in ENDINGS] + ENDINGS + \
        [n + e for n in (".env", "a", "id_rsa") for e in NEAR_ENDINGS] + ["d.ts", "pub", "a.pub.pub", "a.example.pem", ".env.EXAMPLE", "A.PUB", "index.D.TS"]
FILL = ["", "", "a", "b", "x1", ".", ".env", "é", "ı", " ", "_", "-", "A", "Z", "ab", "abc", ".x", "x.", "1", "[", "]", "*", "?"]
LOOK = {"i": "ı", "I": "İ", "s": "ſ", "S": "ſ", "k": "\u212a", "K": "\u212a", "e": "é", "E": "É"}


def flipcase(s):
    return "".join(c.swapcase() if c.isascii() and R.random() < 0.5 else c for c in s)


def lookalike(s):
    idx = [i for i, c in enumerate(s) if c in LOOK]
    if not idx:
        return s
    i = R.choice(idx)
    return s[:i] + LOOK[s[i]] + s[i + 1:]


def glob_name():
    r = R.random()
    base = R.choice(NAMES + SHOWN) if r < 0.85 else R.choice(SHOWN)
    r = R.random()
    if r < 0.40:
        return base
    if r < 0.50:
        return "*"
    if r < 0.62:
        ext = R.choice([".pem", ".key", ".json", ".txt", ".env", ".csv"] + ENDINGS + NEAR_ENDINGS)
        return "*" + ext
    if r < 0.70:
        return R.choice([".env.*", "*id_rsa*", "*.*", ".*", "*.", "?", "??", "*?", "?*", "report?.csv", "a?c", "*a*", "**"])
    # replace random characters by * or ?
    s = list(base)
    for _ in range(R.randint(1, 2)):
        if not s:
            break
        i = R.randrange(len(s))
        s[i] = R.choice(["*", "?", "*", "?", "*", "?", "*", "?", "*", "?", "*", "?", "**"]) if R.random() < 0.9 else ""
    out = "".join(s)
    return out or "*"


INVALID_PATTERNS = ["!x", "!.env", "{a,b}", "a{b", "a}b", "a\\b", "\\.env", "a**b", "**a", "a**", "***", "a/**b/c", "/", "//", "a//b",
                    "/a//", ".", "..", "a/./b", "a/../b", "../a", "./..", "a/.", "a/..", "./", "././a", "./.", "", " ", "  ", "/./a", "//a"]


def gen_pattern(allow_invalid=True):
    r = R.random()
    if allow_invalid and r < 0.04:
        return R.choice(INVALID_PATTERNS)
    n = R.choices([1, 2, 3, 4], [50, 30, 14, 6])[0]
    parts = []
    for _ in range(n):
        parts.append("**" if R.random() < 0.12 else glob_name())
    p = "/".join(parts)
    r = R.random()
    if r < 0.12:
        p = "/" + p
    elif r < 0.20:
        p = "./" + p
    if R.random() < 0.15:
        p += "/"
    if R.random() < 0.12:
        p = flipcase(p)
    return p


def inst_part(part):
    if part == "**":
        return [R.choice(NAMES[:20]) for _ in range(R.choice([0, 0, 1, 1, 2, 3]))]
    out = []
    for ch in part:
        if ch == "*":
            out.append(R.choice(FILL))
        elif ch == "?":
            out.append(R.choice(["a", "1", "é", "ı", ".", "", "ab", "Z", " "]))
        else:
            out.append(ch)
    return ["".join(out)]


def gen_path(pattern):
    r = R.random()
    if r < 0.18 or not pattern.strip():
        names = [R.choice(NAMES + SHOWN) for _ in range(R.randint(1, 5))]
    else:
        p = pattern
        anchored = False
        if p.startswith("./"):
            p, anchored = p[2:], True
        elif p.startswith("/"):
            p, anchored = p[1:], True
        if p.endswith("/"):
            p = p[:-1]
            folder = True
        else:
            folder = False
        if "/" in p:
            anchored = True
        names = []
        for part in p.split("/"):
            names += inst_part(part)
        names = [n for n in names if n != ""] or [R.choice(NAMES)]
        if (not anchored and R.random() < 0.5) or R.random() < 0.12:
            names = [R.choice(NAMES[:20]) for _ in range(R.randint(1, 2))] + names
        if folder or R.random() < 0.3:
            names += [R.choice(NAMES + SHOWN) for _ in range(R.randint(0 if not folder else 0, 2))]
        if R.random() < 0.28:
            names[-1] += R.choice(ENDINGS + NEAR_ENDINGS[:6])
        if R.random() < 0.06:
            names[-1] = R.choice(SHOWN)
    names = names[:5] if R.random() < 0.97 else names
    if R.random() < 0.25:
        k = R.randrange(len(names))
        names[k] = flipcase(names[k])
    if R.random() < 0.10:
        k = R.randrange(len(names))
        names[k] = lookalike(names[k])
    path = "/".join(names)
    r = R.random()
    if r < 0.03:
        path = "./" + path
    elif r < 0.06:
        path = "/" + path
    elif r < 0.08:
        path = "x/../" + path
    elif r < 0.10:
        path = path + "/"
    elif r < 0.12:
        path = path.replace("/", "//", 1)
    elif r < 0.14:
        path = path.replace("/", "\\")
    elif r < 0.15:
        path = "../" + path
    elif r < 0.16:
        path = path + "/."
    elif r < 0.17:
        path = path + "/.."
    return path.replace("\t", " ").replace("\n", " ")


# ---------------------------------------------------------------- quoting a text in a file
def looks_plain(s):
    if not s or s != s.strip() or s[0] in "*[{!&|>@`\"'#%-?,]}" or ": " in s or s.endswith(":") or " #" in s:
        return False
    low = s.lower()
    if low in ("true", "false", "null", "~") or low.replace(".", "").replace("-", "").replace("+", "").replace("e", "").isdigit():
        return False
    if low.startswith(("0x", "0o", ".inf", ".nan", "-.inf", "+.inf")):
        return False
    return all(ord(c) >= 32 for c in s)


def quote(s, inline=False, style=None):
    styles = ["d", "s"]
    if looks_plain(s) and not (inline and any(c in s for c in ",[]{}")):
        styles.append("p")
    st = style or R.choice(styles)
    if st == "p":
        return s
    if st == "s":
        return "'" + s.replace("'", "''") + "'"
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_list(key, items, indent=0):
    pad = " " * indent
    if not items:
        return [f"{pad}{key}: []"]
    if R.random() < 0.45:
        sep = R.choice([", ", ",", " , "])
        return [f"{pad}{key}: [" + sep.join(quote(i, inline=True) for i in items) + "]"]
    return [f"{pad}{key}:"] + [f"{pad}  - {quote(i)}" for i in items]


def file_for_pattern(pattern):
    """A small valid-looking file that holds exactly one pattern, in one of the two places."""
    lines = ["---", 'guards_spec: "1.0"']
    if R.random() < 0.8:
        lines += render_list("deny_paths", [pattern])
    else:
        lines += ["pii_redaction:"] + render_list("deny_paths", [pattern], 2)
    lines.append("---")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- parse documents
BOUND = {"input": ["off", "flag", "redact", "block"], "tool_call": ["off", "flag", "block_secrets", "redact", "block"],
         "tool_output": ["off", "flag", "redact", "block"], "stream_output": ["off", "flag", "redact", "block"],
         "memory_write": ["off", "flag", "redact", "block", "verify_and_redact"]}
BAD_ACTIONS = ["block_secrets", "verify_and_redact", "on", "yes", "no", "true", "false", "REDACT", "Redact", "redact ", "mask", "null", "~",
               "1", "[redact]", "{}", "[]", "", "\"\"", "redact, block", "allow", "deny"]
CATS = ["EMAIL", "PHONE", "SSN", "OPENAI_KEY", "PASSWORD", "ENV_SECRET_ASSIGNMENT", "CREDIT_CARD", "NPI", "MRN", "API_KEY",
        "PEM_PRIVATE_KEY", "IBAN", "CUSTOM_DENYLIST"]
BAD_CATS = ["email", "Email", "NAME", "SECRET", "PII", "EMAIL ", "E-MAIL", "secrets"]
PRESETS = ["secrets", "pii", "financial", "clinical"]
STYLES = ["placeholder", "indexed-placeholder", "mask", "hash", "category-tag"]
TEXTS = ["Framers Lab, Inc.", "GUARDS.md 1.0", "Apache-2.0", "Acme", "a b", "MIT", "off", "yes", "no", "on", "x#y", "it's", "a: b", "a:b",
         "true", "null", "~", "1.0", "42", "- x", "? x", "*x", "&x", "!x", "|", ">", "@x", "`x`", "%x", "[x]", "{x}", "\"x\" y", "é", "ſ",
         "falſe", ".ınf", ".inf", ".NaN", "0x1F", "1e3", "TRUE", "Null", "NULL", "False", "x ", " x", "x # y", "#x", "", "https://www.guards.md/schemas/guards-v1.schema.json"]
SPECIAL_ENTRIES = ["true", "false", "null", "~", "123", "1.5", "-1", "+1", "0x1f", "0o17", "1e3", ".inf", "-.inf", ".nan", "off", "yes", "no",
                   "on", "TRUE", "True", "Null", "NULL", "falſe", "FALſE", ".ınf", ".İnf", "- x", "- .env", "? x", "*x", "*.pem", "&x", "!x",
                   "|x", ">x", "@x", "{a}", "{a, b}", "[a]", "%x", "`x`", "a: b", "a:", "a:b", "a #b", "a#b", "#x", "\"a\"b\"", "'a'b'", "\"a\" b",
                   "'a' 'b'", "\".env\", \"*.pem\"", "\"a\\\"b\"", "\"a\\\\b\"", "\"a\\nb\"", "'it''s'", "'it's'", "\"", "'", "\"\"", "''", "\" \"",
                   "\"unterminated", "'unterminated", "unterminated\"", "1.0.0", "1.", ".5", "1_000", "12abc", "0x", "-", "--", "---", "...",
                   "a, b", "a,", ",a", "]", "}", "a]", "\"a\\\"", "\\", "\"\\\"", "|", ">", "|-", ">+", "\u00a0x", "x\u00a0", "x\u3000", "x\u0000",
                   "x\u000c", "x\u001f", "\ufeffx", "x\u2028y", "x\ry", "\"x\" # c", "\"x\"# c", "\"x\"#c", "x #", "x # c", "'#x'", "\"a # b\""]


def scalar_line(key, val, indent=0, plain_ok=True):
    pad = " " * indent
    r = R.random()
    if r < 0.12:
        val = '"' + val + '"'
    elif r < 0.18:
        val = "'" + val + "'"
    k = key
    r = R.random()
    if r < 0.03:
        k = '"' + key + '"'
    elif r < 0.05:
        k = "'" + key + "'"
    elif r < 0.06:
        k = key + " "
    line = f"{pad}{k}: {val}"
    r = R.random()
    if r < 0.06:
        line += "  # note"
    elif r < 0.08:
        line += " #"
    elif r < 0.10:
        line += "   "
    return line


def gen_patterns(n_max=4, bad=0.06):
    out = []
    for _ in range(R.randint(0, n_max)):
        out.append(R.choice(INVALID_PATTERNS) if R.random() < bad else gen_pattern(False))
    return out


def block_spec():
    return [R.choices([
        'guards_spec: "1.0"', "guards_spec: 1.0", "guards_spec: '1.0'", '"guards_spec": "1.0"', 'guards_spec: "1.0"  # version',
        'guards_spec : "1.0"', 'guards_spec: "1.1"', "guards_spec: 1.1", 'guards_spec: "2.0"', "guards_spec: 1", 'guards_spec: "1"',
        "guards_spec:", 'guards_spec: "1.00"', "guards_spec: 1.0.0", 'guards_spec: " 1.0"', "guards_spec: [1.0]", "guards_spec: true",
        'guards_spec:"1.0"', "guards_spec:1.0", 'Guards_spec: "1.0"', 'guards-spec: "1.0"', "guards_spec: 1.0#x", "guards_spec: 01.0",
        'guards_spec: "1.0"x', "guards_spec: +1.0", "guards_spec: 1.0e0", "guards_spec: v1.0", 'guards_spec:  "1.0"',
    ], [60, 8, 5, 2, 3, 1] + [1] * 22)[0]]


def block_mode():
    v = R.choices(["enforce", "dry-run", "dry_run", "Enforce", "DRY-RUN", "off", "true", "[enforce]", "enforce#c", "audit", "", "~", "dryrun", "enforce dry-run"],
                  [40, 35] + [2] * 12)[0]
    return [scalar_line("mode", v)]


def block_deny(indent=0):
    return render_list("deny_paths", gen_patterns(), indent)


def block_boundaries():
    lines = ["boundaries:"] if R.random() < 0.95 else ["boundaries: {}"]
    if lines[0].endswith("{}"):
        return lines
    keys = R.sample(list(BOUND), R.randint(0, 5))
    for k in keys:
        v = R.choice(BOUND[k]) if R.random() < 0.88 else R.choice(BAD_ACTIONS)
        lines.append(scalar_line(k, v, 2))
    if R.random() < 0.05:
        lines.append(scalar_line(R.choice(["output", "tool_calls", "memory", "Input", "stream"]), "redact", 2))
    if R.random() < 0.04 and keys:
        lines.append(scalar_line(keys[0], "block", 2))
    return lines


def str_list(key, pool, badpool, indent, n_max=3, bad=0.08):
    items = []
    for _ in range(R.randint(0, n_max)):
        items.append(R.choice(badpool) if R.random() < bad else R.choice(pool))
    return render_list(key, items, indent)


def block_redaction(name=None):
    name = name or R.choices(["redaction", "pii_redaction"], [55, 45])[0]
    if R.random() < 0.04:
        return [f"{name}: {{}}"]
    lines = [f"{name}:"]
    keys = R.sample(["presets", "categories", "allowlist", "denylist", "style", "enabled", "code_diff_immunity", "vault_enabled",
                     "vault_allow_tools", "holdback_chars", "max_token_chars", "max_block_chars", "deny_paths", "unknown"],
                    R.randint(0, 5))
    for k in keys:
        if k == "presets":
            lines += str_list(k, PRESETS, ["all", "PII", "secret", "true", "none"], 2)
        elif k == "categories":
            lines += str_list(k, CATS, BAD_CATS, 2)
        elif k in ("allowlist", "denylist"):
            pool = ["internal_name_42", "Project Falcon", "acme-", "x", "é", "a b", "!bang", "*star", "a,b", "a: b", "#tag",
                    "true", "12345", "x" * 70, "y" * 2100]
            lines += str_list(k, pool, ["", " "], 2, bad=0.03)
        elif k == "style":
            lines.append(scalar_line(k, R.choice(STYLES) if R.random() < 0.85 else R.choice(["Mask", "tag", "hashed", "true", "", "[mask]"]), 2))
        elif k in ("enabled", "code_diff_immunity", "vault_enabled"):
            v = R.choices(["true", "false", "True", "FALSE", "yes", "no", "on", "off", "1", "0", "", "~", "null", "[true]"], [40, 40] + [2] * 12)[0]
            lines.append(scalar_line(k, v, 2))
        elif k == "vault_allow_tools":
            if R.random() < 0.2:
                lines.append("  vault_allow_tools: {}")
            else:
                lines.append("  vault_allow_tools:")
                for _ in range(R.randint(0, 3)):
                    tool = R.choice(["billing.lookup", "tickets.read", "crm", "a b", "billing:lookup", "__proto__", "constructor", "x", "é", "deny_paths", "1", "true"])
                    tk = tool if R.random() < 0.4 and looks_plain(tool) else '"' + tool + '"'
                    args = [R.choice(["email", "customer.phone", "ssn", "a b", "x", "*", "true", "1"]) for _ in range(R.randint(0, 3))]
                    r = R.random()
                    if r < 0.5:
                        lines.append(f"    {tk}: [" + ", ".join(quote(a, inline=True) for a in args) + "]")
                    elif r < 0.9 and args:
                        lines.append(f"    {tk}:")
                        lines += [f"      - {quote(a)}" for a in args]
                    else:
                        lines.append(f"    {tk}: " + R.choice(["email", "{}", "true", "", "\"email\"", "[]"]))
        elif k in ("holdback_chars", "max_token_chars", "max_block_chars"):
            good = {"holdback_chars": ["64", "256", "1024", "320"], "max_token_chars": ["64", "2048", "16384"], "max_block_chars": ["256", "4096", "65536"]}[k]
            bad = ["63", "0", "-1", "1025", "16385", "65537", "255", "128.0", "\"128\"", "0128", "+128", "1_000", "\u0661\u0662\u0668", "1e2", "0x80",
                   "true", "", "~", "128 ", "12 8", "99999999999999999999", "1024.", "２５６"]
            lines.append(f"  {k}: " + (R.choice(good) if R.random() < 0.75 else R.choice(bad)))
        elif k == "deny_paths":
            lines += block_deny(2)
        else:
            lines.append(scalar_line(R.choice(["preset", "mode", "detectors", "Presets", "allow_list", "deny_path", "boundaries"]), "x", 2))
    return lines


def block_legacy():
    lines = []
    for k in R.sample(["issuer", "standard", "license", "preset", "allow_subdir_relax", "premise"], R.randint(1, 3)):
        if k in ("issuer", "standard", "license"):
            t = R.choice(TEXTS)
            lines.append(f"{k}: " + (quote(t) if R.random() < 0.6 else t))
        elif k == "preset":
            v = R.choice(["coding-agent", "support-vault", "clinical-building-block", "custom"]) if R.random() < 0.8 else R.choice(["Custom", "default", "true", "", "coding_agent", "[custom]"])
            lines.append(scalar_line(k, v))
        elif k == "allow_subdir_relax":
            lines.append(scalar_line(k, R.choice(["true", "false", "true", "false", "yes", "no", "1", "True", "", "~"])))
        else:
            name = R.choice(["premise_guard", "anti_gaslighting"])
            if R.random() < 0.1:
                lines.append(f"{name}: {{}}")
                continue
            lines.append(f"{name}:")
            for pk in R.sample(["enabled", "cue_gate", "fail_open", "min_confidence", "revisions", "unknown"], R.randint(0, 4)):
                if pk in ("enabled", "cue_gate", "fail_open"):
                    lines.append(scalar_line(pk, R.choices(["true", "false", "yes", "off", "1", "TRUE", ""], [40, 40, 4, 4, 4, 4, 4])[0], 2))
                elif pk == "min_confidence":
                    lines.append("  min_confidence: " + R.choice(["0", "1", "0.5", "0.7", "1.0", "0.0", "1.01", "-0", "-0.0", "-0.1", ".5", "1.", "\"0.5\"",
                                                                   "00.5", "0.50", "5e-1", "2", "true", "", "0,5", "+0.5", "0.5 # c", "1e0", "0x1", "٠.٥"]))
                elif pk == "revisions":
                    lines.append(scalar_line(pk, R.choices(["allow", "deny", "Allow", "block", "true", ""], [40, 40, 5, 5, 5, 5])[0], 2))
                else:
                    lines.append(scalar_line(R.choice(["mode", "threshold", "Enabled"]), "true", 2))
            if R.random() < 0.05:
                other = "anti_gaslighting" if name == "premise_guard" else "premise_guard"
                lines += [f"{other}:", "  enabled: true"]
    return lines


def block_schema():
    t = R.choice(["https://www.guards.md/schemas/guards-v1.schema.json", "./schema.json", "x", "true", "", "42", "[x]", "a: b", "- x", "!x", "*x", "~"])
    return ["$schema: " + (quote(t, style=R.choice(["d", "s"])) if R.random() < 0.7 else t)]


def header_idx(lines):
    """indexes of the lines strictly between the two markers"""
    try:
        close = lines.index("---", 1)
    except ValueError:
        close = len(lines)
    return list(range(1, close)), close


def mutate(lines):
    idx, close = header_idx(lines)
    m = R.randrange(34)
    pick = (lambda: R.choice(idx)) if idx else (lambda: 0)
    if m == 0 and idx:      # a tab
        i = pick(); l = lines[i]
        lines[i] = R.choice([l.replace("  ", "\t", 1) if l.startswith("  ") else "\t" + l, l + "\t", l.replace(": ", ":\t", 1), l.replace(" ", "\t", 1)])
    elif m == 1 and idx:    # indentation changed
        i = pick(); d = R.choice([1, 1, 2, 2, 3, 4, -1, -2])
        lines[i] = (" " * d + lines[i]) if d > 0 else lines[i][min(-d, len(lines[i]) - len(lines[i].lstrip(" "))):]
    elif m == 2:            # closing marker broken or missing
        if close < len(lines):
            v = R.choice([None, "--- ", " ---", "---#c", "--- # c", "...", "----", "--", "- --", "---\u00a0", "\ufeff---", "---\r"])
            if v is None:
                del lines[close]
            else:
                lines[close] = v
    elif m == 3 and idx:    # a line twice
        i = pick()
        lines.insert(R.choice([i + 1, close]), lines[i])
    elif m == 4 and idx:    # misspelt key
        i = pick(); l = lines[i]
        if ":" in l:
            k, rest = l.split(":", 1)
            st = k.strip()
            if st and not st.startswith("-"):
                j = R.randrange(len(st))
                new = R.choice([st[:j] + st[j + 1:], st[:j] + "x" + st[j:], st.upper(), st.capitalize(), st.replace("_", "-"), st + "s", lookalike(st)])
                lines[i] = l.replace(st, new, 1)
    elif m == 5 and idx:    # value removed
        i = pick(); l = lines[i]
        if ": " in l:
            lines[i] = l.split(": ", 1)[0] + R.choice([":", ": ", ":  # gone", ": \"\"", ": ''", ": ~", ": null"])
    elif m == 6 and idx:    # empty or odd entry
        lists = [i for i in idx if lines[i].rstrip().endswith(":") or lines[i].lstrip().startswith("- ")]
        if lists:
            i = R.choice(lists)
            pad = " " * (len(lines[i]) - len(lines[i].lstrip(" ")) + (2 if lines[i].rstrip().endswith(":") else 0))
            lines.insert(i + 1, pad + R.choice(["-", "- ", "-  ", "- \"\"", "- ''", "- \" \"", "- # nothing", "- ~", "- null", "-x", "--", "- - x", "-\u00a0x"]))
    elif m == 7:            # other YAML
        ins = R.choice([["x: &a 1"], ["mode: *a"], ["mode: &m enforce"], ["issuer: !!str x"], ["license: |", "  text"], ["standard: >", "  text"],
                        ["license: |-", "  text"], ["deny_paths: {a: b}"], ["? mode", ": enforce"], ["- a"], ["%YAML 1.2"], ["..."],
                        ["issuer: \"two", "  lines\""], ["issuer: two", "  lines"], ["deny_paths: [", "  \".env\"", "]"], ["deny_paths: [\".env\",", "  \"*.pem\"]"],
                        ["<<: *a"], ["deny_paths: !!seq [a]"], ["mode: !enforce"], ["--- "], ["deny_paths:", "- \".env\""], ["deny_paths:", "    - \".env\""],
                        ["deny_paths:", "  - \".env\"", "  - - nested"], ["deny_paths:", "  - \".env\"", "    more"], ["deny_paths:", "  - name: x"],
                        ["deny_paths:", "  -", "    \".env\""], ["issuer: 'two", "  lines'"], ["mode: enforce", "  extra: 1"], ["key with spaces: 1"],
                        ["deny_paths: \".env\""], ["deny_paths: .env"], ["deny_paths: \".env\", \"*.pem\""], ["deny_paths:", "  - \".env\", \"*.pem\""]])
        at = R.choice(idx + [close]) if idx else 1
        lines[at:at] = ins
    elif m == 8 and idx:    # colon without a space, or odd spacing
        i = pick(); l = lines[i]
        if ": " in l:
            lines[i] = l.replace(": ", R.choice([":", ":", " : ", ":  ", " :", "::", ": : "]), 1)
    elif m == 9 and idx:    # comments
        i = pick(); l = lines[i]
        lines[i] = l + R.choice([" # c", "# c", "#c", "  #", " #c #d", " # \"quote", " # 'quote", "\u00a0# c", "\u3000# c", "\x0c# c", " #\rdeny_paths: []", " \ufeff# c"])
    elif m == 10 and idx:   # a comment line
        i = pick()
        lines.insert(i, R.choice(["# c", "  # c", "    # c", " # c", "#", "#---", "   #c", "# deny_paths: []", "  #\t tab in a comment"]))
    elif m == 11 and idx:   # quotes
        i = pick(); l = lines[i]
        if ": " in l and not l.rstrip().endswith(":"):
            k, v = l.split(": ", 1)
            lines[i] = k + ": " + R.choice(['"' + v, v + '"', "'" + v, v + "'", '"' + v + "'", '"' + v + '" x', "'" + v + "' x", '"' + v + '"x',
                                             '"' + v + '"' + '"y"', '""' + v + '""', "'" + v + "''", '"' + v + '\\"', '"' + v + '\\\\"', '"' + v + '\\n"'])
    elif m == 12 and idx:   # special list entry
        ents = [i for i in idx if lines[i].lstrip().startswith("- ")]
        s = R.choice(SPECIAL_ENTRIES)
        if ents:
            i = R.choice(ents)
            lines[i] = lines[i][:len(lines[i]) - len(lines[i].lstrip(" "))] + "- " + s
        else:
            at = R.choice(idx + [close])
            lines[at:at] = ["deny_paths:", "  - " + s] if R.random() < 0.6 else ["deny_paths: [" + s + "]"]
    elif m == 13 and idx:   # odd white space
        i = pick(); l = lines[i]
        lines[i] = R.choice([l + " ", l + "   ", l.replace(": ", ":\u00a0", 1), l.replace("- ", "-\u00a0", 1), l + "\u00a0", l + "\u3000", l + "\x0c",
                             l + "\x00", l + "\r", l + "\x0b", l + "\u2028", l + "\x85", l + "\x1f", l.replace("  ", "\u00a0\u00a0", 1), "\u00a0" + l, l + "\ufeff"])
    elif m == 14:           # first line
        lines[0] = R.choice(["--- ", "---#", "--- # c", " ---", "----", "", "--", "---\r", "\ufeff---", "---\u00a0", "- --", "---x", "--- |"])
    elif m == 15 and idx:   # list entries moved in or out
        ents = [i for i in idx if lines[i].lstrip().startswith("- ")]
        if ents:
            d = R.choice([0, 1, 3, 4, 6])
            for i in ents if R.random() < 0.5 else [R.choice(ents)]:
                lines[i] = " " * d + lines[i].lstrip(" ")
    elif m == 16 and idx:   # key spelling around the colon
        i = pick(); l = lines[i]
        if ":" in l and not l.lstrip().startswith("-"):
            k, rest = l.split(":", 1)
            pad = k[:len(k) - len(k.lstrip(" "))]
            st = k.strip()
            lines[i] = pad + R.choice(['"' + st + '"', "'" + st + "'", st + " ", "? " + st, '"' + st, st + '"', "- " + st]) + ":" + rest
    elif m == 17:           # the same key again, or both names
        at = R.choice(idx + [close]) if idx else 1
        lines[at:at] = R.choice([["mode: dry-run"], ["deny_paths: []"], ["deny_paths:", "  - \"extra\""], ["redaction:", "  enabled: true"],
                                 ["pii_redaction:", "  enabled: true"], ["pii_redaction:", "  deny_paths: [\"legacy.txt\"]"], ["redaction:", "  deny_paths: [\"new.txt\"]"],
                                 ["premise_guard:", "  enabled: false"], ["anti_gaslighting:", "  enabled: false"], ['guards_spec: "1.0"'], ["boundaries:", "  input: off"],
                                 ["boundaries:", "  memory_write: verify_and_redact"], ["boundaries:", "  input: verify_and_redact"]])
    elif m == 18 and idx:   # a value of another type
        i = pick(); l = lines[i]
        if ": " in l:
            lines[i] = l.split(": ", 1)[0] + ": " + R.choice(["[]", "{}", "true", "false", "1", "0", "\"x\"", "x", "null", "~", "[a, b]", "{a: b}", "[[a]]", "[a", "a]", "[a,]", "[,a]", "[a,,b]", "[ ]", "{ }", "[a b]", "['a']", "[\"a\" \"b\"]", "[a] # c", "[a] x"])
    elif m == 19:           # body that looks like rules
        lines += R.choice([["deny_paths: []"], ["---", "deny_paths: []", "---"], ["mode: dry-run"], ["```yaml", "deny_paths: []", "```"]])
    elif m == 20:           # blank lines and spaces-only lines in the header
        at = R.choice(idx + [close]) if idx else 1
        lines.insert(at, R.choice(["", " ", "  ", "    ", "\u00a0", "   # c"]))
    elif m == 21 and idx:   # whole header upper-cased key etc.
        i = pick(); lines[i] = lines[i].replace("true", R.choice(["True", "TRUE", "yes", "on"])).replace("false", R.choice(["False", "FALSE", "no", "off"]))
    elif m == 22 and idx:   # entry with a text that must be quoted, left without quotes
        ents = [i for i in idx if lines[i].lstrip().startswith("- ")]
        if ents:
            i = R.choice(ents); l = lines[i]
            body = l.lstrip()[2:]
            if len(body) >= 2 and body[0] in "\"'" and body[-1] == body[0]:
                lines[i] = l[:len(l) - len(l.lstrip())] + "- " + body[1:-1]
    elif m == 23:           # old keys
        at = R.choice(idx + [close]) if idx else 1
        lines[at:at] = block_legacy()
    elif m == 24 and idx:   # swap two header lines
        i, j = pick(), pick()
        lines[i], lines[j] = lines[j], lines[i]
    elif m == 25 and idx:   # delete a header line
        del lines[pick()]
    elif m == 26:           # forbidden names and odd keys
        at = R.choice(idx + [close]) if idx else 1
        lines[at:at] = [R.choice(["__proto__: 1", "constructor: x", "prototype: x", "\"\": x", ": x", "'': x", "mode", "mode enforce", "=: x", "-: x", "deny_paths", "[a]: b", "{a}: b", "a.b: c", "redaction.enabled: true", "Mode: enforce", "MODE: enforce"])]
    elif m == 27 and idx:   # inline list written oddly
        i = pick(); l = lines[i]
        if l.rstrip().endswith("]") and "[" in l:
            lines[i] = R.choice([l.rstrip()[:-1], l.rstrip() + "]", l.replace("[", "[ ", 1), l.replace("[", "[,", 1), l.rstrip()[:-1] + ",]", l.rstrip()[:-1] + ", ]", l.replace(", ", " ", 1), l.replace("[", "", 1), l.rstrip() + " ]"])
    elif m == 28 and idx:   # number forms
        i = pick(); l = lines[i]
        if ": " in l:
            k, v = l.split(": ", 1)
            if v.strip().isdigit():
                lines[i] = k + ": " + R.choice([v + ".0", "+" + v, "0" + v, '"' + v + '"', v + " # n", v + "#n", "0x" + v, v + "e0", "-" + v, v[:-1] + "_" + v[-1:], v + " ", " " + v])
    else:
        pass
    return lines


def gen_doc():
    blocks = [block_spec()] if R.random() < 0.97 else []
    if R.random() < 0.40:
        blocks.append(block_mode())
    if R.random() < 0.60:
        blocks.append(block_deny())
    if R.random() < 0.35:
        blocks.append(block_boundaries())
    r = R.random()
    if r < 0.40:
        blocks.append(block_redaction())
    elif r < 0.44:
        blocks.append(block_redaction("redaction")); blocks.append(block_redaction("pii_redaction"))
    elif r < 0.50:
        blocks.append(["pii_redaction:"] + block_deny(2))
    if R.random() < 0.25:
        blocks.append(block_legacy())
    if R.random() < 0.15:
        blocks.append(block_schema())
    if R.random() < 0.04:
        blocks.append([R.choice(["name: x", "version: 1", "allow_paths: []", "deny_path: []", "denyPaths: []", "paths: []", "rules:", "actions: {}"])])
    if R.random() < 0.7:
        first = blocks[:1]; rest = blocks[1:]; R.shuffle(rest); blocks = first + rest
    else:
        R.shuffle(blocks)
    lines = ["---"] + [l for b in blocks for l in b] + ["---"]
    if R.random() < 0.5:
        lines += ["", "# Guardrails", "", "These files stay closed."]
    if R.random() < 0.55:
        for _ in range(R.choice([1, 1, 1, 2, 2, 3])):
            lines = mutate(lines)
    r = R.random()
    nl = "\n" if r < 0.78 else "\r\n" if r < 0.93 else None
    if nl is None:
        text = "".join(l + R.choice(["\n", "\r\n", "\n", "\r"]) for l in lines)
    else:
        text = nl.join(lines) + (nl if R.random() < 0.9 else "")
    r = R.random()
    if r < 0.08:
        text = "\ufeff" + text
    elif r < 0.09:
        text = "\ufeff\ufeff" + text
    elif r < 0.10:
        text = "\n" + text
    return text


# ---------------------------------------------------------------- merge documents
FOLDERS = ["apps", "pay", "web", "services", "api", "packages", "Core", "my app", "é", "[id]", "config", "secrets", "a", "b"]
ODD_FOLDERS = ["./apps/pay", "apps/pay/", "/apps/pay", "apps\\pay", "apps//pay", ".", "", "apps/./pay", "apps/../pay", "./", "apps/pay/.", "APPS/PAY",
               "a*b", "**", "apps/**", "/", "..", "../x", " apps", "apps ", "././apps", "apps/pay//", "//apps/pay"]


def gen_folder():
    if R.random() < 0.14:
        return R.choice(ODD_FOLDERS)
    return "/".join(R.choice(FOLDERS) for _ in range(R.randint(1, 3)))


def gen_parent():
    lines = ["---", 'guards_spec: "1.0"']
    if R.random() < 0.4:
        lines.append("mode: " + R.choice(["enforce", "dry-run"]))
    r = R.random()
    if r < 0.55:
        lines += render_list("deny_paths", [gen_pattern(False) for _ in range(R.randint(0, 3))])
    elif r < 0.65:
        lines += ["pii_redaction:"] + render_list("deny_paths", [gen_pattern(False) for _ in range(R.randint(0, 3))], 2)
    if R.random() < 0.3:
        lines += ["boundaries:", "  tool_call: " + R.choice(BOUND["tool_call"]), "  memory_write: " + R.choice(BOUND["memory_write"])]
    if R.random() < 0.25 and "pii_redaction:" not in lines:
        lines += ["redaction:", "  presets: [secrets]", "  style: " + R.choice(STYLES)]
    if R.random() < 0.1:
        lines.append("allow_subdir_relax: " + R.choice(["true", "false"]))
    if R.random() < 0.04:
        lines.append(R.choice(["mode: nope", "unknown: 1", "\tmode: enforce"]))
    return "\n".join(lines + ["---", ""])


MAY_NOT = [["mode: enforce"], ["mode: dry-run"], ["boundaries:", "  input: off"], ["boundaries: {}"], ["redaction: {}"], ["redaction:", "  enabled: false"],
           ["redaction:", "  presets: [pii]"], ["pii_redaction: {}"], ["pii_redaction:", "  enabled: false"], ["pii_redaction:", "  presets: [pii]"],
           ["pii_redaction:", "  deny_paths: [\"old.txt\"]", "  enabled: true"], ["pii_redaction:", "  allowlist: [x]", "  deny_paths: [\"old.txt\"]"],
           ["issuer: Acme"], ["standard: \"GUARDS.md 1.0\""], ["license: MIT"], ["preset: custom"], ["allow_subdir_relax: true"], ["allow_subdir_relax: false"],
           ["premise_guard:", "  enabled: false"], ["premise_guard: {}"], ["anti_gaslighting:", "  enabled: true"], ["unknown: 1"],
           ["redaction:", "  allowlist: [\".env\"]"], ["pii_redaction:", "  vault_allow_tools: {}"], ["redaction:", "  deny_paths: [\"x\"]"]]


def gen_child():
    lines = ["---"]
    spec = ['guards_spec: "1.0"'] if R.random() < 0.96 else R.choice([[], ['guards_spec: "1.1"']])
    blocks = []
    r = R.random()
    pats = [gen_pattern(R.random() < 0.3) for _ in range(R.randint(0, 4))]
    if r < 0.55:
        blocks.append(render_list("deny_paths", pats))
    elif r < 0.75:
        blocks.append(["pii_redaction:"] + render_list("deny_paths", pats, 2))
    elif r < 0.80:
        half = len(pats) // 2
        blocks.append(render_list("deny_paths", pats[:half]))
        blocks.append(["pii_redaction:"] + render_list("deny_paths", pats[half:], 2))
    else:
        pats = []
    if R.random() < 0.2:
        blocks.append(["$schema: \"https://www.guards.md/schemas/guards-v1.schema.json\""])
    if R.random() < 0.42:
        bad = R.choice(MAY_NOT)
        if not (bad[0].startswith("pii_redaction") and any(b[0].startswith("pii_redaction") for b in blocks)):
            blocks.append(bad)
    R.shuffle(blocks)
    lines += spec + [l for b in blocks for l in b] + ["---", ""]
    return "\n".join(lines), pats


def main(outdir):
    # --- match
    match, fmatch = [], []
    seen = set()
    while len(match) < 20000:
        pat = gen_pattern()
        path = gen_path(pat)
        if "\t" in pat or "\n" in pat or (pat, path) in seen or not path:
            continue
        seen.add((pat, path))
        match.append(f"match\t{pat}\t{path}")
        fmatch.append("fmatch\t" + json.dumps(file_for_pattern(pat), ensure_ascii=False) + "\t" + path)
    # --- parse
    parse = []
    seenp = set()
    while len(parse) < 2000:
        doc = gen_doc()
        if doc in seenp:
            continue
        seenp.add(doc)
        parse.append("parse\t" + json.dumps(doc, ensure_ascii=False))
    # --- merge
    merge, mmatch = [], []
    while len(merge) < 500:
        parent, folder = gen_parent(), gen_folder()
        child, pats = gen_child()
        pj, cj = json.dumps(parent, ensure_ascii=False), json.dumps(child, ensure_ascii=False)
        merge.append(f"merge\t{pj}\t{folder}\t{cj}")
        clean = folder.replace("\\", "/").strip("/")
        for k in range(3):
            pat = R.choice(pats) if pats else gen_pattern(False)
            rel = gen_path(pat).lstrip("/")
            path = [f"{clean}/{rel}", rel, f"{R.choice(FOLDERS)}/{rel}"][k] if R.random() < 0.8 else gen_path(pat)
            mmatch.append(f"mmatch\t{pj}\t{folder}\t{cj}\t{path}")
    lower = ["lower" + row[len("merge"):] for row in merge]
    for name, rows in (("match", match), ("fmatch", fmatch), ("parse", parse), ("merge", merge), ("lower", lower), ("mmatch", mmatch)):
        with open(f"{outdir}/{name}.txt", "w", encoding="utf-8", newline="\n") as fh:
            for row in rows:
                assert "\n" not in row and "\r" not in row.split("\t")[0], row[:80]
                fh.write(row + "\n")
        print(name, len(rows))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
