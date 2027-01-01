"""Python's answer to each line of a file made by lines.py: python3 answer.py < lines.txt > answers.txt"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "packages" / "guards-md-py"))
import guards_md as g  # noqa: E402

Refused = g.GuardsPolicyParseError


def shown(policy):
    return "ok\t%s\t%s" % (json.dumps(policy["piiRedaction"]["denyPaths"], ensure_ascii=False), json.dumps(policy, ensure_ascii=False))


def judge(path, patterns):
    return "closed" if g.match_deny_path(path, patterns) else "open"


def answer(f):
    stage = ""
    try:
        if f[0] == "match":
            return judge(f[2], [f[1]])
        policy = g.parse_guards_policy(json.loads(f[1]))
        if f[0] == "parse":
            return shown(policy)
        if f[0] == "fmatch":
            return judge(f[2], policy["piiRedaction"]["denyPaths"])
        stage = "lower"
        child = json.loads(f[3])
        if f[0] != "lower":
            child = g.parse_guards_policy(child)
        merged = g.merge_guards_policies(policy, child, f[2])
        return judge(f[4], merged["piiRedaction"]["denyPaths"]) if f[0] == "mmatch" else shown(merged)
    except Refused as error:
        return "error\t%s%s" % (stage + " " if stage else "", error.line or 0)


out = []
for line in sys.stdin.buffer.read().decode("utf-8").split("\n")[:-1]:
    try:
        out.append(answer(line.split("\t")))
    except Exception as error:  # an answer like any other: the reader broke
        out.append("broke\t%s %s" % (type(error).__name__, " ".join(str(error).split())[:160]))
sys.stdout.buffer.write("".join(a + "\n" for a in out).encode("utf-8"))
