"""Compares the answers of every language on every system, line by line.

    python3 conformance/agree/compare.py <folder with the lines> <folder with the answers>

The answers of one language on one system stand in a folder of their own, for example `ruby-windows-latest/parse.txt`. Two readers
agree on a line when both refuse it, or both give the same answer: closed or open, the same list of patterns in the same order, the
same settings. Which line of a refused file they name is counted beside it and is no fault: the specification asks for a line and
leaves the choice between two faulty ones to the reader. Ends with 1 when two readers disagree, when one broke, or when answers are missing.
"""
import collections
import json
import os
import pathlib
import sys

NAMES = ("parse", "probes", "merge", "lower", "match", "fmatch", "mmatch")
SETTINGS = ("enabled", "presets", "categories", "style", "holdbackChars", "maxTokenChars", "maxBlockChars", "vaultEnabled", "vaultAllowTools", "denylist")


def settings(text):
    policy = json.loads(text)
    redaction = policy.get("piiRedaction") or {}
    seen = {"mode": policy.get("mode"), **{"boundaries." + k: v for k, v in (policy.get("boundaries") or {}).items()}}
    for key in SETTINGS:
        value = redaction.get(key)
        seen["redaction." + key] = value if value or value is False or value == 0 else None  # a language writes an empty list, map or nothing
    return seen


def read(answer):
    """(what has to be alike, the line that is named)"""
    kind, _, rest = answer.partition("\t")
    if kind == "error":
        return ("refused",), rest
    if kind == "ok":
        patterns, _, policy = rest.partition("\t")
        return ("read", json.dumps(json.loads(patterns), ensure_ascii=False), json.dumps(settings(policy), ensure_ascii=False, sort_keys=True)), ""
    return (kind, rest) if kind == "broke" else (kind,), ""


def say(alike):
    if alike[0] != "read":
        return " ".join(alike)[:150]
    return "read, closes " + alike[1][:90]


def lines_of(path):
    return path.read_bytes().decode("utf-8").split("\n")[:-1]


def main(lines_dir, answers_dir):
    readers = sorted(p.name for p in pathlib.Path(answers_dir).iterdir() if p.is_dir())
    asked = {n: lines_of(pathlib.Path(lines_dir) / (n + ".txt")) for n in NAMES}
    total = sum(map(len, asked.values()))
    expected = [r for r in os.environ.get("READERS", "").split() if r]
    missing = [r for r in expected if r not in readers]
    wrong, other_line, broke, examples = collections.Counter(), collections.Counter(), collections.Counter(), collections.defaultdict(list)
    incomplete = []
    answers = {}
    for reader in readers:
        for n in NAMES:
            file = pathlib.Path(answers_dir) / reader / (n + ".txt")
            got = lines_of(file) if file.exists() else []
            if len(got) != len(asked[n]):
                incomplete.append(f"{reader} gave {len(got)} answers to the {len(asked[n])} lines of {n}")
                got = []
            answers[reader, n] = got
    for n in NAMES:
        here = [r for r in readers if answers[r, n]]
        for i, line in enumerate(asked[n]):
            said = {r: read(answers[r, n][i]) for r in here}
            votes = collections.Counter(alike for alike, _ in said.values())
            if not votes:
                continue
            most = votes.most_common(1)[0][0]  # the answer of most readers, only to name the ones that stand alone
            named = collections.Counter(at for alike, at in said.values() if alike == most).most_common(1)[0][0]
            for r, (alike, at) in said.items():
                if alike[0] == "broke":
                    broke[r] += 1
                if alike != most:
                    wrong[r] += 1
                    examples[r].append(f"{n} {i + 1}: {line[:260]}\n      {r}: {say(alike)}\n      most: {say(most)}")
                elif at != named:
                    other_line[r] += 1
    print(f"| Reader | Lines | Answers that differ | Broke | Refused, and names another line |\n|---|---|---|---|---|")
    for r in readers:
        print(f"| {r} | {total:,} | {wrong[r]} | {broke[r]} | {other_line[r]} |")
    for text in incomplete + [f"{r} gave no answers" for r in missing]:
        print("\nMISSING: " + text)
    show = int(os.environ.get("SHOW", "6"))
    for r in readers:
        if examples[r]:
            print(f"\n{r}, the first {min(show, len(examples[r]))} of {len(examples[r])}:")
            for e in examples[r][:show]:
                print("  - " + e)
    good = not (sum(wrong.values()) or sum(broke.values()) or incomplete or missing)
    print(f"\n{'ALL AGREE' if good else 'NOT ALL AGREE'}: {len(readers)} readers, {total:,} lines each")
    return 0 if good else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(sys.argv[1], sys.argv[2]))
