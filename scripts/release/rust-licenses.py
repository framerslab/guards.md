"""Add the exact Rust dependencies and their licence files to a release archive."""

import json
from pathlib import Path
import shutil
import subprocess
import sys

stage = Path(sys.argv[1])
metadata = json.loads(subprocess.check_output([
    "cargo", "metadata", "--format-version=1", "--locked",
    "--manifest-path", "packages/guards-rs/Cargo.toml", "--filter-platform", sys.argv[2],
]))
nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
packages = {pkg["id"]: pkg for pkg in metadata["packages"]}
pending = list(metadata["workspace_members"])
used = set()
while pending:
    current = pending.pop()
    if current in used:
        continue
    used.add(current)
    for dep in nodes[current]["deps"]:
        if any(kind["kind"] != "dev" for kind in dep["dep_kinds"]):
            pending.append(dep["pkg"])

with (stage / "THIRD-PARTY.md").open("a", encoding="utf-8") as notes:
    notes.write("\n## Rust dependencies in this build\n\n")
    for key in sorted(used - set(metadata["workspace_members"])):
        pkg = packages[key]
        name = f'{pkg["name"]}-{pkg["version"]}'
        source = Path(pkg["manifest_path"]).parent
        target = stage / "licenses" / name
        target.mkdir(parents=True)
        for path in sorted(source.iterdir()):
            if path.is_file() and path.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                shutil.copyfile(path, target / path.name)
        if not any(target.iterdir()):
            sys.exit(f"Missing licence text for {name}")
        notes.write(f'- [{name}](licenses/{name}/) ({pkg["license"]})\n')
