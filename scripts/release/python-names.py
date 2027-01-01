"""Write a small Python project that installs the matching guards-md release."""

import json
from pathlib import Path
import re
import shutil
import sys


def write_project(name, destination):
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", name):
        raise ValueError("Invalid distribution name")
    if re.sub(r"[-_.]+", "-", name.lower()) == "guards-md" or name == "guards-md-py":
        raise ValueError("This command belongs to the main distribution")
    root = Path(__file__).resolve().parents[2]
    version = json.loads((root / "packages/guards-cli/package.json").read_text())["version"]
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(root / "LICENSE", destination / "LICENSE")
    (destination / "README.md").write_text(
        f"# {name}\n\nThis package installs [guards-md](https://pypi.org/project/guards-md/) {version} and adds the `{name}` command.\n\n"
        "[GUARDS.md](https://www.guards.md/) is a simple, open format for AI agent guardrails. "
        "The source is at https://github.com/framerslab/guards.md.\n",
        encoding="utf-8",
    )
    (destination / "pyproject.toml").write_text(
        f"""[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "{name}"
version = "{version}"
description = "Installs guards-md, which reads a GUARDS.md file, the open format for AI agent guardrails, and adds the {name} command."
readme = "README.md"
requires-python = ">=3.9"
license = {{ text = "Apache-2.0" }}
authors = [{{ name = "Framers Lab, Inc.", email = "team@frame.dev" }}]
dependencies = ["guards-md=={version}"]

[project.scripts]
"{name}" = "guards_md:main"

[project.urls]
Homepage = "https://www.guards.md/"
Repository = "https://github.com/framerslab/guards.md"
Issues = "https://github.com/framerslab/guards.md/issues"

[tool.setuptools]
py-modules = []
""",
        encoding="utf-8",
    )


if __name__ == "__main__":
    write_project(sys.argv[1], Path(sys.argv[2]))
