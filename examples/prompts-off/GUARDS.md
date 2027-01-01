---
guards_spec: "1.0"
mode: enforce
pii_redaction:
  presets: [secrets]
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*id_ed25519*"
    - "**/*id_ecdsa*"
    - "**/.ssh/**"
    - "**/.aws/**"
    - "**/.config/gcloud/**"
    - "**/.config/gh/**"
    - "**/.kube/config"
    - "**/.docker/config.json"
    - "**/.npmrc"
    - "**/.netrc"
    - "**/.git-credentials"
    - "**/.pypirc"
    - "**/*.tfstate"
---

# Prompts off, these files stay closed

The agent runs without permission prompts in this repository. The files above stay closed to it all the same.
Never print a value from a file that `deny_paths` matches.
