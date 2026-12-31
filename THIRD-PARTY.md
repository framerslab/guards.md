# Third-party material

Everything here is Apache-2.0, except the following, which keeps its own licence.

| Material | Where it is | Licence |
| --- | --- | --- |
| The typefaces Atkinson Hyperlegible Next and Atkinson Hyperlegible Mono | The website serves them from `site/fonts`. | [SIL Open Font License 1.1](site/fonts/OFL.txt). Copyright 2020-2024 The Atkinson Hyperlegible Next Project Authors and The Atkinson Hyperlegible Mono Project Authors. |
| `regex-lite`, and `serde_json` with the crates it needs (`itoa`, `memchr`, `serde_core`, `zmij`) | Compiled into the Rust programs. | The release archives name the exact versions and carry their licence texts in `licenses/`. |
| Node.js, Alpine Linux and Git | The container images start from `node:22-alpine` and add Git from Alpine's packages. | Each keeps its own licence. |

The JavaScript, Python, Go, Java, Ruby, PHP and .NET packages contain no third-party code.
