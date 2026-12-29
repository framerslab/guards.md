# Contributing to GUARDS.md

`GUARDS.md` is maintained by Framers Lab, Inc. under the Apache-2.0 license. We welcome specification RFCs, independent conforming implementations, conformance vectors, and declarative Guardrail Pack proposals.

## 1. Conforming Implementations

Any language implementation (TypeScript, Python, Go, Rust, Java, C#) can claim `GUARDS.md 1.0` conformance by passing every fixture in [`conformance/guards-md-v1/fixtures.json`](./conformance/guards-md-v1/fixtures.json) and following the host-enforced check rules and cross-language portability requirements in [`SPEC.md`](./SPEC.md). Open a pull request to list your runtime on `https://www.guards.md/`.

## 2. Proposing a Guardrail Pack (v1.1 Draft)

Guardrail Packs are data-only and can only tighten rules:

1. **No remote executable code:** Packs define declarative YAML rules and linear-time patterns. Arbitrary remote JavaScript or Python scripts are excluded by design.
2. **Tighten-only semantics:** A pack can only tighten root repository policy. It cannot weaken or disable root boundaries.
3. **Mandatory test vectors:** Include at least 10 must-block cases (`block.jsonl`) and 20 must-allow cases (`allow.jsonl`) verifying clean code diffs remain unaltered.
4. **Commit-pinned integrity:** Vetted packs pin their SHA-256 digest in `guards.lock` for offline verification.

## 3. Specification Changes (RFCs)

Open an issue describing the threat model, exact rule or schema change, backward-compatibility impact, and proposed conformance fixtures before submitting a specification PR. Breaking changes increment the specification version so `1.0` stays immutable.
