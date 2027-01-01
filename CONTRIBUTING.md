# Contributing to GUARDS.md

`GUARDS.md` is maintained by Framers Lab, Inc. under the Apache-2.0 license. We welcome specification RFCs, independent conforming implementations, conformance vectors, and declarative Guardrail Pack proposals.

## 1. Conforming Implementations

Say which parts of [GUARDS.md 1.0](./SPEC.md#6-saying-that-a-program-follows-this) your program implements and which calls it covers. Run the [shared cases](./conformance/guards-md-v1/fixtures.json) for each part you claim.

- Readers must pass the cases for reading and refusing files, matching paths and joining subfolder lists.
- Programs that close files must test the calls they cover against section 3.
- Programs that check text must name the steps they cover, follow section 4 and pass the cases for running answers.

The two converter cases belong to the conversion tool. Include your own tests of how your program handles calls under sections 3 and 5. Open a pull request to list your runtime on [the site](https://www.guards.md/).

## 2. Proposing a Guardrail Pack (v1.1 Draft)

Guardrail Packs are data-only and can only tighten rules:

1. **No remote executable code:** Packs define declarative YAML rules and linear-time patterns. Arbitrary remote JavaScript or Python scripts are excluded by design.
2. **Tighten-only semantics:** A pack can only tighten root repository policy. It cannot weaken or disable root boundaries.
3. **Mandatory test vectors:** Include at least 10 must-block cases (`block.jsonl`) and 20 must-allow cases (`allow.jsonl`) verifying clean code diffs remain unaltered.
4. **Commit-pinned integrity:** Vetted packs pin their SHA-256 digest in `guards.lock` for offline verification.

## 3. Specification Changes (RFCs)

Open an issue describing the threat model, exact rule or schema change, backward-compatibility impact, and proposed conformance fixtures before submitting a specification PR. Breaking changes increment the specification version so `1.0` stays immutable.
