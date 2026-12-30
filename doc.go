// Package guards implements the zero-dependency Go runtime for the GUARDS.md 1.0
// open guardrail policy format and bounded-lookahead streaming PII and secret redactor.
//
// Install the module and CLI with the standard Go toolchain, or initialize a repository directly:
//
//	go get guards.md@v1.3.1
//	go install guards.md/cmd/guards-md@v1.3.1
//	go run guards.md/cmd/guards-md@latest init
//
// Every built-in detector compiles to Go's standard regexp RE2 engine so scanning
// executes in linear time without catastrophic backtracking, and streaming windows
// count holdback and token limits in Unicode runes without splitting UTF-8 sequences.
//
// Minimal usage:
//
//	policy, err := guards.ParsePolicy(markdown)
//	if err != nil {
//		log.Fatal(err)
//	}
//	denied := guards.MatchDenyPath(".env.production", policy.PIIRedaction.DenyPaths)
//	safe := guards.Redact("Wire BE68539007547034 USD to alice@company.rs")
//	reader := guards.NewReader(os.Stdin, guards.StreamOptionsFromPolicy(policy))
//	_, _ = io.Copy(os.Stdout, reader)
//
// Run the 46 cross-language conformance checks from a checkout of the repository:
//
//	go run ./cmd/guards-md verify-conformance
package guards
