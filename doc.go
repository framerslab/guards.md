// Package guards implements the zero-dependency Go runtime for the GUARDS.md 1.0
// open guardrail policy format and bounded-lookahead streaming PII and secret redactor.
//
// Install the module and CLI with the standard Go toolchain, or initialize a repository directly:
//
//	go get guards.md@v1.5.0
//	go install guards.md/cmd/guards-md@v1.5.0
//	go run guards.md/cmd/guards-md@latest init
//
// Every built-in detector compiles to Go's standard regexp RE2 engine so scanning
// executes in linear time without catastrophic backtracking, and streaming windows
// count holdback and token limits in Unicode runes without splitting UTF-8 sequences.
//
// Save this as main.go and run go run main.go in your module.
//
//	package main
//
//	import (
//	    "fmt"
//	    "log"
//
//	    "guards.md"
//	)
//
//	func main() {
//	    policy, err := guards.ParsePolicy(`---
//	guards_spec: "1.0"
//	deny_paths:
//	  - ".env"
//	---
//	`)
//	    if err != nil {
//	        log.Fatal(err)
//	    }
//	    guard := guards.NewStreamRedactor(guards.StreamOptionsFromPolicy(policy))
//	    safe := guard.Push("sk-" + "proj-" + "9K8mN7pQ6rS5tU4v")
//	    safe += guard.Push("W3xY2zA1bC0dE9fG8hJ7kL6m")
//	    fmt.Println(safe + guard.Flush())
//
//	    for _, path := range []string{".env", "src/index.ts"} {
//	        result := "allowed"
//	        if guards.MatchDenyPath(path, policy.PIIRedaction.DenyPaths) {
//	            result = "blocked"
//	        }
//	        fmt.Println(path + ": " + result)
//	    }
//	}
//
// Output:
//
//	[OPENAI_KEY_REDACTED]
//	.env: blocked
//	src/index.ts: allowed
//
// To add paths from apps/pay/GUARDS.md, parse the root and call
// MergeSubfolder(parent, childMarkdown, "apps/pay"). The folder is relative to the
// configured root. Refuse the call if parsing or merging returns an error.
//
// Run the 195 cross-language conformance checks from a checkout of the repository:
//
//	go run ./cmd/guards-md verify-conformance
package guards
