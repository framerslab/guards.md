// Package guards reads a GUARDS.md file, says whether a path is closed to an AI
// agent, and takes keys, passwords and personal data out of text, also while a
// model is writing it. It needs nothing besides the standard library.
//
// The library passes actions (1.1) to your program. It does not stop commands on its own.
//
// GUARDS.md is a simple, open format for AI agent guardrails: https://www.guards.md/
//
//	go get guards.md@v1.6.2
//
// This package is for your own program. To set up a coding agent, run
// npx guards-md init --hooks, which needs Node 18 or newer. To write a GUARDS.md
// without it:
//
//	go run guards.md/cmd/guards-md@latest init
//
// The patterns for secrets run on Go's regexp package, whose running time grows
// linearly with the length of the text.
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
// Run the 228 cross-language conformance checks from a checkout of the repository:
//
//	go run ./cmd/guards-md verify-conformance
package guards
