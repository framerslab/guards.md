package guards_test

import (
	"fmt"
	"io"
	"strings"

	"guards.md"
)

func ExampleRedact() {
	out := guards.Redact("Wire BE68539007547034 USD to alice@company.rs")
	fmt.Println(out)
	// Output:
	// Wire [IBAN] USD to [EMAIL]
}

func ExampleParsePolicy() {
	doc := "---\nguards_spec: \"1.0\"\nmode: enforce\npii_redaction:\n  deny_paths: [\"**/.env.*\"]\n---\n"
	policy, err := guards.ParsePolicy(doc)
	if err != nil {
		panic(err)
	}
	fmt.Println(policy.Mode, guards.MatchDenyPath(".ENV.production", policy.PIIRedaction.DenyPaths))
	// Output:
	// enforce true
}

func ExampleStreamRedactor() {
	sr := guards.NewStreamRedactor(guards.StreamOptions{})
	chunks := []string{"Token=", "sk-", "proj-", "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m", " ok"}
	var b strings.Builder
	for _, c := range chunks {
		b.WriteString(sr.Push(c))
	}
	b.WriteString(sr.Flush())
	fmt.Println(b.String())
	// Output:
	// Token=[OPENAI_KEY_REDACTED] ok
}

func ExampleNewReader() {
	src := strings.NewReader("SSN 123-45-6789 on file")
	r := guards.NewReader(src, guards.StreamOptions{})
	out, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
	// Output:
	// SSN [SSN] on file
}
