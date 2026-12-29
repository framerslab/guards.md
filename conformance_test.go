package guards_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"guards.md"
)

type fixtureSuite struct {
	ParseValid []struct {
		ID       string         `json:"id"`
		Markdown string         `json:"markdown"`
		Expected map[string]any `json:"expected"`
	} `json:"parseValid"`
	ParseInvalid []struct {
		ID       string `json:"id"`
		Markdown string `json:"markdown"`
		Reason   string `json:"reason"`
	} `json:"parseInvalid"`
	MergeMonotonic []struct {
		ID                         string         `json:"id"`
		ParentMarkdown             string         `json:"parentMarkdown"`
		ChildMarkdown              string         `json:"childMarkdown"`
		Expected                   map[string]any `json:"expected"`
		ExpectedContainsCategories []string       `json:"expectedContainsCategories"`
	} `json:"mergeMonotonic"`
	DenyPathCases []struct {
		Path     string   `json:"path"`
		Patterns []string `json:"patterns"`
		Denied   bool     `json:"denied"`
	} `json:"denyPathCases"`
	StreamingVectors []struct {
		ID           string   `json:"id"`
		PayloadParts []string `json:"payloadParts"`
		Expected     string   `json:"expected"`
	} `json:"streamingVectors"`
	ConvertGuardrailsCases []struct {
		ID                       string   `json:"id"`
		SourceMarkdown           string   `json:"sourceMarkdown"`
		ExpectedMode             string   `json:"expectedMode"`
		ExpectedDenyPathsContain []string `json:"expectedDenyPathsContain"`
		ExpectedBodyContains     string   `json:"expectedBodyContains"`
	} `json:"convertGuardrailsCases"`
}

func loadFixtures(t *testing.T) fixtureSuite {
	t.Helper()
	p := filepath.Join("conformance", "guards-md-v1", "fixtures.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var suite fixtureSuite
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatalf("unmarshal fixtures: %v", err)
	}
	return suite
}

func policyMap(t *testing.T, p *guards.Policy) map[string]any {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal policy: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal policy map: %v", err)
	}
	return m
}

func checkSubset(t *testing.T, actual any, expected any, label string) {
	t.Helper()
	if expMap, ok := expected.(map[string]any); ok {
		actMap, isMap := actual.(map[string]any)
		if !isMap {
			t.Fatalf("%s: expected map, got %T", label, actual)
		}
		if strings.HasSuffix(label, ".vaultAllowTools") && !reflect.DeepEqual(actMap, expMap) {
			t.Fatalf("%s: expected %v, got %v", label, expMap, actMap)
		}
		for k, v := range expMap {
			actVal, exists := actMap[k]
			if !exists {
				t.Fatalf("%s: missing key %s", label, k)
			}
			checkSubset(t, actVal, v, label+"."+k)
		}
		return
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("%s: expected %#v, got %#v", label, expected, actual)
	}
}

func splitRuneChunks(text string, mode string) []string {
	runes := []rune(text)
	switch mode {
	case "1-rune":
		out := make([]string, len(runes))
		for i, r := range runes {
			out[i] = string(r)
		}
		return out
	case "3-rune":
		var out []string
		for i := 0; i < len(runes); i += 3 {
			end := min(len(runes), i+3)
			out = append(out, string(runes[i:end]))
		}
		return out
	case "4-rune":
		var out []string
		for i := 0; i < len(runes); i += 4 {
			end := min(len(runes), i+4)
			out = append(out, string(runes[i:end]))
		}
		return out
	case "16-rune":
		var out []string
		for i := 0; i < len(runes); i += 16 {
			end := min(len(runes), i+16)
			out = append(out, string(runes[i:end]))
		}
		return out
	default:
		var state uint32 = 1337
		var out []string
		for i := 0; i < len(runes); {
			state = state*1664525 + 1013904223
			step := 1 + int(state%7)
			end := min(len(runes), i+step)
			out = append(out, string(runes[i:end]))
			i = end
		}
		return out
	}
}

func runStreamChunks(chunks []string, opts guards.StreamOptions) string {
	sr := guards.NewStreamRedactor(opts)
	var b strings.Builder
	for _, c := range chunks {
		b.WriteString(sr.Push(c))
	}
	b.WriteString(sr.Flush())
	return b.String()
}

func TestRootGuardsMDParses(t *testing.T) {
	raw, err := os.ReadFile("GUARDS.md")
	if err != nil {
		t.Fatalf("read root GUARDS.md: %v", err)
	}
	policy, err := guards.ParsePolicy(string(raw))
	if err != nil {
		t.Fatalf("parse root GUARDS.md: %v", err)
	}
	if policy.GuardsSpec != "1.0" {
		t.Fatalf("expected guardsSpec 1.0, got %q", policy.GuardsSpec)
	}
	if policy.Mode != "enforce" {
		t.Fatalf("expected mode enforce, got %q", policy.Mode)
	}
	if policy.Boundaries.ToolCall != "block_secrets" {
		t.Fatalf("expected toolCall block_secrets, got %q", policy.Boundaries.ToolCall)
	}
	if !guards.MatchDenyPath(".env.production", policy.PIIRedaction.DenyPaths) {
		t.Fatal("expected .env.production denied")
	}
	if !guards.MatchDenyPath(".ENV.production", policy.PIIRedaction.DenyPaths) {
		t.Fatal("expected .ENV.production denied case-insensitively")
	}
	if guards.MatchDenyPath("src/index.ts", policy.PIIRedaction.DenyPaths) {
		t.Fatal("expected src/index.ts allowed")
	}
}

func TestConformanceFixturesAll42(t *testing.T) {
	suite := loadFixtures(t)
	checked := 0

	for _, c := range suite.ParseValid {
		c := c
		t.Run("parseValid/"+c.ID, func(t *testing.T) {
			parsed, err := guards.ParsePolicy(c.Markdown)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			checkSubset(t, policyMap(t, parsed), c.Expected, c.ID)
		})
		checked++
	}

	for _, c := range suite.ParseInvalid {
		c := c
		t.Run("parseInvalid/"+c.ID, func(t *testing.T) {
			_, err := guards.ParsePolicy(c.Markdown)
			var pe *guards.ParseError
			if err == nil || !errors.As(err, &pe) {
				t.Fatalf("expected *guards.ParseError (%s), got %v", c.Reason, err)
			}
		})
		checked++
	}

	for _, c := range suite.MergeMonotonic {
		c := c
		t.Run("mergeMonotonic/"+c.ID, func(t *testing.T) {
			parent, err := guards.ParsePolicy(c.ParentMarkdown)
			if err != nil {
				t.Fatalf("parse parent: %v", err)
			}
			child, err := guards.ParsePolicy(c.ChildMarkdown)
			if err != nil {
				t.Fatalf("parse child: %v", err)
			}
			merged := guards.MergePolicies(parent, child)
			if len(c.Expected) > 0 {
				checkSubset(t, policyMap(t, merged), c.Expected, c.ID)
			}
			if len(c.ExpectedContainsCategories) > 0 {
				set := make(map[string]bool, len(merged.PIIRedaction.Categories))
				for _, cat := range merged.PIIRedaction.Categories {
					set[cat] = true
				}
				for _, want := range c.ExpectedContainsCategories {
					if !set[want] {
						t.Fatalf("missing expected category %q in %v", want, merged.PIIRedaction.Categories)
					}
				}
			}
		})
		checked++
	}

	for i, c := range suite.DenyPathCases {
		c := c
		t.Run(fmt.Sprintf("denyPath/%02d_%s", i, c.Path), func(t *testing.T) {
			got := guards.MatchDenyPath(c.Path, c.Patterns)
			if got != c.Denied {
				t.Fatalf("MatchDenyPath(%q) = %v, want %v", c.Path, got, c.Denied)
			}
		})
		checked++
	}

	for _, c := range suite.StreamingVectors {
		c := c
		t.Run("streaming/"+c.ID, func(t *testing.T) {
			payload := strings.Join(c.PayloadParts, "")
			if got := guards.Redact(payload); got != c.Expected {
				t.Fatalf("Redact mismatch:\ngot:  %q\nwant: %q", got, c.Expected)
			}
			if got := runStreamChunks(c.PayloadParts, guards.StreamOptions{}); got != c.Expected {
				t.Fatalf("StreamRedactor payloadParts mismatch:\ngot:  %q\nwant: %q", got, c.Expected)
			}
			for _, mode := range []string{"1-rune", "3-rune", "random"} {
				got := runStreamChunks(splitRuneChunks(payload, mode), guards.StreamOptions{})
				if got != c.Expected {
					t.Fatalf("StreamRedactor (%s) mismatch:\ngot:  %q\nwant: %q", mode, got, c.Expected)
				}
			}
			oneByte := iotest.OneByteReader(strings.NewReader(payload))
			out, err := io.ReadAll(guards.NewReader(oneByte, guards.StreamOptions{}))
			if err != nil {
				t.Fatalf("NewReader error: %v", err)
			}
			if string(out) != c.Expected {
				t.Fatalf("NewReader 1-byte mismatch:\ngot:  %q\nwant: %q", string(out), c.Expected)
			}
		})
		checked++
	}

	for _, c := range suite.ConvertGuardrailsCases {
		c := c
		t.Run("convert/"+c.ID, func(t *testing.T) {
			converted, err := guards.ConvertGuardrails(c.SourceMarkdown)
			if err != nil {
				t.Fatalf("ConvertGuardrails error: %v", err)
			}
			parsed, err := guards.ParsePolicy(converted)
			if err != nil {
				t.Fatalf("ParsePolicy on converted output error: %v", err)
			}
			if parsed.Mode != c.ExpectedMode {
				t.Fatalf("mode = %q, want %q", parsed.Mode, c.ExpectedMode)
			}
			if !strings.Contains(converted, c.ExpectedBodyContains) {
				t.Fatalf("converted output missing body %q", c.ExpectedBodyContains)
			}
			denySet := make(map[string]bool, len(parsed.PIIRedaction.DenyPaths))
			for _, p := range parsed.PIIRedaction.DenyPaths {
				denySet[p] = true
			}
			for _, pat := range c.ExpectedDenyPathsContain {
				if !denySet[pat] {
					t.Fatalf("converted policy missing deny_path %q", pat)
				}
			}
		})
		checked++
	}

	if checked != 42 {
		t.Fatalf("expected 42 conformance checks, ran %d", checked)
	}
}

func TestCIExtraEndToEndAndAll35Detectors(t *testing.T) {
	if got := guards.Redact("Wire BE68539007547034 USD"); got != "Wire [IBAN] USD" {
		t.Fatalf("IBAN trailing currency mismatch: %q", got)
	}
	if got := guards.Redact("Account BE68 5390 0754 7034 EUR"); got != "Account [IBAN] EUR" {
		t.Fatalf("spaced IBAN mismatch: %q", got)
	}
	if got := guards.Redact("Mail alice@company.rs and bob@firm.py"); got != "Mail [EMAIL] and [EMAIL]" {
		t.Fatalf("ccTLD email mismatch: %q", got)
	}
	if got := guards.Redact("Card: 4111 1111 1111 1111 2026"); got != "Card: [CREDIT_CARD] 2026" {
		t.Fatalf("credit card followed by year mismatch: %q", got)
	}

	rawGuards, err := os.ReadFile("GUARDS.md")
	if err != nil {
		t.Fatalf("read GUARDS.md: %v", err)
	}
	pol, err := guards.ParsePolicy(string(rawGuards))
	if err != nil {
		t.Fatalf("parse GUARDS.md: %v", err)
	}

	key := "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
	sha := "a571293084dc9f7e8348b866c89e089e6fd2aef1"
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	raw := fmt.Sprintf("commit %s\nreq=%s\nOPENAI_API_KEY=%s\n", sha, uuid, key)
	out := runStreamChunks(splitRuneChunks(raw, "4-rune"), guards.StreamOptions{
		HoldbackChars: pol.PIIRedaction.HoldbackChars,
	})
	if !strings.Contains(out, "[OPENAI_KEY_REDACTED]") {
		t.Fatalf("expected [OPENAI_KEY_REDACTED] in %q", out)
	}
	if strings.Contains(out, key[:12]) {
		t.Fatalf("leaked key prefix in %q", out)
	}
	if !strings.Contains(out, sha) || !strings.Contains(out, uuid) {
		t.Fatalf("expected git SHA and UUID preserved in %q", out)
	}

	samples := []struct {
		line string
		tag  string
	}{
		{"aws_secret_access_key = " + strings.Repeat("q7Zr", 10), "[AWS_KEY_REDACTED]"},
		{`"SecretAccessKey": "` + strings.Repeat("k9Lm", 10) + `"`, "[AWS_KEY_REDACTED]"},
		{"AWS_SESSION_TOKEN=" + strings.Repeat("S8nP", 95), "[AWS_KEY_REDACTED]"},
		{"CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-" + strings.Repeat("aB3d", 24), "[ANTHROPIC_KEY_REDACTED]"},
		{"GITLAB_TOKEN=glpat-" + strings.Repeat("Xy7K", 6), "[API_KEY_REDACTED]"},
		{"GOOGLE_SECRET=GOCSPX-" + strings.Repeat("mN4p", 7), "[API_KEY_REDACTED]"},
		{"XAI_KEY=xai-" + strings.Repeat("rT8v", 20), "[API_KEY_REDACTED]"},
		{"GROQ_KEY=gsk_" + strings.Repeat("wZ2k", 13), "[API_KEY_REDACTED]"},
		{"https://hooks.slack.com/services/T12345678/B87654321/" + strings.Repeat("AbCdEf12", 3), "[SLACK_TOKEN_REDACTED]"},
		{"SLACK=xoxb-" + strings.Repeat("1234abcd", 4), "[SLACK_TOKEN_REDACTED]"},
		{"POSTGRES_PASSWORD=correct-horse-battery-staple", "[ENV_SECRET_ASSIGNMENT_REDACTED]"},
		{"DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2", "[ENV_SECRET_ASSIGNMENT_REDACTED]"},
		{`apiKey: "` + strings.Repeat("Zy9X", 10) + `"`, "[ENV_SECRET_ASSIGNMENT_REDACTED]"},
		{`"client_secret": "` + strings.Repeat("Lm4N", 10) + `"`, "[ENV_SECRET_ASSIGNMENT_REDACTED]"},
		{"AccountKey=" + strings.Repeat("Pq7R", 21) + "==", "[ENV_SECRET_ASSIGNMENT_REDACTED]"},
		{"Authorization: Basic " + strings.Repeat("Uv5W", 10) + "==", "[API_KEY_REDACTED]"},
		{"git clone https://deploy:" + strings.Repeat("Gh6J", 5) + "@git.internal.corp/repo.git", "[DATABASE_URI_REDACTED]"},
		{"GCP=AIza" + strings.Repeat("A1b2C3d", 5), "[GCP_API_KEY_REDACTED]"},
		{"NPM=npm_" + strings.Repeat("a1B2c3D4", 5), "[NPM_TOKEN_REDACTED]"},
		{"SG=SG." + strings.Repeat("aB1_", 5) + "." + strings.Repeat("cD2-", 9), "[SENDGRID_KEY_REDACTED]"},
		{"HF=hf_" + strings.Repeat("kL9mN2pQ", 4), "[HUGGINGFACE_TOKEN_REDACTED]"},
		{"DOCKER=dckr_pat_" + strings.Repeat("xY7zW8vU", 4), "[DOCKER_PAT_REDACTED]"},
		{"DO=dop_v1_" + strings.Repeat("a1b2c3d4", 8), "[DIGITALOCEAN_TOKEN_REDACTED]"},
		{"twilio key SK" + strings.Repeat("0123abcd", 4), "[TWILIO_KEY_REDACTED]"},
		{"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + strings.Repeat("AbCdEf12_-", 3), "[JWT_BEARER_REDACTED]"},
		{"wire routing 021000021", "[ROUTING_NUMBER]"},
		{"employer id 12-3456789", "[TIN_EIN]"},
		{"provider npi 1234567893", "[NPI]"},
		{"patient id: AB1234567", "[MRN]"},
		{"SSN: 412889341", "[SSN]"},
		{"call (415) 555-2671 now", "[PHONE]"},
		{"client ip 203.0.114.42 connected", "[IP_ADDRESS]"},
		{"nic 00:1A:2B:3C:4D:5E up", "[MAC_ADDRESS]"},
		{"dob: 1991-08-24", "[DATE_OF_BIRTH]"},
		{"passport # A1234567", "[PASSPORT]"},
		{"driver's license: D1234567", "[DRIVERS_LICENSE]"},
		{"ship to 742 Evergreen Terrace, Apt 2B", "[STREET_ADDRESS]"},
		{"profile https://x.com/framerslab", "[SOCIAL_HANDLE]"},
		{"eth wallet 0x71C7656EC7ab88b098defB751B7401B5f6d8976F", "[CRYPTO_ADDRESS]"},
	}

	for _, s := range samples {
		full := "Config line:\n" + s.line + "\nEnd.\n"
		onePass := guards.Redact(full)
		if !strings.Contains(onePass, s.tag) {
			t.Fatalf("expected %s in Redact(%q), got %q", s.tag, s.line, onePass)
		}
		streamed := runStreamChunks(splitRuneChunks(full, "16-rune"), guards.StreamOptions{})
		if streamed != onePass {
			t.Fatalf("16-rune stream mismatch on %q:\ngot:  %q\nwant: %q", s.line, streamed, onePass)
		}
	}

	// Negative checksum and placeholder checks (must NOT redact).
	negatives := []string{
		"invalid luhn 4111-1111-1111-1112",
		"invalid aba wire routing 021000022",
		"invalid npi provider npi 1234567890",
		"invalid iban Wire BE68539007547035 USD",
		"invalid ssn 000-12-3456 and 666-12-3456 and 900-12-3456",
		"doc example alice@example.com and git@github.com:framerslab/guards.md.git and logo@2x.png",
		"placeholder OPENAI_API_KEY=process.env.OPENAI_API_KEY and YOUR_API_KEY",
	}
	for _, neg := range negatives {
		if got := guards.Redact(neg); got != neg {
			t.Fatalf("expected negative input untouched:\nin:  %q\ngot: %q", neg, got)
		}
	}
}

func TestStreamingDrainOversizedAndStyles(t *testing.T) {
	// 1. Oversized PEM drain preserving footer boundary context before following OpenAI key.
	pemBegin := "-----BEGIN PRIVATE KEY-----"
	pemEnd := "-----END PRIVATE KEY-----"
	followKey := "sk-" + "proj-" + strings.Repeat("B", 24)
	chunks := []string{
		"x" + pemBegin + "\n" + strings.Repeat("A", 4096),
		pemEnd + followKey + " ",
	}
	wantPem := "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] "
	if got := runStreamChunks(chunks, guards.StreamOptions{}); got != wantPem {
		t.Fatalf("PEM drain mismatch:\ngot:  %q\nwant: %q", got, wantPem)
	}
	splitFooter := []string{
		"x" + pemBegin + "\n" + strings.Repeat("A", 4096),
		pemEnd[:10],
		pemEnd[10:],
		followKey + " ",
	}
	if got := runStreamChunks(splitFooter, guards.StreamOptions{}); got != wantPem {
		t.Fatalf("PEM split-footer drain mismatch:\ngot:  %q\nwant: %q", got, wantPem)
	}

	// 2. Database URI drain across semicolon password vs JWT drain stopping at semicolon.
	uriChunks := []string{
		"postgres://u:" + strings.Repeat("A", 80),
		";" + strings.Repeat("B", 20) + "@db/app ",
	}
	smallOpts := guards.StreamOptions{HoldbackChars: 32, MaxTokenChars: 64}
	if got := runStreamChunks(uriChunks, smallOpts); got != "[DATABASE_URI_REDACTED] " {
		t.Fatalf("URI drain mismatch: %q", got)
	}
	jwtChunks := []string{
		"eyJhbGciOiJIUzI1NiJ9." + strings.Repeat("a", 80),
		";next=ok",
	}
	if got := runStreamChunks(jwtChunks, smallOpts); got != "[JWT_BEARER_REDACTED];next=ok" {
		t.Fatalf("JWT drain mismatch: %q", got)
	}

	// 3. Long custom denylist split across chunks and oversized prefix token drain.
	longMarker := "CONFIDENTIAL_TOKEN_" + strings.Repeat("X", 120) + "_END"
	dlFull := "prefix " + longMarker + " suffix"
	dlChunks := []string{dlFull[:65], dlFull[65:]}
	dlOut := runStreamChunks(dlChunks, guards.StreamOptions{
		HoldbackChars: 32,
		Denylist:      []string{longMarker},
	})
	if dlOut != "prefix [CUSTOM_DENYLIST_REDACTED] suffix" {
		t.Fatalf("long split denylist mismatch: %q", dlOut)
	}

	oversizedCorp := "pre corp_" + strings.Repeat("A", 80) + " post"
	corpOpts := guards.StreamOptions{
		HoldbackChars: 32,
		MaxTokenChars: 64,
		Denylist:      []string{"corp_"},
	}
	if got := runStreamChunks(splitRuneChunks(oversizedCorp, "4-rune"), corpOpts); got != "pre [CUSTOM_DENYLIST_REDACTED] post" {
		t.Fatalf("oversized custom prefix drain mismatch: %q", got)
	}

	// 4. Styles and split ANSI escape codes.
	if got := guards.RedactWithOptions("Reach alice@company.org and bob@company.org", guards.StreamOptions{Style: "indexed-placeholder"}); got != "Reach [EMAIL_1] and [EMAIL_2]" {
		t.Fatalf("indexed-placeholder mismatch: %q", got)
	}
	if got := guards.RedactWithOptions("Email alice@company.org", guards.StreamOptions{Style: "mask"}); got != "Email ali***" {
		t.Fatalf("mask style mismatch: %q", got)
	}
	ansiTok := "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
	ansiChunks := []string{"key=\x1b", "[31m", ansiTok[:8], "\x1b[0", "m" + ansiTok[8:] + "\n"}
	if got := runStreamChunks(ansiChunks, guards.StreamOptions{StripANSI: true}); got != "key=[OPENAI_KEY_REDACTED]\n" {
		t.Fatalf("split ANSI stream mismatch: %q", got)
	}

	// 5. Monotonic (block_secrets, redact) -> block and oversized denylist parse failure.
	parent, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: block_secrets\n---\n")
	if err != nil {
		t.Fatal(err)
	}
	child, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: redact\n---\n")
	if err != nil {
		t.Fatal(err)
	}
	if merged := guards.MergePolicies(parent, child); merged.Boundaries.ToolCall != "block" {
		t.Fatalf("expected merged toolCall block, got %q", merged.Boundaries.ToolCall)
	}
	if _, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\npii_redaction:\n  max_token_chars: 64\n  denylist: [\"" + strings.Repeat("Z", 80) + "\"]\n---\n"); err == nil {
		t.Fatal("expected ParseError on oversized denylist literal")
	}
	if _, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\nallow_subdir_relax: \"true\"\n---\n"); err == nil {
		t.Fatal("expected ParseError on quoted boolean")
	}
	if _, err := guards.ParsePolicy("---\n$schema: 123\nguards_spec: \"1.0\"\n---\n"); err == nil {
		t.Fatal("expected ParseError on non-string $schema")
	}

	// 6. Split OpenAI key with 32-rune holdback must not emit partial prefix before reaching 40-char threshold.
	sr32 := guards.NewStreamRedactor(guards.StreamOptions{HoldbackChars: 32})
	part1 := sr32.Push("sk-" + strings.Repeat("A", 33))
	part2 := sr32.Push(strings.Repeat("B", 20) + "!")
	part3 := sr32.Flush()
	if got := part1 + part2 + part3; got != "[OPENAI_KEY_REDACTED]!" {
		t.Fatalf("32-rune holdback split key leaked: %q", got)
	}

	// 7. ConvertGuardrails strips inline comment on legacy mode: dry-run # observe only.
	convInline, err := guards.ConvertGuardrails("---\nmode: dry-run # observe only\n---\n\n# Body\n")
	if err != nil {
		t.Fatalf("ConvertGuardrails inline comment error: %v", err)
	}
	parsedInline, err := guards.ParsePolicy(convInline)
	if err != nil {
		t.Fatalf("ParsePolicy converted inline comment error: %v", err)
	}
	if parsedInline.Mode != "dry-run" {
		t.Fatalf("expected converted mode dry-run, got %q", parsedInline.Mode)
	}

	// 8. Misindented block list items must fail closed instead of attaching to prior list.
	misindentedVault := "---\nguards_spec: \"1.0\"\npii_redaction:\n  vault_allow_tools:\n    \"tickets.read\":\n      - \"customer_email\"\n- \"injected_field\"\n---\n"
	if _, err := guards.ParsePolicy(misindentedVault); err == nil {
		t.Fatal("expected ParseError on misindented top-level list item after vault_allow_tools")
	}
	misindentedDeny := "---\nguards_spec: \"1.0\"\npii_redaction:\n  deny_paths:\n    - \"**/.env\"\n      - \"**/*.pem\"\n---\n"
	if _, err := guards.ParsePolicy(misindentedDeny); err == nil {
		t.Fatal("expected ParseError on inconsistent block list item indentation")
	}
}

func TestNewReaderNeverSplitsUTF8Runes(t *testing.T) {
	cjkPrefix := strings.Repeat("漢", 300)
	secret := "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
	input := cjkPrefix + " 🔑 café=" + secret + " 完了"
	want := cjkPrefix + " 🔑 café=[OPENAI_KEY_REDACTED] 完了"

	// Feed 1 byte at a time so every 2-, 3-, and 4-byte UTF-8 sequence is split across input Read calls,
	// and read into a 5-byte buffer so outgoing chunks also test UTF-8 boundary alignment.
	r := guards.NewReader(iotest.OneByteReader(strings.NewReader(input)), guards.StreamOptions{
		HoldbackChars: 64,
	})
	buf := make([]byte, 5)
	var out bytes.Buffer
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if !utf8.Valid(chunk) {
				t.Fatalf("NewReader emitted invalid split UTF-8 chunk: %x", chunk)
			}
			out.Write(chunk)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected Read error: %v", err)
		}
	}
	if strings.ContainsRune(out.String(), utf8.RuneError) {
		t.Fatalf("output contains UTF-8 replacement rune U+FFFD")
	}
	if out.String() != want {
		t.Fatalf("UTF-8 NewReader mismatch:\ngot len=%d\nwant len=%d", out.Len(), len(want))
	}

	// Also test 1-byte output buffer caller (must make progress and reassemble valid UTF-8).
	r1 := guards.NewReader(iotest.OneByteReader(strings.NewReader(input)), guards.StreamOptions{
		HoldbackChars: 64,
	})
	b1 := make([]byte, 1)
	var out1 bytes.Buffer
	for {
		n, err := r1.Read(b1)
		if n > 0 {
			out1.Write(b1[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected 1-byte Read error: %v", err)
		}
	}
	if out1.String() != want {
		t.Fatalf("1-byte output buffer mismatch")
	}
}

func TestConcurrentDetectorAndRedactorSafety(t *testing.T) {
	key := "sk-" + "proj-" + "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m"
	payload := "Wire BE68539007547034 USD key=" + key + " mail=alice@company.rs"
	want := "Wire [IBAN] USD key=[OPENAI_KEY_REDACTED] mail=[EMAIL]"

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if got := guards.Redact(payload); got != want {
					t.Errorf("concurrent Redact mismatch: %q", got)
					return
				}
				if !guards.MatchDenyPath("apps/api/.ENV.production", []string{"**/.env.*"}) {
					t.Errorf("concurrent MatchDenyPath failed")
					return
				}
				if got := runStreamChunks(splitRuneChunks(payload, "3-rune"), guards.StreamOptions{}); got != want {
					t.Errorf("concurrent StreamRedactor mismatch: %q", got)
					return
				}
			}
		}()
	}
	wg.Wait()
}
