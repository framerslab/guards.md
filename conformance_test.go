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
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"guards.md"
	"guards.md/internal/core"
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
		ChildFolder                string         `json:"childFolder"`
		ExpectedError              bool           `json:"expectedError"`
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
		if (strings.HasSuffix(label, ".vaultAllowTools") || strings.HasSuffix(label, ".actions")) && !reflect.DeepEqual(actMap, expMap) {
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

func TestPolicyRedaction(t *testing.T) {
	const lists = "denylist: [\"acme-secret\", \"team_\"]\n  allowlist: [\"help@acme.com\", \"team_ok\"]"
	const sample = "ACME-secret help@acme.com bob@acme.com team_ok TEAM_A-b2."
	allowed := "team_" + strings.Repeat("a", 130)
	tail := "-e29b-41d4-a716-446655440000" + strings.Repeat(" ", 40)
	for _, tc := range []struct{ settings, input, want string }{
		{lists, sample, "[CUSTOM_DENYLIST_REDACTED] help@acme.com [EMAIL] team_ok [CUSTOM_DENYLIST_REDACTED]."},
		{lists + "\n  style: mask", "ACME-secret bob@acme.com", "[CUSTOM_DENYLIST_REDACTED] bob***"},
		{lists + "\n  style: category-tag", "ACME-secret bob@acme.com", "[CUSTOM_DENYLIST] [EMAIL]"},
		{lists + "\n  style: indexed-placeholder", "ACME-secret team_X", "[CUSTOM_DENYLIST_1] [CUSTOM_DENYLIST_2]"},
		{lists + "\n  enabled: false", sample, sample},
		{"allowlist: [\"help.desk@acme.com\"]", "help.desk@acme.com", "help.desk@acme.com"},
		{"denylist: [\"🌍café-\"]\n  style: hash", "🌍CAFÉ-42", "[CUSTOM_DENYLIST_b4646830]"},
		{"style: hash", "DB_PASSWORD=WinterOrbit9472! bob@acme.com", "DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]"},
		{"code_diff_immunity: false", "127.0.0.1", "[IP_ADDRESS]"},
		{"categories: [IP_ADDRESS]", "127.0.0.1 bob@acme.com", "127.0.0.1 bob@acme.com"},
		{"presets: [financial]", "bob@acme.com 4111111111111111", "bob@acme.com [CREDIT_CARD]"},
		{"categories: []", sample, sample},
		{"presets: []", sample, sample},
		{lists + "\n  categories: []", "acme-secret bob@acme.com", "[CUSTOM_DENYLIST_REDACTED] bob@acme.com"},
		{"denylist: [\"team_\"]\n  allowlist: [\"" + allowed + "\"]", allowed + "B.", "[CUSTOM_DENYLIST_REDACTED]."},
		{"denylist: [\"x 550e8400\"]", "x 550e8400" + tail, "[CUSTOM_DENYLIST_REDACTED]" + tail},
	} {
		policy, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n  " + tc.settings + "\n---\n")
		if err != nil {
			t.Fatal(err)
		}
		opts := guards.StreamOptionsFromPolicy(policy)
		if got := guards.RedactWithOptions(tc.input, opts); got != tc.want {
			t.Errorf("%s one pass: got %q, want %q", tc.settings, got, tc.want)
		}
		if got := runStreamChunks(splitRuneChunks(tc.input, "1-rune"), opts); got != tc.want {
			t.Errorf("%s stream: got %q, want %q", tc.settings, got, tc.want)
		}
	}
}

func TestRootGuardsMDParses(t *testing.T) {
	if guards.Version != "1.6.0" {
		t.Fatalf("expected guards.Version 1.6.0, got %q", guards.Version)
	}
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

func TestPolicyTreeUsesOnlyTheConfiguredRoot(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "apps", "pay")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(dir, settings string) {
		t.Helper()
		text := "---\nguards_spec: 1.0\n" + settings + "\n---\n"
		if err := os.WriteFile(filepath.Join(dir, "GUARDS.md"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(root, "mode: dry-run\nallow_subdir_relax: true\ndeny_paths: []")
	write(sub, "pii_redaction:\n  deny_paths: [ledger.csv, keys/]")
	report := core.ValidatePolicyTree(root)
	if !report.OK || len(report.Policies) != 2 || report.Policies[1].DenyPathsCount != 2 || report.Policies[1].Mode != "dry-run" {
		t.Fatalf("unexpected child policy: %+v", report)
	}
	write(sub, "mode: enforce")
	report = core.ValidatePolicyTree(root)
	if !report.OK || len(report.Notices) != 1 || report.Policies[1].Mode != "dry-run" || report.Policies[1].DenyPathsCount != 0 {
		t.Fatalf("expected only a notice for the child mode, got %+v", report)
	}
	write(sub, "mode: enforce\ndeny_paths:\n  - a//b")
	report = core.ValidatePolicyTree(root)
	if report.OK || len(report.Errors) != 1 || !strings.Contains(report.Errors[0], "apps/pay/GUARDS.md: GUARDS.md line 5") {
		t.Fatalf("expected a child list error, got %v", report.Errors)
	}
	write(sub, "mode: enforce")
	write(root, "unsupported: true")
	if _, err := guards.LoadPolicy(sub); err != nil {
		t.Fatalf("read above the configured folder: %v", err)
	}
}

func TestMergeSubfolderReadsOnlyPathLists(t *testing.T) {
	parent, err := guards.ParsePolicy("---\nguards_spec: 1.0\ndeny_paths: []\n---")
	if err != nil {
		t.Fatal(err)
	}
	for _, child := range []string{"# No settings", "---\nmode: invalid\n---"} {
		merged, err := guards.MergeSubfolder(parent, child, "app")
		if err != nil || len(merged.PIIRedaction.DenyPaths) != 0 {
			t.Fatalf("unexpected additions: %+v, %v", merged, err)
		}
	}
	child := "---\nactions:\n  deny_paths: [!ignored]\npii_redaction:\n  other:\n    deny_paths: bad\n  deny_paths: [second, first]\ndeny_paths: [first]\n---"
	merged, err := guards.MergeSubfolder(parent, child, "app")
	if err != nil || strings.Join(merged.PIIRedaction.DenyPaths, ",") != "app/**/first,app/**/second" {
		t.Fatalf("unexpected paths: %+v, %v", merged, err)
	}
	for settings, line := range map[string]int{
		"deny_paths: []\ndeny_paths: []\n---":                     3,
		"pii_redaction:\n  deny_paths: wrong\n---":                3,
		"pii_redaction:\n  deny_paths: []\n  deny_paths: []\n---": 4,
		"deny_paths: []":        2,
		"deny_paths:\n  -\n---": 3,
	} {
		var pe *guards.ParseError
		if _, err := guards.MergeSubfolder(parent, "---\n"+settings, "app"); !errors.As(err, &pe) || pe.Line != line {
			t.Fatalf("expected line %d, got %v", line, err)
		}
	}
}

func TestPathSyntaxAndScope(t *testing.T) {
	const header = "---\nguards_spec: 1.0\n"
	for settings, want := range map[string]int{
		"issuer: @name":                           3,
		"issuer: null":                            3,
		"redaction:\n  deny_paths: [x]":           4,
		"deny_paths:\n  - ok\n  - a/./b":          5,
		"pii_redaction:\n  allowlist:\n# comment": 4,
		"pii_redaction:\n  deny_paths: [a//b]":    4,
		"deny_paths: [a,]":                        3,
		"redaction:\n  denylist: [*.csv]":         4,
	} {
		var pe *guards.ParseError
		if _, err := guards.ParsePolicy(header + settings + "\n---"); !errors.As(err, &pe) || pe.Line != want {
			t.Fatalf("want line %d, got %v", want, err)
		}
	}
	p, err := guards.ParsePolicy(header + "pii_redaction:\n  deny_paths: [second, first]\ndeny_paths: [first]\nanti_gaslighting:\n  enabled: false\n---")
	if err != nil || !reflect.DeepEqual(p.PIIRedaction.DenyPaths, []string{"**/first", "**/second"}) {
		t.Fatalf("unexpected path order: %v", err)
	}
	for _, suffix := range []string{".defaults", ".dist", ".schema", ".d.ts", ".pub"} {
		name := "folder/public" + suffix
		if guards.MatchDenyPath(name, []string{"folder/*"}) ||
			!guards.MatchDenyPath(name, []string{"folder/*", "*" + suffix}) ||
			!guards.MatchDenyPath(name, []string{"folder"}) ||
			!guards.MatchDenyPath(name, []string{"folder/"}) {
			t.Errorf("unexpected suffix handling for %s", suffix)
		}
	}
}

func TestActionsBeforeVersion(t *testing.T) {
	const start = "---\nactions:\n  send_message: ask\n  deploy: deny\nguards_spec: "
	if _, err := guards.ParsePolicy(start + "1.0\n---"); err == nil || err.Error() != `GUARDS.md line 2: actions needs guards_spec: "1.1"` {
		t.Fatalf("wrong version error: %v", err)
	}
	root, err := guards.ParsePolicy(start + "1.1\n---")
	if err != nil {
		t.Fatal(err)
	}
	merged, err := guards.MergeSubfolder(root, "---\nguards_spec: 1.0\nactions: bad\n---", "pkg")
	if err != nil {
		t.Fatal(err)
	}
	if merged.GuardsSpec != "1.1" || !reflect.DeepEqual(merged.ActionOrder, []string{"send_message", "deploy"}) || !reflect.DeepEqual(merged.Actions, root.Actions) {
		t.Fatal("subfolder changed the root rules")
	}
}

func TestConformanceFixtures(t *testing.T) {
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
			merged, err := guards.MergeSubfolder(parent, c.ChildMarkdown, c.ChildFolder)
			if (err != nil) != c.ExpectedError {
				t.Fatalf("expected merge error %t, got %v", c.ExpectedError, err)
			}
			if err != nil {
				return
			}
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

	want := len(suite.ParseValid) + len(suite.ParseInvalid) + len(suite.MergeMonotonic) +
		len(suite.DenyPathCases) + len(suite.StreamingVectors) + len(suite.ConvertGuardrailsCases)
	if checked != want {
		t.Fatalf("expected %d conformance checks, ran %d", want, checked)
	}
}

func TestCIExtraEndToEndAndAll36Detectors(t *testing.T) {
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
		{"POSTGRES_PASSWORD=correct-horse-battery-staple", "[PASSWORD_REDACTED]"},
		{"DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2", "[PASSWORD_REDACTED]"},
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

func TestLongSignInTokensAndKeysInPieces(t *testing.T) {
	check := func(input, want string) {
		t.Helper()
		if got := guards.Redact(input); got != want {
			t.Errorf("one pass: got %q, want %q", got, want)
		}
		for _, size := range []int{1, 4, 16, 64} {
			var chunks []string
			for rest := []rune(input); len(rest) > 0; {
				n := min(len(rest), size)
				chunks = append(chunks, string(rest[:n]))
				rest = rest[n:]
			}
			if got := runStreamChunks(chunks, guards.StreamOptions{}); got != want {
				t.Errorf("pieces of %d: got %q, want %q", size, got, want)
			}
		}
	}
	var token string
	for _, length := range []int{1300, 3000, 9000} {
		token = "eyJ" + "Ab3_-Z.eyJ" + strings.Repeat("z9P_", length/4) + "." + strings.Repeat("V7w_", 4)
		check("["+token+"].", "[[JWT_BEARER_REDACTED]].")
	}
	check("Bearer "+token+".+/==, ok", "Bearer [JWT_BEARER_REDACTED], ok")
	check("AUTH_TOKEN="+token+"=; ok", "AUTH_TOKEN=[JWT_BEARER_REDACTED]; ok")
	check("eyJ"+"Ab3_-Z.eyJz9P_Q7."+strings.Repeat("a", 683)+".", "[JWT_BEARER_REDACTED].")
	check("Bearer "+strings.Repeat("Xy3_", 100), "Bearer [API_KEY_REDACTED]")
	check("Basic "+strings.Repeat("Q7+/", 600)+"==; ok", "Basic [API_KEY_REDACTED]; ok")
	key := "sk-" + "proj-" + strings.Repeat("Ab3Z", 10)
	check("密钥是"+key+"は"+key+"é", "密钥是[OPENAI_KEY_REDACTED]は[OPENAI_KEY_REDACTED]é")
	check("--db-password S3cret"+"Passw0rd", "--db-password [PASSWORD_REDACTED]")
	check("--no-password file"+"name.txt", "--no-password filename.txt")
	check("--skip.password=file"+"name.txt", "--skip.password=filename.txt")

	header := "eyJ" + strings.Repeat("eyJ", 2730) + "-Z"
	body := ".eyJ" + strings.Repeat("z9P_", 4096)
	signature := "." + strings.Repeat("V7w_", 4)
	if guards.Redact(header+body+signature) != "[JWT_BEARER_REDACTED]" {
		t.Error("token at both length limits")
	}
	for _, text := range []string{"-" + token, header + "x" + body + signature, header + body + "x" + signature} {
		if guards.Redact(text) != text {
			t.Error("unexpected sign-in token")
		}
	}
	check(token[:len(token)-1], token[:len(token)-1])
}

func TestStreamingDrainOversizedAndStyles(t *testing.T) {
	// 1. Oversized PEM drain preserving footer boundary context before following OpenAI key.
	pemBegin := "-----BEGIN PRIVATE KEY-----"
	pemEnd := "-----END PRIVATE KEY-----"
	for _, size := range []int{3000, 20000} {
		body := pemBegin + "\n" + strings.Repeat("A", size) + "\n" + pemEnd
		for _, parts := range [][]string{{body, " after"}, {body + " after"}, {body[:2500], body[2500:] + " after"}} {
			if got := runStreamChunks(parts, guards.StreamOptions{}); got != "[PEM_PRIVATE_KEY_REDACTED] after" {
				t.Fatalf("lost PEM boundary at body size %d", size)
			}
		}
	}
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
		"eyJ" + "Ab3_-Z.eyJ" + strings.Repeat("a", 80) + "." + strings.Repeat("b", 16),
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

	// 5. Root-only boundaries and oversized denylist parse failure.
	parent, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: block_secrets\n---\n")
	if err != nil {
		t.Fatal(err)
	}
	child, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: redact\n---\n")
	if err != nil {
		t.Fatal(err)
	}
	if merged, err := guards.MergePoliciesInFolder(parent, child, "apps/pay"); err != nil || merged.Boundaries != parent.Boundaries {
		t.Fatalf("expected parent boundaries, got %+v, %v", merged, err)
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

func TestPasswordDetectorPositivesAndNegatives(t *testing.T) {
	positives := []struct {
		input string
		want  string
	}{
		{
			"POSTGRES_PASSWORD=correct-horse-battery-staple",
			"POSTGRES_PASSWORD=[PASSWORD_REDACTED]",
		},
		{
			"DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2",
			"DB_PASSWORD=[PASSWORD_REDACTED]",
		},
		{
			`{"dbPassword": "CorrectHorseBattery99!", "userPassphrase": "Winter2026!Passphrase"}`,
			`{"dbPassword": "[PASSWORD_REDACTED]", "userPassphrase": "[PASSWORD_REDACTED]"}`,
		},
		{
			"auth-password: SuperSecretYaml99!\nspring.datasource.password = SuperSecretProp99!",
			"auth-password: [PASSWORD_REDACTED]\nspring.datasource.password = [PASSWORD_REDACTED]",
		},
		{
			`adminPassword := "GoShortVarPass99!"`,
			`adminPassword := "[PASSWORD_REDACTED]"`,
		},
		{
			`password = "password9876!"`,
			`password = "[PASSWORD_REDACTED]"`,
		},
		{
			`db_pwd=ProdDbSecret99! DB_PWD=ProdDbSecret88! dbPwd="ProdDbSecret77!" pwd="ExactLowerPwd99!" Pwd="TitleCasePwd99!"`,
			`db_pwd=[PASSWORD_REDACTED] DB_PWD=[PASSWORD_REDACTED] dbPwd="[PASSWORD_REDACTED]" pwd="[PASSWORD_REDACTED]" Pwd="[PASSWORD_REDACTED]"`,
		},
		{
			"cli --password=Winter2026!Pass --passwd \"QuotedCliPass99!\" --passphrase 'SingleCliPass88!' --pwd=PipePass99!|cat",
			"cli --password=[PASSWORD_REDACTED] --passwd \"[PASSWORD_REDACTED]\" --passphrase '[PASSWORD_REDACTED]' --pwd=[PASSWORD_REDACTED]|cat",
		},
		{
			`mysql -u admin -pMySqlRoot99! && mysqldump -h db -p"DumpSecret88!" app && mariadb -u root -pMariaSecret77!`,
			`mysql -u admin -p[PASSWORD_REDACTED] && mysqldump -h db -p"[PASSWORD_REDACTED]" app && mariadb -u root -p[PASSWORD_REDACTED]`,
		},
		{
			"https://api.internal/login?password=UrlQueryPass88!&next=/app",
			"https://api.internal/login?password=[PASSWORD_REDACTED]&next=/app",
		},
		{
			"https://api.internal/auth?user=alice&passwd=SecondPass88!&pwd=ThirdPass99!#done",
			"https://api.internal/auth?user=alice&passwd=[PASSWORD_REDACTED]&pwd=[PASSWORD_REDACTED]#done",
		},
		{
			`password="abcdefgh SECRET_TAIL"`,
			`password="[PASSWORD_REDACTED]"`,
		},
		{
			`passphrase: "correct horse battery staple"`,
			`passphrase: "[PASSWORD_REDACTED]"`,
		},
		{
			`cli --password "correct12 horse battery staple" --ok`,
			`cli --password "[PASSWORD_REDACTED]" --ok`,
		},
		{
			"DB_PASSWORD=prod.db.secret.2024",
			"DB_PASSWORD=[PASSWORD_REDACTED]",
		},
		{
			"DB_PASSWORD=new-Prod-Secret-2024",
			"DB_PASSWORD=[PASSWORD_REDACTED]",
		},
		{
			`password="null-safe-pass-2026"`,
			`password="[PASSWORD_REDACTED]"`,
		},
		{
			"DB_PASSWORD=Tr0ub4dor(1)[2]Prod",
			"DB_PASSWORD=[PASSWORD_REDACTED]",
		},
	}

	for _, tc := range positives {
		if got := guards.Redact(tc.input); got != tc.want {
			t.Fatalf("Redact(%q):\ngot:  %q\nwant: %q", tc.input, got, tc.want)
		}
		for _, mode := range []string{"1-rune", "3-rune", "random"} {
			got := runStreamChunks(splitRuneChunks(tc.input, mode), guards.StreamOptions{})
			if got != tc.want {
				t.Fatalf("StreamRedactor(%s) on %q:\ngot:  %q\nwant: %q", mode, tc.input, got, tc.want)
			}
		}
	}

	oversizedPass := "POSTGRES_PASSWORD=" + strings.Repeat("P9x!", 25) + " next=ok"
	smallOpts := guards.StreamOptions{
		HoldbackChars: 32,
		MaxTokenChars: 64,
	}
	if got := runStreamChunks(splitRuneChunks(oversizedPass, "4-rune"), smallOpts); got != "POSTGRES_PASSWORD=[PASSWORD_REDACTED] next=ok" {
		t.Fatalf("oversized PASSWORD drain mismatch: %q", got)
	}
	oversizedScreaming := []string{
		"DB_PASSWORD=Tr0ub4dor(1)[2]" + strings.Repeat("Z", 70),
		" next=ok",
	}
	if got := runStreamChunks(oversizedScreaming, smallOpts); got != "DB_PASSWORD=[PASSWORD_REDACTED] next=ok" {
		t.Fatalf("oversized screaming PASSWORD drain mismatch: %q", got)
	}
	oversizedQuoted := `json "dbPassword": "` + strings.Repeat("P ", 45) + `" ok`
	if got := runStreamChunks(splitRuneChunks(oversizedQuoted, "4-rune"), smallOpts); got != `json "dbPassword": "[PASSWORD_REDACTED]" ok` {
		t.Fatalf("oversized quoted PASSWORD drain mismatch: %q", got)
	}
	oversizedURL := []string{
		"https://api.internal/login?password=" + strings.Repeat("A", 80),
		strings.Repeat("B", 20) + "&next=ok",
	}
	if got := runStreamChunks(oversizedURL, smallOpts); got != "https://api.internal/login?password=[PASSWORD_REDACTED]&next=ok" {
		t.Fatalf("oversized URL PASSWORD drain mismatch: %q", got)
	}

	legacyCatPol, err := guards.ParsePolicy("---\nguards_spec: \"1.0\"\npii_redaction:\n  categories: [\"ENV_SECRET_ASSIGNMENT\"]\n---\n")
	if err != nil {
		t.Fatalf("parse legacy categories policy: %v", err)
	}
	legacyOpts := guards.StreamOptionsFromPolicy(legacyCatPol)
	if got := guards.RedactWithOptions("DB_PASSWORD=prod.db.secret.2024", legacyOpts); got != "DB_PASSWORD=[PASSWORD_REDACTED]" {
		t.Fatalf("legacy ENV_SECRET_ASSIGNMENT category compatibility mismatch: %q", got)
	}
	if got := runStreamChunks(splitRuneChunks("DB_PASSWORD=prod.db.secret.2024", "3-rune"), legacyOpts); got != "DB_PASSWORD=[PASSWORD_REDACTED]" {
		t.Fatalf("legacy ENV_SECRET_ASSIGNMENT stream mismatch: %q", got)
	}

	negatives := []string{
		"PWD=/srv/app/current\nOLDPWD=/srv/app/previous",
		"db_pwd=/var/lib/postgresql/data\npwd=./scripts/run.sh\ndbPwd=~/secrets/db\npwd=C:\\Users\\admin\\app",
		"mkdir -p dist/assets/icons\ndocker run -p 8080:8080 mysql\nmysql -u root -P 33061234",
		`password := os.Getenv("DB_PASS")`,
		"password = process.env.DB_PASSWORD",
		`password = std::env::var("DB_PASSWORD")`,
		"if password == confirmPassword { return }",
		"if password === confirmPassword { return }",
		`if password != "SuperSecret99!" { return }`,
		`password = "YOUR_PASSWORD"`,
		`password = "replace-me"`,
		`autocomplete="current-password" and "new-password"`,
		"type Login struct { password: string }",
		`db_pwd = "<password>"`,
		`password = "{password}"`,
		`password = "[PASSWORD_REDACTED]"`,
		`password = "$DB_PASSWORD"`,
		`password = "${DB_PASSWORD}"`,
		`password = "{{ secrets.DB_PASSWORD }}"`,
		`password = "${{ secrets.DB_PASSWORD }}"`,
		`password = "%DB_PASSWORD%"`,
		`password = "op://prod/postgres/password"`,
		`password = "vault:secret/data/db#password"`,
		`password = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db"`,
		`password = "/run/secrets/postgres_password"`,
		`password = "********"`,
		`password = "xxxxxxxx"`,
		`password = "••••••••"`,
		`password = "--------"`,
		"password = confirmPassword",
		`password = "short7!"`,
		"https://api.internal/sso?password=" + strings.Repeat("A1b2", 35) + "&next=/app",
	}

	for _, neg := range negatives {
		if got := guards.Redact(neg); got != neg {
			t.Fatalf("expected negative PASSWORD input untouched:\nin:  %q\ngot: %q", neg, got)
		}
	}
}

func TestInitForceKeepsTheOldPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "GUARDS.md")
	run := func() string {
		t.Helper()
		var out, errOut bytes.Buffer
		if rc := core.RunInitCLI([]string{"--dir", dir, "--force"}, &out, &errOut); rc != 0 {
			t.Fatalf("init --force ended with %d: %s", rc, errOut.String())
		}
		return out.String()
	}
	for _, step := range [][2]string{
		{"GUARDS.md.bak", "# Caf\xe9\r\n"},
		{"GUARDS.md.bak-2", "\xff\xfe#\x00"},
	} {
		name, old := step[0], step[1]
		if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		if said := run(); !strings.Contains(said, name) {
			t.Fatalf("the copy %s is not named: %s", name, said)
		}
		kept, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(kept) != old {
			t.Fatalf("%s holds %q (%v), want %q", name, kept, err, old)
		}
	}
	// The new file over the same file leaves no third copy.
	run()
	if _, err := os.Lstat(path + ".bak-3"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a copy of the same file was written: %v", err)
	}
}

func TestInsertOrUpdateEarlyFenceAndInitCLI(t *testing.T) {
	// 1. Bare init in directory without AGENTS.md writes GUARDS.md and leaves AGENTS.md absent.
	bareDir := t.TempDir()
	var outBuf, errBuf bytes.Buffer
	if rc := core.RunInitCLI([]string{"--dir", bareDir}, &outBuf, &errBuf); rc != 0 {
		t.Fatalf("bare init failed (rc=%d): %s", rc, errBuf.String())
	}
	guardsBytes, err := os.ReadFile(filepath.Join(bareDir, "GUARDS.md"))
	if err != nil {
		t.Fatalf("expected GUARDS.md written: %v", err)
	}
	if _, err := guards.ParsePolicy(string(guardsBytes)); err != nil {
		t.Fatalf("written GUARDS.md failed ParsePolicy: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(bareDir, "AGENTS.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected AGENTS.md absent on bare init, got err=%v", err)
	}

	// 2. Existing AGENTS.md (even mentioning GUARDS.md in prose) is updated early in place after H1 + intro paragraph.
	existingDir := t.TempDir()
	initialAgents := "# Repository Guide\n\nThis service uses GUARDS.md conventions.\nKeep builds reproducible.\n\n## Development\n\nPush branches to run CI.\n"
	agentsFile := filepath.Join(existingDir, "AGENTS.md")
	if err := os.WriteFile(agentsFile, []byte(initialAgents), 0o644); err != nil {
		t.Fatalf("write initial AGENTS.md: %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{existingDir}, &outBuf, &errBuf); rc != 0 {
		t.Fatalf("init with existing AGENTS.md failed (rc=%d): %s", rc, errBuf.String())
	}
	updatedBytes, err := os.ReadFile(agentsFile)
	if err != nil {
		t.Fatalf("read updated AGENTS.md: %v", err)
	}
	wantEarly := "# Repository Guide\n\nThis service uses GUARDS.md conventions.\nKeep builds reproducible.\n\n" +
		core.AgentsMDLinkBlock +
		"\n## Development\n\nPush branches to run CI.\n"
	if string(updatedBytes) != wantEarly {
		t.Fatalf("early AGENTS.md placement mismatch:\ngot:\n%s\nwant:\n%s", string(updatedBytes), wantEarly)
	}
	// Re-running init must be idempotent.
	outBuf.Reset()
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{existingDir}, &outBuf, &errBuf); rc != 0 {
		t.Fatalf("second init failed (rc=%d): %s", rc, errBuf.String())
	}
	secondBytes, err := os.ReadFile(agentsFile)
	if err != nil {
		t.Fatalf("read second AGENTS.md: %v", err)
	}
	if string(secondBytes) != wantEarly {
		t.Fatalf("idempotent init changed AGENTS.md:\ngot:\n%s", string(secondBytes))
	}

	// 3. BOM + CRLF + frontmatter + immediate bullet list + fenced code block containing marker text.
	bomCRLFInput := "\uFEFF---\r\ntitle: Agent Rules\r\n---\r\n\r\n# Agent Rules\r\n\r\n- Run CI.\r\n\r\n```markdown\r\n<!-- guards-md:start -->\r\nexample\r\n<!-- guards-md:end -->\r\n```\r\n"
	gotBOM, err := core.InsertOrUpdateEarlyFence(bomCRLFInput)
	if err != nil {
		t.Fatalf("InsertOrUpdateEarlyFence BOM+CRLF error: %v", err)
	}
	if !strings.HasPrefix(gotBOM, "\uFEFF---\r\ntitle: Agent Rules\r\n---\r\n\r\n# Agent Rules\r\n\r\n<!-- guards-md:start -->\r\n") {
		t.Fatalf("unexpected BOM+CRLF prefix:\n%q", gotBOM)
	}
	if strings.Contains(strings.ReplaceAll(gotBOM, "\r\n", ""), "\n") {
		t.Fatalf("expected uniform CRLF line endings in %q", gotBOM)
	}

	// 4. Legacy bottom block after ## heading migrates cleanly to early position.
	legacyDoc := "# Monorepo\n\n## Testing\n\nUse CI.\n\n<!-- guards-md:start -->\n## Guardrails\n\n- Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md) and enforced externally.\n<!-- guards-md:end -->\n"
	migrated, err := core.InsertOrUpdateEarlyFence(legacyDoc)
	if err != nil {
		t.Fatalf("legacy migration error: %v", err)
	}
	wantMigrated := "# Monorepo\n\n" + core.AgentsMDLinkBlock + "\n## Testing\n\nUse CI.\n"
	if migrated != wantMigrated {
		t.Fatalf("legacy migration mismatch:\ngot:\n%s\nwant:\n%s", migrated, wantMigrated)
	}

	// 5. --link-agents-md creates AGENTS.md when absent; --no-link-agents-md leaves existing AGENTS.md untouched.
	createAgentsDir := t.TempDir()
	outBuf.Reset()
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", createAgentsDir, "--link-agents-md"}, &outBuf, &errBuf); rc != 0 {
		t.Fatalf("init --link-agents-md failed (rc=%d): %s", rc, errBuf.String())
	}
	createdAgents, err := os.ReadFile(filepath.Join(createAgentsDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read created AGENTS.md: %v", err)
	}
	wantCreated := "# AGENTS.md\n\n" + core.AgentsMDLinkBlock
	if string(createdAgents) != wantCreated {
		t.Fatalf("created AGENTS.md mismatch:\n%q", string(createdAgents))
	}

	noLinkDir := t.TempDir()
	origNoLink := "# Keep Me Untouched\n"
	if err := os.WriteFile(filepath.Join(noLinkDir, "AGENTS.md"), []byte(origNoLink), 0o644); err != nil {
		t.Fatalf("write no-link AGENTS.md: %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", noLinkDir, "--no-link-agents-md"}, &outBuf, &errBuf); rc != 0 {
		t.Fatalf("init --no-link-agents-md failed (rc=%d): %s", rc, errBuf.String())
	}
	afterNoLink, err := os.ReadFile(filepath.Join(noLinkDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read no-link AGENTS.md: %v", err)
	}
	if string(afterNoLink) != origNoLink {
		t.Fatalf("expected --no-link-agents-md not to edit AGENTS.md, got %q", string(afterNoLink))
	}

	// 6. Conflicting flags, duplicate target dirs, unknown flags, and malformed fences fail closed with exit code 1.
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", t.TempDir(), "--link-agents-md", "--no-link-agents-md"}, &outBuf, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on conflicting flags, got %d", rc)
	}
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", t.TempDir(), t.TempDir()}, &outBuf, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on duplicate --dir and positional dir, got %d", rc)
	}
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", t.TempDir(), "--dir", t.TempDir()}, &outBuf, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on duplicate --dir flags, got %d", rc)
	}
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", t.TempDir(), "--unknown-flag"}, &outBuf, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on unknown flag, got %d", rc)
	}

	for _, badDoc := range []string{
		"# Bad\n<!-- guards-md:start -->\nunclosed\n",
		"# Bad\n<!-- guards-md:end -->\n<!-- guards-md:start -->\n",
		"# Bad\n<!-- guards-md:start -->\na\n<!-- guards-md:end -->\n<!-- guards-md:start -->\nb\n<!-- guards-md:end -->\n",
	} {
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, "AGENTS.md"), []byte(badDoc), 0o644); err != nil {
			t.Fatalf("write malformed AGENTS.md: %v", err)
		}
		outBuf.Reset()
		errBuf.Reset()
		if rc := core.RunInitCLI([]string{"--dir", badDir}, &outBuf, &errBuf); rc != 1 {
			t.Fatalf("expected rc=1 on malformed AGENTS.md %q, got %d", badDoc, rc)
		}
		if !strings.Contains(errBuf.String(), "Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers") {
			t.Fatalf("unexpected malformed fence stderr: %q", errBuf.String())
		}
	}

	// 7. Symlink escaping outside targetDir (and broken symlink) rejected; in-repo symlink written through.
	outerDir := t.TempDir()
	outsideFile := filepath.Join(outerDir, "outside-agents.md")
	if err := os.WriteFile(outsideFile, []byte("# Outside\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	repoDir := filepath.Join(outerDir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	escapeLink := filepath.Join(repoDir, "AGENTS.md")
	if symErr := os.Symlink(outsideFile, escapeLink); symErr != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink checks on windows without symlink privilege: %v", symErr)
			return
		}
		t.Fatalf("create escaping symlink: %v", symErr)
	}
	outBuf.Reset()
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", repoDir}, &outBuf, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on escaping AGENTS.md symlink, got %d", rc)
	}
	outsideAfter, err := os.ReadFile(outsideFile)
	if err != nil {
		t.Fatalf("read outside file: %v", err)
	}
	if string(outsideAfter) != "# Outside\n" {
		t.Fatalf("escaping symlink target was modified: %q", string(outsideAfter))
	}

	// Broken symlink inside repo must also fail closed.
	brokenDir := t.TempDir()
	if err := os.Symlink(filepath.Join(brokenDir, "MISSING.md"), filepath.Join(brokenDir, "AGENTS.md")); err != nil {
		t.Fatalf("create broken symlink: %v", err)
	}
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", brokenDir}, &outBuf, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on broken AGENTS.md symlink, got %d", rc)
	}

	// Valid in-repo symlink (AGENTS.md -> CLAUDE.md) updates CLAUDE.md without unlinking AGENTS.md.
	inRepoDir := t.TempDir()
	claudePath := filepath.Join(inRepoDir, "CLAUDE.md")
	if err := os.WriteFile(claudePath, []byte("# Claude Instructions\n\n## Rules\n\nStay safe.\n"), 0o644); err != nil {
		t.Fatalf("write CLAUDE.md: %v", err)
	}
	inRepoLink := filepath.Join(inRepoDir, "AGENTS.md")
	if err := os.Symlink("CLAUDE.md", inRepoLink); err != nil {
		t.Fatalf("create in-repo symlink: %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if rc := core.RunInitCLI([]string{"--dir", inRepoDir}, &outBuf, &errBuf); rc != 0 {
		t.Fatalf("expected rc=0 on in-repo symlink, got %d: %s", rc, errBuf.String())
	}
	linkInfo, err := os.Lstat(inRepoLink)
	if err != nil {
		t.Fatalf("lstat AGENTS.md symlink: %v", err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected AGENTS.md to remain a symlink, mode=%v", linkInfo.Mode())
	}
	claudeUpdated, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatalf("read updated CLAUDE.md: %v", err)
	}
	if !strings.Contains(string(claudeUpdated), "<!-- guards-md:start -->") {
		t.Fatalf("expected CLAUDE.md updated through symlink, got:\n%s", string(claudeUpdated))
	}
}

func TestReaderAgreement(t *testing.T) {
	const header = "---\nguards_spec: 1.0\n"
	dir := t.TempDir()
	for _, c := range []struct {
		text string
		line int
	}{
		{header + "deny_paths: []\x00\n---", 3},
		{header + "# \xff\n---", 3},
		{header + "---\n# \xe9", 4},
		{"\xff\xfe-\x00-\x00-\x00", 1},
		{header + "boundaries:\n  aaa: off\n  bbb: off\n---", 4},
		{header + "mode: wrong\nunknown: true\n---", 3},
		{header + "redaction:\n  presets:\n    - pii\n    - unknown\n---", 6},
		{header + "redaction:\n  denylist:\n    - " + strings.Repeat("é", 65) + "\n  max_token_chars: 64\n---", 5},
		{"---\nunknown: bad\nguards_spec: 1.2\n---", 3},
		{"---\n# \xff\nguards_spec: 1.2\n---", 3},
		{"---\nunknown: bad\n---", 1},
		{header + "issuer: \"a\tb\"\n---\n# Règles", 0},
	} {
		if err := os.WriteFile(filepath.Join(dir, "GUARDS.md"), []byte(c.text), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := guards.LoadPolicy(dir)
		var pe *guards.ParseError
		if c.line == 0 {
			if err != nil {
				t.Error(err)
			}
		} else if !errors.As(err, &pe) || pe.Line != c.line {
			t.Errorf("%q: expected line %d, got %v", c.text, c.line, err)
		} else if strings.Contains(c.text, "1.2") && pe.Error() != "GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program" {
			t.Error(pe)
		}
	}
	if !guards.MatchDenyPath("caf\xe9/.env", []string{"**/.env"}) || guards.MatchDenyPath("caf\xe9", []string{"caf�"}) {
		t.Error("invalid bytes must remain distinct")
	}
	for _, pat := range []string{"/", "./", "././a", "!x", "  "} {
		func() {
			defer func() {
				if _, ok := recover().(*guards.ParseError); !ok {
					t.Errorf("expected pattern error for %q", pat)
				}
			}()
			guards.MatchDenyPath("x", []string{"x", pat})
		}()
	}
	if _, err := guards.MergeSubfolder(guards.DefaultPolicy(), header+"deny_paths: [x]\n---", "apps/../pay"); err == nil {
		t.Error("accepted ..")
	}
}

func TestChildReaderAgreement(t *testing.T) {
	parent, err := guards.ParsePolicy("---\nguards_spec: 1.0\ndeny_paths: []\n---")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"deny_paths:[]", "deny_paths: []\x00", "\u00a0deny_paths: []", "deny_paths: [x]\n#\rhidden", "deny_paths:\n  - a\u00a0", "deny_paths: []\n---\n\xff"} {
		if _, err := guards.MergeSubfolder(parent, "---\n"+bad+"\n---", "apps"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	child := "---\ndeny_paths:future: invalid\nmode:dry-run\ndeny_paths: [x, /y]\n---"
	for folder, want := range map[string]string{"././": "**/x,/y", "apps\\.\\pay//": "apps/pay/**/x,apps/pay/y"} {
		p, err := guards.MergeSubfolder(parent, child, folder)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(p.PIIRedaction.DenyPaths, ","); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestQuotedTextAndASCIITokens(t *testing.T) {
	p, err := guards.ParsePolicy("---\nguards_spec: 1.0\nissuer: ' a''b\u00a0 '\nredaction:\n  enabled: FaLsE\n  vault_allow_tools:\n    \"a: b\":\n      - \"x\\\"y\"\n      - 'x\tz'\n---")
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer != " a'b\u00a0 " || p.PIIRedaction.Enabled || !reflect.DeepEqual(p.PIIRedaction.VaultAllowTools["a: b"], []string{"x\"y", "x\tz"}) {
		t.Fatal("quoted text or mixed-case boolean lost")
	}
}

func TestPolicyCompatibility(t *testing.T) {
	const header = "---\nguards_spec: 1.0\n"
	read := func(body string) *guards.Policy {
		t.Helper()
		p, err := guards.ParsePolicy(header + body + "\n---")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	parent := read("deny_paths: [Docs/x]\nboundaries:\n  memory_write: verify_and_redact")
	if parent.Boundaries != read("boundaries:\n  memory_write: redact").Boundaries {
		t.Fatal("memory_write alias")
	}
	for _, mode := range []string{"dry-run", "enforce"} {
		if read("mode: "+mode+"\nboundaries:\n  memory_write: block").Boundaries.MemoryWrite != "block" {
			t.Fatal(mode)
		}
	}
	child := *read("mode: dry-run\npii_redaction:\n  deny_paths: [*.csv, /docs/X]\n  categories: [ENV_SECRET_ASSIGNMENT]")
	merged := guards.MergePolicies(parent, &child)
	if merged.Mode != parent.Mode || !reflect.DeepEqual(merged.PIIRedaction.DenyPaths, []string{"Docs/x", "**/*.csv"}) ||
		!reflect.DeepEqual(child.PIIRedaction.Categories, []string{"ENV_SECRET_ASSIGNMENT"}) {
		t.Fatal("copied policy join")
	}
	if !reflect.DeepEqual(guards.MergePolicies(parent, guards.DefaultPolicy()), parent) {
		t.Fatal("child added defaults")
	}
	for _, name := range []string{"redaction", "pii_redaction"} {
		_, err := guards.ParsePolicy(header + name + ":\n  enabled: wrong\n---")
		if err == nil || !strings.Contains(err.Error(), name+".enabled") || name == "redaction" && strings.Contains(err.Error(), "pii_redaction") {
			t.Fatal(err)
		}
	}
	if read("issuer: \"  Example Lab  \"").Issuer != "  Example Lab  " {
		t.Fatal("lost quoted spaces")
	}
	tools := read("redaction:\n  vault_allow_tools:\n    O'Brien: [x, x]\n    '1':\n      - y\n      - y").PIIRedaction.VaultAllowTools
	if !reflect.DeepEqual(tools, map[string][]string{"O'Brien": {"x"}, "1": {"y"}}) {
		t.Fatal("tool field duplicates")
	}
	for _, key := range []string{"true", "1", "' '", "0x10"} {
		if _, err := guards.ParsePolicy(header + "redaction:\n  vault_allow_tools:\n    " + key + ": [x]\n---"); err == nil {
			t.Errorf("accepted tool name %q", key)
		}
	}
	for _, raw := range []string{"+1", "+0.5", ".5", "1.", "1e3", "1E-1", "0x10", "0o7", ".inf", "-.inf", ".nan", "-", "?", "*x"} {
		if _, err := guards.ParsePolicy(header + "redaction:\n  denylist: [" + raw + "]\n---"); err == nil {
			t.Errorf("read %q as text", raw)
		}
	}
	extra := "---\ndeny_paths: [*.csv]\npii_redaction:\n  deny_paths: [*.CSV]\n---"
	for _, folder := range []string{"./!app", "a*", "a?", "a{", "a}"} {
		if _, err := guards.MergeSubfolder(parent, extra, folder); err == nil {
			t.Fatal(folder)
		}
	}
	p, err := guards.MergeSubfolder(parent, extra, "app\\[id]\\(shop)")
	if err != nil || !reflect.DeepEqual(p.PIIRedaction.DenyPaths, []string{"Docs/x", "app/[id]/(shop)/**/*.csv"}) {
		t.Fatal("scope", err)
	}
}

func TestAstralDenylistAtEveryCut(t *testing.T) {
	word := strings.Repeat("📗", 33)
	p, err := guards.ParsePolicy("---\nguards_spec: 1.0\nredaction:\n  holdback_chars: 64\n  max_token_chars: 64\n  denylist: [" + word + "]\n---")
	if err != nil {
		t.Fatal(err)
	}
	opts := guards.StreamOptionsFromPolicy(p)
	pad := strings.Repeat(" ", 80)
	for i := 0; i <= 33; i++ {
		parts := []string{pad + word[:4*i], word[4*i:] + pad}
		if got := runStreamChunks(parts, opts); got != pad+"[CUSTOM_DENYLIST_REDACTED]"+pad {
			t.Fatalf("cut %d", i)
		}
	}
}
