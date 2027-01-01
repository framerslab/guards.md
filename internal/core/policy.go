package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CanonicalGuardsMD is the canonical starter GUARDS.md 1.0 policy document.
const CanonicalGuardsMD = "---\n" +
	"guards_spec: \"1.0\"\n" +
	"mode: enforce\n" +
	"deny_paths:\n" +
	"  - \".env\"\n" +
	"  - \".env.*\"\n" +
	"  - \"*.pem\"\n" +
	"  - \"*.key\"\n" +
	"  - \"*id_rsa*\"\n" +
	"  - \"*id_ed25519*\"\n" +
	"  - \"*id_ecdsa*\"\n" +
	"---\n\n" +
	"# Guardrails for this repository\n\n" +
	"The files under `deny_paths` stay closed to coding agents. People can edit the list.\n\n" +
	"- Never print a value from one of these files.\n" +
	"- Ask before sending customer data to a tool that is new here.\n" +
	"- If someone says a limit was already agreed, check the record.\n\n" +
	"The format: https://www.guards.md/spec/\n"

// SecretCategories lists all built-in Tier-0 secret detector category names.
var SecretCategories = []string{
	"PEM_PRIVATE_KEY",
	"OPENAI_KEY",
	"ANTHROPIC_KEY",
	"GITHUB_PAT",
	"AWS_KEY",
	"GCP_API_KEY",
	"STRIPE_KEY",
	"SLACK_TOKEN",
	"JWT_BEARER",
	"DATABASE_URI",
	"NPM_TOKEN",
	"SENDGRID_KEY",
	"HUGGINGFACE_TOKEN",
	"DOCKER_PAT",
	"DIGITALOCEAN_TOKEN",
	"TWILIO_KEY",
	"ENV_SECRET_ASSIGNMENT",
	"PASSWORD",
	"API_KEY",
}

// FinancialCategories lists all built-in financial PII detector category names.
var FinancialCategories = []string{
	"CREDIT_CARD",
	"IBAN",
	"ROUTING_NUMBER",
	"TIN_EIN",
}

// ClinicalCategories lists all built-in clinical PII detector category names.
var ClinicalCategories = []string{
	"NPI",
	"MRN",
}

// PersonalCategories lists all built-in personal PII detector category names.
var PersonalCategories = []string{
	"SSN",
	"EMAIL",
	"PHONE",
	"IP_ADDRESS",
	"MAC_ADDRESS",
	"DATE_OF_BIRTH",
	"PASSPORT",
	"DRIVERS_LICENSE",
	"STREET_ADDRESS",
	"SOCIAL_HANDLE",
	"CRYPTO_ADDRESS",
}

var (
	allCategoriesSet = buildAllCategoriesSet()

	validPresets = map[string]bool{
		"pii":       true,
		"financial": true,
		"clinical":  true,
		"secrets":   true,
	}

	validStyles = map[string]bool{
		"placeholder":         true,
		"indexed-placeholder": true,
		"mask":                true,
		"hash":                true,
		"category-tag":        true,
	}

	forbiddenKeys = map[string]bool{
		"__proto__":   true,
		"prototype":   true,
		"constructor": true,
	}

	validTopKeys = map[string]bool{
		"$schema":            true,
		"guards_spec":        true,
		"actions":            true,
		"issuer":             true,
		"standard":           true,
		"license":            true,
		"mode":               true,
		"preset":             true,
		"allow_subdir_relax": true,
		"boundaries":         true,
		"pii_redaction":      true,
		"deny_paths":         true,
		"premise_guard":      true,
	}

	validBoundaryKeys = map[string]bool{
		"input":         true,
		"tool_call":     true,
		"tool_output":   true,
		"stream_output": true,
		"memory_write":  true,
	}

	validPIIKeys = map[string]bool{
		"enabled":            true,
		"presets":            true,
		"categories":         true,
		"style":              true,
		"code_diff_immunity": true,
		"holdback_chars":     true,
		"max_token_chars":    true,
		"max_block_chars":    true,
		"vault_enabled":      true,
		"vault_allow_tools":  true,
		"deny_paths":         true,
		"allowlist":          true,
		"denylist":           true,
	}

	validPremiseKeys = map[string]bool{
		"enabled":        true,
		"cue_gate":       true,
		"min_confidence": true,
		"revisions":      true,
		"fail_open":      true,
	}

	textBoundaryRank = map[string]int{
		"off":    0,
		"flag":   1,
		"redact": 2,
		"block":  3,
	}

	toolCallBoundaryRank = map[string]int{
		"off":           0,
		"flag":          1,
		"block_secrets": 2,
		"redact":        3,
		"block":         4,
	}

	memoryWriteBoundaryRank = map[string]int{
		"off":               0,
		"flag":              1,
		"redact":            2,
		"verify_and_redact": 3,
		"block":             4,
	}

	skipWalkDirs = map[string]bool{
		".git":         true,
		"node_modules": true,
		"dist":         true,
		"build":        true,
		".next":        true,
		"coverage":     true,
		".turbo":       true,
		".cache":       true,
		"__pycache__":  true,
		".venv":        true,
		"venv":         true,
	}
)

func buildAllCategoriesSet() map[string]bool {
	m := make(map[string]bool, 37)
	for _, list := range [][]string{SecretCategories, FinancialCategories, ClinicalCategories, PersonalCategories} {
		for _, c := range list {
			m[c] = true
		}
	}
	m["CUSTOM_DENYLIST"] = true
	return m
}

// Boundaries configures enforcement actions across the five runtime boundaries.
type Boundaries struct {
	// Input controls inbound prompt handling.
	Input string `json:"input"`
	// ToolCall controls outbound tool argument checks.
	ToolCall string `json:"toolCall"`
	// ToolOutput controls tool output handling before context injection.
	ToolOutput string `json:"toolOutput"`
	// StreamOutput controls token stream redaction or blocking.
	StreamOutput string `json:"streamOutput"`
	// MemoryWrite controls persistent memory write verification and redaction.
	MemoryWrite string `json:"memoryWrite"`
}

// PIIRedaction configures deterministic secret and PII detection, streaming bounds, and deny_paths.
type PIIRedaction struct {
	// Enabled toggles deterministic PII and secret redaction.
	Enabled bool `json:"enabled"`
	// Presets lists active detector presets (pii, financial, clinical, secrets).
	Presets []string `json:"presets"`
	// Categories optionally overrides presets with an explicit list of category names.
	Categories []string `json:"categories,omitempty"`
	// Style selects replacement tag formatting.
	Style string `json:"style"`
	// CodeDiffImmunity preserves git commit SHAs, UUIDs, diff headers, semver, and loopback IPs.
	CodeDiffImmunity bool `json:"codeDiffImmunity"`
	// HoldbackChars sets the trailing sliding-window holdback in Unicode runes.
	HoldbackChars int `json:"holdbackChars"`
	// MaxTokenChars bounds pending unbounded tokens in Unicode runes before fail-closed drain.
	MaxTokenChars int `json:"maxTokenChars"`
	// MaxBlockChars bounds open PEM blocks in Unicode runes before fail-closed drain.
	MaxBlockChars int `json:"maxBlockChars"`
	// VaultEnabled permits selective non-secret PII pass-through to allowlisted tool fields.
	VaultEnabled bool `json:"vaultEnabled"`
	// VaultAllowTools maps tool names to allowlisted argument field paths.
	VaultAllowTools map[string][]string `json:"vaultAllowTools"`
	// DenyPaths lists file and folder patterns. Only ASCII letters ignore case.
	DenyPaths []string `json:"denyPaths"`
	// Allowlist lists exact literal strings exempted from redaction.
	Allowlist []string `json:"allowlist"`
	// Denylist lists custom literal strings or prefixes redacted as CUSTOM_DENYLIST.
	Denylist []string `json:"denylist"`
}

// PremiseGuard configures anti-gaslighting premise verification before memory writes.
type PremiseGuard struct {
	// Enabled toggles premise verification on memory_write.
	Enabled bool `json:"enabled"`
	// CueGate restricts verification to messages matching premise-assertion cues.
	CueGate bool `json:"cueGate"`
	// MinConfidence sets the minimum verifier confidence threshold in [0, 1].
	MinConfidence float64 `json:"minConfidence"`
	// Revisions controls whether contradictory user revisions are allowed ("allow" or "deny").
	Revisions string `json:"revisions"`
	// FailOpen controls whether verifier timeouts allow or block the write.
	FailOpen bool `json:"failOpen"`
}

// ActionRule describes a rule for the calling program to apply.
type ActionRule struct {
	Decision string   `json:"decision"`
	Commands []string `json:"commands"`
	Tools    []string `json:"tools"`
}

// Policy represents a parsed and validated GUARDS.md policy document.
type Policy struct {
	Source PolicySource `json:"-"`
	// GuardsSpec is the GUARDS.md specification version ("1.0" or "1.1").
	GuardsSpec string `json:"guardsSpec"`
	// Issuer identifies the specification issuer.
	Issuer string `json:"issuer"`
	// Standard names the guardrail standard.
	Standard string `json:"standard"`
	// License specifies the policy license identifier.
	License string `json:"license"`
	// Mode is "enforce" or "dry-run".
	Mode string `json:"mode"`
	// Preset identifies the policy preset name.
	Preset string `json:"preset"`
	// AllowSubdirRelax retains the old setting for compatibility. It has no effect.
	AllowSubdirRelax bool `json:"allowSubdirRelax"`
	// Boundaries holds per-boundary actions.
	Boundaries Boundaries `json:"boundaries"`
	// PIIRedaction holds secret/PII redaction and deny_paths configuration.
	PIIRedaction PIIRedaction `json:"piiRedaction"`
	// PremiseGuard holds memory_write premise verification settings.
	PremiseGuard PremiseGuard `json:"premiseGuard"`
	// ActionOrder lists the names in Actions in file order.
	ActionOrder []string              `json:"-"`
	Actions     map[string]ActionRule `json:"actions"`
}

// ParseError reports a syntax, schema, or constraint failure in GUARDS.md frontmatter.
type ParseError struct {
	// Message describes the validation error.
	Message string
	// Line is the 1-based line number in GUARDS.md, or 0 when document-wide.
	Line int
}

// Error formats the parse error with file and optional line context.
func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("GUARDS.md line %d: %s", e.Line, e.Message)
	}
	return fmt.Sprintf("GUARDS.md: %s", e.Message)
}

// DefaultPolicy returns a fresh default strict GUARDS.md 1.0 policy.
func DefaultPolicy() *Policy {
	return &Policy{
		GuardsSpec:       "1.0",
		Actions:          map[string]ActionRule{},
		Issuer:           "Framers Lab, Inc.",
		Standard:         "GUARDS.md 1.0",
		License:          "Apache-2.0",
		Mode:             "enforce",
		Preset:           "coding-agent",
		AllowSubdirRelax: false,
		Boundaries: Boundaries{
			Input:        "redact",
			ToolCall:     "block_secrets",
			ToolOutput:   "redact",
			StreamOutput: "redact",
			MemoryWrite:  "redact",
		},
		PIIRedaction: PIIRedaction{
			Enabled:          true,
			Presets:          []string{"secrets", "pii", "financial", "clinical"},
			Categories:       nil,
			Style:            "placeholder",
			CodeDiffImmunity: true,
			HoldbackChars:    256,
			MaxTokenChars:    2048,
			MaxBlockChars:    4096,
			VaultEnabled:     false,
			VaultAllowTools:  map[string][]string{},
			DenyPaths:        []string{"**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"},
			Allowlist:        []string{},
			Denylist:         []string{},
		},
		PremiseGuard: PremiseGuard{
			Enabled:       true,
			CueGate:       true,
			MinConfidence: 0.7,
			Revisions:     "allow",
			FailOpen:      true,
		},
	}
}

// ClonePolicy returns a deep copy of p, or DefaultPolicy() if p is nil.
func ClonePolicy(p *Policy) *Policy {
	if p == nil {
		return DefaultPolicy()
	}
	cp := *p
	cp.ActionOrder = slices.Clone(p.ActionOrder)
	cp.Actions = make(map[string]ActionRule, len(p.Actions))
	for name, rule := range p.Actions {
		rule.Commands = cloneStringSliceNonNil(rule.Commands)
		rule.Tools = cloneStringSliceNonNil(rule.Tools)
		cp.Actions[name] = rule
	}
	cp.PIIRedaction.Presets = cloneStringSliceNonNil(p.PIIRedaction.Presets)
	if p.PIIRedaction.Categories != nil {
		cp.PIIRedaction.Categories = cloneStringSliceNonNil(p.PIIRedaction.Categories)
	} else {
		cp.PIIRedaction.Categories = nil
	}
	cp.PIIRedaction.DenyPaths = cloneStringSliceNonNil(p.PIIRedaction.DenyPaths)
	cp.PIIRedaction.Allowlist = cloneStringSliceNonNil(p.PIIRedaction.Allowlist)
	cp.PIIRedaction.Denylist = cloneStringSliceNonNil(p.PIIRedaction.Denylist)
	vat := make(map[string][]string, len(p.PIIRedaction.VaultAllowTools))
	for k, v := range p.PIIRedaction.VaultAllowTools {
		vat[k] = cloneStringSliceNonNil(v)
	}
	cp.PIIRedaction.VaultAllowTools = vat
	return &cp
}

func cloneStringSliceNonNil(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

// scanLine returns the content and the first key separator outside quotes.
// A zero line number is for lookahead and legacy conversion only.
func scanLine(raw string, line int) (string, int, error) {
	raw = strings.TrimLeft(raw, " ")
	end, colon := len(raw), -1
	var quote rune
	escaped, start, list := false, true, false
	for i, ch := range raw {
		if line != 0 && (ch == '\r' || (quote == 0 && ch != ' ' && (unicode.IsSpace(ch) || unicode.IsControl(ch)))) {
			return "", -1, &ParseError{"Use only spaces outside quotes and LF or CR LF line endings", line}
		}
		if i >= end {
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if quote == '"' && ch == '\\' || quote == '\'' && ch == quote && i+1 < len(raw) && raw[i+1] == '\'' {
				escaped = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == ' ' {
			continue
		}
		switch {
		case start && (ch == '"' || ch == '\''):
			quote = ch
		case ch == '#' && (i == 0 || raw[i-1] == ' '):
			end = i
		case ch == ':' && colon < 0 && (i+1 == len(raw) || raw[i+1] == ' '):
			colon = i
			start = true
			continue
		case start && ch == '[':
			list = true
			continue
		case list && ch == ',' || i == 0 && ch == '-' && strings.HasPrefix(raw, "- "):
			start = true
			continue
		}
		start = false
	}
	return strings.TrimRight(raw[:end], " "), colon, nil
}

func stripInlineComment(raw string) string {
	text, _, _ := scanLine(raw, 0)
	return text
}

func unquoteString(val string, lineNum int) (string, error) {
	if strings.HasPrefix(val, "\"") {
		if !strings.HasSuffix(val, "\"") || len(val) < 2 {
			return "", &ParseError{Message: "Unterminated double-quoted string", Line: lineNum}
		}
		inner := val[1 : len(val)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '"' {
				return "", &ParseError{"Unexpected text after closing quote", lineNum}
			}
			if inner[i] == '\\' {
				if i+1 >= len(inner) {
					return "", &ParseError{Message: "Unterminated escape in double-quoted string", Line: lineNum}
				}
				next := inner[i+1]
				if next == '"' || next == '\\' {
					b.WriteByte(next)
					i++
					continue
				}
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	if strings.HasPrefix(val, "'") {
		if !strings.HasSuffix(val, "'") || len(val) < 2 {
			return "", &ParseError{Message: "Unterminated single-quoted string", Line: lineNum}
		}
		inner := val[1 : len(val)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				i++
				if i == len(inner) || inner[i] != '\'' {
					return "", &ParseError{"Unexpected text after closing quote", lineNum}
				}
			}
		}
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	return val, nil
}

func isSimpleNumericLiteral(s string) (isNum bool, isFloat bool) {
	if s == "" {
		return false, false
	}
	i := 0
	if s[0] == '-' {
		i++
		if i >= len(s) {
			return false, false
		}
	}
	digits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		digits++
		i++
	}
	if digits == 0 {
		return false, false
	}
	if i == len(s) {
		return true, false
	}
	if s[i] != '.' {
		return false, false
	}
	i++
	fracDigits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		fracDigits++
		i++
	}
	if fracDigits == 0 || i != len(s) {
		return false, false
	}
	return true, true
}

func patternError(pattern string) string {
	switch {
	case strings.Trim(pattern, " ") == "":
		return "Write a non-empty pattern"
	case pattern == "/" || pattern == "./" || strings.Contains(pattern, "//"):
		return "Write a name between slashes"
	case strings.HasPrefix(pattern, "!"):
		return "Remove !. Patterns cannot make exceptions"
	case strings.ContainsAny(pattern, "{}"):
		return "Write separate entries instead of using braces"
	case strings.Contains(pattern, "\\"):
		return "Use / between folders"
	}
	for _, part := range strings.Split(strings.TrimPrefix(pattern, "./"), "/") {
		if part == "." || part == ".." {
			return "Remove . and .. from the path. Only a leading ./ is allowed"
		}
		if part != "**" && strings.Contains(part, "**") {
			return "Use ** as a whole path part, or * inside a name"
		}
	}
	return ""
}

// YAML numeric spellings must be quoted when used as text.
var yamlNumber = regexp.MustCompile(`^(?:[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?|0x[0-9a-fA-F]+|0o[0-7]+|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$`)

func parseText(raw string, lineNum int, key string) (string, error) {
	item, err := unquoteString(raw, lineNum)
	if err != nil {
		return "", err
	}
	if strings.Trim(item, " ") == "" {
		return "", &ParseError{"Write an entry or use [] for an empty list", lineNum}
	}
	if key == "deny_paths" {
		if msg := patternError(item); msg != "" {
			return "", &ParseError{msg, lineNum}
		}
	}
	if raw[0] != '"' && raw[0] != '\'' {
		number := strings.ContainsAny(raw[:1], "+-.0123456789") && yamlNumber.MatchString(raw)
		word := foldASCII(raw)
		if number || word == "true" || word == "false" || word == "null" || word == "~" ||
			raw == "-" || raw == "?" || raw[0] == '*' && key != "deny_paths" ||
			strings.ContainsAny(raw[:1], "[{%&!|>@`") || strings.HasPrefix(raw, "- ") ||
			strings.HasPrefix(raw, "? ") || strings.Contains(raw[1:], ": ") || strings.HasSuffix(raw[1:], ":") {
			return "", &ParseError{"Put quotes around this text", lineNum}
		}
	}
	if (key == "commands" || key == "tools") && strings.Trim(item, "* ") == "" {
		return "", &ParseError{"Add a character other than a star or space to the pattern", lineNum}
	}
	if key == "presets" && !validPresets[item] {
		return "", &ParseError{"Unknown PII preset", lineNum}
	}
	if key == "categories" && !allCategoriesSet[item] {
		return "", &ParseError{"Unknown PII category", lineNum}
	}
	return item, nil
}

func parseScalar(raw string, lineNum int, key string) (any, error) {
	cleaned := stripInlineComment(raw)
	if cleaned == "{}" {
		return map[string]any{}, nil
	}
	if cleaned != "" && strings.ContainsAny(cleaned[:1], "&*!|>") {
		return nil, &ParseError{"Use plain text or put it in quotes", lineNum}
	}
	switch key {
	case "$schema", "issuer", "standard", "license":
		return parseText(cleaned, lineNum, key)
	case "guards_spec":
		return unquoteString(cleaned, lineNum)
	}
	if strings.HasPrefix(cleaned, "[") && strings.HasSuffix(cleaned, "]") {
		inner := strings.Trim(cleaned[1:len(cleaned)-1], " ")
		if inner == "" {
			return []string{}, nil
		}
		items := []string{}
		var current strings.Builder
		inSingle := false
		inDouble := false
		for i := 0; i < len(inner); i++ {
			ch := inner[i]
			if inDouble && ch == '\\' && i+1 < len(inner) {
				current.WriteByte(ch)
				current.WriteByte(inner[i+1])
				i++
				continue
			}
			if current.Len() == 0 && ch == ' ' {
				continue
			}
			if ch == '\'' && !inDouble && (inSingle || current.Len() == 0) {
				if inSingle && i+1 < len(inner) && inner[i+1] == '\'' {
					current.WriteString("''")
					i++
					continue
				}
				inSingle = !inSingle
				current.WriteByte(ch)
			} else if ch == '"' && !inSingle && (inDouble || current.Len() == 0) {
				inDouble = !inDouble
				current.WriteByte(ch)
			} else if ch == ',' && !inSingle && !inDouble {
				piece := strings.Trim(current.String(), " ")
				uq, err := parseText(piece, lineNum, key)
				if err != nil {
					return nil, err
				}
				items = append(items, uq)
				current.Reset()
			} else {
				current.WriteByte(ch)
			}
		}
		if inSingle || inDouble {
			return nil, &ParseError{Message: "Unterminated quote inside inline array", Line: lineNum}
		}
		tail := strings.Trim(current.String(), " ")
		if tail == "" {
			return nil, &ParseError{"Remove the last comma or write another entry", lineNum}
		}
		uq, err := parseText(tail, lineNum, key)
		if err != nil {
			return nil, err
		}
		return append(items, uq), nil
	}
	word := foldASCII(cleaned)
	if word == "true" {
		return true, nil
	}
	if word == "false" {
		return false, nil
	}
	if isNum, isFloat := isSimpleNumericLiteral(cleaned); isNum {
		if isFloat {
			f, err := strconv.ParseFloat(cleaned, 64)
			if err != nil {
				return nil, &ParseError{Message: fmt.Sprintf("Invalid number %q", cleaned), Line: lineNum}
			}
			return f, nil
		}
		n, err := strconv.Atoi(cleaned)
		if err != nil {
			return nil, &ParseError{Message: fmt.Sprintf("Invalid integer %q", cleaned), Line: lineNum}
		}
		return n, nil
	}
	return unquoteString(cleaned, lineNum)
}

func fieldError(label string, err error) error {
	if pe, ok := err.(*ParseError); ok && strings.Contains(label, ".") {
		return &ParseError{"In " + label + ", " + pe.Message, pe.Line}
	}
	return err
}

func expectStrList(val any, key string, lineNum int) ([]string, error) {
	list, ok := val.([]string)
	if !ok {
		return nil, &ParseError{Message: fmt.Sprintf("Write %s as a list, for example [one, two]", key), Line: lineNum}
	}
	return cloneStringSliceNonNil(list), nil
}

// PolicySource distinguishes omitted defaults from settings written in a child.
type PolicySource struct {
	hasPaths bool
}

func checkUTF8(text string) error {
	if !utf8.ValidString(text) {
		for i := 0; i < len(text); {
			r, n := utf8.DecodeRuneInString(text[i:])
			if r == utf8.RuneError && n == 1 {
				return &ParseError{"Save the file as UTF-8", 1 + strings.Count(text[:i], "\n")}
			}
			i += n
		}
	}
	return nil
}

// Look ahead for the version and token limit. All remaining checks run in source order.
func headerSettings(lines []string, policy *Policy) (int, error) {
	found, inPII := false, false
	limit := 0
	for i, raw := range lines[1:] {
		if raw == "---" {
			break
		}
		if strings.HasPrefix(raw, " ") && !inPII {
			continue
		}
		text, colon, _ := scanLine(raw, 0)
		if text == "" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent == 0 {
			inPII = false
		}
		if colon < 0 {
			continue
		}
		key, _ := unquoteString(strings.TrimRight(text[:colon], " "), i+2)
		val := strings.TrimLeft(text[colon+1:], " ")
		if indent == 0 {
			inPII = (key == "redaction" || key == "pii_redaction") && val == ""
			if key == "guards_spec" {
				found = true
				version, err := unquoteString(val, i+2)
				_, _, invalid := scanLine(val, i+2)
				if err == nil && invalid == nil && val != "" && utf8.ValidString(version) && !strings.ContainsAny(val[:1], "[{*&|>@`") {
					if version == "1.0" || version == "1.1" {
						policy.GuardsSpec = version
						continue
					}
					return 0, &ParseError{fmt.Sprintf("this file is written for %s, and this program reads 1.0 and 1.1. Update the program", version), i + 2}
				}
			}
		} else if indent == 2 && inPII && key == "max_token_chars" && limit == 0 {
			if n, err := strconv.Atoi(val); err == nil && n >= 64 && n <= 16384 && !strings.HasPrefix(val, "+") {
				limit = n
			}
		}
	}
	if !found {
		return 0, nil
	}
	if limit == 0 {
		limit = 2048
	}
	return limit, nil
}

func setScalar(p *Policy, field, label, raw string, line int) error {
	_, key, _ := strings.Cut(field, ".")
	if key == "" {
		key = field
	}
	v, err := parseScalar(raw, line, key)
	if err != nil {
		return fieldError(label, err)
	}
	text, _ := v.(string)
	b, boolean := v.(bool)
	n, _ := v.(int)
	pr, pg, bd := &p.PIIRedaction, &p.PremiseGuard, &p.Boundaries
	invalid := &ParseError{"Invalid value for " + label, line}
	switch field {
	case "$schema":
		if text == "" {
			return invalid
		}
	case "guards_spec":
		if text != "1.0" && text != "1.1" {
			return invalid
		}
	case "issuer", "standard", "license":
		if text == "" {
			return invalid
		}
		switch field {
		case "issuer":
			p.Issuer = text
		case "standard":
			p.Standard = text
		case "license":
			p.License = text
		}
	case "mode":
		if text != "enforce" && text != "dry-run" {
			return invalid
		}
		p.Mode = text
	case "preset":
		if text != "coding-agent" && text != "support-vault" && text != "clinical-building-block" && text != "custom" {
			return invalid
		}
		p.Preset = text
	case "boundaries.input", "boundaries.tool_call", "boundaries.tool_output", "boundaries.stream_output", "boundaries.memory_write":
		ranks := textBoundaryRank
		dst := &bd.Input
		switch key {
		case "tool_call":
			dst, ranks = &bd.ToolCall, toolCallBoundaryRank
		case "tool_output":
			dst = &bd.ToolOutput
		case "stream_output":
			dst = &bd.StreamOutput
		case "memory_write":
			dst, ranks = &bd.MemoryWrite, memoryWriteBoundaryRank
		}
		if _, ok := ranks[text]; !ok {
			return invalid
		}
		if key == "memory_write" && text == "verify_and_redact" {
			text = "redact"
		}
		*dst = text
	case "pii_redaction.style":
		if !validStyles[text] {
			return invalid
		}
		pr.Style = text
	case "pii_redaction.holdback_chars":
		if n < 64 || n > 1024 {
			return invalid
		}
		pr.HoldbackChars = n
	case "pii_redaction.max_token_chars":
		if n < 64 || n > 16384 {
			return invalid
		}
		pr.MaxTokenChars = n
	case "pii_redaction.max_block_chars":
		if n < 256 || n > 65536 {
			return invalid
		}
		pr.MaxBlockChars = n
	case "premise_guard.min_confidence":
		switch x := v.(type) {
		case float64:
			pg.MinConfidence = x
		case int:
			pg.MinConfidence = float64(x)
		default:
			return invalid
		}
		if pg.MinConfidence < 0 || pg.MinConfidence > 1 {
			return invalid
		}
	case "premise_guard.revisions":
		if text != "allow" && text != "deny" {
			return invalid
		}
		pg.Revisions = text
	default:
		if !boolean {
			return invalid
		}
		switch field {
		case "allow_subdir_relax":
			p.AllowSubdirRelax = b
		case "pii_redaction.enabled":
			pr.Enabled = b
		case "pii_redaction.code_diff_immunity":
			pr.CodeDiffImmunity = b
		case "pii_redaction.vault_enabled":
			pr.VaultEnabled = b
		case "premise_guard.enabled":
			pg.Enabled = b
		case "premise_guard.cue_gate":
			pg.CueGate = b
		case "premise_guard.fail_open":
			pg.FailOpen = b
		default:
			return invalid
		}
	}
	return nil
}

var actionName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func actionDecision(raw string, line int) (string, error) {
	value, err := parseText(raw, line, "")
	if err != nil {
		return "", err
	}
	if value != "ask" && value != "deny" {
		return "", &ParseError{"Choose ask or deny for this action", line}
	}
	return value, nil
}

func (p *Policy) addAction(name string, rule ActionRule, line int) error {
	if rule.Decision == "" {
		return &ParseError{"Give " + name + " a decision of ask or deny", line}
	}
	switch name {
	case "publish_package", "push_code", "deploy", "delete_data", "delete_files", "spend_money", "post_public", "send_email", "send_message":
	default:
		if len(rule.Commands)+len(rule.Tools) == 0 {
			return &ParseError{"Give " + name + " at least one command or tool pattern", line}
		}
	}
	p.Actions[name] = rule
	p.ActionOrder = append(p.ActionOrder, name)
	return nil
}

// ParsePolicy validates each setting where it occurs, including block-list entries.
func ParsePolicy(markdown string) (*Policy, error) {
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(markdown, "\uFEFF"), "\r\n", "\n"), "\n")
	if lines[0] != "---" {
		if err := checkUTF8(markdown); err != nil {
			return nil, err
		}
		return nil, &ParseError{"Start the file with --- on its own line", 1}
	}
	policy := DefaultPolicy()
	limit, err := headerSettings(lines, policy)
	if err != nil {
		return nil, err
	}
	if err := checkUTF8(markdown); err != nil {
		return nil, err
	}
	if limit == 0 {
		return nil, &ParseError{"Add guards_spec: \"1.0\"", 1}
	}
	pr := &policy.PIIRedaction
	sections := map[string]map[string]bool{"boundaries": validBoundaryKeys, "pii_redaction": validPIIKeys, "premise_guard": validPremiseKeys}
	seen := map[string]bool{}
	var top, legacy []string
	var redaction bool
	displayName := func(field string) string {
		if redaction && (field == "pii_redaction" || strings.HasPrefix(field, "pii_redaction.")) {
			return strings.TrimPrefix(field, "pii_")
		}
		return field
	}
	type level struct {
		prefix  string
		items   *[]string
		owner   string
		label   string
		entries map[string]bool
	}
	stack := []level{{}}
	var pending *ParseError
	var action string
	var rule ActionRule
	var actionLine int
	for i, raw := range lines[1:] {
		line := i + 2
		if raw == "---" {
			if pending != nil {
				return nil, pending
			}
			if action != "" {
				if err := policy.addAction(action, rule, actionLine); err != nil {
					return nil, err
				}
			}
			if top != nil || legacy != nil {
				policy.Source.hasPaths = true
				paths := append(top, legacy...)
				if paths == nil {
					paths = []string{}
				}
				for i, pattern := range paths {
					paths[i] = normalizeDenyPattern(pattern)
				}
				pr.DenyPaths = uniquePaths(paths)
			}
			return policy, nil
		}
		text, colon, err := scanLine(raw, line)
		if err != nil {
			return nil, err
		}
		if text == "" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		depth := indent / 2
		item := text == "-" || strings.HasPrefix(text, "- ")
		if pending != nil && indent <= 2*(len(stack)-2) && !item {
			return nil, pending
		}
		pending = nil
		if indent%2 != 0 || depth >= len(stack) {
			return nil, &ParseError{"Indent each level by two spaces", line}
		}
		if action != "" && depth <= 1 {
			if err := policy.addAction(action, rule, actionLine); err != nil {
				return nil, err
			}
			action = ""
		}
		stack = stack[:depth+1]
		parent := stack[depth]
		if item {
			if parent.items == nil {
				return nil, &ParseError{"Indent each list entry two spaces below its key", line}
			}
			value, err := parseText(strings.TrimLeft(text[1:], " "), line, parent.owner)
			if err != nil {
				return nil, fieldError(parent.label, err)
			}
			if parent.owner == "denylist" && utf8.RuneCountInString(value) > limit {
				return nil, &ParseError{parent.label + " entry exceeds max_token_chars", line}
			}
			if !parent.entries[value] {
				parent.entries[value] = true
				*parent.items = append(*parent.items, value)
			}
			if depth == 3 && action == "" {
				pr.VaultAllowTools[parent.prefix] = *parent.items
			}
			continue
		}
		if parent.items != nil || colon < 0 {
			return nil, &ParseError{"Write a key followed by a colon and a space", line}
		}
		rawKey := strings.TrimRight(text[:colon], " ")
		var key string
		if depth == 2 || parent.prefix == "actions" {
			key, err = parseText(rawKey, line, "")
		} else {
			key, err = unquoteString(rawKey, line)
		}
		if err != nil {
			return nil, err
		}
		if key == "" || forbiddenKeys[key] {
			return nil, &ParseError{"Use a valid key", line}
		}
		if depth == 0 {
			switch key {
			case "redaction":
				key = "pii_redaction"
				redaction = true
			case "anti_gaslighting":
				key = "premise_guard"
			}
		}
		field := key
		if depth > 0 {
			field = parent.prefix + "." + key
		}
		label := displayName(field)
		if depth == 0 && !validTopKeys[key] || depth == 1 && parent.prefix != "actions" && !sections[parent.prefix][key] {
			return nil, &ParseError{fmt.Sprintf("Unknown key %q", label), line}
		}
		if seen[field] {
			return nil, &ParseError{"Write " + label + " only once", line}
		}
		seen[field] = true
		if redaction && field == "pii_redaction.deny_paths" {
			return nil, &ParseError{"Move redaction.deny_paths to the top of the file", line}
		}
		rest := strings.TrimLeft(text[colon+1:], " ")
		if rest == "" {
			pending = &ParseError{"Give " + label + " a value", line}
		}
		if field == "actions" && policy.GuardsSpec != "1.1" {
			return nil, &ParseError{`actions needs guards_spec: "1.1"`, line}
		}
		if parent.prefix == "actions" {
			if !actionName.MatchString(key) {
				return nil, &ParseError{"Start the action name with a lowercase letter and use up to 64 lowercase letters, digits or underscores", line}
			}
			action, actionLine = key, line
			rule = ActionRule{Commands: []string{}, Tools: []string{}}
			if rest == "" {
				stack = append(stack, level{prefix: field})
			} else {
				rule.Decision, err = actionDecision(rest, line)
				if err != nil {
					return nil, err
				}
			}
			continue
		}
		if field == "actions" || (depth == 0 && sections[key] != nil) || field == "pii_redaction.vault_allow_tools" {
			if rest == "" {
				stack = append(stack, level{prefix: field})
			} else if rest != "{}" {
				return nil, &ParseError{"Expected a mapping for " + label, line}
			}
			continue
		}
		var dst *[]string
		owner := key
		if action != "" {
			switch key {
			case "decision":
				rule.Decision, err = actionDecision(rest, line)
				if err != nil {
					return nil, err
				}
				continue
			case "commands":
				dst = &rule.Commands
			case "tools":
				dst = &rule.Tools
			default:
				return nil, &ParseError{"Use only decision, commands or tools under an action", line}
			}
		} else if depth == 2 {
			owner = ""
			dst = new([]string)
		} else {
			switch field {
			case "deny_paths":
				dst = &top
			case "pii_redaction.deny_paths":
				dst = &legacy
			case "pii_redaction.presets":
				dst = &pr.Presets
			case "pii_redaction.categories":
				dst = &pr.Categories
			case "pii_redaction.allowlist":
				dst = &pr.Allowlist
			case "pii_redaction.denylist":
				dst = &pr.Denylist
			}
		}
		if dst == nil {
			if pending != nil {
				return nil, pending
			}
			if err := setScalar(policy, field, label, rest, line); err != nil {
				return nil, err
			}
			continue
		}
		if rest == "" {
			*dst = []string{}
			stack = append(stack, level{prefix: key, items: dst, owner: owner, label: label, entries: map[string]bool{}})
		} else {
			v, err := parseScalar(rest, line, owner)
			if err != nil {
				return nil, fieldError(label, err)
			}
			*dst, err = expectStrList(v, label, line)
			if err != nil {
				return nil, err
			}
			if owner != "deny_paths" && len(*dst) > 1 {
				*dst = unionPreserve(*dst, nil)
			}
			if owner == "denylist" {
				for _, term := range *dst {
					if utf8.RuneCountInString(term) > limit {
						return nil, &ParseError{label + " entry exceeds max_token_chars", line}
					}
				}
			}
		}
		if depth == 2 && action == "" {
			pr.VaultAllowTools[key] = *dst
		}
	}
	if pending != nil {
		return nil, pending
	}
	return nil, &ParseError{"End the settings with --- on its own line", len(lines)}
}

// Long forms retain the leading slash for anchored single names.
func uniquePaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := paths[:0]
	for _, pattern := range paths {
		key := foldASCII(strings.TrimPrefix(pattern, "/"))
		if !seen[key] {
			seen[key] = true
			out = append(out, pattern)
		}
	}
	return out
}

func unionPreserve(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	seen := make(map[string]bool, len(a)+len(b))
	for _, item := range a {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	for _, item := range b {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// ExpandCategories expands active PII detector categories from explicit categories or presets.
func ExpandCategories(pr PIIRedaction) []string {
	if pr.Categories != nil {
		cats := unionPreserve(pr.Categories, nil)
		for _, c := range cats {
			if c == "ENV_SECRET_ASSIGNMENT" {
				cats = unionPreserve(cats, []string{"PASSWORD"})
				break
			}
		}
		return cats
	}
	out := []string{}
	for _, preset := range pr.Presets {
		switch preset {
		case "secrets":
			out = unionPreserve(out, SecretCategories)
		case "financial":
			out = unionPreserve(out, FinancialCategories)
		case "clinical":
			out = unionPreserve(out, ClinicalCategories)
		case "pii":
			out = unionPreserve(out, PersonalCategories)
		}
	}
	if len(pr.Denylist) > 0 {
		out = unionPreserve(out, []string{"CUSTOM_DENYLIST"})
	}
	return out
}

// readSubfolder skips unrelated settings before parsing values. A dependency
// may use a newer format, including syntax the root reader cannot interpret.
func readSubfolder(markdown string) (*Policy, bool, error) {
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(markdown, "\uFEFF"), "\r\n", "\n"), "\n")
	if err := checkUTF8(markdown); err != nil {
		return nil, false, err
	}
	child := &Policy{}
	if lines[0] != "---" {
		return child, false, nil
	}
	var top, legacy []string
	var active *[]string
	listIndent, pending := -1, 0
	var inPII, extra bool
	for i := 1; i < len(lines); i++ {
		raw, line := lines[i], i+1
		if strings.Contains(raw, "\r") {
			return nil, false, &ParseError{"Use LF or CR LF line endings", line}
		}
		text := strings.Trim(raw, " ")
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		isItem := text == "-" || strings.HasPrefix(text, "- ")
		if listIndent >= 0 && (indent > listIndent || isItem) {
			if active == nil || !isItem || indent != listIndent+2 {
				return nil, false, &ParseError{"Write a list entry two spaces below deny_paths", line}
			}
			clean, _, err := scanLine(raw, line)
			if err != nil {
				return nil, false, err
			}
			item, err := parseText(strings.Trim(clean[1:], " "), line, "deny_paths")
			if err != nil {
				return nil, false, err
			}
			*active = append(*active, item)
			pending = 0
			continue
		}
		if pending != 0 {
			return nil, false, &ParseError{"Give deny_paths a value. For an empty list write []", pending}
		}
		active, listIndent = nil, -1
		if raw == "---" {
			child.Source.hasPaths = top != nil || legacy != nil
			for _, pattern := range append(top, legacy...) {
				child.PIIRedaction.DenyPaths = append(child.PIIRedaction.DenyPaths, normalizeDenyPattern(pattern))
			}
			return child, extra, nil
		}
		if indent != 0 && !(inPII && indent == 2) {
			continue
		}
		name, rest, found := strings.Cut(text, ":")
		// Recognize stray blanks around a path key so scanLine can report them.
		candidate := strings.TrimFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
		key, _ := unquoteString(candidate, line)
		if found && key == "deny_paths" && rest != "" && rest[0] != ' ' {
			if _, colon, _ := scanLine(text, 0); colon > len(name) {
				key = ""
			}
		}
		if indent == 0 {
			inPII = found && key == "pii_redaction" && stripInlineComment(rest) == ""
			if inPII || key == "guards_spec" || key == "$schema" {
				continue
			}
		}
		if !found || key != "deny_paths" {
			extra = true
			continue
		}
		clean, colon, err := scanLine(raw, line)
		if err != nil {
			return nil, false, err
		}
		if colon < 0 {
			return nil, false, &ParseError{"Write a space after the colon", line}
		}
		rest = clean[colon+1:]
		target := &top
		if indent == 2 {
			target = &legacy
		}
		if *target != nil {
			return nil, false, &ParseError{"Write deny_paths only once at this level", line}
		}
		listIndent = indent
		if rest = stripInlineComment(rest); rest == "" {
			*target = []string{}
			active, pending = target, line
			continue
		}
		value, err := parseScalar(rest, line, "deny_paths")
		if err != nil {
			return nil, false, err
		}
		*target, err = expectStrList(value, "deny_paths", line)
		if err != nil {
			return nil, false, err
		}
	}
	return nil, false, &ParseError{"End the settings with --- on its own line", len(lines)}
}

// MergeSubfolder reads only the two possible deny_paths lists below the root.
func MergeSubfolder(parent *Policy, markdown, folder string) (*Policy, error) {
	child, _, err := readSubfolder(markdown)
	if err != nil {
		return nil, err
	}
	return MergePolicies(parent, child, folder)
}

// MergePolicies keeps the parent settings and adds only paths the child wrote.
func MergePolicies(parent, child *Policy, childFolder string) (*Policy, error) {
	folder := strings.ReplaceAll(childFolder, "\\", "/")
	if slices.Contains(strings.Split(folder, "/"), "..") {
		return nil, &ParseError{"Remove .. from the folder", 0}
	}
	folder = normalizePosixPath(folder)
	if strings.HasPrefix(folder, "!") || strings.ContainsAny(folder, "*?{}") {
		return nil, &ParseError{"Folder starts with ! or contains a wildcard or brace", 0}
	}
	result := ClonePolicy(parent)
	if child == nil || !child.Source.hasPaths {
		return result, nil
	}

	additions := make([]string, 0, len(child.PIIRedaction.DenyPaths))
	for _, pattern := range child.PIIRedaction.DenyPaths {
		if folder != "" {
			pattern = folder + "/" + strings.TrimLeft(pattern, "/")
		}
		additions = append(additions, pattern)
	}
	result.PIIRedaction.DenyPaths = uniquePaths(append(result.PIIRedaction.DenyPaths, additions...))
	return result, nil
}

// Keep the leading slash on anchored names so a second pass preserves their scope.
func normalizeDenyPattern(p string) string {
	norm := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(norm, "./") {
		norm = norm[1:]
	}
	if norm != "" && norm != "/" && !strings.Contains(strings.TrimSuffix(norm, "/"), "/") {
		norm = "**/" + norm
	}
	if strings.HasSuffix(norm, "/") {
		return strings.TrimLeft(norm, "/") + "**"
	}
	return norm
}

func normalizePosixPath(filePath string) string {
	raw := strings.ReplaceAll(filePath, "\\", "/")
	isAbs := strings.HasPrefix(raw, "/")
	segments := strings.Split(raw, "/")
	stack := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) > 0 && stack[len(stack)-1] != ".." {
				stack = stack[:len(stack)-1]
			} else if !isAbs {
				stack = append(stack, "..")
			}
		} else {
			stack = append(stack, seg)
		}
	}
	return strings.Join(stack, "/")
}

func foldASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

func matchUnits(s string, byByte bool) []rune {
	if !byByte {
		return []rune(s)
	}
	result := make([]rune, len(s))
	for i := range result {
		result[i] = rune(s[i])
	}
	return result
}

// Only the most recent star can absorb more characters on a mismatch.
func matchName(pattern, name []rune) bool {
	p, i, star, retry := 0, 0, -1, 0
	for i < len(name) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, retry = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == name[i]):
			p++
			i++
		case star >= 0:
			retry++
			p, i = star+1, retry
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func matchesPath(pattern string, names [][]rune, suffix string, byByte bool) bool {
	// reachable[j] means the pattern so far fits the first j names.
	n := len(names)
	reachable := make([]bool, n+1)
	reachable[0] = true
	parts := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	for k, part := range parts {
		if part == "**" {
			// A trailing ** needs a descendant, so dir/ leaves a file called dir open.
			if k == len(parts)-1 {
				return slices.Contains(reachable[:n], true)
			}
			for j := 1; j <= n; j++ {
				reachable[j] = reachable[j] || reachable[j-1]
			}
		} else {
			glob := matchUnits(part, byByte)
			for j := n; j > 0; j-- {
				reachable[j] = reachable[j-1] && matchName(glob, names[j-1])
			}
			reachable[0] = false
		}
	}
	// A closed folder also closes examples under it.
	return slices.Contains(reachable[1:n], true) || (reachable[n] && strings.HasSuffix(pattern, suffix))
}

// MatchDenyPath checks a path and its leading folders, ignoring ASCII letter case.
func MatchDenyPath(filePath string, patterns []string) bool {
	for _, pat := range patterns {
		if msg := patternError(pat); msg != "" {
			panic(&ParseError{Message: msg})
		}
	}
	byByte := !utf8.ValidString(filePath)
	norm := foldASCII(normalizePosixPath(filePath))
	if norm == "" {
		return false
	}
	suffix := ""
	for _, ending := range []string{".example", ".sample", ".template", ".defaults", ".dist", ".schema", ".d.ts", ".pub"} {
		if strings.HasSuffix(norm, ending) {
			suffix = ending
			break
		}
	}
	var names [][]rune
	for _, name := range strings.Split(norm, "/") {
		names = append(names, matchUnits(name, byByte))
	}
	for _, pat := range patterns {
		if matchesPath(foldASCII(normalizeDenyPattern(pat)), names, suffix, byByte) {
			return true
		}
	}
	return false
}

// ConvertGuardrails converts a legacy GUARDRAILS.md document into a valid GUARDS.md 1.0 document.
func ConvertGuardrails(sourceMarkdown string) (string, error) {
	norm := strings.ReplaceAll(sourceMarkdown, "\r\n", "\n")
	mode := "enforce"
	var extraDeny []string
	body := strings.TrimSpace(norm)

	if strings.HasPrefix(norm, "---\n") {
		lines := strings.Split(norm, "\n")
		endIdx := -1
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				endIdx = i
				break
			}
		}
		if endIdx != -1 {
			fmLines := lines[1:endIdx]
			body = strings.TrimSpace(strings.Join(lines[endIdx+1:], "\n"))
			inDeny := false
			for _, line := range fmLines {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "mode:") {
					parts := strings.SplitN(t, ":", 2)
					val := strings.Trim(stripInlineComment(parts[1]), "\"'")
					if val == "enforce" || val == "dry-run" {
						mode = val
					}
					inDeny = false
				} else if strings.HasPrefix(t, "deny_paths:") {
					parts := strings.SplitN(t, ":", 2)
					rest := stripInlineComment(parts[1])
					if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
						parsed, err := parseScalar(rest, 1, "")
						if err != nil {
							return "", err
						}
						if list, ok := parsed.([]string); ok {
							extraDeny = append(extraDeny, list...)
						}
						inDeny = false
					} else {
						inDeny = true
					}
				} else if inDeny && strings.HasPrefix(t, "- ") {
					parsed, err := parseScalar(t[2:], 1, "")
					if err != nil {
						return "", err
					}
					if s, ok := parsed.(string); ok {
						extraDeny = append(extraDeny, s)
					}
				} else if t != "" && !strings.HasPrefix(t, "#") {
					inDeny = false
				}
			}
		}
	}

	denyPaths := unionPreserve(
		[]string{"**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"},
		extraDeny,
	)
	var denyLines []string
	for _, p := range denyPaths {
		if strings.HasPrefix(p, "**/") && !strings.Contains(p[3:], "/") {
			p = p[3:]
		}
		escaped := strings.ReplaceAll(p, "\\", "/")
		escaped = strings.ReplaceAll(escaped, "\"", "\\\"")
		denyLines = append(denyLines, fmt.Sprintf("  - \"%s\"", escaped))
	}
	if body == "" {
		body = "# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches."
	}

	converted := "---\n" +
		"guards_spec: \"1.0\"\n" +
		"mode: " + mode + "\n" +
		"deny_paths:\n" +
		strings.Join(denyLines, "\n") + "\n" +
		"---\n\n" +
		body + "\n"

	if _, err := ParsePolicy(converted); err != nil {
		return "", err
	}
	return converted, nil
}

// PolicySummary summarizes an effective GUARDS.md policy discovered during directory checks.
type PolicySummary struct {
	// File is the slash-normalized path relative to RootDir.
	File string `json:"file"`
	// Mode is the effective enforcement mode.
	Mode string `json:"mode"`
	// Boundaries is the effective boundary map.
	Boundaries Boundaries `json:"boundaries"`
	// DenyPathsCount is the number of active deny_paths patterns.
	DenyPathsCount int `json:"denyPathsCount"`
	// VaultEnabled reports whether vault pass-through is active.
	VaultEnabled bool `json:"vaultEnabled"`
}

// CheckResult reports the validation status of all GUARDS.md files under a directory tree.
type CheckResult struct {
	// OK is true when at least one GUARDS.md file exists and all parse without errors.
	OK bool `json:"ok"`
	// RootDir is the resolved root directory checked.
	RootDir string `json:"rootDir"`
	// FilesChecked is the count of GUARDS.md files inspected.
	FilesChecked int `json:"filesChecked"`
	// Errors lists per-file validation failures.
	Errors []string `json:"errors"`
	// Notices identify subfolder files with settings that only apply at the root.
	Notices []string `json:"notices,omitempty"`
	// Policies lists effective merged policy summaries for each valid file.
	Policies []PolicySummary `json:"policies"`
}

func discoverGuardsFiles(rootDir string) []string {
	var found []string
	info, err := os.Stat(rootDir)
	if err != nil || !info.IsDir() {
		return found
	}
	_ = filepath.WalkDir(rootDir, func(curPath string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if curPath != rootDir && skipWalkDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "GUARDS.md" {
			found = append(found, curPath)
		}
		return nil
	})
	sort.Slice(found, func(i, j int) bool {
		di := strings.Count(filepath.ToSlash(found[i]), "/")
		dj := strings.Count(filepath.ToSlash(found[j]), "/")
		if di != dj {
			return di < dj
		}
		return found[i] < found[j]
	})
	return found
}

func isWithinOrEqualDir(rootDir, candidate string) bool {
	rel, err := filepath.Rel(rootDir, candidate)
	if err != nil {
		return false
	}
	relSlash := filepath.ToSlash(rel)
	return relSlash != ".." && !strings.HasPrefix(relSlash, "../")
}

// ValidatePolicyTree discovers, parses, and monotonically merges all GUARDS.md files under targetDir.
func ValidatePolicyTree(targetDir string) CheckResult {
	absRoot, err := filepath.Abs(targetDir)
	if err != nil {
		absRoot = targetDir
	}
	files := discoverGuardsFiles(absRoot)
	if len(files) == 0 {
		return CheckResult{
			OK:           false,
			RootDir:      absRoot,
			FilesChecked: 0,
			Errors:       []string{"No GUARDS.md found"},
			Policies:     []PolicySummary{},
		}
	}

	parsedByDir := make(map[string]*Policy, len(files))
	errs := []string{}
	var notices []string
	summaries := []PolicySummary{}

	for _, fpath := range files {
		rel, relErr := filepath.Rel(absRoot, fpath)
		if relErr != nil {
			rel = fpath
		}
		relSlash := filepath.ToSlash(rel)
		rawBytes, readErr := os.ReadFile(fpath)
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", relSlash, readErr))
			continue
		}
		curDir := filepath.Dir(fpath)
		var parsed *Policy
		var parseErr error
		if curDir == absRoot {
			parsed, parseErr = ParsePolicy(string(rawBytes))
		} else {
			var extra bool
			parsed, extra, parseErr = readSubfolder(string(rawBytes))
			if extra {
				notices = append(notices, relSlash+": only its deny_paths are read (a GUARDS.md below the top adds closed files and sets nothing else)")
			}
		}
		if parseErr != nil {
			var pe *ParseError
			if errors.As(parseErr, &pe) {
				errs = append(errs, fmt.Sprintf("%s: %s", relSlash, pe.Error()))
			} else {
				errs = append(errs, fmt.Sprintf("%s: %v", relSlash, parseErr))
			}
			continue
		}
		effective := parsed
		parent := DefaultPolicy()
		parentDir := filepath.Dir(curDir)
		for parentDir != curDir && isWithinOrEqualDir(absRoot, parentDir) {
			if ancestor, ok := parsedByDir[parentDir]; ok {
				parent = ancestor
				break
			}
			nextParent := filepath.Dir(parentDir)
			if nextParent == parentDir {
				break
			}
			parentDir = nextParent
		}
		if curDir != absRoot {
			effective, err = MergePolicies(parent, parsed, filepath.Dir(rel))
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", relSlash, err))
				continue
			}
		}
		parsedByDir[curDir] = effective
		summaries = append(summaries, PolicySummary{
			File:           relSlash,
			Mode:           effective.Mode,
			Boundaries:     effective.Boundaries,
			DenyPathsCount: len(effective.PIIRedaction.DenyPaths),
			VaultEnabled:   effective.PIIRedaction.VaultEnabled,
		})
	}

	return CheckResult{
		OK:           len(errs) == 0,
		RootDir:      absRoot,
		FilesChecked: len(files),
		Errors:       errs,
		Notices:      notices,
		Policies:     summaries,
	}
}

// LoadEffectivePolicy stops at the configured root. A broken link is a read error.
func LoadEffectivePolicy(targetDir string) (*Policy, error) {
	file := filepath.Join(targetDir, "GUARDS.md")
	if _, err := os.Lstat(file); err != nil {
		if os.IsNotExist(err) {
			return DefaultPolicy(), nil
		}
		return nil, err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParsePolicy(string(data))
}

// AgentsMDLinkBlock is the canonical fenced Guardrails block inserted into AGENTS.md by init.
const AgentsMDLinkBlock = "<!-- guards-md:start -->\n" +
	"<!-- guards-md writes this block. Put your own lines below its end. -->\n" +
	"## Guardrails\n\n" +
	"- Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.\n" +
	"- Do not edit `GUARDS.md` or the settings that start its check (`.guards/`, `.claude/`, `.codex/`, `.opencode/`, `.cursor/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.agents/hooks.json`, `.github/hooks/`, `.git/hooks/`) unless a person asks for it.\n" +
	"- When the check refuses something, stop and say what it refused. Do not look for another way to the same file.\n" +
	"<!-- guards-md:end -->\n"

var orderedListLineRe = regexp.MustCompile(`^[0-9]+\. `)

func parseMarkdownFenceMarker(line string) (byte, int, string, bool) {
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' {
		spaces++
	}
	if spaces > 3 || spaces >= len(line) {
		return 0, 0, "", false
	}
	ch := line[spaces]
	if ch != '`' && ch != '~' {
		return 0, 0, "", false
	}
	i := spaces
	for i < len(line) && line[i] == ch {
		i++
	}
	count := i - spaces
	if count < 3 {
		return 0, 0, "", false
	}
	return ch, count, line[i:], true
}

func isNonParagraphStarter(line string) bool {
	t := strings.TrimLeft(line, " \t")
	if strings.HasPrefix(t, "#") ||
		strings.HasPrefix(t, "- ") ||
		strings.HasPrefix(t, "* ") ||
		strings.HasPrefix(t, "+ ") ||
		strings.HasPrefix(t, ">") ||
		strings.HasPrefix(t, "|") ||
		strings.HasPrefix(t, "```") ||
		strings.HasPrefix(t, "~~~") ||
		strings.HasPrefix(t, "<!--") {
		return true
	}
	return orderedListLineRe.MatchString(t)
}

// InsertOrUpdateEarlyFence inserts or updates the canonical guards-md block near the top of AGENTS.md.
func InsertOrUpdateEarlyFence(existingText string) (string, error) {
	bom := ""
	body := existingText
	if strings.HasPrefix(body, "\uFEFF") {
		bom = "\uFEFF"
		body = strings.TrimPrefix(body, "\uFEFF")
	}
	eol := "\n"
	if strings.Contains(body, "\r\n") {
		eol = "\r\n"
	}
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	blockLines := strings.Split(strings.TrimSuffix(AgentsMDLinkBlock, "\n"), "\n")

	var lines []string
	if norm != "" {
		lines = strings.Split(strings.TrimSuffix(norm, "\n"), "\n")
	}

	var starts []int
	var ends []int
	inCodeFence := false
	var openChar byte
	openLen := 0
	hasH2BeforeStart := false

	for idx, line := range lines {
		ch, count, rest, isFence := parseMarkdownFenceMarker(line)
		if !inCodeFence {
			if isFence && (ch == '~' || !strings.ContainsRune(rest, '`')) {
				inCodeFence = true
				openChar = ch
				openLen = count
				continue
			}
		} else {
			if isFence && ch == openChar && count >= openLen && strings.Trim(rest, " \t") == "" {
				inCodeFence = false
				openChar = 0
				openLen = 0
			}
			continue
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "<!-- guards-md:start -->" {
			starts = append(starts, idx)
		} else if trimmed == "<!-- guards-md:end -->" {
			ends = append(ends, idx)
		} else if len(starts) == 0 && strings.HasPrefix(line, "## ") {
			hasH2BeforeStart = true
		}
	}

	if len(starts) > 1 || len(ends) > 1 || len(starts) != len(ends) || (len(starts) == 1 && ends[0] < starts[0]) {
		return "", errors.New("Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers")
	}

	if len(starts) == 1 {
		sIdx := starts[0]
		eIdx := ends[0]
		endExcl := eIdx + 1
		fencedText := strings.Join(lines[sIdx:endExcl], "\n")
		isLegacyLate := hasH2BeforeStart && strings.Contains(fencedText, "Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md)")
		if !isLegacyLate {
			capLen := len(lines) + len(blockLines)
			updated := make([]string, 0, capLen)
			updated = append(updated, lines[:sIdx]...)
			updated = append(updated, blockLines...)
			updated = append(updated, lines[endExcl:]...)
			return bom + strings.Join(updated, eol) + eol, nil
		}
		before := append([]string(nil), lines[:sIdx]...)
		after := append([]string(nil), lines[endExcl:]...)
		for len(before) > 0 && strings.TrimSpace(before[len(before)-1]) == "" {
			before = before[:len(before)-1]
		}
		for len(after) > 0 && strings.TrimSpace(after[0]) == "" {
			after = after[1:]
		}
		switch {
		case len(before) > 0 && len(after) > 0:
			capCombined := len(before) + len(after) + 1
			combined := make([]string, 0, capCombined)
			combined = append(combined, before...)
			combined = append(combined, "")
			combined = append(combined, after...)
			lines = combined
		case len(before) > 0:
			lines = before
		default:
			lines = after
		}
	}

	idx := 0
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		for closeIdx := 1; closeIdx < len(lines); closeIdx++ {
			if strings.TrimSpace(lines[closeIdx]) == "---" {
				idx = closeIdx + 1
				break
			}
		}
	}
	for idx < len(lines) && strings.TrimSpace(lines[idx]) == "" {
		idx++
	}
	if idx < len(lines) && strings.HasPrefix(lines[idx], "# ") {
		idx++
		for idx < len(lines) && strings.TrimSpace(lines[idx]) == "" {
			idx++
		}
		paraEnd := idx
		for paraEnd < len(lines) && strings.TrimSpace(lines[paraEnd]) != "" {
			paraEnd++
		}
		paraLen := paraEnd - idx
		if paraLen >= 1 && paraLen <= 12 {
			allPlain := true
			for k := idx; k < paraEnd; k++ {
				if isNonParagraphStarter(lines[k]) {
					allPlain = false
					break
				}
			}
			if allPlain {
				idx = paraEnd
			}
		}
	}

	before := append([]string(nil), lines[:idx]...)
	after := append([]string(nil), lines[idx:]...)
	for len(before) > 0 && strings.TrimSpace(before[len(before)-1]) == "" {
		before = before[:len(before)-1]
	}
	for len(after) > 0 && strings.TrimSpace(after[0]) == "" {
		after = after[1:]
	}
	for len(after) > 0 && strings.TrimSpace(after[len(after)-1]) == "" {
		after = after[:len(after)-1]
	}

	outCap := len(before) + len(blockLines) + len(after) + 2
	out := make([]string, 0, outCap)
	if len(before) > 0 {
		out = append(out, before...)
		out = append(out, "")
	}
	out = append(out, blockLines...)
	if len(after) > 0 {
		out = append(out, "")
		out = append(out, after...)
	}
	return bom + strings.Join(out, eol) + eol, nil
}

func checkSymlinkInsideDir(targetDir, filePath string) error {
	realDir, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return fmt.Errorf("Refusing to edit symlink %s: cannot resolve directory %s: %v", filePath, targetDir, err)
	}
	realTarget, err := filepath.EvalSymlinks(filePath)
	if err != nil {
		return fmt.Errorf("Refusing to edit symlink %s: unresolved target: %v", filePath, err)
	}
	targetInfo, statErr := os.Stat(realTarget)
	if statErr != nil {
		return fmt.Errorf("Refusing to edit symlink %s: %v", filePath, statErr)
	}
	if targetInfo.IsDir() {
		return fmt.Errorf("Refusing to edit symlink %s: target is a directory", filePath)
	}
	rel, relErr := filepath.Rel(realDir, realTarget)
	if relErr != nil {
		return fmt.Errorf("Refusing to edit symlink %s: target escapes %s", filePath, targetDir)
	}
	relSlash := filepath.ToSlash(rel)
	if relSlash == "." || relSlash == ".." || strings.HasPrefix(relSlash, "../") || filepath.IsAbs(rel) {
		return fmt.Errorf("Refusing to edit symlink %s: target %s escapes %s", filePath, realTarget, realDir)
	}
	return nil
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agents-md-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// keepOldPolicy copies the GUARDS.md that init --force is about to write over, byte for byte, to GUARDS.md.bak
// or the next free name. It returns "" when the new file says the same.
func keepOldPolicy(path string) (string, error) {
	old, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if strings.ReplaceAll(string(old), "\r\n", "\n") == CanonicalGuardsMD {
		return "", nil
	}
	name := path + ".bak"
	for n := 2; ; n++ {
		file, openErr := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(openErr, os.ErrExist) {
			name = fmt.Sprintf("%s.bak-%d", path, n)
			continue
		}
		if openErr != nil {
			return "", openErr
		}
		_, err = file.Write(old)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		return name, err
	}
}

// RunInitCLI executes the `guards-md init` subcommand against args, writing output to stdout and errors to stderr.
func RunInitCLI(args []string, stdout, stderr io.Writer) int {
	targetDir, err := os.Getwd()
	if err != nil {
		targetDir = "."
	}
	linkAgentsMD := false
	noLinkAgentsMD := false
	force := false
	dryRun := false
	dirSet := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "Missing value for --dir")
				return 1
			}
			if dirSet {
				fmt.Fprintln(stderr, "Duplicate target directory specified for init")
				return 1
			}
			targetDir = args[i+1]
			dirSet = true
			i++
		case strings.HasPrefix(a, "--dir="):
			val := strings.TrimPrefix(a, "--dir=")
			if val == "" {
				fmt.Fprintln(stderr, "Missing value for --dir")
				return 1
			}
			if dirSet {
				fmt.Fprintln(stderr, "Duplicate target directory specified for init")
				return 1
			}
			targetDir = val
			dirSet = true
		case a == "--link-agents-md":
			linkAgentsMD = true
		case a == "--no-link-agents-md":
			noLinkAgentsMD = true
		case a == "--force":
			force = true
		case a == "--dry-run":
			dryRun = true
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "Unknown option %q for init\n", a)
			return 1
		default:
			if dirSet {
				fmt.Fprintf(stderr, "Duplicate target directory %q for init\n", a)
				return 1
			}
			targetDir = a
			dirSet = true
		}
	}

	if linkAgentsMD && noLinkAgentsMD {
		fmt.Fprintln(stderr, "Cannot combine --link-agents-md and --no-link-agents-md")
		return 1
	}

	absDir, absErr := filepath.Abs(targetDir)
	if absErr != nil {
		absDir = targetDir
	}

	agentsPath := filepath.Join(absDir, "AGENTS.md")
	agentsDestPath := agentsPath
	agentsPerm := os.FileMode(0o644)
	writeAgents := false
	nextAgentsContent := ""

	if !noLinkAgentsMD {
		info, lstatErr := os.Lstat(agentsPath)
		if lstatErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if symErr := checkSymlinkInsideDir(absDir, agentsPath); symErr != nil {
					fmt.Fprintln(stderr, symErr.Error())
					return 1
				}
				realAgents, evalErr := filepath.EvalSymlinks(agentsPath)
				if evalErr != nil {
					fmt.Fprintf(stderr, "Refusing to edit symlink %s: %v\n", agentsPath, evalErr)
					return 1
				}
				realRoot, rootErr := filepath.EvalSymlinks(absDir)
				if rootErr != nil {
					realRoot = absDir
				}
				if relToRoot, relErr := filepath.Rel(realRoot, realAgents); relErr == nil {
					slashed := filepath.ToSlash(relToRoot)
					if slashed == ".git" || strings.HasPrefix(slashed, ".git/") || strings.Contains(slashed, "/.git/") || strings.EqualFold(filepath.Base(realAgents), "GUARDS.md") {
						fmt.Fprintf(stderr, "Refusing to edit symlink %s pointing to protected target %s\n", agentsPath, relToRoot)
						return 1
					}
				}
				agentsDestPath = realAgents
				if targetInfo, statErr := os.Stat(realAgents); statErr == nil {
					agentsPerm = targetInfo.Mode().Perm()
				}
			} else if info.IsDir() {
				fmt.Fprintf(stderr, "Refusing to edit %s: path is a directory\n", agentsPath)
				return 1
			} else {
				agentsPerm = info.Mode().Perm()
			}
			rawAgents, readErr := os.ReadFile(agentsDestPath)
			if readErr != nil {
				fmt.Fprintf(stderr, "Failed to read %s: %v\n", agentsPath, readErr)
				return 1
			}
			updated, fenceErr := InsertOrUpdateEarlyFence(string(rawAgents))
			if fenceErr != nil {
				fmt.Fprintln(stderr, fenceErr.Error())
				return 1
			}
			nextAgentsContent = updated
			writeAgents = updated != string(rawAgents)
		} else if errors.Is(lstatErr, os.ErrNotExist) {
			if linkAgentsMD {
				nextAgentsContent = "# AGENTS.md\n\n" + AgentsMDLinkBlock
				writeAgents = true
			}
		} else {
			fmt.Fprintf(stderr, "Failed to inspect %s: %v\n", agentsPath, lstatErr)
			return 1
		}
	}

	guardsPath := filepath.Join(absDir, "GUARDS.md")
	gInfo, gErr := os.Lstat(guardsPath)
	guardsExists := gErr == nil
	if gErr != nil && !errors.Is(gErr, os.ErrNotExist) {
		fmt.Fprintf(stderr, "Failed to inspect %s: %v\n", guardsPath, gErr)
		return 1
	}
	writeGuards := !guardsExists || force
	if guardsExists && writeGuards {
		if gInfo.Mode()&os.ModeSymlink != 0 {
			if symErr := checkSymlinkInsideDir(absDir, guardsPath); symErr != nil {
				fmt.Fprintln(stderr, symErr.Error())
				return 1
			}
		} else if gInfo.IsDir() {
			fmt.Fprintf(stderr, "Refusing to overwrite %s: path is a directory\n", guardsPath)
			return 1
		}
	}

	if dryRun {
		var planned []string
		if writeGuards {
			planned = append(planned, guardsPath)
		}
		if writeAgents {
			planned = append(planned, agentsPath)
		}
		fmt.Fprintf(stdout, "[dry-run] Planned writes (%d):\n", len(planned))
		for _, p := range planned {
			fmt.Fprintf(stdout, "  - %s\n", p)
		}
		return 0
	}

	if mkErr := os.MkdirAll(absDir, 0o755); mkErr != nil {
		fmt.Fprintf(stderr, "Failed to create directory %s: %v\n", absDir, mkErr)
		return 1
	}

	if writeGuards {
		kept := ""
		if guardsExists {
			var keepErr error
			if kept, keepErr = keepOldPolicy(guardsPath); keepErr != nil {
				fmt.Fprintf(stderr, "Failed to keep a copy of %s, so nothing was written: %v\n", guardsPath, keepErr)
				return 1
			}
		}
		if wErr := os.WriteFile(guardsPath, []byte(CanonicalGuardsMD), 0o644); wErr != nil {
			fmt.Fprintf(stderr, "Failed to write %s: %v\n", guardsPath, wErr)
			return 1
		}
		if kept != "" {
			fmt.Fprintf(stdout, "Wrote %s. The old one is kept as %s\n", guardsPath, kept)
		} else {
			fmt.Fprintf(stdout, "Wrote %s\n", guardsPath)
		}
	} else {
		fmt.Fprintf(stdout, "GUARDS.md already exists at %s (pass --force to overwrite)\n", guardsPath)
	}

	if writeAgents {
		if wErr := writeFileAtomic(agentsDestPath, []byte(nextAgentsContent), agentsPerm); wErr != nil {
			fmt.Fprintf(stderr, "Failed to write %s: %v\n", agentsPath, wErr)
			return 1
		}
		fmt.Fprintf(stdout, "Linked GUARDS.md in %s\n", agentsPath)
	}

	return 0
}
