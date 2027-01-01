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

// Policy represents a parsed and validated GUARDS.md 1.0 policy document.
type Policy struct {
	Source PolicySource `json:"-"`
	// GuardsSpec is the GUARDS.md specification version ("1.0").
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

func stripInlineComment(raw string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inDouble && ch == '\\' && i+1 < len(raw) {
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble && (i == 0 || isASCIIWhitespace(raw[i-1])) {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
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

var nonStringPattern = regexp.MustCompile(`(?i)^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$|^[\[{]|^[^"'].*:(?:[ \t]|$)`)

func patternError(pattern string) string {
	switch {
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

func parseText(raw string, lineNum int, key string) (string, error) {
	item, err := unquoteString(raw, lineNum)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(item) == "" {
		return "", &ParseError{"Write an entry or use [] for an empty list", lineNum}
	}
	if key == "deny_paths" {
		if msg := patternError(item); msg != "" {
			return "", &ParseError{msg, lineNum}
		}
	}
	if nonStringPattern.MatchString(raw) || strings.ContainsAny(raw[:1], "*&!|>@`") {
		return "", &ParseError{"Put quotes around this text", lineNum}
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
		inner := strings.TrimSpace(cleaned[1 : len(cleaned)-1])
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
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
				current.WriteByte(ch)
			} else if ch == '"' && !inSingle {
				inDouble = !inDouble
				current.WriteByte(ch)
			} else if ch == ',' && !inSingle && !inDouble {
				piece := strings.TrimSpace(current.String())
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
		tail := strings.TrimSpace(current.String())
		if tail == "" {
			return nil, &ParseError{"Remove the last comma or write another entry", lineNum}
		}
		uq, err := parseText(tail, lineNum, key)
		if err != nil {
			return nil, err
		}
		return append(items, uq), nil
	}
	if cleaned == "true" {
		return true, nil
	}
	if cleaned == "false" {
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

func expectBool(val any, key string, lineNum int) (bool, error) {
	b, ok := val.(bool)
	if !ok {
		return false, &ParseError{Message: fmt.Sprintf("Expected boolean for %s", key), Line: lineNum}
	}
	return b, nil
}

func expectPosInt(val any, key string, lineNum int) (int, error) {
	n, ok := val.(int)
	if !ok || n < 1 {
		return 0, &ParseError{Message: fmt.Sprintf("Expected positive integer for %s", key), Line: lineNum}
	}
	return n, nil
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
	rootKey  string
	rootLine int
}

// ParsePolicy reads only the lines between the two markers.
func ParsePolicy(markdown string) (*Policy, error) {
	normalized := strings.ReplaceAll(strings.TrimPrefix(markdown, "\uFEFF"), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if lines[0] != "---" {
		return nil, &ParseError{"Start the file with --- on its own line", 1}
	}
	root := map[string]any{}
	positions := map[string]int{}
	var source PolicySource
	var parents [3]map[string]any
	parents[0] = root
	var names [3]string
	var list map[string]any
	var listKey string
	var listIndent int
	var pending *ParseError
	var previousIndent int
	end := 0
	for i := 1; i < len(lines); i++ {
		line, raw := i+1, lines[i]
		if raw == "---" {
			end = line
			break
		}
		if !utf8.ValidString(raw) {
			return nil, &ParseError{"Save the file as UTF-8", line}
		}
		if strings.Contains(raw, "\t") {
			return nil, &ParseError{"Use spaces instead of tabs", line}
		}
		text := stripInlineComment(raw)
		if text == "" {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if text == "-" || strings.HasPrefix(text, "- ") {
			if list == nil || indent != listIndent {
				return nil, &ParseError{"Indent each list entry two spaces below its key", line}
			}
			key := listKey
			if listIndent == 6 {
				key = ""
			}
			item, err := parseText(strings.TrimSpace(text[1:]), line, key)
			if err != nil {
				return nil, err
			}
			list[listKey] = append(list[listKey].([]string), item)
			pending = nil
			continue
		}
		if pending != nil && indent <= previousIndent {
			return nil, pending
		}
		pending = nil
		list = nil
		depth := indent / 2
		if indent%2 != 0 || depth > 2 || parents[depth] == nil {
			return nil, &ParseError{"Indent keys two spaces below their parent", line}
		}
		rawKey, rest, ok := strings.Cut(text, ":")
		if !ok {
			return nil, &ParseError{"Write a key followed by a colon and a value", line}
		}
		key, err := unquoteString(strings.TrimSpace(rawKey), line)
		if err != nil {
			return nil, err
		}
		if key == "" || forbiddenKeys[key] {
			return nil, &ParseError{"Use a valid key", line}
		}
		rest = strings.TrimSpace(rest)
		parent := parents[depth]
		if depth == 0 {
			name := key
			switch name {
			case "redaction":
				key = "pii_redaction"
			case "anti_gaslighting":
				key = "premise_guard"
			}
			if !validTopKeys[key] {
				return nil, &ParseError{fmt.Sprintf("Unknown key %q", name), line}
			}
			if _, exists := parent[key]; exists {
				return nil, &ParseError{fmt.Sprintf("Use %s only once, under one name", name), line}
			}
			if name == "redaction" {
				positions["redaction"] = line
			}
			if name != "guards_spec" && name != "$schema" && name != "deny_paths" && name != "pii_redaction" && source.rootKey == "" {
				source.rootKey, source.rootLine = name, line
			}
		} else if depth == 1 && names[0] == "pii_redaction" {
			if key == "deny_paths" && positions["redaction"] != 0 {
				return nil, &ParseError{"Move deny_paths to the top of the file", line}
			}
			if key != "deny_paths" && source.rootKey == "" {
				source.rootKey, source.rootLine = "pii_redaction."+key, line
			}
		}
		if _, exists := parent[key]; exists {
			return nil, &ParseError{fmt.Sprintf("Write %s only once", key), line}
		}
		names[depth] = key
		positions[strings.Join(names[:depth+1], ".")] = line
		for d := depth + 1; d < len(parents); d++ {
			parents[d] = nil
		}
		if rest == "" {
			pending = &ParseError{fmt.Sprintf("Give %s a value. For an empty list write []", key), line}
			previousIndent = indent
			if (depth == 0 && key != "deny_paths") || (depth == 1 && key == "vault_allow_tools") {
				parents[depth+1] = map[string]any{}
				parent[key] = parents[depth+1]
			} else {
				parent[key] = []string{}
				list, listKey, listIndent = parent, key, indent+2
			}
		} else {
			kind := key
			if depth == 2 {
				kind = ""
			}
			val, err := parseScalar(rest, line, kind)
			if err != nil {
				return nil, err
			}
			parent[key] = val
		}
	}
	if end == 0 {
		return nil, &ParseError{"End the settings with --- on its own line", len(lines)}
	}
	if pending != nil {
		return nil, pending
	}
	if _, ok := root["guards_spec"]; !ok {
		return nil, &ParseError{"Add guards_spec: \"1.0\"", end}
	}
	if _, ok := root["pii_redaction"]; ok && positions["pii_redaction.deny_paths"] == 0 && source.rootKey == "" {
		source.rootKey, source.rootLine = "pii_redaction", positions["pii_redaction"]
	}
	source.hasPaths = positions["deny_paths"] != 0 || positions["pii_redaction.deny_paths"] != 0
	policy, err := validateParsedRoot(root, positions)
	if err != nil {
		return nil, err
	}
	policy.Source = source
	return policy, nil
}

func validateParsedRoot(root map[string]any, line map[string]int) (*Policy, error) {
	if rawSchema, ok := root["$schema"]; ok {
		s, isStr := rawSchema.(string)
		if !isStr || strings.TrimSpace(s) == "" {
			return nil, &ParseError{Line: line["$schema"], Message: "Expected non-empty string for $schema"}
		}
	}

	policy := DefaultPolicy()

	rawSpec := root["guards_spec"]
	if rawSpec != "1.0" {
		return nil, &ParseError{Message: fmt.Sprintf("This file is written for %v and this program reads 1.0. Update it", rawSpec), Line: line["guards_spec"]}
	}

	for _, metaField := range []struct {
		key string
		dst *string
	}{
		{key: "issuer", dst: &policy.Issuer},
		{key: "standard", dst: &policy.Standard},
		{key: "license", dst: &policy.License},
	} {
		if rawVal, ok := root[metaField.key]; ok {
			s, isStr := rawVal.(string)
			if !isStr {
				return nil, &ParseError{Line: line[metaField.key], Message: fmt.Sprintf("Expected string for %s", metaField.key)}
			}
			if strings.TrimSpace(s) != "" {
				*metaField.dst = strings.TrimSpace(s)
			}
		}
	}

	if rawMode, ok := root["mode"]; ok {
		modeStr, isStr := rawMode.(string)
		if !isStr || (modeStr != "enforce" && modeStr != "dry-run") {
			return nil, &ParseError{Line: line["mode"], Message: fmt.Sprintf("Invalid mode %q", fmt.Sprint(rawMode))}
		}
		policy.Mode = modeStr
	}

	if rawPreset, ok := root["preset"]; ok {
		presetStr, isStr := rawPreset.(string)
		if !isStr || (presetStr != "coding-agent" && presetStr != "support-vault" && presetStr != "clinical-building-block" && presetStr != "custom") {
			return nil, &ParseError{Line: line["preset"], Message: fmt.Sprintf("Invalid preset %q", fmt.Sprint(rawPreset))}
		}
		policy.Preset = presetStr
	}

	if rawRelax, ok := root["allow_subdir_relax"]; ok {
		b, err := expectBool(rawRelax, "allow_subdir_relax", line["allow_subdir_relax"])
		if err != nil {
			return nil, err
		}
		policy.AllowSubdirRelax = b
	}

	if rawBoundaries, ok := root["boundaries"]; ok {
		bMap, isMap := rawBoundaries.(map[string]any)
		if !isMap {
			return nil, &ParseError{Line: line["boundaries"], Message: "boundaries must be a mapping"}
		}
		for bKey := range bMap {
			if !validBoundaryKeys[bKey] {
				return nil, &ParseError{Line: line["boundaries."+bKey], Message: fmt.Sprintf("Unknown boundaries key %q", bKey)}
			}
		}
		for _, spec := range []struct {
			field string
			dst   *string
			ranks map[string]int
		}{
			{field: "input", dst: &policy.Boundaries.Input, ranks: textBoundaryRank},
			{field: "tool_call", dst: &policy.Boundaries.ToolCall, ranks: toolCallBoundaryRank},
			{field: "tool_output", dst: &policy.Boundaries.ToolOutput, ranks: textBoundaryRank},
			{field: "stream_output", dst: &policy.Boundaries.StreamOutput, ranks: textBoundaryRank},
			{field: "memory_write", dst: &policy.Boundaries.MemoryWrite, ranks: memoryWriteBoundaryRank},
		} {
			if rawVal, exists := bMap[spec.field]; exists {
				s, isStr := rawVal.(string)
				if !isStr {
					return nil, &ParseError{Line: line["boundaries."+spec.field], Message: fmt.Sprintf("Invalid boundaries.%s action %q", spec.field, fmt.Sprint(rawVal))}
				}
				if _, ok := spec.ranks[s]; !ok {
					return nil, &ParseError{Line: line["boundaries."+spec.field], Message: fmt.Sprintf("Invalid boundaries.%s action %q", spec.field, s)}
				}
				*spec.dst = s
			}
		}
	}

	var paths []string
	if raw, ok := root["deny_paths"]; ok {
		items, err := expectStrList(raw, "deny_paths", line["deny_paths"])
		if err != nil {
			return nil, err
		}
		paths = items
	}
	if rawPII, ok := root["pii_redaction"]; ok {
		pMap, isMap := rawPII.(map[string]any)
		if !isMap {
			return nil, &ParseError{Line: line["pii_redaction"], Message: "pii_redaction must be a mapping"}
		}
		for pKey := range pMap {
			if !validPIIKeys[pKey] {
				return nil, &ParseError{Line: line["pii_redaction."+pKey], Message: fmt.Sprintf("Unknown pii_redaction key %q", pKey)}
			}
		}
		pr := &policy.PIIRedaction
		if v, exists := pMap["enabled"]; exists {
			b, err := expectBool(v, "pii_redaction.enabled", line["pii_redaction.enabled"])
			if err != nil {
				return nil, err
			}
			pr.Enabled = b
		}
		if v, exists := pMap["presets"]; exists {
			items, err := expectStrList(v, "pii_redaction.presets", line["pii_redaction.presets"])
			if err != nil {
				return nil, err
			}
			for _, item := range items {
				if !validPresets[item] {
					return nil, &ParseError{Line: line["pii_redaction.presets"], Message: fmt.Sprintf("Unknown PII preset %q", item)}
				}
			}
			pr.Presets = items
		}
		if v, exists := pMap["categories"]; exists {
			items, err := expectStrList(v, "pii_redaction.categories", line["pii_redaction.categories"])
			if err != nil {
				return nil, err
			}
			for _, item := range items {
				if !allCategoriesSet[item] {
					return nil, &ParseError{Line: line["pii_redaction.categories"], Message: fmt.Sprintf("Unknown PII category %q", item)}
				}
			}
			pr.Categories = items
		}
		if v, exists := pMap["style"]; exists {
			s, isStr := v.(string)
			if !isStr || !validStyles[s] {
				return nil, &ParseError{Line: line["pii_redaction.style"], Message: fmt.Sprintf("Unknown redaction style %q", fmt.Sprint(v))}
			}
			pr.Style = s
		}
		if v, exists := pMap["code_diff_immunity"]; exists {
			b, err := expectBool(v, "pii_redaction.code_diff_immunity", line["pii_redaction.code_diff_immunity"])
			if err != nil {
				return nil, err
			}
			pr.CodeDiffImmunity = b
		}
		if v, exists := pMap["holdback_chars"]; exists {
			hb, err := expectPosInt(v, "pii_redaction.holdback_chars", line["pii_redaction.holdback_chars"])
			if err != nil {
				return nil, err
			}
			if hb < 64 || hb > 1024 {
				return nil, &ParseError{Line: line["pii_redaction.holdback_chars"], Message: "pii_redaction.holdback_chars must be in [64, 1024]"}
			}
			pr.HoldbackChars = hb
		}
		if v, exists := pMap["max_token_chars"]; exists {
			mt, err := expectPosInt(v, "pii_redaction.max_token_chars", line["pii_redaction.max_token_chars"])
			if err != nil {
				return nil, err
			}
			if mt < 64 || mt > 16384 {
				return nil, &ParseError{Line: line["pii_redaction.max_token_chars"], Message: "pii_redaction.max_token_chars must be in [64, 16384]"}
			}
			pr.MaxTokenChars = mt
		}
		if v, exists := pMap["max_block_chars"]; exists {
			mb, err := expectPosInt(v, "pii_redaction.max_block_chars", line["pii_redaction.max_block_chars"])
			if err != nil {
				return nil, err
			}
			if mb < 256 || mb > 65536 {
				return nil, &ParseError{Line: line["pii_redaction.max_block_chars"], Message: "pii_redaction.max_block_chars must be in [256, 65536]"}
			}
			pr.MaxBlockChars = mb
		}
		if v, exists := pMap["vault_enabled"]; exists {
			b, err := expectBool(v, "pii_redaction.vault_enabled", line["pii_redaction.vault_enabled"])
			if err != nil {
				return nil, err
			}
			pr.VaultEnabled = b
		}
		if v, exists := pMap["vault_allow_tools"]; exists {
			switch vat := v.(type) {
			case map[string]any:
				allowMap := make(map[string][]string, len(vat))
				for toolName, keysVal := range vat {
					if forbiddenKeys[toolName] {
						return nil, &ParseError{Line: line["pii_redaction.vault_allow_tools."+toolName], Message: fmt.Sprintf("Forbidden tool key %q", toolName)}
					}
					keys, err := expectStrList(keysVal, "pii_redaction.vault_allow_tools."+toolName, line["pii_redaction.vault_allow_tools."+toolName])
					if err != nil {
						return nil, err
					}
					allowMap[toolName] = keys
				}
				pr.VaultAllowTools = allowMap
			default:
				return nil, &ParseError{Line: line["pii_redaction.vault_allow_tools"], Message: "Invalid pii_redaction.vault_allow_tools map"}
			}
		}
		if v, exists := pMap["deny_paths"]; exists {
			items, err := expectStrList(v, "pii_redaction.deny_paths", line["pii_redaction.deny_paths"])
			if err != nil {
				return nil, err
			}
			paths = unionPreserve(paths, items)
		}
		if v, exists := pMap["allowlist"]; exists {
			items, err := expectStrList(v, "pii_redaction.allowlist", line["pii_redaction.allowlist"])
			if err != nil {
				return nil, err
			}
			pr.Allowlist = items
		}
		if v, exists := pMap["denylist"]; exists {
			dl, err := expectStrList(v, "pii_redaction.denylist", line["pii_redaction.denylist"])
			if err != nil {
				return nil, err
			}
			for _, term := range dl {
				termLen := utf8.RuneCountInString(term)
				if termLen > pr.MaxTokenChars {
					return nil, &ParseError{
						Line: line["pii_redaction.denylist"], Message: fmt.Sprintf("pii_redaction.denylist literal length (%d) exceeds max_token_chars (%d)", termLen, pr.MaxTokenChars),
					}
				}
			}
			pr.Denylist = dl
		}
	}

	if paths != nil {
		for i, pattern := range paths {
			paths[i] = normalizeDenyPattern(pattern)
		}
		policy.PIIRedaction.DenyPaths = unionPreserve(nil, paths)
	}
	if rawPG, ok := root["premise_guard"]; ok {
		pgMap, isMap := rawPG.(map[string]any)
		if !isMap {
			return nil, &ParseError{Line: line["premise_guard"], Message: "premise_guard must be a mapping"}
		}
		for pgKey := range pgMap {
			if !validPremiseKeys[pgKey] {
				return nil, &ParseError{Line: line["premise_guard."+pgKey], Message: fmt.Sprintf("Unknown premise_guard key %q", pgKey)}
			}
		}
		pg := &policy.PremiseGuard
		if v, exists := pgMap["enabled"]; exists {
			b, err := expectBool(v, "premise_guard.enabled", line["premise_guard.enabled"])
			if err != nil {
				return nil, err
			}
			pg.Enabled = b
		}
		if v, exists := pgMap["cue_gate"]; exists {
			b, err := expectBool(v, "premise_guard.cue_gate", line["premise_guard.cue_gate"])
			if err != nil {
				return nil, err
			}
			pg.CueGate = b
		}
		if v, exists := pgMap["min_confidence"]; exists {
			var mc float64
			switch num := v.(type) {
			case float64:
				mc = num
			case int:
				mc = float64(num)
			default:
				return nil, &ParseError{Line: line["premise_guard.min_confidence"], Message: "premise_guard.min_confidence must be in [0, 1]"}
			}
			if mc < 0 || mc > 1 {
				return nil, &ParseError{Line: line["premise_guard.min_confidence"], Message: "premise_guard.min_confidence must be in [0, 1]"}
			}
			pg.MinConfidence = mc
		}
		if v, exists := pgMap["revisions"]; exists {
			s, isStr := v.(string)
			if !isStr || (s != "allow" && s != "deny") {
				return nil, &ParseError{Line: line["premise_guard.revisions"], Message: fmt.Sprintf("Invalid premise_guard.revisions %q", fmt.Sprint(v))}
			}
			pg.Revisions = s
		}
		if v, exists := pgMap["fail_open"]; exists {
			b, err := expectBool(v, "premise_guard.fail_open", line["premise_guard.fail_open"])
			if err != nil {
				return nil, err
			}
			pg.FailOpen = b
		}
	}

	return policy, nil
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

// MergePolicies keeps the parent settings and adds only paths the child wrote.
func MergePolicies(parent, child *Policy, childFolder string) (*Policy, error) {
	result := ClonePolicy(parent)
	if child == nil {
		return result, nil
	}
	if key := child.Source.rootKey; key != "" {
		return nil, &ParseError{fmt.Sprintf("Put %s in the GUARDS.md at the top of the repository", key), child.Source.rootLine}
	}
	if !child.Source.hasPaths {
		return result, nil
	}
	folder := strings.Trim(filepath.ToSlash(childFolder), "/")
	additions := make([]string, 0, len(child.PIIRedaction.DenyPaths))
	for _, pattern := range child.PIIRedaction.DenyPaths {
		if folder != "" && folder != "." {
			pattern = folder + "/" + strings.TrimLeft(pattern, "/")
		}
		additions = append(additions, pattern)
	}
	result.PIIRedaction.DenyPaths = unionPreserve(result.PIIRedaction.DenyPaths, additions)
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
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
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

func matchesPath(pattern string, names [][]rune, suffix string) bool {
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
			glob := []rune(part)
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
		names = append(names, []rune(name))
	}
	for _, pat := range patterns {
		if matchesPath(foldASCII(normalizeDenyPattern(pat)), names, suffix) {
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
		parsed, parseErr := ParsePolicy(string(rawBytes))
		if parseErr != nil {
			var pe *ParseError
			if errors.As(parseErr, &pe) {
				errs = append(errs, fmt.Sprintf("%s: %s", relSlash, pe.Error()))
			} else {
				errs = append(errs, fmt.Sprintf("%s: %v", relSlash, parseErr))
			}
			continue
		}
		curDir := filepath.Dir(fpath)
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
		if wErr := os.WriteFile(guardsPath, []byte(CanonicalGuardsMD), 0o644); wErr != nil {
			fmt.Fprintf(stderr, "Failed to write %s: %v\n", guardsPath, wErr)
			return 1
		}
		fmt.Fprintf(stdout, "Wrote %s\n", guardsPath)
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
