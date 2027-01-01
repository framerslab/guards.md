package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CanonicalGuardsMD is the canonical starter GUARDS.md 1.0 policy document.
const CanonicalGuardsMD = "---\n" +
	"guards_spec: \"1.0\"\n" +
	"mode: enforce\n" +
	"pii_redaction:\n" +
	"  deny_paths:\n" +
	"    - \"**/.env\"\n" +
	"    - \"**/.env.*\"\n" +
	"    - \"**/*.pem\"\n" +
	"    - \"**/*.key\"\n" +
	"    - \"**/*id_rsa*\"\n" +
	"    - \"**/*id_ed25519*\"\n" +
	"    - \"**/*id_ecdsa*\"\n" +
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

// BuiltinActionNames lists all 7 built-in GUARDS.md 1.0 action names.
var BuiltinActionNames = []string{
	"send_email",
	"send_message",
	"post_public",
	"deploy",
	"publish_package",
	"spend_money",
	"delete_data",
}

var (
	allCategoriesSet = buildAllCategoriesSet()
	builtinActionSet = map[string]bool{
		"send_email":      true,
		"send_message":    true,
		"post_public":     true,
		"deploy":          true,
		"publish_package": true,
		"spend_money":     true,
		"delete_data":     true,
	}

	validActionDecisions = map[string]bool{
		"ask":  true,
		"deny": true,
	}

	validActionRuleKeys = map[string]bool{
		"decision": true,
		"tools":    true,
		"commands": true,
		"review":   true,
	}

	actionDecisionRank = map[string]int{
		"ask":  1,
		"deny": 2,
	}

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
		"premise_guard":      true,
		"actions":            true,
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
	// DenyPaths lists case-insensitive repository glob patterns blocked from agent file access.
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

// ActionRule configures an ask or deny gate for a built-in or custom action in GUARDS.md 1.0.
type ActionRule struct {
	// Decision is "ask" or "deny".
	Decision string `json:"decision"`
	// Tools lists optional MCP or host tool glob patterns matched by this action.
	Tools []string `json:"tools"`
	// Commands lists optional shell command glob patterns matched by this action.
	Commands []string `json:"commands"`
	// Review lists optional argument field names required for inline human review.
	Review []string `json:"review"`
}

// Policy represents a parsed and validated GUARDS.md 1.0 policy document.
type Policy struct {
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
	// AllowSubdirRelax controls whether child directories may relax parent rules.
	AllowSubdirRelax bool `json:"allowSubdirRelax"`
	// Boundaries holds per-boundary actions.
	Boundaries Boundaries `json:"boundaries"`
	// PIIRedaction holds secret/PII redaction and deny_paths configuration.
	PIIRedaction PIIRedaction `json:"piiRedaction"`
	// PremiseGuard holds memory_write premise verification settings.
	PremiseGuard PremiseGuard `json:"premiseGuard"`
	// Actions maps built-in or custom action names to ask/deny rules.
	Actions map[string]ActionRule `json:"actions"`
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
			MemoryWrite:  "verify_and_redact",
		},
		PIIRedaction: PIIRedaction{
			Enabled:          true,
			Presets:          []string{"pii", "financial", "clinical", "secrets"},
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
		Actions: map[string]ActionRule{},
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
	acts := make(map[string]ActionRule, len(p.Actions))
	for k, v := range p.Actions {
		acts[k] = ActionRule{
			Decision: v.Decision,
			Tools:    cloneStringSliceNonNil(v.Tools),
			Commands: cloneStringSliceNonNil(v.Commands),
			Review:   cloneStringSliceNonNil(v.Review),
		}
	}
	cp.Actions = acts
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

func parseListString(raw string, lineNum int, key string) (string, error) {
	if key == "deny_paths" && (raw == "" || nonStringPattern.MatchString(raw)) {
		return "", &ParseError{Message: "Each deny_paths entry must be a string", Line: lineNum}
	}
	return unquoteString(raw, lineNum)
}

func parseScalar(raw string, lineNum int, key string) (any, error) {
	cleaned := stripInlineComment(raw)
	if key == "guards_spec" {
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
				uq, err := parseListString(piece, lineNum, key)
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
		if tail != "" {
			uq, err := parseListString(tail, lineNum, key)
			if err != nil {
				return nil, err
			}
			items = append(items, uq)
		}
		return items, nil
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
		return nil, &ParseError{Message: fmt.Sprintf("Expected string array for %s", key), Line: lineNum}
	}
	return cloneStringSliceNonNil(list), nil
}

type listTarget struct {
	parent     map[string]any
	key        string
	keyIndent  int
	itemIndent int
}

// ParsePolicy parses and validates GUARDS.md YAML frontmatter strictly according to GUARDS.md 1.0.
func ParsePolicy(markdown string) (*Policy, error) {
	normalized := strings.ReplaceAll(markdown, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return nil, &ParseError{Message: "Missing opening YAML frontmatter delimiter \"---\"", Line: 1}
	}

	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			endIdx = i
			break
		}
	}
	if endIdx == -1 {
		return nil, &ParseError{Message: "Missing closing YAML frontmatter delimiter \"---\""}
	}

	root := make(map[string]any)
	seenPaths := make(map[string]bool)
	currentSection := ""
	currentSubmap := ""
	var currentList *listTarget

	for i := 1; i < endIdx; i++ {
		lineNum := i + 1
		rawLine := lines[i]
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		strippedSpaces := strings.TrimLeft(rawLine, " ")
		if strings.HasPrefix(strippedSpaces, "\t") {
			return nil, &ParseError{Message: "Indentation must use spaces, not tabs", Line: lineNum}
		}
		indent := len(rawLine) - len(strippedSpaces)
		if indent%2 != 0 {
			return nil, &ParseError{Message: "Indentation must use multiples of 2 spaces", Line: lineNum}
		}

		if strings.HasPrefix(trimmed, "- ") {
			if currentList == nil {
				return nil, &ParseError{Message: "Unexpected list item without a parent key", Line: lineNum}
			}
			if indent != currentList.keyIndent && indent != currentList.keyIndent+2 {
				return nil, &ParseError{Message: "Misindented block list item", Line: lineNum}
			}
			if currentList.itemIndent == -1 {
				currentList.itemIndent = indent
			} else if indent != currentList.itemIndent {
				return nil, &ParseError{Message: "Inconsistent block list item indentation", Line: lineNum}
			}
			existing, ok := currentList.parent[currentList.key].([]string)
			if !ok {
				return nil, &ParseError{Message: fmt.Sprintf("Cannot append list item to non-array %q", currentList.key), Line: lineNum}
			}
			if currentList.keyIndent == 2 && currentList.key == "deny_paths" {
				item, err := parseListString(stripInlineComment(trimmed[2:]), lineNum, currentList.key)
				if err != nil {
					return nil, err
				}
				currentList.parent[currentList.key] = append(existing, item)
				continue
			}
			itemVal, err := parseScalar(trimmed[2:], lineNum, "")
			if err != nil {
				return nil, err
			}
			strItem, ok := itemVal.(string)
			if !ok {
				return nil, &ParseError{Message: "Block list items must be strings", Line: lineNum}
			}
			currentList.parent[currentList.key] = append(existing, strItem)
			continue
		}

		currentList = nil
		colonIdx := strings.IndexByte(trimmed, ':')
		if colonIdx <= 0 {
			return nil, &ParseError{Message: fmt.Sprintf("Malformed key-value line %q", trimmed), Line: lineNum}
		}

		key, err := unquoteString(strings.TrimSpace(trimmed[:colonIdx]), lineNum)
		if err != nil {
			return nil, err
		}
		if forbiddenKeys[key] {
			return nil, &ParseError{Message: fmt.Sprintf("Forbidden key %q", key), Line: lineNum}
		}
		rest := stripInlineComment(trimmed[colonIdx+1:])

		switch indent {
		case 0:
			currentSection = ""
			currentSubmap = ""
			if seenPaths[key] {
				return nil, &ParseError{Message: fmt.Sprintf("Duplicate key %q", key), Line: lineNum}
			}
			seenPaths[key] = true
			if rest == "" {
				root[key] = make(map[string]any)
				currentSection = key
			} else if rest == "{}" {
				root[key] = make(map[string]any)
			} else {
				val, err := parseScalar(rest, lineNum, key)
				if err != nil {
					return nil, err
				}
				root[key] = val
			}
		case 2:
			if currentSection == "" {
				return nil, &ParseError{Message: fmt.Sprintf("Indented key %q has no parent section", key), Line: lineNum}
			}
			currentSubmap = ""
			parentObj, ok := root[currentSection].(map[string]any)
			if !ok {
				return nil, &ParseError{Message: fmt.Sprintf("Section %q is not a mapping", currentSection), Line: lineNum}
			}
			pathKey := currentSection + "." + key
			if seenPaths[pathKey] {
				return nil, &ParseError{Message: fmt.Sprintf("Duplicate key %q", pathKey), Line: lineNum}
			}
			seenPaths[pathKey] = true
			if rest == "" {
				if key == "vault_allow_tools" || currentSection == "actions" {
					parentObj[key] = make(map[string]any)
					currentSubmap = key
				} else {
					parentObj[key] = []string{}
					currentList = &listTarget{parent: parentObj, key: key, keyIndent: 2, itemIndent: -1}
				}
			} else if rest == "{}" {
				parentObj[key] = make(map[string]any)
			} else {
				val, err := parseScalar(rest, lineNum, key)
				if err != nil {
					return nil, err
				}
				parentObj[key] = val
			}
		case 4:
			if currentSection == "" || currentSubmap == "" {
				return nil, &ParseError{Message: fmt.Sprintf("Deeply indented key %q has no nested map parent", key), Line: lineNum}
			}
			parentObj := root[currentSection].(map[string]any)
			subObj, ok := parentObj[currentSubmap].(map[string]any)
			if !ok {
				return nil, &ParseError{Message: fmt.Sprintf("Nested key %q is not a mapping", currentSubmap), Line: lineNum}
			}
			toolKey, err := unquoteString(key, lineNum)
			if err != nil {
				return nil, err
			}
			if forbiddenKeys[toolKey] {
				return nil, &ParseError{Message: fmt.Sprintf("Forbidden tool key %q", toolKey), Line: lineNum}
			}
			pathKey := currentSection + "." + currentSubmap + "." + toolKey
			if seenPaths[pathKey] {
				return nil, &ParseError{Message: fmt.Sprintf("Duplicate key %q", pathKey), Line: lineNum}
			}
			seenPaths[pathKey] = true
			if rest == "" {
				subObj[toolKey] = []string{}
				currentList = &listTarget{parent: subObj, key: toolKey, keyIndent: 4, itemIndent: -1}
			} else {
				val, err := parseScalar(rest, lineNum, "")
				if err != nil {
					return nil, err
				}
				subObj[toolKey] = val
			}
		default:
			return nil, &ParseError{Message: "Maximum nesting depth (4 spaces) exceeded", Line: lineNum}
		}
	}

	return validateParsedRoot(root)
}

func validateParsedRoot(root map[string]any) (*Policy, error) {
	for topKey := range root {
		if !validTopKeys[topKey] {
			return nil, &ParseError{Message: fmt.Sprintf("Unknown top-level key %q", topKey)}
		}
	}

	if rawSchema, ok := root["$schema"]; ok {
		s, isStr := rawSchema.(string)
		if !isStr || strings.TrimSpace(s) == "" {
			return nil, &ParseError{Message: "Expected non-empty string for $schema"}
		}
	}

	policy := DefaultPolicy()

	rawSpec, hasSpec := root["guards_spec"]
	if !hasSpec {
		return nil, &ParseError{Message: "Missing required guards_spec: \"1.0\""}
	}
	if rawSpec != "1.0" {
		return nil, &ParseError{Message: fmt.Sprintf("Unsupported guards_spec version %q (expected \"1.0\")", fmt.Sprint(rawSpec))}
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
				return nil, &ParseError{Message: fmt.Sprintf("Expected string for %s", metaField.key)}
			}
			if strings.TrimSpace(s) != "" {
				*metaField.dst = strings.TrimSpace(s)
			}
		}
	}

	if rawMode, ok := root["mode"]; ok {
		modeStr, isStr := rawMode.(string)
		if !isStr || (modeStr != "enforce" && modeStr != "dry-run") {
			return nil, &ParseError{Message: fmt.Sprintf("Invalid mode %q", fmt.Sprint(rawMode))}
		}
		policy.Mode = modeStr
	}

	if rawPreset, ok := root["preset"]; ok {
		presetStr, isStr := rawPreset.(string)
		if !isStr || (presetStr != "coding-agent" && presetStr != "support-vault" && presetStr != "clinical-building-block" && presetStr != "custom") {
			return nil, &ParseError{Message: fmt.Sprintf("Invalid preset %q", fmt.Sprint(rawPreset))}
		}
		policy.Preset = presetStr
	}

	if rawRelax, ok := root["allow_subdir_relax"]; ok {
		b, err := expectBool(rawRelax, "allow_subdir_relax", 1)
		if err != nil {
			return nil, err
		}
		policy.AllowSubdirRelax = b
	}

	if rawBoundaries, ok := root["boundaries"]; ok {
		bMap, isMap := rawBoundaries.(map[string]any)
		if !isMap {
			return nil, &ParseError{Message: "boundaries must be a mapping"}
		}
		for bKey := range bMap {
			if !validBoundaryKeys[bKey] {
				return nil, &ParseError{Message: fmt.Sprintf("Unknown boundaries key %q", bKey)}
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
					return nil, &ParseError{Message: fmt.Sprintf("Invalid boundaries.%s action %q", spec.field, fmt.Sprint(rawVal))}
				}
				if _, ok := spec.ranks[s]; !ok {
					return nil, &ParseError{Message: fmt.Sprintf("Invalid boundaries.%s action %q", spec.field, s)}
				}
				*spec.dst = s
			}
		}
	}

	if rawPII, ok := root["pii_redaction"]; ok {
		pMap, isMap := rawPII.(map[string]any)
		if !isMap {
			return nil, &ParseError{Message: "pii_redaction must be a mapping"}
		}
		for pKey := range pMap {
			if !validPIIKeys[pKey] {
				return nil, &ParseError{Message: fmt.Sprintf("Unknown pii_redaction key %q", pKey)}
			}
		}
		pr := &policy.PIIRedaction
		if v, exists := pMap["enabled"]; exists {
			b, err := expectBool(v, "pii_redaction.enabled", 1)
			if err != nil {
				return nil, err
			}
			pr.Enabled = b
		}
		if v, exists := pMap["presets"]; exists {
			items, err := expectStrList(v, "pii_redaction.presets", 1)
			if err != nil {
				return nil, err
			}
			for _, item := range items {
				if !validPresets[item] {
					return nil, &ParseError{Message: fmt.Sprintf("Unknown PII preset %q", item)}
				}
			}
			pr.Presets = items
		}
		if v, exists := pMap["categories"]; exists {
			items, err := expectStrList(v, "pii_redaction.categories", 1)
			if err != nil {
				return nil, err
			}
			for _, item := range items {
				if !allCategoriesSet[item] {
					return nil, &ParseError{Message: fmt.Sprintf("Unknown PII category %q", item)}
				}
			}
			pr.Categories = items
		}
		if v, exists := pMap["style"]; exists {
			s, isStr := v.(string)
			if !isStr || !validStyles[s] {
				return nil, &ParseError{Message: fmt.Sprintf("Unknown redaction style %q", fmt.Sprint(v))}
			}
			pr.Style = s
		}
		if v, exists := pMap["code_diff_immunity"]; exists {
			b, err := expectBool(v, "pii_redaction.code_diff_immunity", 1)
			if err != nil {
				return nil, err
			}
			pr.CodeDiffImmunity = b
		}
		if v, exists := pMap["holdback_chars"]; exists {
			hb, err := expectPosInt(v, "pii_redaction.holdback_chars", 1)
			if err != nil {
				return nil, err
			}
			if hb < 64 || hb > 1024 {
				return nil, &ParseError{Message: "pii_redaction.holdback_chars must be in [64, 1024]"}
			}
			pr.HoldbackChars = hb
		}
		if v, exists := pMap["max_token_chars"]; exists {
			mt, err := expectPosInt(v, "pii_redaction.max_token_chars", 1)
			if err != nil {
				return nil, err
			}
			if mt < 64 || mt > 16384 {
				return nil, &ParseError{Message: "pii_redaction.max_token_chars must be in [64, 16384]"}
			}
			pr.MaxTokenChars = mt
		}
		if v, exists := pMap["max_block_chars"]; exists {
			mb, err := expectPosInt(v, "pii_redaction.max_block_chars", 1)
			if err != nil {
				return nil, err
			}
			if mb < 256 || mb > 65536 {
				return nil, &ParseError{Message: "pii_redaction.max_block_chars must be in [256, 65536]"}
			}
			pr.MaxBlockChars = mb
		}
		if v, exists := pMap["vault_enabled"]; exists {
			b, err := expectBool(v, "pii_redaction.vault_enabled", 1)
			if err != nil {
				return nil, err
			}
			pr.VaultEnabled = b
		}
		if v, exists := pMap["vault_allow_tools"]; exists {
			switch vat := v.(type) {
			case []string:
				if len(vat) > 0 {
					return nil, &ParseError{Message: "pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays"}
				}
				pr.VaultAllowTools = map[string][]string{}
			case map[string]any:
				allowMap := make(map[string][]string, len(vat))
				for toolName, keysVal := range vat {
					if forbiddenKeys[toolName] {
						return nil, &ParseError{Message: fmt.Sprintf("Forbidden tool key %q", toolName)}
					}
					keys, err := expectStrList(keysVal, "pii_redaction.vault_allow_tools."+toolName, 1)
					if err != nil {
						return nil, err
					}
					allowMap[toolName] = keys
				}
				pr.VaultAllowTools = allowMap
			default:
				return nil, &ParseError{Message: "Invalid pii_redaction.vault_allow_tools map"}
			}
		}
		if v, exists := pMap["deny_paths"]; exists {
			items, err := expectStrList(v, "pii_redaction.deny_paths", 1)
			if err != nil {
				return nil, err
			}
			for i, pattern := range items {
				items[i] = normalizeDenyPattern(pattern)
			}
			pr.DenyPaths = items
		}
		if v, exists := pMap["allowlist"]; exists {
			items, err := expectStrList(v, "pii_redaction.allowlist", 1)
			if err != nil {
				return nil, err
			}
			pr.Allowlist = items
		}
		if v, exists := pMap["denylist"]; exists {
			dl, err := expectStrList(v, "pii_redaction.denylist", 1)
			if err != nil {
				return nil, err
			}
			for _, term := range dl {
				termLen := utf8.RuneCountInString(term)
				if termLen > pr.MaxTokenChars {
					return nil, &ParseError{
						Message: fmt.Sprintf("pii_redaction.denylist literal length (%d) exceeds max_token_chars (%d)", termLen, pr.MaxTokenChars),
					}
				}
			}
			pr.Denylist = dl
		}
	}

	if rawPG, ok := root["premise_guard"]; ok {
		pgMap, isMap := rawPG.(map[string]any)
		if !isMap {
			return nil, &ParseError{Message: "premise_guard must be a mapping"}
		}
		for pgKey := range pgMap {
			if !validPremiseKeys[pgKey] {
				return nil, &ParseError{Message: fmt.Sprintf("Unknown premise_guard key %q", pgKey)}
			}
		}
		pg := &policy.PremiseGuard
		if v, exists := pgMap["enabled"]; exists {
			b, err := expectBool(v, "premise_guard.enabled", 1)
			if err != nil {
				return nil, err
			}
			pg.Enabled = b
		}
		if v, exists := pgMap["cue_gate"]; exists {
			b, err := expectBool(v, "premise_guard.cue_gate", 1)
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
				return nil, &ParseError{Message: "premise_guard.min_confidence must be in [0, 1]"}
			}
			if mc < 0 || mc > 1 {
				return nil, &ParseError{Message: "premise_guard.min_confidence must be in [0, 1]"}
			}
			pg.MinConfidence = mc
		}
		if v, exists := pgMap["revisions"]; exists {
			s, isStr := v.(string)
			if !isStr || (s != "allow" && s != "deny") {
				return nil, &ParseError{Message: fmt.Sprintf("Invalid premise_guard.revisions %q", fmt.Sprint(v))}
			}
			pg.Revisions = s
		}
		if v, exists := pgMap["fail_open"]; exists {
			b, err := expectBool(v, "premise_guard.fail_open", 1)
			if err != nil {
				return nil, err
			}
			pg.FailOpen = b
		}
	}

	if rawActions, ok := root["actions"]; ok {
		aMap, isMap := rawActions.(map[string]any)
		if !isMap {
			return nil, &ParseError{Message: "actions must be a mapping"}
		}
		normActions := make(map[string]ActionRule, len(aMap))
		for actName, rawRule := range aMap {
			if actName == "" || forbiddenKeys[actName] {
				return nil, &ParseError{Message: fmt.Sprintf("Forbidden or empty action key %q", actName)}
			}
			switch rule := rawRule.(type) {
			case string:
				if !validActionDecisions[rule] {
					return nil, &ParseError{
						Message: fmt.Sprintf("Invalid action decision %q for actions.%s (expected \"ask\" or \"deny\")", rule, actName),
					}
				}
				if !builtinActionSet[actName] {
					return nil, &ParseError{
						Message: fmt.Sprintf("Unknown built-in action %q; custom actions must specify { decision, tools } or { decision, commands }", actName),
					}
				}
				normActions[actName] = ActionRule{
					Decision: rule,
					Tools:    []string{},
					Commands: []string{},
					Review:   []string{},
				}
			case map[string]any:
				for rk := range rule {
					if forbiddenKeys[rk] {
						return nil, &ParseError{Message: fmt.Sprintf("Forbidden key %q in actions.%s", rk, actName)}
					}
					if !validActionRuleKeys[rk] {
						return nil, &ParseError{Message: fmt.Sprintf("Unknown key %q in actions.%s", rk, actName)}
					}
				}
				decRaw, hasDec := rule["decision"]
				decStr, isDecStr := decRaw.(string)
				if !hasDec || !isDecStr || !validActionDecisions[decStr] {
					return nil, &ParseError{
						Message: fmt.Sprintf("Invalid decision %q in actions.%s (expected \"ask\" or \"deny\")", fmt.Sprint(decRaw), actName),
					}
				}
				parsePatternList := func(fieldName string) ([]string, error) {
					v, exists := rule[fieldName]
					if !exists {
						return []string{}, nil
					}
					items, err := expectStrList(v, "actions."+actName+"."+fieldName, 1)
					if err != nil {
						return nil, err
					}
					for _, s := range items {
						if strings.TrimSpace(s) == "" {
							return nil, &ParseError{Message: fmt.Sprintf("actions.%s.%s entries must be non-empty strings", actName, fieldName)}
						}
					}
					return items, nil
				}
				tools, err := parsePatternList("tools")
				if err != nil {
					return nil, err
				}
				cmds, err := parsePatternList("commands")
				if err != nil {
					return nil, err
				}
				rev, err := parsePatternList("review")
				if err != nil {
					return nil, err
				}
				if !builtinActionSet[actName] && len(tools) == 0 && len(cmds) == 0 {
					return nil, &ParseError{
						Message: fmt.Sprintf("Custom action %q must specify at least one pattern in tools or commands", actName),
					}
				}
				normActions[actName] = ActionRule{
					Decision: decStr,
					Tools:    tools,
					Commands: cmds,
					Review:   rev,
				}
			default:
				return nil, &ParseError{Message: fmt.Sprintf("Invalid rule for actions.%s", actName)}
			}
		}
		policy.Actions = normActions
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

// MergePolicies merges parent and child subdirectory policies with strict monotonic tightening.
func MergePolicies(parent, child *Policy) *Policy {
	if parent == nil && child == nil {
		return DefaultPolicy()
	}
	if parent == nil {
		return ClonePolicy(child)
	}
	if child == nil {
		return ClonePolicy(parent)
	}

	allowRelax := parent.AllowSubdirRelax && child.AllowSubdirRelax
	if parent.AllowSubdirRelax {
		merged := ClonePolicy(child)
		merged.AllowSubdirRelax = allowRelax
		return merged
	}

	stricter := func(a, b string, rank map[string]int) string {
		if rank[a] >= rank[b] {
			return a
		}
		return b
	}
	stricterToolCall := func(a, b string) string {
		if (a == "block_secrets" && b == "redact") || (a == "redact" && b == "block_secrets") {
			return "block"
		}
		return stricter(a, b, toolCallBoundaryRank)
	}

	parentAllowSet := make(map[string]bool, len(parent.PIIRedaction.Allowlist))
	for _, x := range parent.PIIRedaction.Allowlist {
		parentAllowSet[x] = true
	}
	mergedAllowlist := []string{}
	for _, x := range child.PIIRedaction.Allowlist {
		if parentAllowSet[x] {
			mergedAllowlist = append(mergedAllowlist, x)
		}
	}

	vaultAllow := map[string][]string{}
	for toolName, pKeys := range parent.PIIRedaction.VaultAllowTools {
		cKeys, ok := child.PIIRedaction.VaultAllowTools[toolName]
		if !ok {
			continue
		}
		cSet := make(map[string]bool, len(cKeys))
		for _, k := range cKeys {
			cSet[k] = true
		}
		var inter []string
		for _, k := range pKeys {
			if cSet[k] {
				inter = append(inter, k)
			}
		}
		if len(inter) > 0 {
			vaultAllow[toolName] = inter
		}
	}

	var mergedCategories []string
	if parent.PIIRedaction.Categories != nil || child.PIIRedaction.Categories != nil {
		mergedCategories = unionPreserve(ExpandCategories(parent.PIIRedaction), ExpandCategories(child.PIIRedaction))
	}

	mode := "dry-run"
	if parent.Mode == "enforce" || child.Mode == "enforce" {
		mode = "enforce"
	}
	preset := parent.Preset
	if child.Preset == "custom" {
		preset = "custom"
	}
	revisions := "allow"
	if parent.PremiseGuard.Revisions == "deny" || child.PremiseGuard.Revisions == "deny" {
		revisions = "deny"
	}
	minConf := parent.PremiseGuard.MinConfidence
	if child.PremiseGuard.MinConfidence < minConf {
		minConf = child.PremiseGuard.MinConfidence
	}

	return &Policy{
		GuardsSpec:       "1.0",
		Issuer:           parent.Issuer,
		Standard:         parent.Standard,
		License:          parent.License,
		Mode:             mode,
		Preset:           preset,
		AllowSubdirRelax: false,
		Boundaries: Boundaries{
			Input:        stricter(parent.Boundaries.Input, child.Boundaries.Input, textBoundaryRank),
			ToolCall:     stricterToolCall(parent.Boundaries.ToolCall, child.Boundaries.ToolCall),
			ToolOutput:   stricter(parent.Boundaries.ToolOutput, child.Boundaries.ToolOutput, textBoundaryRank),
			StreamOutput: stricter(parent.Boundaries.StreamOutput, child.Boundaries.StreamOutput, textBoundaryRank),
			MemoryWrite:  stricter(parent.Boundaries.MemoryWrite, child.Boundaries.MemoryWrite, memoryWriteBoundaryRank),
		},
		PIIRedaction: PIIRedaction{
			Enabled:          parent.PIIRedaction.Enabled || child.PIIRedaction.Enabled,
			Presets:          unionPreserve(parent.PIIRedaction.Presets, child.PIIRedaction.Presets),
			Categories:       mergedCategories,
			Style:            parent.PIIRedaction.Style,
			CodeDiffImmunity: parent.PIIRedaction.CodeDiffImmunity && child.PIIRedaction.CodeDiffImmunity,
			HoldbackChars:    max(parent.PIIRedaction.HoldbackChars, child.PIIRedaction.HoldbackChars),
			MaxTokenChars:    max(parent.PIIRedaction.MaxTokenChars, child.PIIRedaction.MaxTokenChars),
			MaxBlockChars:    max(parent.PIIRedaction.MaxBlockChars, child.PIIRedaction.MaxBlockChars),
			VaultEnabled:     parent.PIIRedaction.VaultEnabled && child.PIIRedaction.VaultEnabled,
			VaultAllowTools:  vaultAllow,
			DenyPaths:        unionPreserve(parent.PIIRedaction.DenyPaths, child.PIIRedaction.DenyPaths),
			Allowlist:        mergedAllowlist,
			Denylist:         unionPreserve(parent.PIIRedaction.Denylist, child.PIIRedaction.Denylist),
		},
		PremiseGuard: PremiseGuard{
			Enabled:       parent.PremiseGuard.Enabled || child.PremiseGuard.Enabled,
			CueGate:       parent.PremiseGuard.CueGate && child.PremiseGuard.CueGate,
			MinConfidence: minConf,
			Revisions:     revisions,
			FailOpen:      parent.PremiseGuard.FailOpen && child.PremiseGuard.FailOpen,
		},
		Actions: mergeActionMaps(parent.Actions, child.Actions),
	}
}

func mergeActionMaps(parentActions, childActions map[string]ActionRule) map[string]ActionRule {
	out := make(map[string]ActionRule, len(parentActions)+len(childActions))
	for k, pRule := range parentActions {
		if forbiddenKeys[k] {
			continue
		}
		cRule, hasC := childActions[k]
		if !hasC {
			out[k] = ActionRule{
				Decision: pRule.Decision,
				Tools:    cloneStringSliceNonNil(pRule.Tools),
				Commands: cloneStringSliceNonNil(pRule.Commands),
				Review:   cloneStringSliceNonNil(pRule.Review),
			}
			continue
		}
		dec := pRule.Decision
		if actionDecisionRank[cRule.Decision] > actionDecisionRank[pRule.Decision] {
			dec = cRule.Decision
		}
		out[k] = ActionRule{
			Decision: dec,
			Tools:    unionPreserve(pRule.Tools, cRule.Tools),
			Commands: unionPreserve(pRule.Commands, cRule.Commands),
			Review:   unionPreserve(pRule.Review, cRule.Review),
		}
	}
	for k, cRule := range childActions {
		if forbiddenKeys[k] {
			continue
		}
		if _, hasP := parentActions[k]; !hasP {
			out[k] = ActionRule{
				Decision: cRule.Decision,
				Tools:    cloneStringSliceNonNil(cRule.Tools),
				Commands: cloneStringSliceNonNil(cRule.Commands),
				Review:   cloneStringSliceNonNil(cRule.Review),
			}
		}
	}
	return out
}

// normalizeDenyPattern reads a pattern as .gitignore does: a name alone counts in every folder, a slash in front or inside ties it
// to the top, and one at the end means the folder with everything in it. A single name at the top keeps its slash in front, so
// that reading the result again changes nothing.
func normalizeDenyPattern(p string) string {
	norm := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(norm, "./") {
		for strings.HasPrefix(norm, "./") {
			norm = norm[2:]
		}
		norm = "/" + norm
	}
	folder := len(norm) > 1 && strings.HasSuffix(norm, "/")
	if norm != "" && !strings.Contains(strings.TrimSuffix(norm, "/"), "/") && norm != "/" {
		norm = "**/" + norm
	}
	if folder {
		norm += "**"
	}
	norm = strings.TrimLeft(norm, "/")
	if strings.Contains(norm, "/") {
		return norm
	}
	return "/" + norm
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

func globToRegex(pattern string) (*regexp.Regexp, error) {
	norm := strings.TrimPrefix(normalizeDenyPattern(pattern), "/")
	var b strings.Builder
	b.WriteString("(?is)^")
	i := 0
	n := len(norm)
	for i < n {
		if i+3 <= n && norm[i:i+3] == "**/" {
			b.WriteString("(?:.*/)?")
			i += 3
		} else if i+2 <= n && norm[i:i+2] == "**" {
			b.WriteString(".*")
			i += 2
		} else if norm[i] == '*' {
			b.WriteString("[^/]*")
			i++
		} else if norm[i] == '?' {
			b.WriteString("[^/]")
			i++
		} else {
			b.WriteString(regexp.QuoteMeta(norm[i : i+1]))
			i++
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// MatchDenyPath reports whether a repository-relative or absolute path matches any deny_paths glob (case-insensitive).
func MatchDenyPath(filePath string, patterns []string) bool {
	norm := normalizePosixPath(filePath)
	for _, pat := range patterns {
		re, err := globToRegex(pat)
		if err != nil {
			continue
		}
		if re.MatchString(norm) {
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
		escaped := strings.ReplaceAll(p, "\\", "\\\\")
		escaped = strings.ReplaceAll(escaped, "\"", "\\\"")
		denyLines = append(denyLines, fmt.Sprintf("    - \"%s\"", escaped))
	}
	if body == "" {
		body = "# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches."
	}

	converted := "---\n" +
		"guards_spec: \"1.0\"\n" +
		"mode: " + mode + "\n" +
		"boundaries:\n" +
		"  input: redact\n" +
		"  tool_call: block_secrets\n" +
		"  tool_output: redact\n" +
		"  stream_output: redact\n" +
		"  memory_write: verify_and_redact\n" +
		"pii_redaction:\n" +
		"  presets: [secrets, pii, financial, clinical]\n" +
		"  deny_paths:\n" +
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
		parentDir := filepath.Dir(curDir)
		for parentDir != curDir && isWithinOrEqualDir(absRoot, parentDir) {
			if ancestor, ok := parsedByDir[parentDir]; ok {
				effective = MergePolicies(ancestor, parsed)
				break
			}
			nextParent := filepath.Dir(parentDir)
			if nextParent == parentDir {
				break
			}
			parentDir = nextParent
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

// LoadEffectivePolicy loads and monotonically merges ancestor GUARDS.md files down to targetDir.
func LoadEffectivePolicy(targetDir string) (*Policy, error) {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		absTarget = targetDir
	}
	if realTarget, evalErr := filepath.EvalSymlinks(absTarget); evalErr == nil {
		absTarget = realTarget
	}

	tempRoot := filepath.Clean(os.TempDir())
	if realTemp, evalErr := filepath.EvalSymlinks(tempRoot); evalErr == nil {
		tempRoot = realTemp
	}
	homeRoot := ""
	if h, hErr := os.UserHomeDir(); hErr == nil && h != "" {
		homeRoot = filepath.Clean(h)
		if realHome, evalErr := filepath.EvalSymlinks(homeRoot); evalErr == nil {
			homeRoot = realHome
		}
	}

	var chain []string
	cur := absTarget
	for {
		chain = append(chain, cur)
		if _, statErr := os.Stat(filepath.Join(cur, ".git")); statErr == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		if (tempRoot != "" && parent == tempRoot) || (homeRoot != "" && parent == homeRoot) {
			break
		}
		cur = parent
	}

	var eff *Policy
	for i := len(chain) - 1; i >= 0; i-- {
		cand := filepath.Join(chain[i], "GUARDS.md")
		rawBytes, readErr := os.ReadFile(cand)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return nil, readErr
		}
		parsed, parseErr := ParsePolicy(string(rawBytes))
		if parseErr != nil {
			return nil, parseErr
		}
		if eff == nil {
			eff = parsed
		} else {
			eff = MergePolicies(eff, parsed)
		}
	}
	if eff == nil {
		return DefaultPolicy(), nil
	}
	return eff, nil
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
