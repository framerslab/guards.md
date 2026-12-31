package guards

import (
	"errors"
	"fmt"
	"io"

	"guards.md/internal/core"
)

// Version is the released semantic version of the guards.md Go module and CLI.
const Version = "1.3.6"

// CanonicalGuardsMD is the starter GUARDS.md 1.0 policy document.
const CanonicalGuardsMD = core.CanonicalGuardsMD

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

// Boundaries configures enforcement actions across the five runtime boundaries.
type Boundaries struct {
	// Input controls inbound prompt handling ("off", "flag", "redact", "block").
	Input string `json:"input"`
	// ToolCall controls outbound tool argument checks ("off", "flag", "block_secrets", "redact", "block").
	ToolCall string `json:"toolCall"`
	// ToolOutput controls tool output handling ("off", "flag", "redact", "block").
	ToolOutput string `json:"toolOutput"`
	// StreamOutput controls token stream handling ("off", "flag", "redact", "block").
	StreamOutput string `json:"streamOutput"`
	// MemoryWrite controls persistent memory writes ("off", "flag", "redact", "verify_and_redact", "block").
	MemoryWrite string `json:"memoryWrite"`
}

// PIIRedaction configures deterministic secret and PII detection, streaming bounds, and deny_paths.
type PIIRedaction struct {
	// Enabled toggles deterministic PII and secret redaction.
	Enabled bool `json:"enabled"`
	// Presets lists active detector presets ("pii", "financial", "clinical", "secrets").
	Presets []string `json:"presets"`
	// Categories optionally overrides presets with an explicit list of detector category names.
	Categories []string `json:"categories,omitempty"`
	// Style selects replacement tag formatting ("placeholder", "indexed-placeholder", "mask", "hash", "category-tag").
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

// PremiseGuard configures premise verification settings before persistent memory writes.
type PremiseGuard struct {
	// Enabled toggles premise verification on memory_write.
	Enabled bool `json:"enabled"`
	// CueGate restricts verification to messages matching premise-assertion cues.
	CueGate bool `json:"cueGate"`
	// MinConfidence sets the minimum verifier confidence threshold in [0, 1].
	MinConfidence float64 `json:"minConfidence"`
	// Revisions controls whether contradictory user revisions are allowed ("allow" or "deny").
	Revisions string `json:"revisions"`
	// FailOpen controls whether verifier errors allow or block the write.
	FailOpen bool `json:"failOpen"`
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

// Error formats the parse error with GUARDS.md line context when available.
func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("GUARDS.md line %d: %s", e.Line, e.Message)
	}
	return fmt.Sprintf("GUARDS.md: %s", e.Message)
}

// StreamOptions configures bounded-lookahead streaming redaction.
type StreamOptions struct {
	// HoldbackChars sets the trailing sliding-window holdback in Unicode runes (default 256).
	HoldbackChars int
	// LeftContextChars sets the retained left context window in Unicode runes (default 96).
	LeftContextChars int
	// MaxTokenChars bounds pending unbounded tokens in Unicode runes before fail-closed drain (default 2048).
	MaxTokenChars int
	// MaxBlockChars bounds open PEM blocks in Unicode runes before fail-closed drain (default 4096).
	MaxBlockChars int
	// Disable turns off redaction, including custom denials.
	Disable bool
	// Categories selects built-in detectors. A nil slice selects all, an empty slice selects none.
	Categories []string
	// OnlySecrets restricts detection to Tier-0 secret categories when true.
	OnlySecrets bool
	// Allowlist lists exact literal strings exempted from redaction.
	Allowlist []string
	// Denylist lists custom literal strings or prefixes (ending in '-' or '_') to redact.
	Denylist []string
	// Style selects replacement formatting ("placeholder", "indexed-placeholder", "mask", "hash", "category-tag").
	Style string
	// DisableCodeDiffImmunity disables git SHA, UUID, diff header, semver, and loopback IP immunity when true.
	DisableCodeDiffImmunity bool
	// StripANSI strips ANSI SGR color escape sequences across chunk boundaries when true.
	StripANSI bool
}

// StreamRedactor performs bounded sliding-window streaming PII and secret redaction counted in Unicode runes.
type StreamRedactor struct {
	inner *core.StreamRedactor
}

// DefaultPolicy returns a fresh default strict GUARDS.md 1.0 policy.
func DefaultPolicy() *Policy {
	return fromCorePolicy(core.DefaultPolicy())
}

// ParsePolicy parses and validates GUARDS.md YAML frontmatter strictly according to GUARDS.md 1.0.
func ParsePolicy(markdown string) (*Policy, error) {
	cp, err := core.ParsePolicy(markdown)
	if err != nil {
		return nil, wrapCoreError(err)
	}
	return fromCorePolicy(cp), nil
}

// MergePolicies merges parent and child subdirectory policies with strict monotonic tightening.
func MergePolicies(parent, child *Policy) *Policy {
	merged := core.MergePolicies(toCorePolicy(parent), toCorePolicy(child))
	return fromCorePolicy(merged)
}

// MatchDenyPath reports whether path matches any case-insensitive deny_paths glob pattern.
func MatchDenyPath(path string, patterns []string) bool {
	return core.MatchDenyPath(path, patterns)
}

// Redact synchronously redacts all 36 built-in Tier-0 secret and structured PII detectors in text.
func Redact(text string) string {
	return core.RedactOnePass(text, core.ScanOptions{})
}

// RedactWithOptions synchronously redacts text using explicit category, style, allowlist, or denylist options.
func RedactWithOptions(text string, opts StreamOptions) string {
	return core.RedactOnePass(text, toCoreStreamOptions(opts).ToScanOptions())
}

// StreamOptionsFromPolicy derives StreamOptions from a parsed Policy.
func StreamOptionsFromPolicy(p *Policy) StreamOptions {
	co := core.StreamOptionsFromPolicy(toCorePolicy(p))
	return StreamOptions{
		HoldbackChars:           co.HoldbackChars,
		LeftContextChars:        co.LeftContextChars,
		MaxTokenChars:           co.MaxTokenChars,
		MaxBlockChars:           co.MaxBlockChars,
		Disable:                 co.Disable,
		Categories:              co.Categories,
		OnlySecrets:             co.OnlySecrets,
		Allowlist:               co.Allowlist,
		Denylist:                co.Denylist,
		Style:                   co.Style,
		DisableCodeDiffImmunity: co.DisableCodeDiffImmunity,
		StripANSI:               co.StripANSI,
	}
}

// NewStreamRedactor creates a bounded-lookahead StreamRedactor using Unicode rune counts.
func NewStreamRedactor(opts StreamOptions) *StreamRedactor {
	return &StreamRedactor{
		inner: core.NewStreamRedactor(toCoreStreamOptions(opts)),
	}
}

// Push feeds a chunk into the sliding-window redactor and returns any safe redacted output ready for emission.
func (s *StreamRedactor) Push(chunk string) string {
	if s.inner == nil {
		s.inner = core.NewStreamRedactor(core.StreamOptions{})
	}
	return s.inner.Push(chunk)
}

// Flush finalizes any buffered trailing runes at end-of-stream and resets pending buffer state.
func (s *StreamRedactor) Flush() string {
	if s.inner == nil {
		return ""
	}
	return s.inner.Flush()
}

// NewReader wraps r in a streaming redacting io.Reader that buffers incomplete trailing UTF-8 bytes across Read calls.
func NewReader(r io.Reader, opts StreamOptions) io.Reader {
	return core.NewReader(r, toCoreStreamOptions(opts))
}

// ConvertGuardrails converts a legacy GUARDRAILS.md document into a valid GUARDS.md 1.0 document.
func ConvertGuardrails(markdown string) (string, error) {
	out, err := core.ConvertGuardrails(markdown)
	if err != nil {
		return "", wrapCoreError(err)
	}
	return out, nil
}

func wrapCoreError(err error) error {
	var pe *core.ParseError
	if errors.As(err, &pe) {
		return &ParseError{
			Message: pe.Message,
			Line:    pe.Line,
		}
	}
	return err
}

func toCoreStreamOptions(o StreamOptions) core.StreamOptions {
	return core.StreamOptions{
		HoldbackChars:           o.HoldbackChars,
		LeftContextChars:        o.LeftContextChars,
		MaxTokenChars:           o.MaxTokenChars,
		MaxBlockChars:           o.MaxBlockChars,
		Disable:                 o.Disable,
		Categories:              o.Categories,
		OnlySecrets:             o.OnlySecrets,
		Allowlist:               o.Allowlist,
		Denylist:                o.Denylist,
		Style:                   o.Style,
		DisableCodeDiffImmunity: o.DisableCodeDiffImmunity,
		StripANSI:               o.StripANSI,
	}
}

func toCorePolicy(p *Policy) *core.Policy {
	if p == nil {
		return nil
	}
	vat := make(map[string][]string, len(p.PIIRedaction.VaultAllowTools))
	for k, v := range p.PIIRedaction.VaultAllowTools {
		cp := make([]string, len(v))
		copy(cp, v)
		vat[k] = cp
	}
	var cats []string
	if p.PIIRedaction.Categories != nil {
		cats = make([]string, len(p.PIIRedaction.Categories))
		copy(cats, p.PIIRedaction.Categories)
	}
	return &core.Policy{
		GuardsSpec:       p.GuardsSpec,
		Issuer:           p.Issuer,
		Standard:         p.Standard,
		License:          p.License,
		Mode:             p.Mode,
		Preset:           p.Preset,
		AllowSubdirRelax: p.AllowSubdirRelax,
		Boundaries: core.Boundaries{
			Input:        p.Boundaries.Input,
			ToolCall:     p.Boundaries.ToolCall,
			ToolOutput:   p.Boundaries.ToolOutput,
			StreamOutput: p.Boundaries.StreamOutput,
			MemoryWrite:  p.Boundaries.MemoryWrite,
		},
		PIIRedaction: core.PIIRedaction{
			Enabled:          p.PIIRedaction.Enabled,
			Presets:          append([]string{}, p.PIIRedaction.Presets...),
			Categories:       cats,
			Style:            p.PIIRedaction.Style,
			CodeDiffImmunity: p.PIIRedaction.CodeDiffImmunity,
			HoldbackChars:    p.PIIRedaction.HoldbackChars,
			MaxTokenChars:    p.PIIRedaction.MaxTokenChars,
			MaxBlockChars:    p.PIIRedaction.MaxBlockChars,
			VaultEnabled:     p.PIIRedaction.VaultEnabled,
			VaultAllowTools:  vat,
			DenyPaths:        append([]string{}, p.PIIRedaction.DenyPaths...),
			Allowlist:        append([]string{}, p.PIIRedaction.Allowlist...),
			Denylist:         append([]string{}, p.PIIRedaction.Denylist...),
		},
		PremiseGuard: core.PremiseGuard{
			Enabled:       p.PremiseGuard.Enabled,
			CueGate:       p.PremiseGuard.CueGate,
			MinConfidence: p.PremiseGuard.MinConfidence,
			Revisions:     p.PremiseGuard.Revisions,
			FailOpen:      p.PremiseGuard.FailOpen,
		},
		Actions: toCoreActions(p.Actions),
	}
}

func toCoreActions(in map[string]ActionRule) map[string]core.ActionRule {
	out := make(map[string]core.ActionRule, len(in))
	for k, v := range in {
		out[k] = core.ActionRule{
			Decision: v.Decision,
			Tools:    append([]string{}, v.Tools...),
			Commands: append([]string{}, v.Commands...),
			Review:   append([]string{}, v.Review...),
		}
	}
	return out
}

func fromCoreActions(in map[string]core.ActionRule) map[string]ActionRule {
	out := make(map[string]ActionRule, len(in))
	for k, v := range in {
		out[k] = ActionRule{
			Decision: v.Decision,
			Tools:    append([]string{}, v.Tools...),
			Commands: append([]string{}, v.Commands...),
			Review:   append([]string{}, v.Review...),
		}
	}
	return out
}

func fromCorePolicy(p *core.Policy) *Policy {
	if p == nil {
		return nil
	}
	cp := core.ClonePolicy(p)
	return &Policy{
		GuardsSpec:       cp.GuardsSpec,
		Issuer:           cp.Issuer,
		Standard:         cp.Standard,
		License:          cp.License,
		Mode:             cp.Mode,
		Preset:           cp.Preset,
		AllowSubdirRelax: cp.AllowSubdirRelax,
		Boundaries:       Boundaries(cp.Boundaries),
		PIIRedaction: PIIRedaction{
			Enabled:          cp.PIIRedaction.Enabled,
			Presets:          cp.PIIRedaction.Presets,
			Categories:       cp.PIIRedaction.Categories,
			Style:            cp.PIIRedaction.Style,
			CodeDiffImmunity: cp.PIIRedaction.CodeDiffImmunity,
			HoldbackChars:    cp.PIIRedaction.HoldbackChars,
			MaxTokenChars:    cp.PIIRedaction.MaxTokenChars,
			MaxBlockChars:    cp.PIIRedaction.MaxBlockChars,
			VaultEnabled:     cp.PIIRedaction.VaultEnabled,
			VaultAllowTools:  cp.PIIRedaction.VaultAllowTools,
			DenyPaths:        cp.PIIRedaction.DenyPaths,
			Allowlist:        cp.PIIRedaction.Allowlist,
			Denylist:         cp.PIIRedaction.Denylist,
		},
		PremiseGuard: PremiseGuard(cp.PremiseGuard),
		Actions:      fromCoreActions(cp.Actions),
	}
}
