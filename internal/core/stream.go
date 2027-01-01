package core

import (
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	pendingJWTRe    = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(eyJ([A-Za-z0-9_-]*)(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]*)(\.[A-Za-z0-9_-]{0,15})?)?)?)$`)
	afterBearerRe   = regexp.MustCompile(`\b(?:Bearer|Basic)[ \t]{1,8}$`)
	afterSecretRe   = regexp.MustCompile(`(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)["']?[ \t]{0,16}[:=][ \t]{0,16}["']?$`)
	pendingURIRe    = regexp.MustCompile("(?i)(?:^|[ \\t\\r\\n\\v\\f\"'`(=,])((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?)://[^ \\t\\r\\n\\v\\f'\"]*)$")
	pendingPwdP1Re  = regexp.MustCompile("[\"']?([A-Za-z0-9_.-]{0,32}(?i:password|passwd|passphrase|pwd))[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$")
	pendingPwdP2aRe = regexp.MustCompile(passwordFlag + "(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$")
	pendingPwdP2bRe = regexp.MustCompile("(-p)(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$")
	partialANSIRe   = regexp.MustCompile(`\x1b(?:\[[0-9;]*)?$`)
)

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

// StreamOptionsFromPolicy derives StreamOptions from a parsed GUARDS.md Policy.
func StreamOptionsFromPolicy(p *Policy) StreamOptions {
	if p == nil {
		p = DefaultPolicy()
	}
	pr := p.PIIRedaction
	cats := ExpandCategories(pr)
	return StreamOptions{
		HoldbackChars:           pr.HoldbackChars,
		LeftContextChars:        96,
		MaxTokenChars:           pr.MaxTokenChars,
		MaxBlockChars:           pr.MaxBlockChars,
		Disable:                 !pr.Enabled,
		Categories:              cats,
		OnlySecrets:             false,
		Allowlist:               cloneStringSliceNonNil(pr.Allowlist),
		Denylist:                cloneStringSliceNonNil(pr.Denylist),
		Style:                   pr.Style,
		DisableCodeDiffImmunity: !pr.CodeDiffImmunity,
		StripANSI:               false,
	}
}

// ToScanOptions converts StreamOptions into ScanOptions for one-pass or window scanning.
func (o StreamOptions) ToScanOptions() ScanOptions {
	var catMap map[string]bool
	if o.Categories != nil {
		catMap = make(map[string]bool, len(o.Categories)+2)
		for _, c := range o.Categories {
			catMap[c] = true
		}
		if catMap["ENV_SECRET_ASSIGNMENT"] {
			catMap["PASSWORD"] = true
		}
		if len(o.Denylist) > 0 {
			catMap["CUSTOM_DENYLIST"] = true
		}
	}
	var allowMap map[string]bool
	if len(o.Allowlist) > 0 {
		allowMap = make(map[string]bool, len(o.Allowlist))
		for _, a := range o.Allowlist {
			allowMap[a] = true
		}
	}
	style := o.Style
	if style == "" {
		style = "placeholder"
	}
	return ScanOptions{
		Disable:                 o.Disable,
		Categories:              catMap,
		OnlySecrets:             o.OnlySecrets,
		DisableCodeDiffImmunity: o.DisableCodeDiffImmunity,
		Allowlist:               allowMap,
		Denylist:                o.Denylist,
		Style:                   style,
		StripANSI:               o.StripANSI,
	}
}

type runeMatch struct {
	match     Match
	startRune int
	endRune   int
	rawValue  string
}

// StreamRedactor performs bounded sliding-window streaming PII and secret redaction counted in Unicode runes.
type StreamRedactor struct {
	scanOpts    ScanOptions
	effHoldback int
	effLeft     int
	effMaxToken int
	effMaxBlock int
	stripANSI   bool
	pemActive   bool
	jwtActive   bool
	tokenRoom   int
	bearerRoom  bool
	uriActive   bool
	pwdActive   bool
	leftContext []rune
	buf         []rune
	ansiCarry   string
	drainMode   string
	drainTail   []rune
	styleCounts map[string]int
}

// NewStreamRedactor creates a bounded-lookahead StreamRedactor using Unicode rune counts.
func NewStreamRedactor(opts StreamOptions) *StreamRedactor {
	scanOpts := opts.ToScanOptions()
	holdback := opts.HoldbackChars
	if holdback <= 0 {
		holdback = 256
	}
	maxTok := opts.MaxTokenChars
	if maxTok <= 0 {
		maxTok = 2048
	}
	for _, term := range opts.Denylist {
		n := utf8.RuneCountInString(term)
		if n > holdback && n <= maxTok {
			holdback = n
		}
	}
	// An allowed value can still grow into a denied identifier.
	for _, term := range opts.Allowlist {
		holdback = max(holdback, min(maxTok, utf8.RuneCountInString(term)))
	}
	effHoldback := max(32, holdback)
	leftCtx := opts.LeftContextChars
	if leftCtx <= 0 {
		leftCtx = 96
	}
	effLeft := max(48, leftCtx)
	effMaxToken := max(effHoldback, maxTok)
	maxBlk := opts.MaxBlockChars
	if maxBlk <= 0 {
		maxBlk = 4096
	}
	effMaxBlock := max(effMaxToken, maxBlk)

	pemActive := scanOpts.Categories == nil || scanOpts.Categories["PEM_PRIVATE_KEY"]
	if pemActive {
		// Keep even a split header with a 24-character key type.
		effHoldback = max(effHoldback, 51)
	}
	jwtActive := scanOpts.Categories == nil || scanOpts.Categories["JWT_BEARER"]
	uriActive := scanOpts.Categories == nil || scanOpts.Categories["DATABASE_URI"]
	pwdActive := scanOpts.Categories == nil || scanOpts.Categories["PASSWORD"] || scanOpts.Categories["ENV_SECRET_ASSIGNMENT"]

	var counts map[string]int
	if scanOpts.Style == "indexed-placeholder" {
		counts = make(map[string]int)
	}

	return &StreamRedactor{
		scanOpts:    scanOpts,
		effHoldback: effHoldback,
		effLeft:     effLeft,
		effMaxToken: effMaxToken,
		effMaxBlock: effMaxBlock,
		stripANSI:   opts.StripANSI,
		pemActive:   pemActive,
		jwtActive:   jwtActive,
		uriActive:   uriActive,
		pwdActive:   pwdActive,
		styleCounts: counts,
	}
}

func appendTrimTailRunes(dst, extra []rune, maxLen int) []rune {
	combined := make([]rune, 0, len(dst)+len(extra))
	combined = append(combined, dst...)
	combined = append(combined, extra...)
	if len(combined) > maxLen {
		combined = append([]rune(nil), combined[len(combined)-maxLen:]...)
	}
	return combined
}

func isURIDrainStopRune(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '\v', '\f', '"', '\'', '`', '<', '>':
		return true
	default:
		return false
	}
}

func isTokenDrainStopRune(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '\v', '\f', '"', '\'', '`', '<', '>', '(', ')', '[', ']', '{', '}', ',', ';':
		return true
	default:
		return false
	}
}

func isEnvDrainStopRune(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '\v', '\f', '\'', '"', '`', ',', ';', '&', '|', '<', '>':
		return true
	default:
		return false
	}
}

func headRunesStr(s string, maxRunes int) string {
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

type pendingQuotedPwd struct {
	matchStartByte int
	valStartByte   int
	quote          rune
	maxPwdLen      int
	isPwd          bool
	isScreaming    bool
}

func findPendingQuotedPassword(winStr string) (pendingQuotedPwd, bool) {
	for pos := 0; pos < len(winStr); {
		loc := pendingPwdP1Re.FindStringSubmatchIndex(winStr[pos:])
		if loc == nil || len(loc) < 8 {
			break
		}
		mStart := pos + loc[0]
		kStart, kEnd := pos+loc[2], pos+loc[3]
		if kStart >= pos && kEnd >= kStart && passwordKeyLeftCheck(winStr, kStart) {
			rawKey := winStr[kStart:kEnd]
			ok, isPwd := IsValidPasswordKey(rawKey)
			if ok {
				valStart := -1
				quote := '"'
				if loc[4] >= 0 {
					valStart = pos + loc[4]
				} else if loc[6] >= 0 {
					valStart = pos + loc[6]
					quote = '\''
				}
				if valStart >= kEnd {
					between := winStr[kEnd:valStart]
					badOp := false
					for _, op := range []string{"==", "!=", "<=", ">=", "=>", "::"} {
						if strings.Contains(between, op) {
							badOp = true
							break
						}
					}
					if !badOp {
						return pendingQuotedPwd{
							matchStartByte: mStart,
							valStartByte:   valStart,
							quote:          quote,
							maxPwdLen:      256,
							isPwd:          isPwd,
							isScreaming:    screamingEnvKeyRe.MatchString(rawKey),
						}, true
					}
				}
			}
		}
		pos = advanceOneRune(winStr, mStart)
	}
	if loc := pendingPwdP2aRe.FindStringSubmatchIndex(winStr); loc != nil && len(loc) >= 8 {
		flagStart := loc[2]
		if flagStart >= 0 && cliLongFlagLeftCheck(winStr, flagStart) {
			valStart := loc[4]
			quote := '"'
			if valStart < 0 {
				valStart = loc[6]
				quote = '\''
			}
			if valStart >= 0 {
				return pendingQuotedPwd{
					matchStartByte: loc[0],
					valStartByte:   valStart,
					quote:          quote,
					maxPwdLen:      256,
				}, true
			}
		}
	}
	if loc := pendingPwdP2bRe.FindStringSubmatchIndex(winStr); loc != nil && len(loc) >= 8 {
		flagStart := loc[2]
		if flagStart >= 0 && mysqlShortFlagLeftCheck(winStr, flagStart) {
			left := sliceRunesLeft(winStr, flagStart, 64)
			if mysqlContextCueRe.MatchString(left) {
				valStart := loc[4]
				quote := '"'
				if valStart < 0 {
					valStart = loc[6]
					quote = '\''
				}
				if valStart >= 0 {
					return pendingQuotedPwd{
						matchStartByte: loc[0],
						valStartByte:   valStart,
						quote:          quote,
						maxPwdLen:      128,
					}, true
				}
			}
		}
	}
	return pendingQuotedPwd{}, false
}

func isStreamSpaceRune(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '\v', '\f':
		return true
	default:
		return false
	}
}

func isCustomIdentRune(r rune) bool {
	return isASCIIWord(r) || r == '-'
}

func drainModeForCategory(cat string) string {
	switch cat {
	case "CUSTOM_DENYLIST":
		return "custom_ident"
	case "DATABASE_URI":
		return "uri"
	case "ENV_SECRET_ASSIGNMENT", "PASSWORD":
		return "env_val"
	default:
		return "token"
	}
}

func (s *StreamRedactor) applyDrain(incoming []rune) ([]rune, bool) {
	switch s.drainMode {
	case "pem":
		combinedRunes := make([]rune, 0, len(s.drainTail)+len(incoming))
		combinedRunes = append(combinedRunes, s.drainTail...)
		combinedRunes = append(combinedRunes, incoming...)
		combinedStr := string(combinedRunes)
		loc := pemEndRe.FindStringIndex(combinedStr)
		if loc != nil {
			footer := []rune(combinedStr[loc[0]:loc[1]])
			s.leftContext = appendTrimTailRunes(s.leftContext, footer, s.effLeft)
			rest := []rune(combinedStr[loc[1]:])
			s.drainMode = ""
			s.drainTail = nil
			return rest, len(rest) == 0
		}
		if len(combinedRunes) > 64 {
			s.drainTail = append([]rune(nil), combinedRunes[len(combinedRunes)-64:]...)
		} else {
			s.drainTail = combinedRunes
		}
		return nil, true
	case "uri":
		for i, r := range incoming {
			if isURIDrainStopRune(r) {
				s.drainMode = ""
				s.drainTail = nil
				return incoming[i:], false
			}
		}
		return nil, true
	case "env_val":
		for i, r := range incoming {
			if isEnvDrainStopRune(r) {
				s.drainMode = ""
				s.drainTail = nil
				return incoming[i:], false
			}
		}
		return nil, true
	case "env_val_double":
		for i, r := range incoming {
			if r == '"' || r == '\r' || r == '\n' {
				s.drainMode = ""
				s.drainTail = nil
				return incoming[i:], false
			}
		}
		return nil, true
	case "env_val_single":
		for i, r := range incoming {
			if r == '\'' || r == '\r' || r == '\n' {
				s.drainMode = ""
				s.drainTail = nil
				return incoming[i:], false
			}
		}
		return nil, true
	case "custom_ident", "bearer", "padded", "assignment":
		for i, r := range incoming {
			keep := isCustomIdentRune(r)
			if s.drainMode == "bearer" && r == '=' {
				s.drainMode = "padded"
			}
			if s.drainMode == "bearer" || s.drainMode == "padded" {
				keep = keep || strings.ContainsRune("~+/=", r) || (r == '.' && s.drainMode == "bearer")
			} else if s.drainMode == "assignment" {
				keep = !strings.ContainsRune(" \t\r\n\v\f'\"`,;", r)
			}
			if !keep {
				s.drainMode = ""
				s.drainTail = nil
				return incoming[i:], false
			}
		}
		return nil, true
	case "token":
		for i, r := range incoming {
			if isTokenDrainStopRune(r) {
				s.drainMode = ""
				s.drainTail = nil
				return incoming[i:], false
			}
		}
		return nil, true
	default:
		return incoming, false
	}
}

func (s *StreamRedactor) scanWindow() (string, []rune, []runeMatch, [][2]int) {
	winRunes := make([]rune, 0, len(s.leftContext)+len(s.buf))
	winRunes = append(winRunes, s.leftContext...)
	winRunes = append(winRunes, s.buf...)
	winStr := string(winRunes)
	// Normalize winRunes from winStr so any surrogate code points match UTF-8 rune indices 1:1.
	normRunes := []rune(winStr)
	byteOffsets := make([]int, 0, len(normRunes)+1)
	for bIdx := range winStr {
		byteOffsets = append(byteOffsets, bIdx)
	}
	byteOffsets = append(byteOffsets, len(winStr))

	toRune := func(byteIdx int) int {
		return sort.SearchInts(byteOffsets, byteIdx)
	}

	rawOpts := s.scanOpts
	rawOpts.StripANSI = false
	matches, immuneBytes := ScanDeterministic(winStr, rawOpts)

	rMatches := make([]runeMatch, 0, len(matches))
	for _, m := range matches {
		sr := toRune(m.Start)
		er := toRune(m.End)
		rMatches = append(rMatches, runeMatch{
			match:     m,
			startRune: sr,
			endRune:   er,
			rawValue:  winStr[m.Start:m.End],
		})
	}

	rImmune := make([][2]int, 0, len(immuneBytes))
	for _, sp := range immuneBytes {
		rImmune = append(rImmune, [2]int{toRune(sp[0]), toRune(sp[1])})
	}

	return winStr, normRunes, rMatches, rImmune
}

func (s *StreamRedactor) renderPrefix(prefixLen int, bufMatches []runeMatch, base int) string {
	if prefixLen <= 0 {
		return ""
	}
	raw := s.buf[:prefixLen]
	cutW := base + prefixLen
	var b strings.Builder
	cur := 0
	for _, rm := range bufMatches {
		if rm.endRune > cutW {
			continue
		}
		rs := rm.startRune - base
		re := rm.endRune - base
		if rs < cur || re > len(raw) {
			continue
		}
		b.WriteString(string(raw[cur:rs]))
		b.WriteString(FormatTag(rm.match, rm.rawValue, s.scanOpts.Style, s.styleCounts))
		cur = re
	}
	b.WriteString(string(raw[cur:]))
	return b.String()
}

// Find the first unclosed block without running token detectors on its body.
func openPEMStart(buf []rune) int {
	text := string(buf)
	for pos := 0; pos < len(text); {
		begin := pemBeginRe.FindStringIndex(text[pos:])
		if begin == nil {
			break
		}
		end := pemEndRe.FindStringIndex(text[pos+begin[1]:])
		if end == nil {
			return utf8.RuneCountInString(text[:pos+begin[0]])
		}
		pos += begin[1] + end[1]
	}
	return -1
}

// Push feeds a text chunk into the sliding-window redactor and returns any safe redacted output ready for emission.
func (s *StreamRedactor) Push(chunk string) string {
	if chunk == "" {
		return ""
	}
	incomingStr := chunk
	if s.stripANSI {
		combined := s.ansiCarry + incomingStr
		s.ansiCarry = ""
		loc := partialANSIRe.FindStringIndex(combined)
		if loc != nil && len(combined)-loc[0] <= 16 {
			s.ansiCarry = combined[loc[0]:]
			incomingStr = StripANSISGR(combined[:loc[0]])
		} else {
			incomingStr = StripANSISGR(combined)
		}
		if incomingStr == "" {
			return ""
		}
	}

	if s.scanOpts.Disable {
		return incomingStr
	}
	incomingRunes := []rune(incomingStr)
	if s.drainMode != "" {
		var consumedAll bool
		incomingRunes, consumedAll = s.applyDrain(incomingRunes)
		if consumedAll || len(incomingRunes) == 0 {
			return ""
		}
	}

	s.buf = append(s.buf, incomingRunes...)
	if len(incomingRunes) < s.tokenRoom {
		for _, r := range incomingRunes {
			if !isCustomIdentRune(r) && !(s.bearerRoom && strings.ContainsRune(".~+/", r)) {
				s.tokenRoom = 0
				break
			}
		}
		if s.tokenRoom > 0 {
			s.tokenRoom -= len(incomingRunes)
			return ""
		}
	}
	s.tokenRoom = 0
	s.bearerRoom = false
	open := -1
	if s.pemActive {
		open = openPEMStart(s.buf)
		if open >= 0 && len(s.buf) <= s.effMaxBlock {
			return ""
		}
	}
	winStr, winRunes, allMatches, immune := s.scanWindow()
	base := len(s.leftContext)

	var bufMatches []runeMatch
	for _, rm := range allMatches {
		if rm.startRune >= base {
			bufMatches = append(bufMatches, rm)
		}
	}

	safeCut := max(0, len(s.buf)-s.effHoldback)

	if open >= 0 {
		safeCut = min(safeCut, open)
	}
	if open >= 0 && len(s.buf)-open > s.effMaxBlock {
		prefixLen := open
		var out strings.Builder
		if prefixLen > 0 {
			out.WriteString(s.renderPrefix(prefixLen, bufMatches, base))
		}
		out.WriteString(FormatTag(Match{Category: "PEM_PRIVATE_KEY", IsSecret: true}, "PEM_PRIVATE_KEY", s.scanOpts.Style, s.styleCounts))
		s.drainMode = "pem"
		if len(winRunes) > 64 {
			s.drainTail = append([]rune(nil), winRunes[len(winRunes)-64:]...)
		} else {
			s.drainTail = append([]rune(nil), winRunes...)
		}
		if prefixLen > 0 {
			s.leftContext = appendTrimTailRunes(s.leftContext, s.buf[:prefixLen], s.effLeft)
		}
		s.buf = s.buf[:0]
		return out.String()
	}

	// Go limits counted repetitions, so check the two parts here as in the full rule.
	tokenStart := len(winRunes)
	if s.jwtActive {
		for tail := winStr; len(tail) > 0; {
			loc := pendingJWTRe.FindStringSubmatchIndex(tail)
			if loc == nil {
				break
			}
			first, second := loc[5]-loc[4], loc[7]-loc[6]
			start := len(winRunes) - (loc[3] - loc[2])
			if start >= base && first <= 8192 && second <= 16384 {
				tokenStart = start
				if safeCut >= start-base && loc[8] < 0 {
					if loc[6] >= 0 {
						s.tokenRoom = 16384 - second
					} else if loc[5] == loc[3] {
						s.tokenRoom = 8192 - first
					}
				}
				safeCut = min(safeCut, start-base)
				break
			}
			// An overlong first part can be followed by a new token.
			tail = tail[loc[5]:]
		}
	}

	for _, rm := range bufMatches {
		if rm.endRune == len(winRunes) && rm.startRune < tokenStart {
			// Only the block limit above may start a PEM drain.
			if rm.match.Category == "PEM_PRIVATE_KEY" {
				continue
			}
			canGrow := rm.match.Category != "CUSTOM_DENYLIST" || rm.match.IsPrefix
			if !canGrow {
				continue
			}
			length := rm.endRune - rm.startRune
			cat := rm.match.Category
			left := winStr[max(0, rm.match.Start-96):rm.match.Start]
			bearer := (cat == "JWT_BEARER" || cat == "API_KEY") && afterBearerRe.MatchString(left)
			if length < s.effMaxToken && safeCut >= rm.startRune-base && (bearer || cat == "JWT_BEARER") {
				s.tokenRoom = s.effMaxToken - length
				s.bearerRoom = bearer
			}
			if length >= s.effMaxToken {
				prefixLen := rm.startRune - base
				var out strings.Builder
				if prefixLen > 0 {
					out.WriteString(s.renderPrefix(prefixLen, bufMatches, base))
				}
				out.WriteString(FormatTag(rm.match, rm.rawValue, s.scanOpts.Style, s.styleCounts))
				s.drainMode = drainModeForCategory(cat)
				switch {
				case bearer && strings.HasSuffix(rm.rawValue, "="):
					s.drainMode = "padded"
				case bearer:
					s.drainMode = "bearer"
				case cat == "ENV_SECRET_ASSIGNMENT" || (cat == "JWT_BEARER" && afterSecretRe.MatchString(left)):
					s.drainMode = "assignment"
				case cat == "JWT_BEARER":
					s.drainMode = "custom_ident"
				}
				if s.drainMode == "env_val" && rm.startRune > 0 {
					if winRunes[rm.startRune-1] == '"' {
						s.drainMode = "env_val_double"
					} else if winRunes[rm.startRune-1] == '\'' {
						s.drainMode = "env_val_single"
					}
				}
				s.drainTail = nil
				matchedSlice := s.buf[prefixLen:]
				if len(matchedSlice) > 32 {
					matchedSlice = matchedSlice[:32]
				}
				if prefixLen > 0 {
					s.leftContext = appendTrimTailRunes(s.leftContext, s.buf[:prefixLen], s.effLeft)
				}
				s.leftContext = appendTrimTailRunes(s.leftContext, matchedSlice, s.effLeft)
				s.buf = s.buf[:0]
				return out.String()
			}
			if rm.startRune-base < safeCut {
				safeCut = rm.startRune - base
			}
		}
	}

	if s.pwdActive {
		if pq, ok := findPendingQuotedPassword(winStr); ok {
			valStartRune := utf8.RuneCountInString(winStr[:pq.valStartByte])
			if valStartRune >= base {
				pqVal := winStr[pq.valStartByte:]
				pqRunes := len(winRunes) - valStartRune
				if s.effMaxToken <= pq.maxPwdLen && pqRunes >= s.effMaxToken {
					sample := headRunesStr(pqVal, pq.maxPwdLen)
					if isValidPasswordVal(sample, true, pq.isPwd, pq.isScreaming) {
						prefixLen := valStartRune - base
						var out strings.Builder
						if prefixLen > 0 {
							out.WriteString(s.renderPrefix(prefixLen, bufMatches, base))
						}
						out.WriteString(FormatTag(Match{Category: "PASSWORD", IsSecret: true}, pqVal, s.scanOpts.Style, s.styleCounts))
						if pq.quote == '"' {
							s.drainMode = "env_val_double"
						} else {
							s.drainMode = "env_val_single"
						}
						s.drainTail = nil
						matchedSlice := s.buf[prefixLen:]
						if len(matchedSlice) > 32 {
							matchedSlice = matchedSlice[:32]
						}
						if prefixLen > 0 {
							s.leftContext = appendTrimTailRunes(s.leftContext, s.buf[:prefixLen], s.effLeft)
						}
						s.leftContext = appendTrimTailRunes(s.leftContext, matchedSlice, s.effLeft)
						s.buf = s.buf[:0]
						return out.String()
					}
				} else if pqRunes <= pq.maxPwdLen {
					matchStartRune := utf8.RuneCountInString(winStr[:pq.matchStartByte])
					holdCut := max(0, matchStartRune-base)
					if holdCut < safeCut {
						safeCut = holdCut
					}
				}
			}
		}
	}

	if s.uriActive {
		if loc := pendingURIRe.FindStringSubmatchIndex(winStr); loc != nil && loc[2] >= 0 {
			uriToken := winStr[loc[2]:loc[3]]
			uriRunes := utf8.RuneCountInString(uriToken)
			startRune := len(winRunes) - uriRunes
			if startRune >= base {
				if uriRunes > s.effMaxToken {
					prefixLen := startRune - base
					var out strings.Builder
					if prefixLen > 0 {
						out.WriteString(s.renderPrefix(prefixLen, bufMatches, base))
					}
					out.WriteString(FormatTag(Match{Category: "DATABASE_URI", IsSecret: true}, uriToken, s.scanOpts.Style, s.styleCounts))
					s.drainMode = "uri"
					s.drainTail = nil
					if prefixLen > 0 {
						s.leftContext = appendTrimTailRunes(s.leftContext, s.buf[:prefixLen], s.effLeft)
					}
					s.buf = s.buf[:0]
					return out.String()
				}
				if startRune-base < safeCut {
					safeCut = startRune - base
				}
			}
		}
	}

	if safeCut > 0 && safeCut < len(s.buf) && !isStreamSpaceRune(s.buf[safeCut-1]) && !isStreamSpaceRune(s.buf[safeCut]) {
		probe := safeCut
		for probe > 0 && !isStreamSpaceRune(s.buf[probe-1]) && safeCut-probe <= 64 {
			probe--
		}
		if safeCut-probe <= 64 && (probe == 0 || isStreamSpaceRune(s.buf[probe-1])) {
			safeCut = probe
		}
	}

	if safeCut > 0 {
		cutW := base + safeCut
		for _, sp := range immune {
			if sp[0] < cutW && cutW < sp[1] && sp[0] >= base && sp[1]-sp[0] <= 128 {
				safeCut = sp[0] - base
				break
			}
		}
		// Moving back to an immune span can put the cut inside a secret.
		for _, rm := range bufMatches {
			if rm.startRune < base+safeCut && base+safeCut < rm.endRune {
				safeCut = rm.startRune - base
				break
			}
		}
	}

	if safeCut <= 0 {
		return ""
	}

	piece := s.renderPrefix(safeCut, bufMatches, base)
	s.leftContext = appendTrimTailRunes(s.leftContext, s.buf[:safeCut], s.effLeft)
	s.buf = append([]rune(nil), s.buf[safeCut:]...)
	return piece
}

// Flush finalizes any buffered trailing runes at end-of-stream and resets pending buffer state.
func (s *StreamRedactor) Flush() string {
	s.tokenRoom = 0
	if s.stripANSI && s.ansiCarry != "" {
		cleaned := StripANSISGR(s.ansiCarry)
		s.ansiCarry = ""
		if cleaned != "" {
			r := []rune(cleaned)
			if s.drainMode != "" {
				var consumedAll bool
				r, consumedAll = s.applyDrain(r)
				if !consumedAll && len(r) > 0 {
					s.buf = append(s.buf, r...)
				}
			} else {
				s.buf = append(s.buf, r...)
			}
		}
	}
	if s.drainMode != "" || len(s.buf) == 0 {
		s.drainMode = ""
		s.drainTail = nil
		s.buf = s.buf[:0]
		return ""
	}
	_, _, allMatches, _ := s.scanWindow()
	base := len(s.leftContext)
	var bufMatches []runeMatch
	for _, rm := range allMatches {
		if rm.startRune >= base {
			bufMatches = append(bufMatches, rm)
		}
	}
	tail := s.renderPrefix(len(s.buf), bufMatches, base)
	s.leftContext = appendTrimTailRunes(s.leftContext, s.buf, s.effLeft)
	s.buf = s.buf[:0]
	return tail
}

type redactingReader struct {
	src        io.Reader
	redactor   *StreamRedactor
	readBuf    []byte
	utf8Carry  [utf8.UTFMax]byte
	carryLen   int
	outBuf     []byte
	eof        bool
	pendingErr error
}

// NewReader wraps r in a streaming redacting io.Reader that preserves multi-byte UTF-8 sequences across Read boundaries.
func NewReader(r io.Reader, opts StreamOptions) io.Reader {
	return &redactingReader{
		src:      r,
		redactor: NewStreamRedactor(opts),
		readBuf:  make([]byte, 4096),
	}
}

func findCompleteUTF8Prefix(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	start := len(raw) - 1
	for start >= 0 && len(raw)-start < utf8.UTFMax && !utf8.RuneStart(raw[start]) {
		start--
	}
	if start >= 0 && len(raw)-start < utf8.UTFMax && utf8.RuneStart(raw[start]) {
		if !utf8.FullRune(raw[start:]) {
			return start
		}
	}
	return len(raw)
}

func trimOutgoingUTF8Boundary(src []byte, maxBytes int) int {
	if maxBytes >= len(src) {
		return len(src)
	}
	// If maxBytes cuts mid-rune, back up to the start of that rune when at least 1 byte remains.
	if utf8.RuneStart(src[maxBytes]) {
		return maxBytes
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(src[cut]) {
		cut--
	}
	if cut > 0 {
		return cut
	}
	return maxBytes
}

func (rr *redactingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(rr.outBuf) == 0 {
		if rr.eof {
			if rr.pendingErr != nil {
				err := rr.pendingErr
				rr.pendingErr = nil
				return 0, err
			}
			return 0, io.EOF
		}

		copy(rr.readBuf[:rr.carryLen], rr.utf8Carry[:rr.carryLen])
		n, err := rr.src.Read(rr.readBuf[rr.carryLen:])
		total := rr.carryLen + n
		rr.carryLen = 0

		if total > 0 {
			raw := rr.readBuf[:total]
			cut := len(raw)
			if err == nil {
				cut = findCompleteUTF8Prefix(raw)
			}
			if cut < len(raw) {
				rr.carryLen = copy(rr.utf8Carry[:], raw[cut:])
			}
			if cut > 0 {
				emitted := rr.redactor.Push(string(raw[:cut]))
				if emitted != "" {
					rr.outBuf = append(rr.outBuf, emitted...)
				}
			}
		}

		if err != nil {
			rr.eof = true
			if rr.carryLen > 0 {
				emitted := rr.redactor.Push(string(rr.utf8Carry[:rr.carryLen]))
				rr.carryLen = 0
				if emitted != "" {
					rr.outBuf = append(rr.outBuf, emitted...)
				}
			}
			flushed := rr.redactor.Flush()
			if flushed != "" {
				rr.outBuf = append(rr.outBuf, flushed...)
			}
			if err != io.EOF {
				rr.pendingErr = err
			}
		}
	}

	toCopy := trimOutgoingUTF8Boundary(rr.outBuf, len(p))
	copied := copy(p, rr.outBuf[:toCopy])
	rr.outBuf = rr.outBuf[copied:]
	if len(rr.outBuf) == 0 && rr.eof {
		if rr.pendingErr != nil {
			err := rr.pendingErr
			rr.pendingErr = nil
			return copied, err
		}
	}
	return copied, nil
}
