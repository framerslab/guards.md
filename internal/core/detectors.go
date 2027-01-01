package core

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Match represents a non-overlapping secret or PII span in UTF-8 byte coordinates.
type Match struct {
	// Category is the GUARDS.md detector category name.
	Category string
	// IsSecret is true for Tier-0 credential/secret categories.
	IsSecret bool
	// IsPrefix is true when a CUSTOM_DENYLIST term ends with '-' or '_' and matches identifier suffixes.
	IsPrefix bool
	// Start is the inclusive UTF-8 byte start index.
	Start int
	// End is the exclusive UTF-8 byte end index.
	End int
}

// ScanOptions controls active categories, immunity, allowlist/denylist, and tag formatting.
type ScanOptions struct {
	// Enabled disables scanning when explicitly false via Disable.
	Disable bool
	// Categories restricts scanning to a non-nil category set when provided.
	Categories map[string]bool
	// OnlySecrets restricts scanning to Tier-0 secret categories when true.
	OnlySecrets bool
	// DisableCodeDiffImmunity disables SHA/UUID/diff/semver/loopback exemptions when true.
	DisableCodeDiffImmunity bool
	// Allowlist exempts exact literal matches when present.
	Allowlist map[string]bool
	// Denylist adds custom literal or prefix matches as CUSTOM_DENYLIST.
	Denylist []string
	// Style selects replacement formatting ("placeholder", "indexed-placeholder", "mask", "hash", "category-tag").
	Style string
	// StripANSI strips ANSI SGR escape sequences before scanning in one-pass redaction.
	StripANSI bool
}

type immuneRule struct {
	re        *regexp.Regexp
	group     int
	leftCheck func(text string, start int) bool
}

type detectorRule struct {
	category      string
	isSecret      bool
	stage         string
	re            *regexp.Regexp
	boundaryGroup int
	valueGroup    int
	leftCheck     func(text string, start int) bool
	rightCheck    func(text string, end int) bool
	validate      func(val, fullText string, valStart int, submatches []int, offset int) bool
}

const ipv4OctetPat = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`

const passwordFlag = `(?i:(--(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=))`

var (
	excludedPasswordFlag = regexp.MustCompile(`(?i)^--(?:no|without|skip|disable|enable|prompt|ask)[-_.]`)

	pemBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----`)
	pemEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----`)
	ansiSGRRe  = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	cardTeenRe = regexp.MustCompile(`^1[6-9][0-9]{11}$`)

	tightCodeExprKeywordRe = regexp.MustCompile(
		`(?i)^(?:await|return|typeof|new)[ \t\r\n(]`,
	)
	tightCodeExprPrefixRe = regexp.MustCompile(
		`(?i)^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|system\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?://|[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+(?:$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\()`,
	)
	screamingEnvKeyRe     = regexp.MustCompile(`^[A-Z0-9_]*[A-Z][A-Z0-9_]*$`)
	screamingEnvCodeRefRe = regexp.MustCompile(
		`(?i)^(?:process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv\(|std::env::|system\.getenv\()`,
	)

	immuneRules = []immuneRule{
		{
			re:        regexp.MustCompile(`(?i)([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})(?:$|[^A-Za-z0-9_])`),
			group:     1,
			leftCheck: wordBoundaryLeft,
		},
		{
			re:        regexp.MustCompile(`(sha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2})(?:$|[^A-Za-z0-9+/=])`),
			group:     1,
			leftCheck: wordBoundaryLeft,
		},
		{
			re:        regexp.MustCompile(`(?i)(index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: [0-9]{6})?|commit [0-9a-f]{40})(?:$|[^A-Za-z0-9_])`),
			group:     1,
			leftCheck: wordBoundaryLeft,
		},
		{
			re:        regexp.MustCompile(`(@@ -[0-9]{1,7}(?:,[0-9]{1,7})? \+[0-9]{1,7}(?:,[0-9]{1,7})? @@)`),
			group:     1,
			leftCheck: nil,
		},
		{
			re:        regexp.MustCompile(`((?:v|\^|~|@)?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,32})?)(?:$|[^.0-9])`),
			group:     1,
			leftCheck: notDotOrDigitLeft,
		},
		{
			re:        regexp.MustCompile(`([0-9a-f]{64}|[0-9a-f]{40})(?:$|[^A-Za-z0-9_])`),
			group:     1,
			leftCheck: notHexTokenLeft,
		},
		{
			re: regexp.MustCompile(
				`((?:127\.` + ipv4OctetPat + `\.` + ipv4OctetPat + `\.` + ipv4OctetPat +
					`|0\.0\.0\.0` +
					`|192\.0\.2\.` + ipv4OctetPat +
					`|198\.51\.100\.` + ipv4OctetPat +
					`|203\.0\.113\.` + ipv4OctetPat + `))(?:$|[^A-Za-z0-9_])`,
			),
			group:     1,
			leftCheck: wordBoundaryLeft,
		},
		{
			re: regexp.MustCompile(
				`(YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|` +
					regexp.QuoteMeta(docStripeSample) + `|` +
					regexp.QuoteMeta(docAWSSample) + `)(?:$|[^A-Za-z0-9_])`,
			),
			group:     1,
			leftCheck: wordBoundaryLeft,
		},
	}

	detectorRules = []detectorRule{
		{
			category:      "ANTHROPIC_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-[A-Za-z0-9_-]{24,160})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "OPENAI_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}|sk-[A-Za-z0-9]{40,64})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return !synthPlaceholderRe.MatchString(val)
			},
		},
		{
			category:      "GITHUB_PAT",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`((?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120}))(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "AWS_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return val != docAWSSample
			},
		},
		{
			category:      "AWS_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(?i)["']?(aws_secret_access_key|aws_session_token|SecretAccessKey)["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([A-Za-z0-9+/=_-]{24,512})["']?`),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
			rightCheck:    wordBoundaryRight,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return isValidEnvSecretVal(val)
			},
		},
		{
			category:      "GCP_API_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(AIza[0-9A-Za-z_-]{35})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "STRIPE_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`((?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return val != docStripeSample
			},
		},
		{
			category:      "SLACK_TOKEN",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(xox[abprs]-[0-9A-Za-z-]{16,120})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "SLACK_TOKEN",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,40})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
		},
		{
			category:      "NPM_TOKEN",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(npm_[A-Za-z0-9]{30,60})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "SENDGRID_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(SG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "HUGGINGFACE_TOKEN",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(hf_[A-Za-z0-9]{24,64})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "DOCKER_PAT",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(dckr_pat_[A-Za-z0-9_-]{24,64})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "DIGITALOCEAN_TOKEN",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(dop_v1_[a-f0-9]{64})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "TWILIO_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(SK[0-9a-f]{32})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(_, fullText string, valStart int, _ []int, _ int) bool {
				win := sliceRunesWindow(fullText, valStart, 48, 48)
				return twilioContextCueRe.MatchString(win)
			},
		},
		{
			category:      "DATABASE_URI",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("(?i)((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|https?)://[^: \\t\\r\\n\\v\\f'\"/@]{1,64}:[^ \\t\\r\\n\\v\\f'\"/@]{8,128}@[^ \\t\\r\\n\\v\\f'\"`<>]{3,200})"),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "JWT_BEARER",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(eyJ([A-Za-z0-9_-]{6,})\.eyJ([A-Za-z0-9_-]{6,})\.([A-Za-z0-9_-]{16,}))`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notJWTCharLeft,
			validate: func(_, _ string, _ int, submatches []int, _ int) bool {
				if len(submatches) < 10 {
					return false
				}
				p1Len := submatches[5] - submatches[4]
				p2Len := submatches[7] - submatches[6]
				p3Len := submatches[9] - submatches[8]
				return p1Len <= 8192 && p2Len <= 16384 && p3Len >= 16
			},
		},
		{
			category:      "API_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`((?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120}))(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "API_KEY",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(`(Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})(?:$|[^A-Za-z0-9_~+/=-])`),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return isValidEnvSecretVal(val)
			},
		},
		{
			category: "ENV_SECRET_ASSIGNMENT",
			isSecret: true,
			stage:    "pre",
			re: regexp.MustCompile(
				"[\"']?([A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey))[\"']?[ \\t]{0,16}[:=][ \\t]{0,16}[\"']?([^ \\t\\r\\n\\v\\f'\"`,;]{12,})[\"']?",
			),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
			rightCheck:    wordBoundaryRight,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return isValidEnvSecretVal(val)
			},
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("[\"']?([A-Za-z0-9_.-]{0,32}(?i:password|passwd|passphrase|pwd))[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}\"([^\"\\r\\n]{8,256})\""),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     passwordKeyLeftCheck,
			validate:      validatePasswordKVRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("[\"']?([A-Za-z0-9_.-]{0,32}(?i:password|passwd|passphrase|pwd))[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}'([^'\\r\\n]{8,256})'"),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     passwordKeyLeftCheck,
			validate:      validatePasswordKVRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("[\"']?([A-Za-z0-9_.-]{0,32}(?i:password|passwd|passphrase|pwd))[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}([^ \\t\\r\\n\\v\\f'\"`,;]{8,256})"),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     passwordKeyLeftCheck,
			validate:      validatePasswordKVRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(passwordFlag + "\"([^\"\\r\\n]{8,256})\""),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     cliLongFlagLeftCheck,
			validate:      validatePasswordCLIRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(passwordFlag + "'([^'\\r\\n]{8,256})'"),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     cliLongFlagLeftCheck,
			validate:      validatePasswordCLIRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile(passwordFlag + "([^ \\t\\r\\n\\v\\f'\"`;|&<>-][^ \\t\\r\\n\\v\\f'\"`;|&<>]{7,255})(?:$|[ \\t\\r\\n\\v\\f'\"`;|&<>])"),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     cliLongFlagLeftCheck,
			validate:      validatePasswordCLIRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("(-p)\"([^\"\\r\\n]{8,128})\""),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     mysqlShortFlagLeftCheck,
			validate:      validatePasswordMySQLRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("(-p)'([^'\\r\\n]{8,128})'"),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     mysqlShortFlagLeftCheck,
			validate:      validatePasswordMySQLRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("(-p)([^ \\t\\r\\n\\v\\f'\"`;|&<>-][^ \\t\\r\\n\\v\\f'\"`;|&<>]{7,127})"),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     mysqlShortFlagLeftCheck,
			validate:      validatePasswordMySQLRule,
		},
		{
			category:      "PASSWORD",
			isSecret:      true,
			stage:         "pre",
			re:            regexp.MustCompile("(?i)[?&](?:password|passwd|passphrase|pwd)=([^&# \\t\\r\\n\\v\\f'\"`<>]{8,256})"),
			boundaryGroup: 1,
			valueGroup:    1,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				n := utf8.RuneCountInString(val)
				return n >= 8 && n <= 128 && isValidPasswordVal(val, false, false, false)
			},
		},
		{
			category:      "CREDIT_CARD",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`((?:[0-9][ -]?){13,18}[0-9])(?:$|[^.0-9A-Za-z_-])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notCardNeighborLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				digits := stripNonDigits(val)
				return !cardTeenRe.MatchString(digits) && IsValidLuhn(digits)
			},
		},
		{
			category:      "IBAN",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,38})`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "ROUTING_NUMBER",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([0-9]{9})(?:$|[^0-9])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notDigitLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				left := sliceRunesLeft(fullText, valStart, 36)
				return routingContextCueRe.MatchString(left) && IsValidABA(val)
			},
		},
		{
			category:      "TIN_EIN",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([0-9]{2}-[0-9]{7})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				if len(val) < 2 || !validEINPrefixes[val[:2]] {
					return false
				}
				left := sliceRunesLeft(fullText, valStart, 48)
				return einContextCueRe.MatchString(left)
			},
		},
		{
			category:      "NPI",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([12][0-9]{9})(?:$|[^0-9])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notDigitLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				left := sliceRunesLeft(fullText, valStart, 32)
				return npiContextCueRe.MatchString(left) && IsValidNPI(val)
			},
		},
		{
			category:      "MRN",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`(?i)(mrn|medical[ \t]+record(?:[ \t]+number|[ \t]+id)?|patient[ \t]+id)[ \t]{0,4}[:#-]?[ \t]{0,8}([A-Z]{0,3}[0-9]{5,12})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "SSN",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([0-9]{3}[- \t\r\n\v\f][0-9]{2}[- \t\r\n\v\f][0-9]{4}|[0-9]{9})(?:$|[^0-9A-Za-z-])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notSSNNeighborLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				return IsValidSSN(val, fullText, valStart)
			},
		},
		{
			category:      "EMAIL",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				if emailExemptDomainRe.MatchString(val) {
					return false
				}
				if strings.HasPrefix(strings.ToLower(val), "git@") {
					endPos := valStart + len(val)
					if endPos < len(fullText) && (fullText[endPos] == ':' ||
						(fullText[endPos] == '/' && valStart >= 6 && strings.EqualFold(fullText[valStart-6:valStart], "ssh://"))) {
						return false
					}
				}
				if emailRetinaAssetRe.MatchString(val) {
					return false
				}
				return true
			},
		},
		{
			category:      "PHONE",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`((?:\+?1[-. \t\r\n\v\f]?)?(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})[-. \t][2-9][0-9]{2}[-. \t][0-9]{4})(?:$|[^0-9])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notDigitLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				return !threeGroupsRe.MatchString(val) || phoneCueRe.MatchString(phoneContext(fullText, valStart))
			},
		},
		{
			category: "IP_ADDRESS",
			isSecret: false,
			stage:    "post",
			re: regexp.MustCompile(
				`((?:` + ipv4OctetPat + `\.){3}` + ipv4OctetPat + `)(?:$|[^.0-9A-Za-z])`,
			),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     notIPNeighborLeft,
		},
		{
			category:      "MAC_ADDRESS",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "DATE_OF_BIRTH",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`(?i)(dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}/[0-9]{1,2}/[0-9]{2,4})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "PASSPORT",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`(?i)(passport(?:[ \t]{0,4}(?:no\.?|number|#|id))?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return fourDigitsRe.MatchString(val)
			},
		},
		{
			category:      "DRIVERS_LICENSE",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`(?i)(driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9-]{6,16})(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    2,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return fourDigitsRe.MatchString(val)
			},
		},
		{
			category:      "STREET_ADDRESS",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`([0-9]{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)(?:\.?[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,9}[A-Za-z0-9_])?)(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, _ string, _ int, _ []int, _ int) bool {
				return !ambiguousStreetRe.MatchString(val) || !notStreetRe.MatchString(val)
			},
		},
		{
			category:      "SOCIAL_HANDLE",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`((?:https?://(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com/in)/[A-Za-z0-9_.-]{1,39}[A-Za-z0-9_]|u/[A-Za-z0-9_-]{2,23}[A-Za-z0-9_]))(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
		},
		{
			category:      "CRYPTO_ADDRESS",
			isSecret:      false,
			stage:         "post",
			re:            regexp.MustCompile(`((?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}))(?:$|[^A-Za-z0-9_])`),
			boundaryGroup: 1,
			valueGroup:    1,
			leftCheck:     wordBoundaryLeft,
			validate: func(val, fullText string, valStart int, _ []int, _ int) bool {
				if strings.HasPrefix(val, "0x") {
					win := sliceRunesWindow(fullText, valStart, 48, 48)
					return ethContextCueRe.MatchString(win)
				}
				return true
			},
		},
	}
)

func notDigitLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || !isASCIIDigit(r)
}

func notDotOrDigitLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (r != '.' && !isASCIIDigit(r))
}

func notHexTokenLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (!isASCIIWord(r) && r != '=' && r != '-')
}

func notJWTCharLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (!isASCIIWord(r) && r != '-')
}

func notCardNeighborLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (!isASCIIWord(r) && r != '.' && r != '-')
}

func notSSNNeighborLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (!isASCIIAlphaNum(r) && r != '-')
}

func notIPNeighborLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (!isASCIIAlphaNum(r) && r != '.')
}

func passwordKeyLeftCheck(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || (!isASCIIWord(r) && r != '-' && r != '.' && r != '?' && r != '&')
}

func cliLongFlagLeftCheck(s string, byteIdx int) bool {
	if excludedPasswordFlag.MatchString(s[byteIdx:]) {
		return false
	}
	r, ok := prevRune(s, byteIdx)
	if !ok {
		return true
	}
	switch r {
	case ' ', '\t', '\r', '\n', '\'', '"', '(', '`':
		return true
	default:
		return false
	}
}

func mysqlShortFlagLeftCheck(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return ok && (r == ' ' || r == '\t')
}

func isValidEnvSecretVal(val string) bool {
	if val == docStripeSample || val == docAWSSample {
		return false
	}
	if synthPlaceholderRe.MatchString(val) {
		return false
	}
	if tightCodeExprKeywordRe.MatchString(val) || tightCodeExprPrefixRe.MatchString(val) {
		return false
	}
	return true
}

func isValidPasswordVal(val string, isQuoted bool, isPwd bool, isScreamingEnvKey bool) bool {
	runeLen := utf8.RuneCountInString(val)
	if runeLen < 8 || runeLen > 256 {
		return false
	}
	switch val[0] {
	case '=', '>', ':':
		return false
	}
	if val == docStripeSample || val == docAWSSample || synthPlaceholderRe.MatchString(val) {
		return false
	}
	lower := strings.ToLower(val)
	if passwordPlaceholderSet[lower] {
		return false
	}
	for _, pfx := range []string{"op://", "vault:", "arn:aws:", "/run/secrets/", "$(", "${{", "{{", "http://", "https://"} {
		if strings.HasPrefix(lower, pfx) {
			return false
		}
	}
	if (strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">")) ||
		(strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")) ||
		(strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")) ||
		strings.HasPrefix(val, "$") ||
		winEnvPlaceholderRe.MatchString(val) {
		return false
	}
	if isRepeatedMaskValue(val) {
		return false
	}
	if isScreamingEnvKey {
		if screamingEnvCodeRefRe.MatchString(val) {
			return false
		}
	} else {
		if tightCodeExprKeywordRe.MatchString(val) || tightCodeExprPrefixRe.MatchString(val) || passwordCodePathOrCallRe.MatchString(val) {
			return false
		}
		if !isQuoted {
			if strings.ContainsAny(val, "()") || pureCamelIdentRe.MatchString(val) {
				return false
			}
		}
	}
	if isPwd {
		if strings.HasPrefix(val, "/") ||
			strings.HasPrefix(val, "./") ||
			strings.HasPrefix(val, "../") ||
			strings.HasPrefix(val, "~/") ||
			winDrivePathRe.MatchString(val) {
			return false
		}
	}
	return true
}

func validatePasswordKVRule(val, fullText string, valStart int, submatches []int, offset int) bool {
	if len(submatches) < 6 {
		return false
	}
	kStart := offset + submatches[2]
	kEnd := offset + submatches[3]
	if kStart < 0 || kEnd < kStart || kEnd > valStart || valStart > len(fullText) {
		return false
	}
	rawKey := fullText[kStart:kEnd]
	ok, isPwd := IsValidPasswordKey(rawKey)
	if !ok {
		return false
	}
	between := fullText[kEnd:valStart]
	for _, badOp := range []string{"==", "!=", "<=", ">=", "=>", "::"} {
		if strings.Contains(between, badOp) {
			return false
		}
	}
	isQuoted := valStart > 0 && (fullText[valStart-1] == '"' || fullText[valStart-1] == '\'')
	isScreaming := screamingEnvKeyRe.MatchString(rawKey)
	return isValidPasswordVal(val, isQuoted, isPwd, isScreaming)
}

func validatePasswordCLIRule(val, fullText string, valStart int, _ []int, _ int) bool {
	isQuoted := valStart > 0 && (fullText[valStart-1] == '"' || fullText[valStart-1] == '\'')
	return isValidPasswordVal(val, isQuoted, false, false)
}

func validatePasswordMySQLRule(val, fullText string, valStart int, submatches []int, offset int) bool {
	if len(submatches) < 4 {
		return false
	}
	n := utf8.RuneCountInString(val)
	if n < 8 || n > 128 {
		return false
	}
	flagStart := offset + submatches[2]
	left := sliceRunesLeft(fullText, flagStart, 64)
	if !mysqlContextCueRe.MatchString(left) {
		return false
	}
	isQuoted := valStart > 0 && (fullText[valStart-1] == '"' || fullText[valStart-1] == '\'')
	return isValidPasswordVal(val, isQuoted, false, false)
}

func advanceOneRune(s string, byteIdx int) int {
	if byteIdx >= len(s) {
		return len(s)
	}
	_, w := utf8.DecodeRuneInString(s[byteIdx:])
	if w <= 0 {
		return byteIdx + 1
	}
	return byteIdx + w
}

// StripANSISGR removes ANSI SGR color escape sequences from text.
func StripANSISGR(text string) string {
	if !strings.Contains(text, "\x1b[") {
		return text
	}
	return ansiSGRRe.ReplaceAllString(text, "")
}

// ScanDeterministic finds non-overlapping secret and PII matches plus immune spans in UTF-8 byte coordinates.
func ScanDeterministic(text string, opts ScanOptions) ([]Match, [][2]int) {
	if text == "" || opts.Disable {
		return nil, nil
	}
	applyImmunity := !opts.DisableCodeDiffImmunity

	var immune [][2]int
	if applyImmunity {
		for _, ir := range immuneRules {
			pos := 0
			for pos < len(text) {
				loc := ir.re.FindStringSubmatchIndex(text[pos:])
				if loc == nil {
					break
				}
				gStart := pos + loc[2*ir.group]
				gEnd := pos + loc[2*ir.group+1]
				if ir.leftCheck != nil && !ir.leftCheck(text, gStart) {
					pos = advanceOneRune(text, pos+loc[0])
					continue
				}
				if gEnd > gStart {
					immune = append(immune, [2]int{gStart, gEnd})
				}
				if gEnd > pos {
					pos = gEnd
				} else {
					pos = advanceOneRune(text, pos)
				}
			}
		}
	}

	overlapsImmune := func(s, e int) bool {
		for _, sp := range immune {
			if sp[1] > s && sp[0] < e {
				return true
			}
		}
		return false
	}

	var candidates []Match

	// 1. PEM_PRIVATE_KEY (linear scan avoiding RE2 >1000 repeat count limit).
	if opts.Categories == nil || opts.Categories["PEM_PRIVATE_KEY"] {
		pos := 0
		for pos < len(text) {
			bLoc := pemBeginRe.FindStringIndex(text[pos:])
			if bLoc == nil {
				break
			}
			bStart := pos + bLoc[0]
			bEnd := pos + bLoc[1]
			eLoc := pemEndRe.FindStringIndex(text[bEnd:])
			// A whole block can arrive in one chunk, even beyond the stream buffer.
			matchEnd := len(text)
			if eLoc != nil {
				matchEnd = bEnd + eLoc[1]
			}
			val := text[bStart:matchEnd]
			if opts.Allowlist == nil || !opts.Allowlist[val] {
				candidates = append(candidates, Match{
					Category: "PEM_PRIVATE_KEY",
					IsSecret: true,
					Start:    bStart,
					End:      matchEnd,
				})
			}
			if matchEnd > pos {
				pos = matchEnd
			} else {
				pos = bEnd
			}
		}
	}

	// 2. Remaining 35 built-in detector categories (41 rules).
	for _, rule := range detectorRules {
		if opts.OnlySecrets && !rule.isSecret {
			continue
		}
		if opts.Categories != nil && !opts.Categories[rule.category] {
			if !(rule.category == "PASSWORD" && opts.Categories["ENV_SECRET_ASSIGNMENT"]) {
				continue
			}
		}
		pos := 0
		for pos < len(text) {
			loc := rule.re.FindStringSubmatchIndex(text[pos:])
			if loc == nil {
				break
			}
			m0Start := pos + loc[0]
			m0End := pos + loc[1]
			bStart := pos + loc[2*rule.boundaryGroup]
			bEnd := pos + loc[2*rule.boundaryGroup+1]
			vStart := pos + loc[2*rule.valueGroup]
			vEnd := pos + loc[2*rule.valueGroup+1]
			if vStart < pos || vEnd < vStart {
				pos = advanceOneRune(text, m0Start)
				continue
			}
			if rule.leftCheck != nil && !rule.leftCheck(text, bStart) {
				pos = advanceOneRune(text, m0Start)
				continue
			}
			if rule.rightCheck != nil && !rule.rightCheck(text, bEnd) {
				pos = advanceOneRune(text, m0Start)
				continue
			}
			var val string
			if rule.category == "IBAN" {
				ibanEnd, ok := ExtractValidIBANEnd(text, vStart)
				if !ok {
					pos = advanceOneRune(text, m0Start)
					continue
				}
				vEnd = ibanEnd
				val = text[vStart:vEnd]
			} else {
				val = text[vStart:vEnd]
			}
			if opts.Allowlist != nil && (opts.Allowlist[val] || opts.Allowlist[text[m0Start:m0End]]) {
				pos = vEnd
				continue
			}
			if rule.stage == "post" && applyImmunity && overlapsImmune(vStart, vEnd) {
				pos = advanceOneRune(text, m0Start)
				continue
			}
			if rule.validate != nil && !rule.validate(val, text, vStart, loc, pos) {
				if rule.category == "JWT_BEARER" {
					pos += loc[5] // The second part can start another token.
				} else {
					pos = advanceOneRune(text, m0Start)
				}
				continue
			}
			candidates = append(candidates, Match{
				Category: rule.category,
				IsSecret: rule.isSecret,
				Start:    vStart,
				End:      vEnd,
			})
			if vEnd > m0Start {
				pos = vEnd
			} else {
				pos = advanceOneRune(text, m0Start)
			}
		}
	}

	// 3. Custom denylist literals and prefixes.
	if len(opts.Denylist) > 0 && (opts.Categories == nil || opts.Categories["CUSTOM_DENYLIST"]) {
		lowerText := strings.ToLower(text)
		// Only perform ASCII case-insensitive index search when byte lengths match; otherwise rune-safe fold scan.
		sameByteLen := len(lowerText) == len(text)
		for _, term := range opts.Denylist {
			if term == "" {
				continue
			}
			isPrefix := strings.HasSuffix(term, "-") || strings.HasSuffix(term, "_")
			if sameByteLen {
				lowerTerm := strings.ToLower(term)
				if len(lowerTerm) == len(term) {
					pos := 0
					for pos < len(lowerText) {
						rel := strings.Index(lowerText[pos:], lowerTerm)
						if rel < 0 {
							break
						}
						idx := pos + rel
						end := idx + len(term)
						if isPrefix {
							for end < len(text) && isCustomIdentByte(text[end]) {
								end++
							}
						}
						matchedVal := text[idx:end]
						if opts.Allowlist == nil || (!opts.Allowlist[matchedVal] && !opts.Allowlist[term]) {
							candidates = append(candidates, Match{
								Category: "CUSTOM_DENYLIST",
								IsSecret: true,
								IsPrefix: isPrefix,
								Start:    idx,
								End:      end,
							})
						}
						nextPos := idx + 1
						if end > nextPos {
							nextPos = end
						}
						pos = nextPos
					}
					continue
				}
			}
			candidates = append(candidates, scanDenylistUnicodeFold(text, term, isPrefix, opts.Allowlist)...)
		}
	}

	if len(candidates) == 0 {
		return nil, immune
	}

	// Keep the longer match, with the sign-in label even when a header adds padding.
	tokens := make(map[int]bool)
	for _, m := range candidates {
		if m.Category == "JWT_BEARER" {
			tokens[m.Start] = true
		}
	}
	for i, m := range candidates {
		if tokens[m.Start] && (m.Category == "API_KEY" || m.Category == "ENV_SECRET_ASSIGNMENT") {
			candidates[i].Category = "JWT_BEARER"
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		a := candidates[i]
		b := candidates[j]
		if a.IsSecret != b.IsSecret {
			return a.IsSecret
		}
		lenA := a.End - a.Start
		lenB := b.End - b.Start
		if lenA != lenB {
			return lenA > lenB
		}
		return a.Start < b.Start
	})

	kept := make([]Match, 0, len(candidates))
	for _, cand := range candidates {
		overlaps := false
		for _, k := range kept {
			if cand.Start < k.End && cand.End > k.Start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			kept = append(kept, cand)
		}
	}

	sort.Slice(kept, func(i, j int) bool {
		return kept[i].Start < kept[j].Start
	})

	return kept, immune
}

func isCustomIdentByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func scanDenylistUnicodeFold(text, term string, isPrefix bool, allowlist map[string]bool) []Match {
	termRunes := []rune(term)
	if len(termRunes) == 0 {
		return nil
	}
	var byteOffsets []int
	var textRunes []rune
	for bIdx, r := range text {
		byteOffsets = append(byteOffsets, bIdx)
		textRunes = append(textRunes, r)
	}
	byteOffsets = append(byteOffsets, len(text))

	var hits []Match
	i := 0
	for i+len(termRunes) <= len(textRunes) {
		endR := i + len(termRunes)
		if strings.EqualFold(string(textRunes[i:endR]), term) {
			if isPrefix {
				for endR < len(textRunes) && (isASCIIWord(textRunes[endR]) || textRunes[endR] == '-') {
					endR++
				}
			}
			bStart := byteOffsets[i]
			bEnd := byteOffsets[endR]
			matchedVal := text[bStart:bEnd]
			if allowlist == nil || (!allowlist[matchedVal] && !allowlist[term]) {
				hits = append(hits, Match{
					Category: "CUSTOM_DENYLIST",
					IsSecret: true,
					IsPrefix: isPrefix,
					Start:    bStart,
					End:      bEnd,
				})
			}
			if endR > i+1 {
				i = endR
			} else {
				i++
			}
			continue
		}
		i++
	}
	return hits
}

func fnv1aHex(str string) string {
	var h uint32 = 0x811c9dc5
	for _, unit := range utf16.Encode([]rune(str)) {
		h ^= uint32(unit)
		h *= 0x01000193
	}
	return fmt.Sprintf("%08x", h)
}

// FormatTag formats a replacement placeholder according to style.
func FormatTag(m Match, value string, style string, counts map[string]int) string {
	switch style {
	case "category-tag":
		return "[" + m.Category + "]"
	case "indexed-placeholder":
		nextIdx := 1
		if counts != nil {
			nextIdx = counts[m.Category] + 1
			counts[m.Category] = nextIdx
		}
		return fmt.Sprintf("[%s_%d]", m.Category, nextIdx)
	case "mask":
		if m.IsSecret {
			return "[" + m.Category + "_REDACTED]"
		}
		runes := []rune(value)
		if len(runes) > 3 {
			runes = runes[:3]
		}
		return string(runes) + "***"
	case "hash":
		if m.IsSecret && m.Category != "CUSTOM_DENYLIST" { // a short hash of a password can be guessed back
			return "[" + m.Category + "_REDACTED]"
		}
		return fmt.Sprintf("[%s_%s]", m.Category, fnv1aHex(value))
	default:
		if m.IsSecret {
			return "[" + m.Category + "_REDACTED]"
		}
		return "[" + m.Category + "]"
	}
}

// RedactOnePass synchronously redacts Tier-0 secrets and structured PII in text.
func RedactOnePass(text string, opts ScanOptions) string {
	normalized := text
	if opts.StripANSI {
		normalized = StripANSISGR(text)
	}
	matches, _ := ScanDeterministic(normalized, opts)
	if len(matches) == 0 {
		return normalized
	}
	var counts map[string]int
	if opts.Style == "indexed-placeholder" {
		counts = make(map[string]int)
	}
	var b strings.Builder
	b.Grow(len(normalized))
	cur := 0
	for _, m := range matches {
		if m.Start < cur {
			continue
		}
		b.WriteString(normalized[cur:m.Start])
		b.WriteString(FormatTag(m, normalized[m.Start:m.End], opts.Style, counts))
		cur = m.End
	}
	b.WriteString(normalized[cur:])
	return b.String()
}
