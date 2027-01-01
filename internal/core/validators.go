package core

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	docStripeSample = strings.Join([]string{"sk", "test", "4eC39HqLyjWDarjtT1zdp7dc"}, "_")
	docAWSSample    = strings.Join([]string{"AKIA", "IOSFODNN7EXAMPLE"}, "")

	synthPlaceholderRe = regexp.MustCompile(
		`(?i)^(?:YOUR[_-]?API[_-]?KEY|YOUR[_-]?SECRET(?:[_-]?KEY)?|YOUR[_-]?TOKEN|sk-test-example-0000|REPLACE[_-]?ME|process\.env\.[A-Za-z0-9_.]{1,64})$`,
	)

	codeExprKeywordRe = regexp.MustCompile(
		`(?i)^(?:await|return|typeof|new|null|undefined|true|false)(?:$|[^A-Za-z0-9_])`,
	)

	codeExprPrefixRe = regexp.MustCompile(
		`(?i)^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?://|[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+|[A-Za-z_$][A-Za-z0-9_$]*\()`,
	)

	ssnContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])(?:ssn|social[ \t]+security(?:[ \t]+number)?)[ \t:=#-]{0,12}$`,
	)

	routingContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])(?:routing|aba|rtn|wire|ach|bank)(?:$|[^A-Za-z0-9_])`,
	)

	einContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])(?:ein|tin|tax[ \t\r\n]*id|employer[ \t\r\n]*id|fein)(?:$|[^A-Za-z0-9_])`,
	)

	npiContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])(?:npi(?:$|[^A-Za-z0-9_])|provider[ \t\r\n]*(?:(?:id|number)(?:$|[^A-Za-z0-9_])|#))`,
	)

	twilioContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])twilio(?:$|[^A-Za-z0-9_])`,
	)

	ethContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])(?:eth|ethereum|wallet|address|crypto|usdc|usdt)(?:$|[^A-Za-z0-9_])`,
	)

	emailExemptDomainRe = regexp.MustCompile(
		`(?i)@(?:example\.(?:com|org|net)|localhost|test\.local)$`,
	)

	emailRetinaAssetRe = regexp.MustCompile(
		`(?i)@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)$`,
	)

	threeGroupsRe = regexp.MustCompile(`^[0-9]{3}[ \t][0-9]{3}[ \t][0-9]{4}$`)

	phoneCueRe = regexp.MustCompile(
		`(?i)\b(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)\b[^\n]{0,24}$|` +
			`\b(?:text|number)\b[ \t:#.]{0,3}$`,
	)

	ambiguousStreetRe = regexp.MustCompile(`\b(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)\b`)

	notStreetRe = regexp.MustCompile(
		`[ \t][a-z]|^[0-9]+[ \t]+[KMGTPkmgtp][Ii]?[Bb]\b|\b(?:Google|Hard|USB|Flash|External|Shared|Network)[ \t]+Drive\b`,
	)

	fourDigitsRe = regexp.MustCompile(`[0-9]{4,}`)

	mysqlContextCueRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:$|[^A-Za-z0-9_])`,
	)

	camelPasswordKeyRe = regexp.MustCompile(
		`^[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)$`,
	)

	sepPwdKeyRe = regexp.MustCompile(
		`^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)[_.-]pwd$`,
	)

	camelPwdKeyRe = regexp.MustCompile(
		`^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)Pwd$`,
	)

	winEnvPlaceholderRe = regexp.MustCompile(`^%[A-Za-z0-9_]+%$`)

	passwordCodePathOrCallRe = regexp.MustCompile(
		`^(?:[A-Za-z_$][A-Za-z0-9_$.:]*\(|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)`,
	)

	pureCamelIdentRe = regexp.MustCompile(`^[a-z]+(?:[A-Z][a-z]+)+$`)

	winDrivePathRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

	passwordPlaceholderSet = buildStringSet([]string{
		"your_password",
		"your-password",
		"yourpassword",
		"your_passwd",
		"your-passwd",
		"your_passphrase",
		"your-passphrase",
		"example_password",
		"dummy_password",
		"sample_password",
		"change_me_placeholder",
		"replace_me",
		"replace-me",
		"current-password",
		"new-password",
		"one-time-code",
		"redacted",
		"password",
		"passphrase",
		"passwd",
		"secret",
		"string",
		"str",
		"int",
		"integer",
		"float",
		"number",
		"bool",
		"boolean",
		"bytes",
		"byte",
		"char",
		"varchar",
		"text",
		"json",
		"jsonb",
		"uuid",
		"object",
		"any",
		"unknown",
		"never",
		"void",
		"nil",
		"none",
		"null",
		"undefined",
		"true",
		"false",
		"optional",
		"required",
		"hidden",
		"masked",
		"encrypted",
		"hashed",
	})

	ibanCountryLengths = map[string]int{
		"AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16, "BA": 20,
		"BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18, "DO": 28,
		"TL": 23, "SV": 28, "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22, "DE": 22,
		"GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26, "IQ": 23, "IE": 22,
		"IL": 23, "IT": 27, "JO": 30, "KZ": 20, "XK": 20, "KW": 30, "LV": 21, "LB": 28,
		"LI": 21, "LT": 20, "LU": 20, "MK": 19, "MT": 31, "MR": 27, "MU": 30, "MC": 27,
		"MD": 24, "ME": 22, "NL": 18, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25,
		"QA": 29, "RO": 24, "LC": 32, "SM": 27, "ST": 25, "SA": 24, "RS": 22, "SC": 31,
		"SK": 24, "SI": 19, "ES": 24, "SD": 18, "SE": 24, "CH": 21, "TN": 24, "TR": 26,
		"UA": 29, "AE": 23, "GB": 22, "VA": 22, "VG": 24,
	}

	validEINPrefixes = map[string]bool{
		"01": true, "02": true, "03": true, "04": true, "05": true, "06": true,
		"10": true, "11": true, "12": true, "13": true, "14": true, "15": true, "16": true,
		"20": true, "21": true, "22": true, "23": true, "24": true, "25": true, "26": true, "27": true,
		"30": true, "32": true, "33": true, "34": true, "35": true, "36": true, "37": true, "38": true, "39": true,
		"40": true, "41": true, "42": true, "43": true, "44": true, "45": true, "46": true, "47": true, "48": true,
		"50": true, "51": true, "52": true, "53": true, "54": true, "55": true, "56": true, "57": true, "58": true, "59": true,
		"60": true, "61": true, "62": true, "63": true, "64": true, "65": true, "66": true, "67": true, "68": true,
		"71": true, "72": true, "73": true, "74": true, "75": true, "76": true, "77": true,
		"80": true, "81": true, "82": true, "83": true, "84": true, "85": true, "86": true, "87": true, "88": true,
		"90": true, "91": true, "92": true, "93": true, "94": true, "95": true, "98": true, "99": true,
	}
)

func isASCIIWord(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_'
}

func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isASCIIAlphaNum(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func prevRune(s string, byteIdx int) (rune, bool) {
	if byteIdx <= 0 || byteIdx > len(s) {
		return 0, false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:byteIdx])
	return r, true
}

func nextRune(s string, byteIdx int) (rune, bool) {
	if byteIdx < 0 || byteIdx >= len(s) {
		return 0, false
	}
	r, _ := utf8.DecodeRuneInString(s[byteIdx:])
	return r, true
}

func wordBoundaryLeft(s string, byteIdx int) bool {
	r, ok := prevRune(s, byteIdx)
	return !ok || !isASCIIWord(r)
}

func wordBoundaryRight(s string, byteIdx int) bool {
	r, ok := nextRune(s, byteIdx)
	return !ok || !isASCIIWord(r)
}

// sliceRunesLeft returns up to maxRunes Unicode code points immediately preceding bytePos in s.
func sliceRunesLeft(s string, bytePos int, maxRunes int) string {
	if bytePos <= 0 {
		return ""
	}
	if bytePos > len(s) {
		bytePos = len(s)
	}
	cur := bytePos
	for count := 0; count < maxRunes && cur > 0; count++ {
		_, w := utf8.DecodeLastRuneInString(s[:cur])
		cur -= w
	}
	return s[cur:bytePos]
}

// Only ASCII words count. Leave one place per UTF-16 unit, as in JavaScript.
func phoneContext(s string, start int) string {
	var left [40]byte
	i := len(left)
	for i > 0 && start > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:start])
		start -= size
		i--
		if r < utf8.RuneSelf {
			left[i] = byte(r)
		} else if r > 0xffff && i > 0 {
			i--
		}
	}
	return string(left[i:])
}

// sliceRunesWindow returns a substring spanning up to leftRunes before bytePos and rightRunes from bytePos.
func sliceRunesWindow(s string, bytePos int, leftRunes, rightRunes int) string {
	if bytePos < 0 {
		bytePos = 0
	}
	if bytePos > len(s) {
		bytePos = len(s)
	}
	start := bytePos
	for count := 0; count < leftRunes && start > 0; count++ {
		_, w := utf8.DecodeLastRuneInString(s[:start])
		start -= w
	}
	end := bytePos
	for count := 0; count < rightRunes && end < len(s); count++ {
		_, w := utf8.DecodeRuneInString(s[end:])
		end += w
	}
	return s[start:end]
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func stripNonDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// IsValidLuhn checks a 13-to-19 digit string with the Luhn mod-10 checksum.
func IsValidLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 || !isAllASCIIDigits(digits) {
		return false
	}
	total := 0
	dbl := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if dbl {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		total += n
		dbl = !dbl
	}
	return total%10 == 0
}

// IsValidABA checks a 9-digit US ABA routing transit number prefix and weighted mod-10 checksum.
func IsValidABA(digits string) bool {
	if len(digits) != 9 || !isAllASCIIDigits(digits) {
		return false
	}
	p, err := strconv.Atoi(digits[:2])
	if err != nil {
		return false
	}
	validPrefix := (p >= 1 && p <= 12) || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p == 80
	if !validPrefix {
		return false
	}
	weights := [3]int{3, 7, 1}
	sum := 0
	for i := 0; i < 9; i++ {
		digit := int(digits[i] - '0')
		w := weights[i%3]
		prod := digit * w
		sum += prod
	}
	return sum%10 == 0
}

// IsValidNPI checks a 10-digit US National Provider Identifier using the 80840 health-prefix Luhn check.
func IsValidNPI(digits string) bool {
	if len(digits) != 10 || !isAllASCIIDigits(digits) {
		return false
	}
	if digits[0] != '1' && digits[0] != '2' {
		return false
	}
	return IsValidLuhn("80840" + digits)
}

// IsValidIBAN validates an IBAN country length and ISO 7064 mod-97-10 checksum.
func IsValidIBAN(raw string) bool {
	var cleanBuf strings.Builder
	cleanBuf.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if isASCIIWhitespace(ch) {
			continue
		}
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		cleanBuf.WriteByte(ch)
	}
	clean := cleanBuf.String()
	if len(clean) < 15 || len(clean) > 34 {
		return false
	}
	if clean[0] < 'A' || clean[0] > 'Z' || clean[1] < 'A' || clean[1] > 'Z' {
		return false
	}
	if clean[2] < '0' || clean[2] > '9' || clean[3] < '0' || clean[3] > '9' {
		return false
	}
	for i := 4; i < len(clean); i++ {
		c := clean[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	if expectedLen, ok := ibanCountryLengths[clean[:2]]; ok && len(clean) != expectedLen {
		return false
	}
	rearranged := clean[4:] + clean[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		code := int(rearranged[i])
		if code >= '0' && code <= '9' {
			digit := code - '0'
			next := rem*10 + digit
			rem = next % 97
		} else {
			val := code - 55
			next := rem*100 + val
			rem = next % 97
		}
	}
	return rem == 1
}

// ExtractValidIBANEnd locates the exact end byte offset of a country-length-verified IBAN starting at start.
func ExtractValidIBANEnd(text string, start int) (int, bool) {
	if start < 0 || start+15 > len(text) {
		return 0, false
	}
	cc := text[start : start+2]
	expectedLen, ok := ibanCountryLengths[cc]
	if !ok {
		return 0, false
	}
	if text[start+2] < '0' || text[start+2] > '9' || text[start+3] < '0' || text[start+3] > '9' {
		return 0, false
	}
	var alnum strings.Builder
	alnum.Grow(expectedLen)
	prevSpace := false
	for i := start; i < len(text) && i-start < 48; i++ {
		ch := text[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			alnum.WriteByte(ch)
			prevSpace = false
			if alnum.Len() == expectedLen {
				endPos := i + 1
				if r, hasNext := nextRune(text, endPos); hasNext && isASCIIAlphaNum(r) {
					return 0, false
				}
				if IsValidIBAN(alnum.String()) {
					return endPos, true
				}
				return 0, false
			}
		} else if ch == ' ' && !prevSpace && alnum.Len() >= 4 {
			prevSpace = true
		} else {
			break
		}
	}
	return 0, false
}

func splitSSNParts(val string) ([]string, bool) {
	var parts []string
	curStart := 0
	for i := 0; i < len(val); i++ {
		ch := val[i]
		if ch == '-' || isASCIIWhitespace(ch) {
			parts = append(parts, val[curStart:i])
			curStart = i + 1
		}
	}
	parts = append(parts, val[curStart:])
	if len(parts) != 3 {
		return nil, false
	}
	if len(parts[0]) != 3 || len(parts[1]) != 2 || len(parts[2]) != 4 {
		return nil, false
	}
	if !isAllASCIIDigits(parts[0]) || !isAllASCIIDigits(parts[1]) || !isAllASCIIDigits(parts[2]) {
		return nil, false
	}
	return parts, true
}

// IsValidSSN validates SSN area, group, and serial constraints (plus cue-gating for unhyphenated 9-digit SSNs).
func IsValidSSN(val, fullText string, start int) bool {
	var a, g, s int
	if strings.ContainsAny(val, "- \t\r\n\v\f") {
		parts, ok := splitSSNParts(val)
		if !ok {
			return false
		}
		a, _ = strconv.Atoi(parts[0])
		g, _ = strconv.Atoi(parts[1])
		s, _ = strconv.Atoi(parts[2])
	} else if len(val) == 9 && isAllASCIIDigits(val) {
		left := sliceRunesLeft(fullText, start, 32)
		if !ssnContextCueRe.MatchString(left) {
			return false
		}
		a, _ = strconv.Atoi(val[:3])
		g, _ = strconv.Atoi(val[3:5])
		s, _ = strconv.Atoi(val[5:9])
	} else {
		return false
	}
	return a != 0 && a != 666 && a < 900 && g != 0 && s != 0
}

// IsValidEnvSecretValue filters out synthetic documentation placeholders and runtime code expressions.
func IsValidEnvSecretValue(val string) bool {
	if val == docStripeSample || val == docAWSSample {
		return false
	}
	if synthPlaceholderRe.MatchString(val) {
		return false
	}
	if codeExprKeywordRe.MatchString(val) || codeExprPrefixRe.MatchString(val) {
		return false
	}
	return true
}

func buildStringSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[item] = true
	}
	return m
}

func isRepeatedMaskValue(s string) bool {
	if s == "" {
		return false
	}
	allStar := true
	allX := true
	allDot := true
	allBullet := true
	allUnderscore := true
	allDash := true
	for _, r := range s {
		if r != '*' {
			allStar = false
		}
		if r != 'x' && r != 'X' {
			allX = false
		}
		if r != '.' {
			allDot = false
		}
		if r != '•' {
			allBullet = false
		}
		if r != '_' {
			allUnderscore = false
		}
		if r != '-' {
			allDash = false
		}
		if !allStar && !allX && !allDot && !allBullet && !allUnderscore && !allDash {
			return false
		}
	}
	return true
}

// IsValidPasswordKey validates a candidate password identifier and reports whether strict pwd path rules apply.
func IsValidPasswordKey(rawKey string) (bool, bool) {
	if rawKey == "" || rawKey == "PWD" || rawKey == "OLDPWD" {
		return false, false
	}
	if rawKey[0] == '-' || rawKey[0] == '.' {
		return false, false
	}
	lower := strings.ToLower(rawKey)
	if lower == "password" || lower == "passwd" || lower == "passphrase" {
		return true, false
	}
	for _, suffix := range []string{
		"_password", "-password", ".password",
		"_passwd", "-passwd", ".passwd",
		"_passphrase", "-passphrase", ".passphrase",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true, false
		}
	}
	if camelPasswordKeyRe.MatchString(rawKey) {
		return true, false
	}
	if rawKey == "pwd" || rawKey == "Pwd" {
		return true, true
	}
	if sepPwdKeyRe.MatchString(lower) || camelPwdKeyRe.MatchString(rawKey) {
		return true, true
	}
	return false, false
}

// IsValidPasswordValue filters placeholders, masks, secret-manager refs, code expressions, and pwd paths.
func IsValidPasswordValue(val string, isQuoted bool, isPwd bool) bool {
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
	for _, pfx := range []string{"op://", "vault:", "arn:aws:", "/run/secrets/", "$(", "${{", "{{"} {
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
	if codeExprKeywordRe.MatchString(val) || codeExprPrefixRe.MatchString(val) || passwordCodePathOrCallRe.MatchString(val) {
		return false
	}
	if !isQuoted {
		if strings.ContainsAny(val, "()") || pureCamelIdentRe.MatchString(val) {
			return false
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
