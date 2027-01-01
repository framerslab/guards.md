package cli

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

	"guards.md"
	"guards.md/internal/core"
)

// Run executes the GUARDS.md 1.0 CLI under the given binary name and returns an exit code.
func Run(binName string, args []string) int {
	if binName == "" {
		binName = "guards-md"
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printHelp(binName)
		return 0
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "version", "-v", "--version":
		fmt.Println(guards.Version)
		return 0
	case "init":
		return core.RunInitCLI(rest, os.Stdout, os.Stderr)
	case "check":
		return cmdCheck(rest)
	case "redact", "pipe", "stream-redact":
		return cmdRedact(cmd, rest)
	case "convert-guardrails":
		return cmdConvert(binName, rest)
	case "verify-conformance":
		return cmdVerifyConformance(rest)
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n", cmd)
		return 1
	}
}

func printHelp(binName string) {
	fmt.Printf("%s v%s (Go zero-dependency CLI)\n\n", binName, guards.Version)
	fmt.Println("Usage:")
	fmt.Printf("  %s init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]\n", binName)
	fmt.Printf("  %s check [dir] [--dir <path>] [--json]\n", binName)
	fmt.Printf("  %s verify-conformance [--fixtures <path>]\n", binName)
	fmt.Printf("  %s redact [--dir <path>] [--keep-ansi]\n", binName)
	fmt.Printf("  %s pipe [--dir <path>] [--keep-ansi]\n", binName)
	fmt.Printf("  %s stream-redact [--dir <path>] [--keep-ansi]\n", binName)
	fmt.Printf("  %s convert-guardrails <source> [--out <dest>] [--dry-run] [--force]\n", binName)
	fmt.Printf("  %s version\n", binName)
}

func cmdCheck(args []string) int {
	targetDir, err := os.Getwd()
	if err != nil {
		targetDir = "."
	}
	jsonOut := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--json" {
			jsonOut = true
		} else if a == "--dir" && i+1 < len(args) {
			if abs, absErr := filepath.Abs(args[i+1]); absErr == nil {
				targetDir = abs
			} else {
				targetDir = args[i+1]
			}
			i++
		} else if strings.HasPrefix(a, "--dir=") {
			val := strings.TrimPrefix(a, "--dir=")
			if abs, absErr := filepath.Abs(val); absErr == nil {
				targetDir = abs
			} else {
				targetDir = val
			}
		} else if !strings.HasPrefix(a, "-") {
			if abs, absErr := filepath.Abs(a); absErr == nil {
				targetDir = abs
			} else {
				targetDir = a
			}
		} else {
			fmt.Fprintf(os.Stderr, "Unknown option %q for check\n", a)
			return 1
		}
	}

	res := core.ValidatePolicyTree(targetDir)
	if !jsonOut {
		for _, notice := range res.Notices {
			fmt.Println(notice)
		}
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.OK {
		fmt.Printf("PASS: Verified %d GUARDS.md file(s) under %s\n", res.FilesChecked, res.RootDir)
	} else {
		fmt.Fprintf(os.Stderr, "FAIL: %d error(s) in GUARDS.md files under %s\n", len(res.Errors), res.RootDir)
		for _, e := range res.Errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
	}
	if res.OK {
		return 0
	}
	return 1
}

func cmdRedact(cmdName string, args []string) int {
	targetDir, err := os.Getwd()
	if err != nil {
		targetDir = "."
	}
	keepANSI := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--dir" && i+1 < len(args) {
			if abs, absErr := filepath.Abs(args[i+1]); absErr == nil {
				targetDir = abs
			} else {
				targetDir = args[i+1]
			}
			i++
		} else if strings.HasPrefix(a, "--dir=") {
			val := strings.TrimPrefix(a, "--dir=")
			if abs, absErr := filepath.Abs(val); absErr == nil {
				targetDir = abs
			} else {
				targetDir = val
			}
		} else if a == "--keep-ansi" {
			keepANSI = true
		} else {
			fmt.Fprintf(os.Stderr, "Unknown option %q for %s\n", a, cmdName)
			return 1
		}
	}

	if _, err := os.Lstat(filepath.Join(targetDir, "GUARDS.md")); os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, "No GUARDS.md found. Using defaults.")
	}
	corePolicy, loadErr := core.LoadEffectivePolicy(targetDir)
	if loadErr != nil {
		fmt.Fprintf(os.Stderr, "Malformed GUARDS.md: %v\n", loadErr)
		return 2
	}

	if !corePolicy.PIIRedaction.Enabled {
		if _, copyErr := io.Copy(os.Stdout, os.Stdin); copyErr != nil && !isBrokenPipeError(copyErr) {
			fmt.Fprintf(os.Stderr, "%s I/O error: %v\n", cmdName, copyErr)
			return 1
		}
		return 0
	}

	opts := core.StreamOptionsFromPolicy(corePolicy)
	opts.StripANSI = !keepANSI
	reader := core.NewReader(os.Stdin, opts)
	if _, copyErr := io.Copy(os.Stdout, reader); copyErr != nil && !isBrokenPipeError(copyErr) {
		fmt.Fprintf(os.Stderr, "%s I/O error: %v\n", cmdName, copyErr)
		return 1
	}
	return 0
}

func isBrokenPipeError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "broken pipe")
}

func cmdConvert(binName string, args []string) int {
	var source string
	var outPath string
	force := false
	dryRun := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--out" && i+1 < len(args) {
			if abs, absErr := filepath.Abs(args[i+1]); absErr == nil {
				outPath = abs
			} else {
				outPath = args[i+1]
			}
			i++
		} else if strings.HasPrefix(a, "--out=") {
			val := strings.TrimPrefix(a, "--out=")
			if abs, absErr := filepath.Abs(val); absErr == nil {
				outPath = abs
			} else {
				outPath = val
			}
		} else if a == "--force" {
			force = true
		} else if a == "--dry-run" {
			dryRun = true
		} else if !strings.HasPrefix(a, "-") && source == "" {
			source = a
		} else {
			fmt.Fprintf(os.Stderr, "Unknown option %q for convert-guardrails\n", a)
			return 1
		}
	}
	if source == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s convert-guardrails <source> [--out <dest>] [--dry-run] [--force]\n", binName)
		return 1
	}
	srcAbs, err := filepath.Abs(source)
	if err != nil {
		srcAbs = source
	}
	rawBytes, err := os.ReadFile(srcAbs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read %s: %v\n", srcAbs, err)
		return 1
	}
	converted, err := guards.ConvertGuardrails(string(rawBytes))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Conversion failed: %v\n", err)
		return 1
	}
	if dryRun {
		fmt.Print(converted)
		return 0
	}
	dest := outPath
	if dest == "" {
		dest = filepath.Join(filepath.Dir(srcAbs), "GUARDS.md")
	}
	if !force {
		if _, statErr := os.Stat(dest); statErr == nil {
			fmt.Fprintf(os.Stderr, "Refusing to overwrite existing %s without --force\n", dest)
			return 1
		}
	}
	if writeErr := os.WriteFile(dest, []byte(converted), 0o644); writeErr != nil {
		fmt.Fprintf(os.Stderr, "Failed to write %s: %v\n", dest, writeErr)
		return 1
	}
	fmt.Printf("Converted %s -> %s\n", srcAbs, dest)
	return 0
}

type conformanceFixtures struct {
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

func resolveDefaultFixturesPath() string {
	cwdCandidate := filepath.Join("conformance", "guards-md-v1", "fixtures.json")
	if _, err := os.Stat(cwdCandidate); err == nil {
		if abs, absErr := filepath.Abs(cwdCandidate); absErr == nil {
			return abs
		}
		return cwdCandidate
	}
	if _, callerFile, _, ok := runtime.Caller(0); ok {
		relCandidate := filepath.Join(filepath.Dir(callerFile), "..", "..", "conformance", "guards-md-v1", "fixtures.json")
		if abs, absErr := filepath.Abs(relCandidate); absErr == nil {
			return abs
		}
		return relCandidate
	}
	abs, err := filepath.Abs(cwdCandidate)
	if err != nil {
		return cwdCandidate
	}
	return abs
}

func policyToGenericMap(p *guards.Policy) (map[string]any, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func assertSubset(actual any, expected any, label string) error {
	if expMap, ok := expected.(map[string]any); ok {
		actMap, isMap := actual.(map[string]any)
		if !isMap {
			return fmt.Errorf("%s: expected object, got %T", label, actual)
		}
		if strings.HasSuffix(label, ".vaultAllowTools") && !reflect.DeepEqual(actMap, expMap) {
			return fmt.Errorf("%s: expected %v, got %v", label, expMap, actMap)
		}
		for k, v := range expMap {
			actVal, exists := actMap[k]
			if !exists {
				return fmt.Errorf("%s: missing key %s", label, k)
			}
			if err := assertSubset(actVal, v, label+"."+k); err != nil {
				return err
			}
		}
		return nil
	}
	if !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("%s: expected %#v, got %#v", label, expected, actual)
	}
	return nil
}

func splitRunes(text string, mode string) []string {
	runes := []rune(text)
	if len(runes) == 0 {
		return nil
	}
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

func streamChunks(chunks []string) string {
	sr := guards.NewStreamRedactor(guards.StreamOptions{})
	var b strings.Builder
	for _, c := range chunks {
		b.WriteString(sr.Push(c))
	}
	b.WriteString(sr.Flush())
	return b.String()
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func cmdVerifyConformance(args []string) int {
	fixturesPath := resolveDefaultFixturesPath()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--fixtures" && i+1 < len(args) {
			if abs, absErr := filepath.Abs(args[i+1]); absErr == nil {
				fixturesPath = abs
			} else {
				fixturesPath = args[i+1]
			}
			i++
		} else if strings.HasPrefix(a, "--fixtures=") {
			val := strings.TrimPrefix(a, "--fixtures=")
			if abs, absErr := filepath.Abs(val); absErr == nil {
				fixturesPath = abs
			} else {
				fixturesPath = val
			}
		} else {
			fmt.Fprintf(os.Stderr, "Unknown option %q for verify-conformance\n", a)
			return 1
		}
	}

	rawBytes, err := os.ReadFile(fixturesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fixtures file not found: %s\n", fixturesPath)
		return 1
	}

	var fixtures conformanceFixtures
	if err := json.Unmarshal(rawBytes, &fixtures); err != nil {
		fmt.Fprintf(os.Stderr, "Malformed fixtures JSON: %v\n", err)
		return 1
	}
	if len(fixtures.ParseValid) == 0 ||
		len(fixtures.ParseInvalid) == 0 ||
		len(fixtures.MergeMonotonic) == 0 ||
		len(fixtures.DenyPathCases) == 0 ||
		len(fixtures.StreamingVectors) == 0 ||
		len(fixtures.ConvertGuardrailsCases) == 0 {
		fmt.Fprintf(os.Stderr, "Incomplete conformance fixtures in %s\n", fixturesPath)
		return 1
	}

	var failures []string
	passed := 0

	for _, c := range fixtures.ParseValid {
		parsed, parseErr := guards.ParsePolicy(c.Markdown)
		if parseErr != nil {
			failures = append(failures, fmt.Sprintf("%s: unexpected parse error: %v", c.ID, parseErr))
			continue
		}
		m, mapErr := policyToGenericMap(parsed)
		if mapErr != nil {
			failures = append(failures, fmt.Sprintf("%s: marshal error: %v", c.ID, mapErr))
			continue
		}
		if subErr := assertSubset(m, c.Expected, c.ID); subErr != nil {
			failures = append(failures, subErr.Error())
			continue
		}
		passed++
	}

	for _, c := range fixtures.ParseInvalid {
		_, parseErr := guards.ParsePolicy(c.Markdown)
		var pe *guards.ParseError
		if parseErr == nil || !errors.As(parseErr, &pe) {
			failures = append(failures, fmt.Sprintf("%s: expected *guards.ParseError, got %v", c.ID, parseErr))
			continue
		}
		passed++
	}

	for _, c := range fixtures.MergeMonotonic {
		parent, pErr := guards.ParsePolicy(c.ParentMarkdown)
		if pErr != nil {
			failures = append(failures, fmt.Sprintf("%s: parse parent: %v", c.ID, pErr))
			continue
		}
		merged, err := guards.MergeSubfolder(parent, c.ChildMarkdown, c.ChildFolder)
		if (err != nil) != c.ExpectedError {
			failures = append(failures, fmt.Sprintf("%s: expected merge error %t, got %v", c.ID, c.ExpectedError, err))
			continue
		}
		if err != nil {
			passed++
			continue
		}
		failed := false
		if len(c.Expected) > 0 {
			m, mapErr := policyToGenericMap(merged)
			if mapErr != nil {
				failures = append(failures, fmt.Sprintf("%s: marshal error: %v", c.ID, mapErr))
				continue
			}
			if subErr := assertSubset(m, c.Expected, c.ID); subErr != nil {
				failures = append(failures, subErr.Error())
				failed = true
			}
		}
		if !failed && len(c.ExpectedContainsCategories) > 0 {
			catSet := make(map[string]bool, len(merged.PIIRedaction.Categories))
			for _, cat := range merged.PIIRedaction.Categories {
				catSet[cat] = true
			}
			for _, expectedCat := range c.ExpectedContainsCategories {
				if !catSet[expectedCat] {
					failures = append(failures, fmt.Sprintf("%s: missing category %s", c.ID, expectedCat))
					failed = true
					break
				}
			}
		}
		if !failed {
			passed++
		}
	}

	for _, c := range fixtures.DenyPathCases {
		actual := guards.MatchDenyPath(c.Path, c.Patterns)
		if actual != c.Denied {
			failures = append(failures, fmt.Sprintf("denyPath %s: expected %v, got %v", c.Path, c.Denied, actual))
			continue
		}
		passed++
	}

	for _, c := range fixtures.StreamingVectors {
		payload := strings.Join(c.PayloadParts, "")
		if got := guards.Redact(payload); got != c.Expected {
			failures = append(failures, fmt.Sprintf("%s one-pass: expected %q, got %q", c.ID, c.Expected, got))
			continue
		}
		if got := streamChunks(c.PayloadParts); got != c.Expected {
			failures = append(failures, fmt.Sprintf("%s payloadParts: expected %q, got %q", c.ID, c.Expected, got))
			continue
		}
		modeFailed := false
		for _, mode := range []string{"1-rune", "3-rune", "random"} {
			if got := streamChunks(splitRunes(payload, mode)); got != c.Expected {
				failures = append(failures, fmt.Sprintf("%s (%s): expected %q, got %q", c.ID, mode, c.Expected, got))
				modeFailed = true
				break
			}
		}
		if modeFailed {
			continue
		}
		rr := guards.NewReader(&oneByteReader{data: []byte(payload)}, guards.StreamOptions{})
		var buf bytes.Buffer
		if _, copyErr := io.Copy(&buf, rr); copyErr != nil {
			failures = append(failures, fmt.Sprintf("%s NewReader error: %v", c.ID, copyErr))
			continue
		}
		if buf.String() != c.Expected {
			failures = append(failures, fmt.Sprintf("%s NewReader: expected %q, got %q", c.ID, c.Expected, buf.String()))
			continue
		}
		passed++
	}

	for _, c := range fixtures.ConvertGuardrailsCases {
		conv, convErr := guards.ConvertGuardrails(c.SourceMarkdown)
		if convErr != nil {
			failures = append(failures, fmt.Sprintf("%s convert error: %v", c.ID, convErr))
			continue
		}
		parsed, parseErr := guards.ParsePolicy(conv)
		if parseErr != nil {
			failures = append(failures, fmt.Sprintf("%s converted policy parse error: %v", c.ID, parseErr))
			continue
		}
		if parsed.Mode != c.ExpectedMode || !strings.Contains(conv, c.ExpectedBodyContains) {
			failures = append(failures, fmt.Sprintf("%s convert mismatch: mode=%s", c.ID, parsed.Mode))
			continue
		}
		denySet := make(map[string]bool, len(parsed.PIIRedaction.DenyPaths))
		for _, dp := range parsed.PIIRedaction.DenyPaths {
			denySet[dp] = true
		}
		missingDeny := false
		for _, pat := range c.ExpectedDenyPathsContain {
			if !denySet[pat] {
				failures = append(failures, fmt.Sprintf("%s missing deny_path %s", c.ID, pat))
				missingDeny = true
				break
			}
		}
		if !missingDeny {
			passed++
		}
	}

	if len(failures) > 0 {
		fmt.Fprintf(os.Stderr, "CONFORMANCE FAIL (%d failure(s)):\n", len(failures))
		for _, f := range failures {
			fmt.Fprintf(os.Stderr, "  - %s\n", f)
		}
		return 1
	}

	fmt.Printf("CONFORMANCE PASS: %d checks verified against %s\n", passed, fixturesPath)
	return 0
}
