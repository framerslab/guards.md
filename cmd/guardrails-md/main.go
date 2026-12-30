package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"guards.md"
	"guards.md/internal/core"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printHelp()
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
		return cmdConvert(rest)
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n", cmd)
		return 1
	}
}

func printHelp() {
	fmt.Printf("guardrails-md v%s (Go zero-dependency CLI alias for GUARDS.md 1.0)\n\n", guards.Version)
	fmt.Println("Usage:")
	fmt.Println("  guardrails-md init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]")
	fmt.Println("  guardrails-md check [dir] [--dir <path>] [--json]")
	fmt.Println("  guardrails-md redact [--dir <path>] [--keep-ansi]")
	fmt.Println("  guardrails-md pipe [--dir <path>] [--keep-ansi]")
	fmt.Println("  guardrails-md stream-redact [--dir <path>] [--keep-ansi]")
	fmt.Println("  guardrails-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]")
	fmt.Println("  guardrails-md version")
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

func loadEffectiveGuardsPolicy(targetDir string) (*guards.Policy, error) {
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

	var eff *guards.Policy
	for i := len(chain) - 1; i >= 0; i-- {
		cand := filepath.Join(chain[i], "GUARDS.md")
		rawBytes, readErr := os.ReadFile(cand)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return nil, readErr
		}
		parsed, parseErr := guards.ParsePolicy(string(rawBytes))
		if parseErr != nil {
			return nil, parseErr
		}
		if eff == nil {
			eff = parsed
		} else {
			eff = guards.MergePolicies(eff, parsed)
		}
	}
	if eff == nil {
		return guards.DefaultPolicy(), nil
	}
	return eff, nil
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

	policy, loadErr := loadEffectiveGuardsPolicy(targetDir)
	if loadErr != nil {
		fmt.Fprintf(os.Stderr, "Malformed GUARDS.md: %v\n", loadErr)
		return 2
	}

	if !policy.PIIRedaction.Enabled {
		if _, copyErr := io.Copy(os.Stdout, os.Stdin); copyErr != nil && !isBrokenPipeError(copyErr) {
			fmt.Fprintf(os.Stderr, "%s I/O error: %v\n", cmdName, copyErr)
			return 1
		}
		return 0
	}

	opts := guards.StreamOptionsFromPolicy(policy)
	opts.StripANSI = !keepANSI
	reader := guards.NewReader(os.Stdin, opts)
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

func cmdConvert(args []string) int {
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
		fmt.Fprintln(os.Stderr, "Usage: guardrails-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]")
		return 1
	}
	srcAbs, err := filepath.Abs(source)
	if err != nil {
		srcAbs = source
	}
	rawBytes, err := os.ReadFile(srcAbs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read legacy guardrail rule file %s: %v\n", srcAbs, err)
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
