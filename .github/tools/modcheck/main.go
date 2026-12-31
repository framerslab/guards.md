package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

func main() {
	target := "../../.."
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	absDir, err := filepath.Abs(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "modcheck: resolve %s: %v\n", target, err)
		os.Exit(1)
	}

	mv := module.Version{
		Path:    "guards.md",
		Version: "v1.3.2",
	}
	if err := module.Check(mv.Path, mv.Version); err != nil {
		fmt.Fprintf(os.Stderr, "modcheck: invalid module version %s@%s: %v\n", mv.Path, mv.Version, err)
		os.Exit(1)
	}

	checked, checkErr := zip.CheckDir(absDir)
	if len(checked.Invalid) > 0 {
		for _, inv := range checked.Invalid {
			fmt.Fprintf(os.Stderr, "modcheck: invalid file %s: %v\n", inv.Path, inv.Err)
		}
	}
	if checked.SizeError != nil {
		fmt.Fprintf(os.Stderr, "modcheck: size error: %v\n", checked.SizeError)
	}
	if checkErr != nil {
		fmt.Fprintf(os.Stderr, "modcheck: zip.CheckDir failed: %v\n", checkErr)
		os.Exit(1)
	}

	validSet := make(map[string]bool, len(checked.Valid))
	for _, f := range checked.Valid {
		rel := f
		if filepath.IsAbs(f) {
			if r, relErr := filepath.Rel(absDir, f); relErr == nil {
				rel = r
			}
		}
		slash := filepath.ToSlash(rel)
		validSet[slash] = true
		if filepath.Base(slash) == "guards.md" {
			fmt.Fprintf(os.Stderr, "modcheck: forbidden lowercase guards.md path %s\n", slash)
			os.Exit(1)
		}
	}

	for _, required := range []string{"go.mod", "doc.go", "guards.go", "cmd/guards-md/main.go"} {
		if !validSet[required] {
			fmt.Fprintf(os.Stderr, "modcheck: required file %s missing from module zip valid list\n", required)
			os.Exit(1)
		}
	}
	if validSet[".github/tools/modcheck/main.go"] {
		fmt.Fprintln(os.Stderr, "modcheck: nested .github/tools/modcheck module must be excluded from root module zip")
		os.Exit(1)
	}

	var archive bytes.Buffer
	if err := zip.CreateFromDir(&archive, mv, absDir); err != nil {
		fmt.Fprintf(os.Stderr, "modcheck: zip.CreateFromDir failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("MODCHECK PASS: %s@%s (%d valid files, %d zip bytes)\n", mv.Path, mv.Version, len(checked.Valid), archive.Len())
}
