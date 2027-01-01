// Go's answer to each line of a file made by lines.py: go run ./conformance/agree/go < lines.txt > answers.txt
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	guards "guards.md"
)

func js(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimRight(b.String(), "\n")
}

func text(field string) string {
	var s string
	if err := json.Unmarshal([]byte(field), &s); err != nil {
		panic("a field is no JSON text: " + err.Error())
	}
	return s
}

func shown(p *guards.Policy) string {
	return "ok\t" + js(p.PIIRedaction.DenyPaths) + "\t" + js(p)
}

func judge(path string, patterns []string) string {
	if guards.MatchDenyPath(path, patterns) {
		return "closed"
	}
	return "open"
}

func refused(err error, stage string) string {
	var pe *guards.ParseError
	if errors.As(err, &pe) {
		return fmt.Sprintf("error\t%s%d", stage, pe.Line)
	}
	return "broke\t" + strings.Join(strings.Fields(err.Error()), " ")
}

func answer(f []string) (said string) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if err, ok := r.(error); ok {
			said = refused(err, "")
			return
		}
		said = "broke\t" + strings.Join(strings.Fields(fmt.Sprint(r)), " ")
	}()
	if f[0] == "match" {
		return judge(f[2], []string{f[1]})
	}
	policy, err := guards.ParsePolicy(text(f[1]))
	if err != nil {
		return refused(err, "")
	}
	switch f[0] {
	case "parse":
		return shown(policy)
	case "fmatch":
		return judge(f[2], policy.PIIRedaction.DenyPaths)
	}
	var merged *guards.Policy
	if f[0] == "lower" {
		merged, err = guards.MergeSubfolder(policy, text(f[3]), f[2])
	} else {
		var child *guards.Policy
		if child, err = guards.ParsePolicy(text(f[3])); err == nil {
			merged, err = guards.MergePoliciesInFolder(policy, child, f[2])
		}
	}
	if err != nil {
		return refused(err, "lower ")
	}
	if f[0] == "mmatch" {
		return judge(f[4], merged.PIIRedaction.DenyPaths)
	}
	return shown(merged)
}

func main() {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	lines := strings.Split(string(in), "\n")
	var out strings.Builder
	for _, line := range lines[:len(lines)-1] {
		out.WriteString(answer(strings.Split(line, "\t")))
		out.WriteByte('\n')
	}
	_, _ = os.Stdout.WriteString(out.String())
}
