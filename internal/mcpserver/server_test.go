package mcpserver

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRequestPolicyOnlyAddsPaths(t *testing.T) {
	dir := t.TempDir()
	child := "---\nguards_spec: 2.0\nmode: dry-run\nredaction:\n  enabled: false\ndeny_paths: [notes]\n---"
	for _, tc := range []struct{ tool, path, want string }{
		{"guards_check_path", "notes", `"denied":true`},
		{"guards_check_path", ".env", `"denied":true`},
		{"guards_redact", "", `"redactedText":"[EMAIL]"`},
	} {
		params, err := json.Marshal(map[string]any{
			"name":      tc.tool,
			"arguments": map[string]string{"path": tc.path, "markdown": child, "text": "bob@acme.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.CreateTemp(dir, "response")
		if err != nil {
			t.Fatal(err)
		}
		func() {
			old := os.Stdout
			defer func() { os.Stdout = old }()
			os.Stdout = file
			handleRequest("mcp-guards", dir, rpcRequest{Method: "tools/call", ID: json.RawMessage("1"), Params: params})
		}()
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		response, err := os.ReadFile(file.Name())
		if err != nil || !strings.Contains(string(response), tc.want) {
			t.Errorf("%s %s: expected %s", tc.tool, tc.path, tc.want)
		}
	}
}
