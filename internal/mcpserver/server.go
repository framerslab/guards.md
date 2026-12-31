package mcpserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"guards.md"
	"guards.md/internal/core"
)

var selfProtectedPatterns = []string{
	"GUARDS.md",
	"**/GUARDS.md",
	"guards.lock",
	"**/guards.lock",
	".guards",
	".guards/*",
	".guards/**",
	"**/.guards",
	"**/.guards/*",
	"**/.guards/**",
	".claude",
	".claude/*",
	".claude/**",
	"**/.claude",
	"**/.claude/*",
	"**/.claude/**",
	".codex",
	".codex/*",
	".codex/**",
	"**/.codex",
	"**/.codex/*",
	"**/.codex/**",
	".cursor",
	".cursor/*",
	".cursor/**",
	"**/.cursor",
	"**/.cursor/*",
	"**/.cursor/**",
	".opencode",
	".opencode/*",
	".opencode/**",
	"**/.opencode",
	"**/.opencode/*",
	"**/.opencode/**",
	".windsurf",
	".windsurf/*",
	".windsurf/**",
	"**/.windsurf",
	"**/.windsurf/*",
	"**/.windsurf/**",
	".clinerules",
	".clinerules/*",
	".clinerules/**",
	"**/.clinerules",
	"**/.clinerules/*",
	"**/.clinerules/**",
	".gemini",
	".gemini/*",
	".gemini/**",
	"**/.gemini",
	"**/.gemini/*",
	"**/.gemini/**",
	".agents/hooks.json",
	"**/.agents/hooks.json",
	".github/hooks",
	".github/hooks/*",
	".github/hooks/**",
	"**/.github/hooks",
	"**/.github/hooks/*",
	"**/.github/hooks/**",
	".git/hooks",
	".git/hooks/*",
	".git/hooks/**",
	"**/.git/hooks",
	"**/.git/hooks/*",
	"**/.git/hooks/**",
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcSuccessResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcErrorResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   rpcError        `json:"error"`
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type validateToolArgs struct {
	Markdown *string `json:"markdown"`
}

type redactToolArgs struct {
	Text     *string `json:"text"`
	Markdown *string `json:"markdown"`
}

type checkPathToolArgs struct {
	Path     *string `json:"path"`
	Markdown *string `json:"markdown"`
	Write    bool    `json:"write"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content           []mcpTextContent `json:"content"`
	StructuredContent any              `json:"structuredContent"`
	IsError           bool             `json:"isError"`
}

type resolvedTarget struct {
	candidates  []string
	absLexical  string
	realCand    string
	realDir     string
	escapedRepo bool
}

// Run executes the stdio JSON-RPC 2.0 MCP server under serverName using CLI args.
func Run(serverName string, args []string) int {
	if serverName == "" {
		serverName = "mcp-guards"
	}
	targetDir, err := os.Getwd()
	if err != nil {
		targetDir = "."
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--version" || a == "-v" || a == "version":
			fmt.Println(guards.Version)
			return 0
		case a == "--help" || a == "-h" || a == "help":
			printHelp(serverName)
			return 0
		case a == "--server" || a == "mcp-server":
			continue
		case a == "--dir" && i+1 < len(args):
			if abs, absErr := filepath.Abs(args[i+1]); absErr == nil {
				targetDir = abs
			} else {
				targetDir = args[i+1]
			}
			i++
		case strings.HasPrefix(a, "--dir="):
			val := strings.TrimPrefix(a, "--dir=")
			if abs, absErr := filepath.Abs(val); absErr == nil {
				targetDir = abs
			} else {
				targetDir = val
			}
		default:
			fmt.Fprintf(os.Stderr, "Unknown option %q for %s\n", a, serverName)
			return 1
		}
	}

	if abs, absErr := filepath.Abs(targetDir); absErr == nil {
		targetDir = abs
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			writeJSONLine(rpcErrorResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error: rpcError{
					Code:    -32700,
					Message: "Parse error",
				},
			})
			continue
		}
		handleRequest(serverName, targetDir, req)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "%s stdin error: %v\n", serverName, err)
		return 1
	}
	return 0
}

func printHelp(serverName string) {
	fmt.Printf("%s v%s (Go zero-dependency stdio JSON-RPC 2.0 MCP server for GUARDS.md 1.0)\n\n", serverName, guards.Version)
	fmt.Println("Usage:")
	fmt.Printf("  %s [--dir <path>]\n", serverName)
	fmt.Printf("  %s --version\n", serverName)
	fmt.Printf("  %s --help\n", serverName)
}

func writeJSONLine(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = os.Stdout.Write(append(raw, '\n'))
}

func hasRequestID(id json.RawMessage) bool {
	return len(bytes.TrimSpace(id)) > 0
}

func handleRequest(serverName, dir string, req rpcRequest) {
	if strings.HasPrefix(req.Method, "notifications/") || !hasRequestID(req.ID) {
		return
	}
	if req.Method == "" {
		writeJSONLine(rpcErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: rpcError{
				Code:    -32600,
				Message: "Invalid Request",
			},
		})
		return
	}

	switch req.Method {
	case "initialize":
		protocolVersion := "2024-11-05"
		if len(req.Params) > 0 {
			var params initializeParams
			if err := json.Unmarshal(req.Params, &params); err == nil && params.ProtocolVersion != "" {
				protocolVersion = params.ProtocolVersion
			}
		}
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": guards.Version,
				},
			},
		})

	case "ping":
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  struct{}{},
		})

	case "resources/list":
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []any{},
			},
		})

	case "prompts/list":
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"prompts": []any{},
			},
		})

	case "tools/list":
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": buildToolsList(),
			},
		})

	case "tools/call":
		handleToolCall(dir, req)

	default:
		writeJSONLine(rpcErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: rpcError{
				Code:    -32601,
				Message: fmt.Sprintf("Method not found: %s", req.Method),
			},
		})
	}
}

func buildToolsList() []map[string]any {
	return []map[string]any{
		{
			"name":        "guards_validate",
			"description": "Validate GUARDS.md 1.0 YAML frontmatter or monotonic directory policy inheritance.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"markdown": map[string]any{
						"type":        "string",
						"description": "Optional raw GUARDS.md markdown content to validate directly.",
					},
				},
				"additionalProperties": false,
			},
		},
		{
			"name":        "guards_redact",
			"description": "Redact secrets and structured PII from text using the active deterministic GUARDS.md policy.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"text": map[string]any{
						"type":        "string",
						"description": "Input text to scan and redact.",
					},
					"markdown": map[string]any{
						"type":        "string",
						"description": "Optional child GUARDS.md policy markdown merged monotonically on top of the repository GUARDS.md.",
					},
				},
				"required":             []string{"text"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "guards_check_path",
			"description": "Check whether a file path is permitted or blocked by GUARDS.md deny_paths and self-protection rules.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Repository-relative or absolute path to check.",
					},
					"markdown": map[string]any{
						"type":        "string",
						"description": "Optional child GUARDS.md policy markdown merged monotonically on top of the repository GUARDS.md.",
					},
					"write": map[string]any{
						"type":        "boolean",
						"description": "Whether the intended operation mutates the file.",
					},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
	}
}

func makeToolResult(structured any, isError bool) mcpToolResult {
	encoded, err := json.Marshal(structured)
	text := "{}"
	if err == nil {
		text = string(encoded)
	}
	return mcpToolResult{
		Content: []mcpTextContent{
			{
				Type: "text",
				Text: text,
			},
		},
		StructuredContent: structured,
		IsError:           isError,
	}
}

func loadEffectiveRepoPolicy(targetDir string) (*guards.Policy, error) {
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

func loadMergedRepoPolicy(dir string, childMarkdown *string) (*guards.Policy, error) {
	basePolicy, err := loadEffectiveRepoPolicy(dir)
	if err != nil {
		return nil, err
	}
	basePolicy.AllowSubdirRelax = false

	if childMarkdown != nil && *childMarkdown != "" {
		childPolicy, err := guards.ParsePolicy(*childMarkdown)
		if err != nil {
			return nil, err
		}
		return guards.MergePolicies(basePolicy, childPolicy), nil
	}
	return basePolicy, nil
}

func mergeSubdirectoryPolicies(base *guards.Policy, rootDir, targetFile string, seenReal map[string]bool) (*guards.Policy, error) {
	parentDir := filepath.Dir(targetFile)
	relParent, inside := relativeInsideDir(rootDir, parentDir)
	if !inside || relParent == "" || relParent == "." {
		return base, nil
	}

	cur := rootDir
	for _, seg := range strings.Split(relParent, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		candGuards := filepath.Join(cur, "GUARDS.md")
		rawBytes, err := os.ReadFile(candGuards)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		realKey := filepath.Clean(candGuards)
		if rg, rErr := filepath.EvalSymlinks(candGuards); rErr == nil {
			realKey = filepath.Clean(rg)
		}
		if seenReal[realKey] {
			continue
		}
		seenReal[realKey] = true

		subPolicy, parseErr := guards.ParsePolicy(string(rawBytes))
		if parseErr != nil {
			return nil, parseErr
		}
		base = guards.MergePolicies(base, subPolicy)
	}
	return base, nil
}

func loadPolicyForCheckedPath(dir string, target resolvedTarget, childMarkdown *string) (*guards.Policy, error) {
	policy, err := loadEffectiveRepoPolicy(dir)
	if err != nil {
		return nil, err
	}

	cleanDir := filepath.Clean(dir)
	seenReal := make(map[string]bool)
	rootGuards := filepath.Join(cleanDir, "GUARDS.md")
	if rg, rErr := filepath.EvalSymlinks(rootGuards); rErr == nil {
		seenReal[filepath.Clean(rg)] = true
	} else {
		seenReal[filepath.Clean(rootGuards)] = true
	}

	policy, err = mergeSubdirectoryPolicies(policy, cleanDir, target.absLexical, seenReal)
	if err != nil {
		return nil, err
	}
	policy, err = mergeSubdirectoryPolicies(policy, target.realDir, target.realCand, seenReal)
	if err != nil {
		return nil, err
	}

	policy.AllowSubdirRelax = false
	if childMarkdown != nil && *childMarkdown != "" {
		childPolicy, parseErr := guards.ParsePolicy(*childMarkdown)
		if parseErr != nil {
			return nil, parseErr
		}
		return guards.MergePolicies(policy, childPolicy), nil
	}
	return policy, nil
}

func evalSymlinksExistingPrefix(targetPath string) string {
	cur := filepath.Clean(targetPath)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out)
		}
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur || base == "." || base == string(filepath.Separator) {
			break
		}
		tail = append(tail, base)
		cur = parent
	}
	return filepath.Clean(targetPath)
}

func relativeInsideDir(rootDir, targetPath string) (string, bool) {
	rel, err := filepath.Rel(rootDir, targetPath)
	if err != nil {
		return "", false
	}
	relSlash := filepath.ToSlash(rel)
	if relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return "", false
	}
	return relSlash, true
}

func appendUniqueCandidate(list []string, item string) []string {
	if item == "" || item == "." {
		return list
	}
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

func resolveCandidatePaths(dir, rawPath string) resolvedTarget {
	cleaned := strings.TrimSpace(rawPath)
	if strings.HasPrefix(strings.ToLower(cleaned), "file://") {
		if u, err := url.Parse(cleaned); err == nil && u.Path != "" {
			cleaned = u.Path
		} else {
			cleaned = strings.TrimPrefix(cleaned, "file://")
		}
	}
	slashed := strings.ReplaceAll(cleaned, "\\", "/")
	wasRelative := !filepath.IsAbs(cleaned) && !strings.HasPrefix(slashed, "/")

	cleanDir := filepath.Clean(dir)
	realDir := cleanDir
	if rd, err := filepath.EvalSymlinks(cleanDir); err == nil {
		realDir = filepath.Clean(rd)
	}

	var absLexical string
	if wasRelative {
		absLexical = filepath.Clean(filepath.Join(cleanDir, filepath.FromSlash(slashed)))
	} else {
		absLexical = filepath.Clean(filepath.FromSlash(slashed))
	}

	var candidates []string
	escapedRepo := false

	// Preserve lexical repo-relative path before symlink resolution.
	if relLex, insideLex := relativeInsideDir(cleanDir, absLexical); insideLex {
		candidates = appendUniqueCandidate(candidates, relLex)
	} else if wasRelative {
		escapedRepo = true
	}
	candidates = appendUniqueCandidate(candidates, slashed)
	candidates = appendUniqueCandidate(candidates, filepath.ToSlash(absLexical))

	realCand := evalSymlinksExistingPrefix(absLexical)
	candidates = appendUniqueCandidate(candidates, filepath.ToSlash(realCand))

	if relReal, insideReal := relativeInsideDir(realDir, realCand); insideReal {
		candidates = appendUniqueCandidate(candidates, relReal)
	} else if wasRelative {
		escapedRepo = true
	}

	return resolvedTarget{
		candidates:  candidates,
		absLexical:  absLexical,
		realCand:    realCand,
		realDir:     realDir,
		escapedRepo: escapedRepo,
	}
}

func handleToolCall(dir string, req rpcRequest) {
	var params toolCallParams
	if len(req.Params) == 0 || json.Unmarshal(req.Params, &params) != nil || params.Name == "" {
		writeJSONLine(rpcErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: rpcError{
				Code:    -32602,
				Message: "Invalid params",
			},
		})
		return
	}

	rawArgs := params.Arguments
	if len(bytes.TrimSpace(rawArgs)) == 0 || string(bytes.TrimSpace(rawArgs)) == "null" {
		rawArgs = json.RawMessage("{}")
	}

	switch params.Name {
	case "guards_validate":
		var args validateToolArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			writeJSONLine(rpcErrorResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcError{Code: -32602, Message: fmt.Sprintf("Invalid arguments for guards_validate: %v", err)},
			})
			return
		}
		if args.Markdown != nil {
			policy, err := guards.ParsePolicy(*args.Markdown)
			if err != nil {
				out := map[string]any{
					"ok":    false,
					"valid": false,
					"error": err.Error(),
				}
				writeJSONLine(rpcSuccessResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result:  makeToolResult(out, true),
				})
				return
			}
			out := map[string]any{
				"ok":     true,
				"valid":  true,
				"policy": policy,
			}
			writeJSONLine(rpcSuccessResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  makeToolResult(out, false),
			})
			return
		}

		tree := core.ValidatePolicyTree(dir)
		out := map[string]any{
			"ok":           tree.OK,
			"valid":        tree.OK,
			"rootDir":      tree.RootDir,
			"filesChecked": tree.FilesChecked,
			"errors":       tree.Errors,
			"policies":     tree.Policies,
		}
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  makeToolResult(out, !tree.OK),
		})

	case "guards_redact":
		var args redactToolArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Text == nil {
			writeJSONLine(rpcErrorResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcError{Code: -32602, Message: "Missing or invalid required argument \"text\" for guards_redact"},
			})
			return
		}
		policy, err := loadMergedRepoPolicy(dir, args.Markdown)
		if err != nil {
			out := map[string]any{
				"error": err.Error(),
			}
			writeJSONLine(rpcSuccessResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  makeToolResult(out, true),
			})
			return
		}
		redacted := *args.Text
		if policy.PIIRedaction.Enabled {
			redacted = guards.RedactWithOptions(*args.Text, guards.StreamOptionsFromPolicy(policy))
		}
		out := map[string]any{
			"redactedText": redacted,
		}
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  makeToolResult(out, false),
		})

	case "guards_check_path":
		var args checkPathToolArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Path == nil {
			writeJSONLine(rpcErrorResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcError{Code: -32602, Message: "Missing or invalid required argument \"path\" for guards_check_path"},
			})
			return
		}

		rawPath := *args.Path
		target := resolveCandidatePaths(dir, rawPath)
		policy, err := loadPolicyForCheckedPath(dir, target, args.Markdown)
		if err != nil {
			out := map[string]any{
				"error": err.Error(),
			}
			writeJSONLine(rpcSuccessResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  makeToolResult(out, true),
			})
			return
		}

		selfBlocked := false
		if args.Write {
			for _, cand := range target.candidates {
				if guards.MatchDenyPath(cand, selfProtectedPatterns) {
					selfBlocked = true
					break
				}
			}
		}
		denyBlocked := target.escapedRepo
		if !denyBlocked {
			for _, cand := range target.candidates {
				if guards.MatchDenyPath(cand, policy.PIIRedaction.DenyPaths) {
					denyBlocked = true
					break
				}
			}
		}
		denied := selfBlocked || denyBlocked
		var reason any
		if selfBlocked {
			reason = "GUARDS_SELF_PROTECTED_PATH"
		} else if denyBlocked {
			reason = "GUARDS_DENY_PATH"
		} else {
			reason = nil
		}
		out := map[string]any{
			"allowed": !denied,
			"denied":  denied,
			"path":    rawPath,
			"reason":  reason,
		}
		writeJSONLine(rpcSuccessResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  makeToolResult(out, false),
		})

	default:
		writeJSONLine(rpcErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: rpcError{
				Code:    -32602,
				Message: fmt.Sprintf("Unknown tool %q", params.Name),
			},
		})
	}
}
