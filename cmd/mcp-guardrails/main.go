package main

import (
	"os"

	"guards.md/internal/mcpserver"
)

func main() {
	os.Exit(mcpserver.Run("mcp-guardrails", os.Args[1:]))
}
