package main

import (
	"os"

	"guards.md/internal/cli"
)

func main() {
	os.Exit(cli.Run("guardrails-md", os.Args[1:]))
}
