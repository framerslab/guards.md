package main

import (
	"os"

	"guards.md/internal/cli"
)

func main() {
	os.Exit(cli.Run("guardrailsmd", os.Args[1:]))
}
