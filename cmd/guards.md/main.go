package main

import (
	"os"

	"guards.md/internal/cli"
)

func main() {
	os.Exit(cli.Run("guards.md", os.Args[1:]))
}
