package main

import (
	"os"

	"guards.md/internal/cli"
)

func main() {
	os.Exit(cli.Run("guardsmd", os.Args[1:]))
}
