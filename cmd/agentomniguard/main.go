package main

import (
	"os"

	"github.com/dev-codeforge-labs/agentomniguard/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.DefaultIO()))
}
