// Command crosswire-mcp is a thin wrapper over `crosswire mcp` (internal/mcp).
package main

import (
	"os"

	"github.com/joho/godotenv"

	"crosswire/internal/mcp"
)

var version = "dev"

func main() {
	_ = godotenv.Load()
	mcp.ServeStdio(os.Stdin, os.Stdout, version)
}
