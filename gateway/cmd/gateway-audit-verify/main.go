package main

import (
	"os"

	"compliance-gateway/gateway/internal/auditverify"
)

func main() {
	os.Exit(auditverify.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
