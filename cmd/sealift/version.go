package main

import (
	"fmt"
	"io"

	"github.com/MorganKryze/sealift/internal/jobs"
)

// runVersion prints the version stamped into the binary at build time.
func runVersion(stdout io.Writer) int {
	fmt.Fprintln(stdout, jobs.ToolVersion)
	return 0
}
