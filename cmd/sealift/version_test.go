package main

import (
	"bytes"
	"testing"

	"github.com/MorganKryze/sealift/internal/jobs"
)

func TestVersionPrintsTheStampedToolVersion(t *testing.T) {
	old := jobs.ToolVersion
	jobs.ToolVersion = "v9.9.9"
	t.Cleanup(func() { jobs.ToolVersion = old })
	var out bytes.Buffer
	if code := runVersion(&out); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if out.String() != "v9.9.9\n" {
		t.Fatalf("got %q, want %q", out.String(), "v9.9.9\n")
	}
}
