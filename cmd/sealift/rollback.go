package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/MorganKryze/sealift/internal/store/imports"
)

// rollbackListUsage is the line printed for a usage error.
const rollbackListUsage = "usage: sealift rollback-list <import.json>"

// lstat is os.Lstat, replaced by tests to change the file after the check.
var lstat = os.Lstat

// runRollbackList runs `sealift rollback-list <import.json>` and returns the
// exit status: 0 listed, 1 not a record or unreadable, 2 usage. It opens the
// record read-only and writes nothing to disk.
func runRollbackList(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, rollbackListUsage)
		return 2
	}
	path := args[0]
	notARecord := func() int {
		fmt.Fprintf(stderr, "%s is not an import record\n", path)
		return 1
	}
	info, err := lstat(path)
	if err != nil {
		fmt.Fprintf(stderr, "sealift rollback-list: %v\n", err)
		return 1
	}
	// A record is a regular file: a directory, a link or a device is refused
	// before it is opened. The store renames a new record over the old one
	// while an import runs, so the file opened may be another regular file:
	// O_NOFOLLOW refuses a link swapped in since, and the opened file's own
	// mode refuses anything else.
	if !info.Mode().IsRegular() {
		return notARecord()
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ELOOP) {
		return notARecord()
	}
	if err != nil {
		fmt.Fprintf(stderr, "sealift rollback-list: %v\n", err)
		return 1
	}
	defer func() { _ = f.Close() }()
	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() {
		return notARecord()
	}
	err = imports.RollbackList(f, stdout)
	if errors.Is(err, imports.ErrNotARecord) {
		return notARecord()
	}
	if err != nil {
		fmt.Fprintf(stderr, "sealift rollback-list: %v\n", err)
		return 1
	}
	return 0
}
