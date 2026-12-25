//go:build !linux

package prompt

// maxLine is where a terminal may start dropping characters from a typed line.
// macOS documents the lowest limit, 1024.
const maxLine = 1023

func inputWaiting(int) bool { return false }

func discardInput(int) {}
