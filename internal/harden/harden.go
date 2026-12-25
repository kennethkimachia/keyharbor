// Package harden reduces the ways secrets in memory can reach the disk or
// other programs. It is best effort and fails silently: it narrows some paths
// and closes none of them completely.
package harden

// Process turns off core dumps for this process and, on Linux, stops other
// programs run by the same user from attaching to it. The returned function
// undoes the part that a program started with exec would inherit.
func Process() (restore func()) { return process() }
