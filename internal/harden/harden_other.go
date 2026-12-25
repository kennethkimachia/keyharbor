//go:build !unix

package harden

func process() func() { return func() {} }
