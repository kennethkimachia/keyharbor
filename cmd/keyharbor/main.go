// Command keyharbor stores environment variables for many projects, encrypted
// on this machine and synced through a private Git repository.
package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/kennethkimachia/keyharbor/internal/cli"
	"github.com/kennethkimachia/keyharbor/internal/harden"
)

// version is set by release builds with -ldflags.
var version = ""

const exitCrash = 70

func main() {
	defer reportCrash()
	app := cli.New()
	app.BeforeExec = harden.Process()
	app.Version = buildVersion()
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}

// reportCrash replaces Go's crash output, which prints the panic value and raw
// memory words, either of which could contain part of a secret.
func reportCrash() {
	if recover() == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "keyharbor crashed. This is a bug. The details below contain no secrets:")
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	for {
		frame, more := frames.Next()
		fmt.Fprintf(os.Stderr, "  %s:%d\n", frame.Function, frame.Line)
		if !more {
			break
		}
	}
	os.Exit(exitCrash)
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "dev"
}
