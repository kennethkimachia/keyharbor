package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const fake = "FAKE_paystack_key_123"

func TestMain(m *testing.M) {
	if os.Getenv("KEYHARBOR_TEST_CRASH") == "1" {
		defer reportCrash()
		panic("could not parse " + fake)
	}
	os.Exit(m.Run())
}

func TestCrashOutputHidesThePanicValue(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "KEYHARBOR_TEST_CRASH=1")
	out, err := cmd.CombinedOutput()
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != exitCrash {
		t.Errorf("got %v, want exit code %d", err, exitCrash)
	}
	if strings.Contains(string(out), fake) {
		t.Error("the crash output contains the panic value")
	}
	if !strings.Contains(string(out), ".TestMain:") {
		t.Errorf("the crash output does not say where it happened:\n%s", out)
	}
}
