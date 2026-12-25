package secret

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

const fake = "FAKE_secret_value_123"

func TestFormattingNeverPrintsTheValue(t *testing.T) {
	v := New(fake)
	type exported struct{ V Value }
	type unexported struct{ v Value }

	subjects := map[string]any{
		"value":              v,
		"pointer":            &v,
		"exported field":     exported{v},
		"unexported field":   unexported{v},
		"pointer to struct":  &unexported{v},
		"slice":              []Value{v},
		"map":                map[string]Value{"k": v},
		"wrapped in error":   fmt.Errorf("failed on %v", v),
		"slice of a private": []unexported{{v}},
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"}

	for name, subject := range subjects {
		for _, verb := range verbs {
			got := fmt.Sprintf(verb, subject)
			if strings.Contains(got, fake) || strings.Contains(strings.ToLower(got), fmt.Sprintf("%x", fake)) {
				t.Errorf("%s with %s printed the secret", name, verb)
			}
		}
	}
}

func TestLoggersNeverPrintTheValue(t *testing.T) {
	var out bytes.Buffer
	log.New(&out, "", 0).Print(New(fake))
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "value", New(fake))
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "value", New(fake))
	if strings.Contains(out.String(), fake) {
		t.Error("a logger printed the secret")
	}
}

func TestEncodingFailsInsteadOfLeakingOrDestroying(t *testing.T) {
	if _, err := json.Marshal(map[string]any{"v": New(fake)}); !errors.Is(err, ErrMarshal) {
		t.Errorf("json.Marshal error = %v, want ErrMarshal", err)
	}
}

func TestRevealAndEqual(t *testing.T) {
	if got := New(fake).Reveal(); got != fake {
		t.Error("Reveal did not return the original value")
	}
	var zero Value
	if !zero.Empty() || zero.Reveal() != "" || !zero.Equal(New("")) {
		t.Error("the zero Value should behave as an empty secret")
	}
	if !New(fake).Equal(New(fake)) || New(fake).Equal(New(fake+"x")) {
		t.Error("Equal gave the wrong answer")
	}
}
