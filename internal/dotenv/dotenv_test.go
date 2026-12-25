package dotenv

import (
	"errors"
	"strings"
	"testing"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

func TestParseValues(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"plain", "K=FAKE_abc", "FAKE_abc"},
		{"empty", "K=", ""},
		{"empty with spaces", "K=   ", ""},
		{"empty double quotes", `K=""`, ""},
		{"empty single quotes", `K=''`, ""},
		{"spaces around equals", "K = FAKE_abc ", "FAKE_abc"},
		{"indented", "  K=FAKE_abc", "FAKE_abc"},
		{"export prefix", "export K=FAKE_abc", "FAKE_abc"},
		{"equals in value", "K=a=b==", "a=b=="},
		{"url with query", "K=postgres://u:p@h:5432/db?x=1&y=2", "postgres://u:p@h:5432/db?x=1&y=2"},
		{"comment after a space", "K=FAKE_abc # note", "FAKE_abc"},
		{"only a comment", "K= # note", ""},
		{"hash inside a value", "K=abc#def", "abc#def"},
		{"hash first", "K=#fff", "#fff"},
		{"hash in double quotes", `K="abc # def"`, "abc # def"},
		{"hash in single quotes", `K='abc # def' # note`, "abc # def"},
		{"apostrophe inside unquoted", "K=it's", "it's"},
		{"escapes in double quotes", `K="a\nb\tc\"d\\e\$f"`, "a\nb\tc\"d\\e$f"},
		{"unknown escape is kept", `K="a\qb"`, `a\qb`},
		{"single quotes are literal", `K='a\nb$c'`, `a\nb$c`},
		{"backticks", "K=`a \"b\" 'c'`", `a "b" 'c'`},
		{"multiline double", "K=\"-----BEGIN FAKE-----\nabc\n-----END FAKE-----\"", "-----BEGIN FAKE-----\nabc\n-----END FAKE-----"},
		{"multiline single", "K='a\nb'", "a\nb"},
		{"windows line endings", "K=FAKE_abc\r\nL=x\r\n", "FAKE_abc"},
		{"windows multiline", "K=\"a\r\nb\"\r\n", "a\nb"},
		{"byte order mark", "\xef\xbb\xbfK=FAKE_abc", "FAKE_abc"},
		{"reference is not expanded", "K=${OTHER}/x", "${OTHER}/x"},
		{"unicode", "K=héllo→", "héllo→"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse([]byte(tt.input))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(f.Entries) == 0 || f.Entries[0].Key != "K" {
				t.Fatalf("got %d entries, want K first", len(f.Entries))
			}
			if got := f.Entries[0].Value.Reveal(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseWholeFile(t *testing.T) {
	const input = "# header\n\nA=1\n  # indented comment\nexport B='two\nlines'\nexport=yes\nA=3\n"
	f, err := Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range f.Entries {
		got = append(got, e.Key+"="+e.Value.Reveal())
	}
	if want := "A=3|B=two\nlines|export=yes"; strings.Join(got, "|") != want {
		t.Errorf("got %q, want %q", strings.Join(got, "|"), want)
	}
	if f.Entries[2].Line != 7 {
		t.Errorf("line after a multiline value = %d, want 7", f.Entries[2].Line)
	}
	if len(f.Warnings) != 1 || !strings.Contains(f.Warnings[0], "already set on line 3") {
		t.Errorf("warnings = %q, want one about the duplicate", f.Warnings)
	}
}

func TestParseErrorsGiveTheLineAndNoContent(t *testing.T) {
	const fake = "FAKEsecret"
	tests := []struct {
		name  string
		input string
		line  int
	}{
		{"no equals", "A=1\n" + fake, 2},
		{"space instead of equals", "A " + fake, 1},
		{"bad name", "A=1\n\n1" + fake + "=x", 3},
		{"name with a dash", fake + "-x=1", 1},
		{"unclosed double quote", "A=1\nB=\"" + fake + "\nC=2\n", 2},
		{"unclosed single quote", "B='" + fake, 1},
		{"text after a quote", "B='a\nb' " + fake, 2},
		{"nul byte", "A=1\nB=" + fake + "\x00", 2},
		{"not utf-8", "A=" + fake + "\xff", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.input))
			var syntax *SyntaxError
			if !errors.As(err, &syntax) {
				t.Fatalf("error = %v, want a SyntaxError", err)
			}
			if syntax.Line != tt.line {
				t.Errorf("line = %d, want %d", syntax.Line, tt.line)
			}
			if strings.Contains(err.Error(), fake) {
				t.Error("the error quotes the file")
			}
		})
	}
}

func TestWarningsNameTheVariableButNotTheValue(t *testing.T) {
	f, err := Parse([]byte("K=FAKE#tail\nL=${FAKE}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Warnings) != 2 {
		t.Fatalf("got %d warnings, want 2", len(f.Warnings))
	}
	for i, key := range []string{"K", "L"} {
		if !strings.Contains(f.Warnings[i], key+" ") || strings.Contains(f.Warnings[i], "FAKE") {
			t.Errorf("warning %d is wrong: %q", i, f.Warnings[i])
		}
	}
}

func TestFormatRejectsWhatAFileCannotHold(t *testing.T) {
	for name, e := range map[string]Entry{
		"bad name": {Key: "A B", Value: secret.New("x")},
		"nul":      {Key: "A", Value: secret.New("FAKE\x00")},
		"binary":   {Key: "A", Value: secret.New("FAKE\xff")},
	} {
		if _, err := Format([]Entry{e}); err == nil {
			t.Errorf("%s: want an error", name)
		} else if strings.Contains(err.Error(), "FAKE") {
			t.Errorf("%s: the error contains the value", name)
		}
	}
}

func FuzzRoundTrip(f *testing.F) {
	for _, seed := range []string{
		"", "plain", "a b", "it's", `say "hi"`, "a\nb", "a\r\nb", "\r", "#x", " x ", `\`, `\n`, `'\`, "$HOME", "`id`", "'\"`$\\",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		out, err := Format([]Entry{{Key: "K", Value: secret.New(value)}, {Key: "Z", Value: secret.New("end")}})
		if err != nil {
			t.Skip()
		}
		got, err := Parse(out)
		if err != nil {
			t.Fatalf("Parse(Format(%q)): %v", value, err)
		}
		if len(got.Entries) != 2 || got.Entries[0].Value.Reveal() != value {
			t.Fatalf("round trip changed %q", value)
		}
	})
}
