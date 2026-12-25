// Package dotenv reads and writes .env files.
//
// There is no formal standard for .env files, and tools disagree about edge
// cases. Where a line could be read in more than one way, Parse keeps the
// whole text and adds a warning, because silently cutting a secret short is
// worse than asking the user to look. Errors and warnings give line numbers
// and variable names, never values.
package dotenv

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

// Entry is one variable from a .env file.
type Entry struct {
	Key   string
	Value secret.Value
	Line  int
}

// File is the result of parsing a .env file.
type File struct {
	// Entries holds each variable once, in the order it first appeared.
	Entries []Entry
	// Warnings describe lines the user should check. They contain no values.
	Warnings []string
}

// SyntaxError reports a line that cannot be parsed. It never quotes the line.
type SyntaxError struct {
	Line   int
	Reason string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Reason) }

// ValidKey reports whether key is a portable environment variable name.
func ValidKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		if !isKeyByte(key[i], i == 0) {
			return false
		}
	}
	return true
}

func isKeyByte(c byte, first bool) bool {
	switch {
	case c == '_', 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		return true
	case '0' <= c && c <= '9':
		return !first
	}
	return false
}

// Parse reads a .env file.
//
// It accepts comments, blank lines, an optional "export" prefix, unquoted
// values, and values in single quotes, double quotes or backticks. Quoted
// values may span lines. Windows line endings are read as "\n". References
// such as ${OTHER} are kept as written, not expanded.
func Parse(data []byte) (*File, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) {
		return nil, &SyntaxError{Line: 1, Reason: "the file is not UTF-8 text"}
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if i := strings.IndexByte(text, 0); i >= 0 {
		return nil, &SyntaxError{Line: 1 + strings.Count(text[:i], "\n"), Reason: "contains a NUL byte"}
	}

	p := &parser{text: text, line: 1, file: &File{}, index: map[string]int{}}
	for !p.done() {
		if err := p.statement(); err != nil {
			return nil, err
		}
	}
	return p.file, nil
}

type parser struct {
	text  string
	pos   int
	line  int
	file  *File
	index map[string]int
}

func (p *parser) done() bool { return p.pos >= len(p.text) }

func (p *parser) fail(line int, reason string) error {
	return &SyntaxError{Line: line, Reason: reason}
}

func (p *parser) warn(line int, format string, args ...any) {
	p.file.Warnings = append(p.file.Warnings, fmt.Sprintf("line %d: ", line)+fmt.Sprintf(format, args...))
}

func (p *parser) skipBlanks() {
	for !p.done() && isBlank(p.text[p.pos]) {
		p.pos++
	}
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// restOfLine consumes up to and including the next newline and returns the
// text before it.
func (p *parser) restOfLine() string {
	rest := p.text[p.pos:]
	end := strings.IndexByte(rest, '\n')
	if end < 0 {
		p.pos = len(p.text)
		return rest
	}
	p.pos += end + 1
	p.line++
	return rest[:end]
}

func (p *parser) statement() error {
	p.skipBlanks()
	if p.done() {
		return nil
	}
	if c := p.text[p.pos]; c == '\n' || c == '#' {
		p.restOfLine()
		return nil
	}

	line := p.line
	key, err := p.key()
	if err != nil {
		return err
	}
	value, err := p.value(key)
	if err != nil {
		return err
	}
	p.add(Entry{Key: key, Value: secret.New(value), Line: line})
	return nil
}

func (p *parser) key() (string, error) {
	key := p.word()
	if key == "export" && !p.done() && isBlank(p.text[p.pos]) {
		p.skipBlanks()
		key = p.word()
	}
	p.skipBlanks()
	if !ValidKey(key) || p.done() || p.text[p.pos] != '=' {
		return "", p.fail(p.line, "expected NAME=value, where NAME uses letters, digits and underscores")
	}
	p.pos++
	return key, nil
}

func (p *parser) word() string {
	start := p.pos
	for !p.done() && isKeyByte(p.text[p.pos], false) {
		p.pos++
	}
	return p.text[start:p.pos]
}

func (p *parser) value(key string) (string, error) {
	start := p.pos
	p.skipBlanks()
	if !p.done() {
		switch quote := p.text[p.pos]; quote {
		case '"', '\'', '`':
			return p.quoted(key, quote)
		}
	}
	p.pos = start
	return p.unquoted(key), nil
}

func (p *parser) unquoted(key string) string {
	line := p.line
	raw := p.restOfLine()

	// A "#" starts a comment only after a space or tab.
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && isBlank(raw[i-1]) {
			raw = raw[:i]
			break
		}
	}
	value := strings.TrimSpace(raw)
	if strings.Contains(value, "#") {
		p.warn(line, "%s contains an unquoted #, which some tools read as a comment. The whole value was kept", key)
	}
	p.warnReference(line, key, value)
	return value
}

func (p *parser) quoted(key string, quote byte) (string, error) {
	line := p.line
	p.pos++

	var b strings.Builder
	for {
		if p.done() {
			return "", p.fail(line, "the quote opened here is never closed")
		}
		c := p.text[p.pos]
		p.pos++
		if c == quote {
			break
		}
		if c == '\n' {
			p.line++
		}
		if c == '\\' && quote == '"' && !p.done() {
			if unescaped, ok := unescape(p.text[p.pos]); ok {
				b.WriteByte(unescaped)
				p.pos++
				continue
			}
		}
		b.WriteByte(c)
	}

	closing := p.line
	if rest := strings.TrimSpace(p.restOfLine()); rest != "" && rest[0] != '#' {
		return "", p.fail(closing, "unexpected text after the closing quote")
	}
	if quote != '\'' {
		p.warnReference(line, key, b.String())
	}
	return b.String(), nil
}

// unescape handles escapes inside double quotes. Any other backslash is kept.
func unescape(c byte) (byte, bool) {
	switch c {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case '"', '\\', '$', '`':
		return c, true
	}
	return 0, false
}

func (p *parser) warnReference(line int, key, value string) {
	if strings.Contains(value, "${") {
		p.warn(line, "%s refers to another variable with ${...}. It was kept as written, not expanded", key)
	}
}

func (p *parser) add(e Entry) {
	if i, seen := p.index[e.Key]; seen {
		p.warn(e.Line, "%s was already set on line %d. The later value was kept", e.Key, p.file.Entries[i].Line)
		p.file.Entries[i] = e
		return
	}
	p.index[e.Key] = len(p.file.Entries)
	p.file.Entries = append(p.file.Entries, e)
}

// Format writes entries as a .env file that Parse reads back unchanged.
func Format(entries []Entry) ([]byte, error) {
	var b bytes.Buffer
	for _, e := range entries {
		if !ValidKey(e.Key) {
			return nil, fmt.Errorf("cannot write a variable with an invalid name")
		}
		value := e.Value.Reveal()
		if strings.IndexByte(value, 0) >= 0 || !utf8.ValidString(value) {
			return nil, fmt.Errorf("%s holds data that a .env file cannot store", e.Key)
		}
		b.WriteString(e.Key)
		b.WriteByte('=')
		b.WriteString(quote(value))
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}

// quote picks the plainest form that survives a round trip. Single quotes come
// first because they are literal everywhere, including in a shell.
func quote(value string) string {
	if isPlain(value) {
		return value
	}
	if !strings.ContainsAny(value, "'\r") {
		return "'" + value + "'"
	}
	return `"` + strings.NewReplacer(
		`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`", "\n", `\n`, "\r", `\r`,
	).Replace(value) + `"`
}

func isPlain(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !isKeyByte(c, false) && !strings.ContainsRune("./:@%+,=-", rune(c)) {
			return false
		}
	}
	return true
}
