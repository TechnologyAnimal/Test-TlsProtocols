package chain

import (
	"fmt"
	"strconv"
)

// A minimal reader for the protobuf text format as used by Chromium's
// root_store.textproto: fields (`name: scalar`, `name {…}`, `name: {…}`),
// double-quoted strings with C escapes, bare scalars and `#` comments. It is
// not a general textproto parser. The input is embedded and digest-checked, but
// the reader is still bounded and strict: anything outside this subset is an
// error, so an upstream format change fails the update's tests instead of
// being misread.

type tpField struct {
	name   string
	scalar string    // decoded value, when msg is nil
	msg    []tpField // nested message, when non-nil
	line   int
}

const tpMaxDepth = 4

func parseTextproto(data []byte) ([]tpField, error) {
	p := &tpParser{data: data, line: 1}
	fields, err := p.message(0)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.data) {
		return nil, p.errf("unexpected %q", p.data[p.pos])
	}
	return fields, nil
}

type tpParser struct {
	data []byte
	pos  int
	line int
}

func (p *tpParser) errf(format string, args ...any) error {
	return fmt.Errorf("chain: textproto line %d: %s", p.line, fmt.Sprintf(format, args...))
}

// skip passes over whitespace and comments.
func (p *tpParser) skip() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '\n':
			p.line++
			p.pos++
		case ' ', '\t', '\r':
			p.pos++
		case '#':
			for p.pos < len(p.data) && p.data[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func isIdentStart(c byte) bool { return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
func isIdent(c byte) bool      { return isIdentStart(c) || '0' <= c && c <= '9' }
func isBare(c byte) bool       { return isIdent(c) || c == '.' || c == '-' || c == '+' }

// message reads fields until '}' (depth > 0) or the end of input (depth 0).
func (p *tpParser) message(depth int) ([]tpField, error) {
	if depth > tpMaxDepth {
		return nil, p.errf("nesting deeper than %d", tpMaxDepth)
	}
	fields := []tpField{}
	for {
		p.skip()
		if p.pos == len(p.data) {
			if depth > 0 {
				return nil, p.errf("unterminated message")
			}
			return fields, nil
		}
		if p.data[p.pos] == '}' {
			if depth == 0 {
				return nil, p.errf("unbalanced '}'")
			}
			p.pos++
			return fields, nil
		}
		f, err := p.field(depth)
		if err != nil {
			return nil, err
		}
		fields = append(fields, f)
	}
}

func (p *tpParser) field(depth int) (tpField, error) {
	if !isIdentStart(p.data[p.pos]) {
		return tpField{}, p.errf("expected a field name, found %q", p.data[p.pos])
	}
	start := p.pos
	for p.pos < len(p.data) && isIdent(p.data[p.pos]) {
		p.pos++
	}
	f := tpField{name: string(p.data[start:p.pos]), line: p.line}
	p.skip()
	colon := p.pos < len(p.data) && p.data[p.pos] == ':'
	if colon {
		p.pos++
		p.skip()
	}
	if p.pos == len(p.data) {
		return tpField{}, p.errf("field %s has no value", f.name)
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		p.pos++
		msg, err := p.message(depth + 1)
		if err != nil {
			return tpField{}, err
		}
		f.msg = msg
	case !colon:
		return tpField{}, p.errf("expected ':' or '{' after %s", f.name)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return tpField{}, err
		}
		f.scalar = s
	case isBare(c):
		start := p.pos
		for p.pos < len(p.data) && isBare(p.data[p.pos]) {
			p.pos++
		}
		f.scalar = string(p.data[start:p.pos])
	default:
		return tpField{}, p.errf("unexpected %q in the value of %s", c, f.name)
	}
	return f, nil
}

// str reads one double-quoted string and decodes its escapes.
func (p *tpParser) str() (string, error) {
	start := p.pos
	p.pos++ // opening quote
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '\\':
			p.pos += 2
			continue
		case '\n':
			return "", p.errf("newline in string")
		case '"':
			p.pos++
			s, err := strconv.Unquote(string(p.data[start:p.pos]))
			if err != nil {
				return "", p.errf("bad string: %v", err)
			}
			return s, nil
		}
		p.pos++
	}
	return "", p.errf("unterminated string")
}
