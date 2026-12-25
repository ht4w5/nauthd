package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
)

type tokenKind uint8

const (
	tokenEOF tokenKind = iota
	tokenWord
	tokenString
	tokenLParen
	tokenRParen
)

type token struct {
	kind tokenKind
	text string
	pos  int
}

func (t token) describe() string {
	switch t.kind {
	case tokenEOF:
		return "end of filter"
	case tokenString:
		return fmt.Sprintf("string %q", t.text)
	case tokenLParen:
		return "'('"
	case tokenRParen:
		return "')'"
	default:
		return fmt.Sprintf("%q", t.text)
	}
}

func lexFilter(input string) ([]token, error) {
	tokens := make([]token, 0, 16)
	for i := 0; i < len(input); {
		switch c := input[i]; c {
		case ' ', '\t', '\r', '\n':
			i++
		case '(':
			tokens = append(tokens, token{kind: tokenLParen, text: "(", pos: i})
			i++
		case ')':
			tokens = append(tokens, token{kind: tokenRParen, text: ")", pos: i})
			i++
		case '\'', '"':
			tok, next, err := lexQuoted(input, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, tok)
			i = next
		default:
			start := i
			for i < len(input) {
				ch := input[i]
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
					ch == '(' || ch == ')' || ch == '\'' || ch == '"' {
					break
				}
				i++
			}
			if i == start {
				return nil, fmt.Errorf("unexpected character %q at byte %d", input[i], i)
			}
			tokens = append(tokens, token{kind: tokenWord, text: input[start:i], pos: start})
		}
	}
	tokens = append(tokens, token{kind: tokenEOF, pos: len(input)})
	return tokens, nil
}

func lexQuoted(input string, start int) (token, int, error) {
	quote := input[start]
	i := start + 1
	var b strings.Builder
	for i < len(input) {
		ch := input[i]
		if ch == quote {
			if quote == '\'' && i+1 < len(input) && input[i+1] == '\'' {
				b.WriteByte('\'')
				i += 2
				continue
			}
			i++
			return token{kind: tokenString, text: b.String(), pos: start}, i, nil
		}
		if quote == '"' && ch == '\\' {
			i++
			if i >= len(input) {
				return token{}, 0, fmt.Errorf("unterminated escape in double-quoted string at byte %d", start)
			}
			switch input[i] {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				return token{}, 0, fmt.Errorf(
					"invalid escape \\%c in double-quoted string at byte %d",
					input[i], i-1,
				)
			}
			i++
			continue
		}
		b.WriteByte(ch)
		i++
	}
	style := "single"
	if quote == '"' {
		style = "double"
	}
	return token{}, 0, fmt.Errorf("unterminated %s-quoted string at byte %d", style, start)
}

type macroState uint8

const (
	macroUnvisited macroState = iota
	macroVisiting
	macroDone
)

type macroTable struct {
	definitions map[string]string
	compiled    map[string]expr
	state       map[string]macroState
}

func newMacroTable(definitions map[string]string) (*macroTable, error) {
	t := &macroTable{
		definitions: definitions,
		compiled:    make(map[string]expr, len(definitions)),
		state:       make(map[string]macroState, len(definitions)),
	}
	if len(definitions) == 0 {
		return t, nil
	}
	names := make([]string, 0, len(definitions))
	for name := range definitions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := validateMacroName(name); err != nil {
			return nil, fmt.Errorf("policy.filter_macros[%q]: %w", name, err)
		}
	}
	for _, name := range names {
		if _, err := t.resolve(name); err != nil {
			return nil, fmt.Errorf("policy.filter_macros[%q]: %w", name, err)
		}
	}
	return t, nil
}

func validateMacroName(name string) error {
	if name == "" {
		return fmt.Errorf("macro name must not be empty")
	}
	if isReservedFilterWord(name) {
		return fmt.Errorf("macro name %q is a reserved filter word", name)
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' {
			continue
		}
		return fmt.Errorf("macro name %q must contain only letters, digits, _, -, or .", name)
	}
	return nil
}

func isReservedFilterWord(word string) bool {
	switch word {
	case "and", "or", "not", "src", "uri", "agent", "prefix", "suffix",
		"keyword", "regex", "macro":
		return true
	default:
		return false
	}
}

func (t *macroTable) resolve(name string) (expr, error) {
	if t == nil {
		return nil, fmt.Errorf("unknown macro %q", name)
	}
	if compiled, ok := t.compiled[name]; ok {
		return compiled, nil
	}
	if t.state[name] == macroVisiting {
		return nil, fmt.Errorf("macro cycle detected at %q", name)
	}
	source, ok := t.definitions[name]
	if !ok {
		return nil, fmt.Errorf("unknown macro %q", name)
	}
	t.state[name] = macroVisiting
	compiled, err := parseFilter(source, t)
	if err != nil {
		return nil, err
	}
	t.state[name] = macroDone
	t.compiled[name] = compiled
	return compiled, nil
}

type expr interface {
	eval(client.Identity) bool
}

type orExpr struct{ left, right expr }

func (e orExpr) eval(id client.Identity) bool { return e.left.eval(id) || e.right.eval(id) }

type andExpr struct{ left, right expr }

func (e andExpr) eval(id client.Identity) bool { return e.left.eval(id) && e.right.eval(id) }

type notExpr struct{ child expr }

func (e notExpr) eval(id client.Identity) bool { return !e.child.eval(id) }

type ipExpr struct{ prefix netip.Prefix }

func (e ipExpr) eval(id client.Identity) bool {
	if !id.IP.IsValid() {
		return false
	}
	return e.prefix.Contains(id.IP.Unmap())
}

type stringField uint8

const (
	fieldURI stringField = iota + 1
	fieldAgent
)

type stringOp uint8

const (
	opPrefix stringOp = iota + 1
	opSuffix
	opKeyword
	opRegex
	opExact
)

type stringExpr struct {
	field   stringField
	op      stringOp
	literal string
	re      *regexp.Regexp
}

func (e stringExpr) eval(id client.Identity) bool {
	value := id.UserAgent
	if e.field == fieldURI {
		value = id.URI
	}
	switch e.op {
	case opExact:
		return value == e.literal
	case opPrefix:
		return strings.HasPrefix(value, e.literal)
	case opSuffix:
		return strings.HasSuffix(value, e.literal)
	case opKeyword:
		return strings.Contains(value, e.literal)
	case opRegex:
		return e.re.MatchString(value)
	default:
		return false
	}
}

type filterParser struct {
	tokens []token
	pos    int
	macros *macroTable
}

func (p *filterParser) peek() token { return p.tokens[p.pos] }

func (p *filterParser) next() token {
	tok := p.tokens[p.pos]
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return tok
}

func parseFilter(input string, macros *macroTable) (expr, error) {
	if strings.TrimSpace(input) == "" {
		return nil, fmt.Errorf("filter must not be empty")
	}
	tokens, err := lexFilter(input)
	if err != nil {
		return nil, err
	}
	p := &filterParser{tokens: tokens, macros: macros}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if tok := p.peek(); tok.kind != tokenEOF {
		return nil, fmt.Errorf("unexpected %s at byte %d", tok.describe(), tok.pos)
	}
	return node, nil
}

func (p *filterParser) parseOr() (expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokenWord && p.peek().text == "or" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = orExpr{left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseAnd() (expr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokenWord && p.peek().text == "and" {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = andExpr{left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseNot() (expr, error) {
	if p.peek().kind == tokenWord && p.peek().text == "not" {
		p.next()
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notExpr{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *filterParser) parsePrimary() (expr, error) {
	tok := p.next()
	switch tok.kind {
	case tokenLParen:
		node, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if closeTok := p.next(); closeTok.kind != tokenRParen {
			return nil, fmt.Errorf("expected ')' at byte %d, got %s", closeTok.pos, closeTok.describe())
		}
		return node, nil
	case tokenWord:
		switch tok.text {
		case "src":
			return p.parseSrcPredicate(tok.pos)
		case "uri":
			return p.parseStringPredicate(fieldURI, tok.pos)
		case "agent":
			return p.parseStringPredicate(fieldAgent, tok.pos)
		case "macro":
			nameTok := p.next()
			if nameTok.kind != tokenWord {
				return nil, fmt.Errorf(
					"expected macro name after macro at byte %d, got %s",
					tok.pos, nameTok.describe(),
				)
			}
			compiled, err := p.macros.resolve(nameTok.text)
			if err != nil {
				return nil, fmt.Errorf("%w at byte %d", err, nameTok.pos)
			}
			return compiled, nil
		default:
			return nil, fmt.Errorf("unexpected word %q at byte %d", tok.text, tok.pos)
		}
	default:
		return nil, fmt.Errorf("expected predicate at byte %d, got %s", tok.pos, tok.describe())
	}
}

func (p *filterParser) parseSrcPredicate(pos int) (expr, error) {
	tok := p.next()
	if tok.kind != tokenWord {
		return nil, fmt.Errorf("expected CIDR after src at byte %d, got %s", pos, tok.describe())
	}
	prefix, err := acl.ParsePrefix(tok.text)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q at byte %d: %w", tok.text, tok.pos, err)
	}
	return ipExpr{prefix: prefix}, nil
}

func (p *filterParser) parseStringPredicate(field stringField, pos int) (expr, error) {
	opTok := p.next()
	if opTok.kind == tokenString {
		// Direct quoted literal means exact equality: agent "BadBot/1.0".
		return stringExpr{field: field, op: opExact, literal: opTok.text}, nil
	}
	if opTok.kind != tokenWord {
		return nil, fmt.Errorf(
			"expected quoted string or string operator at byte %d, got %s",
			opTok.pos, opTok.describe(),
		)
	}
	var op stringOp
	switch opTok.text {
	case "prefix":
		op = opPrefix
	case "suffix":
		op = opSuffix
	case "keyword":
		op = opKeyword
	case "regex":
		op = opRegex
	default:
		return nil, fmt.Errorf(
			"unsupported string operator %q at byte %d (expected prefix, suffix, keyword, regex, or a quoted exact string)",
			opTok.text, opTok.pos,
		)
	}
	valTok := p.next()
	if valTok.kind != tokenString {
		return nil, fmt.Errorf(
			"expected quoted string after %s at byte %d, got %s",
			opTok.text, pos, valTok.describe(),
		)
	}
	node := stringExpr{field: field, op: op, literal: valTok.text}
	if op == opRegex {
		re, err := regexp.Compile(valTok.text)
		if err != nil {
			return nil, fmt.Errorf("invalid regex %q at byte %d: %w", valTok.text, valTok.pos, err)
		}
		node.re = re
	}
	return node, nil
}
