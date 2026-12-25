package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/ht4w5/nauthd/internal/domain/acl"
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
		case '\'':
			start := i
			i++
			var b strings.Builder
			closed := false
			for i < len(input) {
				if input[i] == '\'' {
					if i+1 < len(input) && input[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated single-quoted string at byte %d", start)
			}
			tokens = append(tokens, token{kind: tokenString, text: b.String(), pos: start})
		case '"':
			start := i
			i++
			var b strings.Builder
			closed := false
			for i < len(input) {
				ch := input[i]
				if ch == '"' {
					i++
					closed = true
					break
				}
				if ch == '\\' {
					i++
					if i >= len(input) {
						return nil, fmt.Errorf("unterminated escape in double-quoted string at byte %d", start)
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
						return nil, fmt.Errorf(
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
			if !closed {
				return nil, fmt.Errorf("unterminated double-quoted string at byte %d", start)
			}
			tokens = append(tokens, token{kind: tokenString, text: b.String(), pos: start})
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

type expr interface {
	eval(Request) bool
}

type orExpr struct{ left, right expr }

func (e orExpr) eval(req Request) bool { return e.left.eval(req) || e.right.eval(req) }

type andExpr struct{ left, right expr }

func (e andExpr) eval(req Request) bool { return e.left.eval(req) && e.right.eval(req) }

type notExpr struct{ child expr }

func (e notExpr) eval(req Request) bool { return !e.child.eval(req) }

type ipExpr struct{ prefix netip.Prefix }

func (e ipExpr) eval(req Request) bool {
	if !req.IP.IsValid() {
		return false
	}
	return e.prefix.Contains(req.IP.Unmap())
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
)

type stringExpr struct {
	field   stringField
	op      stringOp
	literal string
	re      *regexp.Regexp
}

func (e stringExpr) eval(req Request) bool {
	value := req.Agent
	if e.field == fieldURI {
		value = req.URI
	}
	switch e.op {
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
}

func (p *filterParser) peek() token { return p.tokens[p.pos] }

func (p *filterParser) next() token {
	tok := p.tokens[p.pos]
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return tok
}

func parseFilter(input string) (expr, error) {
	if strings.TrimSpace(input) == "" {
		return nil, fmt.Errorf("filter must not be empty")
	}
	tokens, err := lexFilter(input)
	if err != nil {
		return nil, err
	}
	p := &filterParser{tokens: tokens}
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
		default:
			return nil, fmt.Errorf("unexpected word %q at byte %d", tok.text, tok.pos)
		}
	default:
		return nil, fmt.Errorf("expected predicate at byte %d, got %s", tok.pos, tok.describe())
	}
}

func (p *filterParser) parseSrcPredicate(pos int) (expr, error) {
	tok := p.next()
	if tok.kind != tokenWord && tok.kind != tokenString {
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
	if opTok.kind != tokenWord {
		return nil, fmt.Errorf("expected string operator at byte %d, got %s", opTok.pos, opTok.describe())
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
			"unsupported string operator %q at byte %d (expected prefix, suffix, keyword, or regex)",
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
