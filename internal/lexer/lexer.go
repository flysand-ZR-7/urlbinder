// Package lexer scans JavaScript/TypeScript/JSON source and extracts string
// literals, template literals, simple '+' string concatenations, and
// sourceMappingURL directives while ignoring comments and regex literals.
package lexer

import (
	"strings"
	"unicode/utf16"
)

// Result holds raw extracted strings and source map directives from a JS body.
type Result struct {
	Strings    []string
	SourceMaps []string
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || (c|32 >= 'a' && c|32 <= 'z')
}

func isIdent(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) rune {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0')
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10
	default:
		return rune(c-'A') + 10
	}
}

var regexAfterWord = map[string]bool{
	"return":     true,
	"typeof":     true,
	"case":       true,
	"do":         true,
	"else":       true,
	"in":         true,
	"of":         true,
	"new":        true,
	"delete":     true,
	"void":       true,
	"throw":      true,
	"instanceof": true,
	"yield":      true,
	"await":      true,
}

type chainPart struct {
	text    string
	dynamic bool
}

type concatChain struct {
	parts     []chainPart
	hasString bool
	sawPlus   bool
	awaiting  bool // true immediately after binary '+'
}

func (cc *concatChain) reset() {
	cc.parts = cc.parts[:0]
	cc.hasString = false
	cc.sawPlus = false
	cc.awaiting = false
}

func (cc *concatChain) addLiteral(s string) {
	cc.parts = append(cc.parts, chainPart{text: s})
	cc.hasString = true
	cc.awaiting = false
}

func (cc *concatChain) addDynamic() {
	// Collapse consecutive dynamic placeholders.
	if len(cc.parts) > 0 && cc.parts[len(cc.parts)-1].dynamic {
		cc.awaiting = false
		return
	}
	cc.parts = append(cc.parts, chainPart{dynamic: true})
	cc.awaiting = false
}

type scanner struct {
	src        string
	out        []string
	sourceMaps []string
}

// Scan lexes JS source code and returns extracted string candidates and
// any sourceMappingURL comment targets.
func Scan(src string) Result {
	sc := &scanner{src: src}
	sc.code(0, false, 0)
	return Result{
		Strings:    sc.out,
		SourceMaps: sc.sourceMaps,
	}
}

func (sc *scanner) flushChain(cc *concatChain) {
	if !cc.hasString || len(cc.parts) == 0 {
		cc.reset()
		return
	}
	if !cc.sawPlus || len(cc.parts) == 1 {
		for _, p := range cc.parts {
			if !p.dynamic {
				sc.out = append(sc.out, p.text)
			}
		}
		cc.reset()
		return
	}

	// Build joined representation of the '+' expression.
	var joined strings.Builder
	for _, p := range cc.parts {
		if p.dynamic {
			joined.WriteString("{param}")
		} else {
			joined.WriteString(p.text)
		}
	}
	full := joined.String()

	// Check whether the joined expression contains whitespace (e.g.
	// "Fetching " + "/api/v1/users"). If so, fall back to individual literals
	// so real endpoints inside log/message concatenations are never lost.
	if strings.ContainsAny(full, " \t\n\r") {
		for _, p := range cc.parts {
			if !p.dynamic && p.text != "" {
				sc.out = append(sc.out, p.text)
			}
		}
		cc.reset()
		return
	}

	// Handle leading dynamic base/prefix patterns like:
	//   e.p + "assets/chunk.js"      -> "assets/chunk.js"
	//   baseUrl + "/api/v1/users"    -> "/api/v1/users"
	//   baseUrl + "/users/" + id     -> "/users/{param}"
	if cc.parts[0].dynamic && len(cc.parts) >= 2 {
		stripped := strings.TrimPrefix(full, "{param}")
		if stripped != "" {
			sc.out = append(sc.out, stripped)
		}
		// If a single literal part is itself a full URL, preserve it as well.
		for _, p := range cc.parts {
			if !p.dynamic && (strings.Contains(p.text, "://") || strings.HasPrefix(p.text, "//")) {
				sc.out = append(sc.out, p.text)
			}
		}
		cc.reset()
		return
	}

	sc.out = append(sc.out, full)
	cc.reset()
}

// code scans JS starting at i; inside a template ${...} expression it returns
// at the matching closing brace.
func (sc *scanner) code(i int, inExpr bool, depth int) int {
	s := sc.src
	regexOK := true
	prevDot := false
	lastValue := false // true if the last token could be the LHS of binary '+'
	braces := 0
	lastWord := ""
	var parens []bool // true = paren belongs to if/while/for/with
	var chain concatChain

	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
			continue

		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			start := i + 2
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
			sc.checkSourceMapComment(s[start:i])
			continue

		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			start := i + 2
			if e := strings.Index(s[start:], "*/"); e >= 0 {
				sc.checkSourceMapComment(s[start : start+e])
				i = start + e + 2
			} else {
				i = len(s)
			}
			continue

		case c == '"' || c == '\'':
			val, next := sc.quoted(i)
			i = next
			if val != nil {
				if chain.awaiting {
					chain.addLiteral(*val)
				} else {
					sc.flushChain(&chain)
					chain.addLiteral(*val)
				}
			} else {
				sc.flushChain(&chain)
			}
			regexOK = false
			prevDot = false
			lastValue = true
			lastWord = ""

		case c == '`':
			val, next := sc.template(i+1, depth)
			i = next
			if chain.awaiting {
				chain.addLiteral(val)
			} else {
				sc.flushChain(&chain)
				chain.addLiteral(val)
			}
			regexOK = false
			prevDot = false
			lastValue = true
			lastWord = ""

		case c == '/' && regexOK:
			sc.flushChain(&chain)
			if e := skipRegex(s, i); e > 0 {
				i = e
				regexOK = false
				lastValue = true
			} else {
				i++
				regexOK = true
				lastValue = false
			}
			prevDot = false
			lastWord = ""

		case c == '+' && (i+1 >= len(s) || (s[i+1] != '+' && s[i+1] != '=')):
			if lastValue {
				if len(chain.parts) == 0 {
					chain.addDynamic()
				}
				chain.sawPlus = true
				chain.awaiting = true
			} else {
				sc.flushChain(&chain)
			}
			regexOK = true
			prevDot = false
			lastValue = false
			lastWord = ""
			i++

		case (c == '+' || c == '-') && i+1 < len(s) && s[i+1] == c:
			// ++ / -- keep regexOK state, end any string concat
			sc.flushChain(&chain)
			prevDot = false
			lastWord = ""
			i += 2

		case isIdent(c):
			j := i
			for j < len(s) && isIdent(s[j]) {
				j++
			}
			word := s[i:j]
			isKeyword := !prevDot && regexAfterWord[word]
			if chain.awaiting {
				if !isKeyword {
					chain.addDynamic()
				} else {
					sc.flushChain(&chain)
				}
			} else if !prevDot {
				// Starting a brand new expression, flush previous literal chain.
				sc.flushChain(&chain)
			}
			lastWord = word
			regexOK = isKeyword
			prevDot = false
			lastValue = !isKeyword
			i = j
			continue

		case c == '.':
			// Member access continues the current dynamic operand (e.g. a.b.c + "/x")
			// only if the chain is not holding a standalone string awaiting nothing
			// (e.g. "/api/".concat(...)).
			if len(chain.parts) > 0 && !chain.parts[len(chain.parts)-1].dynamic {
				sc.flushChain(&chain)
			}
			prevDot = true
			regexOK = false
			lastValue = false
			lastWord = ""
			i++

		case c == '(':
			// If we are inside a concatenation chain and just saw an identifier
			// like encodeURIComponent(id), keep the dynamic placeholder by scanning
			// arguments recursively in an inner pass.
			isCtrl := !prevDot && (lastWord == "if" || lastWord == "while" || lastWord == "for" || lastWord == "with")
			if chain.sawPlus && len(chain.parts) > 0 && chain.parts[len(chain.parts)-1].dynamic && !chain.awaiting && !isCtrl {
				// Scan balanced call arguments without breaking the outer chain.
				i = sc.skipBalanced(i, '(', ')', depth)
				regexOK = false
				prevDot = false
				lastValue = true
				lastWord = ""
				continue
			}
			sc.flushChain(&chain)
			parens = append(parens, isCtrl)
			regexOK = true
			prevDot = false
			lastValue = false
			lastWord = ""
			i++

		case c == ')':
			sc.flushChain(&chain)
			regexOK = false
			if n := len(parens); n > 0 {
				regexOK = parens[n-1]
				parens = parens[:n-1]
			}
			prevDot = false
			lastValue = !regexOK
			lastWord = ""
			i++

		case c == '[':
			if chain.sawPlus && len(chain.parts) > 0 && chain.parts[len(chain.parts)-1].dynamic && !chain.awaiting {
				i = sc.skipBalanced(i, '[', ']', depth)
				regexOK = false
				prevDot = false
				lastValue = true
				lastWord = ""
				continue
			}
			sc.flushChain(&chain)
			regexOK = true
			prevDot = false
			lastValue = false
			lastWord = ""
			i++

		case c == ']':
			sc.flushChain(&chain)
			regexOK = false
			prevDot = false
			lastValue = true
			lastWord = ""
			i++

		case c == '{':
			sc.flushChain(&chain)
			braces++
			regexOK = true
			prevDot = false
			lastValue = false
			lastWord = ""
			i++

		case c == '}':
			sc.flushChain(&chain)
			if inExpr && braces == 0 {
				return i + 1
			}
			if braces > 0 {
				braces--
			}
			regexOK = true
			prevDot = false
			lastValue = false
			lastWord = ""
			i++

		default:
			sc.flushChain(&chain)
			regexOK = true
			prevDot = false
			lastValue = false
			lastWord = ""
			i++
		}
	}
	sc.flushChain(&chain)
	return i
}

// skipBalanced scans inside a balanced (...) or [...] expression (e.g. function
// call or index expression inside a '+' chain) so nested strings are extracted
// while returning the index after the matching closer.
func (sc *scanner) skipBalanced(i int, openCh, closeCh byte, depth int) int {
	if depth > 50 {
		return i + 1
	}
	s := sc.src
	level := 1
	j := i + 1
	regexOK := true
	for j < len(s) && level > 0 {
		c := s[j]
		switch {
		case c == '/' && j+1 < len(s) && s[j+1] == '/':
			for j < len(s) && s[j] != '\n' && s[j] != '\r' {
				j++
			}
		case c == '/' && j+1 < len(s) && s[j+1] == '*':
			if e := strings.Index(s[j+2:], "*/"); e >= 0 {
				j += e + 4
			} else {
				return len(s)
			}
		case c == '"' || c == '\'':
			val, next := sc.quoted(j)
			if val != nil {
				sc.out = append(sc.out, *val)
			}
			j = next
			regexOK = false
		case c == '`':
			val, next := sc.template(j+1, depth+1)
			sc.out = append(sc.out, val)
			j = next
			regexOK = false
		case c == '/' && regexOK:
			if e := skipRegex(s, j); e > 0 {
				j = e
				regexOK = false
			} else {
				j++
			}
		case c == openCh:
			level++
			regexOK = true
			j++
		case c == closeCh:
			level--
			regexOK = false
			j++
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			j++
		default:
			regexOK = !isIdent(c) && c != ')' && c != ']'
			j++
		}
	}
	return j
}

func (sc *scanner) checkSourceMapComment(comment string) {
	trimmed := strings.TrimSpace(comment)
	if len(trimmed) < 2 {
		return
	}
	if trimmed[0] != '#' && trimmed[0] != '@' {
		return
	}
	rest := strings.TrimSpace(trimmed[1:])
	const prefix = "sourceMappingURL="
	if !strings.HasPrefix(rest, prefix) {
		return
	}
	target := strings.TrimSpace(rest[len(prefix):])
	if target == "" {
		return
	}
	// Strip any trailing whitespace or stray tokens on the directive line.
	if idx := strings.IndexAny(target, " \t\r\n"); idx >= 0 {
		target = target[:idx]
	}
	if target != "" {
		sc.sourceMaps = append(sc.sourceMaps, target)
	}
}

func skipRegex(s string, i int) int {
	class := false
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			if j+1 >= len(s) || s[j+1] == '\n' || s[j+1] == '\r' {
				return -1
			}
			j++
		case '\n', '\r':
			return -1
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return j + 1
			}
		}
	}
	return -1
}

func (sc *scanner) quoted(i int) (*string, int) {
	s, q := sc.src, sc.src[i]
	var b strings.Builder
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case q:
			val := b.String()
			return &val, j + 1
		case '\n', '\r':
			return nil, i + 1
		case '\\':
			j = unescape(s, j, &b)
		default:
			b.WriteByte(s[j])
		}
	}
	return nil, i + 1
}

func (sc *scanner) template(i, depth int) (string, int) {
	s := sc.src
	var b strings.Builder
	for i < len(s) {
		switch {
		case s[i] == '`':
			return b.String(), i + 1
		case s[i] == '\\':
			i = unescape(s, i, &b) + 1
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '{' && depth < 50:
			b.WriteString("{param}")
			i = sc.code(i+2, true, depth+1)
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String(), i
}

// unescape handles JS escapes (\/ \xNN \uNNNN \u{...} line continuations)
// without regex or per-call map allocations. Returns the index of the last
// byte consumed.
func unescape(s string, j int, b *strings.Builder) int {
	if j+1 >= len(s) {
		return j
	}
	c := s[j+1]
	switch c {
	case '\n':
		// Line continuation produces nothing.
		return j + 1
	case '\r':
		if j+2 < len(s) && s[j+2] == '\n' {
			return j + 2
		}
		return j + 1
	case 'x':
		if j+3 < len(s) && isHex(s[j+2]) && isHex(s[j+3]) {
			r := (hexVal(s[j+2]) << 4) | hexVal(s[j+3])
			b.WriteRune(r)
			return j + 3
		}
		b.WriteByte('x')
		return j + 1
	case 'u':
		if j+2 < len(s) && s[j+2] == '{' {
			// ES6 \u{XXXXX}
			end := j + 3
			var r rune
			digits := 0
			for end < len(s) && s[end] != '}' && digits < 6 {
				if !isHex(s[end]) {
					digits = 0
					break
				}
				r = (r << 4) | hexVal(s[end])
				end++
				digits++
			}
			if digits > 0 && end < len(s) && s[end] == '}' && r <= 0x10FFFF {
				b.WriteRune(r)
				return end
			}
		}
		if j+5 < len(s) && isHex(s[j+2]) && isHex(s[j+3]) && isHex(s[j+4]) && isHex(s[j+5]) {
			r := (hexVal(s[j+2]) << 12) | (hexVal(s[j+3]) << 8) | (hexVal(s[j+4]) << 4) | hexVal(s[j+5])
			// Decode UTF-16 surrogate pair if immediately followed by low surrogate.
			if utf16.IsSurrogate(r) && j+11 < len(s) && s[j+6] == '\\' && s[j+7] == 'u' &&
				isHex(s[j+8]) && isHex(s[j+9]) && isHex(s[j+10]) && isHex(s[j+11]) {
				r2 := (hexVal(s[j+8]) << 12) | (hexVal(s[j+9]) << 8) | (hexVal(s[j+10]) << 4) | hexVal(s[j+11])
				b.WriteRune(utf16.DecodeRune(r, r2))
				return j + 11
			}
			b.WriteRune(r)
			return j + 5
		}
		b.WriteByte('u')
		return j + 1
	case 'n', 't', 'r', 'f', 'v', 'b', '0':
		b.WriteByte(' ')
		return j + 1
	default:
		b.WriteByte(c)
		return j + 1
	}
}
