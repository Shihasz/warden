// Package classify categorizes SPDX license identifiers and expressions
// into broad classes a policy can act on: permissive, weak copyleft,
// copyleft, or unknown.
//
// Real-world license metadata is messy: deprecated identifiers
// ("GPL-3.0", "GPL-2.0+"), odd casing, and compound expressions. The
// design rule throughout is that confusion must never make a license look
// less restrictive than it is:
//
//   - anything unrecognized is Unknown, never guessed to be permissive;
//   - a restrictive license is recognized by its family (GPL, LGPL, MPL,
//     and so on) even when its exact identifier isn't in the tables;
//   - an expression that can't be parsed is classified by the most
//     restrictive license it mentions.
//
// Free-text names such as "Apache 2.0" or "BSD" are not SPDX identifiers
// and classify as Unknown; policies that care should deny that category.
package classify

import (
	"slices"
	"strings"
	"unicode"
)

// Category is a broad license classification.
type Category string

const (
	// Permissive licenses impose minimal restrictions on reuse and
	// redistribution (e.g. MIT, Apache-2.0, BSD variants).
	Permissive Category = "permissive"
	// WeakCopyleft licenses require sharing modifications to the
	// licensed component itself, but not to a larger work that merely
	// links against or uses it (e.g. LGPL, MPL-2.0).
	WeakCopyleft Category = "weak-copyleft"
	// Copyleft licenses can require derivative works, and in some cases
	// software that merely links against the component, to be distributed
	// under the same license (e.g. GPL, AGPL).
	Copyleft Category = "copyleft"
	// Unknown covers anything not recognized, including deps.dev's
	// explicit "NOASSERTION" sentinel and empty strings.
	Unknown Category = "unknown"
)

// Categories lists every category a policy or flag can name.
func Categories() []Category {
	return []Category{Permissive, WeakCopyleft, Copyleft, Unknown}
}

// Valid reports whether c is a category warden defines.
func Valid(c Category) bool {
	return slices.Contains(Categories(), c)
}

// List returns the categories as a comma-separated string, for messages.
func List() string {
	cats := Categories()
	names := make([]string, len(cats))
	for i, c := range cats {
		names[i] = string(c)
	}
	return strings.Join(names, ", ")
}

// rank orders categories by how much they should worry a policy, from
// least to most. Unknown sits above Permissive, because we can't vouch for
// something we don't recognize, but below both copyleft categories, so an
// unrecognized part of a compound license can never hide a known
// restriction in another part.
var rank = map[Category]int{
	Permissive:   0,
	Unknown:      1,
	WeakCopyleft: 2,
	Copyleft:     3,
}

func minCategory(a, b Category) Category {
	if rank[a] <= rank[b] {
		return a
	}
	return b
}

func maxCategory(a, b Category) Category {
	if rank[a] >= rank[b] {
		return a
	}
	return b
}

var permissiveIDs = []string{
	"MIT", "MIT-0", "0BSD", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause",
	"BSD-3-Clause-Clear", "BSD-4-Clause", "ISC", "Apache-1.0", "Apache-1.1",
	"Apache-2.0", "Zlib", "BSL-1.0", "Unlicense", "CC0-1.0", "CC-BY-3.0",
	"CC-BY-4.0", "WTFPL", "X11", "NCSA", "PSF-2.0", "Python-2.0", "BlueOak-1.0.0",
}

var weakCopyleftIDs = []string{
	"LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later",
	"LGPL-3.0-only", "LGPL-3.0-or-later", "MPL-1.1", "MPL-2.0", "EPL-1.0",
	"EPL-2.0", "CDDL-1.0", "CDDL-1.1", "CPL-1.0",
}

var copyleftIDs = []string{
	"GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later",
	"GPL-3.0-only", "GPL-3.0-or-later", "AGPL-1.0", "AGPL-1.0-only",
	"AGPL-1.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "OSL-3.0",
	"SSPL-1.0", "EUPL-1.1", "EUPL-1.2",
}

// byLowerID indexes the exact identifiers above, lowercased, so lookups
// ignore case.
var byLowerID = buildIndex()

func buildIndex() map[string]Category {
	idx := make(map[string]Category)
	for c, ids := range map[Category][]string{
		Permissive:   permissiveIDs,
		WeakCopyleft: weakCopyleftIDs,
		Copyleft:     copyleftIDs,
	} {
		for _, id := range ids {
			idx[strings.ToLower(id)] = c
		}
	}
	return idx
}

// families classify an identifier by its license family when the exact ID
// isn't in the tables: deprecated forms (GPL-3.0, GPL-2.0+, LGPL-2.1),
// informal forms (GPLv3), and versions or variants not listed above.
// Anything restrictive is far more likely to be one of these than to be
// permissive, so this errs toward the restrictive side.
var families = []struct {
	prefix   string
	category Category
}{
	{"agpl", Copyleft},
	{"lgpl", WeakCopyleft},
	{"gpl", Copyleft},
	{"eupl", Copyleft},
	{"osl", Copyleft},
	{"sspl", Copyleft},
	{"cc-by-sa", Copyleft},
	{"mpl", WeakCopyleft},
	{"epl", WeakCopyleft},
	{"cddl", WeakCopyleft},
	{"cpl", WeakCopyleft},
}

func familyCategory(id string) (Category, bool) {
	for _, f := range families {
		if hasFamilyPrefix(id, f.prefix) {
			return f.category, true
		}
	}
	return Unknown, false
}

// hasFamilyPrefix reports whether id (already lowercased) belongs to the
// family: the prefix must be followed by the end of the string, a hyphen,
// a digit, or "v" and a digit. That accepts "gpl-3.0", "gpl3", and
// "gplv3" but not unrelated names that merely start with the same letters
// (such as "mplus" or "gplx").
func hasFamilyPrefix(id, family string) bool {
	if !strings.HasPrefix(id, family) {
		return false
	}
	rest := id[len(family):]
	if rest == "" {
		return true
	}
	c := rest[0]
	switch {
	case c == '-' || (c >= '0' && c <= '9'):
		return true
	case c == 'v' && len(rest) > 1 && rest[1] >= '0' && rest[1] <= '9':
		return true
	}
	return false
}

// One classifies a single SPDX identifier, with no expression operators.
func One(spdxID string) Category {
	id := strings.ToLower(strings.TrimSpace(spdxID))
	switch id {
	case "", "noassertion", "none":
		return Unknown
	}
	if c, ok := byLowerID[id]; ok {
		return c
	}
	if c, ok := familyCategory(id); ok {
		return c
	}
	return Unknown
}

// Expression classifies a license string that may be a single identifier
// or an SPDX license expression: AND, OR, WITH, and parentheses, with the
// standard precedence (WITH binds tighter than AND, which binds tighter
// than OR). Operators are accepted in any case.
//
//   - OR: the licensee chooses, so the least restrictive alternative applies.
//   - AND: every part applies, so the most restrictive part applies.
//   - WITH: classified by the base license alone. An exception can change a
//     license's effective obligations (GPL's Classpath exception is the
//     classic case), and guessing at that is worse than staying
//     conservative.
//
// An expression that can't be parsed is classified by the most restrictive
// license it mentions.
func Expression(expr string) Category {
	if c, ok := parseExpression(expr); ok {
		return c
	}
	return worstMentioned(expr)
}

// Classify categorizes every license string in licenses (as returned by
// e.g. the depsdev package) and returns the single most restrictive
// category among them. A component can legitimately have more than one
// applicable license: deps.dev reports every license it detected, and all
// of them apply.
func Classify(licenses []string) Category {
	if len(licenses) == 0 {
		return Unknown
	}
	result := Expression(licenses[0])
	for _, l := range licenses[1:] {
		result = maxCategory(result, Expression(l))
	}
	return result
}

// maxDepth bounds parenthesis nesting. A pathological input fails to
// parse and falls back to worstMentioned instead of exhausting the stack.
const maxDepth = 64

type exprParser struct {
	tokens []string
	pos    int
	depth  int
}

func parseExpression(expr string) (Category, bool) {
	p := &exprParser{tokens: tokenize(expr)}
	if len(p.tokens) == 0 {
		return Unknown, false
	}
	c, ok := p.parseOr()
	if !ok || p.pos != len(p.tokens) {
		return Unknown, false
	}
	return c, true
}

func tokenize(expr string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for _, r := range expr {
		switch {
		case r == '(' || r == ')':
			flush()
			tokens = append(tokens, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}

func isOperator(tok string) bool {
	return strings.EqualFold(tok, "AND") || strings.EqualFold(tok, "OR") || strings.EqualFold(tok, "WITH")
}

func (p *exprParser) peekIs(word string) bool {
	return p.pos < len(p.tokens) && strings.EqualFold(p.tokens[p.pos], word)
}

func (p *exprParser) atIdentifier() bool {
	if p.pos >= len(p.tokens) {
		return false
	}
	tok := p.tokens[p.pos]
	return tok != "(" && tok != ")" && !isOperator(tok)
}

func (p *exprParser) parseOr() (Category, bool) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return Unknown, false
	}

	left, ok := p.parseAnd()
	if !ok {
		return Unknown, false
	}
	for p.peekIs("OR") {
		p.pos++
		right, ok := p.parseAnd()
		if !ok {
			return Unknown, false
		}
		left = minCategory(left, right)
	}
	return left, true
}

func (p *exprParser) parseAnd() (Category, bool) {
	left, ok := p.parseWith()
	if !ok {
		return Unknown, false
	}
	for p.peekIs("AND") {
		p.pos++
		right, ok := p.parseWith()
		if !ok {
			return Unknown, false
		}
		left = maxCategory(left, right)
	}
	return left, true
}

func (p *exprParser) parseWith() (Category, bool) {
	c, ok := p.parsePrimary()
	if !ok {
		return Unknown, false
	}
	if p.peekIs("WITH") {
		p.pos++
		// The exception's identifier must be present but is otherwise
		// ignored: the base license decides.
		if !p.atIdentifier() {
			return Unknown, false
		}
		p.pos++
	}
	return c, true
}

func (p *exprParser) parsePrimary() (Category, bool) {
	if p.pos >= len(p.tokens) {
		return Unknown, false
	}
	tok := p.tokens[p.pos]
	switch {
	case tok == "(":
		p.pos++
		c, ok := p.parseOr()
		if !ok || p.pos >= len(p.tokens) || p.tokens[p.pos] != ")" {
			return Unknown, false
		}
		p.pos++
		return c, true
	case tok == ")" || isOperator(tok):
		return Unknown, false
	default:
		p.pos++
		return One(tok), true
	}
}

// worstMentioned is the fallback for an expression that can't be parsed:
// it classifies by the most restrictive license mentioned anywhere in the
// text, ignoring operators and parentheses. A false alarm is acceptable
// here; a missed copyleft license is not.
func worstMentioned(expr string) Category {
	result, seen := Unknown, false
	for _, tok := range tokenize(expr) {
		if tok == "(" || tok == ")" || isOperator(tok) {
			continue
		}
		c := One(tok)
		if !seen {
			result, seen = c, true
			continue
		}
		result = maxCategory(result, c)
	}
	return result
}
