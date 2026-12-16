package classify

import (
	"strings"
	"testing"
)

func TestOne_NormalizesAndFallsBackByFamily(t *testing.T) {
	cases := map[string]Category{
		// Deprecated and informal forms of copyleft licenses
		"GPL-2.0": Copyleft, "GPL-3.0": Copyleft, "GPL-2.0+": Copyleft, "GPL-3.0+": Copyleft,
		"AGPL-3.0": Copyleft, "AGPL-3.0+": Copyleft, "GPLv3": Copyleft, "GPLv2+": Copyleft,
		"GPL": Copyleft, "GPL-2.0-with-classpath-exception": Copyleft,
		"EUPL-1.2": Copyleft, "CC-BY-SA-4.0": Copyleft, "OSL-3.0": Copyleft,
		"LGPL-2.1": WeakCopyleft, "LGPL-3.0+": WeakCopyleft, "LGPLv3": WeakCopyleft,
		"MPL-2.0-no-copyleft-exception": WeakCopyleft, "EPL-2.0": WeakCopyleft, "CDDL-1.1": WeakCopyleft,
		// Case and whitespace don't matter
		"gpl-3.0-only": Copyleft, "mit": Permissive, "apache-2.0": Permissive, "  MIT  ": Permissive,
		// Names that only look like a family must not be treated as one
		"MPLUS": Unknown, "gplx": Unknown, "gplvX": Unknown, "cplx": Unknown, "eplus": Unknown,
		"LicenseRef-GPL-3.0": Unknown, "Custom-License-1.0": Unknown,
		// Sentinels
		"": Unknown, "NOASSERTION": Unknown, "NONE": Unknown, "non-standard": Unknown,
	}
	for id, want := range cases {
		if got := One(id); got != want {
			t.Errorf("One(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestExpression_Grammar(t *testing.T) {
	cases := map[string]Category{
		"MIT OR Apache-2.0":  Permissive,
		"MIT AND Apache-2.0": Permissive,

		// OR: the licensee chooses the least restrictive; AND: all apply
		"GPL-3.0-only OR MIT":  Permissive,
		"GPL-3.0-only AND MIT": Copyleft,

		// Parentheses decide the grouping
		"GPL-3.0-only AND (MIT OR Apache-2.0)":   Copyleft,
		"(GPL-3.0-only OR MIT) AND BSD-3-Clause": Permissive,
		"GPL-3.0-only OR (MIT AND BSD-3-Clause)": Permissive,
		"MIT AND (Apache-2.0 OR GPL-3.0-only)":   Permissive,

		// AND binds tighter than OR
		"MIT OR Apache-2.0 AND GPL-3.0-only": Permissive, // MIT OR (Apache AND GPL)
		"GPL-3.0-only AND MIT OR Apache-2.0": Permissive, // (GPL AND MIT) OR Apache

		// WITH binds tightest, and is classified by the base license
		"GPL-2.0-only WITH Classpath-exception-2.0":         Copyleft,
		"GPL-2.0-only WITH Classpath-exception-2.0 OR MIT":  Permissive,
		"MIT AND GPL-2.0-only WITH Classpath-exception-2.0": Copyleft,

		// An unrecognized part never hides a known restriction, and never
		// passes for permissive
		"GPL-3.0-only AND LicenseRef-custom":  Copyleft,
		"LGPL-2.1-only AND LicenseRef-custom": WeakCopyleft,
		"MIT AND LicenseRef-custom":           Unknown,
		"GPL-3.0-only OR LicenseRef-custom":   Unknown,
		"MIT OR LicenseRef-custom":            Permissive,

		// Operators in any case, any whitespace, redundant parentheses
		"mit or gpl-3.0-only": Permissive,
		"  ( MIT )  ":         Permissive,
		"(((MIT)))":           Permissive,
		"MIT\tOR\nApache-2.0": Permissive,
		"GPL-3.0+ AND MIT":    Copyleft,
	}
	for expr, want := range cases {
		if got := Expression(expr); got != want {
			t.Errorf("Expression(%q) = %q, want %q", expr, got, want)
		}
	}
}

// Text that isn't a valid expression is classified by the most restrictive
// license it mentions.
func TestExpression_MalformedFallsBackToTheMostRestrictiveMention(t *testing.T) {
	cases := map[string]Category{
		"GPL-3.0-only AND":        Copyleft,
		"(GPL-3.0-only AND MIT":   Copyleft,
		"GPL-3.0-only AND MIT)":   Copyleft,
		"GPL-3.0-only MIT":        Copyleft,
		"GPL-3.0-only WITH":       Copyleft,
		"() GPL-3.0-only":         Copyleft,
		"MIT or GPL-3.0 licensed": Copyleft,
		"MIT OR":                  Permissive,
		"see LICENSE file":        Unknown,
		"AND":                     Unknown,
		"":                        Unknown,
	}
	for expr, want := range cases {
		if got := Expression(expr); got != want {
			t.Errorf("Expression(%q) = %q, want %q", expr, got, want)
		}
	}
}

func TestExpression_DeepNestingDoesNotCrash(t *testing.T) {
	for _, depth := range []int{10, 63, 64, 65, 200, 5000} {
		expr := strings.Repeat("(", depth) + "GPL-3.0-only" + strings.Repeat(")", depth)
		if got := Expression(expr); got != Copyleft {
			t.Errorf("depth %d: Expression() = %q, want %q", depth, got, Copyleft)
		}
	}
}

func TestClassify_UnknownNeverHidesARestriction(t *testing.T) {
	cases := []struct {
		licenses []string
		want     Category
	}{
		{[]string{"MIT", "GPL-3.0"}, Copyleft},
		{[]string{"GPL-3.0-only", "LicenseRef-custom"}, Copyleft},
		{[]string{"LGPL-2.1", "LicenseRef-custom"}, WeakCopyleft},
		{[]string{"MIT", "LicenseRef-custom"}, Unknown},
		{[]string{"MIT OR GPL-3.0-only", "Apache-2.0"}, Permissive},
		{[]string{"MIT OR GPL-3.0-only", "GPL-2.0+"}, Copyleft},
		{[]string{}, Unknown},
	}
	for _, tc := range cases {
		if got := Classify(tc.licenses); got != tc.want {
			t.Errorf("Classify(%q) = %q, want %q", tc.licenses, got, tc.want)
		}
	}
}
