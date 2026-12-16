//go:build e2e

package e2e

import "testing"

// Messy but realistic license metadata, through the real binary. Every case
// that carries a denied category used to pass the gate.
func TestLicenseGate_MessyMetadata(t *testing.T) {
	cases := []struct {
		name     string
		deny     string
		licenses []string
		denied   bool
	}{
		// Deprecated and informal identifiers (all denied)
		{"deprecated GPL-2.0", "copyleft", []string{"GPL-2.0"}, true},
		{"deprecated GPL-3.0", "copyleft", []string{"GPL-3.0"}, true},
		{"deprecated GPL-2.0+", "copyleft", []string{"GPL-2.0+"}, true},
		{"deprecated GPL-3.0+", "copyleft", []string{"GPL-3.0+"}, true},
		{"deprecated AGPL-3.0", "copyleft", []string{"AGPL-3.0"}, true},
		{"deprecated AGPL-3.0+", "copyleft", []string{"AGPL-3.0+"}, true},
		{"deprecated LGPL-2.1", "weak-copyleft", []string{"LGPL-2.1"}, true},
		{"deprecated LGPL-3.0+", "weak-copyleft", []string{"LGPL-3.0+"}, true},
		{"informal GPLv3", "copyleft", []string{"GPLv3"}, true},
		{"lowercase identifier", "copyleft", []string{"gpl-3.0-only"}, true},

		// Compound expressions (denied)
		{"GPL AND (MIT OR Apache-2.0)", "copyleft", []string{"GPL-3.0-only AND (MIT OR Apache-2.0)"}, true},
		{"GPL AND an unrecognized license", "copyleft", []string{"GPL-3.0-only AND LicenseRef-custom"}, true},
		{"malformed but mentions GPL", "copyleft", []string{"GPL-3.0-only AND"}, true},
		{"separate entries, one deprecated GPL", "copyleft", []string{"MIT", "GPL-3.0"}, true},

		// Controls: legitimately fine, and must not be over-blocked
		{"MIT AND (Apache-2.0 OR GPL)", "copyleft", []string{"MIT AND (Apache-2.0 OR GPL-3.0-only)"}, false},
		{"(GPL OR MIT) AND BSD", "copyleft", []string{"(GPL-3.0-only OR MIT) AND BSD-3-Clause"}, false},
		{"GPL OR (MIT AND BSD)", "copyleft", []string{"GPL-3.0-only OR (MIT AND BSD-3-Clause)"}, false},
		{"lowercase operators", "copyleft", []string{"mit or gpl-3.0-only"}, false},
		{"permissive entries", "copyleft, weak-copyleft, unknown", []string{"MIT", "Apache-2.0"}, false},

		// A lookalike name is unknown. It is neither copyleft nor free.
		{"lookalike is not copyleft", "copyleft", []string{"MPLUS"}, false},
		{"lookalike is unknown", "unknown", []string{"MPLUS"}, true},
		{"MIT OR unrecognized is permissive", "copyleft, weak-copyleft, unknown", []string{"MIT OR LicenseRef-custom"}, false},
		{"MIT AND unrecognized is unknown", "unknown", []string{"MIT AND LicenseRef-custom"}, true},
		{"GPL OR unrecognized is unknown, not copyleft", "copyleft", []string{"GPL-3.0-only OR LicenseRef-custom"}, false},
		{"GPL OR unrecognized is unknown", "unknown", []string{"GPL-3.0-only OR LicenseRef-custom"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := licenseLab(t, tc.deny, tc.licenses...)
			gate := l.gate(t, "policy.yaml")
			if gate.Passed == tc.denied {
				t.Fatalf("licenses %q under deny [%s]: passed = %v, want denied = %v; violations: %+v", tc.licenses, tc.deny, gate.Passed, tc.denied, gate.Violations)
			}
			if tc.denied {
				requireDeniedOnlyVulnlib(t, gate)
			}
		})
	}
}
