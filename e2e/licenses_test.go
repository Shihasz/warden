//go:build e2e

package e2e

import (
	"testing"
)

// licenseLab returns a lab over the go-vuln project, under a policy that
// denies the given categories (e.g. "copyleft, weak-copyleft"). vulnlib
// reports the given licenses; with none, deps.dev has no data for it. The
// other dependency is always MIT.
func licenseLab(t *testing.T, deny string, vulnlibLicenses ...string) *lab {
	t.Helper()
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.writeFile(t, "policy.yaml", "version: 1\nlicenses:\n  denyCategories: ["+deny+"]\n")
	if len(vulnlibLicenses) > 0 {
		l.DepsDev.Licenses("go", "github.com/example/vulnlib", "v1.0.0", vulnlibLicenses...)
	}
	l.DepsDev.Licenses("go", "github.com/example/safelib", "v1.5.0", "MIT")
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")
	return l
}

const vulnlibSubject = "github.com/example/vulnlib@v1.0.0"

// requireDeniedOnlyVulnlib checks the gate failed for exactly one reason:
// vulnlib's license. In particular, nothing may be reported as unchecked.
func requireDeniedOnlyVulnlib(t *testing.T, gate gateResult) {
	t.Helper()
	if gate.Passed || len(gate.Violations) != 1 {
		t.Fatalf("got %+v, want exactly one violation", gate)
	}
	if v := gate.Violations[0]; v.Rule != "license" || v.Subject != vulnlibSubject {
		t.Errorf("violation = %+v, want a license violation for %s", v, vulnlibSubject)
	}
}

type dep struct{ name, version, license string }

// The lookup must reach deps.dev under the name deps.dev expects. The mock
// decodes the percent-encoded path exactly as the real API does, so an
// escaping mistake (scoped npm names, Go module paths) turns into a 404,
// an "unknown" license, and a failure here.
func TestLicenseGate_EachEcosystem(t *testing.T) {
	cases := []struct {
		name     string
		project  string
		sbomArgs []string
		system   string
		deps     []dep
		denied   string
	}{
		{
			name: "go module path", project: "go-vuln", system: "go",
			sbomArgs: []string{"--go-mod", "go.mod", "--go-sum", "go.sum"},
			deps:     []dep{{"github.com/example/vulnlib", "v1.0.0", "GPL-3.0-only"}, {"github.com/example/safelib", "v1.5.0", "MIT"}},
			denied:   "github.com/example/vulnlib@v1.0.0",
		},
		{
			name: "npm scoped package", project: "npm-vuln", system: "npm",
			sbomArgs: []string{"--npm-lock", "package-lock.json"},
			deps:     []dep{{"vulnpkg", "1.0.0", "MIT"}, {"@scope/vulnscoped", "2.0.0", "GPL-3.0-only"}, {"safepkg", "3.1.0", "MIT"}},
			denied:   "@scope/vulnscoped@2.0.0",
		},
		{
			name: "pip name that needs normalizing", project: "pip-vuln", system: "pypi",
			sbomArgs: []string{"--pip-requirements", "requirements.txt"},
			deps:     []dep{{"vulnpy", "1.0.0", "MIT"}, {"flask-vuln", "2.0.0", "GPL-3.0-only"}, {"safepy", "3.0.0", "MIT"}},
			denied:   "flask-vuln@2.0.0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			l.useProject(t, tc.project)
			l.writeFile(t, "policy.yaml", licensePolicy)
			for _, d := range tc.deps {
				l.DepsDev.Licenses(tc.system, d.name, d.version, d.license)
			}
			l.generateSBOM(t, tc.sbomArgs...)

			gate := l.gate(t, "policy.yaml")
			if gate.Passed || len(gate.Violations) != 1 {
				t.Fatalf("got %+v, want exactly one violation", gate)
			}
			if v := gate.Violations[0]; v.Rule != "license" || v.Subject != tc.denied {
				t.Errorf("violation = %+v, want a license violation for %s", v, tc.denied)
			}
			if got := l.DepsDev.log.count(); got != len(tc.deps) {
				t.Errorf("deps.dev received %d lookups, want one per dependency (%d)", got, len(tc.deps))
			}
		})
	}
}

func TestLicenseGate_CategoryMatrix(t *testing.T) {
	const all = "copyleft, weak-copyleft, unknown"
	cases := []struct {
		name     string
		licenses []string // what deps.dev reports; none means it has no data
		deny     string
		denied   bool
	}{
		{"permissive is never denied", []string{"MIT"}, all, false},
		{"two permissive licenses", []string{"MIT", "Apache-2.0"}, all, false},
		{"weak copyleft under a copyleft-only policy", []string{"LGPL-2.1-only"}, "copyleft", false},
		{"weak copyleft under a weak-copyleft policy", []string{"LGPL-2.1-only"}, "weak-copyleft", true},
		{"MPL-2.0 is weak copyleft", []string{"MPL-2.0"}, "weak-copyleft", true},
		{"copyleft under a weak-copyleft-only policy", []string{"GPL-3.0-only"}, "weak-copyleft", false},
		{"copyleft under a copyleft policy", []string{"GPL-3.0-only"}, "copyleft", true},
		{"AGPL is copyleft", []string{"AGPL-3.0-only"}, "copyleft", true},
		{"separate entries: the most restrictive applies", []string{"MIT", "LGPL-2.1-only"}, "weak-copyleft", true},
		{"NOASSERTION is allowed unless unknown is denied", []string{"NOASSERTION"}, "copyleft", false},
		{"NOASSERTION is denied when unknown is denied", []string{"NOASSERTION"}, "unknown", true},
		{"an unrecognized license is unknown", []string{"Some-Custom-License-1.0"}, "unknown", true},
		{"no data is unknown, and not a coverage gap", nil, "unknown", true},
		{"no data passes when unknown is not denied", nil, "copyleft, weak-copyleft", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := licenseLab(t, tc.deny, tc.licenses...)
			gate := l.gate(t, "policy.yaml")
			if gate.Passed == tc.denied {
				t.Fatalf("passed = %v, want denied = %v; violations: %+v", gate.Passed, tc.denied, gate.Violations)
			}
			if tc.denied {
				requireDeniedOnlyVulnlib(t, gate)
			}
		})
	}
}

// deps.dev's `licenses` array lists every license it detected, so several
// entries all apply. A single entry that is an SPDX expression can offer a
// choice (OR). These are the cases I expect to be right today.
func TestLicenseGate_ExpressionControls(t *testing.T) {
	cases := []struct {
		name     string
		licenses []string
		denied   bool
	}{
		{"the licensee may choose: MIT OR GPL", []string{"MIT OR GPL-3.0-only"}, false},
		{"both apply: GPL AND MIT", []string{"GPL-3.0-only AND MIT"}, true},
		{"(MIT OR GPL) AND BSD: the licensee chooses MIT", []string{"(MIT OR GPL-3.0-only) AND BSD-3-Clause"}, false},
		{"separate entries all apply", []string{"MIT", "GPL-3.0-only"}, true},
		{"a WITH exception is classified by its base license, conservatively", []string{"GPL-2.0-only WITH Classpath-exception-2.0"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := licenseLab(t, "copyleft", tc.licenses...)
			gate := l.gate(t, "policy.yaml")
			if gate.Passed == tc.denied {
				t.Fatalf("passed = %v, want denied = %v; violations: %+v", gate.Passed, tc.denied, gate.Violations)
			}
			if tc.denied {
				requireDeniedOnlyVulnlib(t, gate)
			}
		})
	}
}

func TestLicensesCheck_ReportsCategoriesAndEnforcesDeny(t *testing.T) {
	l := licenseLab(t, "copyleft", "GPL-3.0-only")

	// Without a deny flag the command only reports.
	report := l.run(t, "licenses", "check", "--sbom", "sbom.json")
	report.requireExit(t, 0)
	var out struct {
		Findings []struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
			Category string `json:"category"`
		} `json:"findings"`
	}
	report.decode(t, &out)
	got := map[string]string{}
	for _, f := range out.Findings {
		got[f.Component.Name] = f.Category
	}
	if got["github.com/example/vulnlib"] != "copyleft" || got["github.com/example/safelib"] != "permissive" {
		t.Errorf("categories = %v, want vulnlib copyleft and safelib permissive", got)
	}

	// With one, a denied category fails the command and names the culprit.
	denied := l.run(t, "licenses", "check", "--sbom", "sbom.json", "--deny-category", "copyleft")
	denied.requireExit(t, 1)
	if !contains(denied.stderr, vulnlibSubject) {
		t.Errorf("stderr = %q, want it to name %s", denied.stderr, vulnlibSubject)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
