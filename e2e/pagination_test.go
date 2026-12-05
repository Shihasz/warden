//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

const safelibPURL = "pkg:golang/github.com/example/safelib@v1.5.0"

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func vulnerabilityCount(t *testing.T, res result) int {
	t.Helper()
	var out struct {
		Findings []struct {
			Vulnerabilities []struct {
				ID string `json:"id"`
			} `json:"vulnerabilities"`
		} `json:"findings"`
	}
	res.decode(t, &out)
	n := 0
	for _, f := range out.Findings {
		n += len(f.Vulnerabilities)
	}
	return n
}

// newBreakingProxy forwards the first `healthy` requests to target, then
// answers 500 to everything after.
func newBreakingProxy(t *testing.T, target string, healthy int) *httptest.Server {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse %q: %v", target, err)
	}
	reverse := httputil.NewSingleHostReverseProxy(u)

	var mu sync.Mutex
	served := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served++
		ok := served <= healthy
		mu.Unlock()
		if !ok {
			http.Error(w, "simulated failure", http.StatusInternalServerError)
			return
		}
		reverse.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The costly failure: a package with many known vulnerabilities returns
// them in pages, and the one that matters is on the last page.
func TestPagination_CriticalVulnerabilityOnTheLastPageIsFound(t *testing.T) {
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.writeFile(t, "policy.yaml", vulnerabilityPolicy(true))
	l.OSV.SetPageSize(2)

	for i := 1; i <= 4; i++ {
		l.OSV.AddVuln(goVulnPURL, fmt.Sprintf("GHSA-e2e0-0001-000%d", i), mediumCVSS, fmt.Sprintf("CVE-2099-000%d", i))
	}
	l.OSV.AddVuln(goVulnPURL, "GHSA-e2e0-0001-0005", criticalCVSS, "CVE-2099-0005")
	l.KEV.SetExploited("CVE-2099-0005")
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")

	gate := l.gate(t, "policy.yaml")
	if gate.Passed || len(gate.Violations) != 1 {
		t.Fatalf("got %+v, want exactly one violation: the critical vulnerability on page 3", gate)
	}
	if v := gate.Violations[0]; v.Subject != "github.com/example/vulnlib@v1.0.0" || !strings.Contains(v.Message, "GHSA-e2e0-0001-0005") {
		t.Errorf("violation = %+v, want it to name GHSA-e2e0-0001-0005 on vulnlib", v)
	}

	// The first request asks about both packages. Pages 2 and 3 ask only
	// about the package that still has more to give.
	batches := l.OSV.Batches()
	if len(batches) != 3 {
		t.Fatalf("OSV saw %d querybatch requests, want 3: %v", len(batches), batches)
	}
	if !sameSet(batches[0], []string{goVulnPURL, safelibPURL}) {
		t.Errorf("first request queried %v, want both packages", batches[0])
	}
	for i, b := range batches[1:] {
		if !slices.Equal(b, []string{goVulnPURL}) {
			t.Errorf("request %d queried %v, want only the package with more pages", i+2, b)
		}
	}
	if n := l.OSV.log.countPrefix("GET /v1/vulns/"); n != 5 {
		t.Errorf("fetched %d vulnerability records, want 5", n)
	}

	// The scan reports all five.
	scan := l.run(t, "scan", "--sbom", "sbom.json", "--no-kev")
	scan.requireExit(t, 0)
	if got := vulnerabilityCount(t, scan); got != 5 {
		t.Errorf("scan reported %d vulnerabilities, want 5", got)
	}
}

// Boundaries: an exact multiple of the page size must not cost an extra,
// empty request, and a short list must not page at all.
func TestPagination_RequestCountMatchesThePageCount(t *testing.T) {
	cases := []struct{ vulns, pageSize, wantBatches int }{
		{0, 2, 1}, {1, 2, 1}, {2, 2, 1}, {3, 2, 2}, {4, 2, 2}, {5, 2, 3}, {5, 0, 1},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d vulnerabilities, page size %d", tc.vulns, tc.pageSize), func(t *testing.T) {
			l := newLab(t)
			l.useProject(t, "go-vuln")
			l.OSV.SetPageSize(tc.pageSize)
			for i := 1; i <= tc.vulns; i++ {
				l.OSV.AddVuln(goVulnPURL, fmt.Sprintf("GHSA-e2e0-0002-%04d", i), mediumCVSS, fmt.Sprintf("CVE-2099-1%03d", i))
			}
			l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")

			scan := l.run(t, "scan", "--sbom", "sbom.json", "--no-kev")
			scan.requireExit(t, 0)

			if got := len(l.OSV.Batches()); got != tc.wantBatches {
				t.Errorf("OSV saw %d querybatch requests, want %d", got, tc.wantBatches)
			}
			if got := vulnerabilityCount(t, scan); got != tc.vulns {
				t.Errorf("scan reported %d vulnerabilities, want %d", got, tc.vulns)
			}
		})
	}
}

// If a later page can't be fetched, the earlier pages must not be treated
// as the whole answer: the missing page may hold the critical finding.
func TestPagination_FailureOnALaterPageFailsClosed(t *testing.T) {
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.writeFile(t, "policy.yaml", vulnerabilityPolicy(true))
	l.OSV.SetPageSize(2)
	l.OSV.AddVuln(goVulnPURL, "GHSA-e2e0-0003-0001", mediumCVSS, "CVE-2099-2001")
	l.OSV.AddVuln(goVulnPURL, "GHSA-e2e0-0003-0002", mediumCVSS, "CVE-2099-2002")
	l.OSV.AddVuln(goVulnPURL, "GHSA-e2e0-0003-0003", criticalCVSS, "CVE-2099-2003")
	l.KEV.SetExploited("CVE-2099-2003")
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")

	// The first request is served; the one for page 2 and every retry of it fail.
	l.Env["WARDEN_OSV_URL"] = newBreakingProxy(t, l.OSV.URL(), 1).URL

	res := failClosed(t, l)
	if !strings.Contains(res.stderr, "querybatch") {
		t.Errorf("stderr = %q, want it to say the OSV query failed", res.stderr)
	}
}

// One advisory can affect several packages. It must be reported for each
// of them but fetched only once.
func TestScan_SharedVulnerabilityIsFetchedOnce(t *testing.T) {
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.OSV.AddVuln(goVulnPURL, testVulnID, mediumCVSS, testCVE)
	l.OSV.AddVuln(safelibPURL, testVulnID, mediumCVSS, testCVE)
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")

	scan := l.run(t, "scan", "--sbom", "sbom.json", "--no-kev")
	scan.requireExit(t, 0)

	var out struct {
		Findings []any `json:"findings"`
	}
	scan.decode(t, &out)
	if len(out.Findings) != 2 {
		t.Errorf("got %d findings, want 2 (one per affected package)", len(out.Findings))
	}
	if n := l.OSV.log.countPrefix("GET /v1/vulns/"); n != 1 {
		t.Errorf("fetched the shared record %d times, want 1", n)
	}
}

// Dependency sets larger than one query batch are split. The result of
// each batch must be attributed to the right package: here the only
// vulnerable package is the very last of 1001.
func TestScan_LargeDependencySetIsSplitIntoBatches(t *testing.T) {
	l := newLab(t)
	var reqs strings.Builder
	for i := 1; i <= 1001; i++ {
		fmt.Fprintf(&reqs, "pkg%04d==1.0.0\n", i)
	}
	l.writeFile(t, "requirements.txt", reqs.String())
	l.OSV.AddVuln("pkg:pypi/pkg1001@1.0.0", testVulnID, criticalCVSS, testCVE)
	l.generateSBOM(t, "--pip-requirements", "requirements.txt")

	scan := l.run(t, "scan", "--sbom", "sbom.json", "--no-kev")
	scan.requireExit(t, 0)

	batches := l.OSV.Batches()
	if len(batches) != 2 || len(batches[0]) != 1000 || len(batches[1]) != 1 {
		sizes := make([]int, len(batches))
		for i, b := range batches {
			sizes[i] = len(b)
		}
		t.Fatalf("batch sizes = %v, want [1000 1]", sizes)
	}

	var out struct {
		Findings []struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"findings"`
	}
	scan.decode(t, &out)
	if len(out.Findings) != 1 || out.Findings[0].Component.Name != "pkg1001" {
		t.Errorf("findings = %+v, want exactly one, attributed to pkg1001", out.Findings)
	}
}
