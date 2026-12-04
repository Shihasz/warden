//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const forever = 1 << 30

// flakyProxy fails the first `failures` requests with `status`, then
// forwards everything to the real mock behind it, counting every attempt.
type flakyProxy struct {
	server *httptest.Server

	mu       sync.Mutex
	failures int
	attempts int
}

func newFlakyProxy(t *testing.T, target string, failures, status int) *flakyProxy {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse %q: %v", target, err)
	}
	reverse := httputil.NewSingleHostReverseProxy(u)

	p := &flakyProxy{failures: failures}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.attempts++
		fail := p.failures > 0
		if fail {
			p.failures--
		}
		p.mu.Unlock()

		if fail {
			http.Error(w, "simulated failure", status)
			return
		}
		reverse.ServeHTTP(w, r)
	}))
	t.Cleanup(p.server.Close)
	return p
}

func (p *flakyProxy) URL() string { return p.server.URL }

func (p *flakyProxy) Attempts() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attempts
}

func depsDevLab(t *testing.T) *lab {
	t.Helper()
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.writeFile(t, "policy.yaml", licensePolicy)
	l.DepsDev.Licenses("go", "github.com/example/vulnlib", "v1.0.0", "GPL-3.0-only")
	l.DepsDev.Licenses("go", "github.com/example/safelib", "v1.5.0", "MIT")
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")
	return l
}

// Brief failures are absorbed: the license rule still does its job, and no
// component is reported as unchecked.
func TestRetries_TransientDepsDevFailuresAreAbsorbed(t *testing.T) {
	l := depsDevLab(t)
	flaky := newFlakyProxy(t, l.DepsDev.URL(), 2, http.StatusServiceUnavailable)
	l.Env["WARDEN_DEPSDEV_URL"] = flaky.URL()

	gate := l.gate(t, "policy.yaml")

	if gate.Passed || countRule(gate.Violations, "license") != 1 || countRule(gate.Violations, "coverage") != 0 {
		t.Fatalf("got %+v, want the GPL dependency denied and nothing reported as unchecked", gate)
	}
	// First dependency: 2 failures then success. Second dependency: success.
	if got := flaky.Attempts(); got != 4 {
		t.Errorf("deps.dev saw %d requests, want 4", got)
	}
}

// A failure that doesn't clear is retried a bounded number of times, then
// fails the gate.
func TestRetries_PersistentDepsDevFailureGivesUpAndFailsTheGate(t *testing.T) {
	l := depsDevLab(t)
	flaky := newFlakyProxy(t, l.DepsDev.URL(), forever, http.StatusServiceUnavailable)
	l.Env["WARDEN_DEPSDEV_URL"] = flaky.URL()

	gate := l.gate(t, "policy.yaml")

	if gate.Passed || countRule(gate.Violations, "coverage") != 2 {
		t.Fatalf("got %+v, want both dependencies reported as unchecked", gate)
	}
	if got := flaky.Attempts(); got != 6 {
		t.Errorf("deps.dev saw %d requests, want 6 (3 attempts for each of 2 dependencies)", got)
	}
}

// A client error is final: repeating it can't change the answer.
func TestRetries_ClientErrorsAreNotRetried(t *testing.T) {
	l := depsDevLab(t)
	flaky := newFlakyProxy(t, l.DepsDev.URL(), forever, http.StatusBadRequest)
	l.Env["WARDEN_DEPSDEV_URL"] = flaky.URL()

	gate := l.gate(t, "policy.yaml")

	if gate.Passed || countRule(gate.Violations, "coverage") != 2 {
		t.Fatalf("got %+v, want both dependencies reported as unchecked", gate)
	}
	if got := flaky.Attempts(); got != 2 {
		t.Errorf("deps.dev saw %d requests, want 2 (no retries)", got)
	}
}

// OSV's query is a POST: its body has to be replayed correctly on retry.
func TestRetries_TransientOSVFailuresAreAbsorbed(t *testing.T) {
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.writeFile(t, "policy.yaml", vulnerabilityPolicy(true))
	l.OSV.AddVuln(goVulnPURL, testVulnID, criticalCVSS, testCVE)
	l.KEV.SetExploited(testCVE)
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")

	flaky := newFlakyProxy(t, l.OSV.URL(), 2, http.StatusInternalServerError)
	l.Env["WARDEN_OSV_URL"] = flaky.URL()

	gate := l.gate(t, "policy.yaml")

	if gate.Passed || countRule(gate.Violations, "vulnerability") != 1 {
		t.Fatalf("got %+v, want the critical, exploited vulnerability found despite the failures", gate)
	}
	// The query: 2 failures then success. Then one fetch of the record.
	if got := flaky.Attempts(); got != 4 {
		t.Errorf("OSV saw %d requests, want 4", got)
	}
}

func TestRetries_TransientKEVFailuresAreAbsorbed(t *testing.T) {
	l := newLab(t)
	l.useProject(t, "go-vuln")
	l.writeFile(t, "policy.yaml", vulnerabilityPolicy(true))
	l.OSV.AddVuln(goVulnPURL, testVulnID, criticalCVSS, testCVE)
	l.KEV.SetExploited(testCVE)
	l.generateSBOM(t, "--go-mod", "go.mod", "--go-sum", "go.sum")

	base := strings.TrimSuffix(l.KEV.URL(), kevFeedPath)
	flaky := newFlakyProxy(t, base, 2, http.StatusBadGateway)
	l.Env["WARDEN_KEV_URL"] = flaky.URL() + kevFeedPath

	gate := l.gate(t, "policy.yaml")

	if gate.Passed || countRule(gate.Violations, "vulnerability") != 1 {
		t.Fatalf("got %+v, want the exploited vulnerability blocked: the catalog should have been fetched despite the failures", gate)
	}
	if got := flaky.Attempts(); got != 3 {
		t.Errorf("KEV saw %d requests, want 3", got)
	}
}
