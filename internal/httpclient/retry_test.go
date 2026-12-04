package httpclient

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recorder struct {
	mu     sync.Mutex
	sleeps []time.Duration
}

func (r *recorder) sleep(ctx context.Context, d time.Duration) error {
	r.mu.Lock()
	r.sleeps = append(r.sleeps, d)
	r.mu.Unlock()
	return ctx.Err()
}

func (r *recorder) recorded() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sleeps)
}

func identityJitter(d time.Duration) time.Duration { return d }

func clientWith(r *recorder) *http.Client {
	return NewWithRetry(RetryConfig{Sleep: r.sleep, Jitter: identityJitter})
}

// scripted answers the n-th request with the n-th status (the last status
// repeats), and records every request it sees.
type scripted struct {
	srv     *httptest.Server
	headers map[string]string // set on every non-200 response

	mu       sync.Mutex
	attempts int
	bodies   []string
}

func newScripted(t *testing.T, headers map[string]string, statuses ...int) *scripted {
	t.Helper()
	s := &scripted{headers: headers}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		i := s.attempts
		s.attempts++
		s.bodies = append(s.bodies, string(body))
		s.mu.Unlock()

		status := statuses[len(statuses)-1]
		if i < len(statuses) {
			status = statuses[i]
		}
		if status != http.StatusOK {
			for k, v := range s.headers {
				w.Header().Set(k, v)
			}
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("body-" + strconv.Itoa(status)))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *scripted) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

func (s *scripted) seenBodies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.bodies)
}

func get(t *testing.T, c *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestRetry_RecoversFromTransientFailures(t *testing.T) {
	rec := &recorder{}
	s := newScripted(t, nil, 503, 503, 200)

	resp := get(t, clientWith(rec), s.srv.URL)

	if resp.StatusCode != 200 || s.count() != 3 {
		t.Fatalf("status = %d after %d attempts, want 200 after 3", resp.StatusCode, s.count())
	}
	want := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond}
	if got := rec.recorded(); !slices.Equal(got, want) {
		t.Errorf("backoff = %v, want %v (exponential)", got, want)
	}
}

func TestRetry_RetriesEveryRetryableStatus(t *testing.T) {
	for _, code := range []int{429, 500, 502, 503, 504} {
		s := newScripted(t, nil, code, 200)
		resp := get(t, clientWith(&recorder{}), s.srv.URL)
		if resp.StatusCode != 200 || s.count() != 2 {
			t.Errorf("status %d: ended with %d after %d attempts, want 200 after 2", code, resp.StatusCode, s.count())
		}
	}
}

func TestRetry_GivesUpAfterMaxAttemptsAndReturnsTheLastResponse(t *testing.T) {
	s := newScripted(t, nil, 500)

	resp := get(t, clientWith(&recorder{}), s.srv.URL)
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 500 || s.count() != 3 {
		t.Fatalf("status = %d after %d attempts, want 500 after exactly 3", resp.StatusCode, s.count())
	}
	if string(body) != "body-500" {
		t.Errorf("body = %q, want the last response's body intact", body)
	}
}

func TestRetry_DoesNotRetryClientErrorsOrOtherStatuses(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 409, 501} {
		s := newScripted(t, nil, code)
		resp := get(t, clientWith(&recorder{}), s.srv.URL)
		if resp.StatusCode != code || s.count() != 1 {
			t.Errorf("status %d: got %d after %d attempts, want it returned after exactly 1", code, resp.StatusCode, s.count())
		}
	}
}

func TestRetry_ReplaysRequestBodies(t *testing.T) {
	s := newScripted(t, nil, 503, 200)
	req, err := http.NewRequest(http.MethodPost, s.srv.URL, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	resp, err := clientWith(&recorder{}).Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if got := s.seenBodies(); !slices.Equal(got, []string{"payload", "payload"}) {
		t.Errorf("server saw bodies %q, want the full body on both attempts", got)
	}
}

func TestRetry_DoesNotRetryABodyItCannotReplay(t *testing.T) {
	s := newScripted(t, nil, 503, 200)
	req, err := http.NewRequest(http.MethodPost, s.srv.URL, io.NopCloser(strings.NewReader("payload")))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	if req.GetBody != nil {
		t.Fatal("test setup: an opaque body should have no GetBody")
	}

	resp, err := clientWith(&recorder{}).Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 503 || s.count() != 1 {
		t.Errorf("status = %d after %d attempts, want the 503 returned after exactly 1", resp.StatusCode, s.count())
	}
}

func TestRetry_HonorsRetryAfter(t *testing.T) {
	rec := &recorder{}
	s := newScripted(t, map[string]string{"Retry-After": "2"}, 503, 200)

	resp := get(t, clientWith(rec), s.srv.URL)

	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := rec.recorded(); !slices.Equal(got, []time.Duration{2 * time.Second}) {
		t.Errorf("waited %v, want the 2s the server asked for (more than the 250ms backoff)", got)
	}
}

func TestRetry_RetryAfterBeyondTheLimitIsNotRetried(t *testing.T) {
	s := newScripted(t, map[string]string{"Retry-After": "3600"}, 503, 200)

	resp := get(t, clientWith(&recorder{}), s.srv.URL)

	if resp.StatusCode != 503 || s.count() != 1 {
		t.Errorf("status = %d after %d attempts, want the 503 returned at once: the server asked for an hour", resp.StatusCode, s.count())
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		in     string
		want   time.Duration
		wantOK bool
	}{
		{"", 0, false},
		{"0", 0, true},
		{"7", 7 * time.Second, true},
		{"-3", 0, false},
		{"soon", 0, false},
		{now.Add(5 * time.Second).Format(http.TimeFormat), 5 * time.Second, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
		{"99999999999", time.Hour, true},
	}
	for _, tc := range cases {
		got, ok := parseRetryAfter(tc.in, now)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("parseRetryAfter(%q) = %v, %v; want %v, %v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestRetry_RetriesConnectionErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close() // nothing is listening any more

	rec := &recorder{}
	if _, err := clientWith(rec).Get(url); err == nil {
		t.Fatal("Get() to a closed server should fail")
	}
	if got := len(rec.recorded()); got != 2 {
		t.Errorf("retried %d times, want 2 (3 attempts in total)", got)
	}
}

func TestRetry_DoesNotRetryTimeouts(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()

	rec := &recorder{}
	cfg := RetryConfig{Sleep: rec.sleep, Jitter: identityJitter}.withDefaults()
	client := &http.Client{Timeout: 50 * time.Millisecond, Transport: &retryTransport{base: http.DefaultTransport, cfg: cfg}}

	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("Get() should time out")
	}
	if attempts.Load() != 1 || len(rec.recorded()) != 0 {
		t.Errorf("attempts = %d, retries = %d; want a timeout to be final", attempts.Load(), len(rec.recorded()))
	}
}

func TestRetry_DoesNotRetryCertificateErrors(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // silence the expected handshake complaint
	srv.StartTLS()
	defer srv.Close()

	rec := &recorder{}
	if _, err := clientWith(rec).Get(srv.URL); err == nil {
		t.Fatal("Get() to a server with an untrusted certificate should fail")
	}
	if got := len(rec.recorded()); got != 0 {
		t.Errorf("retried %d times, want 0: a certificate error is deterministic", got)
	}
}

func TestRetry_NoRetryOnceTheContextIsDone(t *testing.T) {
	s := newScripted(t, nil, 503)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}

	rec := &recorder{}
	if _, err := clientWith(rec).Do(req); err == nil {
		t.Fatal("Do() with a cancelled context should fail")
	}
	if len(rec.recorded()) != 0 || s.count() != 0 {
		t.Errorf("retries = %d, requests = %d; want neither", len(rec.recorded()), s.count())
	}
}

func TestRetry_AFailedSleepStopsRetrying(t *testing.T) {
	s := newScripted(t, nil, 503)
	interrupted := errors.New("sleep interrupted")
	client := NewWithRetry(RetryConfig{
		Sleep:  func(context.Context, time.Duration) error { return interrupted },
		Jitter: identityJitter,
	})

	if _, err := client.Get(s.srv.URL); !errors.Is(err, interrupted) {
		t.Errorf("Get() error = %v, want the sleep error to propagate", err)
	}
	if s.count() != 1 {
		t.Errorf("made %d attempts, want 1", s.count())
	}
}

func TestEqualJitter_StaysInRange(t *testing.T) {
	d := 400 * time.Millisecond
	for range 1000 {
		if got := equalJitter(d); got < d/2 || got > d {
			t.Fatalf("equalJitter(%v) = %v, want within [%v, %v]", d, got, d/2, d)
		}
	}
}

func TestRetryConfig_Defaults(t *testing.T) {
	c := RetryConfig{}.withDefaults()
	if c.MaxAttempts != 3 || c.BaseDelay != 250*time.Millisecond || c.MaxDelay != 2*time.Second || c.MaxRetryAfter != 3*time.Second {
		t.Errorf("defaults = %+v", c)
	}
	if c.Sleep == nil || c.Jitter == nil {
		t.Error("defaults must fill in Sleep and Jitter")
	}
}
