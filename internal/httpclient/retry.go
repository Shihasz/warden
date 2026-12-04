package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RetryConfig tunes how transient failures are retried. Zero values select
// the defaults. Sleep and Jitter exist so tests can run without waiting.
type RetryConfig struct {
	// MaxAttempts is the total number of tries, including the first.
	MaxAttempts int
	// BaseDelay is the wait before the first retry; it doubles each time.
	BaseDelay time.Duration
	// MaxDelay caps the backoff between attempts.
	MaxDelay time.Duration
	// MaxRetryAfter is the longest server-requested wait honored. A server
	// asking for more than this is not retried: the response is returned
	// as-is, so the failure is reported fast instead of stalling a gate.
	MaxRetryAfter time.Duration
	// Sleep waits for d or until ctx ends; defaults to a context-aware sleep.
	Sleep func(ctx context.Context, d time.Duration) error
	// Jitter randomizes a backoff delay; defaults to "equal jitter".
	Jitter func(d time.Duration) time.Duration
}

func (c RetryConfig) withDefaults() RetryConfig {
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = defaultMaxAttempts
	}
	if c.BaseDelay <= 0 {
		c.BaseDelay = defaultBaseDelay
	}
	if c.MaxDelay <= 0 {
		c.MaxDelay = defaultMaxDelay
	}
	if c.MaxRetryAfter <= 0 {
		c.MaxRetryAfter = defaultMaxRetryAfter
	}
	if c.Sleep == nil {
		c.Sleep = sleepCtx
	}
	if c.Jitter == nil {
		c.Jitter = equalJitter
	}
	return c
}

// retryTransport retries requests that failed in ways that are likely to
// succeed a moment later: server-side 5xx responses, rate limiting, and
// dropped connections. It never retries a request it can't safely repeat.
type retryTransport struct {
	base http.RoundTripper
	cfg  RetryConfig
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		resp, err := t.base.RoundTrip(req)

		wait, retry := t.retryDecision(req, resp, err, attempt)
		if !retry {
			return resp, err
		}

		// Drain a little of the failed response so the connection can be
		// reused, then release it.
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			_ = resp.Body.Close()
		}
		if err := t.cfg.Sleep(req.Context(), wait); err != nil {
			return nil, err
		}

		next, err := fresh(req)
		if err != nil {
			return nil, err
		}
		req = next
	}
}

// retryDecision reports whether to try again and how long to wait first.
func (t *retryTransport) retryDecision(req *http.Request, resp *http.Response, err error, attempt int) (time.Duration, bool) {
	if attempt >= t.cfg.MaxAttempts || req.Context().Err() != nil || !replayable(req) {
		return 0, false
	}

	var retryAfter time.Duration
	switch {
	case err != nil:
		if !retryableError(err) {
			return 0, false
		}
	case retryableStatus(resp.StatusCode):
		if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
			if ra > t.cfg.MaxRetryAfter {
				return 0, false
			}
			retryAfter = ra
		}
	default:
		return 0, false
	}

	return max(t.backoff(attempt), retryAfter), true
}

func (t *retryTransport) backoff(attempt int) time.Duration {
	d := t.cfg.BaseDelay << (attempt - 1)
	if d <= 0 || d > t.cfg.MaxDelay { // <= 0 guards against shift overflow
		d = t.cfg.MaxDelay
	}
	return t.cfg.Jitter(d)
}

func retryableStatus(code int) bool {
	switch code {
	case 429, 500, 502, 503, 504:
		return true
	}
	return false
}

// retryableError reports whether a transport-level error looks transient.
// Timeouts and cancellations are deliberately excluded (the caller's time
// budget is already spent), as are certificate failures, which are
// deterministic and retrying them only delays the same answer.
func retryableError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return false
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// replayable reports whether the request can be sent again: it has no
// body, or a way to produce a fresh copy of it.
func replayable(req *http.Request) bool {
	return req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
}

// fresh returns a copy of req with a new, unread body, leaving req itself
// untouched as the RoundTripper contract requires.
func fresh(req *http.Request) (*http.Request, error) {
	next := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		next.Body = body
	}
	return next, nil
}

// parseRetryAfter reads a Retry-After header, which is either a number of
// seconds or an HTTP date. Absurdly long values are clamped so the
// arithmetic can't overflow; they exceed any sane limit anyway.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		if secs > 3600 {
			return time.Hour, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(at.Sub(now), 0), true
	}
	return 0, false
}

// equalJitter returns a random duration in [d/2, d]: enough spread to keep
// simultaneous clients from retrying in lockstep, while never collapsing
// to zero.
func equalJitter(d time.Duration) time.Duration {
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
