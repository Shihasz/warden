// Package httpclient builds the http.Client warden uses for every
// outbound request. The standard library's http.DefaultClient has no
// timeout at all, so a server that accepts a connection and then goes
// silent would hang the caller indefinitely. Requests also survive brief
// transient failures through bounded retries (see retry.go).
package httpclient

import (
	"net/http"
	"time"
)

const (
	// DefaultTimeout bounds one logical request end to end: connecting,
	// sending, waiting for response headers, reading the entire response
	// body, and any retries.
	DefaultTimeout = 30 * time.Second

	defaultMaxAttempts   = 3
	defaultBaseDelay     = 250 * time.Millisecond
	defaultMaxDelay      = 2 * time.Second
	defaultMaxRetryAfter = 3 * time.Second
)

// New returns an http.Client with DefaultTimeout and the default retry
// behavior.
func New() *http.Client {
	return NewWithRetry(RetryConfig{})
}

// NewWithRetry returns an http.Client with DefaultTimeout and the given
// retry settings; zero values select the defaults.
func NewWithRetry(cfg RetryConfig) *http.Client {
	return &http.Client{
		Timeout:   DefaultTimeout,
		Transport: &retryTransport{base: http.DefaultTransport, cfg: cfg.withDefaults()},
	}
}
