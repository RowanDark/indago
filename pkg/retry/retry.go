// Package retry provides simple exponential backoff retry logic for use
// by indago sources that query flaky or rate-limited external endpoints.
package retry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// StatusError is a sentinel error type that sources return when they receive
// a non-success HTTP status. Do reads the Code field to decide whether to retry.
type StatusError struct {
	Code int
	URL  string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("HTTP %d from %s", e.Code, e.URL)
}

// IsRetryable returns true for errors that warrant a retry:
// network timeouts, temporary failures, and HTTP 429/502/503.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusTooManyRequests ||
			se.Code == http.StatusBadGateway ||
			se.Code == http.StatusServiceUnavailable
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	return true
}

// Do calls fn up to maxAttempts times, sleeping with exponential backoff
// between failed attempts. Returns the last error if all attempts fail.
// Respects context cancellation between attempts.
//
// Backoff schedule: 1s, 2s, 4s (doubles each attempt, capped at 30s).
func Do(ctx context.Context, maxAttempts int, fn func() error) error {
	backoff := time.Second
	const maxBackoff = 30 * time.Second
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastErr = fn()
		if lastErr == nil {
			return nil
		}
		if !IsRetryable(lastErr) {
			return lastErr
		}
		if attempt < maxAttempts-1 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
	return fmt.Errorf("all %d attempts failed: %w", maxAttempts, lastErr)
}
