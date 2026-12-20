package aclsource

import (
	"testing"
	"time"
)

func TestRetryBackoffSequenceIsFixedAndCapped(t *testing.T) {
	tests := []struct {
		retry int
		want  time.Duration
	}{
		{retry: -1, want: 200 * time.Millisecond},
		{retry: 0, want: 200 * time.Millisecond},
		{retry: 1, want: 400 * time.Millisecond},
		{retry: 2, want: 800 * time.Millisecond},
		{retry: 3, want: 1600 * time.Millisecond},
		{retry: 4, want: 3200 * time.Millisecond},
		{retry: 5, want: 5 * time.Second},
		{retry: 6, want: 5 * time.Second},
		{retry: 100, want: 5 * time.Second},
	}
	for _, tt := range tests {
		if got := retryBackoff(tt.retry); got != tt.want {
			t.Errorf("retryBackoff(%d) = %v, want %v", tt.retry, got, tt.want)
		}
	}
}
