// Package aclsource turns configured Sources into domain Rules.
package aclsource

import (
	"context"

	"github.com/ht4w5/nauthd/internal/app/refresh"
)

// Result is the outcome of loading one Source.
type Result = refresh.Result

// Source is an origin of deny Rules: inline config or an HTTP endpoint.
type Source interface {
	Name() string
	Load(ctx context.Context) (Result, error)
}
