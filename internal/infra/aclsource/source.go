// Package aclsource turns configured Sources into domain Rules.
package aclsource

import (
	"context"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

// Result is the outcome of loading one Source.
type Result struct {
	Rules    []acl.Rule
	Skipped  int
	Warnings []string
}

// Source is an origin of deny Rules: inline config or an HTTP endpoint.
type Source interface {
	Name() string
	Load(ctx context.Context) (Result, error)
}
