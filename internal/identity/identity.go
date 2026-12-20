// Package identity holds application identity values injected at build time.
package identity

import (
	"fmt"
	"runtime"
	"strconv"
)

// These variables are overridden with -ldflags -X at build time.
var (
	name      = "nauthd"
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
	dirtyFlag = "false"
)

func Name() string      { return name }
func Version() string   { return version }
func Commit() string    { return commit }
func BuildDate() string { return buildDate }

func Dirty() bool {
	dirty, err := strconv.ParseBool(dirtyFlag)
	if err != nil {
		return dirtyFlag != ""
	}
	return dirty
}

func IsDirty() bool { return Dirty() }

func GoVersion() string { return runtime.Version() }

func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

func Summary() string {
	return fmt.Sprintf(
		"%s version=%s commit=%s built=%s dirty=%t go=%s platform=%s",
		Name(), Version(), Commit(), BuildDate(), Dirty(), GoVersion(), Platform(),
	)
}

func UserAgent() string {
	return fmt.Sprintf(
		"%s/%s (%s; %s) %s commit/%s",
		Name(), Version(), runtime.GOOS, runtime.GOARCH, GoVersion(), Commit(),
	)
}
