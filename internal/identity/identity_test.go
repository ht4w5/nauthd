package identity

import (
	"runtime"
	"strings"
	"testing"
)

func TestAccessorsAndUserAgent(t *testing.T) {
	if Name() == "" {
		t.Fatal("Name() is empty")
	}
	if Version() == "" {
		t.Fatal("Version() is empty")
	}
	if Commit() == "" {
		t.Fatal("Commit() is empty")
	}
	if BuildDate() == "" {
		t.Fatal("BuildDate() is empty")
	}
	if GoVersion() != runtime.Version() {
		t.Fatalf("GoVersion() = %q, want %q", GoVersion(), runtime.Version())
	}
	wantPlatform := runtime.GOOS + "/" + runtime.GOARCH
	if Platform() != wantPlatform {
		t.Fatalf("Platform() = %q, want %q", Platform(), wantPlatform)
	}

	wantUA := Name() + "/" + Version() + " (" + runtime.GOOS + "; " + runtime.GOARCH + ") " + runtime.Version() + " commit/" + Commit()
	if UserAgent() != wantUA {
		t.Fatalf("UserAgent() = %q, want %q", UserAgent(), wantUA)
	}

	summary := Summary()
	for _, want := range []string{Name(), Version(), Commit(), BuildDate(), GoVersion(), Platform()} {
		if !strings.Contains(summary, want) {
			t.Fatalf("Summary() = %q, missing %q", summary, want)
		}
	}
}
