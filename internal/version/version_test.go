package version

import (
	"os"
	"os/exec"
	"testing"
)

func TestInjectedMetadata(t *testing.T) {
	if os.Getenv("PIM_TEST_INJECTED") == "1" {
		if Version != "test-version" || Commit != "test-commit" || Date != "test-date" {
			t.Fatalf("unexpected metadata: %q %q %q", Version, Commit, Date)
		}
		return
	}
	flags := "-X github.com/Miguel7293/PiM/internal/version.Version=test-version -X github.com/Miguel7293/PiM/internal/version.Commit=test-commit -X github.com/Miguel7293/PiM/internal/version.Date=test-date"
	cmd := exec.Command("go", "test", "-count=1", "-run=^TestInjectedMetadata$", "-ldflags", flags, ".")
	cmd.Env = append(os.Environ(), "PIM_TEST_INJECTED=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("test injected metadata: %v\n%s", err, output)
	}
}
