package detect

import (
	"slices"
	"sync"
	"testing"
)

// Options applied to one detector must never change another detector.
func TestNewDetectorsAreIndependent(t *testing.T) {
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	all := len(first.secretRules)
	first.DisableRules([]string{"aws-access-token", "github-pat"})
	if err := first.SetCustomPatterns([]CustomPattern{{Name: "ticket", Regex: `ACME-\d{4}`}}); err != nil {
		t.Fatal(err)
	}
	if err := first.SetAllowlist([]AllowlistEntry{{Pattern: "AKIA"}}); err != nil {
		t.Fatal(err)
	}

	second, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(second.secretRules); got != all {
		t.Fatalf("second detector has %d rules, want %d", got, all)
	}
	if !slices.ContainsFunc(second.secretRules, func(r SecretRule) bool { return r.ID == "aws-access-token" }) {
		t.Fatal("second detector lost the aws-access-token rule that the first detector disabled")
	}
	if len(second.customPatterns) != 0 || len(second.allowlist) != 0 || len(second.disabled) != 0 {
		t.Fatal("second detector has options from the first detector")
	}
	if findings := second.Detect("ACME-1234"); len(findings) != 0 {
		t.Fatalf("second detector matched a custom pattern of the first detector: %v", findings)
	}
}

func TestNewIsSafeForConcurrentUse(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			d, err := New()
			if err != nil {
				t.Error(err)
				return
			}
			if i%2 == 0 {
				d.DisableRules([]string{"aws-access-token"})
			}
			d.Detect("token AKIAZ5GMHYJKLMNOPQRS")
		})
	}
	wg.Wait()
}

func BenchmarkNew(b *testing.B) {
	for b.Loop() {
		if _, err := New(); err != nil {
			b.Fatal(err)
		}
	}
}
