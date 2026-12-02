package findings

import (
	"strings"
	"sync"
	"testing"
)

func TestGaps(t *testing.T) {
	var s Set
	if err := s.AddGap(Gap{ComponentID: "x", Agent: "a"}); err == nil {
		t.Fatal("accepted gap without reason")
	}
	var wg sync.WaitGroup
	for _, g := range []Gap{
		{ComponentID: "dependency:npm:b@^1.0.0", Agent: "osint", Reason: "version range"},
		{ComponentID: "dependency:npm:a@^2.0.0", Agent: "osint", Reason: "version range"},
		{ComponentID: "dependency:npm:b@^1.0.0", Agent: "osint", Reason: "version range"},
	} {
		wg.Add(1)
		go func(g Gap) {
			defer wg.Done()
			if err := s.AddGap(g); err != nil {
				t.Error(err)
			}
		}(g)
	}
	wg.Wait()
	gaps := s.Gaps()
	if len(gaps) != 2 || gaps[0].ComponentID != "dependency:npm:a@^2.0.0" {
		t.Fatalf("gaps = %+v", gaps)
	}
	data, err := s.MarshalJSON()
	if err != nil || !strings.Contains(string(data), `"gaps": [`) {
		t.Fatalf("gaps missing from JSON: %s %v", data, err)
	}
}
