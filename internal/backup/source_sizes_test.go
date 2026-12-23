package backup

import "testing"

func TestKnownSizes(t *testing.T) {
	for name, c := range map[string]struct {
		sizes map[string]int64
		known bool
	}{
		"plain":     {map[string]int64{"shop": 1, "mağaza \"x\" \\ \n": 2}, true},
		"empty":     {map[string]int64{"shop": 0}, true},
		"none":      {nil, false},
		"NUL":       {map[string]int64{"shop": 1, "a\x00b": 0}, false},
		"not UTF-8": {map[string]int64{"shop": 1, "a\xffb": 2}, false},
	} {
		r := &RunResult{SourceSizes: c.sizes}
		if got := r.knownSizes(); (got != nil) != c.known || c.known && len(got) != len(c.sizes) {
			t.Errorf("%s: %v", name, got)
		}
		if _, ok := r.manifestDetails()[SourceSizesDetail]; ok != c.known {
			t.Errorf("%s: in the manifest %v", name, ok)
		}
	}
}
