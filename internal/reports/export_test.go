package reports

import (
	"os"
	"strings"
	"testing"
)

// PDFForTest is the renderer with the pinned Typst, for the tests of
// reports_test; nil when there is none, except in CI, where it fails.
func PDFForTest(t *testing.T) *PDF {
	t.Helper()
	typstOnce.Do(func() { typstPath, typstErr = findTypst() })
	if typstErr != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(typstErr)
		}
		t.Log("no PDF checks:", typstErr)
		return nil
	}
	return &PDF{Typst: typstPath}
}

// PDFTextForTest is a PDF's text, its pages joined.
func PDFTextForTest(t *testing.T, pdf []byte) string {
	t.Helper()
	return strings.Join(textOf(t, pdf), "\n")
}
