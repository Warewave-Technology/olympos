package azure

import (
	"encoding/base64"
	"os"
)

func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustRead(t interface {
	Fatal(...any)
	Helper()
}, f string) []byte {
	t.Helper()
	b, err := readFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var readFile = os.ReadFile
