package arm

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNoOtherHTTPClient: no file of internal/clouds but transport.go builds
// an HTTP client, a transport or a dialer, and none uses the default
// client, so every Azure call goes through the allowlist (SPEC §22.3).
// azidentity credentials are built only in azure/identity.go, which gives
// each the token transport.
func TestNoOtherHTTPClient(t *testing.T) {
	root := filepath.Join("..", "..") // internal/clouds
	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`http\.Client\b`),
		regexp.MustCompile(`http\.Transport\b`),
		regexp.MustCompile(`http\.DefaultClient\b`),
		regexp.MustCompile(`http\.DefaultTransport\b`),
		regexp.MustCompile(`http\.(Get|Head|Post|PostForm)\(`),
		regexp.MustCompile(`net\.Dial`),
		regexp.MustCompile(`net\.Dialer\b`),
		regexp.MustCompile(`tls\.Dial`),
		regexp.MustCompile(`"net/http/httputil"`),
		regexp.MustCompile(`"github\.com/Azure/azure-sdk-for-go/sdk/azcore/arm`),
		regexp.MustCompile(`"github\.com/Azure/azure-sdk-for-go/sdk/resourcemanager/`),
	}
	identityCall := regexp.MustCompile(`azidentity\.New\w+Credential\(`)
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		files++
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(b)
		rel := filepath.ToSlash(p)
		if !strings.HasSuffix(rel, "azure/arm/transport.go") {
			for _, re := range forbidden {
				if loc := re.FindStringIndex(src); loc != nil {
					t.Errorf("%s: %q: only azure/arm/transport.go may build HTTP clients or transports", rel, src[loc[0]:loc[1]])
				}
			}
		}
		if identityCall.MatchString(src) && !strings.HasSuffix(rel, "azure/identity.go") {
			t.Errorf("%s builds an azidentity credential: only azure/identity.go may, with the token transport", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 3 {
		t.Fatalf("read only %d files under %s", files, root)
	}
}
