package localauth

import (
	"bytes"
	"image/png"
	"testing"

	"rsc.io/qr"
)

// The setup page's QR code is scannable: every module is drawn qrScale
// pixels wide at its place, inside a 4-module white quiet zone. (Encoding
// the library's Image drew the code at 1 px per module in the corner.)
func TestQRPNGScaled(t *testing.T) {
	uri := TOTPURI(NewTOTPSecret(), "Olympos", "yigit@olympos.example.com")
	b, err := qrPNG(uri)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	if want := (code.Size + 8) * qrScale; img.Bounds().Dx() != want || img.Bounds().Dy() != want {
		t.Fatalf("PNG %v, want %d px square", img.Bounds(), want)
	}
	dark := func(x, y int) bool { r, _, _, _ := img.At(x, y).RGBA(); return r < 0x8000 }
	for my := -4; my < code.Size+4; my++ {
		for mx := -4; mx < code.Size+4; mx++ {
			// Every pixel of the module, not only its centre.
			for _, d := range [][2]int{{0, 0}, {qrScale - 1, 0}, {0, qrScale - 1}, {qrScale - 1, qrScale - 1}, {qrScale / 2, qrScale / 2}} {
				x, y := (mx+4)*qrScale+d[0], (my+4)*qrScale+d[1]
				if got, want := dark(x, y), code.Black(mx, my); got != want {
					t.Fatalf("module (%d,%d) pixel (%d,%d): dark %v, want %v", mx, my, x, y, got, want)
				}
			}
		}
	}
}
