// Package pdftext reads the text of the PDFs the pinned Typst writes, for
// tests: the reports package's PDF tests and the lab e2e.
package pdftext

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// A PDF reader for tests, enough for what the pinned Typst writes:
// plain indirect objects (no object streams), Flate streams, Type0 fonts
// with a ToUnicode CMap, and text shown with Tj and TJ. It returns each
// page's text, one line per text object (BT … ET).

type pdfDoc struct {
	objs map[int][]byte // the object's bytes before "stream", or all of it
	strm map[int][]byte // the object's decoded stream
}

var (
	pdfObjRe = regexp.MustCompile(`(?s)(\d+) 0 obj\s*(.*?)endobj`)
	pdfRefRe = regexp.MustCompile(`^\s*(\d+) 0 R`)
	pdfLenRe = regexp.MustCompile(`/Length (\d+)`)
)

func parsePDF(b []byte) (*pdfDoc, error) {
	d := &pdfDoc{objs: map[int][]byte{}, strm: map[int][]byte{}}
	for _, m := range pdfObjRe.FindAllSubmatchIndex(b, -1) {
		n, _ := strconv.Atoi(string(b[m[2]:m[3]]))
		body := b[m[4]:m[5]]
		i := bytes.Index(body, []byte("stream"))
		if i < 0 || !bytes.HasPrefix(bytes.TrimSpace(body), []byte("<<")) {
			d.objs[n] = body
			continue
		}
		dict := body[:i]
		d.objs[n] = dict
		lm := pdfLenRe.FindSubmatch(dict)
		if lm == nil {
			return nil, fmt.Errorf("object %d: stream without a direct /Length", n)
		}
		l, _ := strconv.Atoi(string(lm[1]))
		start := m[4] + i + len("stream")
		if b[start] == '\r' {
			start++
		}
		if b[start] == '\n' {
			start++
		}
		data := b[start : start+l]
		if bytes.Contains(dict, []byte("/FlateDecode")) {
			r, err := zlib.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("object %d: %w", n, err)
			}
			if data, err = io.ReadAll(r); err != nil {
				return nil, fmt.Errorf("object %d: %w", n, err)
			}
		}
		d.strm[n] = data
	}
	return d, nil
}

// value is the value of key in the dictionary bytes: a reference, a name,
// a number or a nested dictionary or array, as written.
func pdfValue(dict []byte, key string) []byte {
	re := regexp.MustCompile(`/` + key + `[\s/<\[(\d]`)
	loc := re.FindIndex(dict)
	if loc == nil {
		return nil
	}
	rest := dict[loc[0]+1+len(key):]
	rest = bytes.TrimLeft(rest, " \r\n")
	if m := pdfRefRe.Find(rest); m != nil {
		return bytes.TrimSpace(m)
	}
	if bytes.HasPrefix(rest, []byte("<<")) || bytes.HasPrefix(rest, []byte("[")) {
		open, closing := []byte("<<"), []byte(">>")
		if rest[0] == '[' {
			open, closing = []byte("["), []byte("]")
		}
		depth := 0
		for i := 0; i < len(rest); {
			switch {
			case bytes.HasPrefix(rest[i:], open):
				depth++
				i += len(open)
			case bytes.HasPrefix(rest[i:], closing):
				depth--
				i += len(closing)
				if depth == 0 {
					return rest[:i]
				}
			default:
				i++
			}
		}
		return rest
	}
	end := bytes.IndexAny(rest[1:], "/ >]\r\n")
	if end < 0 {
		return rest
	}
	return rest[:end+1]
}

// resolve follows a reference "N 0 R" to the object's bytes.
func (d *pdfDoc) resolve(v []byte) (int, []byte) {
	if m := pdfRefRe.FindSubmatch(v); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n, d.objs[n]
	}
	return 0, v
}

func pdfRefs(v []byte) []int {
	var out []int
	for _, m := range regexp.MustCompile(`(\d+) 0 R`).FindAllSubmatch(v, -1) {
		n, _ := strconv.Atoi(string(m[1]))
		out = append(out, n)
	}
	return out
}

// pages are the page objects in document order.
func (d *pdfDoc) pages() []int {
	var root int
	for _, o := range d.objs {
		if bytes.Contains(o, []byte("/Type/Catalog")) {
			root, _ = d.resolve(pdfValue(o, "Pages"))
		}
	}
	var walk func(n int) []int
	walk = func(n int) []int {
		o := d.objs[n]
		if !bytes.Contains(o, []byte("/Kids")) {
			return []int{n}
		}
		var out []int
		for _, k := range pdfRefs(pdfValue(o, "Kids")) {
			out = append(out, walk(k)...)
		}
		return out
	}
	return walk(root)
}

// cmap is a ToUnicode CMap: code (as hex) to text.
func parseCMap(b []byte) map[string]string {
	m := map[string]string{}
	u := func(h []byte) string {
		raw, _ := hex.DecodeString(string(h))
		var w []uint16
		for i := 0; i+1 < len(raw); i += 2 {
			w = append(w, uint16(raw[i])<<8|uint16(raw[i+1]))
		}
		return string(utf16.Decode(w))
	}
	for _, sec := range regexp.MustCompile(`(?s)beginbfchar(.*?)endbfchar`).FindAllSubmatch(b, -1) {
		for _, p := range regexp.MustCompile(`<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>`).FindAllSubmatch(sec[1], -1) {
			m[strings.ToLower(string(p[1]))] = u(p[2])
		}
	}
	for _, sec := range regexp.MustCompile(`(?s)beginbfrange(.*?)endbfrange`).FindAllSubmatch(b, -1) {
		for _, p := range regexp.MustCompile(`<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>`).FindAllSubmatch(sec[1], -1) {
			lo, _ := strconv.ParseUint(string(p[1]), 16, 32)
			hi, _ := strconv.ParseUint(string(p[2]), 16, 32)
			dst, _ := strconv.ParseUint(string(p[3]), 16, 32)
			for c := lo; c <= hi; c++ {
				m[fmt.Sprintf("%0*x", len(p[1]), c)] = string(rune(dst + c - lo))
			}
		}
	}
	return m
}

// literal decodes a PDF literal string starting after "(", returning its
// bytes and the index after ")".
func pdfLiteral(b []byte, i int) ([]byte, int) {
	var out []byte
	depth := 1
	for i < len(b) {
		c := b[i]
		switch {
		case c == '\\' && i+1 < len(b):
			i++
			switch e := b[i]; e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '\r', '\n':
			default:
				if e >= '0' && e <= '7' {
					v, j := 0, 0
					for j < 3 && i+j < len(b) && b[i+j] >= '0' && b[i+j] <= '7' {
						v = v*8 + int(b[i+j]-'0')
						j++
					}
					out = append(out, byte(v))
					i += j - 1
				} else {
					out = append(out, e)
				}
			}
		case c == '(':
			depth++
			out = append(out, c)
		case c == ')':
			depth--
			if depth == 0 {
				return out, i + 1
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
		i++
	}
	return out, i
}

// Pages is the text of each page, a line per text object.
func Pages(b []byte) ([]string, error) {
	d, err := parsePDF(b)
	if err != nil {
		return nil, err
	}
	var pages []string
	for _, p := range d.pages() {
		_, res := d.resolve(pdfValue(d.objs[p], "Resources"))
		_, fonts := d.resolve(pdfValue(res, "Font"))
		cmaps := map[string]map[string]string{}
		for _, m := range regexp.MustCompile(`/([A-Za-z0-9]+)\s*(\d+) 0 R`).FindAllSubmatch(fonts, -1) {
			fn, _ := strconv.Atoi(string(m[2]))
			tu, _ := d.resolve(pdfValue(d.objs[fn], "ToUnicode"))
			cmaps[string(m[1])] = parseCMap(d.strm[tu])
		}
		var text strings.Builder
		for _, c := range pdfRefs(pdfValue(d.objs[p], "Contents")) {
			s := d.strm[c]
			var cm map[string]string
			show := func(raw []byte) {
				for i := 0; i+1 < len(raw); i += 2 {
					code := hex.EncodeToString(raw[i : i+2])
					text.WriteString(cm[code])
				}
			}
			for i := 0; i < len(s); i++ {
				switch {
				case s[i] == '/' && i+1 < len(s):
					j := i + 1
					for j < len(s) && bytes.IndexByte([]byte(" /[]()<>\r\n"), s[j]) < 0 {
						j++
					}
					rest := bytes.TrimLeft(s[j:], " ")
					if f := regexp.MustCompile(`^[\d.]+ Tf`).Find(rest); f != nil {
						cm = cmaps[string(s[i+1:j])]
					}
					i = j - 1
				case s[i] == '(':
					raw, j := pdfLiteral(s, i+1)
					show(raw)
					i = j - 1
				case s[i] == '<' && i+1 < len(s) && s[i+1] != '<':
					j := bytes.IndexByte(s[i:], '>')
					raw, _ := hex.DecodeString(string(s[i+1 : i+j]))
					show(raw)
					i += j
				case bytes.HasPrefix(s[i:], []byte("ET")) && (i+2 == len(s) || s[i+2] == '\n' || s[i+2] == ' '):
					text.WriteByte('\n')
					i++
				}
			}
		}
		pages = append(pages, text.String())
	}
	return pages, nil
}
