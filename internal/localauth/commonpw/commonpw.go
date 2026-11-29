// Package commonpw holds the list of common passwords that local accounts
// refuse (README.md: source and license).
package commonpw

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"sort"
	"sync"
)

//go:embed list.txt.gz
var listGz []byte

var (
	once sync.Once
	list []string
)

func load() {
	zr, err := gzip.NewReader(bytes.NewReader(listGz))
	if err != nil {
		panic("commonpw: " + err.Error())
	}
	sc := bufio.NewScanner(zr)
	out := make([]string, 0, 100_000)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	if err := sc.Err(); err != nil {
		panic("commonpw: " + err.Error())
	}
	list = out
}

// Contains reports whether w, NFKC-normalised and lowercased by the
// caller, is on the list. The list is loaded at the first call.
func Contains(w string) bool {
	once.Do(load)
	i := sort.SearchStrings(list, w)
	return i < len(list) && list[i] == w
}

// Len is the number of entries.
func Len() int {
	once.Do(load)
	return len(list)
}
