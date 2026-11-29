//go:build ignore

// gen builds list.txt.gz from the SecLists source file (README.md):
//
//	go run gen.go <xato-net-10-million-passwords.txt> <list.txt.gz>
package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// The same bounds as the password policy: shorter or longer passwords are
// refused by length, so listing them would only make the binary larger.
const (
	minLen = 14
	maxLen = 128
	keep   = 100_000
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run gen.go <source> <list.txt.gz>")
		os.Exit(2)
	}
	in, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer in.Close()
	// The source is ordered by frequency: keep the first entries that pass
	// the length rule.
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(in)
	for sc.Scan() && len(out) < keep {
		line := sc.Text()
		if !utf8.ValidString(line) {
			continue
		}
		w := strings.ToLower(norm.NFKC.String(strings.TrimSpace(line)))
		if n := utf8.RuneCountInString(w); n < minLen || n > maxLen || seen[w] || strings.ContainsAny(w, "\n\r") {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}
	if len(out) < keep {
		panic(fmt.Sprintf("only %d entries", len(out)))
	}
	sort.Strings(out)
	f, err := os.Create(os.Args[2])
	if err != nil {
		panic(err)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	for _, w := range out {
		fmt.Fprintln(zw, w)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
