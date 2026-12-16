// Command capture fetches NATS monitoring endpoints and writes each response to a file.
// Usage: capture <outdir> <server-host> <set-name> [name=pathquery ...]
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	out, host := os.Args[1], os.Args[2]
	client := &http.Client{Timeout: 10 * time.Second}
	idx, err := os.OpenFile(filepath.Join(out, "requests.tsv"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		panic(err)
	}
	defer idx.Close()
	for _, spec := range os.Args[3:] {
		name, pq, _ := strings.Cut(spec, "=")
		resp, err := client.Get("http://" + host + ":8222" + pq)
		if err != nil {
			panic(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		ext := ".json"
		if resp.StatusCode != 200 {
			ext = ".txt"
		}
		file := name + ext
		if err := os.WriteFile(filepath.Join(out, file), append(body, '\n'), 0o644); err != nil {
			panic(err)
		}
		fmt.Fprintf(idx, "%s\t%s\t%d\t%s\n", host, pq, resp.StatusCode, file)
	}
}
