// Command fake-slack is the lab's stand-in for the Slack Web API
// (test/e2e/manifests/reports.yaml): the server's slack.apiURL points here
// (test/e2e/server-values.yaml), so the lab never posts to a real Slack
// workspace. It answers what Olympos calls and keeps what it was sent, in
// memory:
//
//	POST /api/files.getUploadURLExternal   an upload URL on this server
//	POST /api/upload/<id>                  the file (multipart, field "file")
//	POST /api/files.completeUploadExternal shares the file with its blocks
//	POST /api/chat.postMessage             a notification
//	GET  /posts                            what was posted, oldest first
//	DELETE /posts                          forgets it
//	POST /fail?error=E                     every later /api/ call fails with
//	                                       Slack error E (missing_scope, …)
//	DELETE /fail                           back to answering ok
//
// Every /api/ call must carry the bot token of $FAKE_SLACK_TOKEN (as Slack
// would: else "invalid_auth"). The token is checked, never kept: the posts
// hold the fields Olympos sent, without it, so a test can look for it.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
)

const (
	addr    = ":8080"
	maxFile = 32 << 20
)

// post is one call that reached a channel.
type post struct {
	Method string `json:"method"` // files.completeUploadExternal or chat.postMessage
	// Fields are the form fields of the call, without the token.
	Fields map[string]string `json:"fields"`
	// The shared file (files.completeUploadExternal).
	FileName   string `json:"file_name,omitempty"`
	FileSHA256 string `json:"file_sha256,omitempty"`
	File       []byte `json:"file,omitempty"`
}

type upload struct {
	name string
	data []byte
}

type server struct {
	token string

	mu      sync.Mutex
	uploads map[string]*upload
	posts   []post
	failure string // the error every /api/ call answers, when set
}

func main() {
	token := os.Getenv("FAKE_SLACK_TOKEN")
	if token == "" {
		log.Fatal("FAKE_SLACK_TOKEN is not set")
	}
	s := &server{token: token, uploads: map[string]*upload{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("GET /posts", s.list)
	mux.HandleFunc("DELETE /posts", s.clear)
	mux.HandleFunc("POST /fail", s.setFailure)
	mux.HandleFunc("DELETE /fail", s.setFailure)
	mux.HandleFunc("POST /api/files.getUploadURLExternal", s.authed(s.uploadURL))
	mux.HandleFunc("POST /api/upload/{id}", s.authed(s.upload))
	mux.HandleFunc("POST /api/files.completeUploadExternal", s.authed(s.complete))
	mux.HandleFunc("POST /api/chat.postMessage", s.authed(s.message))
	log.Printf("fake Slack API on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func slackError(w http.ResponseWriter, e string) { reply(w, map[string]any{"ok": false, "error": e}) }

// authed answers invalid_auth unless the call carries the bot token, in the
// Authorization header or the form, as Slack accepts both.
func (s *server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxFile+1<<20)
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			if err := r.ParseForm(); err != nil {
				slackError(w, "invalid_form_data")
				return
			}
			if f := r.PostForm.Get("token"); f != "" {
				tok = f
			}
		}
		if tok != s.token {
			log.Printf("%s: invalid_auth", r.URL.Path)
			slackError(w, "invalid_auth")
			return
		}
		s.mu.Lock()
		failure := s.failure
		s.mu.Unlock()
		if failure != "" {
			log.Printf("%s: %s (POST /fail)", r.URL.Path, failure)
			slackError(w, failure)
			return
		}
		h(w, r)
	}
}

// fields are a call's form fields, without the token.
func fields(r *http.Request) map[string]string {
	out := map[string]string{}
	for k, v := range r.PostForm {
		if k != "token" && len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}

func (s *server) uploadURL(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	id := "F" + strings.ToUpper(hex.EncodeToString(b))
	s.mu.Lock()
	s.uploads[id] = &upload{name: r.PostForm.Get("filename")}
	s.mu.Unlock()
	// Under the API URL: the client sends the token only there.
	reply(w, map[string]any{"ok": true, "upload_url": "http://" + r.Host + "/api/upload/" + id, "file_id": id})
}

func (s *server) upload(w http.ResponseWriter, r *http.Request) {
	f, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.uploads[r.PathValue("id")]
	if u == nil {
		http.NotFound(w, r)
		return
	}
	u.data = data
	_, _ = io.WriteString(w, "OK - "+r.PathValue("id"))
}

func (s *server) complete(w http.ResponseWriter, r *http.Request) {
	var files []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal([]byte(r.PostForm.Get("files")), &files); err != nil || len(files) != 1 {
		slackError(w, "invalid_arguments")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.uploads[files[0].ID]
	if u == nil || u.data == nil {
		slackError(w, "file_not_found")
		return
	}
	delete(s.uploads, files[0].ID)
	sum := sha256.Sum256(u.data)
	s.posts = append(s.posts, post{Method: "files.completeUploadExternal", Fields: fields(r), FileName: u.name,
		FileSHA256: hex.EncodeToString(sum[:]), File: u.data})
	log.Printf("file %s (%d bytes) shared in %s", u.name, len(u.data), r.PostForm.Get("channel_id"))
	reply(w, map[string]any{"ok": true, "files": []map[string]string{{"id": files[0].ID, "title": files[0].Title}}})
}

func (s *server) message(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.posts = append(s.posts, post{Method: "chat.postMessage", Fields: fields(r)})
	s.mu.Unlock()
	reply(w, map[string]any{"ok": true, "channel": r.PostForm.Get("channel"), "ts": "1700000000.000100"})
}

func (s *server) list(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reply(w, append([]post{}, s.posts...))
}

func (s *server) setFailure(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.failure = ""
	if r.Method == http.MethodPost {
		s.failure = r.URL.Query().Get("error")
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) clear(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	s.posts = nil
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
