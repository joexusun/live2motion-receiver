package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	gib             = 1 << 30
	maxUploadBytes  = 64 * gib
	maxConcurrent   = 4
	maxAuthFailures = 5
	authLockout     = time.Minute
	partialSuffix   = ".partial"
)

type receivedFile struct {
	Name string
	Size string
	When string
}

type authState struct {
	failures int
	until    time.Time
}

type server struct {
	dir       string
	name      string
	token     string // empty means no access code is required
	minFree   int64
	port      int
	logf      func(string, ...any)
	freeBytes func(string) (int64, error)

	slots chan struct{}

	mu       sync.Mutex // guards everything below and the final rename of an upload
	received int
	recent   []receivedFile
	auth     map[string]*authState
}

func newServer(dir, name, token string, minFreeGB float64, logf func(string, ...any)) *server {
	s := &server{
		dir:       dir,
		name:      name,
		token:     token,
		minFree:   int64(minFreeGB * gib),
		logf:      logf,
		freeBytes: freeBytes,
		slots:     make(chan struct{}, maxConcurrent),
		auth:      map[string]*authState{},
	}
	s.received = s.prepareDir()
	return s
}

// prepareDir removes unfinished uploads left by an earlier run and counts the files already there.
func (s *server) prepareDir() int {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if strings.HasPrefix(e.Name(), ".l2m-") && strings.HasSuffix(e.Name(), partialSuffix) {
			_ = os.Remove(filepath.Join(s.dir, e.Name()))
			continue
		}
		if !strings.HasPrefix(e.Name(), ".") {
			n++
		}
	}
	return n
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if ip == nil || !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		writeError(w, http.StatusForbidden, "forbidden", "Only devices on the local network may connect.")
		return
	}
	switch r.URL.Path {
	case "/health":
		if !allowMethod(w, r, http.MethodGet) || !s.authorize(w, r, ip) {
			return
		}
		s.handleHealth(w)
	case "/upload":
		if !allowMethod(w, r, http.MethodPost) || !s.authorize(w, r, ip) {
			return
		}
		s.handleUpload(w, r)
	case "/":
		if !ip.IsLoopback() {
			writeError(w, http.StatusNotFound, "not_found", "Not found.")
			return
		}
		if !allowMethod(w, r, http.MethodGet) {
			return
		}
		s.handleStatusPage(w)
	default:
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	}
}

func remoteIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
	return false
}

// authorize checks the access code and locks an address out for a minute after repeated wrong codes.
func (s *server) authorize(w http.ResponseWriter, r *http.Request, ip net.IP) bool {
	if s.token == "" {
		return true
	}
	key := ip.String()
	now := time.Now()

	s.mu.Lock()
	st := s.auth[key]
	if st != nil && now.Before(st.until) {
		s.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(authLockout/time.Second)))
		writeError(w, http.StatusTooManyRequests, "locked_out", "Too many wrong access codes. Try again in a minute.")
		return false
	}
	ok := subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Auth-Token")), []byte(s.token)) == 1
	if ok {
		delete(s.auth, key)
	} else {
		if st == nil {
			if len(s.auth) > 4096 {
				s.auth = map[string]*authState{}
			}
			st = &authState{}
			s.auth[key] = st
		}
		if st.failures++; st.failures >= maxAuthFailures {
			st.failures = 0
			st.until = now.Add(authLockout)
		}
	}
	s.mu.Unlock()

	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "The access code is missing or wrong.")
	}
	return ok
}

func (s *server) handleHealth(w http.ResponseWriter) {
	free, err := s.freeBytes(s.dir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", "The destination folder is not available.")
		return
	}
	s.mu.Lock()
	received := s.received
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "ok",
		"device":               s.name,
		"dest_dir":             s.dir,
		"free_bytes":           free,
		"free_gb":              toGB(free),
		"min_free_gb":          toGB(s.minFree),
		"low_space":            free < s.minFree,
		"media_scan_available": false,
		"received_count":       received,
	})
}

func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	name, err := sanitizeFilename(r.Header.Get("X-Filename"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_filename", err.Error())
		return
	}
	size := r.ContentLength
	if size < 0 {
		writeError(w, http.StatusLengthRequired, "length_required", "Content-Length is required.")
		return
	}
	if size > maxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "The file is too large.")
		return
	}
	wantSHA := strings.ToLower(strings.TrimSpace(r.Header.Get("X-SHA256")))
	if wantSHA != "" && !isSHA256Hex(wantSHA) {
		writeError(w, http.StatusBadRequest, "bad_checksum", "X-SHA256 must be 64 hexadecimal characters.")
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "busy", "Too many uploads at once.")
		return
	}

	free, err := s.freeBytes(s.dir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", "The destination folder is not available.")
		return
	}
	if free-size < s.minFree {
		writeJSON(w, http.StatusInsufficientStorage, map[string]any{
			"status":      "low_space",
			"error":       "Not enough free space on the receiver.",
			"free_gb":     toGB(free),
			"min_free_gb": toGB(s.minFree),
		})
		return
	}

	tmp, err := os.CreateTemp(s.dir, ".l2m-*"+partialSuffix)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", "Could not create a file in the destination folder.")
		return
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	hash := sha256.New()
	body := &progressReader{r: r.Body, rc: http.NewResponseController(w)}
	n, copyErr := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(body, size))
	_ = tmp.Chmod(0o644)
	closeErr := tmp.Close()
	if copyErr != nil || n != size {
		writeError(w, http.StatusBadRequest, "incomplete", "The upload was interrupted.")
		return
	}
	if closeErr != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", "Could not write the file.")
		return
	}
	gotSHA := hex.EncodeToString(hash.Sum(nil))
	if wantSHA != "" && wantSHA != gotSHA {
		writeError(w, http.StatusUnprocessableEntity, "checksum_mismatch", "The received data does not match X-SHA256.")
		return
	}

	if ts := captureTime(r.Header.Get("X-Capture-Timestamp")); !ts.IsZero() {
		_ = os.Chtimes(tmpPath, ts, ts)
	}

	finalName, dup, err := s.commit(tmpPath, name, size, gotSHA)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", "Could not save the file.")
		return
	}
	keep = !dup

	if dup {
		s.logf("Already have  %s", finalName)
	} else {
		s.logf("Received      %s  (%s)", finalName, humanSize(size))
	}
	free, _ = s.freeBytes(s.dir)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"filename":      finalName,
		"size_bytes":    size,
		"sha256":        gotSHA,
		"free_gb":       toGB(free),
		"deduplicated":  dup,
		"media_scanned": false,
		"is_favorite":   r.Header.Get("X-Is-Favorite") == "1",
	})
}

// commit moves a finished upload into place. A file with the same name and the
// same content is reported as a duplicate. A file with the same name and other
// content is kept, and the new one gets a numbered name.
func (s *server) commit(tmpPath, name string, size int64, sum string) (finalName string, dup bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := name
	for i := 1; ; i++ {
		target := filepath.Join(s.dir, candidate)
		info, statErr := os.Lstat(target)
		if errors.Is(statErr, os.ErrNotExist) {
			if err := os.Rename(tmpPath, target); err != nil {
				return "", false, err
			}
			s.received++
			s.recent = append([]receivedFile{{Name: candidate, Size: humanSize(size), When: time.Now().Format("15:04:05")}}, s.recent...)
			if len(s.recent) > 20 {
				s.recent = s.recent[:20]
			}
			return candidate, false, nil
		}
		if statErr != nil {
			return "", false, statErr
		}
		if info.Mode().IsRegular() && info.Size() == size {
			if existing, hashErr := fileSHA256(target); hashErr == nil && existing == sum {
				return candidate, true, nil
			}
		}
		if i > 9999 {
			return "", false, errors.New("too many files with the same name")
		}
		candidate = numberedName(name, i)
	}
}

// numberedName turns "IMG_1.MP.jpg" into "IMG_1 (2).MP.jpg".
func numberedName(name string, n int) string {
	stem, ext := name, ""
	if i := strings.IndexByte(name, '.'); i > 0 {
		stem, ext = name[:i], name[i:]
	}
	return fmt.Sprintf("%s (%d)%s", stem, n, ext)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// progressReader drops a connection that sends nothing for a minute.
type progressReader struct {
	r  io.Reader
	rc *http.ResponseController
}

func (p *progressReader) Read(b []byte) (int, error) {
	_ = p.rc.SetReadDeadline(time.Now().Add(time.Minute))
	return p.r.Read(b)
}

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// sanitizeFilename turns the percent-encoded X-Filename header into a plain
// file name that is safe on macOS and Windows. Any directory part is dropped.
func sanitizeFilename(header string) (string, error) {
	if header == "" {
		return "", errors.New("X-Filename is required.")
	}
	decoded, err := url.PathUnescape(header)
	if err != nil || !utf8.ValidString(decoded) {
		return "", errors.New("X-Filename is not valid percent-encoded UTF-8.")
	}
	name := path.Base(strings.ReplaceAll(decoded, `\`, "/"))
	if name == "/" {
		return "", errors.New("X-Filename does not contain a usable file name.")
	}
	name = strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7F:
			return -1
		case strings.ContainsRune(`<>:"|?*/`, r):
			return '_'
		}
		return r
	}, name)
	name = strings.TrimRight(name, ". ")
	name = strings.TrimLeft(name, " ")
	if name == "" || name == "." || name == ".." {
		return "", errors.New("X-Filename does not contain a usable file name.")
	}
	if strings.HasPrefix(name, ".") {
		name = "_" + name
	}
	stem := name
	if i := strings.IndexByte(name, '.'); i >= 0 {
		stem = name[:i]
	}
	if windowsReserved[strings.ToUpper(strings.TrimSpace(stem))] {
		name = "_" + name
	}
	if len(name) > 200 {
		return "", errors.New("X-Filename is too long.")
	}
	return name, nil
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// captureTime parses X-Capture-Timestamp (seconds since 1970, may have a fraction).
func captureTime(header string) time.Time {
	secs, err := strconv.ParseFloat(strings.TrimSpace(header), 64)
	if err != nil || secs <= 0 || secs > float64(time.Now().Add(24*time.Hour).Unix()) {
		return time.Time{}
	}
	whole := int64(secs)
	return time.Unix(whole, int64((secs-float64(whole))*1e9))
}

func toGB(b int64) float64 {
	return float64(int64(float64(b)/gib*100+0.5)) / 100
}

func humanSize(b int64) string {
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GB", float64(b)/gib)
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, status, message string) {
	writeJSON(w, code, map[string]any{"status": status, "error": message})
}

var statusPage = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>Live2Motion Desktop Receiver</title>
<style>
body{font:15px/1.5 -apple-system,"Segoe UI",sans-serif;max-width:640px;margin:40px auto;padding:0 20px;color:#1d1d1f}
h1{font-size:22px} dt{color:#6e6e73;font-size:13px;margin-top:14px} dd{margin:0;font-size:17px}
code{font:600 22px ui-monospace,Consolas,monospace;letter-spacing:2px}
table{border-collapse:collapse;width:100%;margin-top:8px} td{padding:6px 0;border-top:1px solid #e5e5ea}
td:last-child{text-align:right;color:#6e6e73} .muted{color:#6e6e73}
</style></head><body>
<h1>Live2Motion Desktop Receiver</h1>
<dl>
<dt>Name</dt><dd>{{.Name}}</dd>
<dt>Address</dt><dd>{{range .Addrs}}{{.}} &nbsp; {{else}}<span class="muted">No network connection</span>{{end}}</dd>
<dt>Port</dt><dd>{{.Port}}</dd>
<dt>Access code</dt><dd>{{if .Token}}<code>{{.Token}}</code>{{else}}<span class="muted">Off. Any device on this network can send files.</span>{{end}}</dd>
<dt>Saving to</dt><dd>{{.Dir}}</dd>
<dt>Files in folder</dt><dd>{{.Received}}</dd>
</dl>
<h2 style="font-size:17px;margin-top:28px">Received since start</h2>
{{if .Recent}}<table>{{range .Recent}}<tr><td>{{.Name}}</td><td>{{.Size}} · {{.When}}</td></tr>{{end}}</table>
{{else}}<p class="muted">Nothing yet.</p>{{end}}
</body></html>`))

func (s *server) handleStatusPage(w http.ResponseWriter) {
	var addrs []string
	for _, a := range lanAddrs() {
		addrs = append(addrs, a.ip.String())
	}
	s.mu.Lock()
	data := struct {
		Name, Dir, Token string
		Addrs            []string
		Port, Received   int
		Recent           []receivedFile
	}{s.name, s.dir, s.token, addrs, s.port, s.received, append([]receivedFile(nil), s.recent...)}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = statusPage.Execute(w, data)
}
