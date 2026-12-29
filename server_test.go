package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const lanClient = "192.168.1.20:50000"

func testServer(t *testing.T, token string) *server {
	t.Helper()
	s := newServer(t.TempDir(), "Test Mac", token, 2, func(string, ...any) {})
	s.freeBytes = func(string) (int64, error) { return 100 * gib, nil }
	return s
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func do(s *server, method, target string, body []byte, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	var req *http.Request
	if body != nil {
		req = httptest.NewRequest(method, target, bytes.NewReader(body))
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.RemoteAddr = lanClient
	for k, v := range headers {
		if k == "RemoteAddr" {
			req.RemoteAddr = v
			continue
		}
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func upload(s *server, name string, body []byte, extra map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	h := map[string]string{"X-Filename": name, "X-SHA256": sum(body)}
	for k, v := range extra {
		h[k] = v
	}
	return do(s, http.MethodPost, "/upload", body, h)
}

func TestHealthHasEveryFieldTheAppDecodes(t *testing.T) {
	s := testServer(t, "")
	rec, out := do(s, http.MethodGet, "/health", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, k := range []string{"status", "device", "dest_dir", "free_bytes", "free_gb", "min_free_gb", "low_space", "media_scan_available", "received_count"} {
		if _, ok := out[k]; !ok {
			t.Errorf("missing %q", k)
		}
	}
	if out["free_gb"] != 100.0 || out["min_free_gb"] != 2.0 || out["low_space"] != false {
		t.Errorf("unexpected values: %v", out)
	}
}

func TestUploadSavesFileAndReportsIt(t *testing.T) {
	s := testServer(t, "")
	body := []byte("motion photo bytes")
	rec, out := upload(s, "IMG%5F0001.MP.jpg", body, map[string]string{"X-Capture-Timestamp": "1700000000.500", "X-Is-Favorite": "1"})
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	for _, k := range []string{"status", "filename", "size_bytes", "sha256", "free_gb", "deduplicated", "media_scanned", "is_favorite"} {
		if _, ok := out[k]; !ok {
			t.Errorf("missing %q", k)
		}
	}
	if out["filename"] != "IMG_0001.MP.jpg" || out["deduplicated"] != false || out["is_favorite"] != true || out["sha256"] != sum(body) {
		t.Errorf("unexpected response: %v", out)
	}
	p := filepath.Join(s.dir, "IMG_0001.MP.jpg")
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("file not saved correctly: %v", err)
	}
	if info, _ := os.Stat(p); info.ModTime().Unix() != 1700000000 {
		t.Errorf("modification time is %v", info.ModTime())
	}
	if _, health := do(s, http.MethodGet, "/health", nil, nil); health["received_count"] != 1.0 {
		t.Errorf("received_count is %v", health["received_count"])
	}
}

func TestSameContentIsDeduplicatedAndOtherContentIsRenamed(t *testing.T) {
	s := testServer(t, "")
	upload(s, "a.MP.jpg", []byte("one"), nil)
	if _, out := upload(s, "a.MP.jpg", []byte("one"), nil); out["deduplicated"] != true || out["filename"] != "a.MP.jpg" {
		t.Errorf("expected a duplicate: %v", out)
	}
	if _, out := upload(s, "a.MP.jpg", []byte("two"), nil); out["deduplicated"] != false || out["filename"] != "a (1).MP.jpg" {
		t.Errorf("expected a numbered name: %v", out)
	}
	if _, out := upload(s, "a.MP.jpg", []byte("two"), nil); out["deduplicated"] != true || out["filename"] != "a (1).MP.jpg" {
		t.Errorf("expected a duplicate of the numbered file: %v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(s.dir, "a.MP.jpg")); string(got) != "one" {
		t.Errorf("the first file was overwritten")
	}
	assertNoPartials(t, s.dir, 2)
}

func TestChecksumMismatchIsRejectedAndLeavesNothing(t *testing.T) {
	s := testServer(t, "")
	rec, _ := upload(s, "bad.jpg", []byte("data"), map[string]string{"X-SHA256": sum([]byte("other"))})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", rec.Code)
	}
	assertNoPartials(t, s.dir, 0)
}

func TestLowSpaceReturns507WithTheFieldsTheAppReads(t *testing.T) {
	s := testServer(t, "")
	s.freeBytes = func(string) (int64, error) { return 1 * gib, nil }
	rec, out := upload(s, "x.jpg", []byte("data"), nil)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("status %d", rec.Code)
	}
	if out["free_gb"] != 1.0 || out["min_free_gb"] != 2.0 {
		t.Errorf("unexpected body: %v", out)
	}
	assertNoPartials(t, s.dir, 0)
}

func TestAccessCode(t *testing.T) {
	s := testServer(t, "123456")
	if rec, _ := do(s, http.MethodGet, "/health", nil, nil); rec.Code != 401 {
		t.Errorf("no code: status %d", rec.Code)
	}
	if rec, _ := do(s, http.MethodGet, "/health", nil, map[string]string{"X-Auth-Token": "123456"}); rec.Code != 200 {
		t.Errorf("right code: status %d", rec.Code)
	}
	if rec, _ := upload(s, "x.jpg", []byte("d"), nil); rec.Code != 401 {
		t.Errorf("upload without code: status %d", rec.Code)
	}
	assertNoPartials(t, s.dir, 0)
}

func TestRepeatedWrongCodesLockTheAddressOut(t *testing.T) {
	s := testServer(t, "123456")
	wrong := map[string]string{"X-Auth-Token": "000000"}
	for i := 0; i < maxAuthFailures; i++ {
		if rec, _ := do(s, http.MethodGet, "/health", nil, wrong); rec.Code != 401 {
			t.Fatalf("attempt %d: status %d", i, rec.Code)
		}
	}
	if rec, _ := do(s, http.MethodGet, "/health", nil, map[string]string{"X-Auth-Token": "123456"}); rec.Code != http.StatusTooManyRequests {
		t.Errorf("locked-out address got status %d", rec.Code)
	}
	other := map[string]string{"X-Auth-Token": "123456", "RemoteAddr": "192.168.1.21:50000"}
	if rec, _ := do(s, http.MethodGet, "/health", nil, other); rec.Code != 200 {
		t.Errorf("another address got status %d", rec.Code)
	}
}

func TestOnlyLocalNetworkAddressesAreServed(t *testing.T) {
	s := testServer(t, "")
	if rec, _ := do(s, http.MethodGet, "/health", nil, map[string]string{"RemoteAddr": "8.8.8.8:1234"}); rec.Code != 403 {
		t.Errorf("public address got status %d", rec.Code)
	}
	if rec, _ := do(s, http.MethodGet, "/", nil, nil); rec.Code != 404 {
		t.Errorf("status page from another device got status %d", rec.Code)
	}
	rec, _ := do(s, http.MethodGet, "/", nil, map[string]string{"RemoteAddr": "127.0.0.1:1234"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Test Mac") {
		t.Errorf("status page on this computer: status %d", rec.Code)
	}
}

func TestMethodsAndUnknownPaths(t *testing.T) {
	s := testServer(t, "")
	if rec, _ := do(s, http.MethodGet, "/upload", nil, nil); rec.Code != 405 {
		t.Errorf("GET /upload: status %d", rec.Code)
	}
	if rec, _ := do(s, http.MethodPost, "/health", []byte("x"), nil); rec.Code != 405 {
		t.Errorf("POST /health: status %d", rec.Code)
	}
	if rec, _ := do(s, http.MethodGet, "/other", nil, nil); rec.Code != 404 {
		t.Errorf("GET /other: status %d", rec.Code)
	}
}

func TestSanitizeFilename(t *testing.T) {
	good := map[string]string{
		"IMG_0001.MP.jpg":            "IMG_0001.MP.jpg",
		"%E7%85%A7%E7%89%87%201.jpg": "照片 1.jpg",
		"..%2F..%2Fetc%2Fpasswd":     "passwd",
		"C%3A%5CWindows%5Cevil.jpg":  "evil.jpg",
		"%2Fabsolute%2Fpath.jpg":     "path.jpg",
		".hidden.jpg":                "_.hidden.jpg",
		"CON.jpg":                    "_CON.jpg",
		"nul":                        "_nul",
		"a%3Cb%3E%3F%2A%7C%22.jpg":   "a_b_____.jpg",
		"trailing.jpg...%20":         "trailing.jpg",
		"line%0Abreak.jpg":           "linebreak.jpg",
	}
	for in, want := range good {
		got, err := sanitizeFilename(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "..", "%2E%2E", "%2F", "%ZZ", "%FF%FE", "...", strings.Repeat("a", 201)} {
		if got, err := sanitizeFilename(in); err == nil {
			t.Errorf("%q: expected an error, got %q", in, got)
		}
	}
}

func TestUnfinishedUploadsAreRemovedAtStart(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".l2m-123.partial"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "kept.jpg"), []byte("x"), 0o644)
	s := newServer(dir, "n", "", 2, func(string, ...any) {})
	if s.received != 1 {
		t.Errorf("received = %d", s.received)
	}
	assertNoPartials(t, dir, 1)
}

func assertNoPartials(t *testing.T, dir string, wantFiles int) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), partialSuffix) {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}
	if len(entries) != wantFiles {
		t.Errorf("folder has %d files, want %d", len(entries), wantFiles)
	}
}
