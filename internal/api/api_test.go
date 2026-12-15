package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IMRNES/goc2/internal/crypto"
	"github.com/IMRNES/goc2/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("GOC2_TEST_DSN")
	if dsn == "" {
		t.Skip("GOC2_TEST_DSN not set; skipping PostgreSQL-backed API test")
	}
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.DB.Exec(`TRUNCATE listeners, clients, tasks, credentials, forwarders, pty_sessions`)
		st.DB.Close()
	})
	_, _ = st.DB.Exec(`TRUNCATE listeners, clients, tasks, credentials, forwarders, pty_sessions`)
	return st
}

func newTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st := testStore(t)
	dir := t.TempDir()
	for _, n := range []string{"beacon-linux-amd64", "beacon-windows-amd64.exe", "beacon-windows-386.exe",
		"beacon-linux-arm64", "beacon-darwin-amd64", "beacon-darwin-arm64"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("BEACON:"+n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return New(st, "test-token", dir), st
}

func doJSON(t *testing.T, h http.Handler, method, path, token string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestOperatorAuthRequired(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec, _ := doJSON(t, h, "GET", "/api/v1/c2/clients", "", nil)
	if rec.Code != 401 {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, "GET", "/api/v1/c2/clients", "wrong", nil)
	if rec.Code != 401 {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}
	rec, out := doJSON(t, h, "GET", "/api/v1/c2/clients", "test-token", nil)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := out["data"].([]any); !ok {
		t.Fatalf("expected data array, got %v", out)
	}
}

func TestListenerLifecycleAndGenerate(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	// Bind an ephemeral port by asking the OS first.
	rec, out := doJSON(t, h, "POST", "/api/v1/c2/listeners", "test-token", map[string]any{
		"name": "lab-http", "protocol": "http", "host": "127.0.0.1", "port": 0,
		"encoder": "aes", "password": "pw", "enabled": false,
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 for port 0, got %d", rec.Code)
	}
	// A listener with enabled=false so the test does not bind a public port.
	rec, out = doJSON(t, h, "POST", "/api/v1/c2/listeners", "test-token", map[string]any{
		"name": "lab-http", "protocol": "http", "host": "127.0.0.1", "port": 18999,
		"encoder": "aes", "password": "pw", "enabled": false,
	})
	if rec.Code != 200 {
		t.Fatalf("create listener: %d %s", rec.Code, rec.Body.String())
	}
	data := out["data"].(map[string]any)
	lid := data["id"].(string)
	if lid == "" || data["status"] != "stopped" {
		t.Fatalf("unexpected listener: %v", data)
	}
	rec, out = doJSON(t, h, "GET", "/api/v1/c2/listeners", "test-token", nil)
	if rec.Code != 200 || len(out["data"].([]any)) != 1 {
		t.Fatalf("list listeners: %d %v", rec.Code, out)
	}
	rec, out = doJSON(t, h, "POST", "/api/v1/c2/generate", "test-token", map[string]any{
		"listener_id": lid, "format": "linux_elf", "server": "10.0.0.5",
	})
	if rec.Code != 200 {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body.String())
	}
	b64 := out["binary_b64"].(string)
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("BEACON:")) {
		t.Fatalf("generated payload does not start with the beacon binary")
	}
	if !bytes.HasSuffix(raw, []byte("GOC2CFG1")) {
		t.Fatalf("generated payload is missing the GOC2CFG1 trailer")
	}
	if out["filename"] != "beacon.elf" {
		t.Fatalf("unexpected filename %v", out["filename"])
	}
	// Trailer must carry the overridden server and listener id.
	tail := raw[len(raw)-17-len(`{"protocol":"http","server":"10.0.0.5:18999","listener":"`+lid+`","encoder":"aes","password":"pw","interval":5,"jitter":0.2}`):]
	if !strings.Contains(string(tail), `"server":"10.0.0.5:18999"`) {
		t.Fatalf("trailer missing server override: %q", tail)
	}
	rec, _ = doJSON(t, h, "POST", "/api/v1/c2/generate", "test-token", map[string]any{
		"listener_id": lid, "format": "amd64_dll",
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 for unsupported format, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, "DELETE", "/api/v1/c2/listeners/"+lid, "test-token", nil)
	if rec.Code != 204 {
		t.Fatalf("delete listener: %d", rec.Code)
	}
}

func TestBeaconRegisterPollAndOutput(t *testing.T) {
	srv, st := newTestServer(t)
	h := srv.Handler()
	l := &store.Listener{ID: "ls_test", Name: "lab", Protocol: "http", Host: "127.0.0.1", Port: 18998,
		Mode: "reverse", Encoder: "aes", Password: "pw", Enabled: false, Status: "running",
		Config: map[string]any{}, DisguiseType: "none", BeaconProtocolVersion: 2, ProjectID: "default"}
	if err := st.CreateListener(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	enc := func(v any) []byte {
		raw, _ := json.Marshal(v)
		out, err := crypto.Encrypt("aes", "pw", raw)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	dec := func(b []byte) map[string]any {
		raw, err := crypto.Decrypt("aes", "pw", b)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		return m
	}
	post := func(path string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. register
	rec := post("/api/v1/c2/e/ls_test/register", enc(map[string]any{
		"hostname": "victim", "username": "root", "os_type": "linux", "arch": "amd64",
		"interval": 3, "jitter": 0.1, "privilege": "root",
	}))
	if rec.Code != 200 {
		t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
	}
	reg := dec(rec.Body.Bytes())
	cid, _ := reg["client_id"].(string)
	if cid == "" {
		t.Fatalf("no client_id in register response: %v", reg)
	}

	// 2. operator sees the client
	_, out := doJSON(t, h, "GET", "/api/v1/c2/clients", "test-token", nil)
	clients := out["data"].([]any)
	if len(clients) != 1 {
		t.Fatalf("expected 1 client, got %d", len(clients))
	}
	c := clients[0].(map[string]any)
	if c["hostname"] != "victim" || c["id"] != cid || c["osType"] != "linux" {
		t.Fatalf("unexpected client: %v", c)
	}

	// 3. enqueue a task and see it delivered on the next beacon poll
	rec, out = doJSON(t, h, "POST", "/api/v1/c2/clients/"+cid+"/tasks", "test-token", map[string]any{
		"type": "exec", "args": map[string]any{"cmd": "id"},
	})
	if rec.Code != 200 {
		t.Fatalf("enqueue: %d %s", rec.Code, rec.Body.String())
	}
	tid := out["data"].(map[string]any)["taskId"].(string)
	if tid == "" {
		t.Fatal("empty taskId")
	}
	rec = post("/api/v1/c2/e/ls_test/beacon/"+cid, enc(map[string]any{"interval": 3, "jitter": 0.1}))
	if rec.Code != 200 {
		t.Fatalf("beacon: %d %s", rec.Code, rec.Body.String())
	}
	beat := dec(rec.Body.Bytes())
	tasks := beat["tasks"].([]any)
	if len(tasks) != 1 {
		t.Fatalf("expected 1 task, got %v", beat)
	}
	t0 := tasks[0].(map[string]any)
	if t0["id"] != tid || t0["type"] != "exec" {
		t.Fatalf("unexpected task: %v", t0)
	}
	// Second poll returns nothing (task is already sent).
	rec = post("/api/v1/c2/e/ls_test/beacon/"+cid, enc(map[string]any{}))
	if n := len(dec(rec.Body.Bytes())["tasks"].([]any)); n != 0 {
		t.Fatalf("task delivered twice: %d", n)
	}

	// 4. output completes the task
	rec = post("/api/v1/c2/e/ls_test/output/"+cid, enc(map[string]any{
		"task_id": tid, "output": "uid=0(root)", "error": "",
	}))
	if rec.Code != 200 {
		t.Fatalf("output: %d %s", rec.Code, rec.Body.String())
	}
	rec, out = doJSON(t, h, "GET", "/api/v1/c2/clients/"+cid+"/tasks?taskId="+tid, "test-token", nil)
	if rec.Code != 200 {
		t.Fatalf("list tasks: %d", rec.Code)
	}
	list := out["data"].([]any)
	if len(list) != 1 {
		t.Fatalf("expected 1 task, got %d", len(list))
	}
	task := list[0].(map[string]any)
	if task["status"] != "done" || task["output"] != "uid=0(root)" {
		t.Fatalf("task not completed: %v", task)
	}

	// 5. notes, delete
	rec, _ = doJSON(t, h, "PUT", "/api/v1/c2/clients/"+cid+"/notes", "test-token", map[string]any{"notes": "owned"})
	if rec.Code != 200 {
		t.Fatalf("notes: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, "DELETE", "/api/v1/c2/clients/"+cid, "test-token", nil)
	if rec.Code != 204 {
		t.Fatalf("delete client: %d", rec.Code)
	}
	_, out = doJSON(t, h, "GET", "/api/v1/c2/clients", "test-token", nil)
	if n := len(out["data"].([]any)); n != 0 {
		t.Fatalf("client still listed after delete: %d", n)
	}
}

func TestBeaconRejectsWrongPassword(t *testing.T) {
	srv, st := newTestServer(t)
	h := srv.Handler()
	l := &store.Listener{ID: "ls_pw", Name: "lab2", Protocol: "http", Host: "127.0.0.1", Port: 18997,
		Mode: "reverse", Encoder: "aes", Password: "correct", Enabled: false, Status: "running",
		Config: map[string]any{}, DisguiseType: "none", BeaconProtocolVersion: 2, ProjectID: "default"}
	if err := st.CreateListener(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"hostname": "x"})
	body, _ := crypto.Encrypt("aes", "wrong", raw)
	req := httptest.NewRequest("POST", "/api/v1/c2/e/ls_pw/register", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for wrong password, got %d", rec.Code)
	}
}
