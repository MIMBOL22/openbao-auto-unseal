package yckms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKMS implements just enough of the Yandex Cloud KMS symmetric crypto API
// for tests. Every request is recorded so tests can assert on protocol details.
type fakeKMS struct {
	key     []byte
	version string
	aad     []byte
	tokens  map[string]bool

	mu       sync.Mutex
	failures []int
	calls    []fakeCall
}

type fakeCall struct {
	op    string
	token string
	aad   []byte
	body  []byte
}

func newFakeKMS(t *testing.T) *fakeKMS {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &fakeKMS{key: key, version: "ver-test-1"}
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	op := ""
	switch {
	case strings.HasSuffix(r.URL.Path, ":encrypt"):
		op = "encrypt"
	case strings.HasSuffix(r.URL.Path, ":decrypt"):
		op = "decrypt"
	default:
		writeJSONError(w, http.StatusNotFound, 5, "unknown method")
		return
	}
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, 12, "method not allowed")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/kms/v1/keys/") {
		writeJSONError(w, http.StatusNotFound, 5, "bad path")
		return
	}

	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{op: op, token: token, body: body})
	var failStatus int
	if len(f.failures) > 0 {
		failStatus = f.failures[0]
		f.failures = f.failures[1:]
	}
	accepted := f.tokens
	f.mu.Unlock()

	if failStatus != 0 {
		writeJSONError(w, failStatus, 13, "injected failure")
		return
	}
	if len(accepted) > 0 && !accepted[token] {
		writeJSONError(w, http.StatusUnauthorized, 16, "unauthenticated")
		return
	}

	if op == "encrypt" {
		f.handleEncrypt(w, body)
		return
	}
	f.handleDecrypt(w, body)
}

func (f *fakeKMS) handleEncrypt(w http.ResponseWriter, body []byte) {
	var req encryptRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid json")
		return
	}
	plaintext, err := base64.StdEncoding.DecodeString(req.Plaintext)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid base64 plaintext")
		return
	}
	aad, err := decodeAAD(req.AADContext)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid aad")
		return
	}
	if !equalBytes(f.aad, aad) {
		writeJSONError(w, http.StatusBadRequest, 3, "aad mismatch")
		return
	}

	gcm := f.gcm()
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		writeJSONError(w, http.StatusInternalServerError, 13, "nonce")
		return
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)

	writeJSON(w, http.StatusOK, encryptResponse{
		KeyID:      "key-test",
		VersionID:  f.version,
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	})
}

func (f *fakeKMS) handleDecrypt(w http.ResponseWriter, body []byte) {
	var req decryptRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid json")
		return
	}
	ciphertext, err := base64.StdEncoding.DecodeString(req.Ciphertext)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid base64 ciphertext")
		return
	}
	aad, err := decodeAAD(req.AADContext)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid aad")
		return
	}
	if !equalBytes(f.aad, aad) {
		writeJSONError(w, http.StatusBadRequest, 3, "aad mismatch")
		return
	}

	gcm := f.gcm()
	if len(ciphertext) < gcm.NonceSize() {
		writeJSONError(w, http.StatusBadRequest, 3, "ciphertext too short")
		return
	}
	nonce, ct := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "decryption failed")
		return
	}

	writeJSON(w, http.StatusOK, decryptResponse{
		KeyID:     "key-test",
		VersionID: f.version,
		Plaintext: base64.StdEncoding.EncodeToString(plaintext),
	})
}

func (f *fakeKMS) gcm() cipher.AEAD {
	block, err := aes.NewCipher(f.key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

func (f *fakeKMS) recorded() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeKMS) queueFailures(statuses ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures = append(f.failures, statuses...)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status, code int, msg string) {
	writeJSON(w, status, map[string]any{"code": code, "message": msg})
}

func decodeAAD(v string) ([]byte, error) {
	if v == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(v)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type fakeTokens struct {
	mu            sync.Mutex
	tokens        []string
	invalidations int
	issued        int
}

func (f *fakeTokens) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.tokens) == 0 {
		return "static-token", nil
	}
	idx := f.invalidations
	if idx >= len(f.tokens) {
		idx = len(f.tokens) - 1
	}
	f.issued++
	return f.tokens[idx], nil
}

func (f *fakeTokens) Invalidate() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.invalidations++
}

func newTestClient(t *testing.T, endpoint string, tokens TokenSource) *Client {
	t.Helper()
	c, err := NewClient(Config{
		Endpoint:   endpoint,
		KeyID:      "key-test",
		Tokens:     tokens,
		Timeout:    2 * time.Second,
		MaxRetries: 3,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	fake := newFakeKMS(t)
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client := newTestClient(t, srv.URL, &fakeTokens{})

	plaintext := []byte("root key material")
	ciphertext, version, err := client.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(ciphertext) == 0 {
		t.Fatal("Encrypt returned empty ciphertext")
	}
	if version != fake.version {
		t.Errorf("version = %q, want %q", version, fake.version)
	}

	got, err := client.Decrypt(context.Background(), ciphertext)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("Decrypt = %q, want %q", got, plaintext)
	}

	calls := fake.recorded()
	if len(calls) != 2 {
		t.Fatalf("got %d calls, want 2", len(calls))
	}
	if calls[0].op != "encrypt" || calls[1].op != "decrypt" {
		t.Errorf("unexpected call order: %s, %s", calls[0].op, calls[1].op)
	}
	for _, c := range calls {
		if c.token != "static-token" {
			t.Errorf("Authorization token = %q", c.token)
		}
	}
}

func TestEncryptUsesAAD(t *testing.T) {
	fake := newFakeKMS(t)
	fake.aad = []byte("openbao-unseal")
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client, err := NewClient(Config{
		Endpoint: srv.URL,
		KeyID:    "key-test",
		AAD:      []byte("openbao-unseal"),
		Tokens:   &fakeTokens{},
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ct, _, err := client.Encrypt(context.Background(), []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := client.Decrypt(context.Background(), ct); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
}

func TestEncryptFailsOnAADMismatch(t *testing.T) {
	fake := newFakeKMS(t)
	fake.aad = []byte("expected")
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client := newTestClient(t, srv.URL, &fakeTokens{})
	if _, _, err := client.Encrypt(context.Background(), []byte("secret")); err == nil {
		t.Fatal("Encrypt succeeded with mismatched AAD")
	}
}

func TestRetryOnServerError(t *testing.T) {
	fake := newFakeKMS(t)
	fake.queueFailures(http.StatusServiceUnavailable, http.StatusBadGateway)
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client := newTestClient(t, srv.URL, &fakeTokens{})
	if _, _, err := client.Encrypt(context.Background(), []byte("secret")); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if got := len(fake.recorded()); got != 3 {
		t.Errorf("got %d attempts, want 3", got)
	}
}

func TestNoRetryOnPermissionDenied(t *testing.T) {
	fake := newFakeKMS(t)
	fake.queueFailures(http.StatusForbidden)
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client := newTestClient(t, srv.URL, &fakeTokens{})
	_, _, err := client.Encrypt(context.Background(), []byte("secret"))
	if err == nil {
		t.Fatal("Encrypt succeeded, want error")
	}
	if !strings.Contains(err.Error(), "http 403") {
		t.Errorf("error = %v, want HTTP 403", err)
	}
	if got := len(fake.recorded()); got != 1 {
		t.Errorf("got %d attempts, want 1 (no retry on 403)", got)
	}
}

func TestRetriesExhausted(t *testing.T) {
	fake := newFakeKMS(t)
	fake.queueFailures(http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests)
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client := newTestClient(t, srv.URL, &fakeTokens{})
	_, _, err := client.Encrypt(context.Background(), []byte("secret"))
	if err == nil {
		t.Fatal("Encrypt succeeded, want error")
	}
	if got := len(fake.recorded()); got != 4 {
		t.Errorf("got %d attempts, want 4", got)
	}
	var apiErr *apiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error type = %T, want *apiError", err)
	}
	if apiErr.StatusCode != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", apiErr.StatusCode)
	}
}

func TestUnauthorizedRefreshesTokenOnce(t *testing.T) {
	fake := newFakeKMS(t)
	fake.tokens = map[string]bool{"token-2": true}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	tokens := &fakeTokens{tokens: []string{"token-1", "token-2"}}
	client := newTestClient(t, srv.URL, tokens)

	if _, _, err := client.Encrypt(context.Background(), []byte("secret")); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if tokens.invalidations != 1 {
		t.Errorf("invalidations = %d, want 1", tokens.invalidations)
	}
	calls := fake.recorded()
	if len(calls) != 2 {
		t.Fatalf("got %d attempts, want 2", len(calls))
	}
	if calls[0].token != "token-1" || calls[1].token != "token-2" {
		t.Errorf("tokens = %q, %q", calls[0].token, calls[1].token)
	}
}

func TestContextCancellationIsNotRetried(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)

	client := newTestClient(t, srv.URL, &fakeTokens{})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, err := client.Encrypt(ctx, []byte("secret"))
	if err == nil {
		t.Fatal("Encrypt succeeded, want context error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("request took %s, expected a fast cancellation", elapsed)
	}
}

func TestInvalidResponses(t *testing.T) {
	t.Run("bad base64 ciphertext", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, encryptResponse{KeyID: "k", VersionID: "v", Ciphertext: "!!!"})
		}))
		defer srv.Close()

		client := newTestClient(t, srv.URL, &fakeTokens{})
		if _, _, err := client.Encrypt(context.Background(), []byte("x")); err == nil {
			t.Fatal("Encrypt succeeded, want decode error")
		}
	})

	t.Run("bad json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not json"))
		}))
		defer srv.Close()

		client := newTestClient(t, srv.URL, &fakeTokens{})
		if _, _, err := client.Encrypt(context.Background(), []byte("x")); err == nil {
			t.Fatal("Encrypt succeeded, want decode error")
		}
	})

	t.Run("empty ciphertext", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, encryptResponse{KeyID: "k", VersionID: "v", Ciphertext: ""})
		}))
		defer srv.Close()

		client := newTestClient(t, srv.URL, &fakeTokens{})
		if _, _, err := client.Encrypt(context.Background(), []byte("x")); err == nil {
			t.Fatal("Encrypt succeeded, want empty ciphertext error")
		}
	})
}

func TestNewClientValidation(t *testing.T) {
	tests := map[string]Config{
		"missing key id": {Endpoint: "https://kms.yandex", Tokens: &fakeTokens{}},
		"missing tokens": {Endpoint: "https://kms.yandex", KeyID: "k"},
		"bad endpoint":   {Endpoint: "kms.yandex", KeyID: "k", Tokens: &fakeTokens{}},
		"bad scheme":     {Endpoint: "ftp://kms.yandex", KeyID: "k", Tokens: &fakeTokens{}},
	}
	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := NewClient(cfg); err == nil {
				t.Fatal("NewClient succeeded, want error")
			}
		})
	}
}

func TestErrorDoesNotContainRequestPayload(t *testing.T) {
	fake := newFakeKMS(t)
	fake.queueFailures(http.StatusForbidden)
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client := newTestClient(t, srv.URL, &fakeTokens{})
	secret := "super-secret-plaintext"
	_, _, err := client.Encrypt(context.Background(), []byte(secret))
	if err == nil {
		t.Fatal("Encrypt succeeded, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked plaintext: %v", err)
	}
	if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString([]byte(secret))) {
		t.Fatalf("error leaked encoded plaintext: %v", err)
	}
}
