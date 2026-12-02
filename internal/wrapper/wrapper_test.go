package wrapper

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"google.golang.org/protobuf/proto"
)

// testKMS is a minimal Yandex Cloud KMS symmetric crypto API fake.
type testKMS struct {
	key        []byte
	versionID  string
	requireAAD []byte
	reject     bool
	encrypts   atomic.Int64
	decrypts   atomic.Int64
}

func newTestKMS(t *testing.T) (*testKMS, *httptest.Server) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	k := &testKMS{key: key, versionID: "ver-1"}
	srv := httptest.NewServer(http.HandlerFunc(k.handle))
	t.Cleanup(srv.Close)
	return k, srv
}

func (k *testKMS) handle(w http.ResponseWriter, r *http.Request) {
	if k.reject {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":7,"message":"permission denied"}`))
		return
	}

	switch {
	case strings.HasSuffix(r.URL.Path, ":encrypt"):
		k.encrypts.Add(1)
		var req struct {
			AADContext string `json:"aadContext"`
			Plaintext  string `json:"plaintext"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		pt, err := base64.StdEncoding.DecodeString(req.Plaintext)
		if err != nil {
			http.Error(w, "bad plaintext", http.StatusBadRequest)
			return
		}
		aad, _ := base64.StdEncoding.DecodeString(req.AADContext)
		if !bytesEqual(k.requireAAD, aad) {
			http.Error(w, "aad mismatch", http.StatusBadRequest)
			return
		}
		gcm := k.gcm()
		nonce := make([]byte, gcm.NonceSize())
		_, _ = rand.Read(nonce)
		sealed := gcm.Seal(nonce, nonce, pt, aad)
		writeJSON(w, map[string]string{
			"keyId":      "key-1",
			"versionId":  k.versionID,
			"ciphertext": base64.StdEncoding.EncodeToString(sealed),
		})

	case strings.HasSuffix(r.URL.Path, ":decrypt"):
		k.decrypts.Add(1)
		var req struct {
			AADContext string `json:"aadContext"`
			Ciphertext string `json:"ciphertext"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		ct, err := base64.StdEncoding.DecodeString(req.Ciphertext)
		if err != nil {
			http.Error(w, "bad ciphertext", http.StatusBadRequest)
			return
		}
		aad, _ := base64.StdEncoding.DecodeString(req.AADContext)
		if !bytesEqual(k.requireAAD, aad) {
			http.Error(w, "aad mismatch", http.StatusBadRequest)
			return
		}
		gcm := k.gcm()
		if len(ct) < gcm.NonceSize() {
			http.Error(w, "short ciphertext", http.StatusBadRequest)
			return
		}
		pt, err := gcm.Open(nil, ct[:gcm.NonceSize()], ct[gcm.NonceSize():], aad)
		if err != nil {
			http.Error(w, "decrypt failed", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{
			"keyId":     "key-1",
			"versionId": k.versionID,
			"plaintext": base64.StdEncoding.EncodeToString(pt),
		})

	default:
		http.NotFound(w, r)
	}
}

func (k *testKMS) gcm() cipher.AEAD {
	block, err := aes.NewCipher(k.key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func bytesEqual(a, b []byte) bool {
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

// clearEnv makes tests hermetic regardless of the developer's environment.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		EnvKeyID, EnvSAKeyFile, EnvEndpoint, EnvIAMToken, EnvTimeout,
		EnvMetadataURL, EnvIAMEndpoint, EnvDisableVerify,
	} {
		t.Setenv(name, "")
	}
}

func setStaticToken(t *testing.T) {
	t.Helper()
	t.Setenv(EnvIAMToken, "test-iam-token")
}

func configure(t *testing.T, cm map[string]string, opts ...wrapping.Option) *Wrapper {
	t.Helper()
	w := New()
	opts = append(opts, wrapping.WithConfigMap(cm))
	if _, err := w.SetConfig(context.Background(), opts...); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	return w
}

func TestTypeAndKeyID(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	_, srv := newTestKMS(t)

	w := configure(t, map[string]string{"key_id": "key-1", "endpoint": srv.URL})

	typ, err := w.Type(context.Background())
	if err != nil || typ != Type {
		t.Fatalf("Type = %q, %v; want %q", typ, err, Type)
	}
	if typ != wrapping.WrapperType("yc") {
		t.Errorf("wrapper type changed: %q; existing deployments store this value", typ)
	}
	id, err := w.KeyId(context.Background())
	if err != nil || id != "key-1" {
		t.Fatalf("KeyId = %q, %v; want key-1", id, err)
	}
}

func TestSetConfigMetadata(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	_, srv := newTestKMS(t)

	w := New()
	cfg, err := w.SetConfig(context.Background(),
		wrapping.WithConfigMap(map[string]string{"key_id": "key-1", "endpoint": srv.URL}))
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if cfg == nil || cfg.Metadata == nil {
		t.Fatal("SetConfig returned no metadata")
	}
	if cfg.Metadata["key_id"] != "key-1" {
		t.Errorf("metadata key_id = %q", cfg.Metadata["key_id"])
	}
	if cfg.Metadata["auth"] != "static-token" {
		t.Errorf("metadata auth = %q, want static-token", cfg.Metadata["auth"])
	}
	if cfg.Metadata["endpoint"] != srv.URL {
		t.Errorf("metadata endpoint = %q", cfg.Metadata["endpoint"])
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	kms, srv := newTestKMS(t)

	w := configure(t, map[string]string{"key_id": "key-1", "endpoint": srv.URL})

	plaintext := []byte(`[[1,2,3],[4,5,6]]`)
	blob, err := w.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if blob.KeyInfo == nil {
		t.Fatal("BlobInfo.KeyInfo is nil")
	}
	if blob.KeyInfo.KeyId != "key-1" {
		t.Errorf("KeyInfo.KeyId = %q, want key-1", blob.KeyInfo.KeyId)
	}
	if len(blob.KeyInfo.WrappedKey) == 0 {
		t.Error("KeyInfo.WrappedKey is empty")
	}
	if len(blob.Iv) != 12 {
		t.Errorf("Iv length = %d, want 12", len(blob.Iv))
	}
	if string(blob.Ciphertext) == string(plaintext) {
		t.Error("ciphertext equals plaintext")
	}

	// OpenBao persists BlobInfo as protobuf, so round-trip through proto.
	encoded, err := proto.Marshal(blob)
	if err != nil {
		t.Fatalf("marshal BlobInfo: %v", err)
	}
	decoded := new(wrapping.BlobInfo)
	if err := proto.Unmarshal(encoded, decoded); err != nil {
		t.Fatalf("unmarshal BlobInfo: %v", err)
	}

	got, err := w.Decrypt(context.Background(), decoded)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("Decrypt = %q, want %q", got, plaintext)
	}
	if kms.encrypts.Load() < 2 || kms.decrypts.Load() < 2 {
		t.Errorf("unexpected KMS calls: %d encrypts, %d decrypts (startup verification adds one each)",
			kms.encrypts.Load(), kms.decrypts.Load())
	}
}

func TestTamperedCiphertextIsRejected(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	_, srv := newTestKMS(t)

	w := configure(t, map[string]string{"key_id": "key-1", "endpoint": srv.URL})
	blob, err := w.Encrypt(context.Background(), []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	blob.Ciphertext[0] ^= 0xff
	if _, err := w.Decrypt(context.Background(), blob); err == nil {
		t.Fatal("Decrypt succeeded on tampered ciphertext")
	}
}

func TestEncryptRejectsNilPlaintext(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	_, srv := newTestKMS(t)
	w := configure(t, map[string]string{"key_id": "key-1", "endpoint": srv.URL})

	if _, err := w.Encrypt(context.Background(), nil); err == nil {
		t.Fatal("Encrypt(nil) succeeded")
	}
}

func TestDecryptRejectsMalformedBlob(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	_, srv := newTestKMS(t)
	w := configure(t, map[string]string{"key_id": "key-1", "endpoint": srv.URL})

	cases := map[string]*wrapping.BlobInfo{
		"nil":         nil,
		"no key info": {Iv: make([]byte, 12)},
		"no wrapped":  {Iv: make([]byte, 12), KeyInfo: &wrapping.KeyInfo{}},
		"no nonce":    {KeyInfo: &wrapping.KeyInfo{WrappedKey: []byte("x")}},
	}
	for name, blob := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := w.Decrypt(context.Background(), blob); err == nil {
				t.Fatal("Decrypt succeeded, want error")
			}
		})
	}
}

func TestEnvOverridesConfig(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	t.Setenv(EnvKeyID, "key-from-env")
	_, srv := newTestKMS(t)

	w := configure(t, map[string]string{
		"key_id":   "key-from-config",
		"endpoint": srv.URL,
	})
	id, err := w.KeyId(context.Background())
	if err != nil {
		t.Fatalf("KeyId: %v", err)
	}
	if id != "key-from-env" {
		t.Errorf("KeyId = %q, want key-from-env", id)
	}
}

func TestDisallowEnvVars(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	t.Setenv(EnvKeyID, "key-from-env")
	_, srv := newTestKMS(t)

	w := configure(t,
		map[string]string{"key_id": "key-from-config", "endpoint": srv.URL},
		wrapping.WithDisallowEnvVars(true),
	)
	id, err := w.KeyId(context.Background())
	if err != nil {
		t.Fatalf("KeyId: %v", err)
	}
	if id != "key-from-config" {
		t.Errorf("KeyId = %q, want key-from-config", id)
	}
}

func TestMissingKeyID(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)

	w := New()
	_, err := w.SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{}))
	if err == nil {
		t.Fatal("SetConfig succeeded without key_id")
	}
	if !strings.Contains(err.Error(), "key_id") {
		t.Errorf("error = %v, want mention of key_id", err)
	}
}

func TestStartupVerificationFailure(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	kms, srv := newTestKMS(t)
	kms.reject = true

	w := New()
	_, err := w.SetConfig(context.Background(),
		wrapping.WithConfigMap(map[string]string{"key_id": "key-1", "endpoint": srv.URL}))
	if err == nil {
		t.Fatal("SetConfig succeeded, want verification error")
	}
	if !strings.Contains(err.Error(), "startup verification") || !strings.Contains(err.Error(), "http 403") {
		t.Errorf("error = %v", err)
	}
}

func TestStartupVerificationCanBeDisabled(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	kms, srv := newTestKMS(t)
	kms.reject = true

	w := configure(t, map[string]string{
		"key_id":          "key-1",
		"endpoint":        srv.URL,
		"verify_on_start": "false",
	})
	if _, err := w.Encrypt(context.Background(), []byte("secret")); err == nil {
		t.Fatal("Encrypt succeeded against a rejecting KMS")
	}
}

func TestAADIsSentToKMS(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	kms, srv := newTestKMS(t)
	kms.requireAAD = []byte("openbao-unseal")

	w := configure(t, map[string]string{
		"key_id":   "key-1",
		"endpoint": srv.URL,
		"aad":      "openbao-unseal",
	})
	blob, err := w.Encrypt(context.Background(), []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := w.Decrypt(context.Background(), blob); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
}

func TestAADMismatchFails(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	kms, srv := newTestKMS(t)
	kms.requireAAD = []byte("expected")

	w := configure(t, map[string]string{
		"key_id":          "key-1",
		"endpoint":        srv.URL,
		"verify_on_start": "false",
	})
	if _, err := w.Encrypt(context.Background(), []byte("secret")); err == nil {
		t.Fatal("Encrypt succeeded with missing AAD")
	}
}

func TestInvalidSettings(t *testing.T) {
	tests := map[string]map[string]string{
		"bad timeout":      {"key_id": "k", "timeout": "soon"},
		"zero timeout":     {"key_id": "k", "timeout": "0s"},
		"bad retries":      {"key_id": "k", "max_retries": "-1"},
		"bad verify flag":  {"key_id": "k", "verify_on_start": "maybe"},
		"bad endpoint":     {"key_id": "k", "endpoint": "kms.yandex"},
		"missing key file": {"key_id": "k", "credentials_file": "/nonexistent/key.json"},
	}
	for name, cm := range tests {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			setStaticToken(t)
			if _, err := New().SetConfig(context.Background(), wrapping.WithConfigMap(cm)); err == nil {
				t.Fatal("SetConfig succeeded, want error")
			}
		})
	}
}

func TestServiceAccountKeyAuthentication(t *testing.T) {
	clearEnv(t)
	_, srv := newTestKMS(t)

	// Generate an authorized key and a fake IAM endpoint that accepts any JWT.
	keyPath := writeServiceAccountKey(t)
	iam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			JWT string `json:"jwt"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.JWT == "" {
			http.Error(w, "missing jwt", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{
			"iamToken":  "issued-token",
			"expiresAt": time.Now().Add(time.Hour).Format(time.RFC3339Nano),
		})
	}))
	defer iam.Close()

	cfg, err := New().SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{
		"key_id":           "key-1",
		"endpoint":         srv.URL,
		"credentials_file": keyPath,
		"iam_endpoint":     iam.URL,
	}))
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if cfg.Metadata["auth"] != "service-account-key" {
		t.Errorf("auth = %q, want service-account-key", cfg.Metadata["auth"])
	}
}

func TestServiceAccountKeyFromEnv(t *testing.T) {
	clearEnv(t)
	_, srv := newTestKMS(t)
	keyPath := writeServiceAccountKey(t)
	t.Setenv(EnvSAKeyFile, keyPath)

	iam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{
			"iamToken":  "issued-token",
			"expiresAt": time.Now().Add(time.Hour).Format(time.RFC3339Nano),
		})
	}))
	defer iam.Close()
	t.Setenv(EnvIAMEndpoint, iam.URL)

	if _, err := New().SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{
		"key_id":   "key-1",
		"endpoint": srv.URL,
	})); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
}

func TestInitRequiresConfiguration(t *testing.T) {
	if err := New().Init(context.Background()); err == nil {
		t.Fatal("Init succeeded on unconfigured wrapper")
	}
	w := New()
	if err := w.Finalize(context.Background()); err != nil {
		t.Fatalf("Finalize on unconfigured wrapper: %v", err)
	}
}

func TestVerificationErrorMentionsUpstreamStatus(t *testing.T) {
	clearEnv(t)
	setStaticToken(t)
	kms, srv := newTestKMS(t)
	kms.reject = true

	_, err := New().SetConfig(context.Background(),
		wrapping.WithConfigMap(map[string]string{"key_id": "key-1", "endpoint": srv.URL}))
	if err == nil {
		t.Fatal("SetConfig succeeded, want error")
	}
	if !strings.Contains(err.Error(), "http 403") {
		t.Errorf("error = %v, want upstream status", err)
	}
}

func writeServiceAccountKey(t *testing.T) string {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	key := map[string]string{
		"id":                 "key-id-1",
		"service_account_id": "sa-id-1",
		"private_key":        string(pemBytes),
		"key_algorithm":      "RSA_2048",
	}
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}
