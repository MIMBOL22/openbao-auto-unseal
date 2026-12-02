package yckms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateKey(t *testing.T) (*rsa.PrivateKey, *ServiceAccountKey, string) {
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

	key := &ServiceAccountKey{
		ID:               "key-id-1",
		ServiceAccountID: "sa-id-1",
		PrivateKey:       string(pemBytes),
		KeyAlgorithm:     "RSA_2048",
	}
	return priv, key, string(pemBytes)
}

func TestBuildJWT(t *testing.T) {
	priv, key, _ := generateKey(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	jwt, err := buildJWT(key, now)
	if err != nil {
		t.Fatalf("buildJWT: %v", err)
	}

	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt has %d parts, want 3", len(parts))
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]string
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if header["alg"] != "PS256" || header["typ"] != "JWT" || header["kid"] != key.ID {
		t.Fatalf("unexpected header: %+v", header)
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims["iss"] != key.ServiceAccountID {
		t.Errorf("iss = %v, want %v", claims["iss"], key.ServiceAccountID)
	}
	if claims["aud"] != jwtAudience {
		t.Errorf("aud = %v, want %v", claims["aud"], jwtAudience)
	}
	iat := int64(claims["iat"].(float64))
	exp := int64(claims["exp"].(float64))
	if iat != now.Unix() {
		t.Errorf("iat = %d, want %d", iat, now.Unix())
	}
	if exp-iat > 3600 {
		t.Errorf("exp-iat = %d, must be <= 3600", exp-iat)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
	}); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

type fakeIAM struct {
	t          *testing.T
	pub        *rsa.PublicKey
	token      string
	expiresAt  time.Time
	requests   int
	lastHeader http.Header
}

func (f *fakeIAM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests++
	f.lastHeader = r.Header.Clone()

	var body struct {
		JWT string `json:"jwt"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid request")
		return
	}
	parts := strings.Split(body.JWT, ".")
	if len(parts) != 3 {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid jwt")
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, 3, "invalid signature encoding")
		return
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPSS(f.pub, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
	}); err != nil {
		writeJSONError(w, http.StatusUnauthorized, 16, "bad signature")
		return
	}

	claimsJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(claimsJSON, &claims)
	if claims["aud"] != jwtAudience {
		writeJSONError(w, http.StatusUnauthorized, 16, "bad audience")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"iamToken":  f.token,
		"expiresAt": f.expiresAt.Format(time.RFC3339Nano),
	})
}

func TestServiceAccountTokenSourceCachesToken(t *testing.T) {
	priv, key, _ := generateKey(t)
	iam := &fakeIAM{t: t, pub: &priv.PublicKey, token: "iam-token-1", expiresAt: time.Now().Add(time.Hour)}
	srv := httptest.NewServer(iam)
	defer srv.Close()

	src, err := NewServiceAccountTokenSource(key, srv.URL, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewServiceAccountTokenSource: %v", err)
	}

	for i := 0; i < 3; i++ {
		token, err := src.Token(context.Background())
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		if token != "iam-token-1" {
			t.Fatalf("token = %q", token)
		}
	}
	if iam.requests != 1 {
		t.Errorf("iam requests = %d, want 1 (cached)", iam.requests)
	}
	if iam.lastHeader.Get("Content-Type") != "application/json" {
		t.Errorf("content type = %q", iam.lastHeader.Get("Content-Type"))
	}

	src.Invalidate()
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token after invalidate: %v", err)
	}
	if iam.requests != 2 {
		t.Errorf("iam requests = %d, want 2 after invalidate", iam.requests)
	}
}

func TestServiceAccountTokenSourceRefreshesBeforeExpiry(t *testing.T) {
	priv, key, _ := generateKey(t)
	now := time.Now()
	clock := func() time.Time { return now }

	iam := &fakeIAM{t: t, pub: &priv.PublicKey, token: "short-lived", expiresAt: now.Add(10 * time.Minute)}
	srv := httptest.NewServer(iam)
	defer srv.Close()

	src, err := NewServiceAccountTokenSource(key, srv.URL, srv.Client(), clock)
	if err != nil {
		t.Fatalf("NewServiceAccountTokenSource: %v", err)
	}
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}

	// Within the refresh skew (2 min) the token must be refreshed again.
	now = now.Add(9 * time.Minute)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if iam.requests != 2 {
		t.Errorf("iam requests = %d, want 2 after entering skew window", iam.requests)
	}
}

func TestServiceAccountTokenSourceReportsIAMError(t *testing.T) {
	_, key, _ := generateKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusForbidden, 7, "permission denied")
	}))
	defer srv.Close()

	src, err := NewServiceAccountTokenSource(key, srv.URL, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewServiceAccountTokenSource: %v", err)
	}
	_, err = src.Token(context.Background())
	if err == nil {
		t.Fatal("Token succeeded, want error")
	}
	if !strings.Contains(err.Error(), "http 403") || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), key.PrivateKey) {
		t.Fatal("error leaked the private key")
	}
}

func TestMetadataTokenSource(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }

	var requests int
	var sawHeader bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Metadata-Flavor") == "Google" {
			sawHeader = true
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": "metadata-token",
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	}))
	defer srv.Close()

	src := NewMetadataTokenSource(srv.URL, srv.Client(), clock)
	for i := 0; i < 2; i++ {
		token, err := src.Token(context.Background())
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		if token != "metadata-token" {
			t.Fatalf("token = %q", token)
		}
	}
	if requests != 1 {
		t.Errorf("requests = %d, want 1 (cached)", requests)
	}
	if !sawHeader {
		t.Error("Metadata-Flavor header was not sent")
	}

	now = now.Add(59 * time.Minute)
	if _, err := src.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if requests != 2 {
		t.Errorf("requests = %d, want 2 after expiry", requests)
	}
}

func TestMetadataTokenSourceError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("no service account"))
	}))
	defer srv.Close()

	src := NewMetadataTokenSource(srv.URL, srv.Client(), nil)
	if _, err := src.Token(context.Background()); err == nil {
		t.Fatal("Token succeeded, want error")
	} else if !strings.Contains(err.Error(), "http 404") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStaticTokenSource(t *testing.T) {
	if _, err := NewStaticTokenSource("  "); err == nil {
		t.Fatal("NewStaticTokenSource succeeded with empty token")
	}
	src, err := NewStaticTokenSource(" token ")
	if err != nil {
		t.Fatalf("NewStaticTokenSource: %v", err)
	}
	token, err := src.Token(context.Background())
	if err != nil || token != "token" {
		t.Fatalf("token = %q, err = %v", token, err)
	}
}

func TestLoadServiceAccountKey(t *testing.T) {
	_, key, _ := generateKey(t)
	dir := t.TempDir()

	valid := filepath.Join(dir, "key.json")
	raw, _ := json.Marshal(key)
	if err := os.WriteFile(valid, raw, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	loaded, err := LoadServiceAccountKey(valid)
	if err != nil {
		t.Fatalf("LoadServiceAccountKey: %v", err)
	}
	if loaded.ID != key.ID || loaded.ServiceAccountID != key.ServiceAccountID {
		t.Errorf("loaded key = %+v", loaded)
	}

	cases := map[string][]byte{
		"bad json":       []byte("{"),
		"missing fields": []byte(`{"id":"x"}`),
	}
	for name, content := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := LoadServiceAccountKey(path); err == nil {
			t.Errorf("%s: LoadServiceAccountKey succeeded, want error", name)
		}
	}

	if _, err := LoadServiceAccountKey(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file: LoadServiceAccountKey succeeded, want error")
	}
	if _, err := LoadServiceAccountKey(""); err == nil {
		t.Error("empty path: LoadServiceAccountKey succeeded, want error")
	}
}

func TestParseRSAPrivateKeyFormats(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	t.Run("pkcs1", func(t *testing.T) {
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
		if _, err := parseRSAPrivateKey(string(pemBytes)); err != nil {
			t.Fatalf("parseRSAPrivateKey: %v", err)
		}
	})

	t.Run("not pem", func(t *testing.T) {
		if _, err := parseRSAPrivateKey("not a key"); err == nil {
			t.Fatal("parseRSAPrivateKey succeeded, want error")
		}
	})
}
