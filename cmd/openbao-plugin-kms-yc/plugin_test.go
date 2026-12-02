package main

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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
	gkwplugin "github.com/openbao/go-kms-wrapping/plugin/v2"
	wrapping "github.com/openbao/go-kms-wrapping/v2"

	"openbao-plugin-kms-yc/internal/wrapper"
)

// TestMain doubles as the plugin server entrypoint: go-plugin re-executes the
// test binary with the handshake cookie set, exactly like OpenBao does.
func TestMain(m *testing.M) {
	if os.Getenv(gkwplugin.HandshakeConfig.MagicCookieKey) == gkwplugin.HandshakeConfig.MagicCookieValue {
		gkwplugin.Serve(&gkwplugin.ServeOpts{
			WrapperFactoryFunc: func() wrapping.Wrapper { return wrapper.New() },
			Logger:             hclog.NewNullLogger(),
		})
		return
	}
	os.Exit(m.Run())
}

// TestPluginProtocolOverGRPC spawns the plugin as a separate process and
// exercises it through the same go-plugin handshake OpenBao uses.
func TestPluginProtocolOverGRPC(t *testing.T) {
	kmsSrv := httptest.NewServer(http.HandlerFunc(handleFakeKMS))
	defer kmsSrv.Close()

	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"iamToken":  "test-token",
			"expiresAt": time.Now().Add(time.Hour).Format(time.RFC3339Nano),
		})
	}))
	defer iamSrv.Close()

	keyPath := writeTestSAKey(t)

	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig:  gkwplugin.HandshakeConfig,
		VersionedPlugins: gkwplugin.PluginSets,
		Cmd:              exec.Command(os.Args[0]),
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		Logger:           hclog.NewNullLogger(),
	})
	defer client.Kill()

	rpcClient, err := client.Client()
	if err != nil {
		t.Fatalf("start plugin: %v", err)
	}
	raw, err := rpcClient.Dispense("wrapper")
	if err != nil {
		t.Fatalf("dispense wrapper: %v", err)
	}
	w, ok := raw.(wrapping.Wrapper)
	if !ok {
		t.Fatalf("dispensed %T, want wrapping.Wrapper", raw)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg, err := w.SetConfig(ctx, wrapping.WithConfigMap(map[string]string{
		"key_id":           "key-1",
		"endpoint":         kmsSrv.URL,
		"credentials_file": keyPath,
		"iam_endpoint":     iamSrv.URL,
	}))
	if err != nil {
		t.Fatalf("SetConfig over gRPC: %v", err)
	}
	if cfg.Metadata["auth"] != "service-account-key" {
		t.Errorf("auth = %q", cfg.Metadata["auth"])
	}

	typ, err := w.Type(ctx)
	if err != nil || typ != wrapper.Type {
		t.Fatalf("Type = %q, %v", typ, err)
	}
	if id, err := w.KeyId(ctx); err != nil || id != "key-1" {
		t.Fatalf("KeyId = %q, %v", id, err)
	}

	secret := []byte("openbao root key")
	blob, err := w.Encrypt(ctx, secret)
	if err != nil {
		t.Fatalf("Encrypt over gRPC: %v", err)
	}
	if blob.KeyInfo == nil || blob.KeyInfo.KeyId != "key-1" || len(blob.KeyInfo.WrappedKey) == 0 {
		t.Fatalf("unexpected BlobInfo: %+v", blob)
	}

	got, err := w.Decrypt(ctx, blob)
	if err != nil {
		t.Fatalf("Decrypt over gRPC: %v", err)
	}
	if string(got) != string(secret) {
		t.Fatalf("Decrypt = %q, want %q", got, secret)
	}

	if fin, ok := w.(wrapping.InitFinalizer); ok {
		if err := fin.Init(ctx); err != nil {
			t.Fatalf("Init: %v", err)
		}
		if err := fin.Finalize(ctx); err != nil {
			t.Fatalf("Finalize: %v", err)
		}
	}
}

func TestInstallSelf(t *testing.T) {
	dir := t.TempDir()
	if err := installSelf(dir); err != nil {
		t.Fatalf("installSelf: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, binaryName))
	if err != nil {
		t.Fatalf("stat installed binary: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Errorf("installed binary mode = %v, want executable", info.Mode())
	}
	if info.Size() == 0 {
		t.Error("installed binary is empty")
	}
}

func writeTestSAKey(t *testing.T) string {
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

	raw, err := json.Marshal(map[string]string{
		"id":                 "key-id-1",
		"service_account_id": "sa-id-1",
		"private_key":        string(pemBytes),
		"key_algorithm":      "RSA_2048",
	})
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "sa-key.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

// handleFakeKMS is a minimal Yandex Cloud KMS symmetric crypto API fake.
func handleFakeKMS(w http.ResponseWriter, r *http.Request) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)

	w.Header().Set("Content-Type", "application/json")

	switch {
	case strings.HasSuffix(r.URL.Path, ":encrypt"):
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
		nonce := make([]byte, gcm.NonceSize())
		_, _ = rand.Read(nonce)
		sealed := gcm.Seal(nonce, nonce, pt, aad)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"keyId":      "key-1",
			"versionId":  "ver-1",
			"ciphertext": base64.StdEncoding.EncodeToString(sealed),
		})

	case strings.HasSuffix(r.URL.Path, ":decrypt"):
		var req struct {
			AADContext string `json:"aadContext"`
			Ciphertext string `json:"ciphertext"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		ct, err := base64.StdEncoding.DecodeString(req.Ciphertext)
		if err != nil || len(ct) < gcm.NonceSize() {
			http.Error(w, "bad ciphertext", http.StatusBadRequest)
			return
		}
		aad, _ := base64.StdEncoding.DecodeString(req.AADContext)
		pt, err := gcm.Open(nil, ct[:gcm.NonceSize()], ct[gcm.NonceSize():], aad)
		if err != nil {
			http.Error(w, "decrypt failed", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"keyId":     "key-1",
			"versionId": "ver-1",
			"plaintext": base64.StdEncoding.EncodeToString(pt),
		})

	default:
		http.NotFound(w, r)
	}
}
