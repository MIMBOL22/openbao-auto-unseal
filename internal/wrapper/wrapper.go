// Package wrapper implements the OpenBao go-kms-wrapping Wrapper backed by
// Yandex Cloud KMS (auto-unseal).
package wrapper

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-hclog"
	wrapping "github.com/openbao/go-kms-wrapping/v2"

	"openbao-plugin-kms-yc/internal/yckms"
)

// Type is the wrapper type. It must match the name used in the `seal` stanza
// and is recorded in the barrier seal configuration, so it must never change
// for an existing deployment.
const Type wrapping.WrapperType = "yc"

// Environment variables understood by the wrapper. Values from the
// environment take precedence over the corresponding `seal "yc"` settings,
// matching the behaviour of OpenBao's built-in seals.
const (
	EnvKeyID         = "YC_KMS_KEY_ID"
	EnvSAKeyFile     = "YC_SA_KEY_FILE"
	EnvEndpoint      = "YC_KMS_ENDPOINT"
	EnvIAMToken      = "YC_IAM_TOKEN"
	EnvTimeout       = "YC_KMS_TIMEOUT"
	EnvMetadataURL   = "YC_METADATA_URL"
	EnvIAMEndpoint   = "YC_IAM_ENDPOINT"
	EnvDisableVerify = "YC_KMS_VERIFY_ON_START"
)

const (
	defaultTimeout    = 10 * time.Second
	defaultMaxRetries = 3
)

// Wrapper implements wrapping.Wrapper for Yandex Cloud KMS.
type Wrapper struct {
	client   *yckms.Client
	keyID    string
	endpoint string
	authMode string
	logger   hclog.Logger
}

var (
	_ wrapping.Wrapper       = (*Wrapper)(nil)
	_ wrapping.InitFinalizer = (*Wrapper)(nil)
)

// New returns an unconfigured wrapper. Call SetConfig before use.
func New() *Wrapper {
	return &Wrapper{logger: hclog.NewNullLogger()}
}

// Type implements wrapping.Wrapper.
func (w *Wrapper) Type(context.Context) (wrapping.WrapperType, error) { return Type, nil }

// KeyId implements wrapping.Wrapper. It returns the configured KMS key ID.
// Yandex Cloud KMS rotates key versions transparently and decryption selects
// the right version from the ciphertext, so a static key ID is sufficient.
func (w *Wrapper) KeyId(context.Context) (string, error) { return w.keyID, nil }

// Init implements wrapping.InitFinalizer.
func (w *Wrapper) Init(context.Context, ...wrapping.Option) error {
	if w.client == nil {
		return errors.New("yc kms wrapper is not configured")
	}
	return nil
}

// Finalize implements wrapping.InitFinalizer.
func (w *Wrapper) Finalize(context.Context, ...wrapping.Option) error {
	if w.client != nil {
		w.client.Close()
	}
	return nil
}

// SetConfig implements wrapping.Wrapper. Configuration is a merge of the
// `seal "yc"` stanza and environment variables described in the README.
func (w *Wrapper) SetConfig(ctx context.Context, opt ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	opts, err := wrapping.GetOpts(opt...)
	if err != nil {
		return nil, fmt.Errorf("yc kms: parse options: %w", err)
	}

	logger := opts.WithLogger
	if logger == nil {
		logger = hclog.NewNullLogger()
	}

	cfg, err := loadConfig(opts, logger)
	if err != nil {
		return nil, err
	}

	var tokens yckms.TokenSource
	var authMode string
	switch {
	case cfg.saKeyFile != "":
		key, err := yckms.LoadServiceAccountKey(cfg.saKeyFile)
		if err != nil {
			return nil, fmt.Errorf("yc kms: %w", err)
		}
		src, err := yckms.NewServiceAccountTokenSource(key, cfg.iamEndpoint, cfg.httpClient(), cfg.clock)
		if err != nil {
			return nil, fmt.Errorf("yc kms: %w", err)
		}
		tokens = src
		authMode = "service-account-key"
	case cfg.iamToken != "":
		src, err := yckms.NewStaticTokenSource(cfg.iamToken)
		if err != nil {
			return nil, fmt.Errorf("yc kms: %w", err)
		}
		tokens = src
		authMode = "static-token"
	default:
		tokens = yckms.NewMetadataTokenSource(cfg.metadataURL, cfg.httpClient(), cfg.clock)
		authMode = "instance-metadata"
	}

	client, err := yckms.NewClient(yckms.Config{
		Endpoint:   cfg.endpoint,
		KeyID:      cfg.keyID,
		AAD:        cfg.aad,
		Tokens:     tokens,
		HTTPClient: cfg.httpClient(),
		Logger:     logger,
		Timeout:    cfg.timeout,
		MaxRetries: cfg.maxRetries,
		UserAgent:  cfg.userAgent,
		Clock:      cfg.clock,
	})
	if err != nil {
		return nil, fmt.Errorf("yc kms: %w", err)
	}

	if cfg.verifyOnStart {
		version, err := verifyRoundTrip(ctx, client)
		if err != nil {
			client.Close()
			return nil, fmt.Errorf("yc kms: startup verification failed: %w", err)
		}
		logger.Info("yc kms seal verified",
			"key_id", cfg.keyID, "key_version", version, "endpoint", cfg.endpoint, "auth", authMode)
	} else {
		logger.Warn("yc kms startup verification disabled", "key_id", cfg.keyID, "endpoint", cfg.endpoint)
	}

	if w.client != nil {
		w.client.Close()
	}
	w.client = client
	w.keyID = cfg.keyID
	w.endpoint = cfg.endpoint
	w.authMode = authMode
	w.logger = logger

	metadata := map[string]string{
		"key_id":   cfg.keyID,
		"endpoint": cfg.endpoint,
		"auth":     authMode,
	}
	if len(cfg.aad) > 0 {
		metadata["aad"] = "set"
	}
	return &wrapping.WrapperConfig{Metadata: metadata}, nil
}

// Encrypt implements wrapping.Wrapper using envelope encryption: a random
// 256-bit data key encrypts the payload locally with AES-256-GCM, and Yandex
// Cloud KMS encrypts that data key.
func (w *Wrapper) Encrypt(ctx context.Context, plaintext []byte, opt ...wrapping.Option) (*wrapping.BlobInfo, error) {
	if w.client == nil {
		return nil, errors.New("yc kms wrapper is not configured")
	}
	if plaintext == nil {
		return nil, errors.New("yc kms: plaintext is nil")
	}

	envelope, err := wrapping.EnvelopeEncrypt(plaintext, opt...)
	if err != nil {
		return nil, fmt.Errorf("yc kms: envelope encrypt: %w", err)
	}

	start := time.Now()
	wrappedKey, version, err := w.client.Encrypt(ctx, envelope.Key)
	if err != nil {
		w.logger.Error("yc kms encrypt failed", "key_id", w.keyID, "error", err)
		return nil, err
	}
	w.logger.Debug("yc kms encrypt",
		"key_id", w.keyID, "key_version", version, "duration_ms", time.Since(start).Milliseconds())

	return &wrapping.BlobInfo{
		Ciphertext: envelope.Ciphertext,
		Iv:         envelope.Iv,
		KeyInfo: &wrapping.KeyInfo{
			KeyId:      w.keyID,
			WrappedKey: wrappedKey,
		},
	}, nil
}

// Decrypt implements wrapping.Wrapper.
func (w *Wrapper) Decrypt(ctx context.Context, ciphertext *wrapping.BlobInfo, opt ...wrapping.Option) ([]byte, error) {
	if w.client == nil {
		return nil, errors.New("yc kms wrapper is not configured")
	}
	if ciphertext == nil {
		return nil, errors.New("yc kms: ciphertext is nil")
	}
	if ciphertext.KeyInfo == nil || len(ciphertext.KeyInfo.WrappedKey) == 0 {
		return nil, errors.New("yc kms: ciphertext has no wrapped key")
	}
	if len(ciphertext.Iv) == 0 {
		return nil, errors.New("yc kms: ciphertext has no nonce")
	}

	start := time.Now()
	dek, err := w.client.Decrypt(ctx, ciphertext.KeyInfo.WrappedKey)
	if err != nil {
		w.logger.Error("yc kms decrypt failed", "key_id", w.keyID, "error", err)
		return nil, err
	}
	w.logger.Debug("yc kms decrypt",
		"key_id", w.keyID, "key_version", ciphertext.KeyInfo.KeyId,
		"duration_ms", time.Since(start).Milliseconds())

	plaintext, err := wrapping.EnvelopeDecrypt(&wrapping.EnvelopeInfo{
		Key:        dek,
		Iv:         ciphertext.Iv,
		Ciphertext: ciphertext.Ciphertext,
	}, opt...)
	if err != nil {
		return nil, fmt.Errorf("yc kms: envelope decrypt: %w", err)
	}
	return plaintext, nil
}

type config struct {
	keyID         string
	endpoint      string
	saKeyFile     string
	iamToken      string
	iamEndpoint   string
	metadataURL   string
	aad           []byte
	timeout       time.Duration
	maxRetries    int
	verifyOnStart bool
	userAgent     string
	clock         func() time.Time
	hc            *http.Client
}

func loadConfig(opts *wrapping.Options, logger hclog.Logger) (*config, error) {
	cm := opts.WithConfigMap

	// lookup reads a value from seal config, preferring the environment when
	// environment access is allowed (OpenBao convention).
	lookup := func(envName string, keys ...string) string {
		if !opts.WithDisallowEnvVars && envName != "" {
			if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
				return v
			}
		}
		for _, k := range keys {
			if v, ok := cm[k]; ok {
				if v := strings.TrimSpace(v); v != "" {
					return v
				}
			}
		}
		return ""
	}

	cfg := &config{
		keyID:       lookup(EnvKeyID, "key_id", "key"),
		endpoint:    lookup(EnvEndpoint, "endpoint"),
		saKeyFile:   lookup(EnvSAKeyFile, "credentials_file", "sa_key_file", "service_account_key_file"),
		iamToken:    lookup(EnvIAMToken, "iam_token"),
		iamEndpoint: lookup(EnvIAMEndpoint, "iam_endpoint"),
		metadataURL: lookup(EnvMetadataURL, "metadata_url"),
		timeout:     defaultTimeout,
		maxRetries:  defaultMaxRetries,
		userAgent:   "openbao-plugin-kms-yc",
		clock:       time.Now,
	}

	if cfg.keyID == "" {
		return nil, fmt.Errorf("yc kms: key_id is required (seal \"yc\" { key_id = ... } or %s)", EnvKeyID)
	}
	if cfg.endpoint == "" {
		cfg.endpoint = yckms.DefaultEndpoint
	}
	if err := validateEndpoint(cfg.endpoint); err != nil {
		return nil, err
	}
	if cfg.iamEndpoint == "" {
		cfg.iamEndpoint = yckms.DefaultIAMEndpoint
	}
	if err := validateEndpoint(cfg.iamEndpoint); err != nil {
		return nil, fmt.Errorf("yc kms: iam_endpoint: %w", err)
	}
	if cfg.metadataURL == "" {
		cfg.metadataURL = yckms.DefaultMetadataURL
	}
	if err := validateEndpoint(cfg.metadataURL); err != nil {
		return nil, fmt.Errorf("yc kms: metadata_url: %w", err)
	}

	if v := lookup(EnvTimeout, "timeout"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("yc kms: invalid timeout %q: %w", v, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("yc kms: timeout must be positive, got %q", v)
		}
		cfg.timeout = d
	}

	if v := lookup("", "max_retries"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("yc kms: invalid max_retries %q", v)
		}
		cfg.maxRetries = n
	}

	cfg.verifyOnStart = true
	if v := lookup(EnvDisableVerify, "verify_on_start"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("yc kms: invalid verify_on_start %q", v)
		}
		cfg.verifyOnStart = b
	}

	if v := lookup("", "aad"); v != "" {
		cfg.aad = []byte(v)
	}

	cfg.hc = newHTTPClient(cfg.timeout)

	// The metadata URL is read over plain HTTP inside the instance network.
	// Warn (rather than fail) when it is overridden to HTTPS, which is fine.
	if cfg.saKeyFile == "" && cfg.iamToken == "" {
		logger.Debug("yc kms will use instance metadata for authentication", "metadata_url", cfg.metadataURL)
	}

	return cfg, nil
}

func validateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("yc kms: parse endpoint %q: %w", raw, err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("yc kms: endpoint %q must be an absolute http(s) URL", raw)
	}
	return nil
}

func (c *config) httpClient() *http.Client {
	return c.hc
}

func verifyRoundTrip(ctx context.Context, client *yckms.Client) (string, error) {
	canary := make([]byte, 32)
	if _, err := rand.Read(canary); err != nil {
		return "", fmt.Errorf("generate verification payload: %w", err)
	}

	ciphertext, version, err := client.Encrypt(ctx, canary)
	if err != nil {
		return "", err
	}
	plaintext, err := client.Decrypt(ctx, ciphertext)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(plaintext, canary) {
		return "", errors.New("verification payload did not round-trip through Yandex Cloud KMS")
	}
	return version, nil
}
