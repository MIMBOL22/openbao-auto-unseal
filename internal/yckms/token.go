package yckms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultIAMEndpoint exchanges a signed JWT for an IAM token.
	DefaultIAMEndpoint = "https://iam.api.cloud.yandex.net/iam/v1/tokens"

	// DefaultMetadataURL is the Yandex Cloud instance metadata endpoint that
	// returns a token for the instance's default service account.
	DefaultMetadataURL = "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token"

	// jwtAudience is fixed by Yandex Cloud and must not follow a custom IAM
	// endpoint, which only exists for tests and private gateways.
	jwtAudience = "https://iam.api.cloud.yandex.net/iam/v1/tokens"

	// tokenRefreshSkew keeps a small safety margin before expiry.
	tokenRefreshSkew = 2 * time.Minute

	// maxTokenLifetime is the maximum JWT validity accepted by Yandex Cloud.
	maxTokenLifetime = time.Hour
)

// TokenSource supplies IAM bearer tokens. Implementations must be safe for
// concurrent use, cache tokens internally and never log token material.
type TokenSource interface {
	// Token returns a valid IAM token, refreshing it if necessary.
	Token(ctx context.Context) (string, error)
	// Invalidate drops the cached token, forcing a refresh on the next call.
	Invalidate()
}

// ServiceAccountKey mirrors the JSON produced by `yc iam key create`.
type ServiceAccountKey struct {
	ID               string `json:"id"`
	ServiceAccountID string `json:"service_account_id"`
	PrivateKey       string `json:"private_key"`
	CreatedAt        string `json:"created_at,omitempty"`
	KeyAlgorithm     string `json:"key_algorithm,omitempty"`
}

// LoadServiceAccountKey reads and validates an authorized key file. The file
// content is never included in returned errors.
func LoadServiceAccountKey(path string) (*ServiceAccountKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("service account key path is empty")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read service account key %q: %w", path, err)
	}
	var key ServiceAccountKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, fmt.Errorf("parse service account key %q: %w", path, err)
	}
	if key.ID == "" || key.ServiceAccountID == "" || key.PrivateKey == "" {
		return nil, fmt.Errorf("service account key %q is missing id, service_account_id or private_key", path)
	}
	return &key, nil
}

// StaticTokenSource returns a fixed token. Intended for tests and short-lived
// manual operation; tokens expire after at most 12 hours.
type StaticTokenSource struct {
	token string
}

// NewStaticTokenSource returns a TokenSource that always yields token.
func NewStaticTokenSource(token string) (*StaticTokenSource, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("iam token is empty")
	}
	return &StaticTokenSource{token: strings.TrimSpace(token)}, nil
}

// Token implements TokenSource.
func (s *StaticTokenSource) Token(context.Context) (string, error) { return s.token, nil }

// Invalidate implements TokenSource.
func (s *StaticTokenSource) Invalidate() {}

// ServiceAccountTokenSource exchanges a PS256-signed JWT for an IAM token and
// caches the result until shortly before it expires.
type ServiceAccountTokenSource struct {
	key      *ServiceAccountKey
	endpoint string
	client   *http.Client
	clock    func() time.Time

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewServiceAccountTokenSource builds a token source from an authorized key.
func NewServiceAccountTokenSource(key *ServiceAccountKey, endpoint string, client *http.Client, clock func() time.Time) (*ServiceAccountTokenSource, error) {
	if key == nil {
		return nil, errors.New("service account key is nil")
	}
	if endpoint == "" {
		endpoint = DefaultIAMEndpoint
	}
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	if clock == nil {
		clock = time.Now
	}
	return &ServiceAccountTokenSource{key: key, endpoint: endpoint, client: client, clock: clock}, nil
}

// Token implements TokenSource.
func (s *ServiceAccountTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.token != "" && s.clock().Before(s.expiry.Add(-tokenRefreshSkew)) {
		return s.token, nil
	}
	return s.refreshLocked(ctx)
}

// Invalidate implements TokenSource.
func (s *ServiceAccountTokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = ""
	s.expiry = time.Time{}
}

func (s *ServiceAccountTokenSource) refreshLocked(ctx context.Context) (string, error) {
	now := s.clock().UTC()

	jwt, err := buildJWT(s.key, now)
	if err != nil {
		return "", err
	}

	body, err := json.Marshal(map[string]string{"jwt": jwt})
	if err != nil {
		return "", fmt.Errorf("build iam token request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build iam token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request iam token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", fmt.Errorf("read iam token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e := &apiError{Op: "iam token", StatusCode: resp.StatusCode, RequestID: resp.Header.Get("X-Request-Id")}
		var apiBody struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &apiBody) == nil {
			e.Code = apiBody.Code
			e.Message = truncate(apiBody.Message, maxErrorMessageBytes)
		}
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
		return "", e
	}

	var out struct {
		IAMToken  string `json:"iamToken"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode iam token response: %w", err)
	}
	if out.IAMToken == "" {
		return "", errors.New("iam token response did not contain a token")
	}

	expiry := now.Add(time.Hour)
	if out.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, out.ExpiresAt); err == nil {
			expiry = t
		}
	}
	s.token = out.IAMToken
	s.expiry = expiry
	return s.token, nil
}

// MetadataTokenSource fetches a token for the instance's default service
// account from the Yandex Cloud metadata service.
type MetadataTokenSource struct {
	url    string
	client *http.Client
	clock  func() time.Time

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewMetadataTokenSource builds a token source backed by the metadata service.
func NewMetadataTokenSource(url string, client *http.Client, clock func() time.Time) *MetadataTokenSource {
	if url == "" {
		url = DefaultMetadataURL
	}
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	if clock == nil {
		clock = time.Now
	}
	return &MetadataTokenSource{url: url, client: client, clock: clock}
}

// Token implements TokenSource.
func (s *MetadataTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.token != "" && s.clock().Before(s.expiry.Add(-tokenRefreshSkew)) {
		return s.token, nil
	}
	return s.refreshLocked(ctx)
}

// Invalidate implements TokenSource.
func (s *MetadataTokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = ""
	s.expiry = time.Time{}
}

func (s *MetadataTokenSource) refreshLocked(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return "", fmt.Errorf("build metadata request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request metadata token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", fmt.Errorf("read metadata token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &apiError{Op: "metadata token", StatusCode: resp.StatusCode, Message: truncate(strings.TrimSpace(string(raw)), maxErrorMessageBytes)}
	}

	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode metadata token response: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("metadata response did not contain an access_token")
	}

	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	s.token = out.AccessToken
	s.expiry = s.clock().Add(ttl)
	return s.token, nil
}

// buildJWT creates a PS256-signed JWT as required by Yandex Cloud IAM.
func buildJWT(key *ServiceAccountKey, now time.Time) (string, error) {
	priv, err := parseRSAPrivateKey(key.PrivateKey)
	if err != nil {
		return "", err
	}

	header, err := json.Marshal(map[string]string{
		"typ": "JWT",
		"alg": "PS256",
		"kid": key.ID,
	})
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": key.ServiceAccountID,
		"aud": jwtAudience,
		"iat": now.Unix(),
		"exp": now.Add(maxTokenLifetime).Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}

	return signingInput + "." + enc.EncodeToString(signature), nil
}

func parseRSAPrivateKey(pemData string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("service account private_key is not valid PEM")
	}

	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse service account private_key: %w", err)
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("service account private_key is %T, want RSA", parsed)
		}
		return key, nil
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse service account private_key: %w", err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("service account private_key has unsupported PEM type %q", block.Type)
	}
}
