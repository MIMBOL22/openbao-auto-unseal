// Package yckms is a small client for the Yandex Cloud KMS symmetric crypto
// API (encrypt/decrypt) plus IAM token acquisition for service accounts.
package yckms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-hclog"
)

const (
	// DefaultEndpoint is the Yandex Cloud KMS API endpoint. It is deliberately
	// overridable for tests and private API gateways.
	DefaultEndpoint = "https://kms.yandex"

	// DefaultTimeout bounds a single API attempt.
	DefaultTimeout = 10 * time.Second

	// DefaultMaxRetries is the number of additional attempts after the first
	// one when a request fails with a retryable error.
	DefaultMaxRetries = 3

	// maxResponseBytes caps how much of a response body is read. KMS payloads
	// are tiny; anything bigger is a bug or an intercepting proxy.
	maxResponseBytes = 1 << 20

	// maxErrorMessageBytes caps upstream error text embedded into errors/logs.
	maxErrorMessageBytes = 512
)

// apiError is returned for non-2xx responses from the KMS or IAM APIs. It
// never contains request bodies (which may hold plaintext or tokens).
type apiError struct {
	Op         string
	StatusCode int
	Code       int
	Message    string
	RequestID  string
}

func (e *apiError) Error() string {
	var b strings.Builder
	b.WriteString("yc kms: ")
	if e.Op != "" {
		b.WriteString(e.Op)
		b.WriteString(": ")
	}
	b.WriteString("http ")
	b.WriteString(strconv.Itoa(e.StatusCode))
	if e.Code != 0 {
		b.WriteString(", code ")
		b.WriteString(strconv.Itoa(e.Code))
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.RequestID != "" {
		b.WriteString(" (request id ")
		b.WriteString(e.RequestID)
		b.WriteString(")")
	}
	return b.String()
}

func (e *apiError) retryable() bool {
	switch e.StatusCode {
	case http.StatusTooManyRequests:
		return true
	}
	return e.StatusCode >= 500
}

// Config configures a Client. KeyID and Tokens are required.
type Config struct {
	// Endpoint is the KMS API base URL, e.g. https://kms.yandex.
	Endpoint string
	// KeyID is the symmetric KMS key used for encrypt/decrypt.
	KeyID string
	// AAD is optional additional authenticated data sent to KMS. It must be
	// identical for every encrypt/decrypt performed with this client.
	AAD []byte
	// Tokens supplies IAM bearer tokens.
	Tokens TokenSource
	// HTTPClient overrides the default HTTP client.
	HTTPClient *http.Client
	// Logger receives structured diagnostic logs. Secrets are never logged.
	Logger hclog.Logger
	// Timeout bounds a single HTTP attempt. Defaults to DefaultTimeout.
	Timeout time.Duration
	// MaxRetries is the number of additional attempts on retryable errors.
	MaxRetries int
	// UserAgent is sent with every request.
	UserAgent string
	// Clock overrides time.Now (tests).
	Clock func() time.Time
}

// Client talks to the Yandex Cloud KMS symmetric crypto API.
type Client struct {
	endpoint   string
	keyID      string
	aad        []byte
	tokens     TokenSource
	httpClient *http.Client
	logger     hclog.Logger
	timeout    time.Duration
	maxRetries int
	userAgent  string
	clock      func() time.Time
}

// NewClient validates cfg and returns a ready-to-use client.
func NewClient(cfg Config) (*Client, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse kms endpoint: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("kms endpoint %q must be an absolute http(s) URL", endpoint)
	}
	if strings.TrimSpace(cfg.KeyID) == "" {
		return nil, errors.New("kms key id is required")
	}
	if cfg.Tokens == nil {
		return nil, errors.New("iam token source is required")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				MaxIdleConns:          4,
				MaxIdleConnsPerHost:   2,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 0,
			},
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = hclog.NewNullLogger()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	return &Client{
		endpoint:   endpoint,
		keyID:      strings.TrimSpace(cfg.KeyID),
		aad:        cfg.AAD,
		tokens:     cfg.Tokens,
		httpClient: httpClient,
		logger:     logger,
		timeout:    timeout,
		maxRetries: cfg.MaxRetries,
		userAgent:  cfg.UserAgent,
		clock:      clock,
	}, nil
}

// KeyID returns the configured KMS key ID.
func (c *Client) KeyID() string { return c.keyID }

// Close releases idle connections.
func (c *Client) Close() {
	if c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

type encryptRequest struct {
	VersionID  string `json:"versionId,omitempty"`
	AADContext string `json:"aadContext,omitempty"`
	Plaintext  string `json:"plaintext"`
}

type encryptResponse struct {
	KeyID      string `json:"keyId"`
	VersionID  string `json:"versionId"`
	Ciphertext string `json:"ciphertext"`
}

type decryptRequest struct {
	AADContext string `json:"aadContext,omitempty"`
	Ciphertext string `json:"ciphertext"`
}

type decryptResponse struct {
	KeyID     string `json:"keyId"`
	VersionID string `json:"versionId"`
	Plaintext string `json:"plaintext"`
}

// Encrypt encrypts plaintext with the configured KMS key and returns the
// ciphertext together with the key version that produced it.
func (c *Client) Encrypt(ctx context.Context, plaintext []byte) ([]byte, string, error) {
	req := encryptRequest{Plaintext: base64.StdEncoding.EncodeToString(plaintext)}
	if len(c.aad) > 0 {
		req.AADContext = base64.StdEncoding.EncodeToString(c.aad)
	}

	var resp encryptResponse
	if err := c.do(ctx, "encrypt", ":encrypt", req, &resp); err != nil {
		return nil, "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(resp.Ciphertext)
	if err != nil {
		return nil, "", fmt.Errorf("yc kms: encrypt: decode ciphertext: %w", err)
	}
	if len(ciphertext) == 0 {
		return nil, "", errors.New("yc kms: encrypt: empty ciphertext in response")
	}
	return ciphertext, resp.VersionID, nil
}

// Decrypt decrypts ciphertext with the configured KMS key. Yandex Cloud KMS
// selects the key version that produced the ciphertext on its own, so rotated
// or destroyed non-primary versions continue to be readable until the version
// itself is destroyed.
func (c *Client) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	req := decryptRequest{Ciphertext: base64.StdEncoding.EncodeToString(ciphertext)}
	if len(c.aad) > 0 {
		req.AADContext = base64.StdEncoding.EncodeToString(c.aad)
	}

	var resp decryptResponse
	if err := c.do(ctx, "decrypt", ":decrypt", req, &resp); err != nil {
		return nil, err
	}
	plaintext, err := base64.StdEncoding.DecodeString(resp.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("yc kms: decrypt: decode plaintext: %w", err)
	}
	return plaintext, nil
}

// do performs a JSON POST with bounded retries and a single auth retry.
func (c *Client) do(ctx context.Context, op, suffix string, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("yc kms: %s: marshal request: %w", op, err)
	}

	endpoint := fmt.Sprintf("%s/kms/v1/keys/%s%s", c.endpoint, url.PathEscape(c.keyID), suffix)
	authRetried := false

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		token, err := c.tokens.Token(ctx)
		if err != nil {
			return fmt.Errorf("yc kms: %s: get iam token: %w", op, err)
		}

		attemptCtx, cancel := context.WithTimeout(ctx, c.timeout)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			cancel()
			return fmt.Errorf("yc kms: %s: build request: %w", op, err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}

		start := c.clock()
		resp, err := c.httpClient.Do(req)
		elapsed := c.clock().Sub(start)

		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if attempt < c.maxRetries && isRetryableNetError(err) {
				delay := backoff(attempt)
				c.logger.Debug("yc kms request failed, retrying",
					"op", op, "attempt", attempt+1, "delay_ms", delay.Milliseconds(), "error", err)
				if err := sleepCtx(ctx, delay); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("yc kms: %s: %w", op, err)
		}

		apiErr, retry := c.readResponse(op, resp, out, cancel)
		if apiErr == nil {
			c.logger.Debug("yc kms request",
				"op", op, "key_id", c.keyID, "status", resp.StatusCode,
				"attempt", attempt+1, "duration_ms", elapsed.Milliseconds())
			return nil
		}

		// A single refresh-and-retry on 401 covers expired cached tokens.
		if apiErr.StatusCode == http.StatusUnauthorized && !authRetried {
			authRetried = true
			c.tokens.Invalidate()
			c.logger.Debug("yc kms rejected iam token, refreshing", "op", op, "attempt", attempt+1)
			continue
		}

		if retry && attempt < c.maxRetries {
			delay := backoff(attempt)
			c.logger.Debug("yc kms request failed, retrying",
				"op", op, "attempt", attempt+1, "status", apiErr.StatusCode,
				"delay_ms", delay.Milliseconds())
			if err := sleepCtx(ctx, delay); err != nil {
				return err
			}
			continue
		}

		c.logger.Warn("yc kms request failed",
			"op", op, "key_id", c.keyID, "status", apiErr.StatusCode,
			"code", apiErr.Code, "request_id", apiErr.RequestID,
			"duration_ms", elapsed.Milliseconds())
		return apiErr
	}
}

// readResponse parses a response into out. It returns either a nil error, or
// an apiError together with a flag telling whether a retry may help.
func (c *Client) readResponse(op string, resp *http.Response, out any, cancel context.CancelFunc) (*apiError, bool) {
	defer cancel()
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if readErr != nil {
			return &apiError{Op: op, StatusCode: resp.StatusCode, Message: "read response: " + readErr.Error()}, true
		}
		if err := json.Unmarshal(body, out); err != nil {
			return &apiError{Op: op, StatusCode: resp.StatusCode, Message: "decode response: " + err.Error()}, false
		}
		return nil, false
	}

	e := &apiError{
		Op:         op,
		StatusCode: resp.StatusCode,
		RequestID:  resp.Header.Get("X-Request-Id"),
	}
	var apiBody struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &apiBody); err == nil {
		e.Code = apiBody.Code
		e.Message = truncate(apiBody.Message, maxErrorMessageBytes)
	} else if len(body) > 0 {
		e.Message = truncate(strings.TrimSpace(string(body)), maxErrorMessageBytes)
	}
	if e.Message == "" {
		e.Message = http.StatusText(resp.StatusCode)
	}
	return e, e.retryable()
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func isRetryableNetError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// Connection resets, EOFs and DNS hiccups surface as url.Error wrapping
	// *net.OpError; retrying them is safe for these idempotent-ish calls.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	return false
}

func backoff(attempt int) time.Duration {
	d := 200 * time.Millisecond << uint(attempt)
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	// Deterministic jitter derived from the attempt keeps tests stable while
	// still spreading retries from concurrent OpenBao nodes.
	return d + time.Duration(attempt)*37*time.Millisecond
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
