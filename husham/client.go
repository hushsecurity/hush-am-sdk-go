// Package husham is the Go SDK for fetching secrets from the Hush access-manager
// via SPIFFE mTLS.
//
// All configuration is read from environment variables populated by the mufasa
// injector at runtime; there are no constructor knobs.
package husham

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	headerPolicySnapshot = "X-Hush-Policy-Snapshot"

	serverSpiffePath = "/hush/simba/server"

	serverAddressEnv    = "_HUSH_INJECTOR_SERVER_ADDRESS"
	spireAgentSocketEnv = "_HUSH_INJECTOR_SPIRE_AGENT_SOCKET_PATH"
	policySnapshotEnv   = "_HUSH_INJECTOR_POLICY_SNAPSHOT"
	trustDomainEnv      = "_HUSH_INJECTOR_TRUST_DOMAIN"

	defaultTimeout = 30 * time.Second
)

// Client is the SDK client. Construct with NewClient and call Close when done.
//
// A Client is safe for concurrent use.
type Client struct {
	server         string
	policySnapshot string

	x509Source *workloadapi.X509Source
	httpClient *http.Client

	closeMu sync.Mutex
	closed  atomic.Bool
}

// NewClient builds a Client. ctx is used only during construction (to obtain
// the initial SVID from the SPIRE Workload API); cancelling it after NewClient
// returns has no effect on the Client.
func NewClient(ctx context.Context) (*Client, error) {
	server, err := requiredEnv(serverAddressEnv)
	if err != nil {
		return nil, err
	}
	spiffeSocket, err := requiredEnv(spireAgentSocketEnv)
	if err != nil {
		return nil, err
	}
	policySnapshot, err := requiredEnv(policySnapshotEnv)
	if err != nil {
		return nil, err
	}
	trustDomain, err := requiredEnv(trustDomainEnv)
	if err != nil {
		return nil, err
	}

	serverSpiffeID, err := spiffeid.FromString(
		"spiffe://" + trustDomain + serverSpiffePath,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: invalid trust domain %q: %w", ErrConfig, trustDomain, err)
	}

	src, err := workloadapi.NewX509Source(ctx,
		workloadapi.WithClientOptions(workloadapi.WithAddr(spiffeSocket)),
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: failed to obtain SVID from SPIRE Workload API at %s: %w",
			ErrSpiffe, spiffeSocket, err)
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: tlsconfig.MTLSClientConfig(
			src, src, tlsconfig.AuthorizeID(serverSpiffeID),
		),
	}
	httpClient := &http.Client{
		Timeout:   defaultTimeout,
		Transport: transport,
	}

	return &Client{
		server:         strings.TrimRight(server, "/"),
		policySnapshot: policySnapshot,
		x509Source:     src,
		httpClient:     httpClient,
	}, nil
}

// Close releases the SPIRE Workload API connection and watcher goroutine.
// Safe to call multiple times and concurrently.
func (c *Client) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	c.closed.Store(true)
	c.httpClient.CloseIdleConnections()
	if c.x509Source != nil {
		err := c.x509Source.Close()
		c.x509Source = nil
		return err
	}
	return nil
}

// GetSecret fetches a secret's full key-value map from /getsecret/:secret_name.
// Pass an empty token unless you need user-claims filtering.
func (c *Client) GetSecret(
	ctx context.Context, secretName, token string,
) (map[string]string, error) {
	if secretName == "" {
		return nil, fmt.Errorf("%w: secretName is required", ErrConfig)
	}
	u := c.server + "/getsecret/" + url.PathEscape(secretName)
	body, err := c.do(ctx, u, token, secretName, "")
	if err != nil {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decoding response from %s: %w", u, err)
	}
	return out, nil
}

// GetSecretField fetches a single field from /getsecret/:secret_name/:field.
func (c *Client) GetSecretField(
	ctx context.Context, secretName, field, token string,
) (string, error) {
	if secretName == "" {
		return "", fmt.Errorf("%w: secretName is required", ErrConfig)
	}
	if field == "" {
		return "", fmt.Errorf("%w: field is required", ErrConfig)
	}
	u := c.server + "/getsecret/" +
		url.PathEscape(secretName) + "/" + url.PathEscape(field)
	body, err := c.do(ctx, u, token, secretName, field)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func (c *Client) do(
	ctx context.Context, u, token, secretName, field string,
) ([]byte, error) {
	if c.closed.Load() {
		return nil, fmt.Errorf("%w: client is closed", ErrConfig)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set(headerPolicySnapshot, c.policySnapshot)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if isTLSError(err) {
			return nil, fmt.Errorf(
				"%w: mTLS handshake failed contacting %s: %w",
				ErrAuth, c.server, err)
		}
		return nil, fmt.Errorf("%w: contacting %s: %w", ErrNetwork, c.server, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: reading response from %s: %w", ErrNetwork, c.server, err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return body, nil
	}
	return nil, mapErrorResponse(resp.StatusCode, body, secretName, field)
}

func mapErrorResponse(status int, body []byte, secretName, field string) error {
	message := extractMessage(body)
	switch status {
	case http.StatusBadRequest:
		if message == "" {
			message = "bad request"
		}
		return fmt.Errorf("%w: %s", ErrBadRequest, message)
	case http.StatusNotFound:
		if field != "" && strings.Contains(message, "secret key not found") {
			return fmt.Errorf(
				"%w: field %q on secret %q", ErrFieldNotFound, field, secretName)
		}
		return fmt.Errorf("%w: %q", ErrSecretNotFound, secretName)
	default:
		if message == "" {
			return fmt.Errorf("%w: status %d", ErrServer, status)
		}
		return fmt.Errorf("%w: status %d: %s", ErrServer, status, message)
	}
}

func extractMessage(body []byte) string {
	type errBody struct {
		Message string `json:"Message"`
		Lower   string `json:"message"`
	}
	var eb errBody
	if json.Unmarshal(body, &eb) == nil {
		if eb.Message != "" {
			return truncate(eb.Message, 500)
		}
		if eb.Lower != "" {
			return truncate(eb.Lower, 500)
		}
	}
	return truncate(string(body), 500)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func requiredEnv(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("%w: %s env var is required", ErrConfig, name)
	}
	return v, nil
}

// isTLSError walks the error chain looking for a tls.RecordHeaderError or
// other TLS handshake-shaped failures, mirroring the Python SDK's check.
//
// The substring matches on "tls:", "x509:", "unexpected ID", and "SPIFFE ID"
// are heuristics: Go's net/http and crypto/tls return many handshake failures
// as plain *errors.errorString values with no exported sentinel to match on,
// and go-spiffe's authorizer reports identity mismatches via formatted error
// strings ("unexpected ID" / "SPIFFE ID ..."). We accept the brittleness of
// string matching here in exchange for being able to surface ErrAuth vs
// ErrNetwork to callers; if a future stdlib/go-spiffe release exports
// proper sentinel errors, switch to errors.Is on those.
func isTLSError(err error) bool {
	for cur := err; cur != nil; cur = errors.Unwrap(cur) {
		var rhe tls.RecordHeaderError
		if errors.As(cur, &rhe) {
			return true
		}
		msg := cur.Error()
		if strings.Contains(msg, "tls:") ||
			strings.Contains(msg, "x509:") ||
			strings.Contains(msg, "unexpected ID") ||
			strings.Contains(msg, "SPIFFE ID") {
			return true
		}
	}
	return false
}
