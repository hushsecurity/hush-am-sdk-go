package husham

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// newTestClient builds a Client wired to the given http server, bypassing
// SPIRE entirely. Tests exercise URL construction, headers, and error
// mapping — the SPIFFE/mTLS layer is covered by go-spiffe's own tests.
func newTestClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	return &Client{
		server:         server.URL,
		policySnapshot: "eyJmb28iOiAiYmFyIn0=",
		httpClient:     server.Client(),
	}
}

func errBody(message string) []byte {
	b, _ := json.Marshal(map[string]any{"Message": message})
	return b
}

func TestGetSecret_ReturnsJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		_, _ = io.WriteString(w, `{"username":"u","password":"p"}`)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	got, err := c.GetSecret(context.Background(), "my-secret", "")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if got["username"] != "u" || got["password"] != "p" {
		t.Fatalf("unexpected secret: %#v", got)
	}
}

func TestGetSecret_URLEncodesName(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		gotPath = r.URL.EscapedPath()
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	if _, err := c.GetSecret(context.Background(), "a/b c", ""); err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if want := "/getsecret/a%2Fb%20c"; gotPath != want {
		t.Fatalf("path = %q, want %q", gotPath, want)
	}
}

func TestGetSecret_HeadersIncludeTokenAndSnapshot(t *testing.T) {
	var gotAuth, gotSnapshot string
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		gotAuth = r.Header.Get("Authorization")
		gotSnapshot = r.Header.Get(headerPolicySnapshot)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	if _, err := c.GetSecret(context.Background(), "k", "jwt-abc"); err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if gotAuth != "Bearer jwt-abc" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotSnapshot != "eyJmb28iOiAiYmFyIn0=" {
		t.Fatalf("snapshot header = %q", gotSnapshot)
	}
}

func TestGetSecret_NoAuthHeaderWithoutToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	if _, err := c.GetSecret(context.Background(), "k", ""); err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected no Authorization header, got %q", gotAuth)
	}
}

func TestGetSecret_EmptyNameReturnsError(t *testing.T) {
	c := &Client{}
	_, err := c.GetSecret(context.Background(), "", "")
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
}

func TestGetSecretField_ReturnsText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		_, _ = io.WriteString(w, "s3cret")
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	got, err := c.GetSecretField(context.Background(), "db", "password", "")
	if err != nil {
		t.Fatalf("GetSecretField: %v", err)
	}
	if got != "s3cret" {
		t.Fatalf("got %q", got)
	}
}

func TestGetSecretField_URLEncodesBothSegments(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		gotPath = r.URL.EscapedPath()
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	_, _ = c.GetSecretField(context.Background(), "a/b", "c d", "")
	if want := "/getsecret/a%2Fb/c%20d"; gotPath != want {
		t.Fatalf("path = %q, want %q", gotPath, want)
	}
}

func TestGetSecretField_EmptyFieldReturnsError(t *testing.T) {
	c := &Client{}
	_, err := c.GetSecretField(context.Background(), "k", "", "")
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
}

func TestErrorMapping_404Secret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(errBody("secret not found: db"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	_, err := c.GetSecret(context.Background(), "db", "")
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("err = %v, want ErrSecretNotFound", err)
	}
	if !strings.Contains(err.Error(), `"db"`) {
		t.Fatalf("err = %v, want secret name in message", err)
	}
}

func TestErrorMapping_404Field(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(errBody("secret key not found: password"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	_, err := c.GetSecretField(context.Background(), "db", "password", "")
	if !errors.Is(err, ErrFieldNotFound) {
		t.Fatalf("err = %v, want ErrFieldNotFound", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, `"password"`) || !strings.Contains(msg, `"db"`) {
		t.Fatalf("err = %v, want secret/field in message", err)
	}
}

func TestErrorMapping_404FieldEndpointFallsBackToSecretNotFound(t *testing.T) {
	// /getsecret/:name/:field can also return "secret not found: <name>"
	// when the policy doesn't grant the secret at all.
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(errBody("secret not found: db"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	_, err := c.GetSecretField(context.Background(), "db", "password", "")
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("err = %v, want ErrSecretNotFound", err)
	}
}

func TestErrorMapping_400(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(errBody("invalid policy snapshot header"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	_, err := c.GetSecret(context.Background(), "db", "")
	if !errors.Is(err, ErrBadRequest) {
		t.Fatalf("err = %v, want ErrBadRequest", err)
	}
	if !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("err = %v", err)
	}
}

func TestErrorMapping_500(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(errBody("secret incomplete: item missing from ACR"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	_, err := c.GetSecret(context.Background(), "db", "")
	if !errors.Is(err, ErrServer) {
		t.Fatalf("err = %v, want ErrServer", err)
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v, want status 500 in message", err)
	}
	if !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("err = %v, want server message", err)
	}
}

func TestErrorMapping_NetworkError(t *testing.T) {
	c := &Client{
		server:     "http://127.0.0.1:1", // refused
		httpClient: &http.Client{},
	}
	_, err := c.GetSecret(context.Background(), "db", "")
	if !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v, want ErrNetwork", err)
	}
}

func TestClose_IdempotentAndConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	if err := c.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	c2 := newTestClient(t, srv)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c2.Close()
		}()
	}
	wg.Wait()
}

func TestRequestAfterClose_ReturnsErrConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		t.Errorf("server should not be hit after Close")
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, err := c.GetSecret(context.Background(), "db", "")
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("GetSecret err = %v, want ErrConfig", err)
	}
	_, err = c.GetSecretField(context.Background(), "db", "password", "")
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("GetSecretField err = %v, want ErrConfig", err)
	}
}

func TestIsTLSError(t *testing.T) {
	if !isTLSError(fmt.Errorf("dial: tls: handshake failure")) {
		t.Errorf("expected tls: prefix to be classified as TLS error")
	}
	if !isTLSError(tls.RecordHeaderError{Msg: "bad"}) {
		t.Errorf("expected RecordHeaderError to be classified as TLS error")
	}
	if isTLSError(fmt.Errorf("connection refused")) {
		t.Errorf("plain network error should not be classified as TLS")
	}
}
