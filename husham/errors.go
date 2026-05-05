package husham

import "errors"

// Sentinel errors returned by the SDK. Use errors.Is to branch on a category.
// Wrapped errors carry context (the offending env var, server URL, status
// code, etc.) in their message and the underlying cause in the chain.
var (
	// ErrConfig indicates a required _HUSH_INJECTOR_* env var is missing or
	// invalid, or that a required argument (secretName, field) was empty.
	ErrConfig = errors.New("husham: config error")

	// ErrSpiffe indicates the SPIRE Workload API was unreachable or no SVID
	// was issued.
	ErrSpiffe = errors.New("husham: spiffe error")

	// ErrAuth indicates the mTLS handshake failed or the server's SPIFFE ID
	// did not match.
	ErrAuth = errors.New("husham: auth error")

	// ErrNetwork indicates a connection or timeout error reaching the
	// access-manager.
	ErrNetwork = errors.New("husham: network error")

	// ErrBadRequest indicates the server returned 400 — a deployment
	// misconfiguration (malformed policy snapshot, missing snapshot header,
	// etc), not caller-recoverable.
	ErrBadRequest = errors.New("husham: bad request")

	// ErrServer indicates the server returned an unexpected 5xx response.
	// The wrapped error message includes the status code.
	ErrServer = errors.New("husham: server error")

	// ErrSecretNotFound indicates the server returned 404 for the requested
	// secret.
	//
	// Note: simba also returns 404 when the caller's SPIFFE ID has no policy
	// granting access to the secret — there is no separate 403 path.
	ErrSecretNotFound = errors.New("husham: secret not found")

	// ErrFieldNotFound indicates the server returned 404 for the requested
	// field.
	ErrFieldNotFound = errors.New("husham: field not found")
)
