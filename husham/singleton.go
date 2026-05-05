package husham

import (
	"context"
	"sync"
)

var (
	defaultClientOnce sync.Once
	defaultClient     *Client
	defaultClientErr  error
)

// GetClient returns a process-wide singleton Client, constructing it on the
// first call. Subsequent calls return the same instance (or the same
// construction error). Only the first caller's ctx controls construction
// (SVID acquisition from the SPIRE Workload API); ctx values passed to later
// calls are ignored. The singleton is never closed automatically; long-lived
// programs that own the SDK lifecycle should call NewClient + Close themselves.
func GetClient(ctx context.Context) (*Client, error) {
	defaultClientOnce.Do(func() {
		defaultClient, defaultClientErr = NewClient(ctx)
	})
	return defaultClient, defaultClientErr
}

// GetSecret is a convenience wrapper around GetClient(ctx).GetSecret(...).
func GetSecret(
	ctx context.Context, secretName, token string,
) (map[string]string, error) {
	c, err := GetClient(ctx)
	if err != nil {
		return nil, err
	}
	return c.GetSecret(ctx, secretName, token)
}

// GetSecretField is a convenience wrapper around GetClient(ctx).GetSecretField(...).
func GetSecretField(
	ctx context.Context, secretName, field, token string,
) (string, error) {
	c, err := GetClient(ctx)
	if err != nil {
		return "", err
	}
	return c.GetSecretField(ctx, secretName, field, token)
}
