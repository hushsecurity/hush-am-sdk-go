package husham

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func resetSingleton() {
	defaultClientOnce = sync.Once{}
	defaultClient = nil
	defaultClientErr = nil
}

func TestGetClient_CachesResult(t *testing.T) {
	resetSingleton()
	t.Cleanup(resetSingleton)

	t.Setenv(serverAddressEnv, "")
	t.Setenv(spireAgentSocketEnv, "")
	t.Setenv(policySnapshotEnv, "")
	t.Setenv(trustDomainEnv, "")

	c1, err1 := GetClient(context.Background())
	c2, err2 := GetClient(context.Background())

	if c1 != nil || c2 != nil {
		t.Fatalf("expected nil clients without env, got %v / %v", c1, c2)
	}
	if err1 != err2 {
		t.Fatalf("expected cached error, got distinct: %v vs %v", err1, err2)
	}
	if !errors.Is(err1, ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err1)
	}
}

func TestGetSecret_PackageWrapperPropagatesConstructionError(t *testing.T) {
	resetSingleton()
	t.Cleanup(resetSingleton)

	t.Setenv(serverAddressEnv, "")
	t.Setenv(spireAgentSocketEnv, "")
	t.Setenv(policySnapshotEnv, "")
	t.Setenv(trustDomainEnv, "")

	_, err := GetSecret(context.Background(), "k", "")
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("GetSecret err = %v, want ErrConfig", err)
	}

	_, err = GetSecretField(context.Background(), "k", "f", "")
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("GetSecretField err = %v, want ErrConfig", err)
	}
}
