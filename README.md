# hush-am-sdk-go

Go SDK for fetching secrets from the Hush access-manager via SPIFFE mTLS.

## Requirements

- Go 1.26 or later.
- Hush-am access-manager deployed in the cluster.
- A SPIRE agent reachable in the pod (provides the SPIFFE SVID for mTLS).
- The pod's workload identity is bound to a Hush policy granting access to the requested secrets.

## Error handling

Use `errors.Is` to branch on a specific SDK error category when the caller can do
something useful with it:

```go
creds, err := client.GetSecret(ctx, "secret_name", "")
switch {
case errors.Is(err, husham.ErrSecretNotFound):
    // secret missing or no access
case err != nil:
    // any other failure (SDK or otherwise)
}
```

The full set of sentinel errors is: `ErrConfig`, `ErrSpiffe`, `ErrAuth`,
`ErrNetwork`, `ErrBadRequest`, `ErrServer`, `ErrSecretNotFound`,
`ErrFieldNotFound`.

## End-to-end example

The snippet below needs a Hush-am-instrumented runtime to actually fetch a
secret — it cannot run from your laptop because there is no local SPIRE agent.

1. Create a Hush-am policy that:
   - Includes an SDK delivery config that maps a secret to `<secret_name>` and
     maps the fields you intend to read (e.g. `username`, `password`, `host`).
   - Adds an attestation rule for the pod that will run the SDK, so its
     workload identity is bound to the policy.
2. Add the SDK to your module:

   ```bash
   go get github.com/hushsecurity/hush-am-sdk-go
   ```

3. Run this snippet inside the pod:

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/hushsecurity/hush-am-sdk-go/husham"
)

func run() (err error) {
	ctx := context.Background()
	client, err := husham.NewClient(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := client.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()

	secret, err := client.GetSecret(ctx, "<secret_name>", "")
	if err != nil {
		return err
	}
	fmt.Printf("username: %s\n", secret["username"])
	fmt.Printf("password: %s\n", secret["password"])

	// Or fetch a single field directly:
	host, err := client.GetSecretField(ctx, "<secret_name>", "host", "")
	if err != nil {
		return err
	}
	fmt.Printf("host: %s\n", host)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "%T: %v\n", err, err)
		os.Exit(1)
	}
}
```

## Additional features

### Bearer token for user-claims filtering

Pass an optional bearer token to scope the request to a specific user's claims:

```go
creds, err := client.GetSecret(ctx, "secret_name", userJWT)
password, err := client.GetSecretField(ctx, "secret_name", "password", userJWT)
```

### Package-level helpers

Package-level convenience helpers backed by a singleton client are also available,
so you don't need to manage a `husham.Client` instance yourself:

```go
creds, err := husham.GetSecret(ctx, "secret_name", "")
password, err := husham.GetSecretField(ctx, "secret_name", "password", "")
```
