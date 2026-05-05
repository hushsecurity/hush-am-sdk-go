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
