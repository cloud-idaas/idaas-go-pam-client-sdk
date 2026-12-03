// Command obtain-sts demonstrates a PAM operation using external Core configuration.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	pam "github.com/cloud-idaas/idaas-go-pam-client-sdk"
)

func main() {
	durationSeconds := flag.Int("duration-seconds", 0, "requested STS duration (900–43200 seconds; 0 uses the PAM default)")
	flag.Parse()
	if err := run(*durationSeconds); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(durationSeconds int) error {
	role := os.Getenv("PAM_ROLE_EXTERNAL_ID")
	if role == "" {
		return errors.New("PAM_ROLE_EXTERNAL_ID must be set")
	}
	if err := factory.Init(); err != nil {
		return errors.New("Core initialization failed; check your external configuration and secret environment variable")
	}
	client, err := pam.NewDefaultClient()
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var result *pam.CloudAccountRoleAccessCredential
	if durationSeconds == 0 {
		result, err = client.ObtainAccessCredential(ctx, role)
	} else {
		result, err = client.ObtainAccessCredentialWithDuration(ctx, role, durationSeconds)
	}
	if err != nil {
		return err
	}
	// Validate required fields and expiration before using these credentials.
	fmt.Printf("STS responses: Alibaba Cloud=%t AWS=%t Tencent Cloud=%t\n",
		result.AlibabaCloudSTSToken != nil, result.AWSSTSToken != nil, result.TencentCloudSTSToken != nil)
	if durationSeconds == 0 {
		fmt.Println("Requested STS duration: PAM default")
	} else {
		fmt.Printf("Requested STS duration: %d seconds\n", durationSeconds)
	}
	if result.AccessCredentialExpiresAt != nil {
		fmt.Printf("PAM STS expiration: %s\n", time.Unix(*result.AccessCredentialExpiresAt, 0).UTC().Format(time.RFC3339))
	}
	return nil
}
