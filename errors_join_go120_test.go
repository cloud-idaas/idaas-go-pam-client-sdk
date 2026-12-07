//go:build go1.20

package pam_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Joined errors use the multi-cause protocol introduced in Go 1.20.
func TestDependencyErrorLimitsWideJoinedCauses(t *testing.T) {
	const private = "private-nested-provider-material"
	causes := make([]error, 65)
	for i := range causes {
		causes[i] = coreerrors.NewHttpError(constants.ReadTimeOut, private, 0, nil)
	}
	p := &fakeProvider{get: func(context.Context) (credential.IDaaSCredential, error) {
		return nil, errors.Join(causes...)
	}}
	_, err := newClient(t, p, &fakeHTTP{}).GetAPIKey(context.Background(), "key")
	if !coreerrors.HasCode(err, "TransportError") || strings.Contains(err.Error(), private) {
		t.Fatalf("oversized dependency error was not safely bounded: %v", err)
	}
}
