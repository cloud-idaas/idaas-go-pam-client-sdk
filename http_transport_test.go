package pam_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coreconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	pam "github.com/cloud-idaas/idaas-go-pam-client-sdk"
)

func TestCoreTransportResponseLimitsAndTruncation(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		code string
	}{
		{"boundary", 4 << 20, ""},
		{"too large", (4 << 20) + 1, constants.ResponseTooLarge},
		{"truncated", 0, constants.ResponseTruncated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || string(body) != `{"token":"synthetic"}` {
					t.Error("JSON wire encoding changed")
				}
				if tc.size == 0 {
					w.Header().Set("Content-Length", "100")
					_, _ = io.WriteString(w, `{"active":true}`)
					return
				}
				prefix, suffix := `{"active":true,"padding":"`, `"}`
				_, _ = io.WriteString(w, prefix+strings.Repeat("x", tc.size-len(prefix)-len(suffix))+suffix)
			}))
			defer server.Close()
			client, err := pam.NewClient(pam.Config{DeveloperAPIEndpoint: server.URL, IDaaSInstanceID: "instance", CredentialProvider: &fakeProvider{}, HTTPConfiguration: &coreconfig.HttpConfiguration{UnsafeIgnoreSSLCert: true}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()
			active, err := client.ValidateAuthenticationToken(context.Background(), "synthetic", nil)
			if tc.code == "" {
				if err != nil || !active {
					t.Fatal("exact response-size boundary rejected")
				}
			} else {
				var target *coreerrors.HttpError
				if active || !errors.As(err, &target) || target.Code != tc.code || target.StatusCode != http.StatusOK {
					t.Fatal("bounded transport error classification changed")
				}
			}
		})
	}
}

func TestCoreTransportPreservesPAMWholeRequestBudget(t *testing.T) {
	var calls int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		if r.URL.Path != "/complete" {
			http.Redirect(w, r, "/complete", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, `{"active":true}`)
	}))
	defer server.Close()
	client, err := pam.NewClient(pam.Config{DeveloperAPIEndpoint: server.URL, IDaaSInstanceID: "instance", CredentialProvider: &fakeProvider{}, HTTPConfiguration: &coreconfig.HttpConfiguration{UnsafeIgnoreSSLCert: true, ReadTimeout: 400}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = client.ValidateAuthenticationToken(ctx, "synthetic", nil)
	var target *coreerrors.HttpError
	if !errors.As(err, &target) || target.Code != constants.ReadTimeOut || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || atomic.LoadInt32(&calls) != 2 {
		t.Fatal("whole-request deadline was lost across same-origin redirects")
	}
}

func TestCoreTransportPAMBodyDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	client, err := pam.NewClient(pam.Config{DeveloperAPIEndpoint: server.URL, IDaaSInstanceID: "instance", CredentialProvider: &fakeProvider{}, HTTPConfiguration: &coreconfig.HttpConfiguration{UnsafeIgnoreSSLCert: true, ReadTimeout: 100}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_, err = client.ValidateAuthenticationToken(context.Background(), "synthetic", nil)
	var target *coreerrors.HttpError
	if !errors.As(err, &target) || target.Code != constants.ReadTimeOut || target.StatusCode != http.StatusOK || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("response-body timeout lost its classification, status or cause")
	}
}
