package pam_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	coreconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	corehttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	pam "github.com/cloud-idaas/idaas-go-pam-client-sdk"
)

func TestPAMUserAgentOnDefaultAndInjectedHTTP(t *testing.T) {
	for _, transport := range []string{"default", "injected", "wrapped"} {
		for _, hostname := range []string{"default", "alias", "disabled"} {
			t.Run(transport+"/"+hostname, func(t *testing.T) {
				options := &coreconfig.HttpConfiguration{UserAgentApplicationName: "pam app", UserAgentApplicationVersion: "candidate", UserAgentDeploymentEnvironment: "test"}
				if hostname != "default" {
					options.UserAgentHostname = "pam-test-alias"
				}
				if hostname == "disabled" {
					options.UserAgentHostnameEnabled = pointer(false)
				}
				expectedCore, err := corehttp.BuildUserAgentWithConfiguration(options)
				if err != nil {
					t.Fatal(err)
				}
				var calls int32
				check := func(ua string) {
					t.Helper()
					atomic.AddInt32(&calls, 1)
					if !strings.HasPrefix(ua, expectedCore+" ") || strings.Count(ua, "idaas-go-core-sdk/") != 1 || strings.Count(ua, "idaas-go-pam-client-sdk/") != 1 || strings.Contains(ua, "AlibabaCloud") {
						t.Error("missing, duplicated or incorrect SDK components")
					}
					if strings.Contains(ua, "hostname/") != (hostname != "disabled") || (hostname == "alias" && !strings.Contains(ua, "hostname/pam-test-alias")) {
						t.Error("hostname configuration changed")
					}
					if !strings.Contains(ua, "app/pam%20app") || !strings.Contains(ua, "app-version/candidate") || !strings.Contains(ua, "deployment/test") || strings.Contains(ua, "synthetic-validation") {
						t.Error("application metadata or credential isolation changed")
					}
				}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if len(r.Header.Values("User-Agent")) != 1 {
						t.Error("request must carry one User-Agent header")
					}
					check(r.Header.Get("User-Agent"))
					_, _ = w.Write([]byte(`{"active":false}`))
				}))
				defer server.Close()
				p := &fakeProvider{}
				options.UnsafeIgnoreSSLCert = true
				cfg := pam.Config{DeveloperAPIEndpoint: server.URL, IDaaSInstanceID: "ua-instance", CredentialProvider: p, HTTPConfiguration: options}
				if transport != "default" {
					h := &fakeHTTP{handle: func(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
						check(r.Headers["User-Agent"])
						return response(`{"active":false}`), nil
					}}
					cfg.HTTPClient = h
					if transport == "wrapped" {
						cfg.HTTPClient, err = corehttp.WithUserAgentConfiguration(h, nil)
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				client, err := pam.NewClient(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = client.Close() }()
				options.UserAgentApplicationName = "changed"
				options.UserAgentHostnameEnabled = pointer(true)
				for i := 0; i < 2; i++ {
					if active, e := client.ValidateAuthenticationToken(context.Background(), "synthetic-validation", nil); e != nil || active {
						t.Fatal("validation control failed")
					}
				}
				if atomic.LoadInt32(&calls) != 2 || atomic.LoadInt64(&p.calls) != 0 {
					t.Fatal("UA generation changed credential or request behavior")
				}
			})
		}
	}
}

func TestPAMRejectsInvalidUserAgentBeforeCredentialsOrHTTP(t *testing.T) {
	for _, value := range []string{"private\r\nX-Injected: value", "中文", strings.Repeat("x", 257)} {
		p, h := &fakeProvider{}, &fakeHTTP{}
		client, err := pam.NewClient(pam.Config{DeveloperAPIEndpoint: "https://pam.example.test", IDaaSInstanceID: "instance", CredentialProvider: p, HTTPClient: h, HTTPConfiguration: &coreconfig.HttpConfiguration{UserAgentApplicationName: value}})
		var target *coreerrors.ConfigError
		if client != nil || !errors.As(err, &target) || atomic.LoadInt64(&p.calls) != 0 || atomic.LoadInt64(&h.calls) != 0 || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid explicit UA was not safely rejected before side effects")
		}
	}
}
