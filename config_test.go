package pam_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	coreconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	pam "github.com/cloud-idaas/idaas-go-pam-client-sdk"
)

func TestConfigValidation(t *testing.T) {
	factory.Reset()
	t.Cleanup(factory.Reset)
	var nilProvider *fakeProvider
	var nilHTTP *fakeHTTP
	var nilLogger *fakeLogger
	tests := []struct {
		name   string
		change func(*pam.Config)
	}{
		{"missing endpoint", func(c *pam.Config) { c.DeveloperAPIEndpoint = "" }},
		{"missing instance", func(c *pam.Config) { c.IDaaSInstanceID = "" }},
		{"missing provider", func(c *pam.Config) { c.CredentialProvider = nil }},
		{"blank endpoint", func(c *pam.Config) { c.DeveloperAPIEndpoint = " " }},
		{"plaintext endpoint", func(c *pam.Config) { c.DeveloperAPIEndpoint = "http://pam.example.test" }},
		{"blank instance", func(c *pam.Config) { c.IDaaSInstanceID = "\t" }},
		{"typed nil provider", func(c *pam.Config) { c.CredentialProvider = nilProvider }},
		{"typed nil HTTP", func(c *pam.Config) { c.HTTPClient = nilHTTP }},
		{"typed nil logger", func(c *pam.Config) { c.Logger = nilLogger }},
		{"bad scheme", func(c *pam.Config) { c.DeveloperAPIEndpoint = "ftp://pam.test" }},
		{"bad host", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://" }},
		{"bad port", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam.test:bad" }},
		{"zero port", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam.test:0" }},
		{"c1 control char", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam\u0080.test" }},
		{"control char", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam\x7f.test" }},
		{"userinfo", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://user:private@pam.test" }},
		{"query", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam.test?q=private" }},
		{"empty query", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam.test?" }},
		{"fragment", func(c *pam.Config) { c.DeveloperAPIEndpoint = "https://pam.test#private" }},
		{"negative timeout", func(c *pam.Config) { c.HTTPConfiguration = &coreconfig.HttpConfiguration{ConnectTimeout: -1} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := pam.Config{DeveloperAPIEndpoint: "pam.example.test", IDaaSInstanceID: "instance", CredentialProvider: &fakeProvider{}, HTTPClient: &fakeHTTP{}}
			test.change(&cfg)
			client, err := pam.NewClient(cfg)
			var configError *coreerrors.ConfigError
			if client != nil || !errors.As(err, &configError) {
				t.Fatal("expected configuration error")
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatal("configuration value leaked")
			}
		})
	}
	if client, err := pam.NewDefaultClient(); client != nil || err == nil {
		t.Fatal("uninitialized defaults accepted")
	}
}

func TestBuilderAndOwnedResources(t *testing.T) {
	factory.Reset()
	t.Cleanup(factory.Reset)
	p := &fakeProvider{}
	h := &fakeHTTP{handle: func(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
		return response(`{"credentialContent":{"apiKeyContent":{"apiKey":"test-key"}}}`), nil
	}}
	options := &coreconfig.HttpConfiguration{}
	b := pam.NewBuilder().DeveloperAPIEndpoint("pam.example.test").IDaaSInstanceID(".").CredentialProvider(p).HTTPClient(h).HTTPConfiguration(options).Logger(&fakeLogger{})
	client, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	b.DeveloperAPIEndpoint("changed.test").IDaaSInstanceID("changed")
	options.ConnectTimeout = -1
	h.handle = func(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
		if r.URL != "https://pam.example.test/v2/%2E/credentials/_/actions/obtain" {
			t.Fatal("builder mutated existing client")
		}
		return response(`{"credentialContent":{"apiKeyContent":{"apiKey":"test-key"}}}`), nil
	}
	if _, err := client.GetAPIKey(context.Background(), "key"); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if h.closed != 0 {
		t.Fatal("caller-owned resource closed")
	}
	owned, err := pam.NewClient(pam.Config{DeveloperAPIEndpoint: "https://127.0.0.1", IDaaSInstanceID: "..", CredentialProvider: p, HTTPConfiguration: &coreconfig.HttpConfiguration{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := owned.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owned.Close(); err != nil {
		t.Fatal(err)
	}
	if p.calls != 1 {
		t.Fatal("constructors fetched credentials")
	}
}

func initTestFactory(t *testing.T, endpoint string, coreHTTP *fakeHTTP) {
	t.Helper()
	factory.Reset()
	t.Cleanup(factory.Reset)
	t.Setenv("PAM_UNIT_CLIENT_SECRET", "fixed-unit-secret")
	f := factory.GetInstance().WithHttpClient(coreHTTP) //nolint:staticcheck // Core's test HTTP injection is available only through the instance API.
	if err := f.Initialize(&coreconfig.IDaaSClientConfig{
		ClientId: "unit-client", InstanceId: "factory-instance", DeveloperApiEndpoint: endpoint, IssuerEndpoint: "https://auth.example.test", TokenEndpoint: "https://auth.example.test/token", Scope: "urn:unit|read",
		AllowInsecureEndpoint: strings.HasPrefix(endpoint, "http://"),
		HttpConfiguration:     &coreconfig.HttpConfiguration{ConnectTimeout: 5000, ReadTimeout: 10000},
		AuthnConfiguration:    &coreconfig.IdentityAuthenticationConfiguration{AuthnMethod: enums.TokenAuthnMethodClientSecretPost, IdentityType: enums.AuthenticationIdentityClient, ClientSecretEnvVarName: "PAM_UNIT_CLIENT_SECRET"},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInheritedPlaintextEndpointDoesNotRequestPAMCredential(t *testing.T) {
	h := &fakeHTTP{handle: func(context.Context, *domain.HttpRequest) (*domain.HttpResponse, error) {
		return response(`{"access_token":"synthetic","token_type":"Bearer","expires_in":3600}`), nil
	}}
	initTestFactory(t, "http://pam.example.test", h)
	before := atomic.LoadInt64(&h.calls)
	client, err := pam.NewDefaultClient()
	var invalid *coreerrors.ConfigError
	if client != nil || !errors.As(err, &invalid) || atomic.LoadInt64(&h.calls) != before {
		t.Fatal("inherited plaintext endpoint must fail before PAM credential resolution")
	}
}

func TestFactoryConfigurationCombinations(t *testing.T) {
	var tokenRequests int64
	var offline int32
	coreHTTP := &fakeHTTP{handle: func(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
		atomic.AddInt64(&tokenRequests, 1)
		if atomic.LoadInt32(&offline) != 0 {
			return nil, errors.New("offline")
		}
		if r.URL != "https://auth.example.test/token" {
			return nil, fmt.Errorf("unexpected token URL")
		}
		return response(`{"access_token":"factory-bearer","token_type":"Bearer","expires_in":3600}`), nil
	}}
	initTestFactory(t, "https://factory.example.test", coreHTTP)
	atomic.StoreInt32(&offline, 1)
	before := atomic.LoadInt64(&tokenRequests)
	anonymousHTTP := &fakeHTTP{handle: func(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
		if r.Method == enums.HttpMethodGet && r.Headers["Authorization"] == "Bearer factory-bearer" {
			return response(`{"credentialContent":{"apiKeyContent":{"apiKey":"synthetic"}}}`), nil
		}
		if r.Headers["Authorization"] != "" {
			t.Error("anonymous operation included Authorization")
		}
		return response(`{"active":true,"jwtContent":{"jwtValue":"synthetic"}}`), nil
	}}
	anonymous, err := pam.NewClient(pam.Config{HTTPClient: anonymousHTTP})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = anonymous.Close() })
	if _, err := anonymous.ValidateAuthenticationToken(context.Background(), "synthetic", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := anonymous.ObtainJWTAuthenticationTokenByDerivedShortToken(context.Background(), "synthetic"); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(&tokenRequests) != before {
		t.Fatal("anonymous client requested a token for the PAM scope")
	}
	if _, err := anonymous.GetAPIKey(context.Background(), "id"); err == nil {
		t.Fatal("offline credential acquisition succeeded")
	}
	atomic.StoreInt32(&offline, 0)
	before = atomic.LoadInt64(&tokenRequests)
	var callers sync.WaitGroup
	for i := 0; i < 12; i++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			if _, err := anonymous.GetAPIKey(context.Background(), "id"); err != nil {
				t.Errorf("credential retry failed: %v", err)
			}
		}()
	}
	callers.Wait()
	if atomic.LoadInt64(&tokenRequests) != before+1 {
		t.Fatal("concurrent credential retries must share one PAM scope acquisition")
	}
	for mask := 0; mask < 8; mask++ {
		t.Run(fmt.Sprintf("explicit-%03b", mask), func(t *testing.T) {
			explicit := &fakeProvider{}
			wantEndpoint, wantInstance, wantToken := "https://factory.example.test", "factory-instance", "factory-bearer"
			cfg := pam.Config{}
			if mask&1 != 0 {
				cfg.DeveloperAPIEndpoint = "https://explicit.example.test"
				wantEndpoint = cfg.DeveloperAPIEndpoint
			}
			if mask&2 != 0 {
				cfg.IDaaSInstanceID = "explicit-instance"
				wantInstance = cfg.IDaaSInstanceID
			}
			if mask&4 != 0 {
				cfg.CredentialProvider = explicit
				wantToken = "test-bearer"
			}
			h := &fakeHTTP{handle: func(_ context.Context, r *domain.HttpRequest) (*domain.HttpResponse, error) {
				if r.URL != wantEndpoint+"/v2/"+wantInstance+"/credentials/_/actions/obtain" || r.Headers["Authorization"] != "Bearer "+wantToken {
					t.Fatal("incorrect resolved configuration")
				}
				return response(`{"credentialContent":{"apiKeyContent":{"apiKey":"test-key"}}}`), nil
			}}
			cfg.HTTPClient = h
			client, err := pam.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if explicit.calls != 0 {
				t.Fatal("constructor fetched credential")
			}
			if _, err := client.GetAPIKey(context.Background(), "key"); err != nil {
				t.Fatal(err)
			}
			wantCalls := int64(0)
			if mask&4 != 0 {
				wantCalls = 1
			}
			if explicit.calls != wantCalls {
				t.Fatal("explicit provider precedence lost")
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
	defaultClient, err := pam.NewDefaultClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := defaultClient.Close(); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(&tokenRequests) == 0 {
		t.Fatal("factory path did not obtain a token")
	}
}
