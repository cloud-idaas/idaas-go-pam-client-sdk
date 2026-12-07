package pam_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	coreconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	corehttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	pam "github.com/cloud-idaas/idaas-go-pam-client-sdk"
)

func startPAMClientTestConnectProxy(
	t *testing.T,
	allowed map[string]string,
	rejectLabel string,
	proxyPass string,
	tunnels *[]string,
	tunnelsMu *sync.Mutex,
) *httptest.Server {
	t.Helper()
	var connMu sync.Mutex
	conns := make(map[net.Conn]struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if proxyPass != "" {
			wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy-user:"+proxyPass))
			if r.Header.Get("Proxy-Authorization") != wantAuth {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		label, ok := allowed[r.Host]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		tunnelsMu.Lock()
		*tunnels = append(*tunnels, label)
		tunnelsMu.Unlock()
		if label == rejectLabel {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		connMu.Lock()
		conns[conn], conns[upstream] = struct{}{}, struct{}{}
		connMu.Unlock()
		defer func() {
			connMu.Lock()
			delete(conns, conn)
			delete(conns, upstream)
			connMu.Unlock()
		}()
		_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = brw.Flush()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, brw)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	}))
	t.Cleanup(func() {
		connMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connMu.Unlock()
		proxy.Close()
	})
	return proxy
}

func mustUnmarshalProxyConfig(t *testing.T, raw string) *coreconfig.ProxyConfiguration {
	t.Helper()
	var cfg coreconfig.ProxyConfiguration
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("json.Unmarshal(%s): %v", raw, err)
	}
	return &cfg
}

func TestDefaultClientInheritsCoreFrozenProxySnapshot(t *testing.T) {
	for _, tc := range []struct {
		name             string
		httpCfg          *coreconfig.HttpConfiguration
		proxyCfg         *coreconfig.ProxyConfiguration
		pamHTTPConfig    *coreconfig.HttpConfiguration
		envUseHTTPSProxy string
		mutateEnvAfter   bool
		customCore       bool
		rejectLabel      string
		wantTunnels      []string
		wantErrCode      string
	}{
		{
			name:             "custom_core_without_snapshot_keeps_pam_direct",
			httpCfg:          &coreconfig.HttpConfiguration{ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true},
			envUseHTTPSProxy: "true",
			customCore:       true,
		},
		{
			name:     "file_proxy_overrides_env_false",
			proxyCfg: &coreconfig.ProxyConfiguration{UseHttpsProxy: pointer(true)},
			httpCfg: &coreconfig.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			envUseHTTPSProxy: "false",
			wantTunnels:      []string{"Token", "PAM"},
		},
		{
			name:             "file_disable_snapshot_stays_direct_after_env_mutation",
			httpCfg:          &coreconfig.HttpConfiguration{ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true},
			proxyCfg:         mustUnmarshalProxyConfig(t, `{"useHttpsProxy":false}`),
			envUseHTTPSProxy: "false",
			mutateEnvAfter:   true,
			wantTunnels:      nil,
		},
		{
			name: "env_switch_true_frozen_before_mutation",
			httpCfg: &coreconfig.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			envUseHTTPSProxy: "true",
			mutateEnvAfter:   true,
			wantTunnels:      []string{"Token", "PAM"},
		},
		{
			name:             "http_override_keeps_core_proxy_snapshot",
			httpCfg:          &coreconfig.HttpConfiguration{ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true},
			pamHTTPConfig:    &coreconfig.HttpConfiguration{ConnectTimeout: 2500, ReadTimeout: 3500, UnsafeIgnoreSSLCert: true},
			envUseHTTPSProxy: "true",
			mutateEnvAfter:   true,
			wantTunnels:      []string{"Token", "PAM"},
		},
		{
			name: "pam_proxy_407_surfaces_proxy_error",
			httpCfg: &coreconfig.HttpConfiguration{
				ConnectTimeout: 2000, ReadTimeout: 3000, UnsafeIgnoreSSLCert: true,
			},
			envUseHTTPSProxy: "true",
			rejectLabel:      "PAM",
			wantTunnels:      []string{"Token", "PAM"},
			wantErrCode:      sdkconstants.ProxyError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)

			tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"pam-token","token_type":"Bearer","expires_in":3600}`)
			}))
			tokenSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(tokenSrv.Close)

			pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"credentialContent":{"apiKeyContent":{"apiKey":"synthetic-key"}}}`)
			}))
			pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(pamSrv.Close)

			tokenURL := strings.Replace(tokenSrv.URL, "127.0.0.1", "localhost", 1)
			tokenPort := strings.Split(tokenSrv.Listener.Addr().String(), ":")[1]
			pamAddr := pamSrv.Listener.Addr().String()
			allowed := map[string]string{
				"localhost:" + tokenPort: "Token",
				pamAddr:                  "PAM",
			}

			const proxySecret = "pam-proxy-secret"
			var tunnelsMu sync.Mutex
			var tunnels []string
			proxy := startPAMClientTestConnectProxy(t, allowed, tc.rejectLabel, proxySecret, &tunnels, &tunnelsMu)
			proxyURL, _ := url.Parse(proxy.URL)
			proxyURL.User = url.UserPassword("proxy-user", proxySecret)

			if tc.proxyCfg != nil && tc.proxyCfg.UseHttpsProxy != nil && *tc.proxyCfg.UseHttpsProxy {
				tc.proxyCfg.HttpsProxy = pointer(proxyURL.String())
			}

			t.Setenv("IDAAS_USE_HTTPS_PROXY", tc.envUseHTTPSProxy)
			t.Setenv("HTTPS_PROXY", proxyURL.String())
			t.Setenv("IDAAS_HTTPS_PROXY", "http://ignored-idaas.invalid:3128")
			t.Setenv("IDAAS_NO_PROXY", "*")
			t.Setenv("NO_PROXY", "*")
			t.Setenv("PAM_PROXY_SECRET", "fixture-client-secret")

			if tc.customCore {
				transport, err := corehttp.NewDefaultHttpClientWithProxy(tc.httpCfg, &coreconfig.ProxyConfiguration{UseHttpsProxy: pointer(false)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(transport.CloseIdleConnections)
				factory.GetInstance().WithHttpClient(struct{ corehttp.HttpClient }{transport}) //nolint:staticcheck // Core v0.1.1-beta.0 exposes custom transport injection only through the instance API.
			}
			if err := factory.InitWithConfigAndProxy(&coreconfig.IDaaSClientConfig{
				ClientId:             "unit-client",
				InstanceId:           "factory-instance",
				DeveloperApiEndpoint: pamSrv.URL,
				IssuerEndpoint:       tokenURL,
				TokenEndpoint:        tokenURL + "/token",
				Scope:                pam.Scope,
				AuthnConfiguration: &coreconfig.IdentityAuthenticationConfiguration{
					AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
					IdentityType:           enums.AuthenticationIdentityClient,
					ClientSecretEnvVarName: "PAM_PROXY_SECRET",
				},
				HttpConfiguration: tc.httpCfg,
			}, tc.proxyCfg); err != nil {
				t.Fatalf("InitWithConfig failed: %v", err)
			}

			if tc.mutateEnvAfter {
				wantAfter := tc.name == "file_disable_snapshot_stays_direct_after_env_mutation"
				if wantAfter {
					t.Setenv("IDAAS_USE_HTTPS_PROXY", "true")
					t.Setenv("HTTPS_PROXY", proxyURL.String())
				} else {
					t.Setenv("IDAAS_USE_HTTPS_PROXY", "false")
					t.Setenv("HTTPS_PROXY", "http://mutated-invalid.invalid:9999")
					t.Setenv("IDAAS_NO_PROXY", "*")
				}
			}

			client, err := pam.NewClient(pam.Config{HTTPConfiguration: tc.pamHTTPConfig})
			if err != nil {
				t.Fatalf("NewDefaultClient failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			res, err := client.GetAPIKey(context.Background(), "key-1")
			if tc.wantErrCode == "" {
				if err != nil || res == nil || *res != "synthetic-key" {
					t.Fatalf("unexpected GetAPIKey result: res=%v err=%v", res, err)
				}
			} else {
				if !coreerrors.HasCode(err, tc.wantErrCode) {
					t.Fatalf("expected error code %s, got %v", tc.wantErrCode, err)
				}
				for cause := err; cause != nil; cause = errors.Unwrap(cause) {
					if strings.Contains(fmt.Sprintf("%+v", cause), proxySecret) {
						t.Fatalf("error chain leaked proxy secret: %+v", cause)
					}
				}
			}
			if strings.Join(tunnels, ",") != strings.Join(tc.wantTunnels, ",") {
				t.Fatalf("tunnels = %v, want %v", tunnels, tc.wantTunnels)
			}
		})
	}
}

func TestExplicitClientProxyConfigurationAndInvalidEnvSwitch(t *testing.T) {
	t.Setenv("USE_HTTPS_PROXY", "true")
	t.Setenv("HTTPS_PROXY", "http://ignored-unprefixed.invalid:3128")
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "")
	t.Setenv("IDAAS_HTTPS_PROXY", "http://ignored-idaas.invalid:3128")
	if unprefixed, err := pam.NewClient(pam.Config{
		DeveloperAPIEndpoint: "https://pam.example.test",
		IDaaSInstanceID:      "inst-1",
		CredentialProvider:   &fakeProvider{},
	}); err != nil {
		t.Fatalf("unexpected error with only unprefixed proxy vars: %v", err)
	} else {
		_ = unprefixed.Close()
	}

	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	if _, err := pam.NewClient(pam.Config{
		DeveloperAPIEndpoint: "https://pam.example.test",
		IDaaSInstanceID:      "inst-1",
		CredentialProvider:   &fakeProvider{},
	}); !coreerrors.HasCode(err, sdkconstants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration, got %v", err)
	}

	pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"credentialContent":{"apiKeyContent":{"apiKey":"explicit-proxy-key"}}}`)
	}))
	pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(pamSrv.Close)

	pamAddr := pamSrv.Listener.Addr().String()
	var tunnelsMu sync.Mutex
	var tunnels []string
	proxy := startPAMClientTestConnectProxy(t, map[string]string{pamAddr: "PAM"}, "", "", &tunnels, &tunnelsMu)

	t.Setenv("IDAAS_USE_HTTPS_PROXY", "false")
	proxyConfig := &coreconfig.ProxyConfiguration{UseHttpsProxy: pointer(true), HttpsProxy: pointer(proxy.URL)}
	client, err := pam.NewBuilder().
		DeveloperAPIEndpoint(pamSrv.URL).
		IDaaSInstanceID("inst-1").
		CredentialProvider(&fakeProvider{}).
		HTTPConfiguration(&coreconfig.HttpConfiguration{
			ConnectTimeout:      2000,
			ReadTimeout:         3000,
			UnsafeIgnoreSSLCert: true,
		}).
		ProxyConfiguration(proxyConfig).
		Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	defer func() { _ = client.Close() }()
	*proxyConfig.UseHttpsProxy = false
	*proxyConfig.HttpsProxy = "http://changed.example.test:3128"

	res, err := client.GetAPIKey(context.Background(), "key-explicit")
	if err != nil || res == nil || *res != "explicit-proxy-key" {
		t.Fatalf("unexpected GetAPIKey result: res=%v err=%v", res, err)
	}
	if strings.Join(tunnels, ",") != "PAM" {
		t.Fatalf("tunnels = %v, want [PAM]", tunnels)
	}
}
