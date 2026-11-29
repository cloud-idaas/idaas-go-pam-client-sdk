package pam

import (
	"runtime/debug"
	"strings"
	"testing"

	coreconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	corehttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

func TestPAMModuleVersion(t *testing.T) {
	for _, tc := range []struct {
		name, stamp, want string
		info              *debug.BuildInfo
	}{
		{name: "source", want: "0.0.0-dev"},
		{name: "stamp", stamp: " v0.2.0-beta.3 ", want: "v0.2.0-beta.3"},
		{name: "main", info: &debug.BuildInfo{Main: debug.Module{Path: pamModulePath, Version: "v0.3.0"}}, want: "v0.3.0"},
		{name: "dependency", info: &debug.BuildInfo{Deps: []*debug.Module{nil, {Path: "other", Version: "v9.0.0"}, {Path: pamModulePath, Version: "v0.4.0"}}}, want: "v0.4.0"},
		{name: "replace version", info: &debug.BuildInfo{Deps: []*debug.Module{{Path: pamModulePath, Version: "v0.1.0", Replace: &debug.Module{Version: "v0.5.0"}}}}, want: "v0.5.0"},
		{name: "local replacement", info: &debug.BuildInfo{Deps: []*debug.Module{{Path: pamModulePath, Version: "v0.1.0", Replace: &debug.Module{Path: "../"}}}}, want: "0.0.0-dev"},
		{name: "devel", info: &debug.BuildInfo{Main: debug.Module{Path: pamModulePath, Version: "(devel)"}}, want: "0.0.0-dev"},
		{name: "blank", info: &debug.BuildInfo{Main: debug.Module{Path: pamModulePath}}, want: "0.0.0-dev"},
		{name: "missing", info: &debug.BuildInfo{Main: debug.Module{Path: "other", Version: "v9.0.0"}}, want: "0.0.0-dev"},
		{name: "stamp priority", stamp: "v0.6.0", info: &debug.BuildInfo{Main: debug.Module{Path: pamModulePath, Version: "v0.3.0"}}, want: "v0.6.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pamModuleVersion(tc.stamp, tc.info); got != tc.want {
				t.Fatalf("module version = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPAMCombinedUserAgentLength(t *testing.T) {
	options := &coreconfig.HttpConfiguration{UserAgentHostname: strings.Repeat("x", 256), UserAgentApplicationName: strings.Repeat(" ", 256), UserAgentApplicationVersion: strings.Repeat(" ", 256)}
	found := false
	for n := 0; n <= 256; n++ {
		options.UserAgentDeploymentEnvironment = strings.Repeat("x", n)
		base, err := corehttp.BuildUserAgentWithConfiguration(options)
		if err != nil {
			continue
		}
		if len(base)+len(" idaas-go-pam-client-sdk/0.0.0-dev") > coreconfig.MaxUserAgentLength {
			found = true
			if _, err := buildPAMUserAgent(options); err == nil {
				t.Fatal("combined header exceeding the limit was accepted")
			}
			break
		}
	}
	if !found {
		t.Fatal("could not prepare a valid Core header at the combined length boundary")
	}
	if _, err := buildPAMUserAgent(&coreconfig.HttpConfiguration{UserAgentHostname: "invalid\r\n"}); err == nil {
		t.Fatal("invalid metadata accepted")
	}
}
