package pam

import (
	"runtime/debug"
	"strings"

	coreconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	corehttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

const pamModulePath = "github.com/cloud-idaas/idaas-go-pam-client-sdk"

// Source builds may stamp this variable with -ldflags -X. Installed modules use
// their own build metadata, independently of the Core SDK's version.
var sdkVersion = "0.0.0-dev"

func pamModuleVersion(stamped string, info *debug.BuildInfo) string {
	if v := strings.TrimSpace(stamped); v != "" && v != "0.0.0-dev" && v != "(devel)" {
		return v
	}
	if info != nil {
		modules := append([]*debug.Module{&info.Main}, info.Deps...)
		for _, m := range modules {
			if m == nil || m.Path != pamModulePath {
				continue
			}
			if m.Replace != nil {
				m = m.Replace
			}
			if v := strings.TrimSpace(m.Version); v != "" && v != "(devel)" {
				return v
			}
			break
		}
	}
	return "0.0.0-dev"
}

func buildPAMUserAgent(cfg *coreconfig.HttpConfiguration) (string, error) {
	base, err := corehttp.BuildUserAgentWithConfiguration(cfg)
	if err != nil {
		return "", dependencyError(err)
	}
	info, _ := debug.ReadBuildInfo()
	ua := base + " idaas-go-pam-client-sdk/" + pamModuleVersion(sdkVersion, info)
	if err := coreconfig.ValidateUserAgentValue(ua); err != nil {
		return "", dependencyError(err)
	}
	return ua, nil
}
