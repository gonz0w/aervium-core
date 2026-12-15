// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"regexp"
	"runtime/debug"
)

const sdkModule = "github.com/aws/aws-sdk-go-v2"

// Reports support canonical release versions, never local replacements or
// arbitrary build metadata in a client-version label.
var sdkReleaseVersion = regexp.MustCompile(`^v1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func linkedSDK(includeIAM bool) (string, bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	return sdkLabel(info, includeIAM)
}

func sdkLabel(info *debug.BuildInfo, includeIAM bool) (string, bool) {
	if info == nil {
		return "", false
	}
	paths := []string{sdkModule, sdkModule + "/service/sts"}
	if includeIAM {
		paths = append(paths, sdkModule+"/service/iam")
	}
	versions := make(map[string]string, len(paths))
	for _, dependency := range info.Deps {
		if dependency == nil {
			continue
		}
		for _, path := range paths {
			if dependency.Path != path {
				continue
			}
			if versions[path] != "" || dependency.Replace != nil || !sdkReleaseVersion.MatchString(dependency.Version) {
				return "", false
			}
			versions[path] = dependency.Version
		}
	}
	for _, path := range paths {
		if versions[path] == "" {
			return "", false
		}
	}
	label := "root " + versions[sdkModule]
	if includeIAM {
		label += " / IAM " + versions[sdkModule+"/service/iam"]
	}
	return label + " / STS " + versions[sdkModule+"/service/sts"], true
}

func sdkReport(endpoint string, includeIAM bool) Report {
	label, ok := linkedSDK(includeIAM)
	report := Report{SDK: label, Endpoint: endpoint, Passed: ok}
	if !ok {
		report.Cases = []Case{}
	}
	return report
}
