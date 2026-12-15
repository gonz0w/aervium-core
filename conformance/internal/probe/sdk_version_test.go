// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"runtime/debug"
	"strconv"
	"testing"
)

func sdkBuildInfoForTest() *debug.BuildInfo {
	return &debug.BuildInfo{Deps: []*debug.Module{
		{Path: sdkModule, Version: "v1.47.3"},
		{Path: sdkModule + "/service/iam", Version: "v1.64.4"},
		{Path: sdkModule + "/service/sts", Version: "v1.51.4"},
	}}
}

func TestSDKLabelUsesLinkedVersionsAndExactFormats(t *testing.T) {
	info := sdkBuildInfoForTest()
	for _, tc := range []struct {
		name       string
		includeIAM bool
		want       string
	}{
		{"sts", false, "root v1.47.3 / STS v1.51.4"},
		{"full", true, "root v1.47.3 / IAM v1.64.4 / STS v1.51.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sdkLabel(info, tc.includeIAM)
			if !ok || got != tc.want {
				t.Fatalf("SDK label = %q, %t; want %q, true", got, ok, tc.want)
			}
		})
	}
	info.Deps[0].Version = "v1.99.2"
	info.Deps[1].Version = "v1.100.3"
	info.Deps[2].Version = "v1.101.4"
	got, ok := sdkLabel(info, true)
	if !ok || got != "root v1.99.2 / IAM v1.100.3 / STS v1.101.4" {
		t.Fatalf("SDK label did not follow changed linked versions: %q, %t", got, ok)
	}
}

func TestSDKLabelRejectsUnavailableMetadata(t *testing.T) {
	for _, info := range []*debug.BuildInfo{nil, {}} {
		for _, includeIAM := range []bool{false, true} {
			if got, ok := sdkLabel(info, includeIAM); ok || got != "" {
				t.Fatalf("unavailable metadata produced SDK label %q, %t", got, ok)
			}
		}
	}
}

func TestSDKLabelRejectsUnreliableRequiredModules(t *testing.T) {
	for index, module := range sdkBuildInfoForTest().Deps {
		for _, includeIAM := range []bool{false, true} {
			if !includeIAM && module.Path == sdkModule+"/service/iam" {
				continue
			}
			for _, problem := range []string{"missing", "nil", "duplicate", "conflicting", "replaced", "local-replacement"} {
				t.Run(module.Path+"/"+problem+"/"+map[bool]string{false: "sts", true: "full"}[includeIAM], func(t *testing.T) {
					info := sdkBuildInfoForTest()
					dependency := info.Deps[index]
					switch problem {
					case "missing":
						info.Deps = append(info.Deps[:index], info.Deps[index+1:]...)
					case "nil":
						info.Deps[index] = nil
					case "duplicate":
						info.Deps = append(info.Deps, dependency)
					case "conflicting":
						info.Deps = append(info.Deps, &debug.Module{Path: dependency.Path, Version: "v1.999.1"})
					case "replaced":
						dependency.Replace = &debug.Module{Path: dependency.Path, Version: dependency.Version}
					case "local-replacement":
						dependency.Replace = &debug.Module{Path: "/private/synthetic-sdk"}
					}
					if got, ok := sdkLabel(info, includeIAM); ok || got != "" {
						t.Fatalf("unreliable metadata produced SDK label %q, %t", got, ok)
					}
				})
			}
		}
	}
}

func TestSDKLabelRejectsInvalidVersions(t *testing.T) {
	for index, module := range sdkBuildInfoForTest().Deps {
		for i, version := range []string{"", "(devel)", "1.2.3", "v0.2.3", "v2.2.3", "v1.2", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.3-rc.1", "v1.2.3+local", "v1.2.3\n", "v1.2.3 / IAM v9.9.9", "private-canary"} {
			t.Run(module.Path+"/invalid-"+strconv.Itoa(i), func(t *testing.T) {
				info := sdkBuildInfoForTest()
				info.Deps[index].Version = version
				if got, ok := sdkLabel(info, true); ok || got != "" {
					t.Fatalf("invalid version %q produced SDK label %q, %t", version, got, ok)
				}
			})
		}
	}
}

func TestSDKLabelSTSDoesNotRequireIAM(t *testing.T) {
	info := sdkBuildInfoForTest()
	info.Deps[1] = &debug.Module{Path: "example.invalid/unrelated", Version: "arbitrary", Replace: &debug.Module{Path: "/private/unrelated"}}
	if got, ok := sdkLabel(info, false); !ok || got != "root v1.47.3 / STS v1.51.4" {
		t.Fatalf("STS report required unrelated metadata: %q, %t", got, ok)
	}
	if got, ok := sdkLabel(info, true); ok || got != "" {
		t.Fatalf("full report accepted missing IAM metadata: %q, %t", got, ok)
	}
}

func TestLinkedSDKVersions(t *testing.T) {
	info, available := debug.ReadBuildInfo()
	if !available || info == nil {
		t.Fatal("test executable has no build metadata; SDK reporting cannot be qualified")
	}
	versions := map[string]string{}
	for _, dependency := range info.Deps {
		if dependency != nil {
			versions[dependency.Path] = dependency.Version
		}
	}
	for _, path := range []string{sdkModule, sdkModule + "/service/iam", sdkModule + "/service/sts"} {
		if versions[path] == "" {
			t.Fatalf("test executable lacks linked module metadata for %s", path)
		}
	}
	for _, tc := range []struct {
		includeIAM bool
		want       string
	}{
		{false, "root " + versions[sdkModule] + " / STS " + versions[sdkModule+"/service/sts"]},
		{true, "root " + versions[sdkModule] + " / IAM " + versions[sdkModule+"/service/iam"] + " / STS " + versions[sdkModule+"/service/sts"]},
	} {
		got, ok := linkedSDK(tc.includeIAM)
		if !ok || got != tc.want {
			t.Fatalf("linked SDK label = %q, %t; want %q, true", got, ok, tc.want)
		}
		report := sdkReport("https://127.0.0.1:1/", tc.includeIAM)
		if !report.Passed || report.SDK != tc.want || report.Endpoint != "https://127.0.0.1:1/" || len(report.Cases) != 0 {
			t.Fatalf("report did not preserve linked SDK metadata: %+v", report)
		}
	}
}
