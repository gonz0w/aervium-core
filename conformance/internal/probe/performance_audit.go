// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func reviewPerformanceAudit(path string, b Bundle) (int, bool) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return 0, false
	}
	defer root.Close()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return 0, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() == 0 || info.Size() > performanceAuditLimit {
		return 0, false
	}
	return validatePerformanceAudit(io.LimitReader(file, performanceAuditLimit+1), b)
}

func validatePerformanceAudit(reader io.Reader, b Bundle) (int, bool) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	type event struct {
		Time        time.Time `json:"time"`
		RequestID   string    `json:"request_id"`
		Service     string    `json:"service"`
		Action      string    `json:"action"`
		Account     string    `json:"account"`
		PrincipalID string    `json:"principal_id"`
		ResourceID  string    `json:"resource_id"`
		Result      string    `json:"result"`
		Code        string    `json:"code"`
		Phase       string    `json:"phase"`
		LatencyUS   int64     `json:"latency_us"`
	}
	pending := map[string]event{}
	seen := map[string]bool{}
	count := 0
	warnings := 0
	for scanner.Scan() {
		line := scanner.Bytes()
		if string(line) == "Developer probe only: identity state resets on restart; all 23 scoped IAM/STS operations are implemented; users, roles, keys and sessions are ephemeral." {
			warnings++
			continue
		}
		for _, value := range []string{b.AccessKeyID, b.SecretAccessKey, "perf-user-", ":user/", "Authorization", "X-Amz-Security-Token"} {
			if value == "" || bytes.Contains(line, []byte(value)) {
				return count, false
			}
		}
		var e event
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		if uniqueJSON(line) != nil || decoder.Decode(&e) != nil || e.Time.IsZero() || e.Account != b.Account || e.PrincipalID != b.UserID || e.LatencyUS < 0 || e.Code != "" || len(e.RequestID) != 32 || strings.Trim(e.RequestID, "0123456789abcdef") != "" {
			return count, false
		}
		_, offset := e.Time.Zone()
		if offset != 0 || !performanceAuditUserID(e.ResourceID) || (e.Action == "GetCallerIdentity" && e.ResourceID != b.UserID) {
			return count, false
		}
		if (e.Action != "CreateUser" && e.Action != "GetUser" && e.Action != "GetCallerIdentity") || (e.Action == "GetCallerIdentity" && e.Service != "sts") || (e.Action != "GetCallerIdentity" && e.Service != "iam") {
			return count, false
		}
		if e.Phase == "attempt" && e.Result == "attempt" && e.Action == "CreateUser" && !seen[e.RequestID] {
			pending[e.RequestID], seen[e.RequestID] = e, true
		} else if before, ok := pending[e.RequestID]; ok && e.Phase == "result" && e.Result == "success" && e.Action == before.Action && e.Service == before.Service && e.ResourceID == before.ResourceID && !e.Time.Before(before.Time) && e.LatencyUS >= before.LatencyUS {
			delete(pending, e.RequestID)
			count++
		} else if e.Action != "CreateUser" && e.Phase == "result" && e.Result == "success" && !seen[e.RequestID] {
			seen[e.RequestID] = true
			count++
		} else {
			return count, false
		}
		if len(seen) > 99+performanceClients*performanceWarmupPerClient+performanceRequests {
			return count, false
		}
	}
	return count, scanner.Err() == nil && warnings == 1 && count > 0 && len(pending) == 0
}

func performanceAuditUserID(id string) bool {
	return len(id) == 21 && strings.HasPrefix(id, "AIDA") && strings.Trim(id[4:], "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}
