// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"encoding/json"
	"errors"
	"strings"
)

type TrustPrincipal struct {
	UserID string
	Root   bool
}
type TrustStatement struct {
	Deny        bool
	Principals  []TrustPrincipal
	ExternalIDs []string
}
type TrustDocument struct {
	Statements []TrustStatement
	Size       int
}

// ParseTrust binds existing same-account user ARNs to immutable IDs at write time.
func ParseTrust(text, account string, resolve func(string) (string, bool)) (TrustDocument, error) {
	raw, size, err := parseRoot(text)
	var empty TrustDocument
	if err != nil || resolve == nil {
		return empty, errors.New("invalid trust policy")
	}
	result := TrustDocument{Size: size}
	for _, entry := range raw {
		var fields map[string]json.RawMessage
		if json.Unmarshal(entry, &fields) != nil || fields == nil || !keys(fields, "Sid", "Effect", "Action", "Principal", "Condition") || !optionalString(fields, "Sid") {
			return empty, errors.New("invalid trust policy")
		}
		var effect string
		if !stringValue(fields["Effect"], &effect) || effect != "Allow" && effect != "Deny" {
			return empty, errors.New("invalid trust effect")
		}
		aa, ok := stringsField(fields["Action"])
		if !ok {
			return empty, errors.New("invalid trust action")
		}
		for _, a := range aa {
			if !strings.EqualFold(a, "sts:AssumeRole") {
				return empty, errors.New("unsupported trust action")
			}
		}
		var principals map[string]json.RawMessage
		if json.Unmarshal(fields["Principal"], &principals) != nil || len(principals) != 1 || !keys(principals, "AWS") {
			return empty, errors.New("unsupported trust principal")
		}
		pp, ok := stringsField(principals["AWS"])
		if !ok {
			return empty, errors.New("invalid trust principal")
		}
		statement := TrustStatement{Deny: effect == "Deny"}
		for _, p := range pp {
			if p == "arn:aws:iam::"+account+":root" {
				statement.Principals = append(statement.Principals, TrustPrincipal{Root: true})
				continue
			}
			if !ResourceARN(p, account) || !strings.HasPrefix(p, "arn:aws:iam::"+account+":user/") {
				return empty, errors.New("unsupported trust principal")
			}
			id, ok := resolve(p)
			if !ok || id == "" {
				return empty, errors.New("unknown trust principal")
			}
			statement.Principals = append(statement.Principals, TrustPrincipal{UserID: id})
		}
		if condition, exists := fields["Condition"]; exists {
			var operators, values map[string]json.RawMessage
			if json.Unmarshal(condition, &operators) != nil || len(operators) != 1 || !keys(operators, "StringEquals") || json.Unmarshal(operators["StringEquals"], &values) != nil || len(values) != 1 || !keys(values, "sts:ExternalId") {
				return empty, errors.New("unsupported trust condition")
			}
			external, ok := stringsField(values["sts:ExternalId"])
			if !ok {
				return empty, errors.New("invalid trust condition")
			}
			for _, e := range external {
				if !ExternalID(e) {
					return empty, errors.New("invalid external ID")
				}
			}
			statement.ExternalIDs = external
		}
		result.Statements = append(result.Statements, statement)
	}
	return result, nil
}

func ExternalID(value string) bool {
	if len(value) < 2 || len(value) > 1224 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_+=,.@:/-", r)) {
			return false
		}
	}
	return true
}

// TrustDecision separates direct-user grants from root delegation and explicit deny.
func TrustDecision(document TrustDocument, userID, externalID string) (direct, root, denied bool) {
	for _, s := range document.Statements {
		if len(s.ExternalIDs) > 0 {
			match := false
			for _, e := range s.ExternalIDs {
				match = match || externalID != "" && externalID == e
			}
			if !match {
				continue
			}
		}
		for _, p := range s.Principals {
			if !p.Root && p.UserID != userID {
				continue
			}
			if s.Deny {
				return false, false, true
			}
			direct = direct || !p.Root
			root = root || p.Root
		}
	}
	return
}
