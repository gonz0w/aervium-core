// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

const projectionProfile = "pg18.6-fixture-selected-catalog-v1"

// Candidate collection/codec ceilings only, never installed/native authority.
var projectionLimits = catalogbytes.Limits{Bytes: 262144, Depth: 7, Nodes: 32768, Container: 64, String: 32768}

// ProjectionQueryText enumerates exactly the twelve statements for the later
// private adapter. It accepts no SQL or profile override and grants no authority.
// The existing frozen role-worker protocol still cannot execute this profile.
func ProjectionQueryText(index int) (string, bool) {
	queries := [...]string{s00, s01, s02, s03, s04, s05, s06, f00, f01, f02, relationMetadataSQL, relationColumnsSQL}
	if index < 0 || index >= len(queries) {
		return "", false
	}
	return queries[index], true
}

// CollectProjection collects the fixed discovery, function and relation/column
// sources in ONE originally owned qualification session and five-second attempt.
// It does not launch/dial, accept SQL, add worker commands or enable runtime use.
// Close is the original Session's actual cleanup, never a wrapper success flag.
// All returned Rows close before later work; Session closes before any output.
func CollectProjection(ctx context.Context, peer string, session Session) (result Result, err error) {
	if session == nil {
		return Result{}, ErrObservation
	}
	if ctx == nil || (peer != "aervium_runtime" && peer != "aervium_migrator") {
		if session.Close() != nil {
			return Result{}, ErrCleanup
		}
		return Result{}, ErrObservation
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var scope [5][]map[string]any
	var functions, relations []map[string]any
	defer func() {
		if session.Close() != nil {
			err = ErrCleanup
		}
		if err == nil && !live(work) {
			err = ErrQuery
		}
		if err == nil {
			var discovery Result
			discovery, err = encode(scope)
			if err == nil {
				result, err = encodeProjection(discovery.Bytes, functions, relations)
			}
			if err == nil && !live(work) {
				err = ErrQuery
			}
		}
		if err != nil {
			result = Result{}
		}
	}()
	for i := range columns {
		var records []map[string]any
		records, err = collectQuery(work, session, i, peer)
		if err != nil {
			return
		}
		captureScopeFamily(&scope, i, records)
	}
	functions, err = collectFunctionRecords(work, session)
	if err != nil {
		return
	}
	relations, err = collectRelationRecords(work, session)
	return
}

func encodeProjection(scope []byte, functions, relations []map[string]any) (Result, error) {
	if validateArtifact(scope) != nil || len(functions) != 2 || len(relations) != len(tables) {
		return Result{}, ErrObservation
	}
	var scopeValue any
	decoder := json.NewDecoder(bytes.NewReader(scope))
	decoder.UseNumber()
	if decoder.Decode(&scopeValue) != nil {
		return Result{}, ErrObservation
	}
	scopeValue, err := projectionNumbers(scopeValue)
	if err != nil {
		return Result{}, err
	}
	functionNames := make(map[string]bool, 2)
	for _, record := range functions {
		n, _ := record["name"].(string)
		if !functionRecordValid(record) || functionNames[n] {
			return Result{}, ErrObservation
		}
		functionNames[n] = true
	}
	relationNames := make(map[string]bool, len(tables))
	for _, record := range relations {
		n, _ := record["name"].(string)
		if !relationRecordValid(record) || relationNames[n] {
			return Result{}, ErrObservation
		}
		relationNames[n] = true
	}
	sort.Slice(functions, func(i, j int) bool { return functions[i]["name"].(string) < functions[j]["name"].(string) })
	sort.Slice(relations, func(i, j int) bool { return relations[i]["name"].(string) < relations[j]["name"].(string) })
	toArray := func(records []map[string]any) []any {
		out := make([]any, len(records))
		for i, r := range records {
			out[i] = r
		}
		return out
	}
	value := map[string]any{"profile": projectionProfile, "projection_contract": int64(1), "scope": scopeValue, "functions": toArray(functions), "relations": toArray(relations)}
	encoded, err := catalogbytes.Encode(value, projectionLimits)
	if err != nil {
		return Result{}, ErrObservation
	}
	digest, err := catalogbytes.Digest(encoded, projectionLimits)
	if err != nil {
		return Result{}, ErrObservation
	}
	return Result{Bytes: encoded, SHA256: digest}, nil
}

// Decode only bytes already admitted by the fixed bounded canonical grammar.
// Convert JSON numbers losslessly; no float, rounding or exponent conversion.
func projectionNumbers(value any) (any, error) {
	switch v := value.(type) {
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return nil, ErrObservation
		}
		return n, nil
	case map[string]any:
		for k, item := range v {
			converted, err := projectionNumbers(item)
			if err != nil {
				return nil, err
			}
			v[k] = converted
		}
		return v, nil
	case []any:
		for i, item := range v {
			converted, err := projectionNumbers(item)
			if err != nil {
				return nil, err
			}
			v[i] = converted
		}
		return v, nil
	case nil, bool, string:
		return v, nil
	default:
		return nil, ErrObservation
	}
}

// CompareProjection independently validates both selected-family artifacts before
// exact comparison. It conveys no startup/private-use/native catalog admission.
func CompareProjection(expected, observed []byte) error {
	for _, data := range [][]byte{expected, observed} {
		if validateProjection(data) != nil {
			return ErrObservation
		}
	}
	if !bytes.Equal(expected, observed) {
		return ErrObservation
	}
	return nil
}

func validateProjection(data []byte) error {
	if catalogbytes.Validate(data, projectionLimits) != nil {
		return ErrObservation
	}
	var decoded any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if d.Decode(&decoded) != nil {
		return ErrObservation
	}
	decoded, err := projectionNumbers(decoded)
	if err != nil {
		return err
	}
	obj, ok := decoded.(map[string]any)
	if !ok || len(obj) != 5 || obj["profile"] != projectionProfile || obj["projection_contract"] != int64(1) {
		return ErrObservation
	}
	scope, err := catalogbytes.Encode(obj["scope"], limits)
	if err != nil {
		return ErrObservation
	}
	records := func(key string) ([]map[string]any, error) {
		values, ok := obj[key].([]any)
		if !ok {
			return nil, ErrObservation
		}
		out := make([]map[string]any, len(values))
		for i, value := range values {
			record, ok := value.(map[string]any)
			if !ok {
				return nil, ErrObservation
			}
			out[i] = record
		}
		return out, nil
	}
	functions, err := records("functions")
	if err != nil {
		return err
	}
	relations, err := records("relations")
	if err != nil {
		return err
	}
	result, err := encodeProjection(scope, functions, relations)
	if err != nil || !bytes.Equal(result.Bytes, data) {
		return ErrObservation
	}
	return nil
}
