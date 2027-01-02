package configbackup

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Validation decodes against the current schema and returns the document that
// may be exported. Old documents can contain a known credential alias outside
// the current schema; Endpoint has already cleared its value, so those empty
// aliases are removed silently, as are retired settings. Any other unrecognized member (a removed
// protocol, a field from a newer version) is dropped from the export: it may
// hold a secret this exporter cannot recognize, and the current version cannot
// use it anyway. pruned reports that such content was discarded.
func validateEndpoint(data string, target any) (jsontext.Value, bool, error) {
	value := jsontext.Value(data)
	pruned := false
	for attempt := 0; ; attempt++ {
		err := json.Unmarshal(value, target, json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(true))
		if err == nil {
			return value, pruned, nil
		}
		semantic, ok := errors.AsType[*json.SemanticError](err)
		if !ok || !errors.Is(semantic.Err, json.ErrUnknownName) {
			return nil, false, err
		}
		if attempt == 1024 {
			return nil, false, errors.New("too many unrecognized members in export")
		}
		tokens := slices.Collect(semantic.JSONPointer.Tokens())
		var updated jsontext.Value
		removed := false
		if len(tokens) >= 2 && sensitiveEndpointField(tokens[len(tokens)-2], tokens[len(tokens)-1]) {
			updated, removed = removeValidationMember(value, tokens, emptyMember)
		} else if len(tokens) > 0 && normalizeField(tokens[len(tokens)-1]) == "pqmode" {
			updated, removed = removeValidationMember(value, tokens, retiredPQMode)
		} else if len(tokens) >= 2 {
			if allowed := retiredTLSAutoMember(tokens[len(tokens)-2], tokens[len(tokens)-1]); allowed != nil {
				updated, removed = removeValidationMember(value, tokens, allowed)
			}
		}
		if !removed {
			if updated, removed = removeValidationMember(value, tokens, nil); !removed {
				return nil, false, err
			}
			pruned = true
		}
		value = updated
	}
}

func emptyMember(value jsontext.Value) bool {
	return string(value) == `""` || string(value) == "null" || string(value) == "[]"
}

// retiredPQMode reports whether value is one that the removed pq_mode setting
// could hold. Hybrid key exchange is now always preferred, so an endpoint that
// carries it still works and must not be disabled.
func retiredPQMode(value jsontext.Value) bool {
	var mode string
	if json.Unmarshal(value, &mode) != nil {
		return false
	}
	return slices.Contains([]string{"", "prefer", "require"}, strings.ToLower(strings.TrimSpace(mode)))
}

// retiredTLSAutoMember returns the check for the values that a removed tls_auto
// setting could hold, or nil if key is not one. The endpoint works without the
// setting, so it must not be disabled. Endpoint has already cleared the keys.
func retiredTLSAutoMember(parent, key string) func(jsontext.Value) bool {
	switch normalizeField(parent) + "." + normalizeField(key) {
	case "tlsauto.caalgorithm":
		return decodes[string]
	case "ech.pq":
		return decodes[bool]
	case "tlsauto.cas":
		return decodes[[]struct {
			ID           string `json:"id"`
			Algorithm    string `json:"algorithm"`
			CACertBase64 []byte `json:"caCertBase64"`
			CAKeyBase64  []byte `json:"caKeyBase64"`
		}]
	default:
		return nil
	}
}

func decodes[T any](value jsontext.Value) bool {
	var out T
	return json.Unmarshal(value, &out, json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(true)) == nil
}

// removeValidationMember removes the member at path. A non-nil allowed limits
// the values that may be removed.
func removeValidationMember(value jsontext.Value, path []string, allowed func(jsontext.Value) bool) (jsontext.Value, bool) {
	if len(path) == 0 {
		return nil, false
	}
	switch value.Kind() {
	case '{':
		var object map[string]jsontext.Value
		if json.Unmarshal(value, &object) != nil {
			return nil, false
		}
		child, exists := object[path[0]]
		if !exists {
			return nil, false
		}
		if len(path) == 1 {
			if allowed != nil && !allowed(child) {
				return nil, false
			}
			delete(object, path[0])
		} else {
			updated, removed := removeValidationMember(child, path[1:], allowed)
			if !removed {
				return nil, false
			}
			object[path[0]] = updated
		}
		encoded, err := json.Marshal(object, json.Deterministic(true))
		return encoded, err == nil
	case '[':
		var items []jsontext.Value
		index, err := strconv.Atoi(path[0])
		if err != nil || json.Unmarshal(value, &items) != nil || index < 0 || index >= len(items) {
			return nil, false
		}
		updated, removed := removeValidationMember(items[index], path[1:], allowed)
		if !removed {
			return nil, false
		}
		items[index] = updated
		encoded, err := json.Marshal(items)
		return encoded, err == nil
	default:
		return nil, false
	}
}
