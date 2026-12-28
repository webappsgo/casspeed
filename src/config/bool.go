package config

import (
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Truthy values (case-insensitive)
var truthyValues = map[string]bool{
	"1": true, "y": true, "t": true,
	"yes": true, "true": true, "on": true, "ok": true,
	"okay": true, "ja": true, "agree": true, "approve": true,
	"permit": true, "include": true, "active": true, "confirm": true,
	"enable": true, "enabled": true,
	"yep": true, "yup": true, "yeah": true,
	"aye": true, "si": true, "oui": true, "da": true, "hai": true,
	"affirmative": true, "accept": true, "allow": true, "grant": true,
	"sure": true, "totally": true,
	"always": true,
}

// Falsy values (case-insensitive)
var falsyValues = map[string]bool{
	"0": true, "n": true, "f": true,
	"no": true, "false": true, "off": true,
	"nee": true, "nix": true, "disagree": true, "decline": true,
	"forbid": true, "exclude": true, "inactive": true, "cancel": true, "none": true,
	"disable": true, "disabled": true,
	"nope": true, "nah": true, "nay": true,
	"nein": true, "non": true, "niet": true, "iie": true, "lie": true,
	"negative": true, "reject": true, "block": true, "revoke": true,
	"deny": true, "never": true, "noway": true,
}

// ParseBool parses a string into a boolean using truthy/falsy values.
// Returns the parsed value and nil on success.
// Returns false and an error for invalid values.
// Empty string returns the provided default value.
func ParseBool(s string, defaultVal bool) (bool, error) {
	s = strings.TrimSpace(strings.ToLower(s))

	if s == "" {
		return defaultVal, nil
	}

	if truthyValues[s] {
		return true, nil
	}

	if falsyValues[s] {
		return false, nil
	}

	return false, fmt.Errorf("invalid boolean value: %q", s)
}

var warnedInvalidBoolSettings sync.Map

// ParseBoolOrDefault ignores invalid configuration at its current precedence layer.
func ParseBoolOrDefault(setting, s string, defaultVal bool) bool {
	val, err := ParseBool(s, defaultVal)
	if err == nil {
		return val
	}
	name := strings.TrimSpace(setting)
	if name == "" {
		name = "unknown"
	}
	if _, loaded := warnedInvalidBoolSettings.LoadOrStore(name, struct{}{}); !loaded {
		slog.Warn("invalid boolean value; ignoring this configuration layer", "setting", name, "value", strings.TrimSpace(s), "default", defaultVal)
	}
	return defaultVal
}

// UnmarshalYAMLWithBooleanWords decodes YAML boolean words while leaving invalid layers out.
func UnmarshalYAMLWithBooleanWords(data []byte, target any) error {
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return err
	}
	targetValue := reflect.ValueOf(target)
	targetType := reflect.TypeOf(target)
	if targetType == nil || targetType.Kind() != reflect.Pointer || targetValue.IsNil() {
		return fmt.Errorf("YAML target must be a non-nil pointer")
	}
	normalizeBooleanYAMLValues(values, targetType.Elem(), nil)
	normalized, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(normalized, target)
}

func normalizeBooleanYAMLValues(values map[string]any, targetType reflect.Type, path []string) {
	targetType = indirectConfigType(targetType)
	if targetType == nil {
		return
	}
	for key, value := range values {
		childPath := append(append([]string(nil), path...), key)
		var fieldType reflect.Type
		if targetType.Kind() == reflect.Struct {
			for index := 0; index < targetType.NumField(); index++ {
				field := targetType.Field(index)
				tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
				if tag == "" {
					tag = field.Name
				}
				if tag == key && tag != "-" {
					fieldType = field.Type
					break
				}
			}
			if fieldType == nil {
				continue
			}
		} else if targetType.Kind() == reflect.Map {
			fieldType = targetType.Elem()
		} else {
			return
		}
		fieldType = indirectConfigType(fieldType)
		if fieldType == nil {
			continue
		}
		if normalizeBooleanYAMLValue(values, key, value, fieldType, childPath) {
			continue
		}
	}
}

func normalizeBooleanYAMLValue(values map[string]any, key string, value any, targetType reflect.Type, path []string) bool {
	targetType = indirectConfigType(targetType)
	if targetType == nil {
		return false
	}
	if targetType.Kind() == reflect.Bool {
		raw, ok := value.(string)
		if !ok {
			return true
		}
		if strings.TrimSpace(raw) == "" {
			delete(values, key)
			return true
		}
		parsed, err := ParseBool(raw, false)
		if err != nil {
			ParseBoolOrDefault(sourcePathString(path), raw, false)
			delete(values, key)
			return true
		}
		values[key] = parsed
		return true
	}
	if nested, ok := value.(map[string]any); ok && (targetType.Kind() == reflect.Struct || targetType.Kind() == reflect.Map) {
		normalizeBooleanYAMLValues(nested, targetType, path)
		return true
	}
	if list, ok := value.([]any); ok && targetType.Kind() == reflect.Slice {
		elementType := indirectConfigType(targetType.Elem())
		cleaned := make([]any, 0, len(list))
		for index, item := range list {
			itemPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
			if elementType != nil && elementType.Kind() == reflect.Bool {
				if raw, ok := item.(string); ok {
					if strings.TrimSpace(raw) == "" {
						continue
					}
					parsed, err := ParseBool(raw, false)
					if err != nil {
						ParseBoolOrDefault(sourcePathString(itemPath), raw, false)
						continue
					}
					item = parsed
				}
			} else if nested, ok := item.(map[string]any); ok && elementType != nil && (elementType.Kind() == reflect.Struct || elementType.Kind() == reflect.Map) {
				normalizeBooleanYAMLValues(nested, elementType, itemPath)
			}
			cleaned = append(cleaned, item)
		}
		values[key] = cleaned
		return true
	}
	return false
}

// IsTruthy returns true if the string is a truthy value.
// Returns false for empty, invalid, or falsy values (no error).
func IsTruthy(s string) bool {
	return truthyValues[strings.TrimSpace(strings.ToLower(s))]
}

// IsFalsy returns true if the string is a falsy value.
// Returns false for empty, invalid, or truthy values (no error).
func IsFalsy(s string) bool {
	return falsyValues[strings.TrimSpace(strings.ToLower(s))]
}
