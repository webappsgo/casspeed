package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// ConfigSource identifies the file and YAML line that currently supplies a key.
type ConfigSource struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

type configSourceOverlay struct {
	file   string
	values map[string]any
	data   []byte
}

type configDuplicateKey struct {
	path string
	line int
}

func normalizeDuplicateYAMLKeys(data []byte) ([]byte, []configDuplicateKey, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, nil, err
	}
	duplicates := make(map[string]int)
	if len(document.Content) > 0 {
		normalizeDuplicateYAMLNode(document.Content[0], nil, duplicates)
	}
	normalized, err := yaml.Marshal(&document)
	if err != nil {
		return nil, nil, err
	}
	result := make([]configDuplicateKey, 0, len(duplicates))
	for path, line := range duplicates {
		result = append(result, configDuplicateKey{path: path, line: line})
	}
	return normalized, result, nil
}

func normalizeDuplicateYAMLNode(node *yaml.Node, path []string, duplicates map[string]int) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := make(map[string]int)
		pairs := make([]*yaml.Node, 0, len(node.Content))
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode {
				pairs = append(pairs, key, value)
				normalizeDuplicateYAMLNode(value, path, duplicates)
				continue
			}
			childPath := append(append([]string(nil), path...), key.Value)
			currentPath := sourcePathString(childPath)
			if existing, duplicate := seen[key.Value]; duplicate {
				duplicates[currentPath] = key.Line
				nullValue := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "", Line: key.Line}
				pairs[existing] = nullValue
				continue
			}
			seen[key.Value] = len(pairs) + 1
			pairs = append(pairs, key, value)
		}
		node.Content = pairs
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || value.Tag == "!!null" {
				continue
			}
			childPath := append(append([]string(nil), path...), key.Value)
			normalizeDuplicateYAMLNode(value, childPath, duplicates)
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			childPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
			normalizeDuplicateYAMLNode(child, childPath, duplicates)
		}
	}
}

func collectUnknownConfigKeys(value any, path []string, nodeType reflect.Type, visit func(string)) {
	nodeType = indirectConfigType(nodeType)
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := append(append([]string(nil), path...), key)
			var childType reflect.Type
			switch {
			case nodeType != nil && nodeType.Kind() == reflect.Map:
				childType = nodeType.Elem()
			case nodeType != nil && nodeType.Kind() == reflect.Struct:
				childType = configYAMLChildType(nodeType, key)
				if childType == nil {
					childPathName := sourcePathString(childPath)
					if legacyUnknownConfigPath(childPathName) || knownSecretConfigPath(childPathName) {
						continue
					}
					if knownSecretConfigParent(childPathName) {
						childType = reflect.TypeOf(map[string]any{})
					} else {
						visit(childPathName)
						continue
					}
				}
			}
			collectUnknownConfigKeys(child, childPath, childType, visit)
		}
	case []any:
		var elementType reflect.Type
		if nodeType != nil && nodeType.Kind() == reflect.Slice {
			elementType = nodeType.Elem()
		}
		for index, child := range typed {
			childPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
			collectUnknownConfigKeys(child, childPath, elementType, visit)
		}
	}
}

func knownSecretConfigPath(path string) bool {
	switch path {
	case "server.token", "server.security.encryption_key", "server.security.encryption_key_version",
		"server.metrics.auth.tokens.prometheus", "server.metrics.auth.tokens.grafana", "server.metrics.auth.tokens.loki":
		return true
	default:
		return configSecretPath(path) && !strings.HasPrefix(path, "server.metrics.auth.tokens.")
	}
}

func knownSecretConfigParent(path string) bool {
	return path == "server.metrics.auth.tokens"
}

func legacyUnknownConfigPath(path string) bool {
	for _, prefix := range []string{
		"server.logging.", "server.web.cookie_consent.", "web.cookie_consent.", "server.seo.", "server.admin.",
	} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func normalizeConfigScalarTypes(values, schema map[string]any, path []string, nodeType reflect.Type, warn func(string)) {
	for key, value := range values {
		defaultValue, hasDefault := schema[key]
		if value == nil {
			continue
		}
		childPath := append(append([]string(nil), path...), key)
		keyPath := sourcePathString(childPath)
		fieldType := configYAMLChildType(nodeType, key)
		if fieldType != nil && indirectConfigType(fieldType).Kind() == reflect.Bool {
			if raw, ok := value.(string); ok {
				if parsed, err := ParseBool(raw, false); err == nil {
					values[key] = parsed
					value = parsed
				}
			}
		}
		switch typed := value.(type) {
		case map[string]any:
			defaultMap, _ := defaultValue.(map[string]any)
			if defaultMap == nil {
				defaultMap = map[string]any{}
			}
			if fieldType != nil && indirectConfigType(fieldType).Kind() == reflect.Map {
				for dynamicKey, dynamicValue := range typed {
					dynamicPath := append(append([]string(nil), childPath...), dynamicKey)
					dynamicType := indirectConfigType(fieldType).Elem()
					if dynamicType != nil && dynamicType.Kind() == reflect.Bool {
						if raw, ok := dynamicValue.(string); ok {
							parsed, err := ParseBool(raw, false)
							if err != nil {
								warn(sourcePathString(dynamicPath))
								delete(typed, dynamicKey)
							} else {
								typed[dynamicKey] = parsed
							}
							continue
						}
					}
					if dynamicDefault, known := defaultMap[dynamicKey]; known {
						switch dynamicTyped := dynamicValue.(type) {
						case map[string]any:
							if defaultNested, ok := dynamicDefault.(map[string]any); ok {
								normalizeConfigScalarTypes(dynamicTyped, defaultNested, dynamicPath, dynamicType, warn)
							}
						case []any:
							if defaultNested, ok := dynamicDefault.([]any); ok && len(defaultNested) > 0 {
								if normalized, ok := normalizeConfigListValue(dynamicTyped, defaultNested, dynamicType, dynamicPath, warn); ok {
									typed[dynamicKey] = normalized
								}
							}
						default:
							if !configScalarTypeMatches(dynamicValue, dynamicType, dynamicDefault, sourcePathString(dynamicPath)) {
								typed[dynamicKey] = dynamicDefault
								warn(sourcePathString(dynamicPath))
							}
						}
						continue
					}
					if normalized, ok := normalizeDynamicConfigValue(dynamicValue, dynamicType, dynamicPath, warn); ok {
						typed[dynamicKey] = normalized
					} else {
						delete(typed, dynamicKey)
					}
				}
			} else {
				normalizeConfigScalarTypes(typed, defaultMap, childPath, fieldType, warn)
			}
		case []any:
			defaultList, _ := defaultValue.([]any)
			listType := indirectConfigType(fieldType)
			var elementType reflect.Type
			if listType != nil && listType.Kind() == reflect.Slice {
				elementType = listType.Elem()
			}
			cleaned := make([]any, 0, len(typed))
			for index, item := range typed {
				itemPath := append(append([]string(nil), childPath...), fmt.Sprintf("[%d]", index))
				var defaultItem any
				if index < len(defaultList) {
					defaultItem = defaultList[index]
				} else if len(defaultList) > 0 {
					defaultItem = defaultList[0]
				}
				if normalized, ok := normalizeConfigListItem(item, defaultItem, elementType, itemPath, warn); ok {
					cleaned = append(cleaned, normalized)
				}
			}
			values[key] = cleaned
		default:
			if !configScalarTypeMatches(value, fieldType, defaultValue, keyPath) {
				if hasDefault {
					values[key] = defaultValue
				} else if fieldType != nil {
					values[key] = reflect.Zero(indirectConfigType(fieldType)).Interface()
				}
				warn(keyPath)
			}
		}
	}
}

func sanitizeConfigOverlay(values, defaults map[string]any, nodeType reflect.Type, warn func(string)) {
	invalid := make([]string, 0)
	normalizeConfigScalarTypes(values, defaults, nil, nodeType, func(path string) {
		invalid = append(invalid, path)
		if warn != nil {
			warn(path)
		}
	})
	for _, path := range invalid {
		if strings.Contains(path, "[") {
			continue
		}
		removeConfigMapPath(values, strings.Split(path, "."))
	}
	removeUnsetConfigValues(values, nil)
}

func removeUnsetConfigValues(values map[string]any, path []string) {
	for key, value := range values {
		currentPath := append(append([]string(nil), path...), key)
		switch typed := value.(type) {
		case map[string]any:
			removeUnsetConfigValues(typed, currentPath)
			if len(typed) == 0 {
				delete(values, key)
			}
		case []any:
			if len(typed) == 0 && !emptyConfigValueIsMeaningful(strings.Join(currentPath, ".")) {
				delete(values, key)
			}
		case string:
			if typed == "" && !emptyConfigValueIsMeaningful(strings.Join(currentPath, ".")) {
				delete(values, key)
			}
		case nil:
			delete(values, key)
		}
	}
}

func emptyConfigValueIsMeaningful(path string) bool {
	switch path {
	case "web.cors", "web.security.keyservers":
		return true
	default:
		return false
	}
}

func removeConfigMapPath(values map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	if len(path) == 1 {
		delete(values, path[0])
		return
	}
	nested, ok := values[path[0]].(map[string]any)
	if !ok {
		return
	}
	removeConfigMapPath(nested, path[1:])
	if len(nested) == 0 {
		delete(values, path[0])
	}
}

func normalizeConfigListItem(value, defaultValue any, itemType reflect.Type, path []string, warn func(string)) (any, bool) {
	if value == nil {
		warn(sourcePathString(path))
		return nil, false
	}
	itemType = indirectConfigType(itemType)
	if itemType != nil && itemType.Kind() == reflect.Bool {
		if raw, ok := value.(string); ok {
			parsed, err := ParseBool(raw, false)
			if err != nil {
				warn(sourcePathString(path))
				return nil, false
			}
			return parsed, true
		}
	}
	switch typed := value.(type) {
	case map[string]any:
		defaultMap, _ := defaultValue.(map[string]any)
		if itemType != nil && itemType.Kind() != reflect.Struct && itemType.Kind() != reflect.Map {
			warn(sourcePathString(path))
			return nil, false
		}
		if defaultMap == nil {
			defaultMap = map[string]any{}
		}
		normalizeConfigScalarTypes(typed, defaultMap, path, itemType, warn)
		return typed, true
	default:
		if !configScalarTypeMatches(value, itemType, defaultValue, sourcePathString(path)) {
			warn(sourcePathString(path))
			return nil, false
		}
		return value, true
	}
}

func normalizeConfigListValue(values, defaults []any, listType reflect.Type, path []string, warn func(string)) ([]any, bool) {
	listType = indirectConfigType(listType)
	var elementType reflect.Type
	if listType != nil && listType.Kind() == reflect.Slice {
		elementType = listType.Elem()
	}
	cleaned := make([]any, 0, len(values))
	for index, value := range values {
		itemPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
		var defaultValue any
		if index < len(defaults) {
			defaultValue = defaults[index]
		} else if len(defaults) > 0 {
			defaultValue = defaults[0]
		}
		if normalized, ok := normalizeConfigListItem(value, defaultValue, elementType, itemPath, warn); ok {
			cleaned = append(cleaned, normalized)
		}
	}
	return cleaned, true
}

func normalizeDynamicConfigValue(value any, valueType reflect.Type, path []string, warn func(string)) (any, bool) {
	valueType = indirectConfigType(valueType)
	if value == nil {
		warn(sourcePathString(path))
		return nil, false
	}
	if valueType != nil && valueType.Kind() == reflect.Interface {
		return value, true
	}
	if mapping, ok := value.(map[string]any); ok {
		if valueType == nil || valueType.Kind() != reflect.Struct && valueType.Kind() != reflect.Map {
			warn(sourcePathString(path))
			return nil, false
		}
		normalizeConfigScalarTypes(mapping, map[string]any{}, path, valueType, warn)
		return mapping, true
	}
	if list, ok := value.([]any); ok {
		if valueType == nil || valueType.Kind() != reflect.Slice && valueType.Kind() != reflect.Array {
			warn(sourcePathString(path))
			return nil, false
		}
		if valueType.Kind() == reflect.Slice {
			cleaned, _ := normalizeConfigListValue(list, nil, valueType, path, warn)
			return cleaned, true
		}
		return value, true
	}
	if !configScalarTypeMatches(value, valueType, nil, sourcePathString(path)) {
		warn(sourcePathString(path))
		return nil, false
	}
	return value, true
}

func configScalarTypeMatches(value any, expectedType reflect.Type, defaultValue any, path string) bool {
	if path == "server.port" {
		switch value.(type) {
		case string, int, int64, uint64:
			return true
		default:
			return false
		}
	}
	if value == nil {
		return true
	}
	if expectedType == nil {
		if defaultValue == nil {
			return true
		}
		expectedType = reflect.TypeOf(defaultValue)
	}
	expectedType = indirectConfigType(expectedType)
	if expectedType == nil {
		return true
	}
	valueType := reflect.TypeOf(value)
	switch expectedType.Kind() {
	case reflect.String:
		return valueType.Kind() == reflect.String
	case reflect.Bool:
		return valueType.Kind() == reflect.Bool
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return valueType.Kind() >= reflect.Int && valueType.Kind() <= reflect.Int64 || valueType.Kind() >= reflect.Uint && valueType.Kind() <= reflect.Uint64
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return valueType.Kind() >= reflect.Int && valueType.Kind() <= reflect.Int64 || valueType.Kind() >= reflect.Uint && valueType.Kind() <= reflect.Uint64
	case reflect.Float32, reflect.Float64:
		return valueType.Kind() >= reflect.Int && valueType.Kind() <= reflect.Float64
	case reflect.Interface:
		return true
	default:
		return false
	}
}

func configYAMLChildType(parent reflect.Type, key string) reflect.Type {
	parent = indirectConfigType(parent)
	if parent == nil {
		return nil
	}
	if parent.Name() == "ServerConfig" {
		switch key {
		case "branding":
			return reflect.TypeOf(Branding{})
		case "seo":
			return reflect.TypeOf(SEO{})
		}
	}
	if parent.Name() == "WebConfig" && key == "ui" {
		return reflect.TypeOf(UIConfig{})
	}
	switch parent.Kind() {
	case reflect.Map:
		return parent.Elem()
	case reflect.Struct:
		for index := 0; index < parent.NumField(); index++ {
			field := parent.Field(index)
			if !field.IsExported() {
				continue
			}
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == "-" {
				continue
			}
			if tag == "" {
				tag = strings.ToLower(field.Name)
			}
			if tag == key {
				return field.Type
			}
		}
	}
	return nil
}

func indirectConfigType(value reflect.Type) reflect.Type {
	for value != nil && value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	return value
}

// ConfigSourceFor returns the source file and line for a dotted configuration key.
func (c *Config) ConfigSourceFor(dottedPath string) ConfigSource {
	if c == nil || c.Runtime.ConfigSources == nil {
		return ConfigSource{}
	}
	return c.Runtime.ConfigSources[strings.TrimSpace(dottedPath)]
}

// WarnInvalidConfigKey records a configuration fallback without exposing its value.
func (c *Config) WarnInvalidConfigKey(dottedPath string) {
	key := strings.TrimSpace(dottedPath)
	if key == "" {
		return
	}
	if c != nil {
		if c.Runtime.ConfigWarnings == nil {
			c.Runtime.ConfigWarnings = &sync.Map{}
		}
		if _, loaded := c.Runtime.ConfigWarnings.LoadOrStore(key, struct{}{}); loaded {
			return
		}
	}
	source := ConfigSource{}
	if c != nil {
		source = c.ConfigSourceFor(key)
	}
	switch {
	case source.File != "" && source.Line > 0:
		log.Printf("WARN: invalid config %s:%d %s; using default", source.File, source.Line, key)
	case source.File != "":
		log.Printf("WARN: invalid config %s %s; using default", source.File, key)
	default:
		log.Printf("WARN: invalid config %s; using default", key)
	}
}

func (c *Config) WarnUnknownConfigKey(dottedPath string) {
	key := strings.TrimSpace(dottedPath)
	if key == "" {
		return
	}
	if c != nil {
		if c.Runtime.ConfigWarnings == nil {
			c.Runtime.ConfigWarnings = &sync.Map{}
		}
		if _, loaded := c.Runtime.ConfigWarnings.LoadOrStore(key, struct{}{}); loaded {
			return
		}
	}
	source := ConfigSource{}
	if c != nil {
		source = c.ConfigSourceFor(key)
	}
	switch {
	case source.File != "" && source.Line > 0:
		log.Printf("WARN: unknown config key %s:%d %s; ignored", source.File, source.Line, key)
	case source.File != "":
		log.Printf("WARN: unknown config key %s %s; ignored", source.File, key)
	default:
		log.Printf("WARN: unknown config key %s; ignored", key)
	}
}

// ConfigOwnerFile returns the canonical file that owns a dotted configuration key.
func ConfigOwnerFile(configDir, dottedPath string, current ...*Config) string {
	path := strings.Trim(strings.TrimSpace(dottedPath), ".")
	if path == "" {
		return filepath.Join(configDir, "server.yml")
	}
	if configSecretPath(path) || configURLHasSecret(path, current) {
		return filepath.Join(configDir, "secrets.yml")
	}
	if len(current) > 0 && current[0] != nil {
		source, ok := current[0].Runtime.ConfigSources[path]
		if !ok {
			for candidate, candidateSource := range current[0].Runtime.ConfigSources {
				if strings.HasPrefix(candidate, path+"[") && source.File == "" {
					source, ok = candidateSource, true
				}
			}
		}
		if ok && source.File != "" && source.File != "built-in defaults" {
			if filepath.IsAbs(source.File) {
				return source.File
			}
			return filepath.Join(configDir, source.File)
		}
	}
	if configNodeLocalPath(path) {
		return filepath.Join(configDir, "server.yml")
	}
	return filepath.Join(configDir, "server.yml")
}

func configSecretPath(path string) bool {
	for _, prefix := range []string{
		"server.token", "server.security.encryption_key", "server.security.encryption_key_version",
		"server.notifications.email.smtp.password", "server.database.password", "server.database.token",
		"server.cache.password", "server.builds.egress_proxy_token", "server.pages.contact.captcha_secret_key",
		"server.ssl.letsencrypt.dns_credentials", "server.backup.encryption_password",
		"server.metrics.auth.tokens.", "server.logs.remote.loki.auth.",
	} {
		if strings.HasSuffix(prefix, ".") && strings.HasPrefix(path, prefix) || path == prefix || strings.HasPrefix(path, prefix+".") {
			return true
		}
	}
	if strings.HasPrefix(path, "server.contact.") && strings.Contains(path, ".webhooks.") {
		return true
	}
	for _, secretSuffix := range []string{".bind_password", ".client_secret", ".sp_private_key_pem", ".sp_private_key_pem_next"} {
		if strings.HasPrefix(path, "server.auth.") && strings.Contains(path, ".providers[") && strings.HasSuffix(path, secretSuffix) {
			return true
		}
	}
	return false
}

func configURLHasSecret(path string, current []*Config) bool {
	if path != "server.database.url" && path != "server.cache.url" || len(current) == 0 || current[0] == nil {
		return false
	}
	value := current[0].Server.Database.URL
	if path == "server.cache.url" {
		value = current[0].Server.Cache.URL
	}
	return cacheURLHasCredential(value)
}

func configNodeLocalPath(path string) bool {
	for _, key := range []string{"port", "address", "fqdn", "mode", "api_version", "baseurl", "pidfile", "daemonize", "debug", "database", "cache", "ssl", "trusted_proxies"} {
		prefix := "server." + key
		if path == prefix || strings.HasPrefix(path, prefix+".") {
			return true
		}
	}
	for _, key := range []string{"node_id", "display_name", "public_url"} {
		prefix := "server.cluster." + key
		if path == prefix || strings.HasPrefix(path, prefix+".") {
			return true
		}
	}
	return false
}

func buildConfigSourceMap(defaults map[string]any, overlays []configSourceOverlay) map[string]ConfigSource {
	sources := make(map[string]ConfigSource)
	collectConfigPaths(defaults, nil, func(path string) {
		sources[path] = ConfigSource{File: "built-in defaults"}
	})
	for _, overlay := range overlays {
		if overlay.values == nil {
			continue
		}
		lineNumbers := yamlSourceLines(overlay.data)
		collectConfigSourceValues(overlay.values, nil, lineNumbers, overlay.file, sources)
	}
	return sources
}

func loadRuntimeConfigSources(configPath string, defaults map[string]any) map[string]ConfigSource {
	overlays := make([]configSourceOverlay, 0)
	if data, err := os.ReadFile(configPath); err == nil {
		var values map[string]any
		if normalized, _, normalizeErr := normalizeDuplicateYAMLKeys(data); normalizeErr == nil && yaml.Unmarshal(normalized, &values) == nil {
			overlays = append(overlays, configSourceOverlay{file: configPath, values: values, data: data})
		}
	}
	if dropIns, err := readConfigDropIns(filepath.Join(filepath.Dir(configPath), "server.d")); err == nil {
		for _, dropIn := range dropIns {
			var values map[string]any
			if normalized, _, normalizeErr := normalizeDuplicateYAMLKeys(dropIn.data); normalizeErr == nil && yaml.Unmarshal(normalized, &values) == nil {
				overlays = append(overlays, configSourceOverlay{file: dropIn.path, values: values, data: dropIn.data})
			}
		}
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if data, err := os.ReadFile(secretsPath); err == nil {
		var values map[string]any
		if normalized, _, normalizeErr := normalizeDuplicateYAMLKeys(data); normalizeErr == nil && yaml.Unmarshal(normalized, &values) == nil {
			overlays = append(overlays, configSourceOverlay{file: secretsPath, values: values, data: data})
		}
	}
	return buildConfigSourceMap(defaults, overlays)
}

func collectConfigPaths(value any, path []string, visit func(string)) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := append(append([]string(nil), path...), key)
			visit(strings.Join(childPath, "."))
			collectConfigPaths(child, childPath, visit)
		}
	case []any:
		for index, child := range typed {
			childPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
			visit(sourcePathString(childPath))
			collectConfigPaths(child, childPath, visit)
		}
	}
}

func collectConfigSourceValues(value any, path []string, lines map[string]int, file string, sources map[string]ConfigSource) {
	currentPath := sourcePathString(path)
	if len(path) > 0 {
		sources[currentPath] = ConfigSource{File: file, Line: sourceLineForPath(lines, currentPath)}
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := append(append([]string(nil), path...), key)
			collectConfigSourceValues(child, childPath, lines, file, sources)
		}
	case []any:
		for index, child := range typed {
			childPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
			collectConfigSourceValues(child, childPath, lines, file, sources)
		}
	}
}

func sourcePathString(path []string) string {
	var result strings.Builder
	for _, component := range path {
		if strings.HasPrefix(component, "[") {
			result.WriteString(component)
			continue
		}
		if result.Len() > 0 {
			result.WriteByte('.')
		}
		result.WriteString(component)
	}
	return result.String()
}

func sourceLineForPath(lines map[string]int, path string) int {
	if line := lines[path]; line > 0 {
		return line
	}
	for candidate := path; candidate != ""; {
		separator := strings.LastIndex(candidate, ".")
		if separator < 0 {
			break
		}
		candidate = candidate[:separator]
		if line := lines[candidate]; line > 0 {
			return line
		}
	}
	return 0
}

func yamlSourceLines(data []byte) map[string]int {
	lines := make(map[string]int)
	if len(data) == 0 {
		return lines
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
		return lines
	}
	collectYAMLNodeLines(document.Content[0], nil, lines)
	return lines
}

func collectYAMLNodeLines(node *yaml.Node, path []string, lines map[string]int) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			childPath := append(append([]string(nil), path...), key.Value)
			lines[sourcePathString(childPath)] = value.Line
			collectYAMLNodeLines(value, childPath, lines)
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			childPath := append(append([]string(nil), path...), fmt.Sprintf("[%d]", index))
			lines[sourcePathString(childPath)] = child.Line
			collectYAMLNodeLines(child, childPath, lines)
		}
	}
}
