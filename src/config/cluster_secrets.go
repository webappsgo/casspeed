package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// EncryptClusterSecret protects one serialized secrets.yml scalar for storage
// in the shared cluster database.
func EncryptClusterSecret(key []byte, value string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("cluster secrets encryption key must be 32 bytes")
	}
	return encryptSecretValue(key, value)
}

// DecryptClusterSecret decrypts one shared cluster secret value.
func DecryptClusterSecret(key []byte, value string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("cluster secrets encryption key must be 32 bytes")
	}
	return decryptSecretValue(key, value)
}

// ReadClusterSecretValues returns scalar secrets as serialized YAML values.
// The cluster encryption key is deliberately excluded.
func ReadClusterSecretValues(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse secrets file: %w", err)
	}
	values := make(map[string]string)
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return values, nil
	}
	if err := flattenClusterSecretNode(document.Content[0], nil, values); err != nil {
		return nil, err
	}
	delete(values, "server.security.encryption_key")
	return values, nil
}

func flattenClusterSecretNode(node *yaml.Node, path []string, values map[string]string) error {
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index].Value
			value := node.Content[index+1]
			if len(path) == 2 && path[0] == "server" && path[1] == "security" && key == "encryption_key" {
				continue
			}
			if key == "name" && len(path) >= 3 && path[len(path)-2] == "providers" && path[len(path)-1] == clusterProviderName(node) {
				continue
			}
			if key == "providers" && value.Kind == yaml.SequenceNode {
				for _, provider := range value.Content {
					name := clusterProviderName(provider)
					if name == "" || strings.Contains(name, ".") {
						return errors.New("cluster secrets provider entry has an invalid name")
					}
					if err := flattenClusterSecretNode(provider, append(append(append([]string(nil), path...), key), name), values); err != nil {
						return err
					}
				}
				continue
			}
			if err := flattenClusterSecretNode(value, append(append([]string(nil), path...), key), values); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		return fmt.Errorf("unsupported sequence in cluster secrets at %s", strings.Join(path, "."))
	case yaml.ScalarNode:
		if node.Tag == "!!null" || len(path) == 0 {
			return nil
		}
		var encoded bytes.Buffer
		copy := *node
		copy.HeadComment, copy.LineComment, copy.FootComment = "", "", ""
		if err := yaml.NewEncoder(&encoded).Encode(&copy); err != nil {
			return err
		}
		values[strings.Join(path, ".")] = strings.TrimSpace(encoded.String())
	}
	return nil
}

func clusterProviderName(node *yaml.Node) string {
	if node.Kind != yaml.MappingNode {
		return ""
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == "name" && node.Content[index+1].Kind == yaml.ScalarNode {
			return node.Content[index+1].Value
		}
	}
	return ""
}

// WriteClusterSecretValues atomically updates secrets.yml from serialized YAML
// scalar values while retaining comments on untouched keys and the encryption
// key that remains node-local.
func WriteClusterSecretValues(path string, values map[string]string) error {
	var document yaml.Node
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets file root must be a YAML mapping")
	}
	root := document.Content[0]
	current, err := ReadClusterSecretValues(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if os.IsNotExist(err) {
		current = map[string]string{}
	}
	if len(current) == len(values) {
		unchanged := true
		for key, value := range values {
			if current[key] != value {
				unchanged = false
				break
			}
		}
		if unchanged {
			return nil
		}
	}
	for key := range current {
		if _, exists := values[key]; !exists {
			if err := removeClusterSecretNodePath(root, strings.Split(key, ".")); err != nil {
				return fmt.Errorf("remove cluster secret %s: %w", key, err)
			}
		}
	}
	for key, encoded := range values {
		var scalar yaml.Node
		if err := yaml.Unmarshal([]byte(encoded), &scalar); err != nil || len(scalar.Content) == 0 || scalar.Content[0].Kind != yaml.ScalarNode {
			return fmt.Errorf("decode cluster secret %s: invalid YAML scalar", key)
		}
		if err := setClusterSecretNodePath(root, strings.Split(key, "."), scalar.Content[0]); err != nil {
			return fmt.Errorf("set cluster secret %s: %w", key, err)
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode cluster secrets file: %w", err)
	}
	return atomicConfigWrite(path, encoded)
}

func setClusterSecretNodePath(node *yaml.Node, path []string, value *yaml.Node) error {
	if len(path) == 0 {
		return errors.New("empty cluster secret path")
	}
	if node.Kind == yaml.SequenceNode {
		name := path[0]
		var selected *yaml.Node
		for _, item := range node.Content {
			if clusterProviderName(item) == name {
				selected = item
				break
			}
		}
		if selected == nil {
			selected = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: name}}}
			node.Content = append(node.Content, selected)
		}
		return setClusterSecretNodePath(selected, path[1:], value)
	}
	if node.Kind != yaml.MappingNode {
		return errors.New("cluster secret path crosses a scalar")
	}
	key := path[0]
	index := -1
	for offset := 0; offset+1 < len(node.Content); offset += 2 {
		if node.Content[offset].Value == key {
			index = offset + 1
			break
		}
	}
	if len(path) == 1 {
		copy := *value
		if index >= 0 {
			old := node.Content[index]
			copy.HeadComment, copy.LineComment, copy.FootComment = old.HeadComment, old.LineComment, old.FootComment
			node.Content[index] = &copy
		} else {
			node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &copy)
		}
		return nil
	}
	if index < 0 {
		child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if path[1] == "" || len(path) > 2 && path[1] == "providers" {
			return errors.New("invalid cluster secret path")
		}
		if key == "providers" {
			child = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		}
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
		index = len(node.Content) - 1
	}
	return setClusterSecretNodePath(node.Content[index], path[1:], value)
}

func removeClusterSecretNodePath(node *yaml.Node, path []string) error {
	if len(path) == 0 {
		return nil
	}
	if node.Kind == yaml.SequenceNode {
		for index, item := range node.Content {
			if clusterProviderName(item) == path[0] {
				if err := removeClusterSecretNodePath(item, path[1:]); err != nil {
					return err
				}
				if len(item.Content) <= 2 {
					node.Content = append(node.Content[:index], node.Content[index+1:]...)
				}
				return nil
			}
		}
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			return nil
		}
		return removeClusterSecretNodePath(node.Content[index+1], path[1:])
	}
	return nil
}
