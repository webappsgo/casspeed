package config

// ReadExternalAuthSecretsWithFallback reads an external-provider secret with
// the active key first, then migrates a previous-key value on successful read.
func ReadExternalAuthSecretsWithFallback(path string, currentKey, previousKey []byte, kind, name, field string) (string, error) {
	value, err := ReadExternalAuthSecrets(path, currentKey, kind, name, field)
	if err == nil || len(previousKey) != 32 {
		return value, err
	}
	value, previousErr := ReadExternalAuthSecrets(path, previousKey, kind, name, field)
	if previousErr != nil {
		return "", err
	}
	if persistErr := UpdateExternalAuthSecrets(path, currentKey, kind, name, field, value); persistErr != nil {
		return "", persistErr
	}
	return value, nil
}
