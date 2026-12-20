package server

import (
	"errors"

	"github.com/casapps/casspeed/src/config"
)

func saveSSLSettingsConfig(cfg *config.Config, configPath string) error {
	if cfg == nil {
		return errors.New("server configuration is unavailable")
	}
	credentials := cfg.Server.SSL.LetsEncrypt.DNSCredentials
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{}
	err := config.SavePreservingSecrets(cfg, configPath)
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = credentials
	return err
}
