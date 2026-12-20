package main

import "github.com/casapps/casspeed/src/common/i18n"

func agentText(language, key string, values map[string]string) string {
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	return catalog.T(key, values)
}
