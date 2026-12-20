//go:build windows

package main

import "github.com/casapps/casspeed/src/svcmgr"

func localServiceStatus() (string, error) {
	return svcmgr.New("casspeed-agent", "", "casspeed-agent").Status()
}
