//go:build windows

package admin

func preserveSetupTokenOwner(_, _ string) error {
	return nil
}
