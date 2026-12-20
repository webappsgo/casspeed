//go:build windows

package backup

import "golang.org/x/sys/windows"

func filesystemSpace(path string) (uint64, uint64, error) {
	directory, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(directory, &available, &total, &free); err != nil {
		return 0, 0, err
	}
	return total, available, nil
}
