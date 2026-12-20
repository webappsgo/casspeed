//go:build windows

package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func validatePrivatePath(path string, _ os.FileInfo) error {
	securityDescriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read Windows ACL: %w", err)
	}
	dacl, _, err := securityDescriptor.DACL()
	if err != nil {
		return fmt.Errorf("read Windows ACL entries: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("ACL grants unrestricted access")
	}
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return fmt.Errorf("resolve Everyone SID: %w", err)
	}
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return fmt.Errorf("resolve Users SID: %w", err)
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return fmt.Errorf("read Windows ACL entry: %w", err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("ACL contains an unsupported access entry; secure the file for the current user only")
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if aceSID.Equals(everyoneSID) || aceSID.Equals(usersSID) {
			return fmt.Errorf("ACL contains an Everyone or BUILTIN Users entry; secure the file for the current user only")
		}
		if !aceSID.Equals(userSID) {
			return fmt.Errorf("ACL contains another account; secure the file for the current user only")
		}
	}
	return nil
}

func securePrivatePath(path string, directory bool) error {
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	inheritance := ""
	if directory {
		inheritance = "OICI"
	}
	securityDescriptor, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;%s;FA;;;%s)", inheritance, userSID.String()))
	if err != nil {
		return fmt.Errorf("build current-user-only ACL: %w", err)
	}
	dacl, _, err := securityDescriptor.DACL()
	if err != nil {
		return fmt.Errorf("build current-user-only ACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply current-user-only ACL: %w", err)
	}
	return nil
}

func verifyPrivateOwner(path string) error {
	securityDescriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read Windows owner: %w", err)
	}
	owner, _, err := securityDescriptor.Owner()
	if err != nil {
		return fmt.Errorf("read Windows owner SID: %w", err)
	}
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	if owner == nil || !owner.Equals(userSID) {
		return fmt.Errorf("path is not owned by the current user")
	}
	return nil
}

func replacePrivateFile(source, target string) error {
	sourcePath, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	targetPath, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(sourcePath, targetPath, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func currentUserSID() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read current user SID: %w", err)
	}
	return user.User.Sid, nil
}
