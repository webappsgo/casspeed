//go:build !windows

package main

func localServiceStatus() (string, error) { return "not applicable", nil }
