package main

import "os"

func main() {
	if handled, code := runWindowsService(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(runCLI(os.Args[1:]))
}
