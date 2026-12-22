package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// isTerminal asks for the console mode because NUL is also a character device.
func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}
