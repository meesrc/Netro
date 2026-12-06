//go:build !windows && !darwin && !linux

package main

import "errors"

func attachConsole() {}

func openBrowser(string) error { return errors.New("not supported on this system") }
