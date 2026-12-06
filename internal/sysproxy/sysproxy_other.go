//go:build !(windows || linux || darwin)

package sysproxy

import "errors"

var errUnsupported = errors.New("changing the system proxy is not supported on this operating system")

func set(Settings) error       { return errUnsupported }
func unset() error             { return errUnsupported }
func ownedBy(string, int) bool { return false }
func snapshot(Settings) string { return "" }
func restore(string) error     { return errUnsupported }
