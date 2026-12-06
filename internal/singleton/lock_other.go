//go:build !windows && !linux && !darwin

package singleton

import (
	"errors"
	"os"
)

// No file locks here: the program runs without the guarantee (see Acquire).
func lockFile(*os.File) error { return errors.New("not supported on this system") }

func unlockFile(*os.File) {}
