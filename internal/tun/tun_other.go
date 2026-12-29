//go:build !linux

package tun

import (
	"errors"
	"runtime"
)

// Open is only supported on Linux.
func Open(Options) (Device, error) {
	return nil, errors.New("tun: TUN devices are not supported on " + runtime.GOOS)
}
