// Package tun manages per-peer Linux TUN interfaces.
package tun

import (
	"errors"
	"fmt"
	"io"
)

// MaxNameLen is the maximum Linux interface name length (IFNAMSIZ - 1).
const MaxNameLen = 15

// Options describes a TUN interface to create.
type Options struct {
	Name string
	MTU  int
	VRF  string
}

// Device is an opened TUN interface carrying raw IP packets.
type Device interface {
	io.ReadWriteCloser
	Name() string
}

// OpenFunc creates and configures a TUN device.
type OpenFunc func(Options) (Device, error)

// ValidateName checks that name is a valid Linux network interface name.
func ValidateName(name string) error {
	if name == "" {
		return errors.New("empty interface name")
	}
	if len(name) > MaxNameLen {
		return fmt.Errorf("interface name %q exceeds %d bytes", name, MaxNameLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	if name[0] == '-' {
		return fmt.Errorf("interface name %q may not start with '-'", name)
	}
	for _, r := range name {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '_' && r != '.' && r != '-' {
			return fmt.Errorf("invalid character %q in interface name %q", r, name)
		}
	}
	return nil
}
