//go:build linux

package tun

import (
	"errors"
	"fmt"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type linuxDevice struct {
	name string
	file *os.File
}

func (d *linuxDevice) Name() string                { return d.name }
func (d *linuxDevice) Read(p []byte) (int, error)  { return d.file.Read(p) }
func (d *linuxDevice) Write(p []byte) (int, error) { return d.file.Write(p) }
func (d *linuxDevice) Close() error                { return d.file.Close() }

// Open creates a non-persistent Linux TUN interface, configures IPv6 sysctls,
// MTU, and optional VRF master, and brings the link up.
func Open(opts Options) (Device, error) {
	if err := ValidateName(opts.Name); err != nil {
		return nil, fmt.Errorf("tun: %w", err)
	}
	if opts.VRF != "" {
		if err := ValidateName(opts.VRF); err != nil {
			return nil, fmt.Errorf("tun: vrf: %w", err)
		}
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}

	ifr, err := unix.NewIfreq(opts.Name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: ifreq %q: %w", opts.Name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF %q: %w", opts.Name, err)
	}

	// Wrap fd in *os.File only after TUNSETIFF attaches it to a TUN queue.
	// Registering the fd with Go's netpoller before TUNSETIFF causes epoll
	// to miss readiness events on the TUN device.
	dev := &linuxDevice{
		name: ifr.Name(),
		file: os.NewFile(uintptr(fd), "/dev/net/tun"),
	}
	if err := configure(dev.name, opts); err != nil {
		_ = dev.Close()
		return nil, err
	}
	return dev, nil
}

func configure(name string, opts Options) error {
	// Disable DAD, RA, and SLAAC before bringing the point-to-point TUN up so
	// the link-local address is immediately usable with zero ND/RS chatter.
	if _, err := os.Stat("/proc/sys/net/ipv6/conf"); err == nil {
		for _, key := range []string{"accept_dad", "accept_ra", "autoconf"} {
			path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/%s", name, key)
			if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
				return fmt.Errorf("tun: set %s: %w", path, err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("tun: stat ipv6 sysctl dir: %w", err)
	}

	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("tun: lookup %q: %w", name, err)
	}
	if opts.MTU > 0 {
		if err := netlink.LinkSetMTU(link, opts.MTU); err != nil {
			return fmt.Errorf("tun: set MTU %d on %q: %w", opts.MTU, name, err)
		}
	}
	if opts.VRF != "" {
		vrf, err := netlink.LinkByName(opts.VRF)
		if err != nil {
			return fmt.Errorf("tun: lookup VRF %q: %w", opts.VRF, err)
		}
		if err := netlink.LinkSetMaster(link, vrf); err != nil {
			return fmt.Errorf("tun: enslave %q to VRF %q: %w", name, opts.VRF, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("tun: set %q up: %w", name, err)
	}
	return nil
}
