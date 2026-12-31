//go:build linux

package tun

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

const (
	maxIPPacketSize = 65535
	virtioNetHdrLen = 10
)

type linuxDevice struct {
	name    string
	mtu     int
	vnetHdr bool
	dev     wgtun.Device

	// Single-packet fallback buffers for callers using io.Reader / io.Writer.
	readMu    sync.Mutex
	readBufs  [][]byte
	readSizes []int
	readIdx   int
	readCnt   int

	writeMu  sync.Mutex
	writeBuf [][]byte
}

func (d *linuxDevice) Name() string   { return d.name }
func (d *linuxDevice) Close() error   { return d.dev.Close() }
func (d *linuxDevice) BatchSize() int { return d.dev.BatchSize() }

func (d *linuxDevice) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.dev.Read(bufs, sizes, offset)
}

func (d *linuxDevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	return d.dev.Write(bufs, offset)
}

func (d *linuxDevice) Read(p []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()

	if d.readBufs == nil {
		bs := max(d.dev.BatchSize(), 1)
		bufSize := min(max(d.mtu+64, 2048), maxIPPacketSize)
		d.readBufs = make([][]byte, bs)
		d.readSizes = make([]int, bs)
		for i := range d.readBufs {
			d.readBufs[i] = make([]byte, BatchOffset+bufSize)
		}
	}
	for d.readIdx >= d.readCnt {
		n, err := d.dev.Read(d.readBufs, d.readSizes, BatchOffset)
		if err != nil {
			return 0, err
		}
		d.readIdx = 0
		d.readCnt = n
	}
	pkt := d.readBufs[d.readIdx][BatchOffset : BatchOffset+d.readSizes[d.readIdx]]
	if len(p) < len(pkt) {
		return 0, io.ErrShortBuffer
	}
	n := copy(p, pkt)
	d.readIdx++
	return n, nil
}

func (d *linuxDevice) Write(p []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	needed := BatchOffset + len(p)
	if len(d.writeBuf) == 0 || cap(d.writeBuf[0]) < needed {
		d.writeBuf = [][]byte{make([]byte, needed)}
	}
	buf := d.writeBuf[0][:needed]
	copy(buf[BatchOffset:], p)
	d.writeBuf[0] = buf
	n, err := d.dev.Write(d.writeBuf, BatchOffset)
	hdrLen := 0
	if d.vnetHdr {
		hdrLen = virtioNetHdrLen
	}
	written := max(n-hdrLen, 0)
	if err != nil {
		return min(written, len(p)), err
	}
	if written < len(p) {
		return written, io.ErrShortWrite
	}
	return len(p), nil
}

// openTUNFD opens /dev/net/tun and attaches it to name. When vnetHdr is true,
// it enables IFF_VNET_HDR and probes required TCP GSO offloads before returning
// so callers can cleanly fall back to a plain TUN without handing a failing fd
// to wireguard/tun.
func openTUNFD(name string, vnetHdr bool) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("tun: ifreq %q: %w", name, err)
	}

	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if vnetHdr {
		flags |= unix.IFF_VNET_HDR
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("tun: TUNSETIFF %q: %w", name, err)
	}

	if vnetHdr {
		// wireguard/tun requires TCP offload support when IFF_VNET_HDR is set;
		// probe it here so we can cleanly close and fall back to plain TUN.
		tcpOffloads := unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
		if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tcpOffloads); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("tun: TUNSETOFFLOAD %q: %w", name, err)
		}
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("tun: set nonblock %q: %w", name, err)
	}
	return fd, nil
}

// Open creates a non-persistent Linux TUN interface backed by wireguard/tun
// (enabling IFF_VNET_HDR TCP/UDP GSO and GRO offloads when supported by the
// kernel, falling back to plain TUN otherwise), configures IPv6 sysctls, MTU,
// and optional VRF master, and brings the link up.
func Open(opts Options) (Device, error) {
	if err := ValidateName(opts.Name); err != nil {
		return nil, fmt.Errorf("tun: %w", err)
	}
	if opts.VRF != "" {
		if err := ValidateName(opts.VRF); err != nil {
			return nil, fmt.Errorf("tun: vrf: %w", err)
		}
	}

	vnetHdr := true
	fd, err := openTUNFD(opts.Name, true)
	if err != nil {
		vnetHdr = false
		fd, err = openTUNFD(opts.Name, false)
		if err != nil {
			return nil, err
		}
	}

	// openTUNFD has already set O_NONBLOCK, so CreateUnmonitoredTUNFromFD takes
	// ownership of fd via os.NewFile (which closes it via finalizer on error).
	wgDev, name, err := wgtun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, fmt.Errorf("tun: init %q: %w", opts.Name, err)
	}

	dev := &linuxDevice{
		name:    name,
		mtu:     opts.MTU,
		vnetHdr: vnetHdr,
		dev:     wgDev,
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
