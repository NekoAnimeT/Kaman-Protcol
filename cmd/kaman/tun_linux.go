package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

type tunDevice struct {
	f    *os.File
	name string
}

const (
	iffTun   = 0x0001
	iffNoPI  = 0x1000
	tunSetIf = 0x400454ca
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

func openTUN(name string) (*tunDevice, error) {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun (need root / CAP_NET_ADMIN): %w", err)
	}
	var req ifReq
	copy(req.Name[:], name)
	req.Flags = iffTun | iffNoPI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), uintptr(tunSetIf), uintptr(unsafe.Pointer(&req))); errno != 0 {
		f.Close()
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	actual := strings.TrimRight(string(req.Name[:]), "\x00")
	return &tunDevice{f: f, name: actual}, nil
}

func (t *tunDevice) Read(b []byte) (int, error)  { return t.f.Read(b) }
func (t *tunDevice) Write(b []byte) (int, error) { return t.f.Write(b) }
func (t *tunDevice) Close() error                { return t.f.Close() }

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// configureTUN assigns the address and brings the interface up.
func configureTUN(name, cidr string, mtu int) error {
	if err := runCmd("ip", "addr", "add", cidr, "dev", name); err != nil {
		// Address may already exist on restart; replace instead.
		if err2 := runCmd("ip", "addr", "replace", cidr, "dev", name); err2 != nil {
			return err
		}
	}
	if err := runCmd("ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu), "up"); err != nil {
		return err
	}
	return nil
}

// defaultGateway returns the current default route gateway and device.
func defaultGateway() (gw, dev string, err error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "", "", err
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			gw = fields[i+1]
		}
		if f == "dev" && i+1 < len(fields) {
			dev = fields[i+1]
		}
	}
	if gw == "" || dev == "" {
		return "", "", fmt.Errorf("no default route found")
	}
	return gw, dev, nil
}

// setupFullTunnel routes everything through the TUN while keeping the
// server itself reachable via the original gateway. Returns a cleanup func.
func setupFullTunnel(tunName, serverIP string) (func(), error) {
	gw, dev, err := defaultGateway()
	if err != nil {
		return nil, err
	}
	if err := runCmd("ip", "route", "add", serverIP+"/32", "via", gw, "dev", dev); err != nil {
		_ = runCmd("ip", "route", "replace", serverIP+"/32", "via", gw, "dev", dev)
	}
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := runCmd("ip", "route", "add", prefix, "dev", tunName); err != nil {
			_ = runCmd("ip", "route", "replace", prefix, "dev", tunName)
		}
	}
	cleanup := func() {
		_ = runCmd("ip", "route", "del", "0.0.0.0/1", "dev", tunName)
		_ = runCmd("ip", "route", "del", "128.0.0.0/1", "dev", tunName)
		_ = runCmd("ip", "route", "del", serverIP+"/32", "via", gw, "dev", dev)
	}
	return cleanup, nil
}
