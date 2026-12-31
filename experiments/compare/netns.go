package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// runLink measures one job in network namespaces of its own:
//
//	server (vsrv) -- msrv, linkemu, mcli -- (vcli) client
//
// It has to be called in a new user and network namespace (see worker), which
// becomes the one in the middle, so no root is needed. bin holds the programs.
func runLink(bin, out string, l link, flows []string, seconds int) error {
	runtime.LockOSThread() // the namespace belongs to the thread, and so do the children's death signals
	srv, err := newNetns()
	if err != nil {
		return fmt.Errorf("network namespace: %w", err)
	}
	cli, err := newNetns()
	if err != nil {
		return fmt.Errorf("network namespace: %w", err)
	}
	for _, side := range []struct {
		ns   *os.File
		name string
		addr string
	}{{srv, "srv", "10.9.0.1/24"}, {cli, "cli", "10.9.0.2/24"}} {
		here, there := "m"+side.name, "v"+side.name
		if err := ip("link", "add", here, "type", "veth", "peer", "name", there, "netns", nsPath(side.ns)); err != nil {
			return err
		}
		if err := bringUp(here); err != nil {
			return err
		}
		err := inNetns(side.ns, func() error {
			if err := ip("addr", "add", side.addr, "dev", there); err != nil {
				return err
			}
			return bringUp(there)
		})
		if err != nil {
			return err
		}
	}

	only := strings.Join(flows, ",")
	emu := command(filepath.Join(bin, "linkemu"), append([]string{"-a", "msrv", "-b", "mcli"}, strings.Fields(l.flags)...)...)
	if err := startUntilReady(emu, filepath.Join(out, "emu.log")); err != nil {
		return err
	}
	defer emu.Process.Kill()
	server := command(filepath.Join(bin, "qotp-bench"), "-listen", "-addr", "10.9.0.1", "-only", only)
	if err := inNetns(srv, func() error { return startUntilReady(server, filepath.Join(out, "server.log")) }); err != nil {
		return err
	}
	defer server.Process.Kill()

	args := []string{"-addr", "10.9.0.1", "-only", only, "-dirs", "upload", "-runs", "1",
		"-duration", fmt.Sprintf("%ds", seconds), "-json", filepath.Join(out, "result.json.part")}
	if len(flows) > 1 {
		args = append(args, "-no-solo")
	}
	client := command(filepath.Join(bin, "qotp-bench"), args...)
	log, err := os.Create(filepath.Join(out, "client.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	client.Stdout, client.Stderr = log, log
	if err := inNetns(cli, client.Run); err != nil {
		return fmt.Errorf("client: %w (see client.log)", err)
	}
	emu.Process.Signal(syscall.SIGTERM) // it writes what it counted
	if err := emu.Wait(); err != nil {
		return fmt.Errorf("linkemu: %w", err)
	}
	// Only a run that is complete has a result.json
	return os.Rename(filepath.Join(out, "result.json.part"), filepath.Join(out, "result.json"))
}

func command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

// startUntilReady starts a program, copies its output to a file and returns
// when it has printed READY.
func startUntilReady(cmd *exec.Cmd, logPath string) error {
	log, err := os.Create(logPath)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return err
	}
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) {
		if ready(logPath) {
			return nil
		}
	}
	cmd.Process.Kill()
	return fmt.Errorf("%s did not start (see %s)", filepath.Base(cmd.Path), filepath.Base(logPath))
}

func ready(logPath string) bool {
	f, err := os.Open(logPath)
	if err != nil {
		return false
	}
	defer f.Close()
	for lines := bufio.NewScanner(f); lines.Scan(); {
		if strings.HasPrefix(lines.Text(), "READY") {
			return true
		}
	}
	return false
}

func ip(args ...string) error {
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

func bringUp(dev string) error {
	if err := ip("link", "set", dev, "up"); err != nil {
		return err
	}
	ip("link", "set", "lo", "up")
	ip("link", "set", "dev", dev, "addrgenmode", "none") // no IPv6 traffic; not every kernel can
	return offloadsOff(dev)
}

// newNetns makes a network namespace and returns to the current one. It lives
// as long as its file is open.
func newNetns() (*os.File, error) {
	here, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
	}
	defer here.Close()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return nil, err
	}
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
	}
	return ns, unix.Setns(int(here.Fd()), unix.CLONE_NEWNET)
}

// nsPath is a path under which ip finds the namespace
func nsPath(ns *os.File) string { return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), ns.Fd()) }

// inNetns calls f in a network namespace; programs that f starts stay in it.
// The caller has locked its thread.
func inNetns(ns *os.File, f func() error) error {
	here, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer here.Close()
	if err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
		return err
	}
	ferr := f()
	if err := unix.Setns(int(here.Fd()), unix.CLONE_NEWNET); err != nil {
		return err
	}
	return ferr
}

// offloadsOff is ethtool -K DEV tso off gso off gro off tx off rx off: the
// emulator has to see the packets as they would be on a wire.
func offloadsOff(dev string) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	for _, cmd := range []uint32{unix.ETHTOOL_STSO, unix.ETHTOOL_SGSO, unix.ETHTOOL_SGRO, unix.ETHTOOL_STXCSUM, unix.ETHTOOL_SRXCSUM} {
		value := struct{ cmd, data uint32 }{cmd, 0}
		request := struct {
			name [unix.IFNAMSIZ]byte
			data unsafe.Pointer
			_    [16]byte
		}{data: unsafe.Pointer(&value)}
		copy(request.name[:], dev)
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(s), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&request))); e != 0 {
			return fmt.Errorf("offload %#x of %s: %w", cmd, dev, e)
		}
	}
	return nil
}
