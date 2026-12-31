package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/qo-proto/qotp/experiments/internal/bench"
)

// QUIC stacks that are not written in Go run as programs of their own (see
// ../peers): NAME-peer server ADDR, and NAME-peer client ADDR SECONDS, which
// prints how many bytes the server has received so far, one number per line. A
// server ends when its stdin does, so none outlives this program.

// peerPath is the program of a stack, next to this one
func peerPath(name string) string {
	self, err := os.Executable()
	if err != nil {
		die("%v", err)
	}
	return filepath.Join(filepath.Dir(self), name+"-peer")
}

// servePeer starts the server of a stack and returns when it is ready
func servePeer(ctx context.Context, name, addr string) {
	cmd := exec.CommandContext(ctx, peerPath(name), "server", addr)
	cmd.Stderr = os.Stderr
	_, inErr := cmd.StdinPipe()
	out, outErr := cmd.StdoutPipe()
	if err := errors.Join(inErr, outErr, cmd.Start()); err != nil {
		die("%s: %v", name, err)
	}
	if line, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "READY" {
		die("%s: the server did not start", name)
	}
}

func peerRunner(name string) runFn {
	return func(addr string, dir bench.Dir, _ uint64, until time.Time, prog *atomic.Uint64) (time.Duration, error) {
		if dir != bench.Upload || until.IsZero() {
			return 0, errors.New("only uploads with -duration")
		}
		start := time.Now()
		cmd := exec.Command(peerPath(name), "client", addr, fmt.Sprintf("%.3f", time.Until(until).Seconds()))
		cmd.Stderr = os.Stderr
		out, err := cmd.StdoutPipe()
		if err != nil {
			return 0, err
		}
		if err := cmd.Start(); err != nil {
			return 0, err
		}
		for lines := bufio.NewScanner(out); lines.Scan(); {
			if n, err := strconv.ParseUint(lines.Text(), 10, 64); err == nil {
				prog.Store(n)
			}
		}
		return time.Since(start), cmd.Wait()
	}
}
