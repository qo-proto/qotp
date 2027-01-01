package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// setupTime is what a run takes besides its traffic
const setupTime = 2 * time.Second

// work does the jobs, some at once, and returns those that failed
func work(root string, jobs []job, parallel int) []job {
	queue := make(chan job)
	var mu sync.Mutex
	var failed []job
	done, start := 0, time.Now()
	var wg sync.WaitGroup
	for range parallel {
		wg.Go(func() {
			runtime.LockOSThread() // the death signal of a child goes with the thread that started it
			for j := range queue {
				err := runJob(root, j)
				mu.Lock()
				done++
				if err != nil {
					failed = append(failed, j)
					fmt.Printf("FAILED: %s: %v\n", j, err)
				}
				if done%50 == 0 || done == len(jobs) {
					spent := time.Since(start)
					left := spent / time.Duration(done) * time.Duration(len(jobs)-done)
					fmt.Printf("%s  %d of %d runs, %d failed, about %v left\n", time.Now().Format("15:04"), done, len(jobs), len(failed), left.Round(time.Minute))
				}
				mu.Unlock()
			}
		})
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	wg.Wait()
	return failed
}

// runJob runs "compare link" in a new user and network namespace, where this
// user is root (see runLink). With the program unshare, not with clone flags:
// .devcontainer/seccomp.json does not allow those.
func runJob(root string, j job) error {
	out := j.dir(root)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(j.seconds+90)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", "-Urn", self, "link", filepath.Dir(self), out, j.link, strings.Join(j.flows, ","), fmt.Sprint(j.seconds))
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(msg)))
	}
	r, err := load(root, j)
	if err == nil && len(r.errors) > 0 {
		os.Remove(filepath.Join(out, "result.json")) // so that it is measured again
		err = fmt.Errorf("%s", strings.Join(r.errors, "; "))
	}
	return err
}

// setup is what the graphs say about how the results were made
type setup struct {
	Date, Commit, Kernel, CPU, Go string
	Cores, Parallel               int
	Changed                       bool // QOTP was not as in the commit
	Seconds                       int  `json:",omitempty"` // length of all runs, if not as planned
	// Taken says where the runs without QOTP are from, if not measured with the others (see take)
	Taken string `json:",omitempty"`
}

func (s setup) code() string {
	if s.Changed {
		return s.Commit + " with changes that are not committed"
	}
	return s.Commit
}

// writeSetup keeps what is there: a measurement that goes on later is still one
// of the commit it was started with
func writeSetup(root string, parallel, seconds int) {
	if _, err := os.Stat(filepath.Join(root, "setup.json")); err == nil {
		return
	}
	output := func(name string, args ...string) string {
		b, _ := exec.Command(name, args...).Output()
		return strings.TrimSpace(string(b))
	}
	s := setup{
		Date: time.Now().Format("2 January 2006"), Commit: output("git", "log", "-1", "--format=%h"),
		Changed: output("git", "status", "--porcelain", "--", ":/*.go", ":!/experiments", ":!/examples") != "",
		Kernel:  output("uname", "-r"), CPU: cpuModel(), Go: runtime.Version(),
		Cores: physicalCores(), Parallel: parallel, Seconds: seconds,
	}
	s.write(root)
}

// take copies the runs without QOTP from an earlier measurement: after a change
// to QOTP they would only be repeated. The machine and the kernel have to be
// the same.
func take(from, root string) {
	old, s := readSetup(from), readSetup(root)
	if old.Kernel != s.Kernel || old.CPU != s.CPU || old.Parallel != s.Parallel || old.Seconds != s.Seconds {
		die("%s was measured in another way than %s: see setup.json in both", from, root)
	}
	n := 0
	for _, j := range plan(99) {
		if slices.Contains(j.flows, "qotp") {
			continue
		}
		if _, err := os.Stat(filepath.Join(j.dir(from), "result.json")); err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(j.dir(root), "result.json")); err == nil {
			continue // has its own
		}
		if err := os.CopyFS(j.dir(root), os.DirFS(j.dir(from))); err != nil {
			die("%v", err)
		}
		n++
	}
	s.Taken = fmt.Sprintf("%s, %s", filepath.Base(from), old.Date)
	s.write(root)
	fmt.Printf("took %d runs from %s\n", n, from)
}

func readSetup(root string) (s setup) {
	if b, err := os.ReadFile(filepath.Join(root, "setup.json")); err != nil || json.Unmarshal(b, &s) != nil {
		die("%s has no setup.json: nothing measured yet", root)
	}
	return s
}

func (s setup) write(root string) {
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(filepath.Join(root, "setup.json"), append(b, '\n'), 0o644); err != nil {
		die("%v", err)
	}
}

// cpuinfo calls f with each "key: value" of /proc/cpuinfo
func cpuinfo(f func(key, value string)) {
	b, _ := os.ReadFile("/proc/cpuinfo")
	for line := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(line, ":"); ok {
			f(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
}

func cpuModel() (model string) {
	cpuinfo(func(k, v string) {
		if k == "model name" {
			model = v
		}
	})
	return model
}

// physicalCores does not count the second thread of a core: with a link per
// two threads instead of per two cores, the shares were twice as high on
// links with a tiny buffer
func physicalCores() int {
	cores, socket := map[string]bool{}, ""
	cpuinfo(func(k, v string) {
		switch k {
		case "physical id":
			socket = v
		case "core id":
			cores[socket+"/"+v] = true
		}
	})
	if len(cores) == 0 {
		return runtime.NumCPU()
	}
	return len(cores)
}
