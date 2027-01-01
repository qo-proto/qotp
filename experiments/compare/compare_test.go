package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatOf(t *testing.T) {
	s := statOf([]float64{1, 2, 3, 4, 5, 6})
	// standard deviation 1.871, t for 5 degrees of freedom 2.571
	if s.mean != 3.5 || math.Abs(s.ci-2.571*1.8708/math.Sqrt(6)) > 0.001 {
		t.Errorf("got %v", s)
	}
	if s := statOf([]float64{7}); s.String() != "7.0" {
		t.Errorf("one run has no interval, got %v", s)
	}
}

// Each test once per round, on every link, and the first rounds stay the same
// when more are added: this is what makes it possible to go on later
func TestPlan(t *testing.T) {
	one, two := plan(1), plan(2)
	seen := map[string]bool{}
	for i, j := range two {
		if seen[j.String()] {
			t.Errorf("twice: %s", j)
		}
		seen[j.String()] = true
		if i < len(one) && j.String() != one[i].String() {
			t.Fatalf("job %d: %s became %s", i, one[i], j)
		}
	}
	// alone on 23 links; on 14 links 7 pairs of QOTP, 6 of CUBIC, 2 mixes, all
	if want := 7*23 + 14*(7+6+2+1); len(one) != want || len(two) != 2*want {
		t.Errorf("%d and %d jobs, want %d a round", len(one), len(two), want)
	}
}

func TestLoad(t *testing.T) {
	root := t.TempDir()
	j := job{[]string{"qotp", "cubic"}, "a", 1, 4}
	if err := os.MkdirAll(j.dir(root), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(j.dir(root), name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("result.json", `{"measurements": [{"proto": "qotp", "mbps": 30}, {"proto": "cubic", "mbps": 60}],
		"samples": [{"proto": "qotp", "t_seconds": 0.9, "cum_bytes": 1000000}, {"proto": "qotp", "t_seconds": 2.5, "cum_bytes": 3000000}]}`)
	write("emu.log", `READY rate=100mbit
KERNELDROP if0 0 of 10
KERNELDROP if1 3 of 10
FLOW 9000 pkts=200 avgLen=1493
FLOW 9003 pkts=400 avgLen=1514
DROP 0.5 9000
DROP 0.6 9003
DROP 0.7 9003
msrv->mcli fwd=1 qdelay none
mcli->msrv fwd=1 qdelay mean=5.5ms p50=4.2ms p95=9.0ms max=11.0ms
`)
	r, err := load(root, j)
	if err != nil || len(r.errors) > 0 {
		t.Fatal(err, r.errors)
	}
	if r.share("cubic") != 100*60.0/90 || r.lost["qotp"] != 0.5 || r.lost["cubic"] != 0.5 || r.queueMs != 4.2 || r.kernelLoss != 3 {
		t.Errorf("got %+v", r)
	}
	if got := r.rate["qotp"]; got[0] != 8 || got[1] != 0 || got[2] != 16 {
		t.Errorf("rate per second %v", got)
	}

	write("result.json", `{"measurements": [{"proto": "qotp", "mbps": 1693607}, {"proto": "cubic", "error": "timeout"}]}`)
	if r, _ := load(root, j); len(r.errors) != 2 {
		t.Errorf("a rate above the link's and a failed flow are errors, got %v", r.errors)
	}
}

// Every graph is drawn, from made-up numbers, and is well-formed. With
// DRAW=DIR they are kept, to look at the layout.
func TestGraphs(t *testing.T) {
	dir := os.Getenv("DRAW")
	if dir == "" {
		dir = t.TempDir()
	}
	rs := madeUp()
	charts := rs.draw(dir, os.Getenv("DRAW") != "")
	rs.report(dir, charts)
	if len(charts) < 10 {
		t.Errorf("%d graphs", len(charts))
	}
	for _, c := range charts {
		b, err := os.ReadFile(filepath.Join(dir, "graphs", c.file+".svg"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "NaN") || strings.Contains(string(b), "%!") {
			t.Errorf("%s has values that are none", c.file)
		}
		for d := xml.NewDecoder(strings.NewReader(string(b))); ; {
			if _, err := d.Token(); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", c.file, err)
			}
		}
	}
}

// Each entry of Experiments.md says what changed in QOTP since the one before,
// and the newest is on top
func TestRecord(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.org"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(file, subject string) string {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, file), []byte(subject), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", file)
		git("commit", "-q", "-m", subject)
		return git("log", "-1", "--format=%h")
	}
	git("init", "-q")

	rs := madeUp()
	rs.setup.Commit = commit("measurement.go", "First rule")
	rs.record("baseline", root)
	commit("measurement.go", "Second rule\n- with details")
	commit("experiments/run.go", "Another test")
	rs.setup.Commit = commit("conn.go", "Third rule")
	rs.record("faster", root)

	b, err := os.ReadFile(filepath.Join(root, "Experiments.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	newer, older, _ := strings.Cut(text, "\n## baseline\n")
	if !strings.HasPrefix(text, "# Experiments\n") || !strings.Contains(newer, "\n## faster\n") {
		t.Errorf("wrong order:\n%s", text)
	}
	if !strings.Contains(older, "none, this is the first") {
		t.Error("the first entry has changes")
	}
	if !strings.Contains(newer, "since baseline: ") || !strings.Contains(newer, "Second rule") || !strings.Contains(newer, "Third rule") ||
		strings.Contains(newer, "First rule") || strings.Contains(newer, "with details") || strings.Contains(newer, "Another test") {
		t.Errorf("wrong changes:\n%s", newer)
	}
	for _, f := range []string{"report.md", "graphs/4-pairs-overview.svg"} {
		if _, err := os.Stat(filepath.Join(root, "experiments/records/faster", f)); err != nil {
			t.Error(err)
		}
	}
}

// After a change to QOTP, the runs without it are taken from before
func TestTake(t *testing.T) {
	from, root := filepath.Join(t.TempDir(), "baseline"), t.TempDir()
	put := func(dir, test, text string) {
		dir = filepath.Join(dir, test, "a", "1")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []string{"cubic", "cubic+quinn", "qotp", "qotp+cubic"} {
		put(from, test, "old")
	}
	put(root, "qotp", "new")
	put(root, "cubic", "new")
	setup{Date: "1 May", Commit: "aaa", Kernel: "7"}.write(from)
	setup{Date: "2 May", Commit: "bbb", Kernel: "7"}.write(root)

	take(from, root)
	for test, want := range map[string]string{"cubic": "new", "cubic+quinn": "old", "qotp": "new", "qotp+cubic": ""} {
		b, _ := os.ReadFile(filepath.Join(root, test, "a", "1", "result.json"))
		if string(b) != want {
			t.Errorf("%s: %q, want %q", test, b, want)
		}
	}
	s := readSetup(root)
	if s.Taken != "baseline, 1 May" || s.Commit != "bbb" {
		t.Errorf("setup: %+v", s)
	}
	rs := results{setup: s}
	if text := rs.footer("60 s", ""); !strings.Contains(text, "(tests without QOTP: taken from baseline, 1 May)") {
		t.Error(text)
	}
	if text := rs.entry("x", "x", "", nil); !strings.Contains(text, "| Not repeated | the tests without QOTP, taken from baseline, 1 May |") {
		t.Error(text)
	}
}

// madeUp are results of six rounds that nobody measured
func madeUp() results {
	rng := rand.New(rand.NewSource(1))
	rs := results{runs: map[string][]result{}, most: 6, setup: setup{Date: "MADE-UP NUMBERS", CPU: "a test", Cores: 8, Parallel: 4}}
	for _, j := range plan(6) {
		r := result{mbps: map[string]float64{}, rate: map[string][]float64{}, lost: map[string]float64{}, queueMs: 20 * rng.Float64()}
		for i, f := range j.flows {
			part := linkNamed(j.link).mbps / float64(len(j.flows))
			r.mbps[f] = part * (0.6 + 0.08*float64(i) + 0.3*rng.Float64())
			r.lost[f] = rng.Float64()
			for range j.seconds {
				r.rate[f] = append(r.rate[f], part*(0.7+0.6*rng.Float64()))
			}
		}
		rs.runs[j.test()+" on "+j.link] = append(rs.runs[j.test()+" on "+j.link], r)
	}
	return rs
}

// The graphs name the versions that are built
func TestVersions(t *testing.T) {
	for file, want := range map[string]string{
		"../go.mod":                  "github.com/quic-go/quic-go v",
		"../peers/quinn/Cargo.toml":  "quinn = \"=",
		"../peers/quiche/Cargo.toml": "quiche = \"=",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, version, _ := strings.Cut(string(b), want)
		version = strings.FieldsFunc(version, func(r rune) bool { return r == '"' || r == '\n' || r == ' ' })[0]
		if !strings.Contains(versions, version) {
			t.Errorf("%s has %s, the graphs say %s", file, version, versions)
		}
	}
}

func TestTicks(t *testing.T) {
	for _, c := range []struct {
		max  float64
		n    int
		want []float64
	}{
		{100, 4, []float64{0, 25, 50, 75, 100}},
		{50, 4, []float64{0, 25, 50}},
		{1, 4, []float64{0, 0.25, 0.5, 0.75, 1}},
		{60, 6, []float64{0, 10, 20, 30, 40, 50, 60}},
		{37, 4, []float64{0, 10, 20, 30}},
	} {
		got := ticks(c.max, c.n)
		if len(got) != len(c.want) || math.Abs(got[len(got)-1]-c.want[len(c.want)-1]) > 1e-9 {
			t.Errorf("ticks(%v, %d) = %v, want %v", c.max, c.n, got, c.want)
		}
	}
}

// One JSON of qotp-bench, as from two real machines: three protocols, three
// runs, alone and at once, both ways
func TestPlotOne(t *testing.T) {
	dir := os.Getenv("DRAW")
	if dir == "" {
		dir = t.TempDir()
		t.Setenv("PATH", "")
	}
	rng := rand.New(rand.NewSource(1))
	var ms, ss []string
	for run := 1; run <= 3; run++ {
		for _, mode := range []string{"solo", "parallel"} {
			for _, way := range []string{"upload", "download"} {
				for _, p := range []string{"qotp", "tcp", "quic"} {
					rate := 90.0
					if mode == "parallel" {
						rate = 30
					}
					ms = append(ms, fmt.Sprintf(`{"run": %d, "mode": %q, "dir": %q, "proto": %q, "mbps": %f}`, run, mode, way, p, rate*(0.9+0.2*rng.Float64())))
					bytes := 0.0
					for i := range 101 {
						ss = append(ss, fmt.Sprintf(`{"phase": "%s-%s", "run": %d, "proto": %q, "t_seconds": %.2f, "cum_bytes": %.0f}`, mode, way, run, p, float64(i)/10+0.01, bytes))
						bytes += rate * 1e6 / 8 / 10 * (0.5 + rng.Float64())
					}
				}
			}
		}
	}
	path := filepath.Join(t.TempDir(), "made-up.json")
	if err := os.WriteFile(path, []byte(`{"measurements": [`+strings.Join(ms, ",")+`], "samples": [`+strings.Join(ss, ",")+`]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	plotOne(path, filepath.Join(dir, "one"))
	for _, name := range []string{"throughput", "shares", "over-time"} {
		if b, err := os.ReadFile(filepath.Join(dir, "one", name+".svg")); err != nil || strings.Contains(string(b), "NaN") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
