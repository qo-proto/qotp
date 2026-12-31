package main

import (
	"math/rand"
	"path/filepath"
	"strconv"
	"strings"
)

// The stacks, by their names in qotp-bench, in the order the graphs show them
var stacks = []string{"qotp", "cubic", "reno", "bbr", "quic", "quinn", "quiche"}

var labels = map[string]string{
	"qotp": "QOTP", "cubic": "TCP CUBIC", "reno": "TCP Reno", "bbr": "TCP BBR",
	"quic": "quic-go (Reno)", "quinn": "quinn (CUBIC)", "quiche": "quiche (CUBIC)",
	"qotp-2": "itself", "cubic-2": "itself", "tcp": "TCP",
}

// versions are those in ../go.mod and ../peers/*/Cargo.toml
const versions = "quic-go 0.62.0, quinn 0.11.12, quiche 0.30.2"

// mixes of three flows: QOTP, TCP and one QUIC stack
var mixes = [][]string{{"qotp", "cubic", "quic"}, {"qotp", "cubic", "quinn"}}

// job is one run: some flows upload over a link at the same time
type job struct {
	flows   []string
	link    string
	run     int
	seconds int
}

func (j job) test() string { return strings.Join(j.flows, "+") }
func (j job) dir(root string) string {
	return filepath.Join(root, j.test(), j.link, strconv.Itoa(j.run))
}
func (j job) String() string { return j.test() + " on " + j.link + ", run " + strconv.Itoa(j.run) }

// opponents are the flows a stack is paired with
func opponents(of string) []string {
	var out []string
	for _, s := range stacks {
		if s == of {
			s += "-2"
		}
		if of != "cubic" || s != "qotp" { // that pair is measured once, as QOTP's
			out = append(out, s)
		}
	}
	return out
}

// plan is the whole comparison, one round of runs after the other, so that a
// run that is stopped early still has all tests. Within a round the order is
// random (but always the same): what runs at the same time differs from round
// to round, and no test always meets the same neighbours.
func plan(runs int) []job {
	rng := rand.New(rand.NewSource(1))
	var jobs []job
	for run := 1; run <= runs; run++ {
		var round []job
		for _, l := range allLinks() {
			seconds := 40
			if l.name == "sb" || l.name == "sc" {
				seconds = 60 // 100 round trips
			}
			for _, s := range stacks {
				round = append(round, job{[]string{s}, l.name, run, seconds})
			}
		}
		for _, l := range shared {
			var groups [][]string
			for _, s := range []string{"qotp", "cubic"} {
				for _, o := range opponents(s) {
					groups = append(groups, []string{s, o})
				}
			}
			groups = append(append(groups, mixes...), stacks)
			for _, g := range groups {
				round = append(round, job{g, l.name, run, 60})
			}
		}
		rng.Shuffle(len(round), func(i, k int) { round[i], round[k] = round[k], round[i] })
		jobs = append(jobs, round...)
	}
	return jobs
}
