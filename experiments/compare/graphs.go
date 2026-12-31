package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// results are all runs of a comparison, by test and link
type results struct {
	setup setup
	runs  map[string][]result // key: test on link
	most  int                 // runs of the test that has the most
}

func (rs results) of(flows []string, link string) []result {
	return rs.runs[job{flows: flows, link: link}.test()+" on "+link]
}

// stat is over the runs of one test: f picks the value
func (rs results) stat(flows []string, link string, f func(result) float64) stat {
	var v []float64
	for _, r := range rs.of(flows, link) {
		v = append(v, f(r))
	}
	return statOf(v)
}

func (rs results) share(flows []string, link, of string) stat {
	return rs.stat(flows, link, func(r result) float64 { return r.share(of) })
}

func loadAll(root string) results {
	rs := results{runs: map[string][]result{}}
	if b, err := os.ReadFile(filepath.Join(root, "setup.json")); err != nil || json.Unmarshal(b, &rs.setup) != nil {
		die("%s has no setup.json: nothing measured yet", root)
	}
	jobs := slices.DeleteFunc(plan(99), func(j job) bool {
		_, err := os.Stat(filepath.Join(j.dir(root), "result.json"))
		return err != nil
	})
	loaded := make([]result, len(jobs))
	errs := make([]error, len(jobs))
	var wg sync.WaitGroup
	free := make(chan bool, 8)
	for i, j := range jobs {
		if rs.setup.Seconds > 0 {
			j.seconds = rs.setup.Seconds
		}
		wg.Go(func() {
			free <- true
			loaded[i], errs[i] = load(root, j)
			<-free
		})
	}
	wg.Wait()
	for i, j := range jobs { // in the order of the plan, so that the same runs always give the same files
		if errs[i] != nil {
			fmt.Printf("left out: %s: %v\n", j, errs[i])
			continue
		}
		k := j.test() + " on " + j.link
		rs.runs[k] = append(rs.runs[k], loaded[i])
		rs.most = max(rs.most, len(rs.runs[k]))
	}
	return rs
}

const withoutStart = "; the first fifth of each run is left out"

func (rs results) footer(length, more string) string {
	s := rs.setup
	if s.Seconds > 0 {
		length = fmt.Sprintf("%d s", s.Seconds)
	}
	runs := "runs"
	if rs.most == 1 {
		runs = "run"
	}
	return fmt.Sprintf("%d %s of each test, %s long%s. QOTP commit %s, %s, Linux %s, %s. Emulated links on one machine (%s, %d cores), %d at a time. Links: see links.go in experiments/compare.",
		rs.most, runs, length, more, s.code(), versions, s.Kernel, s.Date, s.CPU, s.Cores, s.Parallel)
}

const howToRead = " Large dot: mean of the runs. Bar: 95% confidence interval of the mean. Small dots: the single runs. Number: the mean."

// colorOf highlights QOTP; all others are what it is compared with
func colorOf(stack string) string {
	if stack == "qotp" {
		return blue
	}
	return gray
}

var emphasis = []key{{color: blue, label: "QOTP"}, {color: gray, label: "the others"}}

func (l link) panel() panel {
	return panel{title: l.name + ": " + l.about, sub: l.detail}
}

func graphs(root string) {
	rs := loadAll(root)
	rs.report(root, rs.draw(root, true))
}

// draw writes all graphs to root/graphs, as .svg and if asked as .png
func (rs results) draw(root string, png bool) []chart {
	dir := filepath.Join(root, "graphs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		die("%v", err)
	}
	charts := []chart{
		rs.aloneChart("1-alone-rate", "One flow alone: how much of the link it uses", "Mbit/s", allLinks(),
			"Each stack uploads alone, so nothing but the link holds it back. A panel is one emulated link; it ends at the rate of the link (where two rates alternate, at the higher one). More is better.",
			func(l link) float64 { return l.mbps }, func(s string) func(result) float64 { return func(r result) float64 { return r.mbps[s] } }),
		rs.aloneChart("2-alone-queue", "One flow alone: how long it makes the others wait", "ms", queued(allLinks()),
			"Median time that a data packet of the flow waits in the buffer of the bottleneck. Everything else on the link waits as long. Less is better. Same runs as graph 1; the policers have no queue and are left out.",
			nil, func(string) func(result) float64 { return func(r result) float64 { return r.queueMs } }),
		rs.aloneChart("3-alone-loss", "One flow alone: how many packets it loses by sending too fast", "%", allLinks(),
			"Packets dropped because the buffer was full or the policer was out of tokens, in percent of all data packets of the flow. The random loss of a link is not counted: no stack can avoid it. Less is better. Same runs as graph 1.",
			nil, func(s string) func(result) float64 { return func(r result) float64 { return r.lost[s] } }),
		rs.pairsOverview(),
		rs.pairsChart(),
		rs.sharesChart("6-three-flows-quic-go", "Three flows at once: QOTP, TCP CUBIC and quic-go", mixes[0]),
		rs.overTime("7-three-flows-quic-go-over-time", "Three flows at once, over time: QOTP, TCP CUBIC and quic-go", mixes[0]),
		rs.sharesChart("8-three-flows-quinn", "Three flows at once: QOTP, TCP CUBIC and quinn", mixes[1]),
		rs.overTime("9-three-flows-quinn-over-time", "Three flows at once, over time: QOTP, TCP CUBIC and quinn", mixes[1]),
		rs.sharesChart("10-all-seven", "All seven stacks at once", stacks),
	}
	charts = slices.DeleteFunc(charts, func(c chart) bool { return len(c.panels) == 0 })
	for _, c := range charts {
		c.write(dir, png)
	}
	return charts
}

func queued(ls []link) (out []link) {
	for _, l := range ls {
		if l.hasQueue() {
			out = append(out, l)
		}
	}
	return out
}

// aloneChart has a panel per link and a row per stack. end is the end of a
// panel's axis; nil is what its values need.
func (rs results) aloneChart(file, title, unit string, ls []link, about string, end func(link) float64, value func(string) func(result) float64) chart {
	c := chart{file: file, title: title, about: about + howToRead, legend: emphasis, columns: 4, footer: rs.footer("40 s (satellite links 60 s)", withoutStart)}
	for _, l := range ls {
		p := l.panel()
		p.unit = unit
		for _, s := range stacks {
			st := rs.stat([]string{s}, l.name, value(s))
			p.rows = append(p.rows, row{labels[s], []mark{{colorOf(s), st}}})
			p.max = max(p.max, st.mean+st.ci, 0.01)
			for _, v := range st.runs {
				p.max = max(p.max, v)
			}
		}
		if end != nil {
			p.max = end(l)
		}
		c.add(p)
	}
	return c
}

func (rs results) sharesChart(file, title string, flows []string) chart {
	fair := 100 / float64(len(flows))
	c := chart{file: file, title: title, columns: 4, footer: rs.footer("60 s", withoutStart),
		about:  "All start together and upload over the same link. Share: what a flow delivered, in percent of what all of them delivered. The same share for all is fair." + howToRead,
		legend: append(append([]key{}, emphasis...), key{label: fmt.Sprintf("fair share: %.0f%%", fair), line: true})}
	for _, l := range shared {
		p := l.panel()
		p.unit, p.max, p.ref = "%", 100, fair
		for _, s := range flows {
			p.rows = append(p.rows, row{labels[s], []mark{{colorOf(s), rs.share(flows, l.name, s)}}})
		}
		c.add(p)
	}
	return c
}

// pair is the share of a stack next to another; empty if it was not measured
func (rs results) pair(of, other, link string) stat {
	return rs.share([]string{of, other}, link, of)
}

// against is the name under which a stack is an opponent of another
func against(of, other string) string {
	if of == other {
		return other + "-2"
	}
	return other
}

func (rs results) pairsChart() chart {
	c := chart{file: "5-pairs", title: "Two flows at once: what QOTP and TCP CUBIC get next to each stack", columns: 4, footer: rs.footer("60 s", withoutStart),
		about: "Two flows start together and upload over the same link. A row is the other flow, a dot the share of the link that QOTP (blue) or TCP CUBIC (orange) gets next to it. TCP CUBIC is the yardstick: what today's standard TCP gets in the same place. " +
			"Left of the middle the other flow gets more. The row of a stack itself is two flows of the same kind." + howToRead + " The number is QOTP's.",
		legend: []key{{color: blue, label: "share of QOTP"}, {color: orange, label: "share of TCP CUBIC"}, {label: "fair share: 50%", line: true}}}
	for _, l := range shared {
		p := l.panel()
		p.unit, p.max, p.ref = "%", 100, 50
		for _, s := range stacks {
			marks := []mark{{blue, rs.pair("qotp", against("qotp", s), l.name)}, {orange, stat{}}}
			if s != "qotp" {
				marks[1].stat = rs.pair("cubic", against("cubic", s), l.name)
			}
			p.rows = append(p.rows, row{labels[s], marks})
		}
		c.add(p)
	}
	return c
}

func (rs results) pairsOverview() chart {
	c := chart{file: "4-pairs-overview", title: "Two flows at once: overview", columns: 1, footer: rs.footer("60 s", withoutStart),
		about: "Share of the link, in percent, of the flow named above a table next to one flow of the stack in the column: mean ± half of the 95% confidence interval. Both start together. 50 is fair; blue: it gets more than the other flow, red: less. " +
			"The second table is the yardstick: what TCP CUBIC gets in the same place. Graph 5 has the single runs."}
	for _, of := range []string{"qotp", "cubic"} {
		p := panel{title: "Share of " + labels[of], sub: "next to one flow of:", cells: [][]stat{}}
		for _, s := range stacks {
			p.columns = append(p.columns, labels[s])
		}
		for _, l := range shared {
			var cells []stat
			for _, s := range stacks {
				if of == "cubic" && s == "qotp" { // the same runs as in the first table
					cells = append(cells, rs.share([]string{"qotp", "cubic"}, l.name, "cubic"))
					continue
				}
				cells = append(cells, rs.pair(of, against(of, s), l.name))
			}
			if slices.ContainsFunc(cells, func(c stat) bool { return len(c.runs) > 0 }) {
				p.cells = append(p.cells, cells)
				p.rows = append(p.rows, row{label: l.name + ": " + l.about + ", " + shorter(l.detail)})
			}
		}
		c.add(p)
	}
	return c
}

// shorter leaves out what is in brackets
func shorter(s string) string {
	s, _, _ = strings.Cut(s, " (")
	return strings.Replace(s, ", no queue", "", 1)
}

func (rs results) overTime(file, title string, flows []string) chart {
	colors := []string{blue, orange, aqua}
	c := chart{file: file, title: title, columns: 4, footer: rs.footer("60 s", ""),
		about: "The same runs as the graph before. All flows start at second 0. Line: mean rate of the runs in Mbit/s, over 2 seconds each. Band: 95% confidence interval of the mean. Lines that come together show that the flows find a fair share; a wide band shows that the runs differ."}
	for i, s := range flows {
		c.legend = append(c.legend, key{color: colors[i], label: labels[s]})
	}
	const step = 2
	length := 60
	if rs.setup.Seconds > 0 {
		length = rs.setup.Seconds
	}
	for _, l := range shared {
		p := l.panel()
		p.max = l.mbps
		for i, s := range flows {
			line := curve{color: colors[i], step: step}
			for t := 0; t+step <= length; t += step {
				line.points = append(line.points, rs.stat(flows, l.name, func(r result) float64 {
					return (r.rate[s][t] + r.rate[s][t+1]) / step
				}))
			}
			p.lines = append(p.lines, line)
		}
		c.add(p)
	}
	return c
}
