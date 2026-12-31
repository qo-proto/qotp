package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// plotOne draws one JSON of qotp-bench, for example of a measurement between
// two real machines (see ../remote): rates, shares and rates over time.
func plotOne(path, dir string) {
	b, err := readBench(path)
	if err != nil {
		die("%v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		die("%v", err)
	}
	var protos, phases []string // in the order of the file
	runs := 0
	for _, m := range b.Measurements {
		if !slices.Contains(protos, m.Proto) {
			protos = append(protos, m.Proto)
		}
		if phase := m.Mode + "-" + m.Dir; !slices.Contains(phases, phase) {
			phases = append(phases, phase)
		}
		runs = max(runs, m.Run)
	}
	name := func(proto string) string {
		if l, ok := labels[proto]; ok {
			return l
		}
		return proto
	}
	titles := map[string]string{
		"solo-upload": "Alone, upload", "solo-download": "Alone, download",
		"parallel-upload": "All at once, upload", "parallel-download": "All at once, download",
	}
	of := func(phase, proto string) (mbps, share []float64) {
		for run := 1; run <= runs; run++ {
			own, all := 0.0, 0.0
			for _, m := range b.Measurements {
				if m.Run == run && m.Mode+"-"+m.Dir == phase && m.Error == "" {
					all += m.Mbps
					if m.Proto == proto {
						own += m.Mbps
					}
				}
			}
			if own > 0 {
				mbps, share = append(mbps, own), append(share, 100*own/all)
			}
		}
		return mbps, share
	}

	footer := fmt.Sprintf("%d run(s), from %s", runs, filepath.Base(path))
	rate := chart{file: "throughput", title: "Rate of each protocol", about: "Alone and competing, each way, after the warm-up." + howToRead, legend: emphasis, columns: 2, footer: footer}
	fair := chart{file: "shares", title: "Share of each protocol when all run at once", about: "Percent of what all of them delivered; the same share for all is fair." + howToRead, columns: 2, footer: footer,
		legend: append(append([]key{}, emphasis...), key{label: fmt.Sprintf("fair share: %.0f%%", 100/float64(len(protos))), line: true})}
	over := chart{file: "over-time", title: "Rate over time", about: "Line: mean of the runs in Mbit/s. Band: 95% confidence interval of the mean.", columns: 2, footer: footer}
	colors := []string{blue, orange, aqua}
	for i, p := range protos[:min(len(protos), len(colors))] {
		over.legend = append(over.legend, key{color: colors[i], label: name(p)})
	}
	top := 0.01
	for _, m := range b.Measurements {
		top = max(top, m.Mbps*1.05)
	}
	for _, phase := range phases {
		r, s := panel{title: titles[phase], max: top, unit: "Mbit/s"}, panel{title: titles[phase], max: 100, unit: "%", ref: 100 / float64(len(protos))}
		o := panel{title: titles[phase], max: top}
		for i, p := range protos {
			mbps, share := of(phase, p)
			r.rows = append(r.rows, row{name(p), []mark{{colorOf(p), statOf(mbps)}}})
			s.rows = append(s.rows, row{name(p), []mark{{colorOf(p), statOf(share)}}})
			if i < len(colors) {
				o.lines = append(o.lines, curve{color: colors[i], step: 1, points: b.overTime(phase, p, runs)})
				for _, v := range o.lines[i].points {
					o.max = max(o.max, v.mean)
				}
			}
		}
		rate.panels, over.panels = append(rate.panels, r), append(over.panels, o)
		if phase[0] == 'p' {
			fair.panels = append(fair.panels, s)
		}
	}
	for _, c := range []chart{rate, fair, over} {
		if len(c.panels) > 0 {
			c.write(dir, true)
		}
	}
}

// overTime is the rate of a protocol in each second of a phase, over the runs
func (b benchResult) overTime(phase, proto string, runs int) []stat {
	var each [][]float64
	seconds := 1 << 30
	for run := 1; run <= runs; run++ {
		var own benchResult
		end := 0.0
		for _, s := range b.Samples {
			if s.Run == run && s.Phase == phase && s.Proto == proto {
				own.Samples = append(own.Samples, s)
				end = s.T
			}
		}
		if n := int(end); n > 0 {
			each, seconds = append(each, perSecond(own, proto, n)), min(seconds, n)
		}
	}
	if len(each) == 0 {
		return nil
	}
	var out []stat
	for i := range seconds {
		var v []float64
		for _, r := range each {
			v = append(v, r[i])
		}
		out = append(out, statOf(v))
	}
	return out
}
