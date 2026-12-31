package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/qo-proto/qotp/experiments/internal/bench"
)

// benchResult is the part of qotp-bench's JSON that is used here
type benchResult struct {
	Measurements []struct {
		Run   int
		Mode  string
		Dir   string
		Proto string
		Mbps  float64
		Cores float64 `json:"cores_busy"`
		Error string
	}
	Samples []struct {
		Phase string
		Run   int
		Proto string
		T     float64 `json:"t_seconds"`
		Bytes uint64  `json:"cum_bytes"`
	}
}

func readBench(path string) (benchResult, error) {
	var r benchResult
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	return r, err
}

// result is one run: what each flow got, and what the emulator saw
type result struct {
	mbps       map[string]float64 // after the first fifth of the run
	rate       map[string][]float64
	lost       map[string]float64 // % of the packets dropped by the buffer or the policer
	queueMs    float64            // median queueing delay of the data packets
	cores      float64            // busy on the whole machine
	kernelLoss int                // packets the emulator was too slow for: must be 0
	errors     []string
}

func (r result) total() (sum float64) {
	for _, v := range r.mbps {
		sum += v
	}
	return sum
}

func (r result) share(proto string) float64 { return 100 * r.mbps[proto] / r.total() }

// load reads the result of a job
func load(root string, j job) (result, error) {
	r := result{mbps: map[string]float64{}, rate: map[string][]float64{}, lost: map[string]float64{}}
	b, err := readBench(filepath.Join(j.dir(root), "result.json"))
	if err != nil {
		return r, err
	}
	for _, m := range b.Measurements {
		r.mbps[m.Proto], r.cores = m.Mbps, m.Cores
		if m.Error != "" {
			r.errors = append(r.errors, m.Proto+": "+m.Error)
		} else if m.Mbps == 0 {
			r.errors = append(r.errors, m.Proto+": nothing delivered")
		} else if m.Mbps > linkNamed(j.link).mbps {
			r.errors = append(r.errors, fmt.Sprintf("%s: %.1f Mbit/s, more than the link carries", m.Proto, m.Mbps))
		}
	}
	for _, p := range j.flows {
		if _, ok := r.mbps[p]; !ok {
			r.errors = append(r.errors, p+": no result")
		}
		r.rate[p] = perSecond(b, p, j.seconds)
	}
	return r, r.readEmulator(filepath.Join(j.dir(root), "emu.log"), j.flows)
}

// perSecond is the rate of a flow in each second of a run, in Mbit/s
func perSecond(b benchResult, proto string, seconds int) []float64 {
	at := make([]float64, seconds+1) // bytes delivered by then
	for _, s := range b.Samples {
		if s.Proto == proto {
			for i := int(math.Ceil(s.T)); i <= seconds; i++ {
				at[i] = max(at[i], float64(s.Bytes))
			}
		}
	}
	rate := make([]float64, seconds)
	for i := range rate {
		rate[i] = (at[i+1] - at[i]) * 8 / 1e6
	}
	return rate
}

func (r *result) readEmulator(path string, flows []string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	name := map[int]string{}
	for _, p := range flows {
		name[bench.Port(bench.DefaultPortBase, p)] = p
	}
	packets, drops := map[string]float64{}, map[string]float64{}
	complete := false
	for lines := bufio.NewScanner(f); lines.Scan(); {
		line := lines.Text()
		var t, x float64
		var port, n, of int
		if k, _ := fmt.Sscanf(line, "DROP %f %d", &t, &port); k == 2 {
			drops[name[port]]++
		} else if k, _ := fmt.Sscanf(line, "FLOW %d pkts=%d", &port, &n); k == 2 {
			packets[name[port]] = float64(n)
		} else if k, _ := fmt.Sscanf(line, "KERNELDROP if%d %d of %d", &port, &n, &of); k == 3 {
			r.kernelLoss += n
		} else if i := indexAfter(line, "qdelay mean="); i > 0 { // the last line is the upload's direction
			complete = true
			if k, _ := fmt.Sscanf(line[i:], "%fms p50=%fms", &t, &x); k == 2 {
				r.queueMs = x
			}
		} else if indexAfter(line, "qdelay none") > 0 {
			complete = true
		}
	}
	for p, n := range packets {
		r.lost[p] = 100 * drops[p] / n
	}
	if !complete {
		return fmt.Errorf("%s has no summary", path)
	}
	return nil
}
