// linkemu: userspace bottleneck between two interfaces (AF_PACKET bridge).
// Per direction: optional random loss -> tail-drop byte queue served at -rate
// -> fixed -delay. Stand-in for netem where sch_netem cannot be loaded.
package main

import (
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

type pkt struct {
	due time.Time
	b   []byte
}

type stats struct {
	fwd, fwdBytes, qdrop, ldrop, big, odrop, mdrop, dups atomic.Int64
	lastNano                                             atomic.Int64 // when the queue empties (the last packet's departure)
	qd                                                   [50001]int64 // queueing delay of data packets, 0.1 ms bins (last = 5 s or more)
	qdN                                                  int64
	qdSum                                                float64
}

// curMTU is -mtu, or -mtu2 from -mtu-at on (a route change into a tunnel)
func curMTU() int {
	if mtu2 > 0 && time.Since(t0) >= mtuAt {
		return mtu2
	}
	return mtu
}

// inOutage reports whether the link is down: -outage long, from -outage-at, every -outage-every
func inOutage(now time.Time) bool {
	if outage <= 0 {
		return false
	}
	t := now.Sub(t0) - outageAt
	if t < 0 {
		return false
	}
	if outageEvery > 0 {
		t %= outageEvery
	}
	return t < outage
}

func (st *stats) noteQueue(d time.Duration) {
	i := int(d / (100 * time.Microsecond))
	if i > len(st.qd)-1 {
		i = len(st.qd) - 1
	}
	st.qd[i]++
	st.qdN++
	st.qdSum += d.Seconds()
}

// queueSummary is the mean, median, 95th percentile and maximum queueing delay in ms
func (st *stats) queueSummary() string {
	if st.qdN == 0 {
		return "qdelay none"
	}
	pct := func(p float64) float64 {
		k, c := int64(p*float64(st.qdN)), int64(0)
		for i, n := range st.qd {
			c += n
			if c > k {
				return float64(i) / 10
			}
		}
		return 5000
	}
	mx := 0
	for i, n := range st.qd {
		if n > 0 {
			mx = i
		}
	}
	return fmt.Sprintf("qdelay mean=%.1fms p50=%.1fms p95=%.1fms max=%.1fms", 1000*st.qdSum/float64(st.qdN), pct(0.5), pct(0.95), float64(mx)/10)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func open(name string) int {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		panic(err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		panic(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		panic(err)
	}
	// without root the forced sizes are refused: take what rmem_max/wmem_max allow
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 33 /*SO_RCVBUFFORCE*/, 64<<20) != nil {
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 64<<20)
	}
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 32 /*SO_SNDBUFFORCE*/, 64<<20) != nil {
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 64<<20)
	}
	return fd
}

func pipe(in, out int, rate float64, delay time.Duration, limit float64, loss float64, st *stats, rev bool) {
	ch := make(chan pkt, 1<<17)
	go func() {
		for p := range ch {
			for {
				d := time.Until(p.due)
				if d <= 0 {
					break
				}
				if d > 300*time.Microsecond {
					time.Sleep(d - 200*time.Microsecond)
				} // else spin
			}
			if _, err := syscall.Write(out, p.b); err == nil {
				st.fwd.Add(1)
				st.fwdBytes.Add(int64(len(p.b)))
			}
		}
	}()
	var last, prevDue, slotEnd time.Time
	tokens, tokAt := police, time.Now()
	var slotJ time.Duration
	burstLeft := 0
	buf := make([]byte, 1<<16)
	for {
		n, from, err := syscall.Recvfrom(in, buf, 0)
		if err != nil {
			continue
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == 4 { // PACKET_OUTGOING
			continue
		}
		if n > 1514 {
			st.big.Add(1)
		}
		if m := curMTU(); m > 0 && n-14 > m {
			st.mdrop.Add(1) // larger than the path MTU, and no ICMP back
			continue
		}
		if inOutage(time.Now()) {
			st.odrop.Add(1)
			continue
		}
		if burstLeft > 0 || (loss > 0 && rand.Float64() < loss/float64(burst)) {
			if burstLeft == 0 {
				burstLeft = burst
			}
			burstLeft--
			st.ldrop.Add(1)
			continue
		}
		now := time.Now()
		rate := rate
		if rate2 > 0 && int(now.Sub(t0)/period)%2 == 1 && !(rev && revRateSet) {
			rate = rate2 * 1e6
		}
		delay := delay
		if delay2 > 0 && int(now.Sub(t0)/dperiod)%2 == 1 {
			delay = delay2
		}
		noteArrival(buf[:n], now)
		if police > 0 {
			// a policer: no queue, a packet without tokens is dropped at once
			tokens = min(police, tokens+now.Sub(tokAt).Seconds()*rate/8)
			tokAt = now
			if tokens < float64(n) {
				st.qdrop.Add(1)
				noteDrop(buf[:n], now)
				continue
			}
			tokens -= float64(n)
			due := now.Add(delay)
			if due.Before(prevDue) {
				due = prevDue
			}
			prevDue = due
			ch <- pkt{due, append([]byte(nil), buf[:n]...)}
			continue
		}
		if last.Before(now) {
			last = now
		}
		backlog := last.Sub(now).Seconds() * rate / 8
		if backlog > 0 && backlog+float64(n) > limit-rand.Float64()*fuzz {
			st.qdrop.Add(1)
			noteDrop(buf[:n], now)
			continue
		}
		if n >= 500 {
			st.noteQueue(last.Sub(now))
		}
		last = last.Add(time.Duration(float64(n) * 8 / rate * 1e9))
		st.lastNano.Store(last.UnixNano())
		j := time.Duration(rand.Float64() * float64(jitter))
		if jitterSlot > 0 {
			// one draw per time slot, not per packet: the delay then does not depend on how
			// many packets the flows send (per packet, the order rule turns many draws into their maximum)
			if now.After(slotEnd) {
				slotJ, slotEnd = j, now.Add(jitterSlot)
			}
			j = slotJ
		}
		due := last.Add(delay + j)
		if due.Before(prevDue) {
			due = prevDue
		}
		prevDue = due
		if reorder > 0 && rand.Float64() < reorder {
			b := append([]byte(nil), buf[:n]...)
			time.AfterFunc(time.Until(due)+reorderDelay, func() { syscall.Write(out, b) })
			continue
		}
		ch <- pkt{due, append([]byte(nil), buf[:n]...)}
		if dup > 0 && rand.Float64() < dup {
			st.dups.Add(1)
			ch <- pkt{due, append([]byte(nil), buf[:n]...)}
		}
	}
}

func main() {
	a := flag.String("a", "", "interface A")
	b := flag.String("b", "", "interface B")
	rate := flag.Float64("rate", 100, "Mbit/s per direction")
	delay := flag.Duration("delay", 10*time.Millisecond, "one-way delay")
	limit := flag.Int("limit", 0, "queue bytes (default 1 BDP)")
	loss := flag.Float64("loss", 0, "random loss probability per direction")
	flag.Float64Var(&fuzz, "fuzz", 0, "randomise the queue limit downwards by up to this many bytes per packet")
	flag.DurationVar(&jitter, "jitter", 0, "extra random delay per packet (order kept)")
	flag.Float64Var(&police, "police", 0, "policer instead of a queue: token bucket of this many bytes at -rate, no queueing delay")
	flag.DurationVar(&jitterSlot, "jitter-slot", 0, "draw the jitter once per time slot of this length instead of per packet")
	flag.IntVar(&burst, "burst", 1, "random losses come in runs of this many packets (same mean rate)")
	flag.Float64Var(&rate2, "rate2", 0, "alternate between -rate and this rate (Mbit/s) every -period")
	flag.DurationVar(&period, "period", 5*time.Second, "period for -rate2")
	flag.Float64Var(&reorder, "reorder", 0, "probability that a packet is held back by -reorder-delay and overtaken")
	flag.DurationVar(&reorderDelay, "reorder-delay", time.Millisecond, "see -reorder")
	flag.DurationVar(&outage, "outage", 0, "the link is down (both directions drop everything) for this long")
	flag.DurationVar(&outageAt, "outage-at", 10*time.Second, "first outage this long after start")
	flag.DurationVar(&outageEvery, "outage-every", 0, "repeat the outage with this period (0 = once)")
	flag.IntVar(&mtu, "mtu", 0, "drop IP packets larger than this, silently (no ICMP)")
	flag.IntVar(&mtu2, "mtu2", 0, "from -mtu-at on, drop IP packets larger than this instead")
	flag.DurationVar(&mtuAt, "mtu-at", 10*time.Second, "see -mtu2")
	revRate := flag.Float64("rev-rate", 0, "Mbit/s of the a->b direction if not -rate (run.sh: server to client, an upload's ACK path)")
	revLimit := flag.Int("rev-limit", 0, "queue bytes of the a->b direction if not -limit")
	revLoss := flag.Float64("rev-loss", -1, "loss of the a->b direction if not -loss")
	flag.DurationVar(&delay2, "delay2", 0, "alternate the one-way delay between -delay and this every -dperiod (route change)")
	flag.DurationVar(&dperiod, "dperiod", 10*time.Second, "period for -delay2")
	flag.Float64Var(&dup, "dup", 0, "probability that a packet is duplicated")
	flag.DurationVar(&qts, "qts", 0, "print the b->a queueing delay (QTS seconds ms) this often")
	flag.Parse()
	r := *rate * 1e6
	l := float64(*limit)
	if l == 0 {
		l = r / 8 * 2 * delay.Seconds()
		if l < 30000 {
			l = 30000
		}
	}
	fa, fb := open(*a), open(*b)
	s1, s2 := &stats{}, &stats{}
	rr, rl, rlo := r, l, *loss
	if *revRate > 0 {
		revRateSet = true
		rr = *revRate * 1e6
		if *revLimit == 0 && *limit == 0 {
			rl = max(rr/8*2*delay.Seconds(), 30000)
		}
	}
	if *revLimit > 0 {
		rl = float64(*revLimit)
	}
	if *revLoss >= 0 {
		rlo = *revLoss
	}
	if qts > 0 {
		// queueing delay of the b->a direction (run.sh: the upload's data) every -qts
		go func() {
			for range time.Tick(qts) {
				d := time.Duration(s2.lastNano.Load() - time.Now().UnixNano())
				fmt.Printf("QTS %.1f %.1f\n", time.Since(t0).Seconds(), max(d, 0).Seconds()*1000)
			}
		}()
	}
	go pipe(fa, fb, rr, *delay, rl, rlo, s1, true)
	go pipe(fb, fa, r, *delay, l, *loss, s2, false)
	fmt.Printf("READY rate=%.0fmbit delay=%v queue=%.0fB loss=%g\n", *rate, *delay, l, *loss)
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	<-c
	// packets the kernel dropped because this program read too slowly: must be 0
	for i, fd := range []int{fa, fb} {
		var ps [2]uint32
		n := uint32(8)
		syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), 263 /*SOL_PACKET*/, 6 /*PACKET_STATISTICS*/, uintptr(unsafe.Pointer(&ps)), uintptr(unsafe.Pointer(&n)), 0)
		fmt.Printf("KERNELDROP if%d %d of %d\n", i, ps[1], ps[0])
	}
	dropMu.Lock()
	for p, f := range flows {
		if f.n > 1000 {
			fmt.Printf("FLOW %d pkts=%d avgLen=%d backToBack=%.1f%% inBurst3=%.1f%%\n", p, f.n, f.bytes/f.n, 100*float64(f.b2b)/float64(f.n), 100*float64(f.b3)/float64(f.n))
		}
	}
	for _, d := range drops {
		fmt.Printf("DROP %.4f %d\n", d.t, d.port)
	}
	dropMu.Unlock()
	for _, x := range []struct {
		n string
		s *stats
	}{{*a + "->" + *b, s1}, {*b + "->" + *a, s2}} {
		fmt.Printf("%s fwd=%d bytes=%d qdrop=%d lossdrop=%d oversized=%d outagedrop=%d mtudrop=%d dup=%d %s\n", x.n, x.s.fwd.Load(), x.s.fwdBytes.Load(), x.s.qdrop.Load(), x.s.ldrop.Load(), x.s.big.Load(), x.s.odrop.Load(), x.s.mdrop.Load(), x.s.dups.Load(), x.s.queueSummary())
	}
}

type dropRec struct {
	t    float64
	port int
}

var (
	dropMu sync.Mutex
	drops  []dropRec
	t0     = time.Now()
)

// noteDrop records which benchmark flow (by its port in 9000..9002) lost a packet
type flowStat struct {
	n, bytes, b2b, b3 int64
	last              time.Time
	run               int
}

var flows = map[int]*flowStat{}

// noteArrival counts, per flow, data packets that arrive right behind the
// previous one of the same flow
func noteArrival(b []byte, now time.Time) {
	p := portOf(b)
	if p == 0 || len(b) < 500 {
		return
	}
	dropMu.Lock()
	f := flows[p]
	if f == nil {
		f = &flowStat{}
		flows[p] = f
	}
	f.n++
	f.bytes += int64(len(b))
	if now.Sub(f.last) < 50*time.Microsecond {
		f.b2b++
		f.run++
		if f.run >= 2 {
			f.b3++
		}
	} else {
		f.run = 0
	}
	f.last = now
	dropMu.Unlock()
}

func portOf(b []byte) int {
	if len(b) < 38 || b[12] != 8 || b[13] != 0 {
		return 0
	}
	ihl := int(b[14]&15) * 4
	sp := int(b[14+ihl])<<8 | int(b[14+ihl+1])
	dp := int(b[14+ihl+2])<<8 | int(b[14+ihl+3])
	if dp >= 9000 && dp <= 9002 {
		return dp
	}
	if sp >= 9000 && sp <= 9002 {
		return sp
	}
	return 0
}

func noteDrop(b []byte, now time.Time) {
	if len(b) < 38 || b[12] != 8 || b[13] != 0 {
		return
	}
	ihl := int(b[14]&15) * 4
	if len(b) < 14+ihl+4 {
		return
	}
	sp := int(b[14+ihl])<<8 | int(b[14+ihl+1])
	dp := int(b[14+ihl+2])<<8 | int(b[14+ihl+3])
	port := sp
	if dp >= 9000 && dp <= 9002 {
		port = dp
	}
	dropMu.Lock()
	drops = append(drops, dropRec{now.Sub(t0).Seconds(), port})
	dropMu.Unlock()
}

var fuzz float64

var jitterSlot time.Duration
var police float64

var (
	jitter, period time.Duration
	burst          int
	rate2          float64
)

var (
	reorder      float64
	reorderDelay time.Duration
)

var (
	outage, outageAt, outageEvery time.Duration
	mtu, mtu2                     int
	mtuAt                         time.Duration
	delay2, dperiod               time.Duration
	dup                           float64
	revRateSet                    bool
	qts                           time.Duration
)
