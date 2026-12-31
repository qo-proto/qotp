package main

import "strings"

// link is an emulated bottleneck. Its flags are those of ../linkemu; -delay is
// one way, so half the round trip. Buffers hold one bandwidth-delay product
// (BDP) where no -limit is given, and vary by up to -fuzz bytes per packet, so
// that flows do not lock into the timing of each other's losses.
type link struct {
	name   string
	about  string // rate and round trip
	detail string // buffer, loss, changes
	mbps   float64
	flags  string
}

func (l link) hasQueue() bool { return !strings.Contains(l.flags, "-police") }

// shared links are measured alone and with several flows
var shared = []link{
	{"c", "10 Mbit/s, 20 ms", "buffer 30 kB (1.2 BDP)", 10, "-rate 10 -delay 10ms -fuzz 6000"},
	{"i", "50 Mbit/s, 20 ms", "buffer 125 kB (1 BDP)", 50, "-rate 50 -delay 10ms -fuzz 15000"},
	{"a", "100 Mbit/s, 20 ms", "buffer 250 kB (1 BDP)", 100, "-rate 100 -delay 10ms -fuzz 30000"},
	{"b", "100 Mbit/s, 100 ms", "buffer 1.25 MB (1 BDP)", 100, "-rate 100 -delay 50ms -fuzz 30000"},
	{"h", "20 Mbit/s, 200 ms", "buffer 500 kB (1 BDP)", 20, "-rate 20 -delay 100ms -fuzz 15000"},
	{"g", "100 Mbit/s, 20 ms", "deep buffer 1 MB (4 BDP)", 100, "-rate 100 -delay 10ms -fuzz 30000 -limit 1000000"},
	{"fq", "100 Mbit/s, 20 ms", "small buffer 96 kB (0.4 BDP)", 100, "-rate 100 -delay 10ms -fuzz 12000 -limit 96000"},
	{"fa", "100 Mbit/s, 20 ms", "small buffer 60 kB (0.24 BDP)", 100, "-rate 100 -delay 10ms -fuzz 12000 -limit 60000"},
	{"f", "100 Mbit/s, 20 ms", "tiny buffer 30 kB (0.12 BDP)", 100, "-rate 100 -delay 10ms -fuzz 6000 -limit 30000"},
	{"ff", "50 Mbit/s, 100 ms", "tiny buffer 30 kB (0.05 BDP)", 50, "-rate 50 -delay 50ms -fuzz 6000 -limit 30000"},
	{"lb", "1 Mbit/s, 50 ms", "buffer 15 kB (10 packets)", 1, "-rate 1 -delay 25ms -fuzz 1500 -limit 15000"},
	{"xb", "100 Mbit/s, 20 ms", "delay varies by up to 20 ms", 100, "-rate 100 -delay 10ms -fuzz 30000 -jitter 20ms -jitter-slot 2ms"},
	{"oa", "100 Mbit/s, 20 ms", "policer, no queue, bucket 125 kB", 100, "-rate 100 -delay 10ms -police 125000"},
	{"od", "100 Mbit/s, 100 ms", "policer, no queue, bucket 625 kB", 100, "-rate 100 -delay 50ms -police 625000"},
}

// lossy links are measured alone only: they ask what loss, jitter and a
// changing rate cost a flow that has the link to itself
var lossy = []link{
	{"e", "100 Mbit/s, 20 ms", "1% random loss", 100, "-rate 100 -delay 10ms -loss 0.01 -fuzz 30000"},
	{"pc", "100 Mbit/s, 20 ms", "2% random loss", 100, "-rate 100 -delay 10ms -loss 0.02 -fuzz 30000"},
	{"o", "100 Mbit/s, 20 ms", "3% random loss", 100, "-rate 100 -delay 10ms -loss 0.03 -fuzz 30000"},
	{"pd", "100 Mbit/s, 20 ms", "5% random loss", 100, "-rate 100 -delay 10ms -loss 0.05 -fuzz 30000"},
	{"xs", "100 Mbit/s, 20 ms", "1% loss, 5 ms jitter", 100, "-rate 100 -delay 10ms -loss 0.01 -fuzz 30000 -jitter 5ms -jitter-slot 2ms"},
	{"xl", "100/50 Mbit/s every 5 s, 40 ms", "0.1% loss, 5 ms jitter (low orbit)", 100, "-rate 100 -delay 20ms -loss 0.001 -fuzz 30000 -jitter 5ms -jitter-slot 2ms -rate2 50 -period 5s"},
	{"xm", "300/100 Mbit/s every 3 s, 20 ms", "0.1% loss, 3 ms jitter (like 5G)", 300, "-rate 300 -delay 10ms -loss 0.001 -fuzz 30000 -jitter 3ms -jitter-slot 2ms -rate2 100 -period 3s"},
	{"sb", "50 Mbit/s, 600 ms", "satellite, buffer 3.75 MB (1 BDP)", 50, "-rate 50 -delay 300ms -fuzz 30000"},
	{"sc", "20 Mbit/s, 600 ms", "satellite, 1% random loss", 20, "-rate 20 -delay 300ms -loss 0.01 -fuzz 30000"},
}

func allLinks() []link { return append(append([]link{}, shared...), lossy...) }

func linkNamed(name string) link {
	for _, l := range allLinks() {
		if l.name == name {
			return l
		}
	}
	die("no link %q", name)
	return link{}
}
