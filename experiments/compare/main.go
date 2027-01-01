// compare measures QOTP, TCP (CUBIC, Reno, BBR) and QUIC (quic-go, quinn,
// quiche) alone and against each other over emulated links on one Linux
// machine, and draws the results. ../run.sh builds and calls it.
//
//	compare measure [-runs 6] [-parallel N] [-only TEXT] [-list] DIR
//	compare take FROM DIR           the runs without QOTP from an earlier measurement, instead of repeating them
//	compare graphs DIR              DIR/graphs/*.svg, *.png and DIR/report.md
//	compare record DIR NAME ROOT    an entry NAME in ROOT/Experiments.md, graphs in ROOT/experiments/records/NAME
//	compare plot RESULT.json DIR    graphs of one qotp-bench result, see ../remote
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		die("usage: compare measure | take | graphs | record | plot, see main.go")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "measure":
		measure(args)
	case "take":
		if len(args) != 2 {
			die("usage: compare take FROM DIR")
		}
		take(args[0], args[1])
	case "graphs":
		if len(args) != 1 {
			die("usage: compare graphs DIR")
		}
		graphs(args[0])
	case "record":
		if len(args) != 3 {
			die("usage: compare record DIR NAME ROOT")
		}
		loadAll(args[0]).record(args[1], args[2])
	case "plot":
		if len(args) != 2 {
			die("usage: compare plot RESULT.json DIR")
		}
		plotOne(args[0], args[1])
	case "link": // what measure starts for each run: BIN OUT LINK FLOWS SECONDS
		runtime.LockOSThread()
		seconds, err := strconv.Atoi(args[4])
		if err == nil {
			err = runLink(args[0], args[1], linkNamed(args[2]), strings.Split(args[3], ","), seconds)
		}
		if err != nil {
			die("%v", err)
		}
	case "unzip": // for ../run.sh, on machines without unzip
		if err := unzip(args[0], args[1]); err != nil {
			die("%v", err)
		}
	default:
		die("unknown command %q", os.Args[1])
	}
}

func measure(args []string) {
	fs := flag.NewFlagSet("measure", flag.ExitOnError)
	runs := fs.Int("runs", 6, "runs of each test")
	parallel := fs.Int("parallel", max(1, physicalCores()/2), "links at once; more than half the physical cores changes the results")
	only := fs.String("only", "", "only jobs whose name contains this, for example \"qotp+bbr on od\"")
	seconds := fs.Int("seconds", 0, "length of each run, to try things out (default 40 alone, 60 otherwise)")
	list := fs.Bool("list", false, "print the jobs and the time they take, and stop")
	fs.Parse(args)
	if fs.NArg() != 1 {
		die("usage: compare measure [options] DIR")
	}
	root := fs.Arg(0)
	have, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	for _, s := range []string{"cubic", "reno", "bbr"} {
		if !slices.Contains(strings.Fields(string(have)), s) {
			die("the kernel has no TCP %s: run  sudo modprobe tcp_%s", s, s)
		}
	}

	var todo []job
	var total time.Duration
	for _, j := range plan(*runs) {
		if !strings.Contains(j.String(), *only) {
			continue
		}
		if *seconds > 0 {
			j.seconds = *seconds
		}
		if _, err := os.Stat(filepath.Join(j.dir(root), "result.json")); err == nil {
			continue // done
		}
		todo = append(todo, j)
		total += time.Duration(j.seconds)*time.Second + setupTime
	}
	if *list {
		for _, j := range todo {
			fmt.Println(j)
		}
	}
	fmt.Printf("%d runs, %d links at once: about %v\n", len(todo), *parallel, (total / time.Duration(*parallel)).Round(time.Minute))
	if *list || len(todo) == 0 {
		return
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		die("%v", err)
	}
	writeSetup(root, *parallel, *seconds)
	failed := work(root, todo, *parallel)
	if len(failed) > 0 {
		fmt.Printf("%d runs failed, once more\n", len(failed))
		failed = work(root, failed, *parallel)
	}
	for _, j := range failed {
		fmt.Println("FAILED twice:", j)
	}
	fmt.Println("finished", time.Now().Format("15:04:05"))
}
