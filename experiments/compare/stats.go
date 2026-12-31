package main

import (
	"fmt"
	"math"
	"strings"
)

// stat is the mean of some runs and half the width of its 95% confidence
// interval: with other runs of the same test, the mean would be within
// mean-ci and mean+ci 19 times out of 20.
type stat struct {
	mean, ci float64
	runs     []float64
}

// t95 is the 97.5% quantile of Student's t for 1, 2, ... degrees of freedom
var t95 = []float64{12.71, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086}

func statOf(runs []float64) stat {
	n := float64(len(runs))
	s := stat{runs: runs}
	for _, x := range runs {
		s.mean += x / n
	}
	if len(runs) < 2 {
		return s
	}
	squares := 0.0
	for _, x := range runs {
		squares += (x - s.mean) * (x - s.mean)
	}
	t := 1.96
	if len(runs)-2 < len(t95) {
		t = t95[len(runs)-2]
	}
	s.ci = t * math.Sqrt(squares/(n-1)/n)
	return s
}

// String is "mean ± ci" with as many digits as the size asks for
func (s stat) String() string {
	digits := 0
	if s.mean < 10 {
		digits = 1
	}
	if s.mean < 1 {
		digits = 2
	}
	if len(s.runs) == 0 {
		return "-"
	}
	return s.rounded(digits)
}

// rounded leaves out the interval of a single run: it has none
func (s stat) rounded(digits int) string {
	if len(s.runs) < 2 {
		return fmt.Sprintf("%.*f", digits, s.mean)
	}
	return fmt.Sprintf("%.*f ± %.*f", digits, s.mean, digits, s.ci)
}

// indexAfter is where text ends in line, or -1
func indexAfter(line, text string) int {
	if i := strings.Index(line, text); i >= 0 {
		return i + len(text)
	}
	return -1
}
