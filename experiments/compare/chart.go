package main

import (
	"fmt"
	"html"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Colours: one per stack that a graph follows, gray for the ones it compares
// with. Blue, orange and aqua can be told apart with every kind of colour
// blindness.
const (
	blue, orange, aqua = "#257de0", "#f47230", "#00b894"
	gray               = "#8a8a8a"
	ink, inkSoft       = "#191919", "#666666"
	gridLine, axisLine = "#e7e7e7", "#c2c2c2"
)

// chart is a page of panels, one per link, which all show the same thing.
// Everything that is needed to understand it is on the page.
type chart struct {
	file    string
	title   string
	about   string // what was tested and how to read it
	legend  []key
	panels  []panel
	columns int
	footer  string // how it was measured
}

type key struct {
	color, label string
	line         bool // the line of a value to compare with, not a stack
}

type panel struct {
	title, sub string
	rows       []row   // means with error bars, or
	lines      []curve // values over time, or
	cells      [][]stat
	columns    []string // names of the columns of cells
	max        float64  // end of the value axis
	unit       string
	ref        float64 // a value to compare with; 0 is none
}

type row struct {
	label string
	marks []mark
}

type mark struct {
	color string
	stat
}

type curve struct {
	color  string
	points []stat // one per step seconds
	step   float64
}

// add leaves out a panel of a link that has not been measured
func (c *chart) add(p panel) {
	measured := len(p.cells) > 0
	for _, r := range p.rows {
		for _, m := range r.marks {
			measured = measured || len(m.runs) > 0
		}
	}
	for _, l := range p.lines {
		measured = measured || len(l.points) > 0 && len(l.points[0].runs) > 0
	}
	if measured {
		c.panels = append(c.panels, p)
	}
}

const (
	margin, gap  = 28.0, 26.0
	panelWidth   = 292.0
	labelWidth   = 98.0
	valueWidth   = 34.0
	rowHeight    = 17.0
	linesHeight  = 120.0
	cellHeight   = 24.0
	panelTop     = 38.0 // title and sub
	panelBottom  = 28.0 // axis
	lineSpacing  = 18.0
	fontOfCharts = "Noto Sans, Segoe UI, Helvetica, Arial, sans-serif"
)

func (p panel) height() float64 {
	h := float64(len(p.rows)) * rowHeight
	if len(p.rows) > 0 && len(p.rows[0].marks) > 1 {
		h = float64(len(p.rows)) * (rowHeight + 5)
	}
	if p.lines != nil {
		h = linesHeight
	}
	if p.cells != nil {
		return panelTop + cellHeight*float64(len(p.cells)+1)
	}
	return panelTop + h + panelBottom
}

func (p panel) width() float64 {
	if p.cells != nil {
		return 4*panelWidth + 3*gap
	}
	return panelWidth
}

// svg collects the elements of a drawing
type svg struct{ strings.Builder }

func (s *svg) add(format string, a ...any) { fmt.Fprintf(s, format+"\n", a...) }

func (s *svg) text(x, y, size float64, color, style, t string) {
	s.add(`<text x="%.1f" y="%.1f" font-size="%.1f" fill="%s" %s>%s</text>`, x, y, size, color, style, html.EscapeString(t))
}

func (s *svg) line(x1, y1, x2, y2 float64, color, style string) {
	s.add(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" %s/>`, x1, y1, x2, y2, color, style)
}

const (
	bold     = `font-weight="600"`
	toRight  = `text-anchor="end"`
	centered = `text-anchor="middle"`
	dashed   = `stroke-width="1.5" stroke-dasharray="6 4"`
)

// write draws the chart as DIR/file.svg, and as .png if asked and rsvg-convert is there
func (c chart) write(dir string, png bool) {
	columns := min(c.columns, len(c.panels))
	width := 2*margin + float64(columns)*c.panels[0].width() + float64(columns-1)*gap
	width = max(width, 2*margin+2*panelWidth+gap)

	var s svg
	y := margin + 14
	s.text(margin, y, 20, ink, bold, c.title)
	y += 24
	for _, l := range wrap(c.about, (width-2*margin)/6.7) {
		s.text(margin, y, 13, inkSoft, "", l)
		y += lineSpacing
	}
	y += 6
	x := margin
	for _, k := range c.legend {
		if k.line {
			s.line(x, y-4, x+18, y-4, inkSoft, dashed)
		} else {
			s.add(`<circle cx="%.1f" cy="%.1f" r="5" fill="%s"/>`, x+8, y-4, k.color)
		}
		s.text(x+24, y, 13, ink, "", k.label)
		x += 24 + 7.4*float64(len(k.label)) + 22
	}
	y += 22
	for i := 0; i < len(c.panels); i += columns {
		line := c.panels[i:min(i+columns, len(c.panels))]
		height := 0.0
		for k, p := range line {
			s.add(`<g transform="translate(%.1f %.1f)">`, margin+float64(k)*(p.width()+gap), y)
			p.draw(&s)
			s.add(`</g>`)
			height = max(height, p.height())
		}
		y += height + gap
	}
	for _, l := range wrap(c.footer, (width-2*margin)/6.1) {
		s.text(margin, y, 11.5, inkSoft, "", l)
		y += 16
	}
	height := y + margin - 16

	path := filepath.Join(dir, c.file+".svg")
	page := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" font-family="%s">
<rect width="100%%" height="100%%" fill="#ffffff"/>
%s</svg>
`, width, height, width, height, fontOfCharts, s.String())
	if err := os.WriteFile(path, []byte(page), 0o644); err != nil {
		die("%v", err)
	}
	if tool, err := exec.LookPath("rsvg-convert"); png && err == nil {
		out := strings.TrimSuffix(path, ".svg") + ".png"
		if msg, err := exec.Command(tool, "--zoom", "1.5", "-o", out, path).CombinedOutput(); err != nil {
			die("%s: %v: %s", path, err, msg)
		}
	}
	fmt.Println("wrote", path)
}

func (p panel) draw(s *svg) {
	s.text(0, 12, 13, ink, bold, p.title)
	s.text(0, 27, 11.5, inkSoft, "", p.sub)
	s.add(`<g transform="translate(0 %.1f)">`, panelTop)
	switch {
	case p.cells != nil:
		p.drawCells(s)
	case p.lines != nil:
		p.drawLines(s)
	default:
		p.drawRows(s)
	}
	s.add(`</g>`)
}

// drawRows draws a line per stack: the mean as a dot, its 95% confidence
// interval as a bar, the single runs as faint dots, and the mean in numbers.
func (p panel) drawRows(s *svg) {
	left, right := labelWidth, panelWidth-valueWidth
	bottom := p.height() - panelTop - panelBottom
	each := bottom / float64(len(p.rows))
	at := func(v float64) float64 { return left + (right-left)*min(max(v, 0), p.max)/p.max }
	for _, t := range ticks(p.max, 4) {
		s.line(at(t), 0, at(t), bottom, gridLine, "")
		s.text(at(t), bottom+14, 10.5, inkSoft, centered, number(t))
	}
	s.text(right, bottom+26, 10.5, inkSoft, toRight, p.unit)
	s.line(left, 0, left, bottom, axisLine, "")
	if p.ref > 0 {
		s.line(at(p.ref), 0, at(p.ref), bottom, inkSoft, dashed)
	}
	for i, r := range p.rows {
		middle := each * (float64(i) + 0.5)
		s.text(left-7, middle+4, 11.5, ink, toRight, r.label)
		var marks []mark // that have been measured
		for _, m := range r.marks {
			if len(m.runs) > 0 {
				marks = append(marks, m)
			}
		}
		for k, m := range marks {
			y := middle + 7*(float64(k)-float64(len(marks)-1)/2)
			s.add(`<g><title>%s: %s %s, runs: %s</title>`, html.EscapeString(p.title+", "+r.label), m.String(), p.unit, runList(m.runs))
			for _, v := range m.runs {
				s.add(`<circle cx="%.1f" cy="%.1f" r="2" fill="%s" opacity="0.35"/>`, at(v), y, m.color)
			}
			s.line(at(m.mean-m.ci), y, at(m.mean+m.ci), y, m.color, `stroke-width="2"`)
			for _, end := range []float64{at(m.mean - m.ci), at(m.mean + m.ci)} {
				s.line(end, y-3, end, y+3, m.color, `stroke-width="1.5"`)
			}
			s.add(`<circle cx="%.1f" cy="%.1f" r="4" fill="%s" stroke="#ffffff" stroke-width="1.2"/></g>`, at(m.mean), y, m.color)
			if k == 0 {
				s.text(panelWidth, middle+4, 11, ink, toRight, number(m.mean))
			}
		}
	}
}

// drawLines draws a mean over time per stack, with its 95% confidence interval
// as a band
func (p panel) drawLines(s *svg) {
	left, right := 30.0, panelWidth
	end := 0.0
	for _, c := range p.lines {
		end = max(end, c.step*float64(len(c.points)))
	}
	x := func(t float64) float64 { return left + (right-left)*t/end }
	y := func(v float64) float64 { return linesHeight * (1 - min(max(v, 0), p.max)/p.max) }
	for _, t := range ticks(p.max, 3) {
		s.line(left, y(t), right, y(t), gridLine, "")
		s.text(left-5, y(t)+4, 10.5, inkSoft, toRight, number(t))
	}
	for _, t := range ticks(end, 6) {
		s.text(x(t), linesHeight+14, 10.5, inkSoft, centered, number(t))
	}
	s.text(right, linesHeight+26, 10.5, inkSoft, toRight, "seconds")
	s.line(left, linesHeight, right, linesHeight, axisLine, "")
	for _, c := range p.lines {
		var mean, top, low []string
		for i, v := range c.points {
			t := x(c.step * (float64(i) + 0.5))
			mean = append(mean, fmt.Sprintf("%.1f,%.1f", t, y(v.mean)))
			top = append(top, fmt.Sprintf("%.1f,%.1f", t, y(v.mean+v.ci)))
			low = append([]string{fmt.Sprintf("%.1f,%.1f", t, y(v.mean-v.ci))}, low...)
		}
		s.add(`<polygon points="%s" fill="%s" opacity="0.14"/>`, strings.Join(append(top, low...), " "), c.color)
		s.add(`<polyline points="%s" fill="none" stroke="%s" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`, strings.Join(mean, " "), c.color)
	}
}

// drawCells draws a table of shares: blue above half, red below, gray where
// both flows get the same
func (p panel) drawCells(s *svg) {
	left := 300.0
	each := (p.width() - left) / float64(len(p.columns))
	for k, name := range p.columns {
		s.text(left+each*(float64(k)+0.5), cellHeight-8, 12, ink, centered, name)
	}
	for i, r := range p.cells {
		y := cellHeight * float64(i+1)
		s.text(0, y+16, 12, ink, "", p.rows[i].label)
		for k, c := range r {
			if len(c.runs) == 0 {
				continue
			}
			fill, far := diverging(c.mean)
			color := ink
			if far {
				color = "#ffffff"
			}
			x := left + each*float64(k)
			s.add(`<g><title>%s, next to %s: %s %%, runs: %s</title><rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="3" fill="%s"/>`,
				html.EscapeString(p.rows[i].label), html.EscapeString(p.columns[k]), c.String(), runList(c.runs), x+1, y+1, each-2, cellHeight-2, fill)
			s.text(x+each/2, y+16, 12, color, centered, c.rounded(0))
			s.add(`</g>`)
		}
	}
}

// diverging is the colour of a share, and whether it is so dark that text on
// it has to be white
func diverging(share float64) (string, bool) {
	middle, pole := [3]float64{0xef, 0xef, 0xef}, [3]float64{0x25, 0x7d, 0xe0}
	if share < 50 {
		pole = [3]float64{0xec, 0x46, 0x47}
	}
	d := min(math.Abs(share-50)/40, 1)
	var c [3]int
	for i := range c {
		c[i] = int(middle[i] + (pole[i]-middle[i])*d)
	}
	return fmt.Sprintf("#%02x%02x%02x", c[0], c[1], c[2]), d > 0.75
}

func runList(runs []float64) string {
	var out []string
	for _, v := range runs {
		out = append(out, number(v))
	}
	return strings.Join(out, " ")
}

// number has as many digits as its size asks for
func number(v float64) string {
	switch {
	case v == math.Trunc(v) || math.Abs(v) >= 10:
		return fmt.Sprintf("%.0f", v)
	case math.Abs(v) >= 1:
		return fmt.Sprintf("%.1f", v)
	default:
		return fmt.Sprintf("%.2f", v)
	}
}

// ticks are round numbers from 0 to max, at most n steps, that end at max if
// that is possible
func ticks(max float64, n int) []float64 {
	unit := math.Pow(10, math.Floor(math.Log10(max/float64(n))))
	step := 0.0
	for _, f := range []float64{1, 2, 2.5, 5, 10} {
		steps := max / (unit * f)
		if steps > float64(n)+1e-9 {
			continue
		}
		if step == 0 {
			step = unit * f
		}
		if steps >= 2 && math.Abs(steps-math.Round(steps)) < 1e-9 {
			step = unit * f
			break
		}
	}
	var out []float64
	for i := 0; float64(i)*step <= max*1.0001; i++ {
		out = append(out, float64(i)*step)
	}
	return out
}

// wrap breaks text into lines of about n characters
func wrap(text string, n float64) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(text) {
		if float64(len(line)+1+len(w)) > n && line != "" {
			lines, line = append(lines, line), ""
		}
		line = strings.TrimSpace(line + " " + w)
	}
	return append(lines, line)
}
