package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// report writes report.md: every graph with its description, and the numbers
// behind it as tables
func (rs results) report(root string, charts []chart) {
	var b strings.Builder
	add := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	add("# QOTP, TCP and QUIC compared\n")
	add("%s\n", rs.footer("40 to 60 s", withoutStart))
	add("%s\n", rs.health())
	add("Numbers in the tables: mean ± half of the 95%% confidence interval.\n")

	add("| Link | Rate, round trip | Buffer, loss, changes |\n|---|---|---|")
	for _, l := range allLinks() {
		add("| %s | %s | %s |", l.name, l.about, l.detail)
	}
	for _, c := range charts {
		add("\n## %s\n\n%s\n\n![%s](graphs/%s.svg)", c.title, c.about, c.title, c.file)
		if c.panels[0].lines == nil {
			add("\n%s", c.table())
		}
	}
	path := filepath.Join(root, "report.md")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		die("%v", err)
	}
	fmt.Println("wrote", path)
}

// health says whether the measurement can be trusted
func (rs results) health() string {
	lost, cores, n := 0, 0.0, 0
	for _, runs := range rs.runs {
		for _, r := range runs {
			lost, cores, n = lost+r.kernelLoss, max(cores, r.cores), n+1
		}
	}
	return fmt.Sprintf("%d runs. Packets the emulator was too slow for: %d (must be 0). CPU: at most %.1f of %d threads busy.", n, lost, cores, runtime.NumCPU())
}

// table has a line per panel and a column per row of the panels; a chart of
// cells has them already
func (c chart) table() string {
	var b strings.Builder
	for _, p := range c.panels {
		if p.cells == nil {
			continue
		}
		b.WriteString("\n" + p.title + ", %, next to:\n\n| Link | " + strings.Join(p.columns, " | ") + " |\n|---" + strings.Repeat("|---", len(p.columns)) + "|\n")
		for i, r := range p.cells {
			b.WriteString("| " + p.rows[i].label)
			for _, v := range r {
				b.WriteString(" | " + v.String())
			}
			b.WriteString(" |\n")
		}
	}
	if b.Len() > 0 {
		return b.String()
	}
	for k := range c.panels[0].rows[0].marks {
		if k < len(c.legend) && len(c.panels[0].rows[0].marks) > 1 {
			b.WriteString("\n" + strings.ToUpper(c.legend[k].label[:1]) + c.legend[k].label[1:] + ", " + c.panels[0].unit + ", next to:\n\n")
		}
		b.WriteString("| Link")
		for _, r := range c.panels[0].rows {
			b.WriteString(" | " + r.label)
		}
		b.WriteString(" |\n|---" + strings.Repeat("|---", len(c.panels[0].rows)) + "|\n")
		for _, p := range c.panels {
			b.WriteString("| " + p.title)
			for _, r := range p.rows {
				b.WriteString(" | " + r.marks[k].String())
			}
			b.WriteString(" |\n")
		}
	}
	return b.String()
}
