package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const journalIntro = `# Experiments

QOTP next to TCP and other QUIC stacks, the newest measurement first. Each has a
name, and says which commit was measured and what changed in QOTP since the one
before. All come from [experiments/run.sh](experiments/run.sh); what it measures
and how is in [experiments/README.md](experiments/README.md).

`

// entry finds the newest entry's name and commit
var entry = regexp.MustCompile("(?m)^## (.+)\n(?:.*\n)*?\\| Commit \\| `([0-9a-f]+)`")

// record adds a measurement to Experiments.md, above the older ones, and keeps
// its graphs and report in experiments/records/NAME.
func (rs results) record(name, root string) {
	journal := filepath.Join(root, "Experiments.md")
	old, err := os.ReadFile(journal)
	if err != nil {
		old = []byte(journalIntro)
	}
	if strings.Contains(string(old), "\n## "+name+"\n") {
		die("%s has an entry %q already: use another name, or remove it first", journal, name)
	}
	kept := filepath.Join("experiments", "records", name)
	if err := os.MkdirAll(filepath.Join(root, kept), 0o755); err != nil {
		die("%v", err)
	}
	charts := rs.draw(filepath.Join(root, kept), false)
	rs.report(filepath.Join(root, kept), charts)

	at := strings.Index(string(old), "\n## ")
	if at < 0 {
		at = len(old) - 1
	}
	text := string(old[:at+1]) + rs.entry(name, kept, changes(root, string(old), rs.setup), charts) + string(old[at+1:])
	if err := os.WriteFile(journal, []byte(text), 0o644); err != nil {
		die("%v", err)
	}
	fmt.Println("wrote", journal)
}

// changes are the commits to QOTP since the newest entry
func changes(root, journal string, s setup) string {
	m := entry.FindStringSubmatch(journal)
	if m == nil {
		return "none, this is the first"
	}
	out, err := exec.Command("git", "-C", root, "log", "--format=`%h` %s", m[2]+".."+s.Commit, "--", "*.go", ":!experiments", ":!examples").Output()
	if err != nil {
		return "unknown: " + err.Error()
	}
	commits := strings.Split(strings.TrimSpace(string(out)), "\n")
	if commits[0] == "" {
		return "since " + m[1] + ": no commit to QOTP"
	}
	for i, c := range commits {
		// without an empty line after it, git takes the list below the subject for a part of it
		commits[i], _, _ = strings.Cut(c, " - ")
	}
	return "since " + m[1] + ": " + strings.Join(commits, "<br>")
}

func (rs results) entry(name, kept, changes string, charts []chart) string {
	var b strings.Builder
	add := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	s := rs.setup
	add("## %s\n", name)
	add("| | |\n|---|---|")
	add("| Date | %s |", s.Date)
	add("| Commit | `%s`%s |", s.Commit, strings.TrimPrefix(s.code(), s.Commit))
	add("| Changes | %s |", changes)
	add("| Compared with | TCP CUBIC, Reno and BBR of Linux %s; %s |", s.Kernel, versions)
	add("| Tests | each stack alone on %d links; QOTP and TCP CUBIC next to every stack, three flows and all seven at once on %d links; %d runs each |", len(allLinks()), len(shared), rs.most)
	if s.Taken != "" {
		add("| Not repeated | the tests without QOTP, taken from %s |", s.Taken)
	}
	add("| Machine | %s, %d cores, %d links at a time |", s.CPU, s.Cores, s.Parallel)
	add("| Check | %s |", rs.health())
	add("\n### Graphs\n\nAll numbers: [report](%s/report.md). Graphs, each with its description:\n", filepath.ToSlash(kept))
	for _, c := range charts {
		add("- [%s](%s/graphs/%s.svg)", c.title, filepath.ToSlash(kept), c.file)
	}
	for _, c := range charts {
		if c.file == "1-alone-rate" || c.file == "4-pairs-overview" {
			add("\n![%s](%s/graphs/%s.svg)", c.title, filepath.ToSlash(kept), c.file)
		}
	}
	add("")
	return b.String()
}
