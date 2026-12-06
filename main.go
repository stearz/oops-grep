package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/stearz/oops-grep/internal"
)

const next = "https://github.com/stearz/oops-grep#next-steps"

type output struct {
	internal.Report
	AIStatus  string   `json:"ai_status,omitempty"`
	AIActions []string `json:"ai_actions,omitempty"`
	Next      string   `json:"next_steps"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("oops-grep", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // flag errors may echo arguments, so never print them.
	project := flags.String("path", "", "also scan this project's files, to depth 3")
	projectOnly := flags.Bool("project-only", false, "scan only the directory given by --path")
	ai := flags.Bool("ai", false, "ask a loopback model to prioritize three reactions")
	endpoint := flags.String("llm-url", "http://localhost:11434", "local OpenAI-compatible base URL or chat completions endpoint")
	model := flags.String("model", "llama3.2", "model already available on the local server")
	jsonMode := flags.Bool("json", false, "print a JSON report")
	failOnFindings := flags.Bool("fail-on-findings", false, "exit with code 1 when potential credentials are found")
	help := func(w io.Writer) {
		fmt.Fprintln(w, "Usage: oops-grep [options]")
		flags.SetOutput(w)
		flags.PrintDefaults()
	}
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		help(out)
		return 0
	}
	if err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Invalid arguments.")
		help(stderr)
		return 2
	}
	if *projectOnly && *project == "" {
		fmt.Fprintln(stderr, "--project-only requires --path.")
		return 2
	}
	if *ai {
		if err := internal.ValidateAI(*endpoint, *model); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	result := output{Next: next}
	if *projectOnly {
		result.Report = internal.ScanProject(*project)
	} else {
		home, _ := os.UserHomeDir()
		result.Report = internal.Scan(home, *project)
	}
	if *ai {
		if !internal.CanTriage(result.Findings) {
			result.AIStatus = "not_needed"
		} else {
			actions, err := internal.Triage(context.Background(), *endpoint, *model, result.Findings)
			if err != nil {
				result.AIStatus = "unavailable"
				fmt.Fprintf(stderr, "AI triage unavailable: %s. Built-in reactions are still included.\n", err)
			} else {
				result.AIStatus, result.AIActions = "ok", actions
			}
		}
	}
	if *jsonMode {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		err = enc.Encode(result)
	} else {
		err = printReport(out, result)
	}
	if err != nil {
		fmt.Fprintln(stderr, "Could not write the whole report.")
		return 2
	}
	if result.Skipped > 0 {
		return 2
	}
	if *failOnFindings && len(result.Findings) > 0 {
		return 1
	}
	return 0
}

func printReport(w io.Writer, r output) error {
	report := bufio.NewWriter(w)
	fmt.Fprintln(report, "oops-grep scan report")
	fmt.Fprintf(report, "%d %s scanned · %d potential %s", r.Scanned, plural(r.Scanned, "file"), len(r.Findings), plural(len(r.Findings), "finding"))
	if r.Skipped > 0 {
		fmt.Fprintf(report, " · %d scan %s", r.Skipped, plural(r.Skipped, "issue"))
	}
	fmt.Fprintln(report)

	if len(r.Issues) > 0 {
		fmt.Fprintln(report, "\nScan incomplete")
		for _, issue := range r.Issues {
			fmt.Fprintf(report, "  %s — %s\n", issue.Path, strings.ReplaceAll(issue.Reason, "_", " "))
		}
	} else if r.Skipped == 0 && r.Scanned == 0 {
		fmt.Fprintln(report, "\nNo files matched the scan scope.")
	}

	if len(r.Findings) > 0 {
		fmt.Fprintln(report, "\nFindings")
		var paths []string
		files := make(map[string][]internal.Finding)
		for _, f := range r.Findings {
			if _, seen := files[f.Path]; !seen {
				paths = append(paths, f.Path)
			}
			files[f.Path] = append(files[f.Path], f)
		}
		for i, path := range paths {
			if i > 0 {
				fmt.Fprintln(report)
			}
			fmt.Fprintf(report, "  %s\n", path)
			for _, f := range files[path] {
				fmt.Fprintf(report, "    [%s] line %d · %s · %s=%s\n", strings.ToUpper(f.Risk), f.Line, f.Category, f.Key, f.Masked)
				fmt.Fprintf(report, "      React: %s\n", f.Reaction)
			}
		}
	}

	if len(r.AIActions) > 0 {
		fmt.Fprintln(report, "\nSuggested reaction order (local model)")
		for i, action := range r.AIActions {
			fmt.Fprintf(report, "  %d. %s\n", i+1, action)
		}
	}

	fmt.Fprintf(report, "\nNext steps\n  %s\n", r.Next)
	return report.Flush()
}

func plural(count int, word string) string {
	if count == 1 {
		return word
	}
	return word + "s"
}
