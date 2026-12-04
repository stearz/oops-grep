package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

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
	flags := flag.NewFlagSet("secret-triage", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // flag errors may echo arguments, so never print them.
	project := flags.String("path", "", "also scan this project's files, to depth 3")
	ai := flags.Bool("ai", false, "ask a loopback model to prioritize three reactions")
	endpoint := flags.String("llm-url", "http://localhost:11434", "local OpenAI-compatible base URL or chat completions endpoint")
	model := flags.String("model", "llama3.2", "model already available on the local server")
	jsonMode := flags.Bool("json", false, "print a JSON report")
	help := func(w io.Writer) {
		fmt.Fprintln(w, "Usage: secret-triage [options]")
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
	if *ai {
		if err := internal.ValidateAI(*endpoint, *model); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	home, _ := os.UserHomeDir()
	result := output{Report: internal.Scan(home, *project), Next: next}
	if *ai {
		if len(result.Findings) == 0 {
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
	if len(result.Findings) > 0 {
		return 1
	}
	return 0
}

func printReport(w io.Writer, r output) error {
	if _, err := fmt.Fprintf(w, "%d potential findings · %d files scanned · %d scan errors or skipped candidates\n", len(r.Findings), r.Scanned, r.Skipped); err != nil {
		return err
	}
	for _, f := range r.Findings {
		if _, err := fmt.Fprintf(w, "\n[%s] %s:%d · %s · %s=%s\n  React: %s\n", f.Risk, f.Path, f.Line, f.Category, f.Key, f.Masked, f.Reaction); err != nil {
			return err
		}
	}
	if len(r.AIActions) > 0 {
		if _, err := fmt.Fprintln(w, "\nLocal model’s suggested reaction order (advisory):"); err != nil {
			return err
		}
		for i, action := range r.AIActions {
			if _, err := fmt.Fprintf(w, "  %d. %s\n", i+1, action); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "\nNext steps for teams, CI/CD and agents: %s\n", r.Next)
	return err
}
