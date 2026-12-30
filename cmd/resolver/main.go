package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"slbhybrid/internal/resolver"
	"slbhybrid/internal/rustcore"
)

const version = "1.8.21"

func splitArgs(args []string) (flags []string, urls []string) {
	valueFlags := map[string]bool{
		"--max-hops": true, "-max-hops": true,
		"--timeout": true, "-timeout": true,
		"--proxy": true, "-proxy": true,
		"--resolvr-key": true, "-resolvr-key": true,
		"--browser-timeout": true, "-browser-timeout": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			urls = append(urls, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		urls = append(urls, a)
	}
	return flags, urls
}

func main() {
	fs := flag.NewFlagSet("vplink-rs", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	verbose := fs.Bool("verbose", false, "print hop trace")
	fs.BoolVar(verbose, "v", false, "print hop trace")
	debug := fs.Bool("debug", false, "print internal debug lines")
	maxHops := fs.Int("max-hops", 60, "maximum hops")
	timeout := fs.Float64("timeout", 20.0, "per-request timeout in seconds")
	proxy := fs.String("proxy", "", "override the built-in proxy")
	slow := fs.Bool("slow", false, "disable the 2-request fast path")
	resolvrKey := fs.String("resolvr-key", "", "resolvr API key for the Turnstile fallback")
	noResolvr := fs.Bool("no-resolvr", false, "skip the paid resolvr API")
	noLocal := fs.Bool("no-local-solver", false, "skip the local browser Turnstile solver")
	noAnti := fs.Bool("no-antiturnstile", false, "skip the primary AntiTurnstile gateway solver")
	_ = fs.Float64("browser-timeout", 60.0, "seconds to wait for LinkForge's Turnstile")
	showVersion := fs.Bool("version", false, "print version")
	flags, urls := splitArgs(os.Args[1:])
	if err := fs.Parse(flags); err != nil {
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println(version)
		return
	}
	opts := resolver.DefaultOptions()
	opts.MaxHops = *maxHops
	opts.Timeout = time.Duration(*timeout * float64(time.Second))
	opts.Fast = !*slow
	opts.Debug = *debug
	opts.Verbose = *verbose
	opts.Resolvr = !*noResolvr
	opts.LocalSolver = !*noLocal
	opts.AntiTurnstile = !*noAnti
	opts.ResolvrKey = *resolvrKey
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "proxy":
			opts.Proxy = *proxy
		case "resolvr-key":
			opts.ResolvrKey = *resolvrKey
		}
	})

	if len(urls) == 0 {
		fmt.Fprint(os.Stderr, "vplink URL: ")
		reader := bufio.NewReader(os.Stdin)
		typed, _ := reader.ReadString('\n')
		typed = strings.TrimSpace(typed)
		if typed == "" {
			fmt.Fprintln(os.Stderr, "no URL given")
			os.Exit(1)
		}
		urls = []string{typed}
	}

	rust, err := rustcore.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "vplink-rs: %v\n", err)
		os.Exit(1)
	}
	defer rust.Close()

	results := make([]resolver.Result, 0, len(urls))
	allOK := true
	for _, input := range urls {
		started := time.Now()
		r := resolver.New(opts, rust)
		res := r.Resolve(input)
		res.Input = input
		res.Duration = fmt.Sprintf("%.1fs", time.Since(started).Seconds())
		if !res.OK {
			allOK = false
		}
		results = append(results, res)
	}

	if *asJSON {
		var out any = results
		if len(results) == 1 {
			out = results[0]
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(out)
	} else {
		for _, res := range results {
			if res.OK && res.URL != nil {
				fmt.Println(*res.URL)
				if *verbose {
					fmt.Printf("  via %s, %d hops, %s\n", res.Via, res.Steps, res.Duration)
				}
			} else {
				fmt.Fprintf(os.Stderr, "failed: %s: %s\n", res.Input, res.Error)
				if *verbose {
					for _, t := range res.Trace {
						fmt.Fprintf(os.Stderr, "  %d: %s\n", t.Hop, t.URL)
					}
				}
			}
		}
	}
	if !allOK {
		os.Exit(1)
	}
}
