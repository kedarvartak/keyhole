// Command audit measures whether TLS clients expose their session keys through
// the SSLKEYLOGFILE environment variable.
//
//	audit scan  [-json] PATH...            does the binary contain the switch?
//	audit probe [-json] [-timeout 25s] -- CMD [ARGS...]   does it write keys?
//
// The two answers are different claims. scan is static and reads only the files
// it is given: finding the string does not show that the program acts on it, and
// a miss may only mean that the switch is in a shared library. probe is dynamic: it runs the program
// and inspects the file it wrote. Neither shows that traffic was decrypted; use
// keyhole itself for that.
//
// Secrets never appear in the output. The key log lives in a private temporary
// directory and is removed when the probe ends.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func usage(w io.Writer) int {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  audit scan  [-json] PATH...")
	fmt.Fprintln(w, "  audit probe [-json] [-timeout 25s] -- CMD [ARGS...]")
	return 2
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		return usage(errw)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	asJSON := fs.Bool("json", false, "print JSON")
	timeout := fs.Duration("timeout", 25*time.Second, "stop the program after this long (probe)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		return usage(errw)
	}

	switch args[0] {
	case "scan":
		code := 0
		results := make([]ScanResult, 0, fs.NArg())
		for _, p := range fs.Args() {
			r := scanFile(p)
			if r.Error != "" {
				code = 1
			}
			results = append(results, r)
		}
		if *asJSON {
			return printJSON(out, errw, results, code)
		}
		for _, r := range results {
			switch {
			case r.Error != "":
				fmt.Fprintf(out, "error    %s: %s\n", r.Path, r.Error)
			case r.ContainsSwitch:
				fmt.Fprintf(out, "present  %s\n", r.Path)
			default:
				fmt.Fprintf(out, "absent   %s\n", r.Path)
			}
		}
		fmt.Fprintln(out, "note: only the named files were read; shared libraries they load are not included")
		return code

	case "probe":
		r, err := probe(fs.Args(), *timeout)
		if err != nil {
			fmt.Fprintln(errw, "audit:", err)
			return 1
		}
		if *asJSON {
			return printJSON(out, errw, r, 0)
		}
		fmt.Fprintf(out, "verdict      %s\n", r.Verdict)
		fmt.Fprintf(out, "connections  %d\n", r.Connections)
		if r.FileMode != "" {
			fmt.Fprintf(out, "file mode    %s (umask %s, readable by other users: %t)\n",
				r.FileMode, r.Umask, r.OtherReadable)
		}
		for _, l := range sortedKeys(r.Labels) {
			fmt.Fprintf(out, "  %-34s %d\n", l, r.Labels[l])
		}
		for _, n := range r.Notes {
			fmt.Fprintln(out, "note:", strings.TrimSpace(n))
		}
		return 0
	}
	return usage(errw)
}

func printJSON(out, errw io.Writer, v any, code int) int {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(errw, "audit:", err)
		return 1
	}
	return code
}
