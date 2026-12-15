package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	pqc "github.com/RQM-Technologies-dev/rqm-pqc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

type Input struct {
	Profile string `json:"profile,omitempty" jsonschema:"compatible (default) or strict"`
}

func serve(root *os.Root, ssl string) error {
	server := mcp.NewServer(&mcp.Implementation{Name: "post-quantum-cryptography", Version: pqc.Version}, &mcp.ServerOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	gate := make(chan struct{}, 1)
	for name, desc := range pqc.Tools {
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: desc, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, pqc.Report, error) {
			select {
			case gate <- struct{}{}:
				defer func() { <-gate }()
			case <-ctx.Done():
				return nil, pqc.Report{}, ctx.Err()
			}
			r, e := pqc.Run(ctx, root, ssl, name, in.Profile, false)
			return nil, r, e
		})
	}
	return server.Run(context.Background(), &mcp.StdioTransport{})
}
func run() int {
	if len(os.Args) < 2 || os.Args[1] == "--help" {
		fmt.Println("rqm-pqc doctor [--host HOST] | {install-host|uninstall-host} --host codex|claude|cursor [--binding NAME] [--apply]")
		fmt.Println("rqm-pqc bind --project DIR [--binding NAME] | {inventory|plan_migration|generate_integration|configure_tls|test_compatibility|verify_migration|verify_application|generate_report|mcp} (--project DIR | --binding NAME) [--profile compatible|strict] [--apply] [--json | --html] [--before FILE]")
		return 0
	}
	action := os.Args[1]
	if action == "doctor" || action == "install-host" || action == "uninstall-host" {
		return hostCommand(action, os.Args[2:])
	}
	flags := flag.NewFlagSet("rqm-pqc", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	name := flags.String("binding", "", "load a named local module")
	project := flags.String("project", "", "explicit Go module root")
	profile := flags.String("profile", "compatible", "TLS policy")
	apply := flags.Bool("apply", false, "apply local change")
	before := flags.String("before", "", "prior verify_application JSON for comparison")
	asHTML := flags.Bool("html", false, "standalone HTML report")
	asJSON := flags.Bool("json", false, "machine-readable evidence")
	if flags.Parse(os.Args[2:]) != nil || flags.NArg() != 0 || (*asJSON && *asHTML) {
		fmt.Fprintln(os.Stderr, "invalid arguments")
		return 2
	}
	if *before != "" && action != "verify_application" {
		return 2
	}
	if action == "bind" || action == "unbind" {
		if *name == "" {
			*name = "default"
		}
		if *apply || *asJSON {
			return 2
		}
		if action == "unbind" {
			path, err := bindingPath(*name)
			if err != nil || *project != "" || removeBinding(path) != nil {
				return 2
			}
		} else if bind(*name, *project) != nil {
			fmt.Fprintln(os.Stderr, invalid)
			return 2
		}
		fmt.Println("Binding updated. Restart the host MCP session.")
		return 0
	}
	if action == "verify_application" && (*apply || (*name == "" && *project == "")) {
		fmt.Fprintln(os.Stderr, "verify_application requires --project or --binding for trusted code")
		return 2
	}
	var root *os.Root
	var e error
	if *name != "" {
		if *project != "" {
			return 2
		}
		root, e = openBound(*name)
	} else {
		if *project == "" {
			*project = os.Getenv("RQM_PQC_ROOT")
		}
		if *project == "" {
			fmt.Fprintln(os.Stderr, "set RQM_PQC_ROOT, --project or --binding")
			return 2
		}
		root, e = os.OpenRoot(*project)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "cannot open project or binding")
		return 2
	}
	defer root.Close()
	path, e := os.Executable()
	if e != nil {
		return 2
	}
	ssl := filepath.Join(filepath.Dir(path), "openssl")
	if action == "mcp" {
		if *apply || serve(root, ssl) != nil {
			return 2
		}
		return 0
	}
	tool := "pqc_" + strings.TrimPrefix(action, "pqc_")
	var r pqc.Report
	if action == "verify_application" {
		r, e = pqc.VerifyApplication(context.Background(), root, ssl, *profile)
		if e == nil && *before != "" {
			e = r.Compare(*before)
		}
	} else {
		r, e = pqc.Run(context.Background(), root, ssl, tool, *profile, *apply)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	if *asHTML {
		if r.HTML(os.Stdout) != nil {
			return 2
		}
	} else if *asJSON {
		if json.NewEncoder(os.Stdout).Encode(r) != nil {
			return 2
		}
	} else {
		fmt.Print(r.Text())
	}
	if r.Status == "failed" || r.Status == "blocked" || r.Status == "unverified" {
		return 1
	}
	return 0
}
func main() { os.Exit(run()) }
