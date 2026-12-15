package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	pqc "github.com/RQM-Technologies-dev/rqm-pqc"
)

const serverID = "post-quantum-cryptography"

var unsafeProfile = errors.New("host configuration unavailable, unsafe or changed")

type object map[string]json.RawMessage
type hostProfile struct {
	host, dir, file, cli, exe, name string
}

func profileFor(host, name string) (hostProfile, error) {
	var h hostProfile
	home, e := os.UserHomeDir()
	if e != nil || !filepath.IsAbs(home) || !validName.MatchString(name) {
		return h, invalid
	}
	h.exe, e = os.Executable()
	if e != nil || !filepath.IsAbs(h.exe) {
		return h, invalid
	}
	h.host, h.name = host, name
	h.dir = home
	switch host {
	case "codex":
		h.dir = filepath.Join(home, ".codex")
		if d := os.Getenv("CODEX_HOME"); d != "" {
			h.dir = d
		}
		h.file = filepath.Join(h.dir, "config.toml")
	case "claude":
		h.file = filepath.Join(home, ".claude.json")
		if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
			h.dir = d
			h.file = filepath.Join(d, ".claude.json")
		}
	case "cursor":
		h.dir = filepath.Join(home, ".cursor")
		h.file = filepath.Join(h.dir, "mcp.json")
	default:
		return h, invalid
	}
	if !filepath.IsAbs(h.dir) {
		return h, invalid
	}
	if host != "cursor" {
		h.cli, e = exec.LookPath(host)
		if e != nil || !filepath.IsAbs(h.cli) {
			return h, unsafeProfile
		}
	}
	return h, nil
}

// Reject ambiguous JSON documents. In particular, do not silently discard a
// duplicate server or settings block during a Cursor read/modify/write.
func decodeObject(data []byte) (object, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return unsafeProfile
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		if t != json.Delim('{') && t != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for d.More() {
			if t == json.Delim('{') {
				k, e := d.Token()
				s, ok := k.(string)
				if e != nil || !ok || seen[s] {
					return unsafeProfile
				}
				seen[s] = true
			}
			if e := walk(depth + 1); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	}
	var doc object
	if !utf8.Valid(data) || walk(0) != nil || json.Unmarshal(data, &doc) != nil || doc == nil {
		return nil, unsafeProfile
	}
	return doc, nil
}
func readProfile(h hostProfile) ([]byte, error) {
	info, e := os.Lstat(h.dir)
	if e != nil && !os.IsNotExist(e) || e == nil && (!info.IsDir() || info.Mode().Perm()&0022 != 0) {
		return nil, unsafeProfile
	}
	info, e = os.Lstat(h.file)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 || info.Mode().Perm()&0022 != 0 {
		return nil, unsafeProfile
	}
	f, e := os.Open(h.file)
	if e != nil {
		return nil, unsafeProfile
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(info, actual) {
		return nil, unsafeProfile
	}
	b, e := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if e != nil || len(b) > 4<<20 {
		return nil, unsafeProfile
	}
	return b, nil
}

func (h hostProfile) invoke(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.cli, args...)
	cmd.Dir, _ = os.UserHomeDir()
	cmd.Env = append(os.Environ(), "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")
	return cmd.CombinedOutput()
}
func (h hostProfile) args() []string { return []string{"mcp", "--binding", h.name} }
func (h hostProfile) current(data []byte) (json.RawMessage, error) {
	if h.host == "codex" {
		out, e := h.invoke("mcp", "get", "--json", serverID)
		if e != nil {
			if strings.TrimSpace(string(out)) == "Error: No MCP server named '"+serverID+"' found." {
				return nil, nil
			}
			return nil, unsafeProfile
		}
		doc, e := decodeObject(out)
		if e != nil || len(doc["transport"]) == 0 {
			return nil, unsafeProfile
		}
		return out, nil
	}
	if data == nil {
		return nil, nil
	}
	doc, e := decodeObject(data)
	if e != nil {
		return nil, e
	}
	raw, ok := doc["mcpServers"]
	if !ok {
		return nil, nil
	}
	entries, e := decodeObject(raw)
	if e != nil {
		return nil, e
	}
	return entries[serverID], nil
}
func (h hostProfile) matches(raw []byte) bool {
	var s struct {
		Command string
		Args    []string
		Type    string
	}
	if h.host == "codex" {
		var d struct {
			Transport json.RawMessage
			Enabled   bool
		}
		if json.Unmarshal(raw, &d) != nil || !d.Enabled {
			return false
		}
		raw = d.Transport
	}
	return json.Unmarshal(raw, &s) == nil && (s.Type == "" || s.Type == "stdio") && s.Command == h.exe && reflect.DeepEqual(s.Args, h.args())
}

func (h hostProfile) change(before []byte, remove bool) error {
	now, e := readProfile(h)
	if e != nil || !bytes.Equal(now, before) {
		return unsafeProfile
	}
	if h.host != "cursor" {
		args := []string{"mcp", "add"}
		if remove {
			args[1] = "remove"
		}
		if h.host == "claude" {
			args = append(args, "--scope", "user")
		}
		args = append(args, serverID)
		if !remove {
			args = append(args, "--", h.exe)
			args = append(args, h.args()...)
		}
		if _, e = h.invoke(args...); e != nil {
			return unsafeProfile
		}
		return nil
	}
	doc := object{}
	entries := object{}
	if before != nil {
		doc, e = decodeObject(before)
		if e != nil {
			return e
		}
		if b, ok := doc["mcpServers"]; ok {
			entries, e = decodeObject(b)
			if e != nil {
				return e
			}
		}
	}
	if remove {
		delete(entries, serverID)
	} else {
		entries[serverID], _ = json.Marshal(map[string]any{"command": h.exe, "args": h.args()})
	}
	doc["mcpServers"], _ = json.Marshal(entries)
	data, e := json.MarshalIndent(doc, "", "  ")
	if e != nil || len(data) >= 4<<20 {
		return unsafeProfile
	}
	if os.MkdirAll(h.dir, 0700) != nil {
		return unsafeProfile
	}
	f, e := os.CreateTemp(h.dir, ".rqm-*")
	if e != nil {
		return unsafeProfile
	}
	defer os.Remove(f.Name())
	_, e = f.Write(append(data, '\n'))
	if f.Close() != nil || e != nil {
		return unsafeProfile
	}
	now, e = readProfile(h)
	if e != nil || !bytes.Equal(now, before) {
		return unsafeProfile
	}
	return os.Rename(f.Name(), h.file)
}

// Receipts contain only a digest of this one entry. Never back up unrelated
// host secrets or remove a registration managed by someone else.
func (h hostProfile) receipt() (string, error) {
	p, e := bindingPath(h.name)
	if e != nil {
		return "", e
	}
	return filepath.Join(filepath.Dir(p), fmt.Sprintf(".host-%x", sha256.Sum256([]byte(h.file)))), nil
}
func digest(raw []byte) string {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (h hostProfile) manage(remove, apply bool) (string, error) {
	before, e := readProfile(h)
	if e != nil {
		return "", e
	}
	raw, e := h.current(before)
	if e != nil {
		return "", e
	}
	receipt, e := h.receipt()
	if e != nil {
		return "", e
	}
	if info, err := os.Lstat(filepath.Dir(receipt)); err == nil && (!info.IsDir() || info.Mode().Perm()&0077 != 0) {
		return "", unsafeProfile
	}
	if !remove {
		root, e := openBound(h.name)
		if e != nil {
			return "", invalid
		}
		root.Close()
	}
	if raw != nil && !h.matches(raw) {
		return "", unsafeProfile
	}
	if remove {
		if raw == nil {
			if info, err := os.Lstat(receipt); err == nil {
				if !info.Mode().IsRegular() || info.Size() != 64 || info.Mode().Perm()&0077 != 0 {
					return "", unsafeProfile
				}
				if !apply {
					return "preview • clear stale ownership receipt", nil
				}
				if os.Remove(receipt) != nil {
					return "", unsafeProfile
				}
			}
			return "already absent", nil
		}
		info, e := os.Lstat(receipt)
		if e != nil || !info.Mode().IsRegular() || info.Size() != 64 || info.Mode().Perm()&0077 != 0 {
			return "", unsafeProfile
		}
		b, e := os.ReadFile(receipt)
		if e != nil || string(b) != digest(raw) {
			return "", unsafeProfile
		}
	} else if raw != nil {
		return "already registered", nil
	}
	if !apply {
		if remove {
			return "preview • remove owned user MCP entry", nil
		}
		return "preview • add user MCP entry for this executable and named binding", nil
	}
	if !remove {
		// Reserve ownership before invoking a host. No receipts are created on preview.
		f, e := os.OpenFile(receipt, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return "", unsafeProfile
		}
		defer f.Close()
		saved := false
		defer func() {
			if !saved {
				os.Remove(receipt)
			}
		}()
		if e = h.change(before, false); e != nil {
			return "", e
		}
		now, e := readProfile(h)
		if e != nil {
			return "", e
		}
		installed, e := h.current(now)
		if e != nil || !h.matches(installed) {
			return "", unsafeProfile
		}
		if _, e = f.WriteString(digest(installed)); e != nil || f.Sync() != nil {
			return "", unsafeProfile
		}
		saved = true
		return "registered • restart the host and review any trust prompt", nil
	}
	if e = h.change(before, true); e != nil {
		return "", e
	}
	now, e := readProfile(h)
	if e != nil {
		return "", e
	}
	left, e := h.current(now)
	if e != nil || left != nil || os.Remove(receipt) != nil {
		return "", unsafeProfile
	}
	return "removed • restart the host", nil
}
func hostCommand(action string, args []string) int {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	host := fs.String("host", "", "codex, claude or cursor")
	name := fs.String("binding", "default", "authorized binding")
	apply := fs.Bool("apply", false, "confirm user profile edit")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !validName.MatchString(*name) || action == "doctor" && *apply {
		return 2
	}
	if action == "doctor" {
		root, e := openBound(*name)
		if e == nil {
			root.Close()
		}
		exe, _ := os.Executable()
		file, err := os.Lstat(filepath.Join(filepath.Dir(exe), "openssl"))
		ssl := err == nil && file.Mode().IsRegular() && file.Mode().Perm()&0111 != 0
		_, goErr := exec.LookPath("go")
		fmt.Printf("rqm-pqc %s • binding=%t • sibling OpenSSL executable=%t • Go on PATH=%t\n", pqc.Version, e == nil, ssl, goErr == nil)
		hosts := []string{"codex", "claude", "cursor"}
		if *host != "" {
			hosts = []string{*host}
		}
		ready := ssl && e == nil
		for _, id := range hosts {
			if id != "codex" && id != "claude" && id != "cursor" {
				return 2
			}
			h, err := profileFor(id, *name)
			status := "unavailable"
			if err == nil {
				b, err := readProfile(h)
				if err == nil {
					raw, err := h.current(b)
					if err == nil {
						status = "conflict"
						if raw == nil {
							status = "absent"
						} else if h.matches(raw) {
							status = "registered"
						}
					}
				}
			}
			fmt.Println(id, status)
			if *host != "" && status != "registered" {
				ready = false
			}
		}
		if !ready {
			return 1
		}
		return 0
	}
	if *host != "codex" && *host != "cursor" && *host != "claude" {
		return 2
	}
	h, e := profileFor(*host, *name)
	if e == nil {
		var msg string
		msg, e = h.manage(action == "uninstall-host", *apply)
		if e == nil {
			fmt.Println(h.host, serverID, "binding="+h.name, msg)
			return 0
		}
	}
	fmt.Fprintln(os.Stderr, "Registration blocked. Check host CLI, private profile, binding, conflicting entry and ownership. Inspect the host before retrying.")
	return 1
}
