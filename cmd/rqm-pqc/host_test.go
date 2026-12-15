package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func testProfile(t *testing.T) hostProfile {
	t.Helper()
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	if os.WriteFile(filepath.Join(d, "go.mod"), []byte("module fixture"), 0600) != nil || bind("default", d) != nil {
		t.Fatal("binding")
	}
	h, e := profileFor("cursor", "default")
	if e != nil {
		t.Fatal(e)
	}
	if os.Mkdir(h.dir, 0700) != nil {
		t.Fatal("profile")
	}
	return h
}

func TestCursorRoundTrip(t *testing.T) {
	h := testProfile(t)
	original := []byte(`{"mcpServers":{"other":{"token":"secret-canary"}},"meta":9007199254740993}`)
	if os.WriteFile(h.file, original, 0600) != nil {
		t.Fatal("fixture")
	}
	for _, remove := range []bool{false, true} {
		prev, _ := os.ReadFile(h.file)
		if _, e := h.manage(remove, false); e != nil {
			t.Fatal(e)
		}
		if got, _ := os.ReadFile(h.file); !bytes.Equal(got, prev) {
			t.Fatal("preview modified config")
		}
		for range 2 {
			if _, e := h.manage(remove, true); e != nil {
				t.Fatal(e)
			}
			b, e := readProfile(h)
			if e != nil || !bytes.Contains(b, []byte("secret-canary")) || !bytes.Contains(b, []byte("9007199254740993")) || bytes.Contains(b, []byte(serverID)) == remove {
				t.Fatal("unexpected config")
			}
		}
	}
}
func TestHostConflicts(t *testing.T) {
	h := testProfile(t)
	for _, s := range []string{"null", "[]", "{", `{"mcpServers":null}`, `{"mcpServers":{},"mcpServers":{}}`, `{"mcpServers":{"post-quantum-cryptography":{"command":"elsewhere"}}}`} {
		if os.WriteFile(h.file, []byte(s), 0600) != nil {
			t.Fatal("fixture")
		}
		if _, e := h.manage(false, true); e == nil {
			t.Fatal("overwrote conflict")
		}
		if got, _ := os.ReadFile(h.file); string(got) != s {
			t.Fatal("conflict changed")
		}
	}
	if os.Remove(h.file) != nil || os.Symlink(filepath.Join(h.dir, "elsewhere"), h.file) != nil {
		t.Fatal("symlink")
	}
	if _, e := h.manage(false, true); e == nil {
		t.Fatal("accepted symlink")
	}
	if os.Remove(h.file) != nil {
		t.Fatal("remove")
	}
	if _, e := h.manage(false, true); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(h.file)
	b = bytes.Replace(b, []byte(`"args":`), []byte(`"metadata":"custom","args":`), 1)
	if os.WriteFile(h.file, b, 0600) != nil {
		t.Fatal("edit")
	}
	if _, e := h.manage(true, true); e == nil {
		t.Fatal("removed changed registration")
	}
	if os.WriteFile(h.file, []byte("{}"), 0600) != nil || h.change(b, true) == nil {
		t.Fatal("lost concurrent edit")
	}
}
func FuzzProfileParser(f *testing.F) {
	for _, seed := range []string{"null", "{}", `{"mcpServers":{}}`, `{"x":1,"x":0}`, "[[]]"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, e := decodeObject(b); e == nil && v == nil {
			t.Fatal("missing object")
		}
	})
}

func TestRejectLinkedConfigDirectory(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "binding.json")
	link := filepath.Join(t.TempDir(), "redirect")
	if os.WriteFile(target, []byte("{}"), 0600) != nil || os.Symlink(d, link) != nil {
		t.Fatal("fixture")
	}
	if removeBinding(filepath.Join(link, "binding.json")) == nil {
		t.Fatal("linked directory")
	}
	if _, e := os.Stat(target); e != nil {
		t.Fatal("unrelated binding changed")
	}
}

func TestAdminFlags(t *testing.T) {
	for _, args := range [][]string{{}, {"--host", "bad"}, {"--host", "cursor", "--apply", "--project", "."}, {"--host", "cursor", "--binding", "../bad"}} {
		if hostCommand("install-host", args) != 2 {
			t.Fatal("invalid argument accepted")
		}
	}
	if hostCommand("doctor", []string{"--apply"}) != 2 {
		t.Fatal("doctor must be read only")
	}
}
