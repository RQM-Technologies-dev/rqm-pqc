package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBinding(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	first := filepath.Join(d, "with spaces")
	second := filepath.Join(d, "second")
	for _, p := range []string{first, second} {
		if os.Mkdir(p, 0700) != nil || os.WriteFile(filepath.Join(p, "go.mod"), []byte("module example.com/x"), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	if bind("../bad", first) == nil || bind("missing", d) == nil || bind("default", first) != nil {
		t.Fatal("binding validation")
	}
	a, e := openBound("default")
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if bind("default", second) != nil {
		t.Fatal("rebind")
	}
	b, e := openBound("default")
	if e != nil || a.Name() == b.Name() {
		t.Fatal("session isolation")
	}
	b.Close()
	if os.Rename(second, second+"-old") != nil || os.Rename(first, second) != nil {
		t.Fatal("rename")
	}
	if _, e := openBound("default"); e == nil {
		t.Fatal("replaced directory")
	}
	if bind("default", second) != nil {
		t.Fatal("bind")
	}
	p, _ := bindingPath("default")
	os.Chmod(p, 0644)
	if _, e := openBound("default"); e == nil {
		t.Fatal("public binding")
	}
}
