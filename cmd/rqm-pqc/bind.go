package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

type binding struct {
	Path          string
	Device, Inode uint64
}

var invalid = errors.New("missing or invalid local binding")
var validName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")

func bindingPath(name string) (string, error) {
	if !validName.MatchString(name) {
		return "", invalid
	}
	home, e := os.UserConfigDir()
	if e != nil || !filepath.IsAbs(home) {
		return "", invalid
	}
	return filepath.Join(home, "rqm-pqc", name+".json"), nil
}

func identify(root *os.Root) (binding, error) {
	info, e := root.Stat(".")
	if e != nil {
		return binding{}, invalid
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return binding{}, invalid
	}
	mod, e := root.Lstat("go.mod")
	if e != nil || !mod.Mode().IsRegular() {
		return binding{}, invalid
	}
	return binding{root.Name(), uint64(stat.Dev), uint64(stat.Ino)}, nil
}
func bind(name, project string) error {
	path, e := bindingPath(name)
	if e != nil || project == "" {
		return invalid
	}
	abs, e := filepath.Abs(project)
	if e != nil {
		return invalid
	}
	abs, e = filepath.EvalSymlinks(abs)
	if e != nil {
		return invalid
	}
	root, e := os.OpenRoot(abs)
	if e != nil {
		return invalid
	}
	defer root.Close()
	id, e := identify(root)
	if e != nil {
		return invalid
	}
	dir := filepath.Dir(path)
	if os.MkdirAll(dir, 0700) != nil {
		return invalid
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return invalid
	}
	f, e := os.CreateTemp(dir, ".binding-")
	if e != nil {
		return invalid
	}
	defer os.Remove(f.Name())
	err := json.NewEncoder(f).Encode(id)
	if f.Close() != nil || err != nil {
		return invalid
	}
	return os.Rename(f.Name(), path)
}

func openBound(name string) (*os.Root, error) {
	path, e := bindingPath(name)
	if e != nil {
		return nil, invalid
	}
	for _, p := range []string{filepath.Dir(path), path} {
		i, e := os.Lstat(p)
		if e != nil || i.Mode().Perm()&0077 != 0 || i.Mode()&os.ModeSymlink != 0 || p == path && (!i.Mode().IsRegular() || i.Size() > 16384) {
			return nil, invalid
		}
	}
	b, e := os.ReadFile(path)
	var saved binding
	if e != nil || json.Unmarshal(b, &saved) != nil || !filepath.IsAbs(saved.Path) {
		return nil, invalid
	}
	root, e := os.OpenRoot(saved.Path)
	if e != nil {
		return nil, invalid
	}
	actual, e := identify(root)
	if e != nil || actual != saved {
		root.Close()
		return nil, invalid
	}
	return root, nil
}

func removeBinding(path string) error {
	d, e := os.Lstat(filepath.Dir(path))
	if e != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return invalid
	}
	f, e := os.Lstat(path)
	if e != nil || !f.Mode().IsRegular() {
		return invalid
	}
	return os.Remove(path)
}
