package pqc

import (
	"bytes"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// MatchFile handles platform suffixes, Go release tags and //go:build without
// invoking the project's compiler, plugins, generators or module resolution.
func activeGo(name string, b []byte) (bool, error) {
	ctx := build.Default
	ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	ok, e := ctx.MatchFile(".", filepath.Base(name))
	if !ok || e != nil {
		return false, e
	}
	f, e := parser.ParseFile(token.NewFileSet(), "", b, parser.ImportsOnly|parser.ParseComments)
	if e != nil {
		return false, e
	}
	if ast.IsGenerated(f) {
		return false, nil
	}
	for _, imp := range f.Imports {
		if imp.Path.Value == `"C"` && !ctx.CgoEnabled {
			return false, nil
		}
	}
	return true, nil
}

func excludeDir(r *os.Root, name string, d fs.DirEntry) bool {
	if name == "." {
		return false
	}
	n := d.Name()
	if strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
		return true
	}
	switch n {
	case "vendor", "node_modules", "artifacts", "dist", "testdata":
		return true
	}
	_, e := r.Lstat(filepath.Join(name, "go.mod"))
	return !os.IsNotExist(e)
}

func classify(v *Inventory, lit *ast.CompositeLit, alias string) {
	for _, entry := range lit.Elts {
		kv, ok := entry.(*ast.KeyValueExpr)
		if !ok || ident(kv.Key) != "CurvePreferences" {
			continue
		}
		v.ExplicitGroupLists++
		list, ok := kv.Value.(*ast.CompositeLit)
		if !ok {
			v.DynamicGroups++
			return
		}
		if len(list.Elts) == 0 {
			v.DefaultGroups++
			return
		}
		for _, item := range list.Elts {
			switch {
			case selector(item, alias, "X25519MLKEM768"), selector(item, alias, "SecP256r1MLKEM768"), selector(item, alias, "SecP384r1MLKEM1024"):
				v.HybridGroups++
				return
			case selector(item, alias, "X25519"), selector(item, alias, "CurveP256"), selector(item, alias, "CurveP384"), selector(item, alias, "CurveP521"):
			default:
				v.DynamicGroups++
				return
			}
		}
		v.ClassicalOnly++
		return
	}
	v.DefaultGroups++
}
