package pqc

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
)

//go:embed integration/pqtls/probe.go
var fixture string

//go:embed integration/pqcrypto/evp.go
var adapter []byte

//go:embed integration/pqcrypto/evp_test.go
var adapterTests []byte

const target = "tls_config.go"
const regression = "rqm_pqc_test.go"
const library = "internal/pqcrypto/evp.go"

var unsupported = errors.New("use one supported ServerTLS or inline NewServer factory in the module root. For dynamic settings use verify_application on a trusted service")
var conflict = errors.New("destination is unsafe, changed or already contains different code")

type Inventory struct {
	DefaultGroups      int            `json:"default_groups"`
	ClassicalOnly      int            `json:"classical_only"`
	HybridGroups       int            `json:"hybrid_groups"`
	DynamicGroups      int            `json:"dynamic_groups"`
	Files              int            `json:"files"`
	Skipped            int            `json:"skipped"`
	Imports            map[string]int `json:"imports"`
	TLSLiterals        int            `json:"tls_literals"`
	ExplicitGroupLists int            `json:"explicit_group_lists"`
	InsecureFlags      int            `json:"insecure_skip_verify_fields"`
}

func read(r *os.Root, name string) ([]byte, error) {
	info, e := r.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, conflict
	}
	f, e := r.Open(name)
	if e != nil {
		return nil, conflict
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return nil, conflict
	}
	return b, nil
}
func inventory(r *os.Root) (Inventory, error) {
	v := Inventory{Imports: map[string]int{}}
	total, entries := 0, 0
	err := fs.WalkDir(r.FS(), ".", func(name string, d fs.DirEntry, e error) error {
		entries++
		if entries > 50000 || total > 64<<20 {
			return errors.New("inventory too large")
		}
		if e != nil {
			v.Skipped++
			return nil
		}
		if d.IsDir() {
			if excludeDir(r, name, d) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		b, e := read(r, name)
		if e != nil {
			v.Skipped++
			return nil
		}
		total += len(b)
		active, err := activeGo(name, b)
		if err != nil {
			v.Skipped++
			return nil
		}
		if !active {
			return nil
		}
		f, e := parser.ParseFile(token.NewFileSet(), "", b, parser.SkipObjectResolution)
		if e != nil {
			v.Skipped++
			return nil
		}
		v.Files++
		alias := ""
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			switch p {
			case "crypto/rsa", "crypto/ed25519", "crypto/ecdsa", "crypto/ecdh", "crypto/x509", "crypto/tls", "crypto/mlkem", "crypto/mldsa", "crypto/aes", "golang.org/x/crypto/ssh", "github.com/cloudflare/circl", "crypto/cipher":
				v.Imports[p]++
				if p == "crypto/tls" {
					alias = "tls"
					if imp.Name != nil {
						alias = imp.Name.Name
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || !selector(lit.Type, alias, "Config") {
				return true
			}
			v.TLSLiterals++
			classify(&v, lit, alias)
			for _, x := range lit.Elts {
				if kv, ok := x.(*ast.KeyValueExpr); ok {
					switch ident(kv.Key) {
					case "InsecureSkipVerify":
						if ident(kv.Value) != "false" {
							v.InsecureFlags++
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		return v, errors.New("inventory incomplete or exceeded scan budget")
	}
	return v, nil
}
func ident(x ast.Expr) string {
	if i, ok := x.(*ast.Ident); ok {
		return i.Name
	}
	return ""
}
func selector(x ast.Expr, pkg, name string) bool {
	s, ok := x.(*ast.SelectorExpr)
	return ok && pkg != "" && ident(s.X) == pkg && s.Sel.Name == name
}

type factory struct {
	raw         []byte
	start, end  int
	pkg         string
	name, alias string
	retained    []string
	inline      bool
	cfg         *tls.Config
}

// Select only a unique, unconditional factory. Never execute project code.
func inspect(r *os.Root) (factory, error) {
	entries, e := fs.ReadDir(r.FS(), ".")
	if e != nil {
		return factory{}, unsupported
	}
	var match factory
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		b, e := read(r, name)
		total += len(b)
		if e != nil || total > 64<<20 {
			return factory{}, unsupported
		}
		active, e := activeGo(name, b)
		if e != nil {
			return factory{}, unsupported
		}
		if !active || (!bytes.Contains(b, []byte("ServerTLS")) && !bytes.Contains(b, []byte("NewServer"))) {
			continue
		}
		fset := token.NewFileSet()
		f, e := parser.ParseFile(fset, name, b, parser.ParseComments|parser.SkipObjectResolution)
		if e != nil {
			return factory{}, unsupported
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || (fn.Name.Name != "ServerTLS" && fn.Name.Name != "NewServer") || fn.Recv != nil {
				continue
			}
			if fn.Name.Name == "NewServer" && !hasInlineTLS(fn) {
				continue
			}
			if match.name != "" || ast.IsGenerated(f) {
				return factory{}, unsupported
			}
			match, e = parseFactory(name, b, fset, f, fn)
			if e != nil {
				return factory{}, e
			}
		}
	}
	if match.name == "" {
		return factory{}, unsupported
	}
	return match, nil
}

func hasInlineTLS(fn *ast.FuncDecl) bool {
	if fn.Body == nil {
		return false
	}
	inline := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if kv, ok := n.(*ast.KeyValueExpr); ok && ident(kv.Key) == "TLSConfig" {
			if _, ok := kv.Value.(*ast.UnaryExpr); ok {
				inline = true
			}
		}
		return true
	})
	return inline
}

func parseFactory(name string, b []byte, fs *token.FileSet, f *ast.File, fn *ast.FuncDecl) (factory, error) {
	var bad factory
	httpAlias := ""
	alias := ""
	for _, imp := range f.Imports {
		if imp.Path.Value == `"net/http"` {
			httpAlias = "http"
			if imp.Name != nil {
				httpAlias = imp.Name.Name
			}
		}
		if imp.Path.Value == `"crypto/tls"` {
			alias = "tls"
			if imp.Name != nil {
				alias = imp.Name.Name
			}
		}
	}
	if alias == "" || alias == "." || alias == "_" {
		return bad, unsupported
	}
	var retained []string
	if fn.Type.Params.NumFields() != 0 || fn.Type.TypeParams != nil || fn.Body == nil || len(fn.Body.List) == 0 || fn.Type.Results.NumFields() != 1 {
		return bad, unsupported
	}
	result, ok := fn.Type.Results.List[0].Type.(*ast.StarExpr)
	inline := fn.Name.Name == "NewServer"
	if !ok || (!inline && !selector(result.X, alias, "Config")) || (inline && !selector(result.X, httpAlias, "Server")) {
		return bad, unsupported
	}
	returns := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			returns++
		}
		return true
	})
	if returns != 1 {
		return bad, unsupported
	}
	ret, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return bad, unsupported
	}
	u, ok := ret.Results[0].(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return bad, unsupported
	}
	lit, ok := u.X.(*ast.CompositeLit)
	if ok && inline && selector(lit.Type, httpAlias, "Server") {
		var nested *ast.UnaryExpr
		for _, prop := range lit.Elts {
			if kv, ok := prop.(*ast.KeyValueExpr); ok && ident(kv.Key) == "TLSConfig" {
				if nested != nil {
					return bad, unsupported
				}
				nested, _ = kv.Value.(*ast.UnaryExpr)
			}
		}
		if nested == nil || nested.Op != token.AND {
			return bad, unsupported
		}
		u = nested
		lit, ok = u.X.(*ast.CompositeLit)
	}
	if !ok || !selector(lit.Type, alias, "Config") {
		return bad, unsupported
	}
	for _, c := range f.Comments {
		if c.Pos() >= u.Pos() && c.Pos() <= lit.End() {
			return bad, unsupported
		}
	}
	cfg := &tls.Config{}
	seen := map[string]bool{}
	for _, x := range lit.Elts {
		kv, ok := x.(*ast.KeyValueExpr)
		if !ok || seen[ident(kv.Key)] {
			return bad, unsupported
		}
		seen[ident(kv.Key)] = true
		switch ident(kv.Key) {
		case "MinVersion":
			if !selector(kv.Value, alias, "VersionTLS13") {
				return bad, unsupported
			}
			cfg.MinVersion = tls.VersionTLS13
		case "MaxVersion":
			if !selector(kv.Value, alias, "VersionTLS13") {
				return bad, unsupported
			}
			cfg.MaxVersion = tls.VersionTLS13
			retained = append(retained, string(b[fs.Position(kv.Pos()).Offset:fs.Position(kv.End()).Offset]))
		case "NextProtos":
			list, ok := kv.Value.(*ast.CompositeLit)
			if !ok {
				return bad, unsupported
			}
			arr, ok := list.Type.(*ast.ArrayType)
			if !ok || arr.Len != nil || ident(arr.Elt) != "string" {
				return bad, unsupported
			}
			for _, x := range list.Elts {
				lit, ok := x.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return bad, unsupported
				}
			}
			retained = append(retained, string(b[fs.Position(kv.Pos()).Offset:fs.Position(kv.End()).Offset]))
		case "SessionTicketsDisabled":
			if ident(kv.Value) != "true" {
				return bad, unsupported
			}
			cfg.SessionTicketsDisabled = true
		case "CurvePreferences":
			list, ok := kv.Value.(*ast.CompositeLit)
			if !ok {
				return bad, unsupported
			}
			arr, ok := list.Type.(*ast.ArrayType)
			if !ok || arr.Len != nil || !selector(arr.Elt, alias, "CurveID") {
				return bad, unsupported
			}
			for _, v := range list.Elts {
				switch {
				case selector(v, alias, "X25519"):
					cfg.CurvePreferences = append(cfg.CurvePreferences, tls.X25519)
				case selector(v, alias, "X25519MLKEM768"):
					cfg.CurvePreferences = append(cfg.CurvePreferences, tls.X25519MLKEM768)
				default:
					return bad, unsupported
				}
			}
		default:
			return bad, unsupported
		}
	}
	if cfg.MinVersion == 0 {
		return bad, unsupported
	}
	return factory{inline: inline, raw: b, start: fs.Position(u.Pos()).Offset, end: fs.Position(lit.End()).Offset, pkg: f.Name.Name, cfg: cfg, name: name, alias: alias, retained: retained}, nil
}

func proposal(strict bool) string {
	groups := "tls.X25519MLKEM768"
	if !strict {
		groups += ", tls.X25519"
	}
	return "&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{" + groups + "}, SessionTicketsDisabled: true}"
}

func testCode(pkg string, strict, inline bool) ([]byte, error) {
	code := strings.Replace(fixture, "package pqtls", "package "+pkg, 1)
	code = strings.Replace(code, "import (", "import (\n\"testing\"\n", 1)
	code = strings.NewReplacer("Observation", "rqmObservation", "Qualified", "rqmQualified", "ReferenceProfile", "rqmReferenceProfile", "Probe", "rqmProbe").Replace(code)
	code += fmt.Sprintf(`
func TestRQMPostQuantum(t *testing.T){
 cfg:=ServerTLS()
 if cfg==nil || cfg.MinVersion!=tls.VersionTLS13 || !cfg.SessionTicketsDisabled {t.Fatal("unexpected TLS policy")}
 for _,legacy:=range []bool{false,true}{
   want:="hybrid"; if legacy { want="classical"; if %t {want="rejected"} }
   o,err:=rqmProbe(t.Context(),cfg,os.Getenv("RQM_PQC_OPENSSL"),legacy)
   t.Logf("loopback client=%%s outcome=%%s group=%%s authentication=%%s cipher=%%s",o.Client,o.Outcome,o.Group,o.Authentication,o.Cipher)
   if err!=nil||o.Outcome!=want{t.Fatal("TLS regression or test setup failure",err)}
 }
}
`, strict)
	if inline {
		code = strings.Replace(code, "cfg:=ServerTLS()", "cfg:=NewServer().TLSConfig", 1)
	}
	return format.Source([]byte(code))
}
func create(r *os.Root, name string, data []byte) (bool, error) {
	f, e := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		if old, e := read(r, name); e == nil && bytes.Equal(old, data) {
			return false, nil
		}
		return false, conflict
	}
	_, e = f.Write(data)
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		r.Remove(name)
		return false, conflict
	}
	return true, nil
}
func applyTLS(r *os.Root, f factory, strict bool) error {
	if !strict && !slices.Contains(f.cfg.CurvePreferences, tls.X25519) {
		return errors.New("refusing to add classical fallback to a hybrid-only configuration")
	}
	replacement := strings.ReplaceAll(proposal(strict), "tls.", f.alias+".")
	if len(f.retained) > 0 {
		replacement = strings.TrimSuffix(replacement, "}") + ", " + strings.Join(f.retained, ", ") + "}"
	}
	b := bytes.Join([][]byte{f.raw[:f.start], []byte(replacement), f.raw[f.end:]}, nil)
	b, e := format.Source(b)
	if e != nil {
		return unsupported
	}
	test, e := testCode(f.pkg, strict, f.inline)
	if e != nil {
		return unsupported
	}
	created, e := create(r, regression, test)
	if e != nil {
		return e
	}
	success := false
	defer func() {
		if created && !success {
			r.Remove(regression)
		}
	}()
	tmp := ".rqm-" + rand.Text()
	if ok, e := create(r, tmp, b); e != nil || !ok {
		return conflict
	}
	defer r.Remove(tmp)
	info, e := r.Lstat(f.name)
	if e != nil || r.Chmod(tmp, info.Mode().Perm()) != nil {
		return conflict
	}
	now, e := read(r, f.name)
	if e != nil || !bytes.Equal(now, f.raw) {
		return conflict
	}
	if !bytes.Equal(b, now) && r.Rename(tmp, f.name) != nil {
		return conflict
	}
	success = true
	return nil
}
func generate(r *os.Root) error {
	for _, dir := range []string{"internal", "internal/pqcrypto"} {
		if e := r.Mkdir(dir, 0700); e != nil && !errors.Is(e, fs.ErrExist) {
			return conflict
		}
		if i, e := r.Lstat(dir); e != nil || !i.IsDir() {
			return conflict
		}
	}
	added, e := create(r, library, adapter)
	if e != nil {
		return e
	}
	_, e = create(r, "internal/pqcrypto/evp_test.go", adapterTests)
	if e != nil && added {
		r.Remove(library)
	}
	return e
}
