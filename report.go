package pqc

import (
	"html/template"
	"io"
	"strconv"
)

func (c Connection) HTTP() string {
	if c.HTTPStatus == 0 {
		return "—"
	}
	return strconv.Itoa(c.HTTPStatus)
}
func (r Report) HTML(w io.Writer) error { return page.Execute(w, r) }

var page = template.Must(template.New("evidence").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>RQM · Post-quantum verification</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f7fb;color:#10233f;font:16px/1.55 system-ui,sans-serif}
main{max-width:1100px;margin:auto;padding:36px 5%}header{border-bottom:3px solid #00b7ad;padding-bottom:16px;display:flex;align-items:center;justify-content:space-between}
strong{font-size:21px;letter-spacing:.1em}h1{line-height:1.1;font-size:clamp(26px,4vw,42px);letter-spacing:-.04em;margin:36px 0 16px}
h2{font-size:19px;margin-top:30px}section{padding:20px 24px;background:white;border:1px solid #d9e2ed;border-radius:14px;overflow:auto}
table{width:100%;text-align:left;border-collapse:collapse;font-size:14px}th,td{padding:12px 10px;border-bottom:1px solid #dfe6ee}
th{color:#425875}code,pre{overflow-wrap:anywhere;white-space:pre-wrap}small,footer{color:#475c72}footer{margin-top:32px;font-size:14px}
b{padding:6px 12px;border-radius:18px;background:#fce6b9;text-transform:uppercase;font-size:13px;letter-spacing:.04em}
.passed{color:#006252;background:#d1f7ee}.failed,.blocked{background:#ffe1e0;color:#932728}
@media print{main{padding:0}section{padding:0;overflow:visible}table{font-size:10px}th,td{padding:6px;overflow-wrap:anywhere}body{background:white}}
</style></head><body><main><header><strong>RQM</strong><span>Post-Quantum Cryptography · {{.Version}}</span></header>
<h1>Verification report</h1><p><b class="{{.Status}}">{{.Status}}</b> &nbsp; {{.Profile}} policy</p>
<p>{{.Scope}}</p>
{{if .Application}}<p>Application version<br><code>{{.Application}}</code><br>Application runtime · {{.AppGo}}</p>{{end}}
<small>Verifier runtime · {{.Go}} · {{.OpenSSL}}</small>
{{with .Inventory}}<h2>Go module inventory</h2><section>{{.Files}} active source files · {{.Skipped}} skipped · {{.TLSLiterals}} TLS configurations<br>
{{.DefaultGroups}} default · {{.ClassicalOnly}} classical only · {{.HybridGroups}} hybrid listed · {{.DynamicGroups}} dynamic · {{.InsecureFlags}} verification flags to review</section>{{end}}
{{if .Connections}}<h2>Observed connections</h2><section><table><thead><tr><th>Policy</th><th>Client</th>{{if .Before}}<th>Before</th>{{end}}<th>Observed</th><th>Group</th><th>Authentication</th><th>Cipher</th><th>HTTP</th></tr></thead>
<tbody>{{range $i,$c := .Connections}}<tr><td>{{.Profile}}</td><td>{{.Observed.Client}}</td>{{if $.Before}}<td>{{index $.Before $i}}</td>{{end}}<td>{{.Observed.Outcome}}</td><td>{{.Observed.Group}}</td><td>{{.Observed.Authentication}}</td><td>{{.Observed.Cipher}}</td><td>{{.HTTP}}</td></tr>{{end}}</tbody></table></section>{{end}}
{{if .FixtureChecks}}<h2>Ephemeral primitive checks</h2><ul>{{range .FixtureChecks}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Actions}}<h2>Next steps</h2><ul>{{range .Actions}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Proposal}}<h2>Proposed change</h2><section><pre>{{.Proposal}}</pre></section>{{end}}
<footer>Deployment, resumed sessions and application signing remain unverified. These observations do not establish certification or cryptographic module validation.</footer>
</main></body></html>`))
