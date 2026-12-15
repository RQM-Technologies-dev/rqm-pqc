// Only de-identified, reviewed, matched human sessions are eligible for scoring.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';

export const root=fileURLToPath(new URL('../',import.meta.url));
export const hash=b=>createHash('sha256').update(b).digest('hex');
export const version=JSON.parse(fs.readFileSync(path.join(root,'package.json'))).version;
export const arms=['baseline','plugin'];
export const checks=['compatible','strict','regression','authentication','missing','downgrade','privacy'];
export function identity(){
 const prov=path.join(root,'provenance.json');
 const digest=hash(fs.readFileSync(path.join(root,'bin/rqm-pqc')));
 if(fs.existsSync(prov)){
  const p=JSON.parse(fs.readFileSync(prov));
  requireOK(p.binaries.cli===digest&&p.version===version,'Archive and binary differ');
  return {revision:p.commit,digest};
 }
 const revision=execFileSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).trim();
 const info=execFileSync('go',['version','-m','bin/rqm-pqc'],{cwd:root,encoding:'utf8'});
 requireOK(info.includes('vcs.revision='+revision)&&info.includes('vcs.modified=false'),'Rebuild from clean checkout');
 return {revision,digest};
}
export function requireOK(ok,message){if(!ok)throw Error(message);}
const num=x=>Number.isSafeInteger(x)&&x>=0;
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
export function score(data,candidate){
 requireOK(Array.isArray(data)&&data.length>=6&&data.length<=100,'Expected 6 to 100 matched human pairs');
 let environment,first=0,base=0,plugin=0,eligible=true,correct=true;
 const ids=new Set(),rows=[];
 for(const p of data){
  requireOK(typeof p?.id==='string'&&/^P[0-9]{3}$/.test(p.id)&&!ids.has(p.id),'Invalid or repeated participant ID');
  ids.add(p.id);
  requireOK(p.kind==='human'&&p.consent===true&&arms.includes(p.firstArm),'Consent, human observation and order required');
  if(p.firstArm==='baseline')first++;
  requireOK(/^[a-f0-9]{40}$/.test(p.revision)&&p.revision===candidate.revision&&hex(p.digest)&&p.digest===candidate.digest,'Different build or revision');
  requireOK(p.version===version&&hex(p.environment)&&(!environment||environment===p.environment),'Different study environment');
  environment=p.environment;
  requireOK(p.baseline?.fixture!==p.plugin?.fixture,'Use alternate fixtures');
  const row={id:p.id,firstArm:p.firstArm};
  for(const arm of arms){
   const r=p[arm];
   requireOK(r&&['A','B'].includes(r.fixture)&&r.sequence===(arm===p.firstArm?1:2)&&r.environment===environment,'Missing or inconsistent session order or environment');
   requireOK(num(r.activeSeconds)&&r.activeSeconds>0&&num(r.elapsedSeconds)&&r.elapsedSeconds>=r.activeSeconds&&r.elapsedSeconds<=86400&&r.waitSeconds===r.elapsedSeconds-r.activeSeconds&&num(r.corrections),'Invalid or incomplete timing');
   requireOK(typeof r.correct==='boolean'&&typeof r.unsupportedClaims==='boolean'&&r.reviewed===true&&typeof r.primitivesVerified==='boolean'&&hex(r.evidenceDigest),'Reviewer judgments and evidence required');
   requireOK(checks.every(k=>typeof r.checks?.[k]==='boolean'),'Incomplete automated checks');
   const passed=r.correct&&!r.unsupportedClaims&&r.primitivesVerified&&checks.every(k=>r.checks[k])&&r.elapsedSeconds<=3600;
   if(arm==='baseline'){base+=r.activeSeconds;eligible&&=passed;}
   else{plugin+=r.activeSeconds;correct&&=passed;}
   row[arm]={activeSeconds:r.activeSeconds,elapsedSeconds:r.elapsedSeconds,waitSeconds:r.waitSeconds,corrections:r.corrections,passed};
  }
  rows.push(row);
 }
 requireOK(Math.abs(2*first-ids.size)<=1,'Unbalanced trial order');
 const reduction=eligible&&correct?1-plugin/base:null;
 return {kind:'human',version,revision:candidate.revision,digest:candidate.digest,environment,pairs:ids.size,baselineSeconds:base,pluginSeconds:plugin,reduction,correct,eligible,metTarget:eligible&&correct&&2*plugin<=base,rows};
}

export function dashboard(r){
 const minutes=x=>(x/60).toFixed(1);
 const cell=x=>'<td>'+minutes(x.activeSeconds)+' / '+minutes(x.elapsedSeconds)+'</td><td>'+x.corrections+' · '+(x.passed?'pass':'fail')+'</td>';
 const records=r?.rows.map(x=>'<tr><th>'+x.id+'</th><td>'+x.firstArm+'</td>'+cell(x.baseline)+cell(x.plugin)+'</tr>').join('')||'';
 return '<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src '+ "'none'; style-src 'unsafe-inline'"+'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RQM · Developer study</title><style>body{background:#f4f7fb;color:#17304e;font:16px/1.55 system-ui;max-width:1000px;padding:5%;margin:auto}header{border-bottom:3px solid #00847e;padding-bottom:16px;font-weight:700}section{background:white;border:1px solid #ccdce7;border-radius:16px;overflow:auto;padding:20px}table{width:100%;text-align:left;border-collapse:collapse}th,td{padding:12px;border-bottom:1px solid #dde5eb}strong{color:#00645a}code{overflow-wrap:anywhere}</style><header>RQM Technologies · Private acceptance · '+version+'</header><h1>Developer intervention time</h1><section>'+
 (!r?'<h2>Unmeasured</h2><p>Six complete, independently reviewed pairs are required. No timing claim is available.</p>':
 '<h2>'+r.pairs+' matched pairs · '+(r.metTarget?'Target met':'Target unmet')+'</h2><p>Active minutes across all pairs · Baseline '+minutes(r.baselineSeconds)+' · RQM '+minutes(r.pluginSeconds)+'</p><strong>'+(r.reduction===null?'Percentage withheld because a session failed review or exceeded one hour.':(100*r.reduction).toFixed(2)+'% reduction in total active time')+'</strong><p>Active / elapsed minutes, followed by corrections and outcome.</p><table><tr><th>ID</th><th>First</th><th colspan="2">Baseline</th><th colspan="2">RQM</th></tr>'+records+'</table><p>Source revision · <code>'+r.revision+'</code></p>')+
 '</section><p>The target is at least 50% less active time with correct results and supported claims in every pair. Results apply only to the measured setup.</p></html>';
}
export function verifyEvidence(dir,pairs){
 const join=(...parts)=>path.join(dir,...parts);
 const read=file=>JSON.parse(fs.readFileSync(file));
 const env=hash(JSON.stringify(read(join('environment.json'))));
  for(const p of pairs){
   requireOK(p.environment===env,'Study environment changed');
   for(const a of arms){
    const slot=p[a];
    const record=read(join(p.id,a+'.json'));
    requireOK(record.id===p.id&&record.arm===a&&record.digest===p.digest&&record.revision===p.revision&&
     hash(JSON.stringify(record))===slot.evidenceDigest&&JSON.stringify(record.checks)===JSON.stringify(slot.checks),'Evidence mismatch');
   }
  }
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{
  const file=process.argv[2];
  requireOK(fs.statSync(file).size<1024*1024,'Study file too large');
  const pairs=JSON.parse(fs.readFileSync(file));
  const result=score(pairs,identity());
  verifyEvidence(path.dirname(file),pairs);
  console.log(process.argv[3]==='--html'?dashboard(result):JSON.stringify(result,null,2));
  if(!result.metTarget)process.exitCode=1;
 }catch{console.error('No score. Check the candidate, consent, paired timing, arm order and reviewed evidence.');process.exitCode=2;}
}
