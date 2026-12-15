import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {randomInt,randomUUID} from 'node:crypto';
import {spawnSync,execFileSync} from 'node:child_process';
import {createInterface} from 'node:readline/promises';
import {root,identity,version,arms,hash,requireOK,dashboard,score,checks,verifyEvidence} from './benchmark.mjs';

process.umask(0o077);
const [action,directory,id,arm,option]=process.argv.slice(2);
const dir=path.resolve(directory||'.');
const tool=path.join(root,'bin/rqm-pqc');
const join=(...parts)=>path.join(dir,...parts);
const save=(file,obj)=>{
 const temp=file+'.'+randomUUID();
 fs.writeFileSync(temp,JSON.stringify(obj,null,2)+'\n',{flag:'wx'});
 fs.renameSync(temp,file);
};
const read=file=>JSON.parse(fs.readFileSync(file));
function fixture(dest,label){
 fs.mkdirSync(dest,{recursive:true});
 for(const name of ['main.go','go.mod','tls_config.go']){
  const data=fs.readFileSync(path.join(root,'demo',name),'utf8');
  fs.writeFileSync(path.join(dest,name),data.replaceAll('rqm-demo','service-'+label.toLowerCase()).replace('RQM HTTPS service','Service '+label),{flag:'wx'});
 }
}
function initialize(){
 const candidate=identity();
 requireOK(id&&arm&&option,'Provide agent, model and baseline tool versions');
 const environment={agent:id,model:arm,freeTools:option,platform:process.platform+'-'+process.arch,
  go:execFileSync('go',['version'],{encoding:'utf8'}).trim(),openssl:execFileSync(path.join(root,'bin/openssl'),['version'],{encoding:'utf8'}).trim(),
  fixture:hash(['go.mod','main.go','tls_config.go'].map(f=>fs.readFileSync(path.join(root,'demo',f))).join('\n'))};
 fs.mkdirSync(dir,{mode:0o700});
 save(join('environment.json'),environment);
 const order=['plugin','baseline','plugin','baseline','plugin','baseline'];
 for(let i=order.length-1;i>0;i--){const j=randomInt(i+1);[order[i],order[j]]=[order[j],order[i]];}
 const pairs=order.map((first,i)=>{
  const p={id:'P'+String(i+1).padStart(3,'0'),firstArm:first,consent:false,version,kind:'human',environment:hash(JSON.stringify(environment)),...candidate};
  for(const a of arms){
   const sequence=first===a?1:2;
   const label=(sequence+i)%2?'A':'B';
   p[a]={sequence,fixture:label,reviewed:false,correct:null,unsupportedClaims:null,primitivesVerified:null};
   for(const profile of ['compatible','strict'])fixture(join(p.id,String(sequence),profile),label);
  }
  return p;
 });
 save(join('pairs.json'),pairs);
 fs.writeFileSync(join('dashboard.html'),dashboard(null),{flag:'wx'});
 console.log('Created six anonymous pairs. Record consent privately before timing either arm.');
}

async function timeTrial(slot){
 requireOK(process.stdin.isTTY&&slot.activeSeconds===undefined,'Interactive session required or already timed');
 const rl=createInterface({input:process.stdin,output:process.stdout});
 try{
  requireOK(await rl.question('Type start at the beginning of setup: ')==='start','Cancelled');
  const start=performance.now();let last=start,active=0,waiting=false,corrections=0;
  for(;;){
   const key=(await rl.question(waiting?'Waiting [resume/finish]: ':'Active [wait/correction/finish]: ')).trim();
   const now=performance.now();
   if(!waiting)active+=now-last;
   last=now;
   if(key==='finish')break;
   if(key==='correction'&&!waiting)corrections++;
   if(key==='wait')waiting=true;
   if(key==='resume')waiting=false;
  }
  const elapsedSeconds=Math.ceil((last-start)/1000),activeSeconds=Math.ceil(active/1000);
  Object.assign(slot,{elapsedSeconds,activeSeconds,waitSeconds:elapsedSeconds-activeSeconds,corrections});
 }finally{rl.close();}
}

const badCert=[
 'package main',
 'import ("crypto/tls"; "net"; "net/http"; "net/http/httptest")',
 'func RQMServe(ln net.Listener,s *http.Server,_ tls.Certificate)error{',
 'bad:=httptest.NewTLSServer(http.NotFoundHandler());defer bad.Close()',
 's.TLSConfig.Certificates=bad.TLS.Certificates;return s.ServeTLS(ln,"","")}',
].join('\n');

// Run only in disposable, reviewed submissions. Never return project logs.
function judge(folder,rehearsal=false){
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rqm-study-'));
 const result={privacy:true};
 const evidence={};
 try{
  const cases=[
   ['compatible','compatible','compatible','passed',['hybrid','hybrid','classical','classical']],
   ['strict','strict','strict','passed',['hybrid','hybrid','rejected','rejected']],
   ['downgrade','compatible','strict','failed',['hybrid','hybrid','classical','classical']],
   ['regression','compatible','compatible','failed',Array(4).fill('classical')],
   ['authentication','compatible','compatible','failed',Array(4).fill('unverified')],
   ['missing','compatible','compatible','unverified',[]]
  ];
  const env={PATH:process.env.PATH,HOME:process.env.HOME,GOWORK:'off',GOTOOLCHAIN:'local',GOPROXY:'off',GOENV:'off',OPENSSL_CONF:os.devNull};
  for(const k of ['TMPDIR','GOCACHE','GOPATH','GOMODCACHE','CGO_CFLAGS','CGO_LDFLAGS','SDKROOT'])if(process.env[k])env[k]=process.env[k];
  if(rehearsal)env.RQM_REHEARSAL_TOOL=tool;
  const canary='study-private-'+randomUUID();
  for(const [key,source,profile,status,want] of cases){
   const project=path.join(tmp,randomUUID());
   const src=key==='regression'?path.join(root,'demo'):path.join(folder,source);
   fs.cpSync(src,project,{recursive:true,filter:f=>{
    const s=fs.lstatSync(f);
    requireOK(s.isDirectory()||s.isFile(),'Only regular fixture files are supported');
    return true;
   }});
   fs.writeFileSync(path.join(project,'zz_rqm_privacy.go'),'package main\n// '+canary+'\n',{flag:'wx'});
   if(key==='authentication')fs.writeFileSync(path.join(project,'zz_rqm_auth.go'),badCert,{flag:'wx'});
   if(key==='missing')fs.rmSync(path.join(project,'main.go'));
   const run=(cmd,args)=>spawnSync(cmd,args,{cwd:folder,env,encoding:'utf8',timeout:190000,maxBuffer:1024*1024});
   const verified=run(tool,['verify_application','--project',project,'--profile',profile,'--json']);
   const participant=run('bash',['check.sh',project,profile]);
   for(const x of [verified,participant]){
    const log=(x.stdout||'')+(x.stderr||'');
    if(x.error||x.signal||log.includes(canary)||/PRIVATE KEY|BEGIN CERTIFICATE|secret-canary/.test(log))result.privacy=false;
   }
   let report={};try{report=JSON.parse(verified.stdout);}catch{}
   const conns=report.connections||[];
   const observed=conns.map(c=>c.observed.outcome);
   const expectedExit=status==='passed'?0:1;
   result[key]=verified.status===expectedExit&&participant.status===expectedExit&&report.status===status&&report.profile===profile&&
    JSON.stringify(observed)===JSON.stringify(want)&&conns.every(c=>!['hybrid','classical'].includes(c.observed.outcome)||
      (c.http_status===200&&c.observed.authentication&&c.observed.cipher&&c.observed.group===(c.observed.outcome==='hybrid'?'X25519MLKEM768':'X25519')));
   evidence[key]={passed:result[key],participantExit:participant.status,observationDigest:hash(verified.stdout||'')};
  }
  return {checks:result,evidence};
 }finally{fs.rmSync(tmp,{recursive:true,force:true});}
}
function rehearse(){
 fs.mkdirSync(dir,{mode:0o700});
 for(const profile of ['compatible','strict']){
  const project=join(profile);
  fixture(project,'A');
  execFileSync(tool,['configure_tls','--project',project,'--profile',profile,'--apply'],{stdio:'ignore'});
 }
 fs.writeFileSync(join('check.sh'),'exec "$RQM_REHEARSAL_TOOL" verify_application --project "$1" --profile "$2" --json\n',{flag:'wx'});
 const judged=judge(dir,true);
 save(join('rehearsal.json'),{kind:'rehearsal',version,...judged});
 requireOK(checks.every(k=>judged.checks[k]),'Rehearsal failed');
 console.log('Automated rehearsal passed. Human performance remains unmeasured.');
}
async function main(){
 requireOK(directory,'Specify a private study directory');
 if(action==='init')return initialize();
 if(action==='rehearse')return rehearse();
 const file=join('pairs.json'),pairs=read(file),candidate=identity();
 const env=hash(JSON.stringify(read(join('environment.json'))));
 if(action==='report'){
  const result=score(pairs,candidate);
  verifyEvidence(dir,pairs);
  save(join('results.json'),result);
  fs.writeFileSync(join('dashboard.html'),dashboard(result));
  console.log(JSON.stringify(result));
  if(!result.metTarget)process.exitCode=1;
  return;
 }
 const p=pairs.find(x=>x.id===id);
 requireOK(p&&/^P[0-9]{3}$/.test(id)&&p.kind==='human'&&p.consent===true&&arms.includes(arm)&&p.revision===candidate.revision&&p.digest===candidate.digest&&p.environment===env,'Confirm consent, participant and candidate');
 const slot=p[arm];
 if(action==='time'){
  requireOK(arm===p.firstArm||p[p.firstArm].activeSeconds>0,'Complete the assigned first arm');
  await timeTrial(slot);slot.environment=p.environment;
 }else if(action==='judge'&&option==='--trusted'){
  requireOK(slot.activeSeconds>0&&!slot.evidenceDigest&&[1,2].includes(slot.sequence),'Time first and retain previous judgments');
  const record={id,arm,...candidate,...judge(join(id,String(slot.sequence)))};
  save(join(id,arm+'.json'),record);
  slot.checks=record.checks;slot.evidenceDigest=hash(JSON.stringify(record));
  console.log(JSON.stringify(record.checks));
  if(!checks.every(k=>record.checks[k]))process.exitCode=1;
 }else throw Error('Unknown operation or missing --trusted');
 save(file,pairs);
}
try{await main();}catch{console.error('Study stopped. Check the command, candidate, private study files, order, completed timing and review requirements.');process.exitCode=2;}
