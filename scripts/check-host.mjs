import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {spawn,execFileSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import Ajv from 'ajv/dist/2020.js';
const [host,dir,project]=process.argv.slice(2);
const name='post-quantum-cryptography';
const root=path.join(dir,host,'plugins',name);
const read=file=>JSON.parse(fs.readFileSync(path.join(root,file),'utf8'));
const manifest=read(host==='codex'?'plugin.json':'.'+host+'-plugin/plugin.json');
assert.equal(manifest.name,name);
assert.equal(manifest.version,'0.3.1');
assert.equal(manifest.license,'Apache-2.0');
for(const file of ['LICENSE','NOTICE','COMMERCIAL-POLICY.md']){
 const source=file==='COMMERCIAL-POLICY.md'?path.join('plugin',file):file;
 assert(fs.readFileSync(path.join(root,file)).equals(fs.readFileSync(source)),host+' package mismatch in '+file);
}
const cfg=read(manifest.mcpServers||'mcp.json');
if(host==='codex'){
 for(const [type,input] of [['plugin',manifest],['mcp',cfg]]){
  const schema=JSON.parse(fs.readFileSync('schemas/'+type+'.schema.json'));
  const validate=new Ajv({strict:false}).compile(schema);
  assert(validate(input),JSON.stringify(validate.errors));
 }
} else {
 assert.equal(manifest.skills,'./skills/');
 assert.equal(manifest.mcpServers,host==='claude'?'./.mcp.json':'./mcp.json');
}
assert(fs.existsSync(path.join(root,'skills',name,'SKILL.md')));
const {command,args}=cfg.mcpServers[name];
assert.equal(command,fs.realpathSync('bin/rqm-pqc'));
assert.deepEqual(args,['mcp','--project',project]);
const marker='PRIVATE_EXAMPLE_649dfabe';
fs.writeFileSync(path.join(project,marker+'.go'),'package main\nconst credential="'+marker+'"\n');
fs.writeFileSync(path.join(project,'.env'),'TEST='+marker);
const child=spawn(command,args,{stdio:['pipe','pipe','pipe']});
const watchdog=setTimeout(()=>child.kill(),180000);
const reader=createInterface({input:child.stdout})[Symbol.asyncIterator]();
let stderr='',seq=0;
child.stderr.on('data',x=>{stderr+=x});
async function rpc(method,params){
 const id=++seq;
 child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
 const {value}=await reader.next();
 assert(value&&!value.includes(marker)&&!value.includes(project)&&!value.includes('PRIVATE KEY'));
 const r=JSON.parse(value);
 assert.equal(r.id,id);
 assert(!r.error,JSON.stringify(r.error));
 return r.result;
}
const tools=['inventory','plan_migration','generate_integration','configure_tls','test_compatibility','verify_migration','generate_report'].map(x=>'pqc_'+x);
async function call(name,profile='compatible'){
 const result=await rpc('tools/call',{name,arguments:{profile}});
 assert(!result.isError,JSON.stringify(result.content));
 return result.structuredContent;
}
try{
 const hello=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:host+'-harness',version:'1'}});
 assert.equal(hello.serverInfo.version,'0.3.1');
 child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
 const listed=(await rpc('tools/list',{})).tools;
 assert.deepEqual(listed.map(t=>t.name).sort(),[...tools].sort());
 for(const t of listed){
 assert.equal(t.annotations.readOnlyHint,true);
 assert.deepEqual(Object.keys(t.inputSchema.properties),['profile']);
 assert(t.outputSchema);
 }
 const negative=await rpc('tools/call',{name:tools[0],arguments:{profile:'invalid'}});
 assert(negative.isError);
 const expected=['inventory','preview','preview','preview','passed','failed','failed'];
 for(const [i,tool] of tools.entries()){
  const r=await call(tool);
  assert.equal(r.status,expected[i],tool);
 }
 assert(!fs.existsSync(path.join(project,'rqm_pqc_test.go')));
 for(const action of ['configure_tls','generate_integration']){
  execFileSync(command,[action,'--apply','--project',project]);
 }
 const report=await call('pqc_generate_report');
 assert.equal(report.status,'passed');
 assert(report.markdown.includes('X25519MLKEM768'));
 assert.deepEqual(report.connections.map(c=>c.observed.outcome),['hybrid','classical']);
 assert.equal((await call('pqc_verify_migration','strict')).status,'failed');
 console.log(host+': seven tools, privacy, migration, compatible and strict mismatch passed');
}finally{
 child.stdin.end();
 await new Promise(resolve=>child.exitCode!==null||child.signalCode?resolve():child.once('close',resolve));
 clearTimeout(watchdog);
 assert.equal(child.exitCode,0);
 assert.equal(stderr,'');
}
