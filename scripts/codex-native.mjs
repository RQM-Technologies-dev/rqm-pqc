// Run through host-acceptance.sh in a fresh profile. No model turn is submitted.
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import assert from 'node:assert/strict';
const p=spawn('codex',['app-server','--stdio'],{stdio:['pipe','pipe','ignore']});
const lines=createInterface({input:p.stdout})[Symbol.asyncIterator]();
const send=d=>p.stdin.write(JSON.stringify({jsonrpc:'2.0',...d})+'\n');
let id=0;
async function call(method,params){
 send({method,params,id:++id});
 for(;;){
  const {value}=await lines.next();
  if(!value)throw Error('Codex closed');
  const data=JSON.parse(value);
  if(data.id===id){if(data.error)throw Error('Native RPC failed');return data.result;}
 }
}
const timeout=setTimeout(()=>p.kill(),180000);
try{
 await call('initialize',{clientInfo:{name:'pqc_local_checks',version:'1',title:'Local checks'},capabilities:{experimentalApi:true}});
 send({method:'initialized',params:{}});
 const {thread}=await call('thread/start',{ephemeral:true,cwd:process.cwd()});
 const {data}=await call('mcpServerStatus/list',{threadId:thread.id});
 const server='post-quantum-cryptography';
 const found=data.filter(x=>x.name===server);
 assert.equal(found.length,1);
 const expected={inventory:'inventory',plan_migration:'preview',generate_integration:'preview',configure_tls:'preview',test_compatibility:'passed',verify_migration:'failed',generate_report:'failed'};
 assert.equal(Object.keys(found[0].tools).length,7);
 for(const [suffix,status] of Object.entries(expected)){
  const tool='pqc_'+suffix;
  assert(Object.hasOwn(found[0].tools,tool));
  const r=await call('mcpServer/tool/call',{threadId:thread.id,server,tool,arguments:{}});
  assert(!r.isError && r.structuredContent?.status===status);
  console.log(tool,'expected result confirmed');
 }
}finally{p.kill();clearTimeout(timeout);}
