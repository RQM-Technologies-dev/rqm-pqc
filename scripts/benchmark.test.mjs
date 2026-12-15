import assert from 'node:assert/strict';
import test from 'node:test';
import {version,checks,score,dashboard} from './benchmark.mjs';
// Unit-test inputs only. Never export as participant observations.
const candidate={revision:'a'.repeat(40),digest:'b'.repeat(64)};
const environment='c'.repeat(64);
function inputs(){
 const run=(activeSeconds,sequence)=>({fixture:sequence===1?'A':'B',sequence,activeSeconds,elapsedSeconds:120,
  waitSeconds:120-activeSeconds,corrections:1,correct:true,unsupportedClaims:false,reviewed:true,
  primitivesVerified:true,environment,evidenceDigest:'d'.repeat(64),checks:Object.fromEntries(checks.map(k=>[k,true]))});
 return Array.from({length:6},(_,i)=>({id:'P00'+i,...candidate,version,kind:'human',consent:true,environment,
  firstArm:i%2?'plugin':'baseline',baseline:run(100,i%2?2:1),plugin:run(50,i%2?1:2)}));
}
test('exact target, slower result and offline output',()=>{
 const v=inputs(),r=score(v,candidate);
 assert(r.metTarget&&r.reduction===0.5);
 assert(dashboard(r).includes('50.00%'));
 assert(!dashboard(null).includes('Target met'));
 v[0].plugin.activeSeconds++;v[0].plugin.waitSeconds--;
 assert(!score(v,candidate).metTarget);
});
test('reject invalid trials and rehearsals',()=>{
 for(const change of [
  v=>v.pop(),v=>v[0].id=v[1].id,v=>v[0].kind='rehearsal',v=>v[0].consent=false,
  v=>v[0].firstArm='plugin',v=>v[0].revision='b'.repeat(40),v=>v[0].digest=null,
  v=>v[0].plugin.environment='a'.repeat(64),v=>v[0].plugin.elapsedSeconds=1,
  v=>v[0].plugin.activeSeconds=null,v=>v[0].plugin.evidenceDigest=null,
  v=>v[0].baseline.reviewed=false,v=>delete v[0].plugin.checks.privacy,
  v=>v[0].plugin.fixture=v[0].baseline.fixture
 ]){const v=inputs();change(v);assert.throws(()=>score(v,candidate));}
});
test('never reward failed sessions, unsupported claims or one-hour timeouts',()=>{
 for(const arm of ['baseline','plugin']){
  for(const change of [r=>r.correct=false,r=>r.primitivesVerified=false,r=>r.unsupportedClaims=true,
   r=>{r.elapsedSeconds=3601;r.waitSeconds=3601-r.activeSeconds;},...checks.map(k=>r=>r.checks[k]=false)]){
   const v=inputs();change(v[0][arm]);const result=score(v,candidate);
   assert(!result.metTarget&&result.reduction===null);
  }
 }
});
