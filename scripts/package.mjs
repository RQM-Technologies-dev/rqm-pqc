import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root = fileURLToPath(new URL('../',import.meta.url));
if(!process.argv[2]) throw Error('Usage: node scripts/package.mjs PROJECT');
const binding=process.argv[2]==='--binding' ? (process.argv[3]||'default') : null;
if (binding && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(binding)) throw Error('Invalid binding');
const project=binding?null:fs.realpathSync(process.argv[2]);
if(!binding && !fs.lstatSync(path.join(project,'go.mod')).isFile()) throw Error('Expected Go module root');
const command=fs.realpathSync(path.join(root,'bin/rqm-pqc'));
fs.accessSync(command,fs.constants.X_OK);
const name='post-quantum-cryptography';
const info={name,version:'0.3.1',description:'Review Go TLS changes and verify hybrid key exchange and post-quantum signature fixtures locally.',author:{name:'RQM Technologies LLC'},license:'Apache-2.0'};
const displayName='Post-Quantum Cryptography';
const dir=path.join(root,'artifacts');
fs.mkdirSync(dir,{recursive:true});
const output=fs.mkdtempSync(path.join(dir,'hosts.'));
function json(file,v){
 fs.mkdirSync(path.dirname(file),{recursive:true});
 fs.writeFileSync(file,JSON.stringify(v,null,2)+'\n',{mode:0o600});
}
for (const host of ['codex','claude','cursor']){
 const d=path.join(output,host,'plugins',name);
 fs.cpSync(path.join(root,'plugin'),d,{recursive:true});
 const mcp={command,args:binding?['mcp','--binding',binding]:['mcp','--project',project]};
 if(host==='codex'){
  const schema='https://agent-plugins.org/schemas/1.0.0/';
  json(path.join(d,'plugin.json'),{$schema:schema+'plugin.schema.json',...info,extensions:{'com.openai':{interface:{displayName,logo:"./assets/icon.png",composerIcon:"./assets/icon.png",developerName:info.author.name,category:'Developer Tools',shortDescription:'Verify hybrid TLS locally',longDescription:info.description,capabilities:['Read'],defaultPrompt:['Plan a local Go post-quantum migration.']}}}});
  json(path.join(d,'mcp.json'),{$schema:schema+'mcp.schema.json',mcpServers:{[name]:{type:'stdio',...mcp}}});
  json(path.join(output,host,'.agents/plugins/marketplace.json'),{name:'rqm-pqc-local',interface:{displayName:'RQM Technologies'},plugins:[{name,source:{source:'local',path:'./plugins/'+name},policy:{installation:'AVAILABLE',authentication:'ON_INSTALL'},category:'Developer Tools'}]});
 }else{
  const file=host==='claude'?'.mcp.json':'mcp.json';
  json(path.join(d,'.'+host+'-plugin','plugin.json'),{...info,...(host==='claude'?{icon:'./assets/icon.png'}:{logo:'./assets/icon.png'}),skills:'./skills/',mcpServers:'./'+file});
  json(path.join(d,file),{mcpServers:{[name]:mcp}});
 }
}
console.log(output);
