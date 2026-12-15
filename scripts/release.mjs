import assert from 'node:assert/strict';
import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import path from 'node:path';
const run=(c,...args)=>execFileSync(c,args,{encoding:'utf8'}).trim();
const sha=file=>createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const version=JSON.parse(fs.readFileSync('package.json')).version;
const platform=run('go','env','GOOS','GOARCH').replace('\n','-');
const name='rqm-pqc-'+version+'-'+platform;
const commit=run('git','rev-parse','HEAD');
assert.equal(run('git','status','--porcelain'),'','Release packaging requires a clean source tree');
const build=fs.mkdtempSync('artifacts/build.');
const dir=path.join(build,name);
fs.mkdirSync(dir);
// Only ship tracked resources and the two verified build outputs. Personal
// files ignored by Git can otherwise enter an archive via directory copies.
const tracked=execFileSync('git',['ls-files','-z','--','plugin','demo','examples','docs'],{encoding:'utf8'}).split('\0').filter(Boolean);
for(const f of [...tracked,'bin/rqm-pqc','bin/openssl','package.json','scripts/package.mjs','scripts/install.sh','scripts/study.mjs','scripts/benchmark.mjs','scripts/host-acceptance.sh','scripts/codex-native.mjs','README.md','LICENSE','NOTICE','SECURITY.md']){
 assert(fs.lstatSync(f).isFile()&&!/\.(key|pem|env)$/.test(f),'Unexpected release input');
 const out=path.join(dir,f);fs.mkdirSync(path.dirname(out),{recursive:true});fs.copyFileSync(f,out);
}
const info=run('go','version','-m','bin/rqm-pqc');
assert(info.includes('vcs.revision='+commit)&&info.includes('vcs.modified=false'),'Binary and checkout differ');
const openssl=run('bin/openssl','version').split(' ')[1];
assert.equal(openssl,'3.5.10');
const components=[];
function add(n,v,license) {
 components.push({type:'library',name:n,version:v,licenses:[{license:{name:license}}]});
}
fs.mkdirSync(path.join(dir,'licenses'));
fs.copyFileSync('.tools/go/LICENSE',path.join(dir,'licenses/Go.txt'));
fs.copyFileSync('LICENSE',path.join(dir,'licenses/OpenSSL.txt'));
add('Go',run('go','env','GOVERSION'),'BSD-3-Clause');
add('OpenSSL',openssl,'Apache-2.0');
for(const [,mod,v] of info.matchAll(/^\s*dep\s+(\S+)\s+(\S+)/gm)){
 const dep=run('go','list','-m','-f','{{.Dir}}',mod);
 const files=fs.readdirSync(dep).filter(f=>/^(LICENSE|NOTICE|COPYING)([._-].*)?$/i.test(f)&&fs.statSync(path.join(dep,f)).isFile());
 assert(files.length,'Missing license for '+mod);
 const dest='licenses/'+mod.replaceAll('/','_')+'-';
 for(const f of files) fs.copyFileSync(path.join(dep,f),path.join(dir,dest+f));
 add(mod,v,'See '+dest+files[0]);
}
const json=(file,data)=>fs.writeFileSync(path.join(dir,file),JSON.stringify(data,null,2)+'\n');
json('sbom.cdx.json',{bomFormat:'CycloneDX',specVersion:'1.5',version:1,metadata:{component:{type:'application',name:'rqm-pqc',version}},components});
json('provenance.json',{commit,platform,version,repository:'https://github.com/RQM-Technologies-dev/rqm-pqc',run:process.env.GITHUB_RUN_ID??'local',go:run('go','env','GOVERSION'),openssl,bootstrap:sha('scripts/bootstrap.sh'),goSum:sha('go.sum'),nodeLock:sha('package-lock.json'),binaries:{cli:sha('bin/rqm-pqc'),openssl:sha('bin/openssl')},signed:false});
const list=fs.readdirSync(dir,{recursive:true}).filter(f=>fs.statSync(path.join(dir,f)).isFile()).sort();
fs.writeFileSync(path.join(dir,'MANIFEST.sha256'),list.map(f=>sha(path.join(dir,f))+'  '+f+'\n').join(''));
fs.mkdirSync('dist',{recursive:true});
const tar=name+'.tar.gz';
process.env.COPYFILE_DISABLE='1';
run('tar','-czf','dist/'+tar,'-C',build,name);
fs.writeFileSync('dist/'+tar+'.sha256',sha('dist/'+tar)+'  '+tar+'\n');
console.log(name);
