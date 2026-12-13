// E2E fixture server: the REAL app with MOCKED NVD and AI backends (no network, no keys). Used by e2e/e2e.py.
const ROOT=require('path').resolve(__dirname,'..');const B=ROOT+'/backend/';
const h=require(B+'test/helpers.js');const fs=require('fs'),os=require('os'),path=require('path');
const {createApp}=require(B+'out/app.js');const {loadConfig}=require(B+'out/config.js');
const ai={model:'mock-model',complete:async(s,u)=>{const c=JSON.parse(u);await new Promise(r=>setTimeout(r,600));return JSON.stringify({summary:'MOCK AI: the project exposes an unauthenticated Express backend and uses a lodash version with a known template-injection CVE.',threats:c.threats.slice(0,3).map(t=>({ref:t.ref,explanation:'MOCK AI explanation of: '+t.title,impact:'MOCK potential impact.',mitigations:[{action:'MOCK mitigation: add authentication middleware.',priority:'high'},{action:'MOCK: log security events.',priority:'medium'}]})),vulnerabilities:c.vulnerabilities.map(v=>({ref:v.ref,explanation:'MOCK AI explanation of '+v.cveId+'.',impact:'MOCK impact.',remediation:'MOCK: upgrade lodash to 4.17.21 or later.'})),priorities:[{ref:'V1',rank:1,rationale:'Affected version with critical CVSS.'},{ref:c.threats[0].ref,rank:2,rationale:'Unauthenticated entry point.'}]});}};
let t=1e6;
const dataDir=fs.mkdtempSync(path.join(os.tmpdir(),'ata-e2e-'));
const cfg=loadConfig({}, {dataDir, staticDir:ROOT+'/frontend/dist'});
const {app}=createApp(cfg,{fetchImpl:async(u,i)=>{await new Promise(r=>setTimeout(r,500));return h.mockNvdFetch()(u,i);},aiClient:ai,sleep:async()=>{},now:()=>(t+=1e4)});
app.listen(4310,'127.0.0.1',()=>console.log('e2e server up',dataDir));
fs.writeFileSync('/tmp/demo-project.zip', h.createZip([
 {name:'shop/package.json',data:Buffer.from(JSON.stringify({name:'shop',dependencies:{lodash:'4.17.20',express:'4.17.1',pg:'^8.0.0',jsonwebtoken:'8.5.1'}}))},
 {name:'shop/Dockerfile',data:Buffer.from('FROM node:latest\nEXPOSE 3000\n')},
 {name:'shop/docker-compose.yml',data:Buffer.from('services:\n  db:\n    image: postgres:15\n')},
 {name:'shop/src/index.js',data:Buffer.from('console.log(1)')}]));
