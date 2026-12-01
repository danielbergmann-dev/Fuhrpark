// Service runs in the existing Fuhrpark worker. Its private vault supplies the
// existing login verifier and the initial encrypted record for the migration.
const owner = 'danielbergmann-dev';
const origin = 'https://danielbergmann-dev.github.io';
const sourceKey = 'caddy/fahrzeugakte-v1';
const headers = {'Access-Control-Allow-Origin':origin,'Vary':'Origin','Cache-Control':'no-store'};
const reply = (value, status=200) => Response.json(value,{status,headers});
async function digest(token){
  const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token));
  return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
function encode(text){
  const bytes=new TextEncoder().encode(text);
  let binary='';
  for(let i=0;i<bytes.length;i+=8192) binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(binary);
}
export default {async fetch(req,env){
  const path=new URL(req.url).pathname;
  if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{...headers,'Access-Control-Allow-Methods':'GET,PUT,OPTIONS','Access-Control-Allow-Headers':'Authorization,Content-Type'}});
  if(!['/api/status','/api/vault'].includes(path))return reply({},404);
  try{
    const meta=await env.BUCKET.head(sourceKey);
    if(!meta || !env.GITHUB_TOKEN)return reply({error:'Einrichtung ausstehend'},503);
    if(path==='/api/status' && req.method==='GET')return reply({exists:true,salt:meta.customMetadata.salt});
    if(path!=='/api/vault')return reply({},405);
    const auth=req.headers.get('authorization')||'';
    if(!/^Bearer [A-Za-z0-9+/]{43}=$/.test(auth)||await digest(auth.slice(7))!==meta.customMetadata.verifier)return reply({},401);
    const repo=env.DATA_REPO||'Fuhrpark-Daten';
    if(!/^[A-Za-z0-9_.-]+$/.test(repo))return reply({},503);
    const root='https://api.github.com/repos/'+owner+'/'+repo;
    const gh=(url,options={})=>fetch(url,{...options,headers:{'Authorization':'Bearer '+env.GITHUB_TOKEN,'User-Agent':'Fuhrpark-Caddy','Accept':'application/vnd.github+json',...options.headers}});
    const repository=await gh(root);
    if(!repository.ok || (await repository.json()).private!==true)return reply({error:'Privates Daten-Repository erforderlich'},503);
    const url=root+'/contents/fahrzeugakte.json';
    const current=await gh(url);
    if(!current.ok && current.status!==404)return reply({},503);
    const file=current.ok?await current.json():null;
    const write=async(vault,sha)=>{
      const result=await gh(url,{method:'PUT',body:JSON.stringify({message:'Verschlüsselte Fahrzeugakte speichern',content:encode(vault),...(sha?{sha}:{})})});
      if(!result.ok)return reply({},[409,422].includes(result.status)?409:503);
      return reply({revision:(await result.json()).content.sha});
    };
    if(req.method==='GET'){
      if(!file){
        const legacy=await env.BUCKET.get(sourceKey);
        const vault=await legacy.text();
        const created=await write(vault,null);
        if(!created.ok)return created;
        return reply({vault,revision:(await created.json()).revision});
      }
      const raw=await gh(root+'/git/blobs/'+file.sha);
      if(!raw.ok)return reply({},503);
      const blob=await raw.json();
      return reply({vault:atob(blob.content),revision:file.sha});
    }
    if(req.method!=='PUT')return reply({},405);
    const {revision,vault}=await req.json();
    if(!file||revision!==file.sha)return reply({},409);
    if(typeof vault!=='string'||vault.length>15000000)return reply({},413);
    const record=JSON.parse(vault);
    if(record.format!=='caddy-aes-v1'||record.salt!==meta.customMetadata.salt||typeof record.cipher!=='string'||!/^[A-Za-z0-9+/]{16}$/.test(record.iv))return reply({},400);
    return write(vault,file.sha);
  }catch{return reply({error:'Dienst vorübergehend nicht verfügbar'},503)}
}};
