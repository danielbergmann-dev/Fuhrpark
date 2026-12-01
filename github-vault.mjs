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
async function readCredential(env){
  const stored=await env.BUCKET.get('setup/github-credential-v1');
  if(!stored)throw Error('Missing credential');
  const {iv,cipher}=JSON.parse(await stored.text());
  const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey('raw',decode(env.SETUP_WRAP_KEY),{name:'AES-GCM'},false,['decrypt']);
  return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(iv)},key,decode(cipher)));
}
const delegateKey='accounts/vertretung-v1';
async function manageDelegate(req,env,ownerHash){
  const current=await env.BUCKET.get(delegateKey);
  const account=current?JSON.parse(await current.text()):{};
  const version=current?.etag||null;
  if(req.method==='GET')return reply({name:account.name||null,version});
  if(req.method!=='PUT')return reply({},405);
  const input=await req.json();
  if(input.version!==version)return reply({},409);
  let next={};
  if(input.action==='create'){
    if(account.name)return reply({},409);
    if(typeof input.name!=='string'||!input.name.trim()||input.name.length>100||
       !/^[a-f0-9]{64}$/.test(input.verifier)||input.verifier===ownerHash||
       !/^[A-Za-z0-9+/]{16}$/.test(input.iv)||!/^[A-Za-z0-9+/]{64}$/.test(input.wrapped))return reply({},400);
    next={name:input.name.trim(),verifier:input.verifier,iv:input.iv,wrapped:input.wrapped};
  }else if(input.action!=='revoke')return reply({},400);
  const saved=await env.BUCKET.put(delegateKey,JSON.stringify(next),{onlyIf:current?{etagMatches:version}:{etagDoesNotMatch:'*'}});
  return saved?reply({name:next.name||null,version:saved.etag}):reply({},409);
}
export default {async fetch(req,env){
  const path=new URL(req.url).pathname;
  if(path==='/')return Response.redirect(origin+'/Fuhrpark/',302);
  if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{...headers,'Access-Control-Allow-Methods':'GET,PUT,OPTIONS','Access-Control-Allow-Headers':'Authorization,Content-Type,X-Caddy-Setup'}});
  if(!['/api/status','/api/vault','/api/delegate'].includes(path))return reply({},404);
  try{
    const meta=await env.BUCKET.head(sourceKey);
    if(path==='/api/status' && req.method==='GET')return reply({exists:!!meta,salt:meta?.customMetadata.salt||null});
    if(path==='/api/status')return reply({},405);
    const auth=req.headers.get('authorization')||'';
    if(!/^Bearer [A-Za-z0-9+/]{43}=$/.test(auth))return reply({},401);
    const hash=await digest(auth.slice(7));
    const isOwner=Boolean(meta&&hash===meta.customMetadata.verifier);
    if(path==='/api/delegate')return isOwner?await manageDelegate(req,env,hash):reply({},403);
    let access={role:'owner'};
    if(meta&&!isOwner){
      const entry=await env.BUCKET.get(delegateKey);
      const delegate=entry?JSON.parse(await entry.text()):{};
      if(hash!==delegate.verifier)return reply({},401);
      access={role:'delegate',iv:delegate.iv,wrapped:delegate.wrapped};
    }
    if(!meta && (req.method!=='PUT'||!env.ACTIVATION_HASH||await digest(req.headers.get('X-Caddy-Setup')||'')!==env.ACTIVATION_HASH))return reply({},403);
    const credential=await readCredential(env);
    const repo=env.DATA_REPO||'Fuhrpark-Daten';
    if(!/^[A-Za-z0-9_.-]+$/.test(repo))return reply({},503);
    const root='https://api.github.com/repos/'+owner+'/'+repo;
    const gh=(url,options={})=>fetch(url,{...options,headers:{'Authorization':'Bearer '+credential,'User-Agent':'Fuhrpark-Caddy','Accept':'application/vnd.github+json',...options.headers}});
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
        return reply({vault,revision:(await created.json()).revision,access});
      }
      const raw=await gh(root+'/git/blobs/'+file.sha);
      if(!raw.ok)return reply({},503);
      const blob=await raw.json();
      return reply({vault:atob(blob.content),revision:file.sha,access});
    }
    if(req.method!=='PUT')return reply({},405);
    const {revision,vault}=await req.json();
    if(meta?(!file||revision!==file.sha):(file||revision!==null))return reply({},409);
    if(typeof vault!=='string'||vault.length>15000000)return reply({},413);
    const record=JSON.parse(vault);
    if(record.format!=='caddy-aes-v1'||(!/^[A-Za-z0-9+/]{22}==$/.test(record.salt)||(meta&&record.salt!==meta.customMetadata.salt))||typeof record.cipher!=='string'||!/^[A-Za-z0-9+/]{16}$/.test(record.iv))return reply({},400);
    if(!meta){
      const initialized=await env.BUCKET.put(sourceKey,vault,{onlyIf:{etagDoesNotMatch:'*'},customMetadata:{verifier:hash,salt:record.salt}});
      if(!initialized)return reply({},409);
    }
    return await write(vault,file?.sha);
  }catch{return reply({error:'Dienst vorübergehend nicht verfügbar'},503)}
}};
