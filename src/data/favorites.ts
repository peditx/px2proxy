import type { ServiceApp } from '../types/proxy';
const norm=(v:string)=>v.toLowerCase().replace(/\\.exe$/,'').replace(/[^a-z0-9]+/g,'');
export function serviceIdentity(s:Pick<ServiceApp,'name'|'executables'|'steamAppId'>):string{
 if(s.steamAppId) return `steam:${s.steamAppId}`;
 const exe=s.executables.map(norm).filter(Boolean).sort()[0];
 return exe?`exe:${exe}`:`name:${norm(s.name)}`;
}
export function scannedServiceId(s:Pick<ServiceApp,'name'|'executables'|'steamAppId'>):string{return `scanned-${serviceIdentity(s).replace(':','-')}`;}
export function dedupeServices<T extends Pick<ServiceApp,'id'|'name'|'executables'|'steamAppId'>>(items:T[]):T[]{
 const seen=new Set<string>(); return items.filter(x=>{const k=serviceIdentity(x); if(seen.has(k))return false; seen.add(k); return true;});
}
export function canonicalBuiltinId(app:Pick<ServiceApp,'id'|'executables'|'steamAppId'>,builtins:ServiceApp[]):string|null{
 const exes=new Set(app.executables.map(e=>e.toLowerCase()));
 const hit=builtins.find(b=>b.id!==app.id&&!b.isCustom&&((app.steamAppId&&b.steamAppId===app.steamAppId)||b.executables.some(e=>exes.has(e.toLowerCase()))));
 return hit?hit.id:null;
}
