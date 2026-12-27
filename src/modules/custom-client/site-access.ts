import { BadRequestException, NotFoundException } from '@nestjs/common';
import { existsSync, readFileSync, writeFileSync, renameSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { siteCatalog, siteDir } from './release-info';

export function authorizeSite(token:string){
 if(!token||token!==readFileSync(join(siteDir(),'key'),'utf8').trim()) throw new NotFoundException();
}
export function saveSite(file:string,data:unknown){
 const tmp=join(siteDir(),randomUUID());
 writeFileSync(tmp,JSON.stringify(data),{mode:0o600});
 renameSync(tmp,join(siteDir(),file));
}
export function credentials():{RDESK:string;SPP:string}{
 const {RDESK,SPP}=JSON.parse(readFileSync(join(siteDir(),'passwords.json'),'utf8'));
 if(!RDESK||!SPP)throw new Error('Missing download credentials');
 return {RDESK,SPP};
}
const labels:Record<string,string>={
 windows:'RDESK · Public · Windows x64',incoming:'RDESK · Organization · Windows x64',
 disable_all:'SPP · Без установки',disable_settings:'SPP · Настройки закрыты',enable_settings:'SPP · Настройки открыты',
 'macos-aarch64':'RDESK · macOS Apple Silicon','macos-x86_64':'RDESK · macOS Intel',
 'android-aarch64':'RDESK · Android ARM64','android-armv7':'RDESK · Android ARMv7','android-x86_64':'RDESK · Android x86_64'
};
type Entry={label:string;days:Record<string,number>};
const day=()=>Math.floor((Date.now()+10800000)/86400000);
function history():Record<string,Entry>{
 const f=join(siteDir(),'counts.json');
 return existsSync(f)?JSON.parse(readFileSync(f,'utf8')):{};
}
function activeFiles(){
 const files:Record<string,string>={};
 for(const [slot,r] of Object.entries<any>(siteCatalog())){
  for(const [ext,hash] of Object.entries(r.files)){
   files[[slot,ext,hash].join(':')]=[labels[slot]||slot,r.version,ext.toUpperCase()].join(' · ');
  }
 }
 return files;
}
export function recordDownload(body:any){
 const {slot,ext,hash}=body||{};
 if(![slot,ext,hash].every(s=>typeof s==='string'&&!s.includes(':')))throw new BadRequestException();
 const key=[slot,ext,hash].join(':');
 const label=activeFiles()[key];
 if(!label)throw new BadRequestException();
 const data=history(),now=day();
 const row=data[key]??={label,days:{}};
 row.days[now]=(row.days[now]||0)+1;
 for(const [id,r] of Object.entries(data)){
  for(const d of Object.keys(r.days))if(+d<=now-30)delete r.days[d];
  if(!Object.keys(r.days).length)delete data[id];
 }
 saveSite('counts.json',data);
}
export function statistics(){
 const data=history(),active=activeFiles(),now=day();
 return [...new Set([...Object.keys(active),...Object.keys(data)])].map(key=>{
  const days=data[key]?.days||{};
  const sum=(n:number)=>Object.entries(days).reduce((a,[d,v])=>a+(+d>now-n&&+d<=now?v:0),0);
  return {key,label:active[key]||data[key].label,active:!!active[key],today:sum(1),week:sum(7),month:sum(30)};
 }).filter(r=>r.active||r.month);
}

