import * as bcrypt from 'bcryptjs';
import { Body } from '@nestjs/common';
import { credentials, authorizeSite, recordDownload, saveSite, statistics } from './site-access';
import { Headers, BadRequestException, ConflictException, Controller, Get, NotFoundException, Param, Post, Res, UseGuards } from '@nestjs/common';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import type { Response } from 'express';
import { getDataDir } from '../../common/utils/data-dir.util';
import { AdminGuard } from '../../common/guards/admin.guard';
import { CurrentUser } from '../auth/decorators/current-user.decorator';
import { Public } from '../auth/decorators/public.decorator';
import { ConsoleAuditAction } from '../rbac/decorators/console-audit-action.decorator';
import { CustomClientService } from './custom-client.service';

import { siteDir,siteCatalog,root,active,signingKey } from './release-info';
@Controller('custom-client/releases')
export class ReleasesController {
 constructor(private readonly builds:CustomClientService){}
 @UseGuards(AdminGuard) @Post(':id/publish') @ConsoleAuditAction('custom_client.settings.update')
 async publish(@CurrentUser('id') user:string,@Param('id') id:string){
  const b=(await this.builds.listBuilds(user)).find(x=>x.uuid===id);
  if(!b||b.status!=='completed')throw new BadRequestException();
  const meta=this.builds.releaseInfo(id);
  if(!meta)throw new BadRequestException('Rebuild from a profile first');
  const files=await this.builds.listBuildFiles(id,user);
  const ext=({android:'.apk',macos:'.dmg',windows:'.exe'} as Record<string,string>)[b.os];
  const original=files.find(f=>f.endsWith(ext)&&/^[\w.()-]+$/.test(f));
  if(!original)throw new BadRequestException('Installer missing');
  const path=await this.builds.getLocalFilePath(id,original,user);
  const display=await this.builds.getDownloadFilename(id,original,user);
  const file=/^RDESK-[A-Za-z0-9._-]+$/.test(display)?display:original;
  const {channel,serial,pub}=meta;
  const previous=active(channel);
  if(previous?.serial>=serial)throw new ConflictException('Already published or obsolete');
  const key=signingKey();
  if(createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32).toString('base64')!==pub)throw new ConflictException();
  const data=readFileSync(path);
  const sha256=createHash('sha256').update(data).digest('hex');
  const payload=Buffer.from(JSON.stringify({channel,serial,file,sha256,id}));
  const manifest={payload:payload.toString('base64'),signature:sign(null,payload,key).toString('base64')};
  const tmp=join(root(),randomUUID());
  writeFileSync(join(root(),id+ext),data,{mode:0o600});
  writeFileSync(tmp,JSON.stringify({manifest,serial,id,file,ext}),{mode:0o600});
  renameSync(tmp,join(root(),channel+'.json'));
  if(previous)try{unlinkSync(join(root(),previous.id+previous.ext));}catch{}
  return {file,serial,sha256};
 }
 @UseGuards(AdminGuard) @Post(':id/withdraw') @ConsoleAuditAction('custom_client.settings.update')
 async withdraw(@CurrentUser('id') user:string,@Param('id') id:string){
  if(!(await this.builds.listBuilds(user)).some(b=>b.uuid===id))throw new NotFoundException();
  const meta=this.builds.releaseInfo(id);
  const r=meta&&active(meta.channel);
  if(!r||r.id!==id)throw new NotFoundException();
  unlinkSync(join(root(),meta.channel+'.json'));
  unlinkSync(join(root(),id+r.ext));
  return {id};
 }
 @Public() @Get(':channel')
 check(@Param('channel') channel:string,@Res() res:Response){
  res.setHeader('Cache-Control','no-store');res.json(active(channel)?.manifest??{});
 }
 @Public() @Get(':channel/:id')
 download(@Param('channel') channel:string,@Param('id') id:string,@Res() res:Response){
  const r=active(channel);
  if(!r||r.id!==id)throw new NotFoundException();
  res.setHeader('Cache-Control','no-store');res.download(join(root(),r.id+r.ext),r.file);
 }

 @UseGuards(AdminGuard) @Post(':id/site/:op') @ConsoleAuditAction('custom_client.settings.update')
 async site(@CurrentUser('id') user:string,@Param('id') id:string,@Param('op') op:string){
  const b=(await this.builds.listBuilds(user)).find(x=>x.uuid===id);
  if(!b||b.status!=='completed'||!['publish','withdraw'].includes(op))throw new BadRequestException();
  const meta=this.builds.releaseInfo(id);
  const pub=createPublicKey(signingKey()).export({format:'der',type:'spki'}).subarray(-32).toString('base64');
  const profile=['windows','incoming','disable_all','enable_settings','disable_settings'].find(p=>
    createHash('sha256').update([pub,p,b.os,b.arch].join(':')).digest('hex')===meta?.channel);
  if(!profile||meta?.pub!==pub)throw new BadRequestException();
  const slot=b.os==='windows'?profile:b.os+'-'+b.arch;
  if(b.os!=='windows'&&(profile!=='windows'||! /^(android-(aarch64|armv7|x86_64)|macos-(aarch64|x86_64))$/.test(slot)))throw new BadRequestException();
  const files:Record<string,string>={};
  if(op==='publish'){
   const ext=b.os==='windows'?'exe':b.os==='android'?'apk':'dmg';
   for(const f of await this.builds.listBuildFiles(id,user)){
    const type=f.split('.').pop()!;
    if(!/^[\w.()-]+$/.test(f)||!(type===ext||(ext==='exe'&&type==='msi'&&!['incoming','disable_all'].includes(profile))))continue;
    const bytes=readFileSync(await this.builds.getLocalFilePath(id,f,user));
    if(!bytes.length)throw new BadRequestException();
    const hash=createHash('sha256').update(bytes).digest('hex');
    const tmp=join(siteDir(),randomUUID());
    writeFileSync(tmp,bytes,{mode:0o600});renameSync(tmp,join(siteDir(),hash));
    files[type]=hash;
   }
   if(!files[ext])throw new BadRequestException('Installer missing');
  }
  const catalog=siteCatalog();
  if(op==='withdraw'){
   if(catalog[slot]?.id!==id)throw new ConflictException();
   delete catalog[slot];
  }else catalog[slot]={id,files,version:(b as any).rustdeskVersion};
  const tmp=join(siteDir(),randomUUID());
  writeFileSync(tmp,JSON.stringify(catalog),{mode:0o600});renameSync(tmp,join(siteDir(),'catalog.json'));
  return {slot};
 }
 @Public() @Post('mirror/read/file/:item')
 mirror(@Headers('x-site-key') token:string,@Param('item') item:string,@Res() res:Response){
  if(!token||token!==readFileSync(join(siteDir(),'key'),'utf8').trim()) throw new NotFoundException();
  res.setHeader('Cache-Control','private, no-store');
  const catalog=siteCatalog();
  if(item==='catalog')return res.json(catalog);
  if(!/^[0-9a-f]{64}$/.test(item)||!Object.values(catalog).some((r:any)=>Object.values(r.files).includes(item)))throw new NotFoundException();
  res.sendFile(join(siteDir(),item));
 }

 @UseGuards(AdminGuard) @Post('site/admin/:area')
 @ConsoleAuditAction('custom_client.settings.update',{includeBody:false})
 async password(@Param('area') area:string,@Body('password') password:string){
  if(!['RDESK','SPP'].includes(area)||typeof password!=='string'||password.trim()!==password||
     [...password].length<12||Buffer.byteLength(password)>64||/[\x00-\x1f\x7f]/.test(password))throw new BadRequestException();
  const old=credentials();
  for(const hash of [old.RDESK,old.SPP])if(await bcrypt.compare(password,hash))throw new ConflictException();
  const hash=await bcrypt.hash(password,12);
  const current=credentials();
  if(current.RDESK!==old.RDESK||current.SPP!==old.SPP)throw new ConflictException();
  saveSite('passwords.json',{...old,[area]:hash});
  return {area};
 }
 @UseGuards(AdminGuard) @Get('site/admin/stats')
 stats(){return {rows:statistics()};}

 @Public() @Post('mirror/site/access/current')
 access(@Headers('x-site-key') token:string,@Res() res:Response){
  authorizeSite(token);
  res.setHeader('Cache-Control','private, no-store');
  res.json({catalog:siteCatalog(),credentials:credentials()});
 }
 @Public() @Post('mirror/site/download/complete')
 count(@Headers('x-site-key') token:string,@Body() body:any){
  authorizeSite(token);
  recordDownload(body);
  return {ok:true};
 }
}
