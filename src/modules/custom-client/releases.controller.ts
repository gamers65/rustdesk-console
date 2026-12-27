import { BadRequestException, ConflictException, Controller, Get, NotFoundException, Param, Post, Res, UseGuards } from '@nestjs/common';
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

import { root,active,signingKey } from './release-info';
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
}

