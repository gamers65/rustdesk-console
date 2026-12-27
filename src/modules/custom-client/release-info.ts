import { BadRequestException, ConflictException, Controller, Get, NotFoundException, Param, Post, Res, UseGuards } from '@nestjs/common';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, unlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { Response } from 'express';
import { getDataDir } from '../../common/utils/data-dir.util';
import { AdminGuard } from '../../common/guards/admin.guard';
import { CurrentUser } from '../auth/decorators/current-user.decorator';
import { Public } from '../auth/decorators/public.decorator';
import { ConsoleAuditAction } from '../rbac/decorators/console-audit-action.decorator';


export const root=()=>join(getDataDir(),'client-releases');
export function signingKey(){
 const path=join(root(),'manifest.pem');
 if(!existsSync(path))writeFileSync(path,generateKeyPairSync('ed25519').privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600,flag:'wx'});
 return createPrivateKey(readFileSync(path));
}
export function updateInfo(profile:string,os:string,arch:string,url:string){
 mkdirSync(root(),{recursive:true,mode:0o700});
 const pub=createPublicKey(signingKey()).export({format:'der',type:'spki'}).subarray(-32).toString('base64');
 const channel=createHash('sha256').update(pub+':'+profile+':'+os+':'+arch).digest('hex');
 return {channel,pub,serial:Date.now(),base:new URL('/api/custom-client/releases/',url).href};
}
export function active(channel:string){
 if(!/^[a-f0-9]{64}$/.test(channel))throw new NotFoundException();
 const path=join(root(),channel+'.json');
 return existsSync(path)?JSON.parse(readFileSync(path,'utf8')):null;
}

export const siteDir=()=>resolve(getDataDir(),'client-site');
export function siteCatalog(){
 const path=join(siteDir(),'catalog.json');
 return existsSync(path)?JSON.parse(readFileSync(path,'utf8')):{};
}
