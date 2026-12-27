import { versionCatalog } from './versions';
import { IsOptional } from 'class-validator';
import { BadRequestException, Body, ConflictException, Controller, Delete, Get, Param, Post, Put, UseGuards, UseInterceptors, UploadedFile } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { IsBoolean, IsIn, IsString, Matches, MaxLength } from 'class-validator';
import { AdminGuard } from '../../common/guards/admin.guard';
import { getDataDir } from '../../common/utils/data-dir.util';
import { CurrentUser } from '../auth/decorators/current-user.decorator';
import { Strategy } from '../strategy/entities/strategy.entity';
import { CustomClientService } from './custom-client.service';
import { ConsoleAuditAction } from '../rbac/decorators/console-audit-action.decorator';

const targets = ['windows/x86_64','android/aarch64','android/armv7','android/x86_64','macos/aarch64','macos/x86_64'];
const names = ['icon.ico','icon.png','logo.png','logo_light.png','logo_dark.png'];
const root = () => join(getDataDir(),'client-profiles');
const safe = (key:string) => {
 if (!/^[a-zA-Z0-9_-]{1,80}$/.test(key)) throw new BadRequestException('Bad ID');
 return key;
};
class Profile {
 @IsString() @Matches(/\S/) @MaxLength(90) name:string;
 @Matches(/^[A-Za-z0-9][A-Za-z0-9_-]{1,48}$/) app:string;
 @IsString() @MaxLength(80) strategy:string;
 @IsIn(['both','incoming','outgoing']) direction:'both'|'incoming'|'outgoing';
 @IsBoolean() settings:boolean;
 @IsBoolean() install:boolean;
 @IsBoolean() mobile:boolean;
 @IsString() @MaxLength(80) artwork:string;
}
class BuildRequest {
 @IsOptional() @IsString() @MaxLength(16) rustdeskVersion?:string;
 @IsIn(targets) target:string;
 @IsString() revision:string;
}
export function clientProfileOptions(p:Profile, strategy:Strategy) {
 const values:Record<string,string> = JSON.parse(strategy.configOptions||'{}');
 const defaults:Record<string,string>={}, overrides:Record<string,string>={};
 for (const [k,v] of Object.entries(values)) {
   if(typeof v!=='string'||/password$|token|secret|salt/i.test(k)) throw new BadRequestException('Remove secret or unsupported strategy options');
   const key=k.replace(/_/g,'-');
   if(['custom-rendezvous-server','api-server','key','relay-server'].includes(key)) overrides[key]=v;
   else defaults[key]=v;
 }
 const yn=(allowed:boolean):'N'|'Y'=>allowed?'N':'Y';
 return {'app-name':p.app,'conn-type':p.direction,'disable-installation':yn(p.install),'disable-settings':yn(p.settings),
   'override-settings':overrides,'default-settings':defaults};
}
@Controller('custom-client/profiles')
@UseGuards(AdminGuard)
export class ProfilesController {
 constructor(@InjectRepository(Strategy) private strategies:Repository<Strategy>,private builds:CustomClientService){}
 private all():Array<Profile & {id:string}> {
  mkdirSync(root(),{recursive:true});
  return readdirSync(root()).filter(x=>x.endsWith('.json')).map(x=>JSON.parse(readFileSync(join(root(),x),'utf8')));
 }
 private one(id:string){
  const item=this.all().find(x=>x.id===id);
  if(!item) throw new BadRequestException('Unknown profile');
  return item;
 }
 private image(art:string,file:string){
  if(!names.includes(file)) throw new BadRequestException('Unknown image');
  return join(root(),'assets',safe(art),file);
 }
 private async describe(p:Profile & {id:string}){
  const st=await this.strategies.findOneBy({guid:p.strategy});
  const files=names.filter(f=>existsSync(this.image(p.artwork,f)));
  return {...p,files,options:st?clientProfileOptions(p,st):null,revision:JSON.stringify([p,st?.updatedAt]),targets:p.mobile?targets:targets.slice(0,1)};
 }
 @Get('versions') versions(){return versionCatalog();}
 @Get() async list(){
  return {profiles:await Promise.all(this.all().map(x=>this.describe(x))),strategies:await this.strategies.find({select:{guid:true,name:true},order:{name:'ASC'}})};
 }
 @Get('art/:art/:file') preview(@Param('art') art:string,@Param('file') file:string){
  const path=this.image(art,file);
  if(!existsSync(path))throw new BadRequestException('Missing asset');
  return {src:'data:image/'+(file.endsWith('.ico')?'x-icon':'png')+';base64,'+readFileSync(path).toString('base64')};
 }
 @Post('art/:file') @UseInterceptors(FileInterceptor('file',{limits:{fileSize:2*1024*1024}}))
 @ConsoleAuditAction('custom_client.logo.upload')
 upload(@Param('file') file:string,@Body('artwork') art:string,@UploadedFile() upload:Express.Multer.File){
  const buf=upload?.buffer;
  if(!buf||!buf.subarray(0,file.endsWith('.ico')?4:8).equals(Buffer.from(file.endsWith('.ico')?'00000100':'89504e470d0a1a0a','hex')))throw new BadRequestException('Expected PNG or ICO');
  const id=randomUUID(), path=this.image(id,file);
  mkdirSync(join(root(),'assets',id),{recursive:true});
  for(const name of names) if(art && name!==file && existsSync(this.image(art,name))) writeFileSync(this.image(id,name),readFileSync(this.image(art,name)));
  writeFileSync(path,buf);return {artwork:id};
 }
 @Put(':id') @ConsoleAuditAction('custom_client.settings.update')
 async save(@Param('id') id:string,@Body() dto:Profile){
  const strategy=await this.strategies.findOneBy({guid:dto.strategy});
  if(!strategy)throw new BadRequestException('Missing strategy');
  clientProfileOptions(dto,strategy);
  if(!names.every(f=>existsSync(this.image(dto.artwork,f)))) throw new BadRequestException('Upload all five images');
  if(id==='new')id=randomUUID();else this.one(id);
  if(this.all().some(p=>p.id!==id&&p.name===dto.name))throw new ConflictException('Duplicate profile');
  const path=join(root(),safe(id)+'.json');
  const saved={...dto,id};
  writeFileSync(path+'.tmp',JSON.stringify(saved),{mode:0o600});renameSync(path+'.tmp',path);
  return saved;
 }
 @Delete(':id') @ConsoleAuditAction('custom_client.settings.update')
 remove(@Param('id') id:string){this.one(id);unlinkSync(join(root(),safe(id)+'.json'));return {id};}
 @Post(':id/build') @ConsoleAuditAction('custom_client.build.create',{targetGuidParam:false,targetGuidResponseField:'uuid'})
 async build(@CurrentUser('id') user:string,@Param('id') id:string,@Body() body:BuildRequest){
  const p=await this.describe(this.one(id));
  if(!p.options||p.revision!==body.revision||!p.targets.includes(body.target)||p.files.length!==5) throw new ConflictException('Reload profile');
  const [os,arch]=body.target.split('/');
  return this.builds.submitBuild(user,{os,arch,rustdeskVersion:body.rustdeskVersion,configName:p.name+' · '+os+' '+arch,custom:p.options},join(root(),'assets',safe(p.artwork)),id);
 }
}
