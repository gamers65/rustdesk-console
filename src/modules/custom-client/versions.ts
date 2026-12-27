import { BadRequestException, ServiceUnavailableException } from '@nestjs/common';

export const versionTargets = new Set([
  'windows/x86_64', 'android/aarch64', 'android/armv7', 'android/x86_64',
  'macos/aarch64', 'macos/x86_64',
]);
type Catalog = { latest: string; versions: string[]; stale: boolean };
let cache: Catalog | undefined;
let expires = 0;
let loading: Promise<Catalog> | undefined;
const stable = (r: any) => r && !r.draft && !r.prerelease &&
  typeof r.tag_name === 'string' && /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(r.tag_name);

async function fetchReleases(path: string) {
  const res = await fetch('https://api.github.com/repos/rustdesk/rustdesk/releases' + path,
    {signal: AbortSignal.timeout(8000),headers:{'User-Agent':'rustdesk-console-release-picker'}});
  if (!res.ok) throw new Error('Release catalog unavailable');
  return res.json();
}
async function refresh(): Promise<Catalog> {
  try {
    const [current, list] = await Promise.all([fetchReleases('/latest'),fetchReleases('?per_page=50')]);
    if (!stable(current) || !Array.isArray(list)) throw new Error('Invalid release catalog');
    const versions = Array.from(new Set<string>([current.tag_name,...list.filter(stable).map(r=>r.tag_name),'1.5.5']));
    cache = { latest:current.tag_name, versions, stale:false };
    expires = Date.now()+300000;
  } catch {
    cache = {latest:'', versions:cache?.versions ?? ['1.5.5'], stale:true};
    expires = Date.now()+30000;
  }
  return cache;
}
export async function versionCatalog(): Promise<Catalog> {
  if (cache && expires>Date.now()) return cache;
  if (!loading) loading = refresh().finally(()=>{loading=undefined});
  return loading;
}
export async function resolveVersion(choice?:string) {
  if (choice===undefined || choice==='1.5.5') return '1.5.5';
  const catalog=await versionCatalog();
  if (choice==='latest') {
    if (catalog.stale) throw new ServiceUnavailableException('GitHub unavailable. Select an explicit version.');
    return catalog.latest;
  }
  if (!catalog.versions.includes(choice)) throw new BadRequestException('Unknown RustDesk release');
  return choice;
}

