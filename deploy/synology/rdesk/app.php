<?php
header('Cache-Control: private, no-store');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: frame-ancestors 'self'; form-action 'self'; base-uri 'none'");
$c=json_decode(file_get_contents(__DIR__.'/config.json'),true,512,JSON_THROW_ON_ERROR);
function failSite($n=503){http_response_code($n);exit('Загрузка недоступна');}
function fetchSite($id,$fp=null,$event=null){
 global $c;
 $h=curl_init('https://mesh.itdistr.ru/api/custom-client/releases/mirror/'.$id);
 curl_setopt_array($h,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>'',CURLOPT_HTTPHEADER=>['X-Site-Key: '.$c['key']],CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>$fp?120:12,CURLOPT_RETURNTRANSFER=>true]);
 if($event!==null){
  curl_setopt_array($h,[CURLOPT_TIMEOUT=>5,CURLOPT_HTTPHEADER=>['X-Site-Key: '.$c['key'],'Content-Type: application/json'],CURLOPT_POSTFIELDS=>json_encode($event)]);
 }
 if($fp)curl_setopt($h,CURLOPT_FILE,$fp);
 $r=curl_exec($h);
 if($r===false||!in_array(curl_getinfo($h,CURLINFO_HTTP_CODE),[200,201],true)){
  if($event!==null){error_log('RDESK: download statistics unavailable');return false;}
  failSite();
 }
 return $r;
}
$snapshot=json_decode(fetchSite('site/access/current'),true);
if(!is_array($snapshot['catalog']??null))failSite();
foreach(['RDESK','SPP'] as $scope){
 $hash=$snapshot['credentials'][$scope]??null;
 if(!is_string($hash)||strlen($hash)!==60)failSite();
 $c[$scope]=$hash;
}
$labels=$spp?['disable_all'=>'SPP · Без установки','disable_settings'=>'SPP · Настройки закрыты','enable_settings'=>'SPP · Настройки открыты']:['windows'=>'Public','incoming'=>'Organization','android-aarch64'=>'Android · ARM64','android-armv7'=>'Android · ARMv7','android-x86_64'=>'Android · x86_64','macos-aarch64'=>'macOS · Apple Silicon','macos-x86_64'=>'macOS · Intel'];
$area=$spp?'SPP':'RDESK';
$path=$spp?'/rdesk/spp/':'/rdesk/';
$name='__Host-rdesk'.$area;
$sign=fn($t)=>hash_hmac('sha256',$area.':'.$t.':'.$c[$area],$c['key']);
[$t,$sig]=array_pad(explode('.',$_COOKIE[$name]??'',2),2,'');
$ok=(int)$t>time()&&hash_equals($sign($t),$sig);
$slot=is_string($_GET['slot']??null)?$_GET['slot']:'';
$ext=is_string($_GET['ext']??null)?$_GET['ext']:'';
if($slot!==''&&(!isset($labels[$slot])||!in_array($ext,['exe','msi','apk','dmg'],true)))failSite(404);
$err='';
if(isset($_POST['password'])){
 if(!is_string($_POST['password'])||strlen($_POST['password'])>64||!password_verify($_POST['password'],$c[$area])){
  usleep(800000);http_response_code(403);$err='Неверный пароль';
 }else{
  $t=time()+1800;
  setcookie($name,$t.'.'.$sign($t),['expires'=>$t,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Lax']);
  header('Location: '.$path.($slot?'?slot='.$slot.'&ext='.$ext:''),true,303);exit;
 }
}
$gate=!$ok&&($spp||$slot);
if(!$gate){
 $raw=$snapshot['catalog'];
 if(!is_array($raw))failSite();
 $catalog=array_intersect_key($raw['data']??$raw,$labels);
 if($slot){
  $hash=$catalog[$slot]['files'][$ext]??'';
  if(!preg_match('/^[a-f0-9]{64}$/D',$hash))failSite(404);
  $fp=tmpfile();if(!$fp)failSite();
  fetchSite('read/file/'.$hash,$fp);rewind($fp);
  $ctx=hash_init('sha256');$len=hash_update_stream($ctx,$fp);
  if(!hash_equals($hash,hash_final($ctx)))failSite();
  $version=preg_replace('/[^0-9.]/','',$catalog[$slot]['version']??'');
  header('Content-Type: application/octet-stream');
  header("Content-Disposition: attachment; filename=\"RDESK-$slot-$version.$ext\"");
  header('Content-Length: '.$len);rewind($fp);
  $sent=fpassthru($fp);
  fclose($fp);
  if($sent===$len&&!connection_aborted()&&$_SERVER['REQUEST_METHOD']==='GET'){
   if(function_exists('fastcgi_finish_request'))fastcgi_finish_request();
   fetchSite('site/download/complete',null,compact('slot','ext','hash'));
  }
  exit;
 }
}
require __DIR__.'/head.html';
?>
<h1>RDesk<?=$spp?' · SPP':''?></h1>
<p>Программа для удалённого доступа</p>
<?php if($gate): ?>
<form method="post"><label for="pw">Пароль для скачивания</label><br>
<input id="pw" name="password" type="password" required maxlength="64" autocomplete="current-password" style="border:1px solid #bbb;padding:14px;border-radius:10px;margin:12px 0;width:100%;max-width:320px"><br>
<button class="btn-main" style="border:0;cursor:pointer">Продолжить</button><p><?=$err?></p></form>
<?php elseif(isset($catalog['incoming']['files']['exe'])): ?>
<p>Только для входящих подключений</p><a class="btn-main" href="?slot=incoming&amp;ext=exe">Скачать для Windows</a>
<?php else: ?><a class="btn-main" href="#versions">Доступные версии</a><?php endif ?>
</div><div class="hero-image"><img src="/pages/site/cp-hero-2.png" alt="RDesk" style="max-width:100%;border-radius:20px"></div></div></div></section>
<?php if(!$gate): ?>
<section class="versions" id="versions"><div class="container"><h2 class="section-title">Доступные версии RDesk</h2>
<?php if(!$catalog): ?><p style="text-align:center">Пока нет опубликованных версий.</p><?php endif ?>
<div class="cards">
<?php foreach($labels as $k=>$label): if(!isset($catalog[$k]))continue;
$r=$catalog[$k];$os=strtok($k,'-');$win=!in_array($os,['macos','android']);?>
<div class="card"><span class="tag public"><?=$win?'Windows x64':($os==='macos'?'macOS':'Android')?></span>
<div class="card-header"><i class="fab fa-<?=$win?'windows':($os==='macos'?'apple':'android')?>"></i><h3><?=$label?></h3></div>
<div class="version"><?=htmlspecialchars($r['version']??'')?></div>
<p><?=match($k){'windows'=>'Входящие и исходящие подключения','incoming'=>'Только входящие подключения',default=>''}?></p>
<?php foreach(['exe','msi','apk','dmg'] as $x): if(isset($r['files'][$x])): ?>
<a class="btn btn-main" style="margin:5px" href="?slot=<?=$k?>&amp;ext=<?=$x?>">Скачать <?=strtoupper($x)?></a>
<?php endif;endforeach ?></div><?php endforeach ?></div></div></section><?php endif ?></body></html>
