let currentJob=null,lastJob=null;
try {currentJob=sessionStorage.getItem('php-selfcheck-current-job');}catch(_){}
function needsReview(r){
  if(r?.nemes_iis?.exploitability_confirmed)return true;
  if(['CONFIRMED','LIKELY'].includes(r?.nemes_iis?.impact_level))return true;
  if(r?.verdict==='疑似受影响')return true;
  if(/待核验|疑似|受影响范围|核验 NemesIIS/.test(r?.verdict||''))return true;
  if(r?.apache2root?.version_status==='potential')return true;
  if(r?.nginx2root?.cves?.some(c=>c.status==='potential'))return true;
  return false;
}
function applyResultFilter(){
  const query=$('resultFilter').value.trim().toLowerCase();
  for(const result of $('jobs').querySelectorAll('.target-result'))result.hidden=Boolean(query)&&!result.textContent.toLowerCase().includes(query);
}
function updateResultTools(){
  const results=Array.isArray(lastJob?.results)?lastJob.results:[];
  $('resultTools').hidden=!results.length;
  if(!results.length){$('resultStats').replaceChildren();return;}
  const confirmed=results.filter(r=>r.nemes_iis?.exploitability_confirmed).length,review=results.filter(needsReview).length;
  $('resultStats').replaceChildren(node('span',`共 ${results.length} 个目标`),node('span',`需优先复核 ${review}`,'review'),node('span',`注入确认 ${confirmed}`,'confirmed'));
  $('copyAffected').disabled=review===0;applyResultFilter();
}
async function refresh() {
  if(!currentJob){lastJob=null;renderJobs([]);$('resultTools').hidden=true;busy=false;return;}
  const requested=currentJob;
  try {
    const job=await api('/api/jobs/'+encodeURIComponent(requested));
    if(currentJob!==requested) return;
    lastJob=job;renderJobs([job],'/api/jobs',false,{overview:true});updateResultTools();busy=['queued','running'].includes(job.state);
  }catch(e){
    if(currentJob!==requested) return;
    if(e.status===404){currentJob=null;lastJob=null;busy=false;try{sessionStorage.removeItem('php-selfcheck-current-job');}catch(_){}renderJobs([]);$('resultTools').hidden=true;return;}
    throw e;
  }
}
$('scan').onclick = async () => {
  $('scan').disabled=true;
  try {
    const targets=$('targets').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
    if (!targets.length || targets.length>50) throw new Error('请输入 1–50 个目标，每行一个');
    const nemes=Boolean($('probeNemesIis').checked);
    const body={targets,headers_only:Boolean($('headersOnly').checked),probe_multipart:Boolean($('probeMultipart').checked),probe_upload_progress:Boolean($('probeProgress').checked),probe_nemes_iis:nemes,nemes_poc:nemes,nemes_poc_ack:Boolean($('nemesPocAck').checked)};
    const versions=$('nemesVersions').value.trim();if(versions)body.nemes_versions=versions;
    if(nemes){
      body.nemes_page=$('nemesPage').value.trim();body.nemes_host=$('nemesHost').value.trim();
      const dots=Number.parseInt($('nemesDots').value,10),concurrency=Number.parseInt($('nemesConcurrency').value,10);
      if(Number.isFinite(dots))body.nemes_dots=dots;
      if(Number.isFinite(concurrency))body.nemes_concurrency=concurrency;
      body.nemes_verify_tls=Boolean($('nemesVerifyTls').checked);body.nemes_fallback=Boolean($('nemesFallback').checked);
    }
    const submitted=await api('/api/scan',body);currentJob=submitted.id;lastJob=null;try{sessionStorage.setItem('php-selfcheck-current-job',currentJob);}catch(_){}$('resultFilter').value='';$('resultTools').hidden=true;renderJobs([]); notice('任务已提交，检测结果会自动更新。'); await refresh();
  } catch(e) { notice(e.message,true); } finally { $('scan').disabled=false; }
};
$('refresh').onclick=()=>refresh().catch(e=>notice(e.message,true));
$('resultFilter').oninput=applyResultFilter;
$('copyAffected').onclick=async()=>{
  const rows=(lastJob?.results||[]).filter(needsReview);
  if(!rows.length){notice('当前没有需要优先复核的目标。');return;}
  try{await navigator.clipboard.writeText(rows.map(r=>[r.target,r.verdict,r.reason||''].join('\t')).join('\n'));notice(`已复制 ${rows.length} 个需优先复核目标。`);}
  catch(_){notice('复制失败，请手动选择目标。',true);}
};
$('import').onclick=async()=>{
  $('import').disabled=true;
  try {
    const file=$('reportFile').files[0]; if(file && file.size>200000) throw new Error('请选择不超过 200 KB 的报告 JSON');
    const report=file ? JSON.parse(await file.text()) : {schema:'php-selfcheck-host/v1',source:'manual_review'};
    const review={sapi:$('reviewSapi').value,upload_progress:$('reviewProgress').value,patch_status:$('reviewPatch').value,patch_vendor:$('reviewVendor').value.trim(),package_revision:$('reviewPackage').value.trim(),advisory_url:$('reviewAdvisory').value.trim(),notes:$('reviewNotes').value.trim()};
    await api('/api/reports',{target:$('reportTarget').value.trim(),report,review});
    notice('材料已保存，标记为“开发者提交，未经独立核验”。'); await refresh();
  } catch(e) { notice(e.message,true); } finally { $('import').disabled=false; }
};
let probePermissions={multipart:false,progress:false,nemes:false,nemesPoc:false};
function updateProbeOptions(){
  const restricted=Boolean($('headersOnly').checked);
  for(const [id,allowed] of [['probeMultipart',probePermissions.multipart],['probeProgress',probePermissions.progress],['probeNemesIis',probePermissions.nemes]]){$(id).disabled=!allowed||restricted;if($(id).disabled)$(id).checked=false;}
  const pocActive=probePermissions.nemesPoc&&$('probeNemesIis').checked&&!restricted;
  $('nemesPocAck').disabled=!pocActive;if($('nemesPocAck').disabled)$('nemesPocAck').checked=false;
  for(const id of ['nemesPage','nemesHost','nemesDots','nemesConcurrency','nemesFallback','nemesVerifyTls'])$(id).disabled=!pocActive;
}
$('headersOnly').onchange=updateProbeOptions;
$('probeNemesIis').onchange=updateProbeOptions;
async function boot() {
  try {
    const me=await api('/api/me'); $('account').textContent=me.allow_anonymous ? '免密码访问 · 当前浏览器独立会话' : `${me.user} · 个人工作台`;
    if(me.headers_only) { $('account').textContent+=' · 仅响应头检测'; $('headersOnly').checked=true; $('headersOnly').disabled=true; }
    if(!me.scope_configured) notice('管理员尚未配置资产网段白名单，检测将被拒绝。请先按部署说明配置。',true);
    probePermissions={multipart:Boolean(me.probe_multipart_allowed),progress:Boolean(me.probe_upload_progress_allowed),nemes:Boolean(me.probe_nemes_iis_allowed),nemesPoc:Boolean(me.nemes_poc_allowed)};
    if(typeof me.nemes_poc_dots==='number')$('nemesDots').value=me.nemes_poc_dots;
    if(typeof me.nemes_poc_concurrency==='number')$('nemesConcurrency').value=me.nemes_poc_concurrency;
    $('nemesFallback').checked=me.nemes_poc_fallback!==false;
    $('nemesVerifyTls').checked=me.nemes_poc_insecure_tls===false;
    if(typeof me.nemes_poc_page==='string')$('nemesPage').value=me.nemes_poc_page;
    if(typeof me.nemes_poc_host_header==='string')$('nemesHost').value=me.nemes_poc_host_header;
    updateProbeOptions();
    const defaults=me.collection_defaults || {};
    for(const [id,key] of [['collectPhpCommand','php_command'],['collectJavaCommand','java_command'],['collectJavaAttach','java_attach'],['collectNginx2Root','nginx2root'],['collectApache2Root','apache2root'],['collectPackageAudit','package_audit'],['collectMiddleware','middleware'],['collectModules','php_modules'],['collectPorts','ports'],['collectWeb','web_probe']])if(typeof defaults[key]==='boolean')$(id).checked=defaults[key];
    updateCollectCommand();
    await refresh();
  } catch(e) { notice(e.message,true); }
}
setInterval(()=>{if(busy) refresh().catch(e=>notice(e.message,true));},4000);
boot();

function updateCollectCommand(){
  const middleware=$('collectMiddleware').checked;
  $('collectJavaAttach').disabled=!$('collectJavaCommand').checked;
  if($('collectJavaAttach').disabled)$('collectJavaAttach').checked=false;
  for(const id of ['collectModules','collectPorts']){$(id).disabled=!middleware;if(!middleware)$(id).checked=false;}
  $('collectWeb').disabled=!middleware || !$('collectPorts').checked;if($('collectWeb').disabled)$('collectWeb').checked=false;
  $('collectHost').disabled=!$('collectWeb').checked;
  const command=['x2shell-check collect'];
  for(const [id,flag] of [['collectPhpCommand','--php-command'],['collectJavaCommand','--java-command'],['collectJavaAttach','--java-attach'],['collectNginx2Root','--nginx2root'],['collectApache2Root','--apache2root'],['collectPackageAudit','--package-audit'],['collectMiddleware','--middleware'],['collectModules','--php-modules'],['collectPorts','--ports'],['collectWeb','--web-probe']])if($(id).checked)command.push(flag);
  const host=$('collectHost').value.trim();
  if($('collectWeb').checked && host){if(!/^[a-zA-Z0-9._:[\]-]+$/.test(host)){$('collectCommand').textContent='请输入不含端口、凭据或路径的 Host；IPv6 使用方括号。';return;}command.push("--web-host '"+host+"'");}
  $('collectCommand').textContent=command.join(' ')+' > host-report.json';
}
for(const id of ['collectPhpCommand','collectJavaCommand','collectJavaAttach','collectNginx2Root','collectApache2Root','collectPackageAudit','collectMiddleware','collectModules','collectPorts','collectWeb'])$(id).onchange=updateCollectCommand;
$('collectHost').oninput=updateCollectCommand;
updateCollectCommand();
