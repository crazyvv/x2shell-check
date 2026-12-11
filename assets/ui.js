let currentJob=null,lastJob=null,scanTotal=0,resultFilterMode='all';
try {currentJob=sessionStorage.getItem('php-selfcheck-current-job');scanTotal=Number(sessionStorage.getItem('php-selfcheck-current-targets'))||0;}catch(_){}
function applyResultFilter(){
  const query=$('resultFilter').value.trim().toLowerCase();
  const rows=$('jobs').querySelectorAll('.result-row');
  for(const row of rows){
    const modes=(row.dataset.modes||'').split(' ');
    const show=(resultFilterMode==='all'||modes.includes(resultFilterMode))&&(!query||(row.dataset.search||'').includes(query));
    row.hidden=!show;
    const detail=row.nextElementSibling;
    if(detail && detail.classList.contains('detail-row'))detail.hidden=!show||!row.classList.contains('open');
  }
}
function syncFilterButtons(){
  for(const button of $('resultFilters').querySelectorAll('button')){
    const active=(button.dataset.filter||'all')===resultFilterMode;
    button.classList.toggle('on',active);
  }
}
function say(text,state=''){
  $('scanStatusText').textContent=text;
  $('scanStatus').className='status'+(state==='running'?' running':state==='error'?' error':'');
}
function setProgress(value){$('scanBar').style.width=Math.max(0,Math.min(100,value))+'%';}
function updateTargetCount(){
  const count=$('targets').value.split(/\r?\n/).filter(line=>line.trim()).length;
  $('targetCount').textContent=`${count} 个目标`;
}
function hasVersionRisk(r){
  return Boolean(r.version_warnings?.length || r.assessment?.patch?.status==='below_upstream_fix' ||
    r.nemes_iis?.impact_level==='CONFIRMED' || r.apache2root?.version_status==='potential' ||
    r.nginx2root?.cves?.some(c=>c.status==='potential'));
}
function updateResultTools(){
  const results=Array.isArray(lastJob?.results)?lastJob.results:[];
  $('resultStats').hidden=!results.length;
  $('resultTools').hidden=!results.length;
  if(!results.length){
    for(const id of ['statTotal','statReview','statConfirmed','statBlocked','statVersion','statHost'])$(id).textContent='0';
    $('copyAffected').disabled=true;
    for(const id of ['exportJson','exportCsv'])$(id).hidden=true;
    return;
  }
  const confirmed=results.filter(r=>r.nemes_iis?.command_execution_confirmed || r.nemes_iis?.exploitability_confirmed).length;
  const review=results.filter(needsReview).length;
  const blocked=results.filter(r=>r.verdict==='无法完成检测').length;
  const version=results.filter(hasVersionRisk).length;
  const host=results.filter(r=>r.host_evidence?.length || r.host_comparison).length;
  $('statTotal').textContent=results.length;$('statReview').textContent=review;$('statConfirmed').textContent=confirmed;
  $('statBlocked').textContent=blocked;$('statVersion').textContent=version;$('statHost').textContent=host;
  $('copyAffected').disabled=review===0;
  const base='/api/jobs/'+encodeURIComponent(lastJob.id);
  for(const [id,format] of [['exportJson','json'],['exportCsv','csv']]){
    const link=$(id);link.hidden=false;link.href=base+'?format='+format;link.download='x2shell-check.'+format;
  }
  applyResultFilter();
}
async function refresh() {
  if(!currentJob){lastJob=null;renderJobs([]);$('resultTools').hidden=true;busy=false;$('stop').hidden=true;setProgress(0);say('就绪');return;}
  const requested=currentJob;
  try {
    const job=await api('/api/jobs/'+encodeURIComponent(requested));
    if(currentJob!==requested) return;
    lastJob=job;renderJobs([job],'/api/jobs',false,{overview:true});updateResultTools();
    const active=['queued','running'].includes(job.state);
    busy=active;
    $('stop').hidden=!active;
    if(active){
      const total=Math.max(scanTotal,job.results.length);
      setProgress(total?Math.min(96,Math.round(job.results.length/total*100)):6);
      say(`检测中 · 已返回 ${job.results.length}${scanTotal?`/${scanTotal}`:''} 个目标`,'running');
    }else if(job.state==='done'){setProgress(100);say(`已完成 · ${job.results.length} 个结果`,'ok');}
    else{say(states[job.state]||job.state,'error');}
    if(!active)loadHistory();
  }catch(e){
    if(currentJob!==requested) return;
    if(e.status===404){currentJob=null;lastJob=null;busy=false;$('stop').hidden=true;try{sessionStorage.removeItem('php-selfcheck-current-job');}catch(_){}renderJobs([]);$('resultTools').hidden=true;setProgress(0);say('就绪');return;}
    throw e;
  }
}
$('scan').onclick = async () => {
  $('scan').disabled=true;
  try {
    const targets=$('targets').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
    if (!targets.length || targets.length>50) throw new Error('请输入 1–50 行目标；CIDR/范围会展开，最多 2048 个');
    const probe=Boolean($('probeNemesIis').checked),poc=Boolean($('nemesPoc').checked),ack=Boolean($('nemesPocAck').checked);
    const exec=Boolean($('nemesExec').checked),execAck=Boolean($('nemesExecAck').checked);
    if(poc&&!ack)throw new Error('注入验证需要先勾选“我确认已获得注入授权”');
    if(exec&&!execAck)throw new Error('命令执行需要先勾选“我确认已获得命令执行授权”');
    const nemes=probe||poc;
    const body={targets,headers_only:Boolean($('headersOnly').checked),probe_multipart:Boolean($('probeMultipart').checked),probe_upload_progress:Boolean($('probeProgress').checked),probe_nemes_iis:nemes,nemes_poc:poc,nemes_poc_ack:poc&&ack,nemes_exec:exec,nemes_exec_ack:exec&&execAck};
    const ports=$('ports').value.trim();if(ports)body.ports=ports;
    const versions=$('nemesVersions').value.trim();if(versions)body.nemes_versions=versions;
    if(nemes||exec){
      body.nemes_page=$('nemesPage').value.trim();body.nemes_host=$('nemesHost').value.trim();
      body.nemes_technique=$('nemesTechnique').value;
      const maxSegment=Number.parseInt($('nemesMaxSegment').value,10);
      if(Number.isFinite(maxSegment))body.nemes_max_segment=maxSegment;
      body.nemes_stop_on_first=Boolean($('nemesStopOnFirst').checked);
      const nonce=$('nemesNonce').value.trim();if(nonce)body.nemes_nonce=nonce;
      const retries=Number.parseInt($('nemesReadRetries').value,10),delay=Number.parseInt($('nemesReadDelay').value,10);
      if(Number.isFinite(retries))body.nemes_read_retries=retries;
      if(Number.isFinite(delay))body.nemes_read_delay=delay;
      const timeout=Number.parseInt($('nemesTimeout').value,10);
      if(Number.isFinite(timeout))body.nemes_timeout=timeout;
    }
    if(exec){
      const command=$('nemesExecCmd').value.trim();
      if(!command)throw new Error('请填写要执行的命令（默认 whoami）');
      body.nemes_exec_cmd=command;
    }
    if(poc){
      const dots=Number.parseInt($('nemesDots').value,10),concurrency=Number.parseInt($('nemesConcurrency').value,10);
      if(Number.isFinite(dots))body.nemes_dots=dots;
      if(Number.isFinite(concurrency))body.nemes_concurrency=concurrency;
      body.nemes_verify_tls=Boolean($('nemesVerifyTls').checked);body.nemes_fallback=Boolean($('nemesFallback').checked);
    }
    const submitted=await api('/api/scan',body);currentJob=submitted.id;lastJob=null;scanTotal=targets.length;
    try{sessionStorage.setItem('php-selfcheck-current-job',currentJob);sessionStorage.setItem('php-selfcheck-current-targets',String(scanTotal));}catch(_){}
    resultFilterMode='all';syncFilterButtons();$('resultFilter').value='';$('resultTools').hidden=true;renderJobs([]);
    setProgress(4);say('任务已提交，等待结果…','running');notice('任务已提交，检测结果会自动更新。');await refresh();
  } catch(e) { notice(e.message,true); } finally { $('scan').disabled=false; }
};
$('refresh').onclick=()=>refresh().catch(e=>notice(e.message,true));
$('stop').onclick=async()=>{
  if(!currentJob)return;
  $('stop').disabled=true;
  try{
    await api('/api/jobs/'+encodeURIComponent(currentJob)+'/stop',{});
    notice('已请求停止：当前请求结束后不再发起新目标。');
    await refresh();
  }catch(e){notice(e.message,true);}
  finally{$('stop').disabled=false;}
};
$('historyRefresh').onclick=()=>loadHistory().catch(e=>notice(e.message,true));
async function loadHistory(){
  const rows=await api('/api/jobs/history');
  const box=$('historyList');box.replaceChildren();
  if(!rows.length){box.append(node('p','暂无历史任务。','empty'));return;}
  const table=node('table'),thead=node('thead'),tr=node('tr');
  ['提交时间','状态','目标数','执行 / 注入确认','目标','操作'].forEach(t=>tr.append(node('th',t)));
  thead.append(tr);table.append(thead);
  const tbody=node('tbody');
  for(const j of rows){
    const row=node('tr');
    row.append(node('td',new Date(j.created*1000).toLocaleString()),node('td',states[j.state]||j.state),node('td',String(j.total)),node('td',j.confirmed?String(j.confirmed):'0'),node('td',(j.targets||[]).join('、')));
    const open=node('button','查看','secondary');
    open.onclick=()=>{
      currentJob=j.id;lastJob=null;scanTotal=j.total;
      try{sessionStorage.setItem('php-selfcheck-current-job',currentJob);sessionStorage.setItem('php-selfcheck-current-targets',String(scanTotal));}catch(_){}
      refresh().catch(e=>notice(e.message,true));
    };
    const td=node('td');td.append(open);row.append(td);tbody.append(row);
  }
  table.append(tbody);const wrap=node('div',undefined,'tablewrap');wrap.append(table);box.append(wrap);
}
$('targets').oninput=updateTargetCount;
$('resultFilter').oninput=applyResultFilter;
for(const button of $('resultFilters').querySelectorAll('button')){
  button.onclick=()=>{resultFilterMode=button.dataset.filter||'all';syncFilterButtons();applyResultFilter();};
}
$('copyAffected').onclick=async()=>{
  const rows=(lastJob?.results||[]).filter(needsReview);
  if(!rows.length){notice('当前没有需要优先复核的目标。');return;}
  const text=rows.map(r=>[r.target,r.verdict,resultSpecialties(r).map(x=>x[0]).join('/'),r.reason||''].join('\t')).join('\n');
  try{await navigator.clipboard.writeText(text);notice(`已复制 ${rows.length} 个需优先复核目标。`);}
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
let probePermissions={multipart:false,progress:false,nemes:false,nemesPoc:false,nemesExec:false};
function updateProbeOptions(){
  const restricted=Boolean($('headersOnly').checked);
  for(const [id,allowed] of [['probeMultipart',probePermissions.multipart],['probeProgress',probePermissions.progress]]){$(id).disabled=!allowed||restricted;if($(id).disabled)$(id).checked=false;}
  const canProbe=probePermissions.nemes,canPoc=probePermissions.nemesPoc&&!restricted,canExec=probePermissions.nemesExec&&!restricted;
  $('probeNemesIis').disabled=(!canProbe&&!canPoc&&!canExec)||restricted;if($('probeNemesIis').disabled)$('probeNemesIis').checked=false;
  $('nemesPoc').disabled=!canPoc;if($('nemesPoc').disabled)$('nemesPoc').checked=false;
  const pocActive=$('nemesPoc').checked;
  $('nemesPocAck').disabled=!pocActive;if(!pocActive)$('nemesPocAck').checked=false;
  $('nemesExec').disabled=!canExec;if($('nemesExec').disabled)$('nemesExec').checked=false;
  const execActive=$('nemesExec').checked;
  $('nemesExecAck').disabled=!execActive;if(!execActive)$('nemesExecAck').checked=false;
  $('nemesExecCmd').disabled=!execActive;
  const optionActive=$('probeNemesIis').checked||pocActive||execActive;
  for(const id of ['nemesPage','nemesHost'])$(id).disabled=!optionActive;
  for(const id of ['nemesDots','nemesConcurrency','nemesFallback','nemesVerifyTls','nemesTechnique','nemesMaxSegment','nemesStopOnFirst','nemesNonce','nemesReadRetries','nemesReadDelay','nemesTimeout'])$(id).disabled=!optionActive;
}
$('headersOnly').onchange=updateProbeOptions;
$('probeNemesIis').onchange=updateProbeOptions;
$('nemesPoc').onchange=updateProbeOptions;
$('nemesExec').onchange=updateProbeOptions;
async function boot() {
  try {
    const me=await api('/api/me'); $('account').textContent=me.allow_anonymous ? '免密码访问 · 当前浏览器独立会话' : `${me.user} · 个人工作台`;
    if(me.headers_only) { $('account').textContent+=' · 仅响应头检测'; $('headersOnly').checked=true; $('headersOnly').disabled=true; }
    if(!me.scope_configured) notice('管理员尚未配置资产网段白名单，检测将被拒绝。请先按部署说明配置。',true);
    probePermissions={multipart:Boolean(me.probe_multipart_allowed),progress:Boolean(me.probe_upload_progress_allowed),nemes:Boolean(me.probe_nemes_iis_allowed),nemesPoc:Boolean(me.nemes_poc_allowed),nemesExec:Boolean(me.nemes_exec_allowed)};
    if(typeof me.nemes_poc_dots==='number')$('nemesDots').value=me.nemes_poc_dots;
    if(typeof me.nemes_poc_concurrency==='number')$('nemesConcurrency').value=me.nemes_poc_concurrency;
    if(typeof me.nemes_technique==='string')$('nemesTechnique').value=me.nemes_technique;
    if(typeof me.nemes_max_segment==='number')$('nemesMaxSegment').value=me.nemes_max_segment;
    if(typeof me.nemes_timeout==='number')$('nemesTimeout').value=me.nemes_timeout;
    $('nemesStopOnFirst').checked=Boolean(me.nemes_stop_on_first);
    $('nemesFallback').checked=me.nemes_poc_fallback!==false;
    $('nemesVerifyTls').checked=me.nemes_poc_insecure_tls===false;
    if(typeof me.nemes_poc_page==='string')$('nemesPage').value=me.nemes_poc_page;
    if(typeof me.nemes_poc_host_header==='string')$('nemesHost').value=me.nemes_poc_host_header;
    updateProbeOptions();
    const defaults=me.collection_defaults || {};
    for(const [id,key] of [['collectPhpCommand','php_command'],['collectJavaCommand','java_command'],['collectJavaAttach','java_attach'],['collectNginx2Root','nginx2root'],['collectApache2Root','apache2root'],['collectPackageAudit','package_audit'],['collectMiddleware','middleware'],['collectModules','php_modules'],['collectPorts','ports'],['collectWeb','web_probe']])if(typeof defaults[key]==='boolean')$(id).checked=defaults[key];
    updateCollectCommand();
    updateTargetCount();
    await refresh();
    if(!currentJob)await loadHistory();
  } catch(e) { notice(e.message,true); }
}
setInterval(()=>{if(busy) refresh().catch(e=>notice(e.message,true));},2500);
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
