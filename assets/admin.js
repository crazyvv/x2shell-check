'use strict';
let offset=0,search='',total=0,verdict='',sort='newest';
const limit=25;
let historyRequest=0;
function showLogin(){
  historyRequest++;
  $('dashboard').hidden=true;$('loginPanel').hidden=false;
  $('jobs').replaceChildren();$('summary').replaceChildren();$('adminAccount').textContent='';
  clearRuleEditor();clearSettingsEditor();
}
async function loadHistory(){
  const requestId=++historyRequest;
  try {
    const data=await api(`/api/admin/jobs?offset=${offset}&limit=${limit}&search=${encodeURIComponent(search)}&verdict=${encodeURIComponent(verdict)}&sort=${encodeURIComponent(sort)}`);
    if(requestId!==historyRequest)return;
    total=data.total;
    if(offset>0 && !data.jobs.length && total>0){offset=Math.floor((total-1)/limit)*limit;return loadHistory();}
    if(!total)offset=0;
    renderJobs(data.jobs,'/api/admin/jobs',true,{verdict,deleteJob});
    const selected=verdict;$('verdictFilter').replaceChildren(node('option','全部检测结论'));$('verdictFilter').children[0].value='';
    const choices=new Set(Object.keys(data.summary.verdicts));if(selected)choices.add(selected);
    for(const label of [...choices].sort()){const option=node('option',`${label}（${data.summary.verdicts[label] || 0} 个目标）`);option.value=label;$('verdictFilter').append(option);}
    $('verdictFilter').value=selected;
    $('summary').replaceChildren(node('p',`累计扫描 ${data.summary.jobs} 次 · 主机材料 ${data.summary.reports} 份`,'summary-overview'));
    for(const [state,count] of Object.entries(data.summary.states)) $('summary').append(node('span',`${states[state] || state}：${count}`,'summary-state'));
    const verdicts=node('div',undefined,'summary-verdicts');for(const [verdict,count] of Object.entries(data.summary.verdicts)) verdicts.append(node('span',`${verdict}：${count}`));$('summary').append(verdicts);
    $('pageInfo').textContent=`匹配 ${total} 条 · 第 ${Math.floor(offset/limit)+1} 页`;
    $('previous').disabled=offset===0;$('next').disabled=offset+limit>=total;
  } catch(e){if(e.status===401)showLogin();throw e;}
}
async function enterDashboard(user){
  $('adminAccount').textContent=`${user} · 管理员`;$('loginPanel').hidden=true;$('dashboard').hidden=false;await loadHistory();await loadRules();await loadSettings();
}
$('loginForm').onsubmit=async event=>{
  event.preventDefault();$('loginButton').disabled=true;
  const password=$('adminPassword').value;$('adminPassword').value='';
  try{const me=await api('/api/admin/login',{user:$('adminUser').value.trim(),password});offset=0;await enterDashboard(me.user);notice('');}
  catch(e){notice(e.message,true);}finally{$('loginButton').disabled=false;}
};
$('logout').onclick=async()=>{try{await api('/api/admin/logout',{});showLogin();notice('已退出管理员登录。');}catch(e){notice(e.message,true);}};
function applyFilters(){offset=0;search=$('search').value.trim();verdict=$('verdictFilter').value;sort=$('sortOrder').value;loadHistory().catch(e=>notice(e.message,true));}
$('searchForm').onsubmit=event=>{event.preventDefault();applyFilters();};
$('verdictFilter').onchange=applyFilters;$('sortOrder').onchange=applyFilters;
async function deleteJob(job){
  const count=job.total_results ?? job.results.length;
  if(!confirm(`确认删除这次扫描？\n任务：${job.id}\n将删除整次扫描的 ${count} 个结果，包括当前筛选中隐藏的结果。主机材料和审计记录保留。`))return;
  try{await api(`/api/admin/jobs/${encodeURIComponent(job.id)}/delete`,{confirm:true});await loadHistory();notice('扫描记录已删除。');}
  catch(e){if(e.status===401)showLogin();notice(e.message,true);}
}
$('adminRefresh').onclick=()=>loadHistory().catch(e=>notice(e.message,true));
$('previous').onclick=()=>{offset=Math.max(0,offset-limit);loadHistory().catch(e=>notice(e.message,true));};
$('next').onclick=()=>{offset+=limit;loadHistory().catch(e=>notice(e.message,true));};
let ruleRevision=null,ruleBuiltin=null,ruleBase='',selectedRule='',ruleGeneration=0,ruleObjectDirty=false;
function ruleNotice(message,error=false){$('rulesNotice').textContent=message;$('rulesNotice').className=error?'rule-error':'rule-success';}
function clearRuleEditor(){ruleGeneration++;ruleRevision=null;ruleBuiltin=null;ruleBase='';selectedRule='';ruleObjectDirty=false;$('rulesDocument').value='';$('ruleObject').value='';$('ruleSelect').replaceChildren();$('rulesMeta').textContent='';$('rulesVersion').value='';$('ruleSearch').value='';ruleNotice('');}
function parseRuleDraft(){const doc=JSON.parse($('rulesDocument').value);if(!doc || typeof doc!=='object' || !Array.isArray(doc.rules))throw Error('完整 JSON 必须包含 rules 数组');if(!Array.isArray(doc.disabled_rules ?? []))throw Error('disabled_rules 必须是数组');return doc;}
function draftRuleMap(doc){const map=new Map();if((doc.mode || 'extend')==='extend')for(const rule of ruleBuiltin?.rules || [])map.set(rule.id,rule);for(const rule of doc.rules)map.set(rule.id,rule);return map;}
function renderRuleList(){
  const doc=parseRuleDraft(),map=draftRuleMap(doc),disabled=new Set(doc.disabled_rules || []),query=$('ruleSearch').value.trim().toLowerCase();
  $('rulesVersion').value=doc.version || '';
  $('ruleSelect').replaceChildren();
  for(const [id,rule] of map){if(query && !`${id} ${rule.name}`.toLowerCase().includes(query))continue;const option=node('option',`${disabled.has(id)?'停用':'启用'} · ${id} · ${rule.name || ''}`);option.value=id;$('ruleSelect').append(option);}
  if([...$('ruleSelect').children].some(o=>o.value===selectedRule))$('ruleSelect').value=selectedRule;
  else selectedRule=$('ruleSelect').children[0]?.value || '';
  $('ruleSelect').value=selectedRule;selectRule();
}
function selectRule(){
  selectedRule=$('ruleSelect').value || '';const doc=parseRuleDraft(),rule=draftRuleMap(doc).get(selectedRule);
  $('ruleObject').value=rule?JSON.stringify(rule,null,2):'';ruleObjectDirty=false;
  $('ruleToggle').disabled=!rule;$('ruleRemove').disabled=!doc.rules.some(r=>r.id===selectedRule);
  $('ruleToggle').textContent=(doc.disabled_rules || []).includes(selectedRule)?'启用所选规则':'禁用所选规则';
}
function updateRuleDraft(doc){$('rulesDocument').value=JSON.stringify(doc,null,2);renderRuleList();ruleNotice('草稿已修改，校验并保存后才会生效。');}
function acceptRuleData(data){ruleRevision=data.revision;ruleBuiltin=JSON.parse(data.builtin_document);ruleBase=data.document;$('rulesDocument').value=data.document;$('rulesMeta').textContent=`当前修订 ${data.revision} · ${data.metadata.version} · ${data.metadata.rule_count} 条有效规则 · ${data.origin==='database'?'数据库保存':data.origin==='file'?'启动文件':'内置默认'}`;renderRuleList();}
async function loadRules(){const generation=++ruleGeneration;const data=await api('/api/admin/fingerprints');if(generation!==ruleGeneration)return;acceptRuleData(data);ruleNotice('');}
function ruleAction(fn){try{fn();}catch(e){ruleNotice(e.message,true);}}
$('rulesReload').onclick=()=>{if(ruleRevision!==null && (ruleObjectDirty || $('rulesDocument').value!==ruleBase) && !confirm('重新加载会丢弃尚未保存的草稿，是否继续？'))return;loadRules().catch(e=>{if(e.status===401)showLogin();ruleNotice(e.message,true);});};
$('ruleSearch').oninput=()=>{if(ruleObjectDirty){ruleNotice('请先应用单条修改到草稿，再筛选规则。',true);return;}ruleAction(renderRuleList);};$('ruleSelect').onchange=()=>{if(ruleObjectDirty && !confirm('单条修改尚未应用到草稿，切换会丢弃这些修改，是否继续？')){$('ruleSelect').value=selectedRule;return;}ruleAction(selectRule);};
$('ruleObject').oninput=()=>{ruleObjectDirty=true;ruleNotice('单条修改尚未应用，请点击“应用单条修改到草稿”。');};
$('ruleNew').onclick=()=>{if(ruleObjectDirty && !confirm('单条修改尚未应用，新增会丢弃这些修改，是否继续？'))return;selectedRule='';$('ruleSelect').value='';ruleObjectDirty=true;$('ruleToggle').disabled=true;$('ruleRemove').disabled=true;$('ruleObject').value=JSON.stringify({id:'custom-app',name:'自定义应用',category:'framework',runtime:'unknown',confidence:'low',any:[{source:'header',header:'x-app',pattern:'^your-app$'}]},null,2);ruleNotice('编辑新规则后点击“应用单条修改到草稿”。');};
$('ruleApply').onclick=()=>ruleAction(()=>{const doc=parseRuleDraft(),rule=JSON.parse($('ruleObject').value);if(!rule || typeof rule.id!=='string')throw Error('规则需要字符串 ID');if(selectedRule && rule.id!==selectedRule)throw Error('编辑时请保持 ID 不变；更换 ID 请使用新增规则');if(!selectedRule && draftRuleMap(doc).has(rule.id))throw Error('ID 已存在，请选择该规则进行编辑');const at=doc.rules.findIndex(r=>r.id===rule.id);if(at>=0)doc.rules[at]=rule;else doc.rules.push(rule);selectedRule=rule.id;updateRuleDraft(doc);});
$('ruleToggle').onclick=()=>ruleAction(()=>{if(ruleObjectDirty)throw Error('请先应用单条修改，再启用或禁用');const doc=parseRuleDraft();if(!selectedRule)return;const disabled=new Set(doc.disabled_rules || []);if(disabled.has(selectedRule))disabled.delete(selectedRule);else disabled.add(selectedRule);doc.disabled_rules=[...disabled];updateRuleDraft(doc);});
$('ruleRemove').onclick=()=>ruleAction(()=>{if(ruleObjectDirty)throw Error('请先应用单条修改，再删除规则');const doc=parseRuleDraft();doc.rules=doc.rules.filter(r=>r.id!==selectedRule);doc.disabled_rules=(doc.disabled_rules || []).filter(id=>id!==selectedRule);updateRuleDraft(doc);});
$('rulesVersion').onchange=()=>ruleAction(()=>{if(ruleObjectDirty){$('rulesVersion').value=parseRuleDraft().version || '';throw Error('请先应用单条修改，再修改库版本');}const doc=parseRuleDraft();doc.version=$('rulesVersion').value.trim();updateRuleDraft(doc);});
$('rulesFormat').onclick=()=>ruleAction(()=>{if(ruleObjectDirty)throw Error('请先应用单条修改，再刷新完整草稿');updateRuleDraft(parseRuleDraft());});
$('rulesBuiltin').onclick=()=>ruleAction(()=>{if((ruleObjectDirty || $('rulesDocument').value!==ruleBase) && !confirm('加载内置库会替换当前草稿，是否继续？'))return;if(!ruleBuiltin)throw Error('请先加载特征库');updateRuleDraft(JSON.parse(JSON.stringify(ruleBuiltin)));});
function setRuleBusy(busy){for(const id of ['ruleObject','rulesDocument','rulesVersion','ruleSearch','ruleSelect','ruleApply','ruleToggle','ruleRemove','ruleNew','rulesReload','rulesFormat','rulesBuiltin','rulesSave','rulesValidate'])$(id).disabled=busy;if(!busy && ruleRevision!==null){try{$('ruleRemove').disabled=!parseRuleDraft().rules.some(r=>r.id===selectedRule);$('ruleToggle').disabled=!selectedRule;}catch(_){}}}
async function submitRuleDraft(save){
  if(ruleObjectDirty){ruleNotice('单条修改尚未应用，请先应用到草稿。',true);return;}
  if(ruleRevision===null){ruleNotice('请先加载特征库。',true);return;}
  const generation=ruleGeneration,document=$('rulesDocument').value;
  setRuleBusy(true);
  try{const data=await api('/api/admin/fingerprints/'+(save?'save':'validate'),{document,revision:ruleRevision});if(generation!==ruleGeneration)return;if(save){acceptRuleData(data);ruleNotice('已保存并立即启用，新提交的扫描使用该修订。');}else ruleNotice(`校验通过：${data.metadata.rule_count} 条有效规则；尚未保存。`);}
  catch(e){if(e.status===401)showLogin();ruleNotice(e.message,true);}
  finally{setRuleBusy(false);}
}
$('rulesValidate').onclick=()=>submitRuleDraft(false);$('rulesSave').onclick=()=>submitRuleDraft(true);
let settingsRevision=null,settingsGeneration=0,settingsBase='';
function settingsNotice(message,error=false){$('settingsNotice').textContent=message;$('settingsNotice').className=error?'rule-error':'rule-success';}
function clearSettingsEditor(){settingsGeneration++;settingsRevision=null;settingsBase='';$('settingsDocument').value='';$('settingsFile').value='';$('settingsSwitches').replaceChildren();$('settingsMeta').textContent='';$('settingsDeployment').textContent='';settingsNotice('');}
function settingsSwitches(){
  const doc=JSON.parse($('settingsDocument').value),root=$('settingsSwitches');
  root.replaceChildren();root.className='settings-groups';
  const persist=(mutate,message)=>{try{const current=JSON.parse($('settingsDocument').value);mutate(current);$('settingsDocument').value=JSON.stringify(current,null,2);settingsNotice(message);}catch(e){settingsNotice(e.message,true);}};
  const group=(title,note)=>{const section=node('section',undefined,'settings-group');section.append(node('h3',title),node('p',note,'group-note'));root.append(section);return section;};
  const toggle=(container,label,checked,onChange)=>{const input=node('input');input.type='checkbox';input.checked=checked;input.disabled=settingsBusy;input.onchange=()=>onChange(input.checked);const wrap=node('label',undefined,'settings-toggle');wrap.append(input,node('span',label));container.append(wrap);};
  const edit=(container,label,value,onChange,placeholder)=>{const input=node('input');input.type='text';input.value=value;if(placeholder)input.placeholder=placeholder;input.disabled=settingsBusy;input.onchange=()=>onChange(input.value.trim());const wrap=node('label',undefined,'settings-field');wrap.append(node('span',label),input);container.append(wrap);};
  const area=(container,label,value,onChange)=>{const input=node('textarea');input.value=value;input.rows=6;input.disabled=settingsBusy;input.onchange=()=>onChange(input.value);const wrap=node('label',undefined,'settings-field');wrap.append(node('span',label),input);container.append(wrap);};
  const top=(container,key,label)=>toggle(container,label,doc[key]===true,v=>persist(c=>{c[key]=v;},'草稿已修改，保存后生效。'));
  const collect=(container,key,label)=>toggle(container,label,doc.collection_defaults?.[key]===true,v=>persist(c=>{c.collection_defaults=c.collection_defaults||{};c.collection_defaults[key]=v;},'采集默认选项草稿已修改，保存后生效。'));
  const poc=doc.nemes_poc&&typeof doc.nemes_poc==='object'?doc.nemes_poc:{};
  const patchPoc=(mutate)=>persist(c=>{c.nemes_poc=c.nemes_poc||{};mutate(c.nemes_poc);},'NemesIIS 注入验证参数草稿已修改，保存后生效。');

  const access=group('访问与检测边界','控制访问方式与强制模式；网段、域名和端口白名单仍在下方 JSON 中编辑。');
  top(access,'allow_anonymous','允许免密码访问');
  top(access,'allow_without_whitelist','允许空白名单');
  top(access,'headers_only','强制仅响应头检查');

  const php=group('PHP2Shell','PHP 专项检查与采集默认值。');
  top(php,'probe_multipart','允许开发者选择小型 multipart 检查');
  top(php,'probe_upload_progress','允许普通文本上传进度观察（可能产生业务写入）');
  collect(php,'php_command','默认采集 PHP 命令配置');
  collect(php,'php_modules','默认采集 PHP 模块');

  const java=group('Java4Shell','Java 主机核验默认值；命令仍在目标主机手工执行。');
  collect(java,'java_command','默认采集 Java4Shell 主机条件');
  collect(java,'java_attach','默认读取 JVM 生效参数（诊断附加）');

  const nginx=group('Nginx2Root','NGINX 主机核验默认值。');
  collect(nginx,'nginx2root','默认采集 Nginx2Root 主机条件');

  const apache=group('Apache2Root','Apache 主机核验默认值。');
  collect(apache,'apache2root','默认采集 Apache2Root 主机条件');

  const iis=group('NemesIIS（IIS / ASP.NET）','被动指纹始终可用；主动验证需管理员允许，并由操作者每次确认。版本文件相对路径按配置文件目录解析。');
  top(iis,'probe_nemes_iis','允许 NemesIIS 被动指纹（复用已有响应，不额外发请求）');
  toggle(iis,'允许注入验证（每次扫描仍需操作者确认授权）',poc.enabled===true,v=>patchPoc(p=>{p.enabled=v;}));
  edit(iis,'注入路径穿越段数（1–32，默认 8）',String(poc.dots??8),v=>patchPoc(p=>{const n=Number(v);if(!Number.isInteger(n)||n<1||n>32)throw Error('穿越段数需为 1–32 的整数');p.dots=n;}));
  edit(iis,'服务器侧版本核对文件（每行 host<TAB>版本或 release=键）',poc.versions_file||'',v=>patchPoc(p=>{if(v)p.versions_file=v;else delete p.versions_file;}),'nemes-versions.txt');
  const template=node('a','下载版本核对模板');template.href='/nemes-versions.txt';template.download='nemes-versions.txt';template.className='group-link';iis.append(template);
  const winsxsTemplate=node('a','下载默认 WinSxS 候选表');winsxsTemplate.href='/nemes-winsxs.txt';winsxsTemplate.download='nemes-winsxs.txt';winsxsTemplate.className='group-link';iis.append(winsxsTemplate);
  area(iis,'WinSxS 候选目录（每行一个；留空使用内置 51 条默认）',(Array.isArray(poc.winsxs)?poc.winsxs:[]).join('\n'),v=>patchPoc(p=>{const lines=v.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);if(lines.length)p.winsxs=lines;else delete p.winsxs;}));
  edit(iis,'前置探测与注入页面路径（如 /login.aspx；留空自动选取）',poc.page||'',v=>patchPoc(p=>{if(v)p.page=v;else delete p.page;}),'/Default.aspx（可选）');
  edit(iis,'注入请求 Host 头覆盖（留空按目标推导）',poc.host_header||'',v=>patchPoc(p=>{if(v)p.host_header=v;else delete p.host_header;}),'默认取目标');
  edit(iis,'注入验证并发目标数（1–32，默认 2）',String(poc.concurrency??2),v=>patchPoc(p=>{const n=Number(v);if(!Number.isInteger(n)||n<1||n>32)throw Error('并发需为 1–32 的整数');p.concurrency=n;}));
  toggle(iis,'https 握手失败时回退 http（参考实现 -fallback）',poc.fallback!==false,v=>patchPoc(p=>{p.fallback=v;}));
  toggle(iis,'跳过 TLS 证书校验（默认开启，与参考实现一致）',poc.insecure_tls!==false,v=>patchPoc(p=>{p.insecure_tls=v;}));
  edit(iis,'注入技术 universal / page-cookieless / page（默认 universal）',poc.technique||'universal',v=>patchPoc(p=>{if(!['universal','page-cookieless','page'].includes(v))throw Error('注入技术需为 universal / page-cookieless / page');p.technique=v;}));
  edit(iis,'段长度上限 http.sys UrlSegmentMaxLength（1–4096，默认 260）',String(poc.max_segment??260),v=>patchPoc(p=>{const n=Number(v);if(!Number.isInteger(n)||n<1||n>4096)throw Error('段长度上限需为 1–4096 的整数');p.max_segment=n;}));
  toggle(iis,'第一个候选落点失败后停止（--stop-on-first）',poc.stop_on_first===true,v=>patchPoc(p=>{p.stop_on_first=v;}));
  edit(iis,'命令输出读回重试次数（1–10，默认 3）',String(poc.read_retries??3),v=>patchPoc(p=>{const n=Number(v);if(!Number.isInteger(n)||n<1||n>10)throw Error('重试次数需为 1–10 的整数');p.read_retries=n;}));
  edit(iis,'命令输出重试间隔毫秒（0–5000，默认 500）',String(poc.read_delay_ms??500),v=>patchPoc(p=>{const n=Number(v);if(!Number.isInteger(n)||n<0||n>5000)throw Error('重试间隔需为 0–5000 的整数');p.read_delay_ms=n;}));
  edit(iis,'原始注入请求超时秒数（1–120，默认 15）',String(poc.timeout_secs??15),v=>patchPoc(p=>{const n=Number(v);if(!Number.isInteger(n)||n<1||n>120)throw Error('超时需为 1–120 的整数');p.timeout_secs=n;}));
  toggle(iis,'允许命令执行验证（每次扫描仍需操作者确认授权）',poc.exec_enabled===true,v=>patchPoc(p=>{p.exec_enabled=v;}));

  const host=group('通用主机采集','跨专项的本机采集默认值；实际采集仍需在目标主机运行命令。');
  collect(host,'package_audit','默认采集软件包补丁');
  collect(host,'middleware','默认采集中间件');
  collect(host,'ports','默认采集监听端口');
  collect(host,'web_probe','默认本机 Web 探测');
}
function acceptSettings(data){settingsRevision=data.revision;settingsBase=data.document;$('settingsDocument').value=data.document;$('settingsMeta').textContent=`配置修订 ${data.revision} · ${data.origin==='database'?'数据库保存':'启动 JSON'}`;if(data.deployment)$('settingsDeployment').textContent=JSON.stringify(data.deployment,null,2);settingsSwitches();}
async function loadSettings(){const generation=++settingsGeneration;const data=await api('/api/admin/settings');if(generation!==settingsGeneration)return;acceptSettings(data);settingsNotice('');}
let settingsBusy=false;
function setSettingsBusy(busy){settingsBusy=busy;for(const id of ['settingsDocument','settingsFile','settingsExport','settingsReload','settingsValidate','settingsSave'])$(id).disabled=busy;try{settingsSwitches();}catch(_){}}
$('settingsDocument').oninput=()=>{try{settingsSwitches();settingsNotice('草稿已修改，校验并保存后生效。');}catch(e){$('settingsSwitches').replaceChildren();settingsNotice('JSON 尚未完整：'+e.message,true);}};
$('settingsReload').onclick=()=>{if(settingsRevision!==null && $('settingsDocument').value!==settingsBase && !confirm('重新加载会丢弃未保存的配置草稿，是否继续？'))return;loadSettings().catch(e=>{if(e.status===401)showLogin();settingsNotice(e.message,true);});};
async function submitSettings(save){
  if(settingsRevision===null){settingsNotice('请先加载当前配置。',true);return;}
  const generation=settingsGeneration,document=$('settingsDocument').value;setSettingsBusy(true);
  try{const data=await api('/api/admin/settings/'+(save?'save':'validate'),{document,revision:settingsRevision});if(generation!==settingsGeneration)return;if(save){acceptSettings(data);settingsNotice('配置已保存并生效。新提交的扫描使用该修订，开发者页面刷新后更新可选项。');}else settingsNotice('配置校验通过，尚未保存。');}
  catch(e){if(e.status===401)showLogin();settingsNotice(e.message,true);}finally{setSettingsBusy(false);}
}
$('settingsFile').onchange=async()=>{
  const file=$('settingsFile').files[0],generation=settingsGeneration;if(!file)return;
  try{if(file.size>262144)throw Error('请选择不超过 256 KiB 的配置 JSON');const raw=JSON.parse(await file.text());if(generation!==settingsGeneration)return;const doc=JSON.parse($('settingsDocument').value);
    for(const key of ['allow_anonymous','allow_without_whitelist','allowed_networks','allowed_domains','allowed_ports','probe_multipart','probe_upload_progress','probe_nemes_iis','nemes_poc','headers_only','collection_defaults'])if(Object.hasOwn(raw,key))doc[key]=raw[key];
    $('settingsDocument').value=JSON.stringify(doc,null,2);settingsSwitches();settingsNotice('已导入在线字段为草稿，校验并保存后生效；账号、部署路径及其他字段不会导入。');
  }catch(e){settingsNotice(e.message,true);}finally{$('settingsFile').value='';}
};
$('settingsExport').onclick=()=>{try{const text=JSON.stringify(JSON.parse($('settingsDocument').value),null,2),url=URL.createObjectURL(new Blob([text],{type:'application/json'})),link=node('a');link.href=url;link.download='x2shell-check-online-settings.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),0);settingsNotice('已导出当前草稿的在线字段，不含账号凭据；可合并到服务器配置 JSON。');}catch(e){settingsNotice(e.message,true);}};
$('settingsValidate').onclick=()=>submitSettings(false);$('settingsSave').onclick=()=>submitSettings(true);
(async()=>{try{const me=await api('/api/admin/me');await enterDashboard(me.user);}catch(e){showLogin();if(e.status!==401)notice(e.message,true);}})();
