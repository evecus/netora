import { exec, spawn, listPackages, getPackagesInfo, toast } from './kernelsu.mjs';

const DATA = '/data/adb/netora';
const CLI = DATA + '/bin/netora';
const $ = (s) => document.querySelector(s);
const main = $('#main');
let cfg = null;
let statusTimer = null;
let logChild = null;

function showToast(msg) { toast(msg); }
function cmd(c) { return exec(`${CLI} ${c}`); }

async function run(c) {
  const r = await cmd(c);
  if (r.errno !== 0) { showToast('命令失败: ' + (r.stderr || r.stdout || '').trim().slice(0, 200)); }
  return r;
}

function esc(s) { return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

// ---------- 状态页 ----------
function renderStatus(st) {
  const running = st.running;
  return `
  <div class="card">
    <h2>运行状态 <button class="btn ghost" id="refresh" style="float:right;padding:4px 12px;font-size:12px">刷新</button></h2>
    <div class="grid">
      <div class="kv"><div class="k">代理核心</div><div class="v ${running?'ok':'off'}">${running?'运行中':'已停止'}</div></div>
      <div class="kv"><div class="k">PID</div><div class="v">${st.pid ?? '-'}</div></div>
      <div class="kv"><div class="k">防火墙后端</div><div class="v">${esc(st.firewall_backend)||'-'}</div></div>
      <div class="kv"><div class="k">当前 Profile</div><div class="v">${esc(st.profile)||'-'}</div></div>
      <div class="kv"><div class="k">核心二进制</div><div class="v">${esc(st.run_binary)||'-'}</div></div>
      <div class="kv"><div class="k">启动时间</div><div class="v">${st.started_at ? esc(st.started_at.replace('T',' ').slice(0,19)) : '-'}</div></div>
    </div>
    <div class="actions row">
      <button class="btn" id="s-start">启动</button>
      <button class="btn ghost" id="s-stop">停止</button>
      <button class="btn ghost" id="s-renew">重建规则</button>
    </div>
    <div class="hint">「重建规则」用于网络变化后刷新内网地址集合与大陆 IP 集合（已移除常驻 watcher，需手动触发）。</div>
  </div>`;
}

async function tabStatus() {
  main.innerHTML = `<div class="card"><h2>状态</h2><div id="st-body">加载中…</div></div>`;
  const st = JSON.parse((await cmd('status')).stdout || '{}');
  $('#st-body').innerHTML = renderStatus(st);
  bindStatusActions();
}

function bindStatusActions() {
  $('#refresh')?.addEventListener('click', tabStatus);
  $('#s-start')?.addEventListener('click', async () => { await run('start'); tabStatus(); });
  $('#s-stop')?.addEventListener('click', async () => { await run('stop'); tabStatus(); });
  $('#s-renew')?.addEventListener('click', async () => { await run('renew'); showToast('规则已重建'); });
}

// ---------- 启停页 ----------
function renderControl() {
  return `
  <div class="card">
    <h2>核心控制</h2>
    <div class="row">
      <button class="btn" id="c-start">启动</button>
      <button class="btn ghost" id="c-stop">停止</button>
      <button class="btn ghost" id="c-restart">重启</button>
    </div>
    <div class="hint">启动/停止会同时下发/清理透明代理规则。CLI 执行完即退出，核心进程独立常驻。</div>
  </div>
  <div class="card">
    <h2>实时日志 <button class="btn ghost" id="log-stop" style="float:right;padding:4px 12px;font-size:12px">停止跟随</button></h2>
    <div class="logbox" id="logbox">点「启动」后将自动跟随核心日志…</div>
  </div>`;
}

function startLogFollow() {
  if (logChild) { try { logChild.kill(); } catch(e){} logChild = null; }
  const box = $('#logbox'); if (!box) return;
  box.textContent = '';
  const p = spawn('tail', ['-f', DATA + '/log/core.log']);
  logChild = p;
  p.stdout.on('data', (chunk) => { box.textContent += chunk.toString(); box.scrollTop = box.scrollHeight; });
  p.stderr.on('data', (chunk) => { box.innerHTML += `<span class="err">${esc(chunk.toString())}</span>`; });
}

function tabControl() {
  main.innerHTML = renderControl();
  $('#c-start')?.addEventListener('click', async () => { await run('start'); startLogFollow(); });
  $('#c-stop')?.addEventListener('click', async () => { await run('stop'); if (logChild) { try{logChild.kill();}catch(e){} logChild=null; } });
  $('#c-restart')?.addEventListener('click', async () => { await run('restart'); startLogFollow(); });
  $('#log-stop')?.addEventListener('click', () => { if (logChild) { try{logChild.kill();}catch(e){} logChild=null; showToast('已停止跟随'); } });
}

// ---------- 启动配置 ----------
function renderLaunch() {
  const c = cfg.core;
  const binList = c.binary_list ?? [];
  const argList = c.args_list ?? [];
  return `
  <div class="card">
    <h2>启动配置</h2>
    <label class="field"><span>可执行文件（可自定义路径，不固定核心类型）</span>
      <input id="f-bin" list="bin-opts" value="${esc(c.run_binary)}" placeholder="直接输入核心二进制绝对路径">
      <datalist id="bin-opts">${binList.map(b=>`<option value="${esc(b)}"></option>`).join('')}</datalist>
    </label>
    <div class="hint">可直接输入任意核心路径，也可从候选下拉中选择。候选项在下方「可执行文件路径候选」维护。</div>
    <label class="field" style="margin-top:14px"><span>启动参数（支持引号）</span>
      <input id="f-args" list="args-opts" value="${esc(c.run_args)}" placeholder="直接输入启动参数">
      <datalist id="args-opts">${argList.map(a=>`<option value="${esc(a)}"></option>`).join('')}</datalist>
    </label>
    <label class="field"><span>Profile 文件</span><select id="f-profile" data-cur="${esc(c.profile)}"></select></label>
    <label class="field"><span>防回环身份 (user:group)</span><input id="f-ug" value="${esc(c.run_user_group)}"></label>
    <label class="field"><span>配置检查参数（留空跳过）</span><input id="f-check" value="${esc(c.check_args)}" placeholder="check -c /data/adb/netora/run/config.yaml"></label>
    <label class="field"><span>启动延迟（秒）</span><input id="f-delay" type="number" value="${c.start_delay||0}"></label>
  </div>
  <div class="card">
    <h2>候选池</h2>
    <label class="field"><span>可执行文件路径候选（逗号分隔）</span><input id="f-binlist" value="${esc(binList.join(', '))}"></label>
    <label class="field"><span>启动参数候选（每行一条）</span><textarea id="f-arglist" style="min-height:120px">${esc(argList.join('\n'))}</textarea></label>
    <div class="actions"><button class="btn" id="launch-save">保存配置</button></div>
  </div>`;
}

async function tabLaunch() {
  if (!cfg) cfg = JSON.parse((await cmd('config json')).stdout);
  main.innerHTML = renderLaunch();
  // 填 profile 下拉
  const profiles = JSON.parse((await cmd('profile list')).stdout || '[]');
  const sel = $('#f-profile'); const cur = sel.dataset.cur;
  sel.innerHTML = profiles.map(p=>`<option value="${esc(p)}" ${p===cur?'selected':''}>${esc(p)}</option>`).join('');
  $('#launch-save').addEventListener('click', async () => {
    cfg.core.run_binary = $('#f-bin').value;
    cfg.core.run_args = $('#f-args').value;
    cfg.core.profile = $('#f-profile').value;
    cfg.core.run_user_group = $('#f-ug').value;
    cfg.core.check_args = $('#f-check').value;
    cfg.core.start_delay = parseInt($('#f-delay').value) || 0;
    cfg.core.binary_list = $('#f-binlist').value.split(',').map(s=>s.trim()).filter(Boolean);
    cfg.core.args_list = $('#f-arglist').value.split('\n').map(s=>s.trim()).filter(Boolean);
    await saveConfig();
  });
}

async function saveConfig() {
  const b64 = btoa(unescape(encodeURIComponent(JSON.stringify(cfg, null, 2))));
  const r = await exec(`printf '%s' '${b64}' | ${CLI} config set`);
  if (r.errno === 0) showToast('配置已保存'); else showToast('保存失败: ' + (r.stderr||'').slice(0,200));
}

// ---------- 配置文件页 ----------
function renderProfiles() {
  return `
  <div class="card">
    <h2>配置文件管理</h2>
    <div class="hint">核心配置文件（config.yaml / config.json 等），上传后在「启动配置」里选择 profile。启动时复制到 run/config.&lt;ext&gt;。</div>
    <div class="row" style="margin-top:12px">
      <input id="pf-name" placeholder="文件名，如 config.yaml" style="flex:1">
      <button class="btn" id="pf-upload">上传</button>
    </div>
    <textarea id="pf-content" placeholder="在此粘贴配置文件内容…" style="min-height:200px;margin-top:10px"></textarea>
  </div>
  <div class="card">
    <h2>已有配置</h2>
    <div id="pf-list"></div>
  </div>`;
}

async function tabProfiles() {
  main.innerHTML = renderProfiles();
  async function refresh() {
    const profiles = JSON.parse((await cmd('profile list')).stdout || '[]');
    $('#pf-list').innerHTML = profiles.length ? `<table>${profiles.map(p=>`<tr>
      <td>${esc(p)}</td>
      <td style="text-align:right">
        <button class="btn ghost pf-edit" data-p="${esc(p)}" style="padding:4px 10px;font-size:12px">编辑</button>
        <button class="btn ghost pf-del" data-p="${esc(p)}" style="padding:4px 10px;font-size:12px">删除</button>
      </td></tr>`).join('')}</table>` : '<div class="hint">暂无配置文件</div>';
    document.querySelectorAll('.pf-edit').forEach(b=>b.addEventListener('click', async ()=>{
      const p = b.dataset.p;
      const r = await cmd(`profile get ${p}`);
      $('#pf-name').value = p; $('#pf-content').value = r.stdout;
      $('#pf-content').scrollIntoView({behavior:'smooth'});
    }));
    document.querySelectorAll('.pf-del').forEach(b=>b.addEventListener('click', async ()=>{
      await run(`profile delete ${b.dataset.p}`); refresh();
    }));
  }
  $('#pf-upload').addEventListener('click', async () => {
    const name = $('#pf-name').value.trim(); const content = $('#pf-content').value;
    if (!name) { showToast('请填写文件名'); return; }
    const b64 = btoa(unescape(encodeURIComponent(content)));
    const r = await exec(`printf '%s' '${b64}' | ${CLI} profile put ${name}`);
    if (r.errno === 0) { showToast('已上传'); refresh(); } else showToast('上传失败: '+(r.stderr||'').slice(0,200));
  });
  await refresh();
}

// ---------- 代理配置 ----------
function renderProxy() {
  const f = cfg.firewall, p = cfg.proxy, po = cfg.ports, n = cfg.network, a = cfg.advanced;
  return `
  <div class="card">
    <h2>防火墙与代理方式</h2>
    <label class="field"><span>防火墙后端</span><select id="p-fw">${['iptables','nftables','auto'].map(x=>`<option ${x===f.type?'selected':''}>${x}</option>`).join('')}</select></label>
    <label class="field"><span>TCP 代理方式</span><select id="p-tcp">${['tproxy','redir','tun','null'].map(x=>`<option ${x===p.tcp_method?'selected':''}>${x}</option>`).join('')}</select></label>
    <label class="field"><span>UDP 代理方式</span><select id="p-udp">${['tproxy','tun','null'].map(x=>`<option ${x===p.udp_method?'selected':''}>${x}</option>`).join('')}</select></label>
    <label class="field"><span>代理模式</span><select id="p-mode">${['blacklist','whitelist','core'].map(x=>`<option ${x===p.mode?'selected':''}>${x}</option>`).join('')}</select></label>
    <label class="field"><span>IPv6</span><select id="p-ipv6"><option value="true" ${p.ipv6?'selected':''}>启用</option><option value="false" ${!p.ipv6?'selected':''}>关闭</option></select></label>
  </div>
  <div class="card">
    <h2>端口</h2>
    <div class="grid">
      <label class="field"><span>REDIRECT 端口</span><input id="p-redir" type="number" value="${po.redir}"></label>
      <label class="field"><span>TPROXY 端口</span><input id="p-tproxy" type="number" value="${po.tproxy}"></label>
      <label class="field"><span>DNS 劫持端口</span><input id="p-dns" type="number" value="${po.dns}"></label>
    </div>
    <div class="hint">这些端口必须与核心 profile 里的监听端口一致。</div>
  </div>
  <div class="card">
    <h2>绕过中国大陆 IP</h2>
    <label class="field"><span><input type="checkbox" id="p-cn4" ${p.bypass_china_mainland_ip?'checked':''} style="width:auto;margin-right:6px">绕过中国大陆 IPv4</span></label>
    <label class="field"><span><input type="checkbox" id="p-cn6" ${p.bypass_china_mainland_ip6?'checked':''} style="width:auto;margin-right:6px">绕过中国大陆 IPv6</span></label>
    <div class="hint">从内置 geoip 集合提取大陆地址段，下发到 nft set / ipset，命中后直接 RETURN 不走代理。</div>
  </div>
  <div class="card">
    <h2>代理应用名单 <span class="hint">(${p.mode==='whitelist'?'仅代理选中应用':'选中应用绕过代理'})</span></h2>
    <div class="row"><input id="pf-search" placeholder="搜索应用名/包名" style="flex:1"></div>
    <div class="chips" id="app-chips"></div>
    <div class="hint">UID 自动按 user*100000+appUid 计算，格式 userId:package.name。</div>
  </div>
  <div class="card">
    <h2>高级</h2>
    <label class="field"><span>热点接口（逗号分隔）</span><input id="p-ap" value="${esc(p.ap_list.join(', '))}"></label>
    <label class="field"><span>内网 IPv4 段（逗号分隔）</span><input id="n-intra4" value="${esc(n.intranet4.join(', '))}"></label>
    <label class="field"><span>内网 IPv6 段（逗号分隔）</span><input id="n-intra6" value="${esc(n.intranet6.join(', '))}"></label>
    <label class="field"><span>Fake-IP IPv4</span><input id="n-fake4" value="${esc(n.fake_ip_range_v4)}"></label>
    <label class="field"><span>Fake-IP IPv6</span><input id="n-fake6" value="${esc(n.fake_ip_range_v6)}"></label>
    <label class="field"><span><input type="checkbox" id="a-sysctl" ${a.restore_sysctl?'checked':''} style="width:auto;margin-right:6px">停止时恢复 sysctl 原值</span></label>
    <div class="actions"><button class="btn" id="proxy-save">保存配置</button></div>
  </div>`;
}

async function tabProxy() {
  if (!cfg) cfg = JSON.parse((await cmd('config json')).stdout);
  main.innerHTML = renderProxy();
  // 加载应用列表
  let apps = [];
  try {
    const pkgs = listPackages('user');
    const infos = getPackagesInfo(pkgs);
    apps = infos.map(i => ({ name: i.packageName, label: i.appLabel || i.packageName, uid: i.uid, user: Math.floor(i.uid / 100000) }));
  } catch (e) { $('#app-chips').innerHTML = '<span class="hint">应用列表 API 不可用（旧版 KernelSU），请手动填写 userId:包名</span>'; }

  const selected = new Set(cfg.proxy.packages);
  function drawApps(filter = '') {
    const box = $('#app-chips');
    const list = apps.filter(a => (a.name.includes(filter) || a.label.includes(filter))).slice(0, 200);
    box.innerHTML = list.map(a => {
      const key = `${a.user}:${a.name}`;
      return `<span class="chip ${selected.has(key)?'sel':''}" data-k="${esc(key)}"><img src="ksu://icon/${esc(a.name)}" onerror="this.style.display='none'">${esc(a.label)}</span>`;
    }).join('');
    box.querySelectorAll('.chip').forEach(ch => ch.addEventListener('click', () => {
      const k = ch.dataset.k;
      if (selected.has(k)) { selected.delete(k); ch.classList.remove('sel'); }
      else { selected.add(k); ch.classList.add('sel'); }
    }));
  }
  drawApps();
  $('#pf-search').addEventListener('input', e => drawApps(e.target.value.trim()));

  $('#proxy-save').addEventListener('click', async () => {
    cfg.firewall.type = $('#p-fw').value;
    cfg.proxy.tcp_method = $('#p-tcp').value;
    cfg.proxy.udp_method = $('#p-udp').value;
    cfg.proxy.mode = $('#p-mode').value;
    cfg.proxy.ipv6 = $('#p-ipv6').value === 'true';
    cfg.ports.redir = parseInt($('#p-redir').value)||0;
    cfg.ports.tproxy = parseInt($('#p-tproxy').value)||0;
    cfg.ports.dns = parseInt($('#p-dns').value)||0;
    cfg.proxy.bypass_china_mainland_ip = $('#p-cn4').checked;
    cfg.proxy.bypass_china_mainland_ip6 = $('#p-cn6').checked;
    cfg.proxy.ap_list = $('#p-ap').value.split(',').map(s=>s.trim()).filter(Boolean);
    cfg.network.intranet4 = $('#n-intra4').value.split(',').map(s=>s.trim()).filter(Boolean);
    cfg.network.intranet6 = $('#n-intra6').value.split(',').map(s=>s.trim()).filter(Boolean);
    cfg.network.fake_ip_range_v4 = $('#n-fake4').value.trim();
    cfg.network.fake_ip_range_v6 = $('#n-fake6').value.trim();
    cfg.advanced.restore_sysctl = $('#a-sysctl').checked;
    cfg.proxy.packages = [...selected];
    await saveConfig();
  });
}

// ---------- 导航 ----------
const tabs = { status: tabStatus, control: tabControl, launch: tabLaunch, profiles: tabProfiles, proxy: tabProxy };
document.querySelectorAll('#nav button').forEach(b => b.addEventListener('click', async () => {
  document.querySelectorAll('#nav button').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  const t = tabs[b.dataset.tab];
  if (logChild && b.dataset.tab !== 'control') { try { logChild.kill(); } catch(e){} logChild = null; }
  await t();
}));

// 初始加载
tabStatus();
