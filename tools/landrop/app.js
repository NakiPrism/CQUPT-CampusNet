let currentPath = '';
let currentItems = [];
let activeTab = 'files';
let lastListSig = '';
let lastDiskSig = '';
let lastClipSig = '';
let pollInFlight = false;
let pollFailCount = 0;
let pollTimer = null;
let activeUploads = 0;
const POLL_INTERVAL_MS = 3000;
const POLL_MAX_BACKOFF_MS = 30000;
const POST_HEADERS = {'Content-Type': 'application/json', 'X-Landrop': '1'};

function listSig(path, items) {
  return JSON.stringify([
    path || '',
    (items || []).map(it => [it.name || '', it.is_dir ? 1 : 0, it.size || 0, it.mtime || 0])
  ]);
}

function diskSig(disk) {
  return disk ? JSON.stringify([disk.total_bytes || 0, disk.free_bytes || 0, disk.use_pct || '']) : '';
}

function clipSig(items) {
  return JSON.stringify((items || []).map(c => [String(c.id), c.ts || 0, c.text || '']));
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(window._tt);
  window._tt = setTimeout(() => el.classList.remove('show'), 2200);
}

function fmtBytes(n) {
  if (!n || n <= 0) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(i === 0 ? 0 : 1) + ' ' + u[i];
}

function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const p = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function requestJson(url, opts, fallback) {
  let r;
  try {
    r = await fetch(url, opts);
  } catch (e) {
    throw new Error('请求失败');
  }
  let d = null;
  try {
    d = await r.json();
  } catch (e) {
    d = null;
  }
  if (!r.ok) {
    throw new Error((d && d.error) || fallback || ('请求失败 (HTTP ' + r.status + ')'));
  }
  if (!d || !d.ok) {
    throw new Error((d && d.error) || fallback || '操作失败');
  }
  return d;
}

function switchTab(t) {
  activeTab = t;
  document.getElementById('tabFiles').classList.toggle('active', t === 'files');
  document.getElementById('tabClip').classList.toggle('active', t === 'clip');
  document.getElementById('tabFiles').setAttribute('aria-selected', t === 'files' ? 'true' : 'false');
  document.getElementById('tabClip').setAttribute('aria-selected', t === 'clip' ? 'true' : 'false');
  document.getElementById('panelFiles').classList.toggle('hide', t !== 'files');
  document.getElementById('panelClip').classList.toggle('hide', t !== 'clip');
  document.getElementById('panelFiles').setAttribute('aria-hidden', t === 'files' ? 'false' : 'true');
  document.getElementById('panelClip').setAttribute('aria-hidden', t === 'clip' ? 'false' : 'true');
  if (t === 'clip') loadClips();
  else loadList(currentPath, true);
}

function updateDisk(disk) {
  if (!disk || !disk.total_bytes) return;
  document.getElementById('diskInfo').textContent =
    `可用 ${fmtBytes(disk.free_bytes)} / 总计 ${fmtBytes(disk.total_bytes)} (${disk.use_pct})`;
}

async function loadList(path, silent) {
  const reqPath = path || '';
  try {
    const d = await requestJson('/api/list?path=' + encodeURIComponent(reqPath), undefined, '加载失败');
    if (silent && reqPath !== currentPath) return true;
    const nextPath = d.path || '';
    const nextItems = d.items || [];
    const nextSig = listSig(nextPath, nextItems);
    const nextDisk = diskSig(d.disk);
    if (nextDisk && nextDisk !== lastDiskSig) {
      lastDiskSig = nextDisk;
      updateDisk(d.disk);
    }
    if (!silent || nextSig !== lastListSig) {
      let added = 0;
      if (silent && lastListSig && reqPath === currentPath && activeUploads === 0) {
        const prevPaths = new Set(currentItems.map(it => it.path));
        added = nextItems.filter(it => !prevPaths.has(it.path)).length;
      }
      currentPath = nextPath;
      currentItems = nextItems;
      lastListSig = nextSig;
      renderCrumbs();
      renderList();
      if (added > 0) toast('发现 ' + added + ' 个新项目');
    }
    return true;
  } catch (e) {
    if (!silent) toast((e && e.message) || '加载失败');
    return false;
  }
}

function renderCrumbs() {
  const box = document.getElementById('crumbs');
  const parts = currentPath ? currentPath.split('/') : [];
  let html = `<a data-crumb="">根目录</a>`;
  let acc = '';
  for (const p of parts) {
    acc = acc ? acc + '/' + p : p;
    const cap = acc;
    html += ` <span>/</span> <a data-crumb="${esc(cap)}">${esc(p)}</a>`;
  }
  box.innerHTML = html;
}

function isPreviewable(mime) {
  return mime.startsWith('image/') || mime.startsWith('video/') ||
    mime.startsWith('audio/') || mime.startsWith('text/') ||
    mime === 'application/json' || mime === 'application/pdf';
}

function isRiskyDownload(name) {
  return /\.(apk|apks|apkm|xapk|exe|msi|bat|cmd|com|scr|ps1|jar|dmg|pkg|ipa|deb|rpm)$/i.test(name || '');
}

function renderList() {
  const q = document.getElementById('searchInput').value.trim().toLowerCase();
  const tbody = document.getElementById('fileRows');
  const filtered = currentItems.filter(it => !q || it.name.toLowerCase().includes(q));
  document.getElementById('emptyFiles').classList.toggle('hide', filtered.length > 0);
  tbody.innerHTML = filtered.map(it => {
    const attrPath = esc(it.path);
    const attrName = esc(it.name);
    const attrMime = esc(it.mime);
    const tag = it.is_dir ? '<span class="tag tag-dir">DIR</span>' : '<span class="tag">FILE</span>';
    const previewable = !it.is_dir && isPreviewable(it.mime);
    const action = it.is_dir ? 'open' : (previewable ? 'preview' : '');
    const href = it.is_dir || previewable ? '#' : `/api/download?path=${encodeURIComponent(it.path)}`;
    const dl = it.is_dir ? '' : `<a class="btn btn-soft" href="/api/download?path=${encodeURIComponent(it.path)}">下载</a>`;
    const safeDl = !it.is_dir && isRiskyDownload(it.name)
      ? `<a class="btn" href="/api/download?path=${encodeURIComponent(it.path)}&safe=1" title="以 .bin 后缀下载，避开手机浏览器对 APK/EXE 等 HTTP 下载的拦截；下载后在文件管理里改回原扩展名">手机安全下载</a>`
      : '';
    return `<tr>
      <td><div class="name-cell">${tag}<a class="name-link" href="${href}" data-action="${action}" data-path="${attrPath}" data-name="${attrName}" data-mime="${attrMime}">${esc(it.name)}</a></div></td>
      <td class="col-size">${it.is_dir ? '-' : fmtBytes(it.size)}</td>
      <td class="col-time">${fmtTime(it.mtime)}</td>
      <td><div class="row-ops">
        ${dl}${safeDl}
        <button type="button" class="btn" data-action="rename" data-path="${attrPath}" data-name="${attrName}">重命名</button>
        <button type="button" class="btn btn-danger" data-action="delete" data-path="${attrPath}" data-name="${attrName}">删除</button>
      </div></td>
    </tr>`;
  }).join('');
}

async function openPreview(path, name, mime) {
  const url = '/api/raw?path=' + encodeURIComponent(path);
  const dl = '/api/download?path=' + encodeURIComponent(path);
  document.getElementById('previewTitle').textContent = name;
  document.getElementById('previewDownload').href = dl;
  const body = document.getElementById('previewBody');
  const modal = document.getElementById('previewModal');
  body.innerHTML = '加载中...';
  modal.classList.add('open');
  modal.setAttribute('aria-hidden', 'false');

  if (mime.startsWith('image/')) {
    body.innerHTML = `<img src="${url}" alt="${esc(name)}">`;
  } else if (mime.startsWith('video/')) {
    body.innerHTML = `<video src="${url}" controls autoplay></video>`;
  } else if (mime.startsWith('audio/')) {
    body.innerHTML = `<audio src="${url}" controls autoplay style="width:100%"></audio>`;
  } else if (mime === 'application/pdf') {
    body.innerHTML = `<iframe src="${url}" style="width:100%;height:70vh;border:none;"></iframe>`;
  } else {
    try {
      const r = await fetch(url);
      if (!r.ok) throw new Error('预览失败');
      const txt = await r.text();
      body.innerHTML = `<pre>${esc(txt.slice(0, 200000))}</pre>`;
    } catch (e) {
      body.innerHTML = '<div class="empty">预览加载失败</div>';
      toast('预览失败');
    }
  }
}

function closePreview() {
  document.getElementById('previewBody').innerHTML = '';
  const modal = document.getElementById('previewModal');
  modal.classList.remove('open');
  modal.setAttribute('aria-hidden', 'true');
}

async function createFolder() {
  const name = prompt('输入新文件夹名称：');
  if (!name || !name.trim()) return;
  try {
    await requestJson('/api/mkdir', {
      method: 'POST',
      headers: POST_HEADERS,
      body: JSON.stringify({ path: currentPath, name: name.trim() })
    }, '创建失败');
    toast('已创建');
    loadList(currentPath);
  } catch (e) {
    toast((e && e.message) || '创建失败');
  }
}

async function renameItem(path, oldName) {
  const next = prompt('重命名为：', oldName);
  if (!next || !next.trim() || next.trim() === oldName) return;
  try {
    await requestJson('/api/rename', {
      method: 'POST',
      headers: POST_HEADERS,
      body: JSON.stringify({ path, new_name: next.trim() })
    }, '重命名失败');
    toast('已重命名');
    loadList(currentPath);
  } catch (e) {
    toast((e && e.message) || '重命名失败');
  }
}

async function deleteItem(path, name) {
  if (!confirm(`确定删除 "${name}" 吗？`)) return;
  try {
    await requestJson('/api/delete', {
      method: 'POST',
      headers: POST_HEADERS,
      body: JSON.stringify({ path })
    }, '删除失败');
    toast('已删除');
    loadList(currentPath);
  } catch (e) {
    toast((e && e.message) || '删除失败');
  }
}

function uploadFiles(files) {
  const list = document.getElementById('progressList');
  Array.from(files).forEach(file => {
    const row = document.createElement('div');
    row.className = 'prog-item';
    const label = document.createElement('div');
    label.textContent = `${file.name} - 准备中...`;
    const bar = document.createElement('div');
    bar.className = 'prog-bar';
    const fill = document.createElement('div');
    bar.appendChild(fill);
    row.appendChild(label);
    row.appendChild(bar);
    list.appendChild(row);

    const xhr = new XMLHttpRequest();
    const startTs = Date.now();
    activeUploads++;
    let done = false;
    const finishUpload = () => {
      if (done) return;
      done = true;
      if (activeUploads > 0) activeUploads--;
    };
    xhr.open('POST', `/api/upload?path=${encodeURIComponent(currentPath)}&name=${encodeURIComponent(file.name)}`);
    xhr.setRequestHeader('X-Landrop', '1');
    xhr.upload.onprogress = (ev) => {
      if (!ev.lengthComputable) return;
      const pct = Math.round((ev.loaded / ev.total) * 100);
      const sec = Math.max(0.1, (Date.now() - startTs) / 1000);
      const speed = fmtBytes(ev.loaded / sec) + '/s';
      fill.style.width = pct + '%';
      label.textContent = `${file.name} - ${pct}% (${speed})`;
    };
    xhr.onload = () => {
      finishUpload();
      try {
        const d = JSON.parse(xhr.responseText);
        if (d.ok) {
          fill.style.width = '100%';
          label.textContent = `${file.name} - 上传完成`;
          setTimeout(() => row.remove(), 2500);
          loadList(currentPath);
        } else {
          label.textContent = `${file.name} - 失败: ${d.error || xhr.status}`;
        }
      } catch (e) {
        label.textContent = `${file.name} - 上传异常`;
      }
    };
    xhr.onerror = () => { finishUpload(); label.textContent = `${file.name} - 网络错误`; };
    xhr.send(file);
  });
}

const dz = document.getElementById('dropzone');
dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag'); });
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', (e) => {
  e.preventDefault();
  dz.classList.remove('drag');
  if (e.dataTransfer && e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files);
});
dz.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
    e.preventDefault();
    document.getElementById('fileInput').click();
  }
});
document.getElementById('fileInput').addEventListener('change', (e) => {
  if (e.target.files.length) uploadFiles(e.target.files);
  e.target.value = '';
});

async function loadClips(silent) {
  try {
    const d = await requestJson('/api/clip', undefined, '加载失败');
    const items = d.items || [];
    const nextSig = clipSig(items);
    if (silent && nextSig === lastClipSig) return true;
    lastClipSig = nextSig;
    const box = document.getElementById('clipList');
    if (!items.length) {
      box.innerHTML = '<div class="card empty">暂无快传记录</div>';
      window._clips = [];
      return true;
    }
    box.innerHTML = items.map((c, idx) => `
    <div class="clip-item">
      <div class="clip-meta">
        <span>${fmtTime(c.ts)}</span>
        <div class="actions">
          <button class="btn" data-action="copy-clip" data-idx="${idx}">复制</button>
          <button class="btn btn-danger" data-action="delete-clip" data-id="${esc(String(c.id))}">删除</button>
        </div>
      </div>
      <pre class="clip-text" id="clipText${idx}">${esc(c.text)}</pre>
    </div>
  `).join('');
    window._clips = items;
    return true;
  } catch (e) {
    if (!silent) toast((e && e.message) || '加载失败');
    return false;
  }
}

async function sendClip() {
  const input = document.getElementById('clipInput');
  const text = input.value;
  if (!text.trim()) { toast('请输入内容'); return; }
  try {
    await requestJson('/api/clip', {
      method: 'POST',
      headers: POST_HEADERS,
      body: JSON.stringify({ text })
    }, '发送失败');
    input.value = '';
    toast('已发送');
    loadClips();
  } catch (e) {
    toast((e && e.message) || '发送失败');
  }
}

function copyClip(idx) {
  const txt = (window._clips && window._clips[idx]) ? window._clips[idx].text : '';
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(txt).then(() => toast('已复制'));
  } else {
    const ta = document.createElement('textarea');
    ta.value = txt;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    toast('已复制');
  }
}

async function deleteClip(id) {
  try {
    await requestJson('/api/clip', {
      method: 'POST',
      headers: POST_HEADERS,
      body: JSON.stringify({ action: 'delete', id })
    }, '删除失败');
    loadClips();
  } catch (e) {
    toast((e && e.message) || '删除失败');
  }
}

async function clearClips() {
  if (!confirm('确定清空全部快传记录吗？')) return;
  try {
    await requestJson('/api/clip', {
      method: 'POST',
      headers: POST_HEADERS,
      body: JSON.stringify({ action: 'clear' })
    }, '清空失败');
    loadClips();
  } catch (e) {
    toast((e && e.message) || '清空失败');
  }
}

document.getElementById('crumbs').addEventListener('click', (e) => {
  const el = e.target.closest('[data-crumb]');
  if (!el) return;
  e.preventDefault();
  loadList(el.getAttribute('data-crumb') || '');
});

document.getElementById('fileRows').addEventListener('click', (e) => {
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const act = el.getAttribute('data-action') || '';
  if (!act) return;
  const path = el.getAttribute('data-path') || '';
  const name = el.getAttribute('data-name') || '';
  if (act === 'open') { e.preventDefault(); loadList(path); }
  else if (act === 'preview') { e.preventDefault(); openPreview(path, name, el.getAttribute('data-mime') || ''); }
  else if (act === 'rename') { e.preventDefault(); renameItem(path, name); }
  else if (act === 'delete') { e.preventDefault(); deleteItem(path, name); }
});

document.getElementById('clipList').addEventListener('click', (e) => {
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const act = el.getAttribute('data-action') || '';
  if (act === 'copy-clip') copyClip(Number(el.getAttribute('data-idx')));
  else if (act === 'delete-clip') deleteClip(el.getAttribute('data-id') || '');
});

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  const modal = document.getElementById('previewModal');
  if (modal.classList.contains('open')) closePreview();
});

// Static page controls are bound here so the page needs no inline event
// handlers (the server sends script-src 'self' without 'unsafe-inline').
function on(id, ev, fn) {
  const el = document.getElementById(id);
  if (el) el.addEventListener(ev, fn);
}
on('tabFiles', 'click', () => switchTab('files'));
on('tabClip', 'click', () => switchTab('clip'));
on('dropzone', 'click', () => document.getElementById('fileInput').click());
on('progressList', 'click', (e) => e.stopPropagation());
on('searchInput', 'input', () => renderList());
on('btnNewFolder', 'click', () => createFolder());
on('btnRefresh', 'click', () => loadList(currentPath));
on('btnClearClips', 'click', () => clearClips());
on('btnSendClip', 'click', () => sendClip());
on('previewModal', 'click', (e) => { if (e.target === e.currentTarget) closePreview(); });
on('btnClosePreview', 'click', () => closePreview());
function nextPollDelay() {
  if (pollFailCount <= 0) return POLL_INTERVAL_MS;
  return Math.min(POLL_MAX_BACKOFF_MS, POLL_INTERVAL_MS * Math.pow(2, Math.min(pollFailCount, 4)));
}

function schedulePoll(delayMs) {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  pollTimer = setTimeout(runPoll, delayMs);
}

async function runPoll() {
  pollTimer = null;
  if (document.hidden || pollInFlight) {
    if (!document.hidden) schedulePoll(POLL_INTERVAL_MS);
    return;
  }
  pollInFlight = true;
  const ok = activeTab === 'clip' ? await loadClips(true) : await loadList(currentPath, true);
  pollInFlight = false;
  pollFailCount = ok ? 0 : (pollFailCount + 1);
  if (!document.hidden) schedulePoll(nextPollDelay());
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  } else {
    runPoll();
  }
});
window.addEventListener('focus', () => {
  if (!document.hidden && !pollInFlight) runPoll();
});

loadList('').then(() => schedulePoll(POLL_INTERVAL_MS));