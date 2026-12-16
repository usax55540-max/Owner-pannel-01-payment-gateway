# owner_panel.py — owner web panel HTML (main.py isko /owner par serve karta hai)

OWNER_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GATEWAY X — Owner</title>
<style>
  :root{--bg:#000;--panel:#0b0b0b;--line:#1f1f1f;--txt:#f5f5f5;--sub:#8a8a8a;--green:#22c55e;--red:#ef4444}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--txt);font-family:Inter,system-ui,Segoe UI,Roboto,sans-serif}
  header{display:flex;align-items:center;gap:12px;padding:18px 26px;border-bottom:1px solid var(--line)}
  .logo{width:34px;height:34px;border-radius:10px;background:conic-gradient(from 0deg,var(--green),#fff,var(--green));
        animation:spin 6s linear infinite}
  @keyframes spin{to{transform:rotate(360deg)}}
  h1{font-size:16px;margin:0;letter-spacing:.5px}
  .wrap{max-width:1100px;margin:0 auto;padding:26px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:18px}
  h2{font-size:13px;color:var(--sub);text-transform:uppercase;letter-spacing:1.2px;margin:0 0 12px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
  .stat b{display:block;font-size:22px;color:var(--green)}
  .stat span{font-size:12px;color:var(--sub)}
  input{background:#000;border:1px solid var(--line);color:var(--txt);border-radius:10px;padding:10px 12px;font-size:14px;outline:none}
  input:focus{border-color:var(--green)}
  button{background:#000;color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:9px 14px;cursor:pointer;font-size:13px;transition:.15s}
  button:hover{border-color:var(--green);color:var(--green)}
  button.go{background:var(--green);color:#000;border:none;font-weight:600}
  button.go:hover{color:#000;opacity:.9}
  button.danger:hover{border-color:var(--red);color:var(--red)}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{padding:9px 6px;border-bottom:1px solid var(--line);text-align:left}
  th{color:var(--sub);font-weight:500}
  .pill{padding:3px 9px;border-radius:999px;font-size:11px;border:1px solid var(--line)}
  .pill.on{color:var(--green);border-color:var(--green)} .pill.off{color:var(--sub)}
  pre{background:#000;border:1px solid var(--green);color:var(--green);border-radius:12px;padding:14px;
      overflow:auto;font-size:12px;margin:12px 0 0;user-select:none;-webkit-user-select:none}
  .toast{position:fixed;bottom:22px;right:22px;background:#0b0b0b;border:1px solid var(--line);padding:12px 16px;
         border-radius:10px;display:none}
  #login{min-height:100vh;display:flex;align-items:center;justify-content:center}
  #login .card{width:320px;text-align:center}
  .hidden{display:none}
</style>
</head>
<body>
<div id="login">
  <div class="card">
    <div class="logo" style="margin:0 auto 14px"></div>
    <h2>Owner Key</h2>
    <input id="ok" type="password" placeholder="owner key" style="width:100%;text-align:center">
    <div style="margin-top:12px"><button class="go" style="width:100%" onclick="login()">Enter</button></div>
  </div>
</div>

<div id="app" class="hidden">
<header><div class="logo"></div><h1>GATEWAY X — OWNER PANEL</h1></header>
<div class="wrap">

  <div class="card">
    <h2>Overview</h2>
    <div class="stats" id="stats"></div>
  </div>

  <div class="card">
    <h2>UTR lookup (sab users me)</h2>
    <div class="row">
      <input id="utrInput" placeholder="UTR daalo, e.g. 206899215004" style="flex:1;min-width:220px">
      <button class="go" onclick="lookupUtr()">Payment dekho</button>
    </div>
    <pre id="utrOut" class="hidden"></pre>
  </div>

  <div class="card">
    <h2>Users (6 slots)</h2>
    <table>
      <thead><tr><th>User</th><th>Bank</th><th>Status</th><th>Phone</th><th>Payments</th><th>Total ₹</th><th>Actions</th></tr></thead>
      <tbody id="users"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>User ke payments</h2>
    <div class="row">
      <input id="userFilter" placeholder="username" style="min-width:200px">
      <button onclick="userPayments()">Dekho</button>
    </div>
    <pre id="userOut" class="hidden"></pre>
  </div>

</div>
</div>
<div class="toast" id="toast"></div>

<script>
let OK = sessionStorage.getItem('gx_ok') || '';

function toast(m, ok=true){
  const t=document.getElementById('toast');
  t.textContent=m; t.style.borderColor = ok?'var(--green)':'var(--red)';
  t.style.display='block'; setTimeout(()=>t.style.display='none',2600);
}
async function call(path, opts={}){
  opts.headers = Object.assign({'Content-Type':'application/json','X-Owner-Key':OK}, opts.headers||{});
  const r = await fetch(path, opts);
  const j = await r.json().catch(()=>({}));
  if(!r.ok){
    const d = j.detail;
    throw new Error(typeof d==='string' ? d : (d && d.error) || 'request failed');
  }
  return j;
}
async function login(){
  OK = document.getElementById('ok').value;
  try{ await call('/owner/summary'); sessionStorage.setItem('gx_ok', OK); enter(); }
  catch(e){ toast('Galat owner key', false); }
}
function enter(){
  document.getElementById('login').classList.add('hidden');
  document.getElementById('app').classList.remove('hidden');
  refresh(); setInterval(refresh, 2000);
}
function show(id, data){
  const el=document.getElementById(id);
  el.classList.remove('hidden'); el.textContent = JSON.stringify(data, null, 2);
}

async function refresh(){
  try{
    const s = await call('/owner/summary');
    document.getElementById('stats').innerHTML = [
      ['Users', s.users], ['Online', s.online_users], ['Payments', s.payments_count],
      ['Total ₹', s.payments_total], ['Confirmed', s.orders.confirmed],
      ['Pending', s.orders.pending], ['Generated', s.orders.generated]
    ].map(([k,v])=>`<div class="stat"><b>${v}</b><span>${k}</span></div>`).join('');
    const users = await call('/owner/users');
    document.getElementById('users').innerHTML = users.map(u => `
      <tr>
        <td><b>${u.username}</b><div style="color:var(--sub);font-size:11px">${u.email}</div></td>
        <td>${u.bank_name||'-'}</td>
        <td>${u.status}</td>
        <td><span class="pill ${u.online?'on':'off'}">${u.online?'Online':'Offline'}</span></td>
        <td>${u.payments_count}</td>
        <td>${u.total_amount}</td>
        <td class="row">
          ${u.status==='pending' ? `<button class="go" onclick="act(${u.id},'approve')">Approve</button>` : ''}
          ${u.status==='blocked'
              ? `<button onclick="act(${u.id},'unblock')">Unblock</button>`
              : `<button class="danger" onclick="act(${u.id},'block')">Block</button>`}
          <button onclick="newKey(${u.id}, '${u.username}')">New key</button>
          <button onclick="act(${u.id},'revoke-key')">Revoke</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="7" style="color:var(--sub)">Abhi koi user nahi.</td></tr>';
  }catch(e){}
}

async function act(id, action){
  try{ await call(`/owner/users/${id}/${action}`, {method:'POST'}); toast('Done: '+action); refresh(); }
  catch(e){ toast(e.message, false); }
}
async function newKey(id, name){
  try{
    const r = await call(`/owner/users/${id}/new-key`, {method:'POST'});
    show('userOut', {user: name, api_key: r.api_key, note: 'Ye key ek baar dikhti hai'});
    toast('Nayi key bani');
  }catch(e){ toast(e.message, false); }
}

async function lookupUtr(){
  const utr = document.getElementById('utrInput').value.trim();
  if(!utr){ toast('UTR daalo', false); return; }
  try{
    const rows = await call('/owner/payments?utr='+encodeURIComponent(utr));
    if(!rows.length){ toast('Is UTR ka payment nahi mila', false); return; }
    show('utrOut', rows.length===1 ? rows[0] : rows);
  }catch(e){ toast(e.message, false); }
}
async function userPayments(){
  const u = document.getElementById('userFilter').value.trim();
  if(!u){ toast('Username daalo', false); return; }
  try{
    const rows = await call('/owner/payments?username='+encodeURIComponent(u));
    show('userOut', rows);
  }catch(e){ toast(e.message, false); }
}

if(OK){ enter(); }
</script>
</body>
</html>
"""
