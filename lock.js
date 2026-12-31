/* 한우리 자료실 잠금: 비밀번호로 암호화된 페이지(.bin)를 풀어서 보여 줘요.
   사용법: <script src="lock.js" data-bin="파일.bin" data-scope="socra" data-title="제목" data-sub="설명"></script>
   암호화: PBKDF2-SHA256(600000회) + AES-GCM. 파일 구조 = salt 16바이트 + iv 12바이트 + 암호문 */
{
const me = document.currentScript, D = me.dataset;
const IT = 600000, KEY = 'hanuri-lock-' + D.scope;
const norm = s => s.normalize('NFC').replace(/\s+/g, '').toLowerCase();
const css = `:root{color-scheme:light dark;--bg:light-dark(#fffaf4,#17130f);--card:light-dark(#fff,#221d18);--ink:light-dark(#1d1a17,#f2ebe3);--mut:light-dark(#6b625a,#b5aa9f);--or:#f07b1d;--ord:light-dark(#b9560b,#ffb06b);--line:light-dark(#eadccd,#3a3029)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 "Noto Sans KR",system-ui,sans-serif}
.lk-top{background:var(--or);color:#fff;padding:22px max(4vw,16px) 26px}
.lk-top a{color:#fff;font-size:15px}
.lk-top h1{font-family:"Gowun Batang",serif;font-size:clamp(26px,5vw,38px);line-height:1.2;margin:8px 0 4px}
.lk-top p{margin:0;opacity:.95}
form{max-width:440px;margin:36px auto;padding:0 16px}
label{font-weight:700;display:block;margin-bottom:6px}
input{font:inherit;font-size:20px;width:100%;min-height:52px;border-radius:12px;border:2px solid var(--line);padding:6px 14px;background:var(--card);color:var(--ink)}
input:focus{outline:none;border-color:var(--or)}
button{font:inherit;font-weight:700;font-size:17px;width:100%;min-height:52px;margin-top:12px;border:0;border-radius:12px;background:var(--or);color:#fff;cursor:pointer}
button:focus-visible{outline:3px solid var(--ink);outline-offset:2px}
button:disabled{opacity:.6}
.row{display:flex;gap:8px;align-items:center;font-weight:400;margin-top:10px}.row input{width:22px;min-height:22px}
#lk-msg{min-height:1.6em;color:var(--ord);font-weight:700;margin-top:10px}`;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let bin = null;
async function open(pw) {
  if (!bin) { const r = await fetch(D.bin, {cache: 'no-cache'}); if (!r.ok) throw Error('net'); bin = new Uint8Array(await r.arrayBuffer()); }
  const k0 = await crypto.subtle.importKey('raw', new TextEncoder().encode(norm(pw)), 'PBKDF2', false, ['deriveKey']);
  const k = await crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt: bin.slice(0, 16), iterations: IT}, k0, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  const out = await crypto.subtle.decrypt({name: 'AES-GCM', iv: bin.slice(16, 28)}, k, bin.slice(28));
  try { localStorage.setItem(KEY, norm(pw)); } catch (e) {}
  const html = new TextDecoder().decode(out);
  document.open(); document.write(html); document.close();
}
function form(msg) {
  document.title = (D.title || '잠긴 페이지') + ' · 한우리 안산단원지부';
  document.body.innerHTML = `<style>${css}</style>
<header class="lk-top"><a href="${esc(D.home || './')}">← ${esc(D.homeLabel || '처음으로')}</a><h1>${esc(D.title || '잠긴 페이지')}</h1><p>${esc(D.sub || '선생님용 비밀번호를 넣으면 열려요.')}</p></header>
<form id="lk-f"><label for="lk-pw">비밀번호</label><input id="lk-pw" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required>
<label class="row"><input id="lk-see" type="checkbox">비밀번호 보기</label>
<button id="lk-go">들어가기</button><p id="lk-msg" role="status">${esc(msg || '')}</p>
<p style="color:var(--mut);font-size:14px">한 번 들어가면 이 기기에서는 다시 묻지 않아요.</p></form>`;
  const $ = i => document.getElementById(i);
  $('lk-see').onchange = e => { $('lk-pw').type = e.target.checked ? 'text' : 'password'; };
  $('lk-pw').focus();
  $('lk-f').onsubmit = async e => {
    e.preventDefault(); $('lk-go').disabled = true; $('lk-msg').textContent = '여는 중이에요…';
    try { await open($('lk-pw').value); }
    catch (x) { $('lk-go').disabled = false; $('lk-msg').textContent = x.message === 'net' ? '파일을 불러오지 못했어요. 인터넷 연결을 확인해 주세요.' : '비밀번호가 달라요. 다시 확인해 주세요.'; $('lk-pw').select(); }
  };
}
(async () => {
  let saved = null; try { saved = localStorage.getItem(KEY); } catch (e) {}
  if (saved) { document.body.textContent = '여는 중이에요…'; try { await open(saved); return; } catch (e) { try { localStorage.removeItem(KEY); } catch (_) {} } }
  form();
})();
}
