'use strict';
/* 개인 포트폴리오: 모든 입력값은 비밀번호에서 만든 키로 암호화해 이 브라우저에만 저장합니다. */

const VAULT_KEY = 'pf.vault.v1';
const ITER = 600000;
const MIN_PW = 12;
const IDLE_MS = 10 * 60 * 1000;

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const te = new TextEncoder();
const td = new TextDecoder();
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random();
const iso = d => { const z = new Date(d.getTime() - d.getTimezoneOffset() * 60000); return z.toISOString().slice(0, 10); };
const today = () => iso(new Date());
const addDays = (s, n) => { const d = new Date(s + 'T12:00:00'); d.setDate(d.getDate() + n); return iso(d); };

function toB64(buf) {
  const u = new Uint8Array(buf); let s = '';
  for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode.apply(null, u.subarray(i, i + 8192));
  return btoa(s);
}
const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function deriveKey(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

let S = null, M = null, cryptoKey = null, salt = null, marketError = '';
let live = { rate: 0, src: '', at: 0 };
const memo = new Map();
let after = [];

/* ---------- 저장소 ---------- */
const readVault = () => { try { return JSON.parse(localStorage.getItem(VAULT_KEY)); } catch { return null; } };

async function save() {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, te.encode(JSON.stringify(S)));
  localStorage.setItem(VAULT_KEY, JSON.stringify({ v: 1, iter: ITER, salt: toB64(salt), iv: toB64(iv), ct: toB64(ct) }));
}
function commit() {
  if (S.sync?.token && S.sync.hash !== syncHash()) {
    S.sync.changedAt = Date.now();
    clearTimeout(syncTimer);
    syncTimer = setTimeout(syncNow, 2500);
  }
  save();
  render();
}

function emptyState() {
  return {
    ver: 1, sample: false, accounts: [{ id: 'default', name: '기본 계좌' }], holdings: [], cash: [], cashLog: [], trades: [], notes: [],
    targets: { growth: 30, dividend: 20, cash: 50 }, cashMin: 30, cashGoal: 50, sectorMax: 20, limits: { index: 70, dividend: 50, single: 30 }, cashAuto: true, cashPlan: { calm: 50, wait: 45, scout: 40, buy: 35, full: 30 }, kindTargets: { index: 40, dividend: 30, sector: 15, single: 15 }, sync: null,
    ui: { tab: 'home', cur: 'KRW', scope: 'all', gran: 'M', divMode: 'month', afterTax: false, extra: 0, buyOnly: true, logFilter: 'all', account: 'all', lastAccount: 'default', moverPeriod: '1주', retMonth: '', retYear: '', allocMode: 'sym', divScope: 'all' },
  };
}

/* 계좌가 없던 이전 데이터는 기본 계좌로 옮깁니다. id를 고정해 기기마다 같은 결과가 됩니다. */
const ACCOUNT_TYPE = { normal: '일반', isa: 'ISA', pension: '연금 (55세부터)' };
const guessAccountType = name => /연금|irp|퇴직|\bdc\b|\bdb\b/i.test(name || '') ? 'pension' : /isa/i.test(name || '') ? 'isa' : 'normal';
const isPension = id => S.accounts.find(a => a.id === id)?.type === 'pension';
// 절세 계좌(ISA·연금저축·IRP): 국내 배당·이자에서 세금을 바로 떼지 않음
const taxFree = id => { const t = S.accounts.find(a => a.id === id)?.type; return t === 'isa' || t === 'pension'; };

function migrateAccounts(st) {
  if (!Array.isArray(st.accounts)) st.accounts = [];
  if (!st.accounts.some(a => a.id === 'default')) st.accounts.unshift({ id: 'default', name: '기본 계좌' });
  for (const x of [...st.holdings, ...st.cash]) if (!x.accountId) x.accountId = 'default';
  for (const a of st.accounts) if (!a.type) a.type = guessAccountType(a.name);
  if (!st.secTo20) { if ((+st.sectorMax || 30) >= 25) st.sectorMax = 20; st.secTo20 = true; }  // 2026-11-22: 섹터 합계 최대 20%로
  return st;
}

async function fetchMarketFile() {
  try {
    const r = await fetch('market.enc?t=' + Date.now(), { cache: 'no-store' });
    return r.ok ? await r.json() : null;
  } catch { return null; }
}
const marketKey = (raw, pw) => deriveKey(pw, fromB64(raw.salt), raw.iter);
async function openMarket(raw, key) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(raw.nonce) }, key, fromB64(raw.ct));
  const stream = new Blob([plain]).stream().pipeThrough(new DecompressionStream('deflate'));
  return JSON.parse(await new Response(stream).text());
}

/* ---------- 이 기기에서 기억하기: 비밀번호 대신 값을 꺼낼 수 없는 키만 IndexedDB에 둡니다 ---------- */
function deviceStore(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('pf.device', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result, tx = db.transaction('keys', mode), req = fn(tx.objectStore('keys'));
      tx.oncomplete = () => { db.close(); resolve(req.result); };
      tx.onerror = tx.onabort = () => { db.close(); reject(tx.error); };
    };
  });
}
const getDeviceKeys = () => deviceStore('readonly', s => s.get('keys')).catch(() => null);
const putDeviceKeys = keys => deviceStore('readwrite', s => s.put(keys, 'keys')).catch(() => {});
const forgetDeviceKeys = () => deviceStore('readwrite', s => s.delete('keys')).catch(() => {});

async function openVault(key, v) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(v.iv) }, key, fromB64(v.ct));
  const state = Object.assign(emptyState(), JSON.parse(td.decode(plain)));
  state.ui = Object.assign(emptyState().ui, state.ui);
  return migrateAccounts(state);
}

let remembered = false;
async function autoUnlock() {
  const saved = await getDeviceKeys();
  if (!saved?.vault) return false;
  try {
    const v = readVault();
    const state = await openVault(saved.vault, v);
    const raw = await fetchMarketFile();
    if (raw) M = await openMarket(raw, saved.market);
    else marketError = '시세 파일을 받지 못했습니다. 입력한 평단가로 임시 계산합니다.';
    S = state; cryptoKey = saved.vault; salt = fromB64(v.salt); remembered = true; syncKey = saved.market || null;
    startApp();
    return true;
  } catch {
    M = null;
    await forgetDeviceKeys();
    return false;
  }
}

/* ---------- 잠금 화면 ---------- */
async function setupLock() {
  const creating = !readVault();
  if (!creating && await autoUnlock()) return;
  $('#lockForm').hidden = false;
  $('#lockHint').textContent = creating
    ? `처음 사용하는 브라우저입니다. GitHub에 등록한 사이트 비밀번호(${MIN_PW}자 이상)를 입력하세요.`
    : '비밀번호를 입력하세요.';
  $('#pw2').hidden = !creating;
  $('#pw2').required = creating;
  $('#restoreWrap').hidden = !creating;
  $('#lockBtn').textContent = creating ? '시작하기' : '열기';
  $('#pw').focus();

  $('#lockForm').addEventListener('submit', async e => {
    e.preventDefault();
    const pw = $('#pw').value, err = $('#lockErr'), btn = $('#lockBtn');
    err.textContent = '';
    if (creating && pw.length < MIN_PW) { err.textContent = `비밀번호는 ${MIN_PW}자 이상이어야 합니다.`; return; }
    if (creating && pw !== $('#pw2').value) { err.textContent = '두 비밀번호가 다릅니다.'; return; }
    btn.disabled = true;
    try {
      const raw = await fetchMarketFile();
      const mk = raw ? await marketKey(raw, pw) : null;
      if (creating) {
        if (raw) {
          try { M = await openMarket(raw, mk); }
          catch { err.textContent = '비밀번호가 맞지 않습니다.'; return; }
        }
        salt = crypto.getRandomValues(new Uint8Array(16));
        cryptoKey = await deriveKey(pw, salt, ITER);
        S = emptyState();
        await save();
      } else {
        const v = readVault();
        salt = fromB64(v.salt);
        cryptoKey = await deriveKey(pw, salt, v.iter);
        try { S = await openVault(cryptoKey, v); }
        catch { err.textContent = '비밀번호가 맞지 않습니다.'; cryptoKey = null; return; }
        if (raw) {
          try { M = await openMarket(raw, mk); }
          catch { marketError = '시세 파일을 열지 못했습니다. GitHub의 PAGE_PASSWORD와 이 사이트 비밀번호가 같은지 확인하세요.'; }
        }
      }
      if (!raw) marketError = '아직 시세 파일이 없습니다. 입력한 평단가로 임시 계산합니다.';
      remembered = $('#remember').checked && (!raw || !!M);
      if (remembered) await putDeviceKeys({ vault: cryptoKey, market: mk });
      else await forgetDeviceKeys();
      syncKey = M ? mk : null;
      $('#pw').value = ''; $('#pw2').value = '';
      startApp();
    } finally { btn.disabled = false; }
  });

  $('#restoreFile').addEventListener('change', e => restoreBackup(e.target.files[0]));
}

async function restoreBackup(file) {
  if (!file) return;
  try {
    const v = JSON.parse(await file.text());
    if (!v.salt || !v.iv || !v.ct) throw new Error('bad');
    if (readVault() && !confirm('이 브라우저의 현재 데이터를 백업 파일로 교체할까요?')) return;
    localStorage.setItem(VAULT_KEY, JSON.stringify(v));
    location.reload();
  } catch { alert('올바른 백업 파일이 아닙니다.'); }
}

let lastActive = Date.now();
/* 예전 공유 받기 기능의 서비스 워커·캐시가 남아 있으면 지웁니다 */
if ('serviceWorker' in navigator) navigator.serviceWorker.getRegistrations().then(rs => rs.forEach(r => r.unregister())).catch(() => {});
if (window.caches) caches.delete('pf-share').catch(() => {});
function startApp() {
  $('#lock').hidden = true;
  $('#app').hidden = false;
  document.addEventListener('click', onClick);
  document.addEventListener('change', onChange);
  ['pointerdown', 'keydown'].forEach(t => document.addEventListener(t, () => { lastActive = Date.now(); }, { passive: true }));
  setInterval(() => { if (!remembered && Date.now() - lastActive > IDLE_MS) lockNow(); }, 15000);
  let t; window.addEventListener('resize', () => { clearTimeout(t); t = setTimeout(renderSafe, 180); });
  render();
  refreshLive();
  syncNow();
  setInterval(() => { if (!document.hidden) { refreshLive(); syncNow(); } }, 60000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshLive(); syncNow(); });
  if (NATIVE) {  // 안드로이드 앱: 카톡 알림 자동 반영(시세·환율을 먼저 받고)
    setTimeout(pullFills, 2500);
    setInterval(() => { if (!document.hidden) pullFills(); }, 60000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) { setTimeout(pullFills, 800); if (S.ui.tab === 'set') renderSafe(); } });
  }
}
const lockNow = () => location.reload();

/* ---------- 환율 ---------- */
async function getJson(url) {
  const c = new AbortController(); const t = setTimeout(() => c.abort(), 7000);
  try { const r = await fetch(url, { signal: c.signal, cache: 'no-store', referrerPolicy: 'no-referrer' }); return await r.json(); }
  finally { clearTimeout(t); }
}
const FX_SOURCES = [
  ['실시간', async () => (await getJson('https://scanner.tradingview.com/symbol?symbol=FX_IDC:USDKRW&fields=close')).close],
  ['실시간', async () => Number((await getJson('https://api.coinbase.com/v2/exchange-rates?currency=USD')).data.rates.KRW)],
];
async function refreshFx() {
  for (const [src, fn] of FX_SOURCES) {
    try {
      const rate = await fn();
      if (rate > 500 && rate < 3000) { live = { rate, src, at: Date.now() }; renderSafe(); return; }
    } catch { /* 다음 제공처로 넘어갑니다 */ }
  }
  live = { ...live, src: '' };
  renderSafe();
}
/* ---------- 주가 (로그인 중에만 1분마다, 티커만 전송) ---------- */
const tvTickers = sym => isJp(sym) ? ['TSE:' + sym.slice(0, 4)] : isKr(sym) ? ['KRX:' + sym] : ['NASDAQ', 'NYSE', 'AMEX'].map(e => `${e}:${sym}`);
const tvSym = s => { const [ex, code] = s.split(':'); return ex === 'TSE' ? code + '.T' : code; };
async function tvScan(tickers, columns) {
  const c = new AbortController(), t = setTimeout(() => c.abort(), 7000);
  try {
    const r = await fetch('https://scanner.tradingview.com/global/scan', {
      method: 'POST', signal: c.signal, cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { 'content-type': 'text/plain;charset=UTF-8' },
      body: JSON.stringify({ symbols: { tickers, query: { types: [] } }, columns }),
    });
    if (!r.ok) return null;
    const rows = (await r.json()).data;
    return Array.isArray(rows) ? rows : null;
  } catch { return null; } finally { clearTimeout(t); }
}

/* ---------- 종목명 검색 (공개 목록, 처음 필요할 때 한 번만 받습니다) ---------- */
let nameIndex = [], nameBySym = new Map(), nameLoading = null;
const searchKey = s => s.toLowerCase().replace(/[\s·.,&()\-]/g, '');
function loadNames() {
  if (!nameLoading) {
    nameLoading = fetch('names.json').then(r => r.ok ? r.json() : Promise.reject()).then(list => {
      nameIndex = list.map(([sym, ko, en]) => ({ sym, ko, en, key: searchKey(`${sym} ${ko} ${en}`) }));
      nameBySym = new Map(nameIndex.map(n => [n.sym, n]));
    }).catch(() => { nameLoading = null; });
  }
  return nameLoading;
}
const BRAND_ALIAS = { 코덱스: 'kodex', 타이거: 'tiger', 에이스: 'ace', 라이즈: 'rise', 아리랑: 'arirang', 하나로: 'hanaro', 플러스: 'plus', 솔: 'sol' };
function searchNames(query, only = x => x) {
  const terms = query.trim().split(/\s+/).filter(Boolean).map(t => searchKey(BRAND_ALIAS[t] || t));
  if (!terms.length) return [];
  const whole = searchKey(query);
  const score = n => n.sym.toLowerCase() === whole ? 0 : searchKey(n.ko) === whole ? 1 : searchKey(n.ko).startsWith(terms[0]) ? 2 : n.sym.toLowerCase().startsWith(whole) ? 3 : 4;
  return only(nameIndex.filter(n => terms.every(t => n.key.includes(t))))
    .sort((a, b) => score(a) - score(b) || a.ko.length - b.ko.length)
    .slice(0, 8);
}

/* 티커로 종목 정보를 받아 입력 칸의 기본값을 추정합니다. 사용자가 언제든 바꿀 수 있습니다. */
async function lookupSymbol(sym) {
  await loadNames();
  const rows = await tvScan(tvTickers(sym), ['description', 'type', 'currency', 'dividends_yield', 'sector']);
  if (!rows?.length) return null;
  const [description, type, cur0, yld, sector] = rows[0].d, cur = isJp(sym) && cur0 === 'JPY' ? 'KRW' : cur0;
  if (cur !== 'USD' && cur !== 'KRW') return null;
  const ko = nameBySym.get(sym)?.ko, label = `${description} ${ko || ''}`;
  const isFund = type === 'fund';
  const cashLike = isFund && /T-?Bill|Money Market|\b[01]-3 Month|CD Rate|KOFR|머니마켓|CD금리|초단기/i.test(label);
  const highYield = (yld || 0) >= 2.5 && !(!isFund && /Technology/.test(sector || ''));
  const leveraged = /\bUltra|\b[23]X\b|Leverag|Inverse|레버리지|인버스/i.test(label);
  const style = cashLike ? 'cash' : highYield ? 'dividend' : 'growth';
  return { name: ko || description, cur, style, role: isFund && !leveraged ? 'core' : 'satellite', ...classify({ sym, name: label, type, yld, tvSector: sector, style }) };
}

/* ---------- 종목 종류(지수·섹터·배당·개별주)와 섹터 ---------- */
const KIND = { index: '지수', sector: '섹터', dividend: '배당', single: '개별주' };
const KIND_COLOR = { index: 'var(--p-index)', sector: 'var(--p-sector)', dividend: 'var(--p-dividend)', single: 'var(--p-single)' };
const SECTOR_SHORT = { '지수(분산)': '지수형', '배당(분산)': '배당형', '반도체·전자': '반도체', 'IT·소프트웨어': '소프트웨어', '통신·미디어': '통신', '부동산·리츠': '리츠', '소재·화학': '소재', '방산·우주': '방산', '유틸리티·전력': '유틸리티' };
const secName = x => SECTOR_SHORT[x] || x || '기타';
const DIVERSIFIED = new Set(['지수(분산)', '배당(분산)', '지수형', '배당형', '채권', '현금성', '분산(미분류)']);
const TV_SECTOR = {
  'Electronic Technology': '반도체·전자', 'Technology Services': 'IT·소프트웨어', Communications: '통신·미디어', 'Consumer Services': '통신·미디어',
  'Health Technology': '헬스케어', 'Health Services': '헬스케어', Finance: '금융', 'Energy Minerals': '에너지', 'Non-Energy Minerals': '소재·화학',
  'Process Industries': '소재·화학', 'Producer Manufacturing': '산업재', 'Industrial Services': '산업재', Transportation: '산업재', 'Commercial Services': '산업재',
  'Consumer Durables': '자동차', 'Consumer Non-Durables': '소비재', 'Retail Trade': '소비재', 'Distribution Services': '소비재', Utilities: '유틸리티·전력',
};
const SECTOR_WORDS = [
  [/반도체|semicond|\bsox|\bsmh\b/i, '반도체·전자'], [/2차전지|배터리|battery|lithium|리튬/i, '2차전지'], [/바이오|헬스|health|biotech|pharma|제약/i, '헬스케어'],
  [/은행|금융|financ|\bbank|증권|보험/i, '금융'], [/리츠|reit|real ?estate|realty|부동산|인프라/i, '부동산·리츠'], [/에너지|energy|\boil\b|원유|가스/i, '에너지'],
  [/방산|defen[cs]e|aerospace|우주|항공|space/i, '방산·우주'], [/원자력|nuclear|전력|utilit|유틸/i, '유틸리티·전력'], [/자동차|\bauto|전기차|\bev\b/i, '자동차'],
  [/금현물|\bgold|silver|원자재|commodit|구리/i, '원자재'], [/채권|\bbond|treasury|국채|회사채|하이일드/i, '채권'],
  [/\bai\b|인공지능|소프트웨어|software|cloud|클라우드|internet|인터넷|테크|tech|플랫폼/i, 'IT·소프트웨어'], [/소비|consumer|리테일|retail|여행|화장품/i, '소비재'],
  [/조선|shipbuild|기계|건설|산업재|industrial/i, '산업재'],
];
const INDEX_WORDS = /s&p|\b500\b|나스닥|nasdaq|\b200\b|코스피|kospi|코스닥|kosdaq|total|\bdow\b|다우|msci|world|선진|전세계|russell|러셀|top ?10|미국대형/i;
const INDEX_TICKERS = new Set(['QQQ', 'QQQM', 'QNDX', 'SPY', 'VOO', 'IVV', 'VTI', 'SPLG', 'DIA', 'IWM', 'QLD', 'TQQQ', 'SSO', 'UPRO', 'SCHB', 'SCHX', 'VT', 'VEA', 'VWO', 'RSP', 'MGK', 'VUG', 'SCHG']);
const DIVIDEND_WORDS = /배당|dividend|커버드콜|covered|income|프리미엄|premium/i;
const CASH_WORDS = /T-?Bill|Money Market|\b[01]-3 Month|CD Rate|KOFR|머니마켓|CD금리|초단기|단기채|단기통안/i;

/* 이름·종류·배당률·섹터로 종목 종류와 섹터를 추정합니다. 사용자가 바꾼 값은 그대로 둡니다. */
function classify({ sym, name = '', type, yld, tvSector, style }) {
  const label = `${sym} ${name}`;
  const fund = type === 'fund' || (type == null && /\betf\b|\betn\b|kodex|tiger|\bace\b|rise|\bsol\b|arirang|hanaro|plus|kindex|trust|fund/i.test(name)) || INDEX_TICKERS.has(sym);
  if (style === 'cash' || CASH_WORDS.test(label)) return { kind: 'index', sector: '현금성' };
  const word = SECTOR_WORDS.find(([re]) => re.test(name));
  if (fund) {
    if (DIVIDEND_WORDS.test(name)) return { kind: 'dividend', sector: word && word[1] === '부동산·리츠' ? '부동산·리츠' : '배당(분산)' };
    if (word && word[1] === '채권') return { kind: 'index', sector: '채권' };
    if (INDEX_TICKERS.has(sym) || (INDEX_WORDS.test(name) && !word)) return { kind: 'index', sector: '지수(분산)' };
    if (word) return { kind: (yld || 0) >= 5 ? 'dividend' : 'sector', sector: word[1] };
    return (yld || 0) >= 3 ? { kind: 'dividend', sector: '배당(분산)' } : { kind: 'index', sector: '지수(분산)' };
  }
  const sector = /reit|리츠|realty|부동산/i.test(name) ? '부동산·리츠' : TV_SECTOR[tvSector] || (word ? word[1] : '기타');
  return { kind: (yld || 0) >= 4 ? 'dividend' : 'single', sector };
}

/* 종류·섹터가 비어 있는 종목을 한 번 채웁니다. TradingView가 막혀 있으면 이름으로만 추정합니다. */
async function classifyHoldings() {
  const missing = [...new Set(S.holdings.filter(h => !h.kind || !h.sector).map(h => h.sym))];
  if (!missing.length) return;
  await loadNames();
  const rows = await tvScan(missing.flatMap(tvTickers), ['description', 'type', 'dividends_yield', 'sector']) || [];
  const info = new Map(rows.map(r => [tvSym(r.s), r.d]));
  for (const sym of missing) {
    const lot = S.holdings.find(h => h.sym === sym), d = info.get(sym) || [];
    const c = classify({ sym, name: `${lot.name || ''} ${nameBySym.get(sym)?.ko || ''} ${d[0] || ''}`, type: d[1], yld: d[2], tvSector: d[3], style: lot.style });
    for (const h of S.holdings) if (h.sym === sym) { if (!h.kind) h.kind = c.kind; if (!h.sector) h.sector = c.sector; }
  }
  commit();
}

/* 주식(현금성 제외) 안에서 종류별·섹터별 비중입니다. */
function exposure() {
  const rows = summary().rows.filter(r => r.h.style !== 'cash'), total = rows.reduce((t, r) => t + r.valK, 0);
  const by = (key, fallback) => {
    const m = new Map();
    rows.forEach(r => { const raw = r.h[key] || fallback, k = key === 'sector' ? (SEC2LOOK[raw] || secName(raw)) : raw; m.set(k, (m.get(k) || 0) + r.valK); });  // 섹터는 표준 11개 이름으로
    return [...m].map(([k, v]) => ({ k, v, w: total ? v / total : 0 })).sort((a, b) => b.v - a.v);
  };
  return { total, kinds: by('kind', 'single'), sectors: by('sector', '기타') };
}
/* 보이는 종목 이름: 미국은 티커, 한국(숫자 코드)은 한글 이름 */
const dispName = (sym, name) => byNameSym(sym) ? (name || sym) : sym;
// 종목 코드만 있을 때: 보유(팔았던 것 포함) 이름 → 공개 종목 목록 이름
const symName = sym => dispName(sym, S.holdings.find(h => h.sym === sym && h.name)?.name || nameBySym.get(sym)?.ko);
const KIND_DEF = ['dividend', 'index', 'sector', 'single'];
let KIND_ORDER = [...KIND_DEF];  // 사용자가 정한 보이는 순서 (S.kindOrder)
const applyKindOrder = () => { const o = (S?.kindOrder || []).filter((k, i, a) => KIND_DEF.includes(k) && a.indexOf(k) === i); KIND_ORDER = o.length === KIND_DEF.length ? o : [...KIND_DEF]; };
/* 종류 목표 입력: 합계가 100%일 때만 저장 */
const ktEditor = (label = '%') => `<div class="kt-edit" data-kt><div class="targets four">${KIND_ORDER.map(k => `<label><span class="field-l">${KIND[k]} ${label}</span><input class="kt-in" type="number" inputmode="decimal" min="0" max="100" step="1" data-k="${k}" value="${+(S.kindTargets || {})[k] || 0}"></label>`).join('')}</div>
  <div class="kt-bar"><span class="kt-sum small good-t">✓ 합계 100%</span><button class="btn sm primary" data-act="saveKindTargets" disabled>저장</button></div></div>`;
function ktRefresh(box) {
  const ins = [...box.querySelectorAll('.kt-in')], sum = ins.reduce((t, i) => t + (+i.value || 0), 0);
  const changed = ins.some(i => (+i.value || 0) !== (+(S.kindTargets || {})[i.dataset.k] || 0));
  const out = box.querySelector('.kt-sum'), btn = box.querySelector('[data-act=saveKindTargets]');
  out.textContent = sum === 100 ? (changed ? '✓ 합계 100% · 저장을 누르세요' : '✓ 합계 100%') : `합계 ${sum}% · 100%로 맞춰야 저장됩니다`;
  out.className = 'kt-sum small ' + (sum === 100 ? 'good-t' : 'bad-t');
  btn.disabled = sum !== 100 || !changed;
}
document.addEventListener('input', e => { const box = e.target.closest?.('[data-kt]'); if (box && e.target.classList.contains('kt-in')) ktRefresh(box); });

/* 일지 묶음: 월(2026-11) 또는 그 주 월요일(2026-11-16) */
const logKey = (d, grp) => { if (grp !== 'week') return d.slice(0, 7); const t = new Date(d + 'T00:00:00'); t.setDate(t.getDate() - (t.getDay() + 6) % 7); return iso(t); };
const logLabel = (k, grp) => { if (grp !== 'week') return `${k.slice(0, 4)}년 ${+k.slice(5)}월`; const a = new Date(k + 'T00:00:00'), b = new Date(a); b.setDate(b.getDate() + 6); return `${a.getMonth() + 1}/${a.getDate()} ~ ${b.getMonth() + 1}/${b.getDate()}`; };
function kindGaps() {
  const e = exposure(), t = S.kindTargets || {};
  return KIND_ORDER.map(k => {
    const now = e.kinds.find(x => x.k === k)?.w || 0, target = (+t[k] || 0) / 100;
    return { k, now, target, gap: target - now, amount: (target - now) * e.total };
  });
}
/* 종류는 목표 하나로 봅니다: 목표보다 5%p 넘게 많으면 초과 (섹터별 합계는 섹터 최대로 따로). */
function overKinds() {
  const kt = S.kindTargets || {}, sum = KIND_ORDER.reduce((t, k) => t + (+kt[k] || 0), 0);
  if (sum !== 100) return [];
  return kindGaps().filter(g => g.gap <= -0.05).map(g => ({ k: g.k, w: g.now, limit: Math.round(g.target * 100) }));
}
function overSectors() {
  const limit = S.sectorMax || 20;
  return lookThrough('std').sectors.filter(x => !DIVERSIFIED.has(x.k) && x.w * 100 > limit);
}

/* ---------- ETF 속 섹터 (테스트: 대표 미국 ETF의 섹터·빅테크 비중) ---------- */
const ETF_LOOK = {"SPY": {"s": {"부동산": 1.8, "소비재": 9.2, "소재": 1.6, "필수소비": 4.9, "통신": 8.4, "금융": 12.0, "유틸리티": 2.1, "산업재": 7.6, "에너지": 3.9, "헬스케어": 10.2, "반도체": 10.0, "IT": 28.3}, "b": {"AAPL": 7.7, "NVDA": 7.58, "MSFT": 5.93, "AMZN": 3.61, "GOOGL": 2.51, "AVGO": 2.38, "META": 2.08, "GOOG": 2.02, "TSLA": 1.73}}, "QQQ": {"s": {"소비재": 11.0, "소재": 1.1, "필수소비": 6.8, "통신": 11.1, "금융": 0.2, "유틸리티": 1.2, "산업재": 5.3, "에너지": 0.5, "헬스케어": 4.8, "반도체": 16.2, "IT": 41.8}, "b": {"AAPL": 8.16, "NVDA": 8.0, "MSFT": 6.29, "AMZN": 4.21, "TSLA": 3.41, "META": 2.97, "GOOGL": 2.66}}, "SCHD": {"s": {"소비재": 6.8, "필수소비": 19.8, "통신": 5.5, "금융": 8.8, "산업재": 7.7, "에너지": 16.4, "헬스케어": 18.6, "반도체": 4.6, "IT": 11.6}, "b": {}}, "SOXX": {"s": {"반도체": 100.0}, "b": {"NVDA": 7.98, "AVGO": 7.58}}, "XLU": {"s": {"유틸리티": 100.0}, "b": {}}, "XLV": {"s": {"헬스케어": 100.0}, "b": {}}, "XLK": {"s": {"반도체": 32.3, "IT": 67.7}, "b": {"AAPL": 15.31, "NVDA": 15.08, "MSFT": 11.8, "AVGO": 4.72}}, "DIVO": {"s": {"소비재": 5.4, "소재": 5.4, "필수소비": 4.5, "통신": 4.2, "금융": 26.1, "유틸리티": 2.4, "산업재": 12.6, "에너지": 6.8, "헬스케어": 15.6, "IT": 17.0}, "b": {"MSFT": 5.86, "AAPL": 5.08}}, "DIVB": {"s": {"부동산": 2.9, "소비재": 4.3, "소재": 0.8, "필수소비": 9.5, "통신": 3.4, "금융": 15.6, "유틸리티": 2.2, "산업재": 3.6, "에너지": 9.3, "헬스케어": 14.8, "IT": 33.6}, "b": {}}, "JEPI": {"s": {"부동산": 2.3, "소비재": 10.6, "소재": 1.6, "필수소비": 10.3, "통신": 7.3, "금융": 11.8, "유틸리티": 5.8, "산업재": 14.2, "에너지": 3.9, "헬스케어": 14.2, "IT": 18.0}, "b": {"AAPL": 1.94, "MSFT": 1.94}}, "JEPQ": {"s": {"부동산": 0.2, "소비재": 11.4, "소재": 0.9, "필수소비": 6.4, "통신": 11.5, "금융": 0.5, "유틸리티": 1.1, "산업재": 4.4, "에너지": 0.4, "헬스케어": 5.0, "반도체": 14.8, "IT": 43.5}, "b": {"AAPL": 6.99, "NVDA": 6.99, "MSFT": 5.6, "GOOG": 4.08, "AMZN": 3.81, "META": 2.67, "TSLA": 2.4}}, "DIA": {"s": {"소비재": 10.0, "소재": 3.8, "필수소비": 4.3, "통신": 4.5, "금융": 27.1, "산업재": 13.6, "에너지": 2.7, "헬스케어": 14.9, "IT": 19.1}, "b": {"MSFT": 5.99, "AAPL": 3.95}}, "VYM": {"s": {"소비재": 6.3, "소재": 3.2, "필수소비": 8.6, "통신": 3.1, "금융": 20.4, "유틸리티": 5.3, "산업재": 11.3, "에너지": 11.0, "헬스케어": 14.4, "반도체": 6.1, "IT": 10.3}, "b": {"AVGO": 6.11}}, "CIBR": {"s": {"통신": 1.8, "산업재": 3.2, "반도체": 7.1, "IT": 87.9}, "b": {"AVGO": 7.09}}, "VIG": {"s": {"소비재": 4.1, "소재": 3.2, "필수소비": 9.6, "금융": 20.9, "유틸리티": 2.8, "산업재": 10.3, "에너지": 3.9, "헬스케어": 19.6, "반도체": 3.8, "IT": 21.8}, "b": {"AAPL": 4.76, "MSFT": 4.69, "AVGO": 3.76}}, "XLE": {"s": {"에너지": 100.0}, "b": {}}, "XLF": {"s": {"금융": 98.2, "산업재": 0.3, "IT": 1.6}, "b": {}}, "M7": {"s": {"IT": 43, "반도체": 14, "통신": 29, "소비재": 14}, "b": {"AAPL": 14.3, "MSFT": 14.3, "NVDA": 14.3, "AMZN": 14.3, "GOOGL": 14.3, "META": 14.3, "TSLA": 14.2}}};
const BIGTECH = new Set(['AAPL', 'MSFT', 'NVDA', 'AMZN', 'GOOGL', 'GOOG', 'META', 'AVGO', 'TSLA']);
const LOOK_ALIAS = { VOO: 'SPY', IVV: 'SPY', SPLG: 'SPY', SPYM: 'SPY', QQQM: 'QQQ', QNDX: 'QQQ', QLD: 'QQQ', TQQQ: 'QQQ', SMH: 'SOXX', SOXL: 'SOXX' };
const SEC2LOOK = { '반도체·전자': '반도체', 'IT·소프트웨어': 'IT', '통신·미디어': '통신', '헬스케어': '헬스케어', '금융': '금융', '부동산·리츠': '부동산', '에너지': '에너지', '소재·화학': '소재', '산업재': '산업재', '방산·우주': '산업재', '자동차': '소비재', '2차전지': '산업재', '소비재': '소비재', '유틸리티·전력': '유틸리티', '원자재': '소재', '채권': '채권', '기술': 'IT', '경기소비재': '소비재', '필수소비재': '필수소비' };
// 매일 받은 비율(M.look)이 있으면 그걸 먼저, 없으면 위 내장값
const lookData = k => (M && M.look && M.look[k]) || ETF_LOOK[k];
function lookProxy(h) {
  const s = h.sym, n = h.name || '';
  if (lookData(s)) return s;
  if (LOOK_ALIAS[s]) return LOOK_ALIAS[s];
  if (/커버드콜/.test(n)) return /나스닥/.test(n) ? 'JEPQ' : /배당/.test(n) ? 'DIVO' : 'JEPI';
  if (/배당\s*다우존스|미국배당다우/.test(n)) return 'SCHD';
  if (/나스닥\s*100/.test(n)) return 'QQQ';
  if (/S&P\s*500/i.test(n)) return /헬스케어/.test(n) ? 'XLV' : /배당/.test(n) ? 'VYM' : 'SPY';
  if (/반도체/.test(n)) return 'SOXX';
  if (/헬스케어/.test(n)) return 'XLV';
  if (/유틸리티/.test(n)) return 'XLU';
  if (/사이버보안/.test(n)) return 'CIBR';
  if (/다우존스/.test(n)) return 'DIA';
  if (/빅테크|TOP\s*7|테크\s*TOP/i.test(n)) return 'M7';
  return null;
}
/* 테마(내가 보는 분류): 우주·양자처럼 같이 움직이는 종목 묶음. 없으면 표준 섹터 이름 그대로 */
const THEME_SYM = {
  RKLB: '우주', ASTS: '우주', LUNR: '우주', RDW: '우주', PL: '우주', BKSY: '우주', SPCE: '우주', FLY: '우주', KRMN: '우주', VOYG: '우주', SATS: '우주', IRDM: '우주', MNTS: '우주', SPCX: '우주', UFO: '우주', ARKX: '우주', '099320': '우주',
  IONQ: '양자', RGTI: '양자', QBTS: '양자', QUBT: '양자', ARQQ: '양자', QTUM: '양자',
  OKLO: '원전', SMR: '원전', NNE: '원전', LEU: '원전', CCJ: '원전', BWXT: '원전', URA: '원전', NLR: '원전', '034020': '원전',
  MSTR: '코인', COIN: '코인', IBIT: '코인', HOOD: '코인', MARA: '코인', RIOT: '코인', CRCL: '코인',
};
function themeOf(h) {
  if (THEME_SYM[h.sym]) return THEME_SYM[h.sym];
  const n = `${h.name || ''} ${nameBySym.get(h.sym)?.ko || ''} ${nameBySym.get(h.sym)?.en || ''}`;
  if (/우주|스페이스|space|satellite|위성/i.test(n)) return '우주';
  if (/양자|quantum/i.test(n)) return '양자';
  if (/원자력|원전|우라늄|uranium|nuclear/i.test(n)) return '원전';
  if (/비트코인|이더리움|bitcoin|ethereum|crypto/i.test(n)) return '코인';
  if (/로봇|robot/i.test(n)) return '로봇';
  return '';
}
/* 주식(현금성 제외)을 ETF 속까지 펼친 섹터 비중과 빅테크 실제 비중. mode 'theme'이면 테마주는 테마 이름으로 */
function lookThrough(mode = 'std') {
  const key = 'lt' + mode;
  if (memo.has(key)) return memo.get(key);
  const rows = summary().rows.filter(r => r.h.style !== 'cash'), total = rows.reduce((t, r) => t + r.valK, 0);
  const m = new Map(), add = (k, v) => m.set(k, (m.get(k) || 0) + v);
  let big = 0;
  for (const r of rows) {
    const h = r.h, mx = h.kind === 'single' ? null : mixOf(h), th = mode === 'theme' ? themeOf(h) : '';
    if (th) { add(th, r.valK); if (BIGTECH.has(h.sym)) big += r.valK; continue; }
    if (mx && mx.look.every(([p]) => lookData(p))) {  // 묶음 ETF: 대표 ETF 비율대로 나눔
      for (const [p, wt] of mx.look) {
        const d = lookData(p), ssum = Object.values(d.s).reduce((a, b) => a + b, 0) || 100, part = r.valK * wt;
        for (const [k, w] of Object.entries(d.s)) add(k, part * w / ssum);
        big += part * Object.values(d.b).reduce((a, b) => a + b, 0) / 100;
      }
      continue;
    }
    const px = h.kind === 'single' ? null : lookProxy(h), bondMix = /채권혼합/.test(h.name || '') ? 0.5 : 1;
    if (px && lookData(px)) {
      const d = lookData(px), ssum = Object.values(d.s).reduce((a, b) => a + b, 0) || 100, part = r.valK * bondMix;
      for (const [k, w] of Object.entries(d.s)) add(k, part * w / ssum);
      big += part * Object.values(d.b).reduce((a, b) => a + b, 0) / 100;
      if (bondMix < 1) add('채권', r.valK - part);
    } else {
      add(SEC2LOOK[h.sector] || '분산(미분류)', r.valK);
      if (BIGTECH.has(h.sym)) big += r.valK;
    }
  }
  const res = { total, big, bigW: total ? big / total : 0, sectors: [...m].map(([k, v]) => ({ k, v, w: total ? v / total : 0 })).sort((a, b) => b.v - a.v) };
  memo.set(key, res);
  return res;
}
const STD_SECTORS = ['반도체', 'IT', '통신', '소비재', '필수소비', '헬스케어', '금융', '산업재', '에너지', '소재', '유틸리티', '부동산', '지수(분산)', '배당(분산)', '채권', '현금성', '기타'];
const stdSec = x => SEC2LOOK[x] || secName(x);  // 보이는 섹터 이름 (표준 11개 + 분산형)
const stdSecVal = x => (SEC2LOOK[x] || x || '기타');  // 선택칸 값 (예전 이름 → 표준)
/* 기초 지수 가족: S&P500 · 나스닥100 · 기타 지수 (지수형이 아니면 null) */
const IX_SPX = new Set(['SPY', 'VOO', 'IVV', 'SPLG', 'SPYM', 'RSP', 'SSO', 'UPRO', 'XYLD', 'SPYI']);
const IX_NDX = new Set(['QQQ', 'QQQM', 'QNDX', 'QLD', 'TQQQ', 'JEPQ', 'QYLD', 'QQQI']);
function ixFamily(h) {
  const n = `${h.name || ''} ${nameBySym.get(h.sym)?.ko || ''}`;
  if (IX_NDX.has(h.sym) || /나스닥\s*100|nasdaq[\s-]*100/i.test(n)) return 'ndx';
  if (IX_SPX.has(h.sym) || (/S&P\s*500/i.test(n) && !/배당|헬스|에너지|금융|IT|테크|섹터|동일가중/i.test(n.replace(/커버드콜/g, '')))) return 'spx';
  if (h.kind === 'index' && h.sector === '지수(분산)') return 'etc';
  return null;
}
/* 여러 지수를 정해진 비율로 묶은 ETF: 지수 몫(ix)과 ETF 속 대표 ETF 비율(look) */
const MIX_ETF = [
  { sym: '0273T0', re: /미국\s*3개\s*지수/, ix: { spx: 0.4, ndx: 0.4 }, look: [['SPY', 0.4], ['QQQ', 0.4], ['SCHD', 0.2]] },  // TIGER 미국3개지수액티브
];
const mixOf = h => MIX_ETF.find(m => m.sym === h.sym || m.re.test(`${h.name || ''} ${nameBySym.get(h.sym)?.ko || ''}`)) || null;
function ixSplit() {
  const rows = summary().rows.filter(r => r.h.style !== 'cash'), total = rows.reduce((t, r) => t + r.valK, 0);
  let spx = 0, ndx = 0;
  for (const r of rows) {
    const mx = mixOf(r.h);
    if (mx) { spx += r.valK * (mx.ix.spx || 0); ndx += r.valK * (mx.ix.ndx || 0); continue; }
    const f = ixFamily(r.h); if (f === 'spx') spx += r.valK; else if (f === 'ndx') ndx += r.valK;
  }
  const sum = spx + ndx;
  return { sum, of: total ? sum / total : 0, spx: sum ? spx / sum : 0, ndx: sum ? ndx / sum : 0 };
}
function ixBlock() {
  const x = ixSplit();
  if (!x.sum) return '';
  return `<div class="ix-box"><h3 class="sub-h">지수 비중 <span class="muted small">주식의 ${share(x.of, 0)}<span class="ix-note"> · 레버리지·커버드콜 포함</span></span></h3>
    <div class="ix-row" role="img" aria-label="S&P500 ${share(x.spx, 0)}, 나스닥100 ${share(x.ndx, 0)}"><span class="ix-l"><i class="kd" style="background:var(--p-index)"></i>S&amp;P <b>${share(x.spx, 0)}</b></span><div class="ix-bar">${x.spx ? `<i style="width:${(x.spx * 100).toFixed(1)}%;background:var(--p-index)"></i>` : ''}${x.ndx ? `<i style="width:${(x.ndx * 100).toFixed(1)}%;background:var(--p-cash)"></i>` : ''}</div><span class="ix-r"><i class="kd" style="background:var(--p-cash)"></i>나스닥 <b>${share(x.ndx, 0)}</b></span></div></div>`;
}
let secOpen = false;  // 섹터 펼침은 저장하지 않습니다 (열 때마다 상위 5개)
function exposureCard() {
  const e = exposure();
  if (!e.total) return '';
  const limit = S.sectorMax || 20, over = overSectors(), overK = overKinds(), all = secOpen;
  const view = S.ui.secView === 'std' || S.ui.secView === 'plain' ? 'std' : 'theme', lt = lookThrough(view), secs = lt.sectors;  // 둘 다 ETF 속까지, 분류만 다름
  const pure = secs.filter(x => !DIVERSIFIED.has(x.k)), spreadW = secs.filter(x => DIVERSIFIED.has(x.k)).reduce((t, x) => t + x.w, 0);
  const top = all ? pure : pure.slice(0, 5), rest = pure.length - top.length;
  const scale = Math.max(limit / 100, ...top.map(x => x.w)) * 1.08;
  const gaps = kindGaps(), kscale = Math.min(1, Math.max(...gaps.map(g => Math.max(g.now, g.target)), 0.01) * 1.08);
  return `<section class="card c6"><div class="card-head"><h2>종류·섹터 비중</h2><span class="badge ${over.length + overK.length ? 'bad' : 'good'}">${over.length + overK.length ? `▲ 기준선 초과 ${over.length + overK.length}개` : '✓ 분산 양호'}</span></div>
    <h3 class="sub-h" style="margin-top:0">종류 <span class="muted small">주식 총액 기준 · 세로선 = 목표</span></h3>
    <div class="sectors krows">${gaps.map(g => {
      const off = Math.abs(g.gap) >= 0.05, st = off ? `<span class="${g.gap > 0 ? 'warn-t' : 'bad-t'}">${g.gap > 0 ? '부족' : '초과'}</span>` : '<span class="good-t">✓</span>';
      const tc = !off ? 'var(--good)' : g.gap > 0 ? 'var(--warn)' : 'var(--bad)';  // 목표선 색: 맞음 초록 · 부족 노랑 · 초과 빨강
      return `<div class="srow"><span class="n"><i class="kd" style="background:${KIND_COLOR[g.k]}"></i>${KIND[g.k]}</span><span class="sbar"><i style="width:${(g.now / kscale * 100).toFixed(1)}%;background:${KIND_COLOR[g.k]}"></i>${g.target ? `<em style="left:${(g.target / kscale * 100).toFixed(1)}%;background:${tc}" title="목표 ${share(g.target, 0)}"></em>` : ''}</span><span class="num"><b>${share(g.now, 0)}</b><small class="muted"> / ${share(g.target, 0)}</small></span>${st}</div>`;
    }).join('')}</div>
    <div class="sec-head"><h3 class="sub-h">섹터 <span class="muted small" title="세로선 = 같은 섹터 합계 최대">최대 ${limit}%</span></h3><div class="seg-sm">${seg('secView', view, [['theme', '테마'], ['std', '표준']])}</div></div>
    ${view ? `<p class="small big-line" title="애플·MS·엔비디아·아마존·구글·메타·브로드컴·테슬라를 ETF 속까지 합친 비중 · ETF 속 기술은 상위 종목 기준으로 반도체와 IT로 나눔">빅테크 <b>${share(lt.bigW)}</b> <span class="muted">ETF 속 포함</span></p>` : ''}
    <div class="sectors">${top.map(x => {
      const spread = DIVERSIFIED.has(x.k), hot = !spread && x.w * 100 > limit;
      return `<div class="srow"><span class="n">${esc(x.k)}${spread ? '<small>분산</small>' : ''}</span><span class="sbar"><i style="width:${(x.w / scale * 100).toFixed(1)}%;background:${spread ? 'var(--axis)' : 'var(--p-bar)'}"></i>${spread ? '' : `<em style="left:${(limit / 100 / scale * 100).toFixed(1)}%"></em>`}</span><span class="num">${share(x.w)}</span></div>`;
    }).join('')}</div>
    ${pure.length > 5 ? `<button class="more-btn" data-act="secAll" data-v="${all ? '' : '1'}">${all ? '상위 5개만 보기 ▴' : `섹터 ${rest}개 더 보기 ▾`}</button>` : ''}
    <button class="limit-chips" data-act="tab" data-v="set" title="설정에서 바꾸기"><span class="muted">목표</span>${KIND_ORDER.map(k => `<span class="lc"><b>${KIND[k]}</b> ${+(S.kindTargets || {})[k] || 0}%</span>`).join('')}<span class="go" aria-hidden="true">›</span></button>
  </section>`;
}

/* 이미 영어로 입력된 국내 종목의 이름을 한글로 바꿉니다. */
async function koreanizeNames() {
  const targets = S.holdings.filter(h => isKr(h.sym) && !/[가-힣]/.test(h.name || ''));
  if (!targets.length) return;
  await loadNames();
  let changed = false;
  for (const h of targets) {
    const ko = M?.nm?.[h.sym] || nameBySym.get(h.sym)?.ko;  // 신규 상장은 시세 파일의 이름(nm)
    if (ko && /[가-힣A-Z]/.test(ko) && ko !== h.name) { h.name = ko; changed = true; }
  }
  if (changed) commit();
}

let quotes = {}, quotesAt = 0;
async function refreshQuotes() {
  const held = S.holdings.filter(h => h.qty > 0);
  if (!held.length) return;
  const rows = await tvScan([...new Set(held.flatMap(h => tvTickers(h.sym)))], ['close', 'change_abs', 'currency', 'update_mode']);
  if (!rows) return;
  const jpy = held.some(h => isJp(h.sym)) ? await refreshJpy() : 0;
  const next = {};
  for (const { s, d } of rows) {
    let [price, change, currency, mode] = d;
    const sym = tvSym(s), h = held.find(x => x.sym === sym);
    if (isJp(sym) && currency === 'JPY' && jpy) { price *= jpy; change = (change || 0) * jpy; currency = 'KRW'; }
    if (!h || currency !== h.cur || !(price > 0)) continue;
    const base = mkt(h)?.c?.at(-1);
    if (base && (price / base < 0.5 || price / base > 2)) continue; // 다른 종목이 잘못 잡히는 경우를 막습니다.
    next[sym] = { price, prev: price - (change || 0), mode };
  }
  quotes = next; quotesAt = Date.now();
}
async function refreshLive() { await koreanizeNames(); await classifyHoldings(); await refreshQuotes(); await refreshFx(); await refreshMarketScore(); }
function quoteStatus() {
  const list = Object.values(quotes);
  if (!list.length) return '';
  const time = new Date(quotesAt).toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' });
  const delay = Math.max(...list.map(q => +(/(\d+)$/.exec(q.mode || '') || [])[1] || 0)) / 60;
  return `시세 ${time} 갱신 · ${delay ? `최대 ${delay}분 지연` : '실시간'}`;
}

const lastFx = () => M?.fx?.c?.at(-1) || 0;
const fxNow = () => live.rate || lastFx() || 1350;

/* ---------- 형식 ---------- */
const nf = (v, d = 0) => Number(v || 0).toLocaleString('ko-KR', { maximumFractionDigits: d, minimumFractionDigits: d });
const fromKrw = k => S.ui.cur === 'USD' ? k / fxNow() : k;
function money(krw) { return S.ui.cur === 'USD' ? '$' + nf(krw / fxNow()) : '₩' + nf(krw); }
function signedMoney(krw) { return (krw > 0 ? '+' : '') + money(krw).replace(/^([₩$])-/, '-$1'); }
function shortView(v) {
  const a = Math.abs(v);
  if (S.ui.cur === 'USD') return a >= 1e6 ? '$' + nf(v / 1e6, 2) + 'M' : a >= 1e3 ? '$' + nf(v / 1e3, 0) + 'K' : '$' + nf(v);
  return a >= 1e8 ? nf(v / 1e8, 2) + '억' : a >= 1e4 ? nf(v / 1e4, 0) + '만' : nf(v);
}
const pct = (v, d = 2) => v == null || !isFinite(v) ? '—' : (v > 0 ? '+' : '') + nf(v * 100, d) + '%';
const share = (v, d = 1) => nf(v * 100, d) + '%';
const dir = v => v > 0 ? 'up' : v < 0 ? 'down' : '';
const native = (v, cur) => cur === 'USD' ? '$' + nf(v, 2) : '₩' + nf(v);
const STYLE = { growth: '성장주', dividend: '배당주', cash: '현금성' };
const BUCKET_COLOR = { growth: 'var(--growth)', dividend: 'var(--dividend)', cash: 'var(--cash)' };

/* ---------- 계산 ---------- */
const toKrw = (v, cur, fx = fxNow()) => cur === 'USD' ? v * fx : v;
const mkt = h => M?.s?.[h.sym];
const priceOf = h => { if (quotes[h.sym]) return quotes[h.sym].price; const m = mkt(h); return m?.c?.length ? m.c.at(-1) : (+h.manualPrice || +h.avg || 0); };
const prevOf = h => { if (quotes[h.sym]) return quotes[h.sym].prev; const m = mkt(h); return m?.c?.length > 1 ? m.c.at(-2) : priceOf(h); };

const heldLots = () => S.holdings.filter(h => h.qty > 0);

/* 같은 티커의 계좌별 보유분을 수량 가중 평균으로 합칩니다. */
function mergeLots(lots) {
  const bySym = new Map();
  for (const l of lots) {
    const m = bySym.get(l.sym);
    if (!m) { bySym.set(l.sym, { ...l, lots: [l] }); continue; }
    m.avg = (m.qty * m.avg + l.qty * l.avg) / (m.qty + l.qty);
    m.qty += l.qty;
    m.lots.push(l);
  }
  return [...bySym.values()];
}

function rowOf(h) {
  const fx = fxNow(), lots = h.lots || [h];
  const price = priceOf(h), val = h.qty * price, valK = toKrw(val, h.cur, fx);
  const costK = lots.reduce((t, l) => t + l.qty * l.avg * (l.cur === 'USD' ? (+l.avgFx || fx) : 1), 0);
  const costU = lots.reduce((t, l) => t + l.qty * l.avg * (l.cur === 'USD' ? 1 : 1 / (+l.avgFx || fx)), 0);
  const valU = valK / fx;
  const view = S.ui.cur === 'USD' ? [valU, costU] : [valK, costK];
  return {
    h, price, val, valK, costK, costU, pnlK: S.ui.cur === 'USD' ? (valU - costU) * fx : valK - costK,
    ret: view[1] ? view[0] / view[1] - 1 : 0, nativeRet: h.avg ? price / h.avg - 1 : 0,
    dayK: toKrw(h.qty * (price - prevOf(h)), h.cur, fx), dayP: prevOf(h) ? price / prevOf(h) - 1 : 0,
    live: !!mkt(h) || !!quotes[h.sym],
  };
}

function summary() {
  if (memo.has('sum')) return memo.get('sum');
  const fx = fxNow();
  const rows = mergeLots(heldLots()).map(rowOf).sort((a, b) => b.valK - a.valK);
  const cashAcc = S.cash.reduce((t, c) => t + toKrw(+c.amount, c.cur, fx), 0);
  const by = st => rows.filter(r => r.h.style === st).reduce((t, r) => t + r.valK, 0);
  const growth = by('growth'), dividend = by('dividend'), cashLike = by('cash');
  const cash = cashAcc + cashLike, total = growth + dividend + cash;
  const stock = growth + dividend;
  const core = rows.filter(r => r.h.style !== 'cash' && r.h.role === 'core').reduce((t, r) => t + r.valK, 0);
  const out = {
    rows, total, growth, dividend, cash, cashAcc, cashLike, stock, core, satellite: stock - core,
    pnlK: rows.reduce((t, r) => t + r.pnlK, 0), costK: rows.reduce((t, r) => t + (S.ui.cur === 'USD' ? r.costU * fx : r.costK), 0),
    dayK: rows.reduce((t, r) => t + r.dayK, 0),
  };
  memo.set('sum', out);
  return out;
}

function ffill(m, dates) {
  const out = new Array(dates.length).fill(null); let j = 0, last = null;
  for (let i = 0; i < dates.length; i++) {
    while (j < m.d.length && m.d[j] <= dates[i]) last = m.c[j++];
    out[i] = last;
  }
  return out;
}

/* 현재 보유량에서 거래·입출금 기록을 거슬러 과거 보유량을 만들고, 그날그날 손익을 복리로 잇습니다. */
function timeline() {
  if (!M?.fx) return null;
  const dates = [...M.fx.d], fxs = [...M.fx.c], now = today();
  if (live.rate) { if (dates.at(-1) < now) { dates.push(now); fxs.push(live.rate); } else fxs[fxs.length - 1] = live.rate; }
  return { dates, fxs, n: dates.length };
}
const converter = (cur, fxs) => (c, i) => cur === 'KRW' ? (c === 'USD' ? fxs[i] : 1) : (c === 'USD' ? 1 : 1 / fxs[i]);

/* 종목 보유분의 일별 가격·수량·배당입니다. 거래 기록을 거슬러 과거 수량을 만듭니다. */
function lotPath(h, { dates, n }) {
  const m = mkt(h);
  const p = m ? ffill(m, dates) : new Array(n).fill(priceOf(h));
  if (m && quotes[h.sym]) p[n - 1] = quotes[h.sym].price;
  const divMap = new Map((m?.div || []).map(([d, a]) => [d, a]));
  const tr = S.trades.filter(t => t.applied?.holdingId === h.id);
  const q = dates.map(d => {
    if (h.since && d < h.since) return 0;
    return Math.max(0, tr.reduce((x, t) => t.date > d ? x - t.applied.qtyDelta : x, h.qty));
  });
  // 배당은 세후로 셉니다: 미국 15%, 국내는 일반 계좌만 15.4%(ISA·연금저축·IRP는 그대로)
  const net = h.cur === 'USD' ? 0.85 : taxFree(h.accountId) ? 1 : 0.846;
  return { h, c: h.cur, p, q, div: dates.map(d => (divMap.get(d) || 0) * net) };
}

function series(cur, scope, acct = 'all') {
  const line = timeline();
  if (!line) return null;
  const key = 'ser' + cur + scope + acct, mine = x => acct === 'all' || x.accountId === acct;
  if (memo.has(key)) return memo.get(key);
  const { dates, fxs, n } = line;
  const conv = converter(cur, fxs);
  const items = S.holdings.filter(h => mine(h) && (scope === 'all' || h.style !== 'cash')).map(h => lotPath(h, line));
  const real = actualIncome(line, items, mine, scope, conv);
  const cash = scope === 'all' ? S.cash.filter(mine).map(c => {
    const bal = dates.map(d => {
      let b = +c.amount;
      for (const l of S.cashLog) if (l.cashId === c.id && l.date > d) b -= l.delta;
      for (const t of S.trades) if (t.applied?.cashId === c.id && t.date > d) b -= t.applied.cashDelta;
      return b;
    });
    // 계좌 현금 이자율(연 %, 원화·달러 따로) × 세후(일반 계좌는 이자소득세 15.4% 뺌, ISA·연금은 그대로)
    const acc = S.accounts.find(x => x.id === c.accountId), rate = cashRate(acc, c.cur) * (acc?.type && acc.type !== 'normal' ? 1 : 0.846);
    const from = real.intFrom.get(c.id);   // 실제 이자 기록이 있으면 그때부터는 추정 이자를 끔
    const inc = dates.map((d, i) => i && rate && !(from && d >= from) ? bal[i - 1] * rate / 100 * Math.max(0, (Date.parse(d) - Date.parse(dates[i - 1])) / 864e5) / 365 : 0);
    return { c: c.cur, bal, inc };
  }) : [];
  const v = new Array(n).fill(0), r = new Array(n).fill(0), pl = new Array(n).fill(0);
  for (let i = 0; i < n; i++) {
    let val = 0, pnl = 0, base = 0;
    for (const it of items) {
      if (it.p[i] != null) val += it.q[i] * it.p[i] * conv(it.c, i);
      if (i && it.p[i - 1] != null && it.p[i] != null) {
        base += it.q[i - 1] * it.p[i - 1] * conv(it.c, i - 1);
        pnl += it.q[i - 1] * ((it.p[i] + it.div[i]) * conv(it.c, i) - it.p[i - 1] * conv(it.c, i - 1));
      }
    }
    for (const c of cash) {
      val += c.bal[i] * conv(c.c, i);
      if (i) { base += c.bal[i - 1] * conv(c.c, i - 1); pnl += c.bal[i - 1] * (conv(c.c, i) - conv(c.c, i - 1)) + c.inc[i] * conv(c.c, i); }
    }
    pnl += real.pl[i];
    v[i] = val; r[i] = base > 0 ? pnl / base : 0; pl[i] = pnl;
  }
  const first = v.findIndex(x => x > 0);
  const out = first < 0 ? null : { d: dates.slice(first), v: v.slice(first), r: r.slice(first), pl: pl.slice(first) };
  if (out) { out.r[0] = 0; out.pl[0] = 0; }
  memo.set(key, out);
  return out;
}

/* 실제 들어온 배당·이자·배당세 기록(카톡 자동 반영·직접 입력)을 그날 손익으로 넣습니다.
   배당 기록은 같은 종목(없으면 같은 계좌에서 금액이 가장 비슷한 것)의 배당락일 추정분 하나를 지워 두 번 세지 않습니다.
   이자 기록이 있는 현금은 첫 기록 한 달 전부터 추정 이자를 끕니다. */
function actualIncome({ dates, n }, items, mine, scope, conv) {
  const pl = new Array(n).fill(0), intFrom = new Map(), at = d => dates.findIndex(x => x >= d);
  for (const l of [...S.cashLog].filter(l => l.kind).sort((a, b) => a.date.localeCompare(b.date))) {
    const c = S.cash.find(x => x.id === l.cashId);
    if (!c || !mine(c)) continue;
    if (l.kind === 'int') {
      if (scope !== 'all') continue;
      const f = addDays(l.date, -31);
      if (!intFrom.has(c.id) || f < intFrom.get(c.id)) intFrom.set(c.id, f);
    }
    const i = at(l.date);
    if (i < 1) continue;
    const v = +l.delta * conv(c.cur, i);
    if (l.kind === 'div') {
      // 맞는 추정 배당 찾기: 같은 계좌, 배당락일이 지급일 전 150일 안
      const lo = addDays(l.date, -150);
      let best = null;
      items.forEach(it => {
        if (it.h.accountId !== c.accountId || (l.sym && it.h.sym !== l.sym)) return;
        for (let j = 1; j <= i; j++) {
          if (!it.div[j] || dates[j] < lo || dates[j] > l.date) continue;
          const est = it.q[j - 1] * it.div[j] * conv(it.c, j), gap = Math.abs(est - v) / Math.max(Math.abs(v), 1e-9);
          const score = l.sym ? -j : gap;   // 종목을 알면 가장 최근 것, 모르면 금액이 가장 비슷한 것
          if ((l.sym || gap < 0.5) && (!best || score < best.score)) best = { it, j, score };
        }
      });
      if (best) { best.it.div[best.j] = 0; pl[i] += v; }
      else if (scope === 'all' && !l.sym) pl[i] += v;      // 맞는 추정이 없으면 총자산에서만
      else if (scope === 'all' || items.some(it => it.h.sym === l.sym && it.h.accountId === c.accountId)) pl[i] += v;
    } else if (l.kind === 'tax') {
      if (scope === 'all' || items.some(it => it.h.sym === l.sym && it.h.accountId === c.accountId)) pl[i] += v;
    } else pl[i] += v;   // 이자
  }
  return { pl, intFrom };
}

/* ---------- 수익률 탭: 요약(기간·시장 비교·넣은 돈) · 수익 흐름 · 일별 손익 · 실현손익 · 해외 주식 ---------- */
const rtStep = (act, list, i, label) => `<div class="stepper"><button data-act="${act}" data-v="${list[i - 1] || ''}" aria-label="이전" ${i > 0 ? '' : 'disabled'}>‹</button><b>${label}</b><button data-act="${act}" data-v="${list[i + 1] || ''}" aria-label="다음" ${i < list.length - 1 ? '' : 'disabled'}>›</button></div>`;
const rtAt = (x, date) => { let v = null; for (let i = 0; i < x.d.length && x.d[i] <= date; i++) v = x.c[i]; return v; };
// 비교 지수 수익률(보기 통화 기준): S&P500은 원화로 보면 환율 반영, KOSPI는 달러로 보면 환율 반영
function rtBench(key, from, to) {
  const x = M?.bench?.[key]; if (!x || !M?.fx) return null;
  const b0 = rtAt(x, from), b1 = rtAt(x, to), f0 = rtAt(M.fx, from), f1 = rtAt(M.fx, to);
  if (!b0 || !b1 || !f0 || !f1) return null;
  let r = b1 / b0;
  if (key === 'sp' && S.ui.cur === 'KRW') r *= f1 / f0;
  if (key === 'ks' && S.ui.cur === 'USD') r *= f0 / f1;
  return r - 1;
}
const RT_BENCH = [['sp', 'S&P500', 'var(--growth)'], ['ks', 'KOSPI', 'var(--dividend)']];  // S&P500 파랑(한눈에 지수 비중과 같음), KOSPI 노랑 · 내 수익 선은 --rt-me 녹색

// 맨 위 기간 버튼 하나로 요약·수익 흐름이 같은 기간을 봅니다. 작년은 전전년 말 ~ 전년 말
function rtPeriod() {
  const y = +today().slice(0, 4), cuts = Object.fromEntries(CUTS());
  const list = [['1주', cuts['1주'], today()], ['1개월', cuts['1개월'], today()], ['올해', `${y - 1}-12-31`, today()], ['1년', cuts['1년'], today()], ['작년', `${y - 2}-12-31`, `${y - 1}-12-31`]];
  const p = list.find(([l]) => l === S.ui.retPer) || list[2];
  return { label: p[0], from: p[1], to: p[2], list: list.map(x => x[0]), monthly: !['1주', '1개월'].includes(p[0]) };
}
const rtGrow = (s, from, to) => { if (!s || s.d[0] > from && s.d[0] > to) return null; let g = 1, any = false; s.d.forEach((d, i) => { if (d > from && d <= to) { g *= 1 + s.r[i]; any = true; } }); return any ? g - 1 : 0; };
// 그 기간에 넣고 뺀 돈(입금·출금만, 배당·이자 제외)을 보기 통화로
function rtNetIn(from, to) {
  return S.cashLog.filter(l => l.flow && !l.kind && l.date > from && l.date <= to).reduce((x, l) => { const c = S.cash.find(c => c.id === l.cashId); return x + fromKrw(toKrw(+l.delta, c?.cur || 'KRW')); }, 0);
}

function rtSummary(s, ctl) {
  const ui = S.ui, P = rtPeriod();
  const r = rtGrow(s, P.from, P.to), o = rtGrow(series(ui.cur === 'KRW' ? 'USD' : 'KRW', ui.scope), P.from, P.to);
  const pnl = s.d.reduce((t, d, i) => d > P.from && d <= P.to ? t + s.pl[i] : t, 0), put = rtNetIn(P.from, P.to);
  const vs = RT_BENCH.map(([k, n, c]) => { const b = rtBench(k, P.from, P.to); if (b == null || r == null) return ''; const gap = (r - b) * 100; return `<div class="rt-vs-i"><i style="border-color:${c}"></i><span>${n} <b class="${dir(b)}">${pct(b, 1)}</b></span><span class="rt-gap ${gap >= 0 ? 'ahead' : 'behind'}">${gap >= 0 ? '▲' : '▼'} ${nf(Math.abs(gap), 1)}%p<span class="rt-word"> ${gap >= 0 ? '앞섬' : '뒤짐'}</span></span></div>`; }).join('');
  const when = P.label === '올해' ? `${today().slice(0, 4)}년` : P.label === '작년' ? `${+today().slice(0, 4) - 1}년` : `최근 ${P.label}`;
  return `<section class="card c12 rt-sum"><div class="card-head">${seg('retPer', P.label, P.list.map(l => [l, l]))}${ctl}</div>
    <div class="rt-big"><div class="v ${dir(r)}">${r == null ? '—' : pct(r, 2)}</div><div class="s"><span class="muted">${when} · ${ui.cur === 'KRW' ? '달러' : '원화'} 기준 ${pct(o, 1)}</span></div></div>
    <div class="rt-money"><span>번 돈 <b class="${dir(pnl)}">${viewSigned(pnl)}</b></span><span>넣은 돈 <b>${put ? viewSigned(put) : '없음'}</b></span></div>
    ${vs ? `<div class="rt-vs">${vs}</div>` : ''}</section>`;
}

function rtFlow(s) {
  const ui = S.ui, P = rtPeriod(), view = ui.retView === 'val' ? 'val' : 'cum';
  const fmtV = v => (ui.cur === 'USD' ? '$' : '₩') + nf(v);
  const md = d => `${+d.slice(5, 7)}/${+d.slice(8)}`;
  // 점: 월 단위(올해·1년·작년)는 월말, 1주·1개월은 거래일마다
  let pts;
  if (P.monthly) {
    pts = [];
    let m = P.from.slice(0, 7);
    const last = P.to.slice(0, 7);
    while (m < last) { const [y, mo] = m.split('-').map(Number); m = mo === 12 ? `${y + 1}-01` : `${y}-${String(mo + 1).padStart(2, '0')}`; pts.push(m); }
    if (P.label === '올해' || P.label === '작년') { const y = P.to === today() ? today().slice(0, 4) : P.to.slice(0, 4); pts = Array.from({ length: 12 }, (_, i) => `${y}-${String(i + 1).padStart(2, '0')}`); }
  } else pts = s.d.filter(d => d > P.from && d <= P.to);
  const end = k => P.monthly ? (`${k}-31` < P.to ? `${k}-31` : P.to) : k;
  const future = k => P.monthly ? k > P.to.slice(0, 7) : false;
  const labels = ['시작', ...pts.map(k => P.monthly ? `${+k.slice(5)}월` : md(k))];
  const titles = [P.from === `${+P.from.slice(0, 4)}-12-31` ? `${P.from.slice(0, 4)}년 말` : P.from, ...pts.map(k => P.monthly ? `${k.slice(0, 4)}년 ${+k.slice(5)}월${end(k) < `${k}-31` ? ` (${md(end(k))}까지)` : ' 말'}` : k)];
  // 날짜가 많으면(1개월) 눈금은 시작·매주 첫 거래일·마지막만
  const xTicks = P.monthly || pts.length <= 8 ? null : (() => {
    const t = [0];
    pts.forEach((d, i) => { const k = i + 1, prev = i ? pts[i - 1] : P.from; if ((Date.parse(d) - Date.parse(prev)) / 864e5 >= 3 || new Date(d + 'T12:00:00').getDay() === 1) { if (k - t.at(-1) >= 3) t.push(k); } });
    if (pts.length - t.at(-1) >= 3) t.push(pts.length); else if (t.length > 1) t[t.length - 1] = pts.length;
    return t;
  })();
  let keys = '', note = '';
  if (view === 'cum') {
    const my = [0, ...pts.map(k => future(k) ? null : (v => v == null ? null : v * 100)(rtGrow(s, P.from, end(k))))];
    const lines = [{ name: '내 투자', color: 'var(--rt-me)', width: 3.5, fmt: v => nf(v, Math.abs(v) < 10 ? 1 : 0) + '%', values: my, label: 'last' }];
    for (const [k, n, c] of RT_BENCH) if (M?.bench?.[k]) lines.push({ name: n, color: c, dash: true, fmt: v => nf(v, Math.abs(v) < 10 ? 1 : 0) + '%', label: 'last', values: [0, ...pts.map(x => { if (future(x)) return null; const b = rtBench(k, P.from, end(x)); return b == null ? null : b * 100; })] });
    after.push(() => comboChart($('#rtChart'), { labels, titles, series: lines, fmtY: v => nf(v) + '%', fmtTip: v => pct(v / 100, 1), height: 260, dots: !P.monthly && pts.length < 10, xTicks }));
    const dk = (c, n) => `<span class="key"><i style="background:none;height:0;border-top:2px dashed ${c};width:16px;border-radius:0"></i>${n}</span>`;
    keys = lineKey('var(--rt-me)', '내 투자') + lines.slice(1).map(l => dk(l.color, l.name)).join('');
    note = `기간 시작 = 0%. ${ui.cur === 'KRW' ? 'S&P500은 원/달러 환율 변화를 반영한 원화 기준' : 'KOSPI는 환율 변화를 반영한 달러 기준'}. 내 투자는 입출금을 뺀 수익률입니다.`;
  } else {
    const idx = s.d.map((d, i) => d >= P.from && d <= P.to ? i : -1).filter(i => i >= 0);
    after.push(() => lineChart($('#rtChart'), { dates: idx.map(i => s.d[i]), values: idx.map(i => s.v[i]), fmtY: shortView, fmtTip: fmtV, height: 260 }));
    note = `${ui.scope === 'all' ? '총자산' : '주식'} 평가액. 넣은 돈·뺀 돈으로도 움직입니다.`;
  }
  return `<section class="card c12"><div class="card-head"><h2>수익 흐름 <span class="muted small">${P.label}</span></h2>${seg('retView', view, [['cum', '누적 수익률'], ['val', '평가액']])}</div>
    <div id="rtChart" class="chart"></div>${keys ? `<div class="keys">${keys}</div>` : ''}<p class="small muted" style="margin-top:6px">${note}</p></section>`;
}

function rtDaily(s) {
  const ui = S.ui, months = [...new Set(s.d.map(d => d.slice(0, 7)))], ym = months.includes(ui.retMonth) ? ui.retMonth : months.at(-1), mi = months.indexOf(ym);
  let run = 0, ytd = 0; const rows = [];
  s.d.forEach((d, i) => {
    if (d.slice(0, 4) !== ym.slice(0, 4) || d.slice(0, 7) > ym) return;
    if (d.startsWith(ym) && !rows.length) rows.push({ d: ym + '-00', day: 0, cum: 0, ytd });
    ytd += s.pl[i];
    if (d.startsWith(ym)) { run += s.pl[i]; rows.push({ d, day: s.pl[i], cum: run, ytd }); }
  });
  after.push(() => comboChart($('#rtDaily'), { labels: rows.map(r => r.d.endsWith('-00') ? '' : String(+r.d.slice(8))), titles: rows.map(r => r.d.endsWith('-00') ? `${+ym.slice(5)}월 시작` : r.d), fmtY: shortView, fmtTip: viewSigned, height: 240,
    series: [
      { name: '올해 누적', color: 'var(--cash)', line: 'var(--rt-me)', area: true, values: rows.map(r => r.ytd), label: 'last' },
      { name: '월 누적', color: 'var(--growth)', values: rows.map(r => r.cum), label: 'ends' },
      { name: '일일 손익', color: 'var(--dividend)', values: rows.map(r => r.day), label: 'ends' },
    ] }));
  return `<section class="card c6"><div class="card-head"><h2>일별 손익</h2>${rtStep('retMonth', months, mi, `${ym.slice(0, 4)}년 ${+ym.slice(5)}월`)}</div>
    <div id="rtDaily" class="chart"></div>
    <div class="keys">${lineKey('var(--dividend)', '일일 손익')}${lineKey('var(--growth)', '월 누적')}${lineKey('var(--cash)', '올해 누적', true)}</div>
    <p class="small muted" style="margin-top:6px">이 달 합계 <b class="${dir(run)}">${viewSigned(run)}</b></p></section>`;
}

function rtReal() {
  const ui = S.ui, rs = S.trades.filter(t => t.realized), yrs = [...new Set(rs.map(t => String(t.date).slice(0, 4)))].sort();
  if (!yrs.length) return '<section class="card c6"><div class="card-head"><h2>월별 실현손익</h2></div><p class="muted small">매도 기록이 생기면 달마다 확정된 손익이 나옵니다.</p></section>';
  const ry = yrs.includes(ui.realYear) ? ui.realYear : yrs.at(-1), ri = yrs.indexOf(ry);
  const rv = t => ui.cur === 'KRW' ? toKrw(t.realized, t.cur, t.fx) : t.cur === 'USD' ? t.realized : t.realized / (+t.fx > 100 ? +t.fx : fxNow());
  const list = rs.filter(t => String(t.date).startsWith(ry)), nowM = today().slice(0, 4) === ry ? +today().slice(5, 7) : 12;
  const months = Array.from({ length: 12 }, (_, i) => i < nowM ? list.filter(t => +String(t.date).slice(5, 7) === i + 1).reduce((x, t) => x + rv(t), 0) : null);
  let run = 0; const cum = months.map(v => v == null ? null : (run += v));
  const total = months.reduce((x, v) => x + (v || 0), 0), win = list.filter(t => t.realized > 0).length, lose = list.filter(t => t.realized < 0).length;
  after.push(() => comboChart($('#rtReal'), { labels: months.map((_, i) => `${i + 1}월`), titles: months.map((_, i) => `${ry}년 ${i + 1}월`), fmtY: shortView, fmtTip: viewSigned, height: 240, dots: true,
    series: [{ name: '누적 실현', color: 'var(--cash)', line: 'var(--rt-me)', area: true, values: cum, label: 'all' }, { name: '월 실현', color: 'var(--growth)', values: months, label: 'ends' }] }));
  return `<section class="card c6"><div class="card-head"><h2>월별 실현손익</h2>${rtStep('realYear', yrs, ri, `${ry}년`)}</div>
    <div id="rtReal" class="chart"></div>
    <div class="keys">${lineKey('var(--growth)', '월 실현')}${lineKey('var(--cash)', '누적 실현', true)}</div>
    <p class="small muted" style="margin-top:6px">${ry}년 합계 <b class="${dir(total)}">${viewSigned(total)}</b> · 이익 ${win}건 · 손실 ${lose}건${win + lose ? ` · 이익 비율 ${Math.round(win / (win + lose) * 100)}%` : ''}</p></section>`;
}

function rtFold() {
  const inner = overseasCard();
  if (!inner) return '';
  after.push(() => $('.rt-fold')?.addEventListener('toggle', e => { S.ui.retFold = e.target.open; }));
  const body = inner.replace(/^<section class="card c6 ovs-card"><div class="card-head"><h2>해외 주식<\/h2>(<span[^>]*>[^<]*<\/span>)<\/div>/, '').replace(/<\/section>\s*$/, '');
  return `<details class="card c12 rt-fold"${S.ui.retFold ? ' open' : ''}><summary><b>해외 주식</b><span class="muted small">손익 나누기 · ${today().slice(0, 4)}년 양도세 예상</span></summary><div class="ovs-card">${body}</div></details>`;
}

/* 기간 안의 종목별 손익입니다. 계좌를 합산하고 현금성 종목은 뺍니다. */
function periodMovers(cutoff) {
  const line = timeline();
  if (!line) return null;
  const key = 'mov' + S.ui.cur + cutoff;
  if (memo.has(key)) return memo.get(key);
  const conv = converter(S.ui.cur, line.fxs), bySym = new Map();
  for (const h of S.holdings) {
    if (h.style === 'cash') continue;
    const { c, p, q, div } = lotPath(h, line);
    const row = bySym.get(h.sym) || { sym: h.sym, name: h.name, pnl: new Array(line.n).fill(0), base: new Array(line.n).fill(0) };
    for (let i = 1; i < line.n; i++) {
      if (line.dates[i] <= cutoff || p[i - 1] == null || p[i] == null) continue;
      row.base[i] += q[i - 1] * p[i - 1] * conv(c, i - 1);
      row.pnl[i] += q[i - 1] * ((p[i] + div[i]) * conv(c, i) - p[i - 1] * conv(c, i - 1));
    }
    bySym.set(h.sym, row);
  }
  const out = [...bySym.values()].map(r => {
    let g = 1;
    r.pnl.forEach((v, i) => { if (r.base[i] > 0) g *= 1 + v / r.base[i]; });
    return { sym: r.sym, name: r.name, pnl: r.pnl.reduce((t, v) => t + v, 0), ret: g - 1 };
  });
  memo.set(key, out);
  return out;
}

function moversCard(compact = false) {
  const cuts = [['1일', 'day'], ...CUTS()], cut = (cuts.find(([l]) => l === S.ui.moverPeriod) || cuts[0]);
  const list = cut[1] === 'day'
    ? summary().rows.filter(r => r.h.style !== 'cash').map(r => ({ sym: r.h.sym, name: r.h.name, pnl: fromKrw(r.dayK), ret: r.dayP }))
    : periodMovers(cut[1]);
  if (!list) return '';
  const signedView = v => `${v > 0 ? '+' : v < 0 ? '-' : ''}${S.ui.cur === 'USD' ? '$' : '₩'}${nf(Math.abs(v))}`;
  const side = (title, rows, empty) => `<div><h3 class="mover-title">${title}</h3>${rows.length ? `<table><tbody>${rows.map((r, i) => `<tr><td class="mover-rank">${i + 1}</td><td class="tkr">${esc(dispName(r.sym, r.name))}${byNameSym(r.sym) ? `<span class="sub">${esc(r.sym)}</span>` : ''}</td><td class="num"><span class="${dir(r.pnl)}">${signedView(r.pnl)}</span><span class="sub ${dir(r.ret)}">${pct(r.ret)}</span></td></tr>`).join('')}</tbody></table>` : `<p class="muted small">${empty}</p>`}</div>`;
  const gainers = list.filter(r => r.pnl > 0).sort((a, b) => b.pnl - a.pnl).slice(0, 3);
  const losers = list.filter(r => r.pnl < 0).sort((a, b) => a.pnl - b.pnl).slice(0, 3);
  return `<section class="card ${compact ? 'c6' : 'c12'}"><div class="card-head"><h2>기간별 이익·손실 Top 3</h2>${seg('moverPeriod', cut[0], cuts.map(([l]) => [l, l]))}</div>
    <div class="movers${compact ? ' one' : ''}">${side('이익 Top 3', gainers, '이 기간에 이익이 난 종목이 없습니다.')}${side('손실 Top 3', losers, '이 기간에 손실이 난 종목이 없습니다.')}</div>
    <p class="muted small" style="margin-top:8px">금액 순서입니다. ${cut[1] === 'day' ? '1일은 오늘 수익과 같은 최근 거래일 등락입니다.' : '받은 배당과 환율 변동을 포함합니다.'} 현금성 종목은 제외합니다.</p></section>`;
}

function fxSplitCard() {
  const rows = summary().rows.filter(r => r.h.cur === 'USD');
  if (!rows.length) return '';
  const fx = fxNow(); let pe = 0, tot = 0;
  for (const r of rows) { tot += r.valK - r.costK; for (const l of (r.h.lots || [r.h])) pe += l.qty * (r.price - l.avg) * (+l.avgFx || fx); }
  const fe = tot - pe, w = Math.max(Math.abs(pe), Math.abs(fe), 1);
  const bar = (label, v) => `<div class="fxs-row"><span class="pl">${label}</span><span class="fxs-bar"><i class="${v >= 0 ? 'pos' : 'neg'}" style="width:${(Math.abs(v) / w * 50).toFixed(1)}%"></i></span><b class="${dir(v)}">${signedMoney(v)}</b></div>`;
  return `<section class="card c6"><div class="card-head"><h2>미국 주식 손익 나누기</h2><span class="muted small">원화 기준</span></div>
    ${bar('주가로', pe)}${bar('환율로', fe)}
    <p class="small" style="margin-top:8px">합계 <b class="${dir(tot)}">${signedMoney(tot)}</b> <span class="muted">· 매수 때 환율 ${nf(rows.reduce((t, r) => t + r.costK, 0) / Math.max(1, rows.reduce((t, r) => t + r.costU, 0)), 0)}원 → 지금 ${nf(fx, 0)}원</span></p></section>`;
}
/* 손익 나누기 + 양도세 예상을 한 칸으로 */
function overseasCard() {
  const part = h => h.replace('<section class="card c6"><div class="card-head"><h2>', '<div class="ovs-part"><div class="card-head"><h3 class="sub-h">').replace('</h2>', '</h3>').replace(/<\/section>\s*$/, '</div>');
  const p = [fxSplitCard(), cgTaxCard()].filter(Boolean).map(part);
  return p.length ? `<section class="card c6 ovs-card"><div class="card-head"><h2>해외 주식</h2><span class="muted small">일반 계좌 · 원화 기준</span></div>${p.join('')}</section>` : '';
}
function cgTaxCard() {
  const y = today().slice(0, 4), normal = id => { const a = S.accounts.find(x => x.id === id); return !a || (a.type !== 'isa' && a.type !== 'pension'); };
  const list = S.trades.filter(t => t.side === 'sell' && String(t.date).startsWith(y) && (t.cur === 'USD' && !isKr(t.sym) || isJp(t.sym)) && normal(t.accountId));
  if (!list.length && !S.holdings.some(h => (h.cur === 'USD' || isJp(h.sym)) && normal(h.accountId))) return '';
  const gainK = t => { if (isJp(t.sym)) return +t.realized || 0; const fx = +t.fx > 100 ? +t.fx : fxNow(), ap = t.applied || {}; return ap.prevAvg ? (t.qty * t.price - (+t.fee || 0)) * fx - t.qty * ap.prevAvg * (+ap.prevAvgFx || fx) : (+t.realized || 0) * fx; };
  const gain = list.filter(t => gainK(t) > 0).reduce((x, t) => x + gainK(t), 0), loss = list.filter(t => gainK(t) < 0).reduce((x, t) => x + gainK(t), 0);
  const net = gain + loss, base = Math.max(0, net - 2500000), tax = Math.round(base * 0.22);
  return `<section class="card c6"><div class="card-head"><h2>${y}년 해외주식 양도세 예상</h2><span class="badge ${tax ? 'warn' : 'good'}">${tax ? '● 낼 세금 있음' : '✓ 공제 안'}</span></div>
    <div class="cg-grid"><div><span class="muted small">이익</span><b class="up">${signedMoney(gain)}</b></div><div><span class="muted small">손실</span><b class="down">${signedMoney(loss)}</b></div><div><span class="muted small">순이익</span><b class="${dir(net)}">${signedMoney(net)}</b></div><div><span class="muted small">예상 세금</span><b>${money(tax)}</b></div></div>
    <div class="meter cg-m"><i style="width:${Math.min(100, Math.max(0, net) / 2500000 * 100).toFixed(1)}%"></i></div>
    <p class="small muted" style="margin-top:6px">${net < 2500000 ? `공제 250만까지 ${money(2500000 - Math.max(0, net))} 남음` : `공제 넘은 ${money(base)} × 22%`} · 일반 계좌 해외 주식 매도 기준, 매수·매도 때 환율로 원화 계산한 추정치입니다. 실제 신고는 증권사 자료로 하세요.</p></section>`;
}
function rolling(s, cutoff) {
  if (!s || s.d[0] > cutoff) return null;
  let g = 1;
  s.d.forEach((d, i) => { if (d > cutoff) g *= 1 + s.r[i]; });
  return g - 1;
}
const CUTS = () => {
  const t = today(), y = new Date();
  const m = new Date(y); m.setMonth(m.getMonth() - 1);
  const yr = new Date(y); yr.setFullYear(yr.getFullYear() - 1);
  return [['1주', addDays(t, -7)], ['1개월', iso(m)], ['1년', iso(yr)], ['올해', (y.getFullYear() - 1) + '-12-31']];
};

function divSchedule(h) {
  if (+h.manualDps && h.manualMonths) {
    return String(h.manualMonths).split(/[,\s]+/).map(Number).filter(m => m >= 1 && m <= 12).map(month => ({ month, dps: +h.manualDps, day: '', manual: true }));
  }
  const m = mkt(h);
  if (!m?.div?.length) return [];
  const cut = addDays(today(), -366);
  const recent = m.div.filter(([d]) => d > cut), lastYm = new Map();
  recent.forEach(([d]) => { const mo = d.slice(5, 7); if ((lastYm.get(mo) || '') < d.slice(0, 7)) lastYm.set(mo, d.slice(0, 7)); });
  const got = recent.filter(([d]) => lastYm.get(d.slice(5, 7)) === d.slice(0, 7)).map(([d, a]) => ({ month: +d.slice(5, 7), dps: a, day: d.slice(5).replace('-', '/') }));
  // 상장 1년이 안 된 종목: 지급 간격을 찾아 아직 기록이 없는 달을 최근 배당액으로 채웁니다(예상)
  const step = m.d?.length && m.d[0] > cut ? divStep(m.div, h) : 0;
  if (!step || !got.length) return got;
  const last = got.at(-1), have = new Set(got.map(e => e.month));
  for (let k = 1; k < 12 / step; k++) {
    const month = (last.month - 1 + k * step) % 12 + 1;
    if (!have.has(month)) { got.push({ month, dps: last.dps, day: '', est: true }); have.add(month); }
  }
  return got;
}
/* 배당 지급 간격(개월): 기록 사이 간격의 중앙값으로. 기록이 1번뿐이면 이름에 월배당·커버드콜이 있을 때만 매월로 봅니다. */
function divStep(div, h) {
  const days = div.map(([d]) => new Date(d + 'T12:00:00').getTime() / 864e5);
  if (days.length < 2) return /월배당|월분배|커버드콜|monthly/i.test(h.name || '') ? 1 : 0;
  const gaps = days.slice(1).map((d, i) => d - days[i]).sort((a, b) => a - b), g = gaps[gaps.length >> 1];
  return g <= 45 ? 1 : g <= 120 ? 3 : g <= 240 ? 6 : 12;
}
/* 배당 범위: 전체 · 일반(종합과세에 들어감) · 절세(ISA·연금) */
const acctKind = id => { const t = S.accounts.find(a => a.id === id)?.type; return t === 'isa' || t === 'pension' ? t : 'normal'; };
const DIV_SCOPES = ['all', 'normal', 'tax', 'isa', 'pension'];
const DIV_NAME = { all: '전체', normal: '일반 계좌', tax: '절세 계좌', isa: 'ISA', pension: '연금 계좌' };
const DIV_PART = { normal: ['일반', 'var(--div-free)'], isa: ['ISA', 'var(--div-isa)'], pension: ['연금', 'var(--div-pen)'] };
const divScopeOf = v => v === 'free' ? 'normal' : DIV_SCOPES.includes(v) ? v : 'all';   // 예전 '일반·ISA' 선택은 일반으로
const scopeParts = scope => scope === 'all' ? ['normal', 'isa', 'pension'] : scope === 'tax' ? ['isa', 'pension'] : [scope];
function scopeHas(scope, accountId) {
  if (scope === 'all') return true;
  if (scope.startsWith('acct:')) return scope.slice(5) === accountId;
  return scopeParts(scope).includes(acctKind(accountId));
}
function dividendPlan(scope = 'all') {
  const key = 'div' + S.ui.afterTax + scope;
  if (memo.has(key)) return memo.get(key);
  const fx = fxNow(), months = Array.from({ length: 12 }, (_, i) => ({ m: i + 1, items: [], krw: 0 }));
  const bySym = new Map(), avgBy = new Map(mergeLots(heldLots()).map(h => [h.sym, h.avg]));
  for (const lot of heldLots()) {
    if (!scopeHas(scope, lot.accountId)) continue;
    const sch = divSchedule(lot);
    if (!sch.length) continue;
    // 세후: 미국 배당은 어느 계좌든 15% 원천징수, 국내 배당은 일반 계좌만 15.4% (ISA·연금저축·IRP는 그대로)
    const net = !S.ui.afterTax ? 1 : lot.cur === 'USD' ? 0.85 : taxFree(lot.accountId) ? 1 : 0.846;
    let row = bySym.get(lot.sym);
    if (!row) { row = { h: lot, yearK: 0, dps: sch.reduce((t, e) => t + e.dps, 0), months: [...new Set(sch.map(e => e.month))].sort((a, b) => a - b) }; bySym.set(lot.sym, row); }
    for (const e of sch) {
      const krw = toKrw(lot.qty * e.dps * net, lot.cur, fx), m = months[e.month - 1];
      const item = m.items.find(i => i.h.sym === lot.sym && i.day === e.day);
      if (item) item.krw += krw; else m.items.push({ h: lot, krw, day: e.day });
      m.krw += krw; row.yearK += krw;
    }
  }
  const perHolding = [...bySym.values()].map(r => ({ ...r, yld: priceOf(r.h) ? r.dps / priceOf(r.h) : 0, yoc: avgBy.get(r.h.sym) ? r.dps / avgBy.get(r.h.sym) : 0 }));
  months.forEach(x => x.items.sort((a, b) => b.krw - a.krw));
  perHolding.sort((a, b) => b.yearK - a.yearK);
  const out = { months, perHolding, year: months.reduce((t, x) => t + x.krw, 0) };
  memo.set(key, out);
  return out;
}

/* 배당 탭: 실제 받은 배당(카톡 자동 반영·직접 입력)을 예상 칸에 맞춰 넣습니다.
   올해 달 칸만(앞으로 12개월 보기는 이번 달부터, 1~12월 보기는 1월부터) 바꾸고, 기록은 같은 종목(없으면 같은 계좌·비슷한 금액)의
   지급일 전 150일 안 가장 최근 배당락 칸에 붙입니다. 맞는 칸이 없으면 들어온 달에 따로 넣습니다.
   세후 보기는 같은 종목 배당세 기록(앞뒤 7일)을 빼고, 세전 보기는 세금 기록이 없으면 세율로 되돌립니다. */
// 배당 탭에서 보는 해(앞뒤로 넘김, 저장 안 함 → 앱을 열면 올해): 야후 배당 기록이 5년치라 4년 전 ~ 내년
let divYearView = 0;
// 볼 수 있는 첫해: 보유(판 종목 포함) 야후 배당 기록·배당 입금 기록 중 가장 이른 해(최대 4년 전)
const divFirstYear = () => {
  const cy = +today().slice(0, 4);
  let y = cy;
  for (const h of S.holdings) { const d = mkt(h)?.div?.[0]?.[0]; if (d) y = Math.min(y, +d.slice(0, 4)); }
  for (const l of S.cashLog) if (l.kind === 'div' && l.date) y = Math.min(y, +l.date.slice(0, 4));
  return Math.max(cy - 4, y);
};
const divYearNow = () => { const cy = +today().slice(0, 4); return Math.min(cy + 1, Math.max(divFirstYear(), divYearView || cy)); };
function divActual(scope = 'all', fromJan = S.ui.divStart === 'jan', year = divYearNow()) {
  if (year !== +today().slice(0, 4)) fromJan = true;
  const key = 'dsum' + S.ui.afterTax + scope + fromJan + year;
  if (memo.has(key)) return memo.get(key);
  const ids = [...new Set([...S.accounts.map(a => a.id), ...S.holdings.map(h => h.accountId), ...S.cash.map(c => c.accountId)])].filter(id => scopeHas(scope, id));
  const months = Array.from({ length: 12 }, (_, i) => ({ m: i + 1, items: [], krw: 0 }));
  let got = 0;
  for (const id of ids) {
    const one = divOne('acct:' + id, fromJan, year);
    got += one.got;
    one.months.forEach((m, k) => {
      for (const i of m.items) {
        const same = i.h.sym && months[k].items.find(x => x.h.sym === i.h.sym && x.day === i.day && !!x.got === !!i.got && !!x.past === !!i.past && !!x.miss === !!i.miss && !!x.pend === !!i.pend);
        if (!same) { months[k].items.push({ ...i, ...(i.recs ? { recs: [...i.recs] } : {}) }); continue; }
        same.krw += i.krw;
        if (i.recs) { (same.recs ||= []).push(...i.recs); if (i.paidD > same.paidD) { same.paidD = i.paidD; same.paid = i.paid; } }
      }
      months[k].krw += m.krw;
    });
  }
  months.forEach(m => m.items.sort((a, b) => b.krw - a.krw));
  const out = { months, got };
  memo.set(key, out);
  return out;
}
// 배당 기록이 속한 계좌: 입금 계좌에 그 종목이 없고 다른 한 계좌에만 있으면 그 계좌 배당으로 봄(두 번 세지 않게)
function divAcct(l, c) {
  if (!l.sym) return c.accountId;
  const own = [...new Set(S.holdings.filter(h => h.sym === l.sym).map(h => h.accountId))];
  return own.includes(c.accountId) || own.length !== 1 ? c.accountId : own[0];
}
// 배당 기록이 들어갈 해: 지급일 전 150일 안 가장 최근 배당락일의 해(12월 배당락 → 1월 입금이면 지난해). 맞는 배당락이 없으면 입금한 해
function divExYear(l, c) {
  const acc = divAcct(l, c), lo = addDays(l.date, -150);
  let ex = '';
  if (l.sym) for (const h of S.holdings) {
    if (h.sym !== l.sym || h.accountId !== acc || (+h.manualDps && h.manualMonths)) continue;
    for (const [d] of mkt(h)?.div || []) if (d <= l.date && d >= lo && d > ex && qtyAt(h, addDays(d, -1))) ex = d;
  }
  return +(ex || l.date).slice(0, 4);
}
function divOne(scope, fromJan, year) {
  const cy = +today().slice(0, 4);
  if (year !== cy) fromJan = true;
  const key = 'dact' + S.ui.afterTax + scope + fromJan + year;
  if (memo.has(key)) return memo.get(key);
  const fx = fxNow(), y = year, now = new Date().getMonth();
  // 내년은 지금 보유 기준 예상 그대로, 지난해는 빈 달력에서 기록·야후로만 채움
  if (year > cy) { const out = { months: dividendPlan(scope).months, got: 0 }; memo.set(key, out); return out; }
  const months = year < cy ? Array.from({ length: 12 }, (_, i) => ({ m: i + 1, items: [], krw: 0 })) : dividendPlan(scope).months.map(m => ({ ...m, items: m.items.map(i => ({ ...i })) }));
  const occ = (mm, it) => `${y}-${String(mm).padStart(2, '0')}-${it.day ? it.day.slice(3) : '15'}`;
  const cashOf = l => S.cash.find(c => c.id === l.cashId);
  const inScope = c => scopeHas(scope, c.accountId);
  // 올해 이미 지난 배당락은 야후 실제 배당 기록 × 그날 보유 수량(지금은 판 종목 포함)으로 채움 → 예상 아님
  const td = today(), covered = new Set();
  for (const h of S.holdings) {
    const mk = mkt(h);
    if (!h.sym || !inScope(h) || !mk?.div?.length || (+h.manualDps && h.manualMonths)) continue;
    covered.add(h.sym);
    const net = !S.ui.afterTax ? 1 : h.cur === 'USD' ? 0.85 : taxFree(h.accountId) ? 1 : 0.846;
    for (const [d, a] of mk.div) {
      if (!d.startsWith(y + '-') || d > td) continue;
      const q = qtyAt(h, addDays(d, -1));
      if (!q) continue;
      const list = months[+d.slice(5, 7) - 1].items, day = d.slice(5).replace('-', '/'), krw = toKrw(q * a * net, h.cur, fx);
      const same = list.find(i => i.past && i.h.sym === h.sym && i.day === day);
      if (same) same.krw += krw; else list.push({ h, krw, day, past: true });
    }
  }
  months.forEach(m => { m.items = m.items.filter(i => i.past || !covered.has(i.h.sym) || occ(m.m, i) > td); });
  // 카톡 자동 반영을 쓰기 시작한 날(카톡에서 온 첫 기록) 이후 배당락인데, 지급될 때(미국 30일·국내 45일)가 지나도 입금 기록이 없으면 '미확인'
  const track = [...S.trades, ...S.cashLog].filter(x => x.ord && x.date).reduce((a, x) => !a || x.date < a ? x.date : a, '');
  const taxUsed = new Set();
  let got = 0;
  const recs = S.cashLog.filter(l => l.kind === 'div' && [y, y + 1].includes(+String(l.date).slice(0, 4)) && l.date <= today()).sort((a, b) => a.date.localeCompare(b.date));
  for (const l of recs) {
    const c = cashOf(l);
    if (!c || !scopeHas(scope, divAcct(l, c)) || divExYear(l, c) !== y) continue;
    const v = toKrw(+l.delta, c.cur, fx);
    const tax = S.cashLog.find(t => t.kind === 'tax' && !taxUsed.has(t) && (!t.sym || !l.sym || t.sym === l.sym) && cashOf(t)?.accountId === c.accountId && Math.abs(Date.parse(t.date) - Date.parse(l.date)) <= 7 * 864e5);
    if (tax) taxUsed.add(tax);
    const taxK = tax ? toKrw(-+tax.delta, cashOf(tax).cur, fx) : 0;
    const rate = c.cur === 'USD' ? 0.85 : taxFree(c.accountId) ? 1 : 0.846;
    const amt = S.ui.afterTax ? v - taxK : tax ? v : v / rate;
    got += amt;
    // 맞는 예상 칸 찾기
    const lo = addDays(l.date, -150);
    // 종목마다 지급일에서 가장 가까운 지난 배당락 칸 하나 → 종목을 모르면 그중 금액이 가장 비슷한 종목(같은 계좌·같은 통화, 차이 50% 안)
    const near = new Map();
    months.forEach(m => {
      for (const it of m.items) {
        const d = occ(m.m, it);
        if (d > l.date || d < lo) continue;
        if (l.sym ? it.h.sym !== l.sym : !S.holdings.some(h => h.sym === it.h.sym && h.accountId === c.accountId && h.cur === c.cur)) continue;
        if (!near.has(it.h.sym) || d > near.get(it.h.sym).d) near.set(it.h.sym, { it, d });
      }
    });
    let best = null;
    for (const { it } of near.values()) {
      const gap = Math.abs((it.est ?? it.krw) - amt) / Math.max(amt, 1);
      if ((l.sym || gap < 0.5) && (!best || gap < best.gap)) best = { it, gap };
    }
    if (best) {
      const it = best.it;
      if (!it.got) { it.est = it.krw; it.krw = 0; it.got = true; }
      it.krw += amt; it.paid = md2(l.date); it.paidD = l.date; (it.recs ||= []).push(l.id);
    } else {
      const mm = +l.date.slice(5, 7);
      const h = heldLots().find(x => x.sym === l.sym) || { sym: l.sym || '', name: l.sym ? symName(l.sym) : '배당' };
      months[mm - 1].items.push({ h, krw: amt, day: '', got: true, paid: md2(l.date), paidD: l.date, recs: [l.id], acct: c.accountId, cur: c.cur });
    }
  }
  // 짝짓기는 보기와 상관없이 올해 달력으로 하고, 앞으로 12개월 보기에서 이번 달보다 앞 달(내년)은 예상 그대로
  const plain = dividendPlan(scope).months;
  months.forEach((m, k) => {
    if (!fromJan && k < now) { months[k] = plain[k]; return; }   // (올해만 해당)
    // 배당락 지난 것 중 입금 기록 없는 것: 지급될 때 전이면 '지급 예정', 지났으면 카톡 쓴 뒤는 '미확인'·그 전은 '기록 없음'
    for (const i of m.items) if (i.past && !i.got) { const d = occ(m.m, i), due = addDays(d, i.h.cur === 'USD' ? 30 : isJp(i.h.sym) ? 60 : 45) < td; i.pend = !due; i.miss = due && !!track && d >= track; }
    m.krw = m.items.reduce((t, i) => t + i.krw, 0); m.items.sort((a, b) => b.krw - a.krw);
  });
  const out = { months, got };
  memo.set(key, out);
  return out;
}
/* 금융소득 종합과세 가늠(일반 계좌만, 세전, 그 해 1~12월): 배당(받은 해 기준) + 현금 이자.
   배당 탭은 배당락일이 있는 해에 넣으므로 지난해 칸까지 보고, 받은 날(아직이면 배당락일 + 어림 날수)이 그 해인 것만 더합니다.
   ISA·연금은 들어가지 않습니다. 이자는 입금 기록이 있으면 그 금액, 없으면 지금 잔액 × 계좌 이자율로 어림합니다. */
const FIN_LIMIT = 20000000;
function finIncome(year = divYearNow()) {
  const key = 'fin' + year;
  if (memo.has(key)) return memo.get(key);
  const keep = S.ui.afterTax;
  const td = today(), cy = +td.slice(0, 4);
  let acts;
  S.ui.afterTax = false;
  try { acts = [year - 1, year].map(y => [y, divActual('normal', true, y)]); } finally { S.ui.afterTax = keep; }
  let divGot = 0, divEst = 0;
  for (const [y, act] of acts) for (const m of act.months) for (const i of m.items) {
    let part = 0;
    if (i.recs) {   // 받은 것: 기록 날짜의 해(나눠 들어왔으면 금액 비율대로)
      const rs = S.cashLog.filter(l => i.recs.includes(l.id)), all = rs.reduce((t, l) => t + +l.delta, 0);
      part = all ? rs.filter(l => String(l.date).startsWith(year + '-')).reduce((t, l) => t + +l.delta, 0) / all : 0;
    } else {
      const ex = `${y}-${String(m.m).padStart(2, '0')}-${i.day ? i.day.slice(3) : '15'}`;
      let pay = addDays(ex, isJp(i.h.sym) ? 45 : 10);
      if (i.pend && pay < td) pay = td;   // 아직 안 들어왔으니 빨라야 오늘
      part = +pay.slice(0, 4) === year ? 1 : 0;
    }
    if (i.got || (i.past && !i.pend)) divGot += i.krw * part; else divEst += i.krw * part;
  }
  const left = year > cy ? 365 : year < cy ? 0 : Math.max(0, (Date.parse(`${year}-12-31`) - Date.parse(td)) / 864e5);
  let intGot = 0, intEst = 0;
  for (const c of S.cash) {
    if (acctKind(c.accountId) !== 'normal') continue;
    const recs = S.cashLog.filter(l => l.kind === 'int' && l.cashId === c.id && String(l.date).startsWith(year + '-') && l.date <= td);
    intGot += recs.reduce((t, l) => t + toKrw(+l.delta, c.cur) / 0.846, 0);
    const rate = cashRate(S.accounts.find(a => a.id === c.accountId), c.cur);
    if (rate && +c.amount > 0 && year >= cy) intEst += toKrw(+c.amount, c.cur) * rate / 100 * (recs.length ? left : 365) / 365;
  }
  const out = { year, div: divGot + divEst, int: intGot + intEst, got: divGot + intGot, est: divEst + intEst };
  out.total = out.div + out.int;
  memo.set(key, out);
  return out;
}
// 달 칸·달 팝업의 계좌 구분 줄: 배당이 있는 구분만, 하나뿐이면 보이지 않음(전체에서는 어느 쪽인지 알 수 있게 하나라도 보임)
function divSplit(parts, val) {
  const on = parts.length > 1 ? parts.filter(k => val(k) > 0) : [];
  return on.length ? `<div class="msplit">${on.map(k => `<span><i style="background:${DIV_PART[k][1]}"></i>${DIV_PART[k][0]} ${money(val(k))}</span>`).join('')}</div>` : '';
}
function finCard(scope, yr) {
  if (scope === 'isa' || scope === 'pension' || scope === 'tax') {
    const what = { isa: 'ISA는 해지·만기 때 한꺼번에 정산합니다(비과세 한도를 넘은 이익만 9.9%).', pension: '연금은 찾을 때 연금소득세로 냅니다.', tax: 'ISA는 해지·만기 때, 연금은 찾을 때 따로 세금을 냅니다.' }[scope];
    return `<section class="card fin-card"><p class="fin-free"><b class="good-t">✓ 종합과세에 들어가지 않는 배당</b><span class="muted small">${what}</span></p></section>`;
  }
  const f = finIncome(yr), p = f.total / FIN_LIMIT, over = f.total > FIN_LIMIT, cls = over ? 'bad' : p >= 0.8 ? 'warn' : 'good', cy = +today().slice(0, 4);
  const w = v => (Math.min(1, v / Math.max(FIN_LIMIT, f.total)) * 100).toFixed(1);
  return `<section class="card fin-card"><div class="card-head"><h2>종합과세 기준 <span class="muted small"><span class="kl">일반 계좌 · </span>${yr}년 · 세전</span></h2><span class="badge ${cls}">${over ? '▲ 넘음' : p >= 0.8 ? '● 가까움' : '✓ 여유'}</span></div>
    <div class="fin-top"><b class="num">${money(f.total)}</b><span class="muted">/ ${S.ui.cur === 'USD' ? money(FIN_LIMIT) : '2,000만'}</span><span class="fin-left ${cls}-t">${over ? `${money(f.total - FIN_LIMIT)} 넘음` : `${money(FIN_LIMIT - f.total)} 남음`}</span></div>
    <div class="fin-bar" role="img" aria-label="2,000만 원의 ${share(p, 0)}"><i class="${cls}" style="width:${w(f.got)}%"></i><i class="est ${cls}" style="width:${w(f.est)}%"></i></div>
    <div class="msplit"><span>${yr < cy ? '받음' : '지금까지'} <b>${money(f.got)}</b></span>${yr < cy ? '' : `<span>앞으로 예상 <b>${money(f.est)}</b></span>`}<span>배당 <b>${money(f.div)}</b></span><span>이자 <b>${money(f.int)}</b></span></div></section>`;
}
// 그날 끝 보유 수량(거래 기록으로 되돌려 계산, lotPath와 같은 방식)
const qtyAt = (h, d) => h.since && d < h.since ? 0 : Math.max(0, S.trades.filter(t => t.applied?.holdingId === h.id).reduce((x, t) => t.date > d ? x - t.applied.qtyDelta : x, +h.qty || 0));
const md2 = d => `${+d.slice(5, 7)}/${+d.slice(8, 10)}`;

/* ---------- 시장 점수 (MDD 대시보드와 같은 기준) ---------- */
const MDD_LIVE = 'https://mdd-live.worship3r.workers.dev';
const scoreIdx = r => r >= 100 ? 3 : r >= 90 ? 2 : r >= 80 ? 1 : 0;
const scoreVix = v => v >= 40 ? 3 : v >= 30 ? 2 : v >= 25 ? 1 : 0;
/* MDD 대시보드와 같이 공탐지수는 반올림한 정수로 점수를 매깁니다 (25.4 → 25 → 1점). */
const scoreFg = x => { const v = Math.round(x); return v <= 8 ? 3 : v <= 15 ? 2 : v <= 25 ? 1 : 0; };
const SCORE_LEVELS = [[8, 'full', 'lv3', '풀매수'], [6, 'buy', 'lv2', '본격 분할매수'], [4, 'scout', 'lv1', '정찰 진입'], [3, 'wait', 'lvw', '매수 대기'], [0, 'calm', 'lv0', '관망']];
const scoreBar = n => `<span class="sc-bar" aria-hidden="true">${Array.from({ length: 12 }, (_, i) => `<i${i < n ? ' class="on"' : ''}></i>`).join('')}</span>`;
const CASH_PLAN = { calm: 50, wait: 45, scout: 40, buy: 35, full: 30 };
let mkLive = null, mkLiveAt = 0;
/* 최근 10년 안에서 현재 낙폭보다 얕거나 같았던 날의 비율(%) */
function recoveryRate(series, live) {
  if (!series?.d?.length) return null;
  const d = [...series.d], c = [...series.c];
  if (live?.p > 0 && live.d) { if (live.d > d.at(-1)) { d.push(live.d); c.push(live.p); } else if (live.d === d.at(-1)) c[c.length - 1] = live.p; }
  const from = addDays(d.at(-1), -3652), dd = [];
  let peak = -Infinity;
  for (let i = 0; i < d.length; i++) {
    if (d[i] < from) continue;
    if (c[i] >= peak) peak = c[i];
    dd.push(c[i] / peak - 1);
  }
  const cur = dd.at(-1), lim = cur - 1e-12;
  return { dd: cur * 100, rate: dd.filter(v => v >= lim).length / dd.length * 100 };
}
function marketScore() {
  const mk = M?.mk;
  if (!mk) return null;
  const q = mkLive?.q || {};
  const sp = recoveryRate(mk.sp, q['^GSPC']), nq = recoveryRate(mk.nq, q['^NDX']);
  const vix = q['^VIX']?.p ?? mk.vix, fg = mkLive?.fg?.v ?? mk.fg;
  if (!sp || !nq || vix == null || fg == null) return null;
  const parts = { sp: scoreIdx(sp.rate), nq: scoreIdx(nq.rate), vix: scoreVix(vix), fg: scoreFg(fg) };
  const total = parts.sp + parts.nq + parts.vix + parts.fg;
  const [, key, icon, label] = SCORE_LEVELS.find(l => total >= l[0]);
  return { total, key, icon, label, parts, sp, nq, vix, fg, live: !!mkLive };
}
/* 현금 목표: 시장 점수 연동이 켜져 있으면 점수 구간별 목표, 아니면 설정한 목표 */
function cashGoalNow() {
  const plan = { ...CASH_PLAN, ...(S.cashPlan || {}) };
  const ms = S.cashAuto === false ? null : marketScore();
  return { goal: ms ? +plan[ms.key] : S.cashGoal, ms, plan };
}
/* 목표는 주식·현금 두 개입니다. 예전 성장·배당 목표는 합쳐서 주식으로 봅니다. 시장 점수 연동이 켜져 있으면 현금은 점수 구간 목표입니다. */
const baseTargets = () => { const t = S.targets || {}, cash = +t.cash || 0; return { stock: t.stock != null ? +t.stock : 100 - cash, cash }; };
function effectiveTargets() {
  const t = baseTargets(), { goal, ms } = cashGoalNow();
  return ms ? { stock: 100 - goal, cash: goal } : t;
}
async function refreshMarketScore() {
  if (!M?.mk || S.cashAuto === false || Date.now() - mkLiveAt < 5 * 60000) return;
  mkLiveAt = Date.now();
  const c = new AbortController(), t = setTimeout(() => c.abort(), 10000);
  try {
    const r = await fetch(MDD_LIVE + '/live?s=%5EGSPC,%5ENDX,%5EVIX&fg=1', { signal: c.signal, cache: 'no-store' });
    if (r.ok) { mkLive = await r.json(); memo.clear(); renderSafe(); }
  } catch { /* 실시간 서버가 막혀 있으면 하루 두 번 수집한 값을 씁니다 */ } finally { clearTimeout(t); }
}

function cashStatus(ratio, goal = S.cashGoal) {
  if (ratio * 100 < S.cashMin) return ['bad', '▲ 최소선 미달'];
  if (ratio * 100 < goal) return ['warn', '● 목표 미달'];
  return ['good', '✓ 목표 충족'];
}

/* ---------- 차트 ---------- */
function tipper(host) {
  const tip = document.createElement('div'); tip.className = 'tip'; host.appendChild(tip);
  return {
    show(html, x, y) {
      tip.innerHTML = html; tip.style.opacity = 1;
      const w = tip.offsetWidth, W = host.clientWidth;
      tip.style.left = Math.max(0, Math.min(W - w, x - w / 2)) + 'px';
      tip.style.top = Math.max(0, y - tip.offsetHeight - 10) + 'px';
    },
    hide() { tip.style.opacity = 0; },
  };
}
function niceTicks(lo, hi, count = 4) {
  if (lo === hi) { hi = lo + (Math.abs(lo) || 1); }
  const raw = (hi - lo) / count, mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map(x => x * mag).find(x => x >= raw);
  const a = Math.floor(lo / step) * step, out = [];
  for (let v = a; v < hi + step * .999; v += step) out.push(+v.toFixed(10));
  return out;
}
/* 폴드8 닫힘처럼 높이가 낮은 화면에서는 차트를 줄여 한 화면에 더 보이게 합니다. */
const chartHeight = h => innerWidth <= 520 && innerHeight < 800 ? Math.min(h, 170) : h;
function lineChart(host, { dates, values, fmtY, fmtTip, height = 230 }) {
  if (!host) return;
  host.innerHTML = '';
  if (dates.length < 2) { host.innerHTML = '<p class="muted small">표시할 기간이 부족합니다.</p>'; return; }
  const W = host.clientWidth, H = chartHeight(height), m = { l: 54, r: 10, t: 10, b: 24 };
  const ticks = niceTicks(Math.min(...values), Math.max(...values));
  const y0 = ticks[0], y1 = ticks.at(-1);
  const X = i => m.l + i / (dates.length - 1) * (W - m.l - m.r);
  const Y = v => H - m.b - (v - y0) / (y1 - y0 || 1) * (H - m.t - m.b);
  const path = values.map((v, i) => (i ? 'L' : 'M') + X(i).toFixed(1) + ' ' + Y(v).toFixed(1)).join('');
  const xCount = W < 480 ? 3 : 6;
  const xIdx = Array.from({ length: xCount }, (_, i) => Math.round(i * (dates.length - 1) / (xCount - 1)));
  const longSpan = dates.at(-1).slice(0, 4) !== dates[0].slice(0, 4);
  const xLabel = d => longSpan ? d.slice(2, 7).replace('-', '.') : d.slice(5).replace('-', '/');
  host.insertAdjacentHTML('beforeend', `<svg height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="자산 추이 차트">
    ${ticks.map(t => `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="var(--grid)"/><text x="${m.l - 7}" y="${Y(t) + 4}" text-anchor="end">${esc(fmtY(t))}</text>`).join('')}
    ${xIdx.map((i, n) => `<text x="${X(i)}" y="${H - 6}" text-anchor="${n === 0 ? 'start' : n === xCount - 1 ? 'end' : 'middle'}">${esc(xLabel(dates[i]))}</text>`).join('')}
    <path d="${path}" fill="none" stroke="var(--p-line)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>
    <line class="cross" y1="${m.t}" y2="${H - m.b}" stroke="var(--axis)" visibility="hidden"/>
    <circle class="dot" r="4.5" fill="var(--p-line)" stroke="var(--card)" stroke-width="2" visibility="hidden"/>
  </svg>`);
  const tip = tipper(host), svg = $('svg', host), cross = $('.cross', host), dot = $('.dot', host);
  const hide = () => { tip.hide(); cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); };
  svg.addEventListener('pointermove', e => {
    const b = svg.getBoundingClientRect(), f = Math.max(0, Math.min(1, (e.clientX - b.left - m.l) / (W - m.l - m.r)));
    const i = Math.round(f * (dates.length - 1)), x = X(i), y = Y(values[i]);
    cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.setAttribute('visibility', 'visible');
    dot.setAttribute('cx', x); dot.setAttribute('cy', y); dot.setAttribute('visibility', 'visible');
    tip.show(`${esc(dates[i])}<br><b>${esc(fmtTip(values[i]))}</b>`, x, y);
  });
  svg.addEventListener('pointerleave', hide);
}
/* 같은 금액 축 하나에 여러 선과 면을 그립니다. 값 표시는 겹치지 않는 것만 남깁니다. */
function comboChart(host, { labels, titles, series: list, fmtY, fmtTip, height = 240, dots = false, xTicks = null }) {
  if (!host) return;
  host.innerHTML = '';
  const all = list.flatMap(s => s.values).filter(v => v != null);
  if (!all.length) { host.innerHTML = '<p class="muted small">이 기간의 데이터가 없습니다.</p>'; return; }
  const W = host.clientWidth, H = chartHeight(height), m = { l: 54, r: 14, t: 18, b: 24 };
  const ticks = niceTicks(Math.min(0, ...all), Math.max(0, ...all));
  const y0 = ticks[0], y1 = ticks.at(-1), n = labels.length;
  const X = i => n < 2 ? (m.l + W - m.r) / 2 : m.l + i / (n - 1) * (W - m.l - m.r);
  const Y = v => H - m.b - (v - y0) / (y1 - y0 || 1) * (H - m.t - m.b);
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor((W - m.l) / 34))));
  // 정해 준 눈금(xTicks)도 화면이 좁으면 46px 안쪽으로 붙는 건 뺌(마지막 날짜는 남김)
  if (xTicks) { const gap = 46, k = []; for (const i of xTicks) { if (k.length && X(i) - X(k.at(-1)) < gap) { if (i === n - 1) k[k.length - 1] = i; continue; } k.push(i); } xTicks = k; }
  const marks = list.map(s => {
    const pts = s.values.map((v, i) => v == null ? null : [X(i), Y(v)]).filter(Boolean);
    if (!pts.length) return '';
    const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join('');
    const area = s.area ? `<path d="${line}L${pts.at(-1)[0].toFixed(1)} ${Y(0)}L${pts[0][0].toFixed(1)} ${Y(0)}Z" fill="${s.color}" fill-opacity=".28"/>` : '';
    const circles = dots ? pts.map(p => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="4" fill="${s.line || s.color}" stroke="var(--card)" stroke-width="2"/>`).join('') : '';
    return `${area}<path d="${line}" fill="none" stroke="${s.line || s.color}" stroke-width="${s.width || 2}"${s.dash ? ' stroke-dasharray="6 5"' : ''} stroke-linejoin="round" stroke-linecap="round"/>${circles}`;
  }).join('');
  const placed = [];
  const valueLabels = [...list].reverse().flatMap(s => {
    const idx = s.values.map((v, i) => v == null ? -1 : i).filter(i => i >= 0);
    if (!idx.length) return [];
    const hi = idx.reduce((a, b) => s.values[b] > s.values[a] ? b : a), lo = idx.reduce((a, b) => s.values[b] < s.values[a] ? b : a), last = idx.at(-1);
    const wanted = s.label === 'all' ? (W < 480 ? [...new Set([hi, lo, last])] : idx) : s.label === 'ends' ? [...new Set([hi, lo, last])] : [last];
    return wanted.flatMap(i => {
      const x = X(i), up = s.values[i] >= 0, y = Y(s.values[i]) + (up ? -8 : 15);
      const text = (s.fmt || shortView)(s.values[i]), width = text.length * 7 + 8;
      if (y < 11 || y > H - m.b + 2 || placed.some(p => Math.abs(p.x - x) < (p.w + width) / 2 && Math.abs(p.y - y) < 13)) return [];
      placed.push({ x, y, w: width });
      const anchor = x > W - m.r - 24 ? 'end' : x < m.l + 24 ? 'start' : 'middle';
      return [`<text class="val" x="${x.toFixed(1)}" y="${y.toFixed(1)}" text-anchor="${anchor}">${esc(text)}</text>`];
    });
  }).join('');
  host.insertAdjacentHTML('beforeend', `<svg height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(list.map(s => s.name).join(', '))} 차트">
    ${ticks.map(t => `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="${t === 0 ? 'var(--axis)' : 'var(--grid)'}"/><text x="${m.l - 7}" y="${Y(t) + 4}" text-anchor="end">${esc(fmtY(t))}</text>`).join('')}
    ${labels.map((l, i) => (xTicks ? xTicks.includes(i) : i % every === (n - 1) % every) ? `<text x="${X(i)}" y="${H - 6}" text-anchor="middle">${esc(l)}</text>` : '').join('')}
    ${marks}${valueLabels}
    <line class="cross" y1="${m.t}" y2="${H - m.b}" stroke="var(--axis)" visibility="hidden"/>
  </svg>`);
  const tip = tipper(host), svg = $('svg', host), cross = $('.cross', host);
  const hide = () => { tip.hide(); cross.setAttribute('visibility', 'hidden'); };
  svg.addEventListener('pointermove', e => {
    const b = svg.getBoundingClientRect(), f = Math.max(0, Math.min(1, (e.clientX - b.left - m.l) / (b.width - m.l - m.r)));
    let i = Math.round(f * (n - 1));
    if (list.every(s => s.values[i] == null)) i = list[0].values.map((v, k) => v == null ? -1 : k).filter(k => k >= 0).at(-1);
    cross.setAttribute('x1', X(i)); cross.setAttribute('x2', X(i)); cross.setAttribute('visibility', 'visible');
    const rows = list.map(s => s.values[i] == null ? '' : `<br>${esc(s.name)} <b>${esc(fmtTip(s.values[i]))}</b>`).join('');
    tip.show(`${esc(titles[i])}${rows}`, X(i), Math.max(70, Y(Math.max(...list.map(s => s.values[i] ?? -Infinity)))));
  });
  svg.addEventListener('pointerleave', hide);
}

/* 같은 달의 여러 값을 쌓아 그립니다. 조각 사이는 2px 띄웁니다. */
function stackedBars(host, { labels, series: list, fmtY, fmtTip, height = 200 }) {
  if (!host) return;
  host.innerHTML = '';
  const totals = labels.map((_, i) => list.reduce((t, x) => t + (x.values[i] || 0), 0));
  if (!totals.some(v => v > 0)) { host.innerHTML = '<p class="muted small">배당 예정이 없습니다.</p>'; return; }
  const W = host.clientWidth, H = chartHeight(height), m = { l: 50, r: 6, t: 10, b: 24 };
  const ticks = niceTicks(0, Math.max(...totals)), y1 = ticks.at(-1);
  const Y = v => H - m.b - v / (y1 || 1) * (H - m.t - m.b);
  const slot = (W - m.l - m.r) / labels.length, bw = Math.max(8, Math.min(30, slot - 6));
  const bars = labels.map((_, i) => {
    const x = m.l + i * slot + (slot - bw) / 2, parts = list.map(x => x.values[i] || 0);
    const last = parts.map((v, k) => v > 0 ? k : -1).filter(k => k >= 0).at(-1);
    let acc = 0;
    return parts.map((v, k) => {
      if (v <= 0) return '';
      const top = Y(acc + v), bottom = Y(acc) - (acc > 0 ? 2 : 0), h = Math.max(1, bottom - top);
      acc += v;
      if (k !== last) return `<rect x="${x}" y="${top}" width="${bw}" height="${h}" fill="${list[k].color}"/>`;
      const r = Math.min(4, bw / 2, h);
      return `<path d="M${x} ${top + h}V${top + r}Q${x} ${top} ${x + r} ${top}H${x + bw - r}Q${x + bw} ${top} ${x + bw} ${top + r}V${top + h}Z" fill="${list[k].color}"/>`;
    }).join('') + `<rect class="hit" data-i="${i}" x="${m.l + i * slot}" y="${m.t}" width="${slot}" height="${H - m.t - m.b}" fill="transparent"/>`;
  }).join('');
  const every = Math.max(1, Math.ceil(labels.length / Math.floor((W - m.l) / 40)));
  host.insertAdjacentHTML('beforeend', `<svg height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(list.map(x => x.name).join(', '))} 누적 막대 차트">
    ${ticks.map(t => `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(t)}" y2="${Y(t)}" stroke="${t === 0 ? 'var(--axis)' : 'var(--grid)'}"/><text x="${m.l - 7}" y="${Y(t) + 4}" text-anchor="end">${esc(fmtY(t))}</text>`).join('')}
    ${bars}
    ${labels.map((l, i) => i % every === 0 ? `<text x="${m.l + i * slot + slot / 2}" y="${H - 6}" text-anchor="middle">${esc(l)}</text>` : '').join('')}
  </svg>`);
  const tip = tipper(host), svg = $('svg', host);
  svg.addEventListener('pointermove', e => {
    if (!e.target.classList.contains('hit')) return tip.hide();
    const i = +e.target.dataset.i;
    tip.show(`${esc(labels[i])} · 합계 <b>${esc(fmtTip(totals[i]))}</b>${list.map(x => `<br>${esc(x.name)} ${esc(fmtTip(x.values[i] || 0))}`).join('')}`, m.l + i * slot + slot / 2, Y(totals[i]));
  });
  svg.addEventListener('pointerleave', () => tip.hide());
}

/* ---------- 화면 ---------- */
const seg = (act, cur, opts) => `<div class="seg">${opts.map(([v, l]) => `<button data-act="${act}" data-v="${v}" class="${String(cur) === String(v) ? 'on' : ''}">${l}</button>`).join('')}</div>`;
const legend = rows => `<div class="legend">${rows.map(([color, name, p, val]) => `<div><i class="sw" style="background:${color}"></i><span class="n">${esc(name)}</span><span class="p num">${esc(p)}</span><span class="num">${esc(val)}</span></div>`).join('')}</div>`;
const stack = rows => `<div class="stack">${rows.filter(r => r[1] > 0).map(([color, v]) => `<i style="background:${color};flex:${v} 0 0"></i>`).join('')}</div>`;

const TABS = [['home', '한눈에', '홈'], ['assets', '종목·현금', '자산'], ['returns', '수익률', '수익'], ['divs', '배당', '배당'], ['rebal', '리밸런싱', '조정'], ['log', '일지', '일지'], ['set', '설정', '설정']];

const viewMoney = v => (S.ui.cur === 'USD' ? '$' : '₩') + nf(v);
const viewSigned = v => `${v > 0 ? '+' : v < 0 ? '-' : ''}${S.ui.cur === 'USD' ? '$' : '₩'}${nf(Math.abs(v))}`;
const lineKey = (color, name, area) => `<span class="key"><i class="${area ? 'area' : ''}" style="background:${color}"></i>${name}</span>`;

/* 한눈에 탭과 수익률 탭이 함께 쓰는 월별 손익·자산 구성입니다. */
function yearMonthly(s, yr) {
  const monthly = Array.from({ length: 12 }, (_, i) => {
    const key = `${yr}-${String(i + 1).padStart(2, '0')}`;
    let sum = 0, found = false;
    s.d.forEach((d, j) => { if (d.startsWith(key)) { sum += s.pl[j]; found = true; } });
    return found ? sum : null;
  });
  let total = 0;
  const cumulative = monthly.map(v => v == null ? null : (total += v));
  return { monthly, cumulative, total };
}
function drawMonthly(host, yr, { monthly, cumulative }, height) {
  comboChart(host, {
    labels: monthly.map((_, i) => `${i + 1}월`), titles: monthly.map((_, i) => `${yr}년 ${i + 1}월`), fmtY: shortView, fmtTip: viewSigned, height, dots: true,
    series: [
      { name: '누적 손익', color: 'var(--cash)', line: 'var(--rt-me)', area: true, values: cumulative, label: 'all' },
      { name: '월 손익', color: 'var(--growth)', values: monthly, label: 'ends' },
    ],
  });
}
const monthlyBody = (id, total) => `<div id="${id}" class="chart"></div>
  <div class="keys">${lineKey('var(--growth)', '월 손익')}${lineKey('var(--cash)', '누적 손익', true)}</div>
  <p class="small muted" style="margin-top:6px">이 해 합계 <b class="${dir(total)}">${viewSigned(total)}</b></p>`;

const pages = {
  home() {
    const s = summary();
    if (!s.total) return emptyHome();
    const ratio = s.total ? s.cash / s.total : 0;
    const { goal, ms, plan: cashPlan } = cashGoalNow();
    let [cls, label] = cashStatus(ratio, goal);
    if (ms && goal < cashPlan.calm && ratio * 100 > goal + 5) [cls, label] = ['warn', '● 현금 투입 구간'];
    const toGoal = goal / 100 * s.total - s.cash;
    const toMin = s.cash - S.cashMin / 100 * s.total;
    const eq = s.stock || 1, gr = s.growth / eq;
    const verdict = !s.stock ? '주식 없음' : gr >= .7 ? '자본 차익 중심' : gr <= .3 ? '현금 흐름 중심' : '균형형';
    const se = series(S.ui.cur, 'all');
    const plan = dividendPlan('all'), taxY = dividendPlan('tax').year, nowM = new Date().getMonth();
    const hds = { free: 'normal', normal: 'normal', tax: 'tax', pension: 'tax' }[S.ui.homeDivScope] || 'all', hplan = hds === 'all' ? plan : dividendPlan(hds);
    const next = [...Array(12)].map((_, i) => hplan.months[(nowM + i) % 12]).filter(m => m.krw > 0).slice(0, 6);
    const homeYear = se?.d.at(-1).slice(0, 4), homeMonths = se ? yearMonthly(se, homeYear) : null;
    if (se) after.push(() => { const host = $('#homeMonthly'); drawMonthly(host, homeYear, homeMonths, innerWidth >= 700 && host ? Math.max(220, host.clientHeight) : 220); });
    const base = s.total - s.dayK, todayPct = base > 0 ? s.dayK / base : 0;
    return `<div class="grid">
      <section class="card c12">
        <div class="hero-top">
          <div><div class="muted small">총자산</div><div class="hero-val">${money(s.total)}</div><div class="muted small">${S.ui.cur === 'KRW' ? '≈ $' + nf(s.total / fxNow()) : '≈ ₩' + nf(s.total)}</div></div>
          <div class="today"><div class="muted small">오늘 수익</div><div class="today-val ${dir(s.dayK)}">${signedMoney(s.dayK)}</div><div class="small ${dir(s.dayK)}">${pct(todayPct)}</div></div>
        </div>
        <div class="chips hero-chips${S.ui.heroMore ? ' open' : ''}">
          <button type="button" class="chip chip-btn" data-act="plPop" data-v="pnl"><span class="k">평가손익 <i class="go">›</i></span><b class="${dir(s.pnlK)}">${signedMoney(s.pnlK)}${s.costK ? ` <small>${pct(s.pnlK / s.costK, 1)}</small>` : ''}</b></button>
          ${(() => { const ym = today().slice(0, 7), list = S.trades.filter(t => t.realized && String(t.date).startsWith(ym)), real = list.reduce((x, t) => x + toKrw(t.realized, t.cur, t.fx), 0); return `<button type="button" class="chip chip-btn" data-act="plPop" data-v="real"><span class="k">${+ym.slice(5)}월 실현 <i class="go">›</i></span><b class="${dir(real)}">${signedMoney(real)}${list.length ? ` <small>${list.length}건</small>` : ''}</b></button>`; })()}
          ${CUTS().map(([l, c]) => { const v = rolling(se, c); return `<div class="chip pc"><span class="k">${l}</span><b class="${dir(v)}">${pct(v)}</b></div>`; }).join('')}
          <button type="button" class="hero-more" data-act="heroMore">${S.ui.heroMore ? '기간 수익률 접기 ▴' : '기간 수익률 보기 ▾'}</button>
        </div>
        <p class="muted small hero-note" style="margin-top:6px">오늘 수익은 보유 종목의 최근 거래일 등락 합계입니다. 미국 종목은 한국 시간 낮에는 전날 밤 장 기준입니다.</p>
      </section>

      <section class="card c6">
        <div class="card-head"><h2>자산 비중</h2><span class="badge ${cls}">${label}</span></div>
        ${ms ? `<div class="mscore-line ${ms.icon}"><span class="sc-l"><span class="pill-buy">매수</span><b class="sc-n">${ms.total}<small>/12</small></b>${scoreBar(ms.total)}<b>${ms.label}</b></span><span>현금 목표 <b>${goal}%</b> <span class="muted">(평시 ${cashPlan.calm}%)</span></span></div>
        <div class="small muted mscore-parts">S&amp;P500 +${ms.parts.sp} · 나스닥100 +${ms.parts.nq} · VIX ${nf(ms.vix, 1)} +${ms.parts.vix} · 공탐 ${nf(ms.fg, 0)} +${ms.parts.fg}</div>` : ''}
        <div class="cash-top">
          <div class="bigpct"><span class="bp-l">현금</span>${share(ratio)}</div>
          <div class="cash-facts small">
            <div><span class="muted">현금·현금성</span><b>${money(s.cash)}</b></div>
            <div><span class="muted">${toGoal > 0 ? '목표까지 부족' : '목표 초과분'}</span><b>${money(Math.abs(toGoal))}</b></div>
            <div><span class="muted">최소선 ${toMin >= 0 ? '여유' : '부족'}</span><b>${money(Math.abs(toMin))}</b></div>
          </div>
        </div>
        <div class="meter" role="img" aria-label="현금 비중 ${share(ratio)}, 최소 ${S.cashMin}%, 목표 ${goal}%">
          <i style="width:${Math.min(100, ratio * 100)}%"></i>
          <span class="tick" style="left:${S.cashMin}%"><b>최소 ${S.cashMin}%</b></span>
          <span class="tick" style="left:${goal}%"><b>목표 ${goal}%</b></span>
        </div>
        ${(() => {
          const e = exposure(), kw = k => e.kinds.find(x => x.k === k) || { v: 0, w: 0 };
          return `<h3 class="sub-h">주식 구성 <span class="muted small">현금 빼고 · 주식 ${money(e.total)}</span></h3>
        ${stack(KIND_ORDER.map(k => [KIND_COLOR[k], kw(k).v]))}
        <div class="lg2">${legend(KIND_ORDER.map(k => [KIND_COLOR[k], KIND[k], share(kw(k).w), money(kw(k).v)]))}</div>
        <p class="small muted" style="margin-top:8px">주식 총액 기준 · ${verdict}</p>`;
        })()}
        ${ixBlock()}
      </section>

      ${exposureCard()}

      ${se ? `<section class="card c6 fill-card"><div class="card-head"><h2>월별 손익</h2><span class="muted small">${homeYear}년</span></div>${monthlyBody('homeMonthly', homeMonths.total)}</section>` : ''}

      <section class="card c6">
        <div class="card-head"><h2 class="h-with-btn">배당 <button class="btn sm" data-act="tab" data-v="divs">자세히</button></h2>${seg('homeDivScope', hds, [['all', '전체'], ['normal', '일반'], ['tax', '절세']])}</div>
        <div class="split four-split">
          <div class="now-div"><span class="small">${nowM + 1}월 배당${hds === 'normal' ? ' · 일반' : hds === 'tax' ? ' · 절세' : ''}</span><b>${money(hplan.months[nowM].krw)}</b></div>
          <div><span class="muted small">예상 연 배당</span><b>${money(plan.year)}</b></div>
          <div><span class="muted small">일반</span><b>${money(plan.year - taxY)}</b></div>
          <div><span class="muted small">절세 (ISA·연금)</span><b>${money(taxY)}</b></div>
        </div>
        ${next.length ? `<ul class="toplist">${next.map(m => `<li>${(() => { const names = [...new Set(m.items.map(i => byNameSym(i.h.sym) ? (i.h.name || i.h.sym) : i.h.sym))]; return `<span class="n">${m.m}월 · ${esc(names.slice(0, 4).join(', '))}${names.length > 4 ? ` 외 ${names.length - 4}` : ''}</span>`; })()}<span class="num">${money(m.krw)}</span></li>`).join('')}</ul>` : '<p class="muted small">배당 종목이 없습니다.</p>'}
      </section>

      <section class="card c6">
        <div class="card-head"><h2>비중 상위 종목</h2><button class="btn sm" data-act="tab" data-v="assets">전체 보기</button></div>
        <ul class="toplist">${s.rows.slice(0, 8).map(r => `<li class="click" data-act="editHolding" data-v="${r.h.id}"><span class="n">${esc(dispName(r.h.sym, r.h.name))}<small>${esc(KIND[r.h.kind] || STYLE[r.h.style])}${r.h.sector ? ' · ' + esc(stdSec(r.h.sector)) : ''}</small></span><span class="num">${share(r.valK / s.total)}</span><span class="num ${dir(r.ret)}">${pct(r.ret, 1)}</span></li>`).join('')}</ul>
      </section>

      ${moversCard(true)}
    </div>`;
  },

  assets() {
    const s = summary();
    const acct = S.accounts.some(a => a.id === S.ui.account) ? S.ui.account : 'all';
    const lots = heldLots().filter(h => acct === 'all' || h.accountId === acct);
    const rows = (acct === 'all' ? mergeLots(lots) : lots).map(rowOf).sort((a, b) => b.valK - a.valK);
    const cashRows = S.cash.filter(c => acct === 'all' || c.accountId === acct);
    const acctTotal = rows.reduce((t, r) => t + r.valK, 0) + cashRows.reduce((t, c) => t + toKrw(+c.amount, c.cur), 0);
    const bar = `<section class="card"><div class="card-head" style="margin:0"><div class="acct-bar">${seg('account', acct, [['all', '전체'], ...S.accounts.map(a => [a.id, esc(a.name)])])}</div><div class="controls"><span class="small"><span class="muted">${acct === 'all' ? '합계' : '이 계좌'}</span> <b>${money(acctTotal)}</b></span><button class="btn sm" data-act="tab" data-v="set">계좌 설정</button></div></div></section>`;
    const se = series(S.ui.cur, 'all', acct), plSince = c => se ? se.d.reduce((t, d, i) => d > c ? t + se.pl[i] : t, 0) : 0;
    const dayK = rows.reduce((t, r) => t + r.dayK, 0), dayBase = acctTotal - dayK;
    const retStrip = acctTotal ? `<section class="card"><div class="chips ret-strip" style="margin-top:0">
      <div class="chip"><span class="k">오늘</span><b class="${dir(dayK)}">${signedMoney(dayK)} <small>${pct(dayBase > 0 ? dayK / dayBase : 0)}</small></b></div>
      ${se ? CUTS().map(([l, c]) => { const v = rolling(se, c), a = plSince(c); return `<div class="chip"><span class="k">${l}</span><b class="${dir(v)}">${pct(v)} <small class="${dir(a)}">${a > 0 ? '+' : ''}${shortView(a)}</small></b></div>`; }).join('') : ''}
    </div><p class="muted small ret-note" style="margin-top:6px">${acct === 'all' ? '전체 계좌 합산' : esc(accountName(acct)) + (/계좌$/.test(accountName(acct)) ? '' : ' 계좌')} · 입출금 제외 · 자세한 차트는 수익률 탭</p></section>` : '';
    return `${retStrip}${bar}
    <section class="card">
      <div class="card-head"><div><h2>보유 종목 ${rows.length}개</h2><span class="muted small">${esc(quoteStatus())}</span></div><button class="btn primary" data-act="addHolding">종목 추가</button></div>
      ${rows.length ? holdingTable(s, rows, true) : '<p class="muted">아직 종목이 없습니다.</p>'}
    </section>
    <section class="card">
      <div class="card-head"><h2>현금·현금성</h2><button class="btn primary" data-act="addCash">현금 추가</button></div>
      ${cashRows.length ? `<div class="table-wrap"><table class="cash-table"><thead><tr><th>이름</th><th class="hide-xs">구분</th><th class="num">잔액</th><th class="num cx">환산</th></tr></thead><tbody>
      ${cashRows.map(c => `<tr class="click" data-act="editCash" data-v="${c.id}"><td class="tkr">${esc(c.name)}${acct === 'all' ? `<span class="sub">${esc(accountName(c.accountId))}</span>` : ''}</td><td class="hide-xs">${esc(c.kind)}</td><td class="num">${native(c.amount, c.cur)}${c.cur === S.ui.cur ? '' : `<span class="sub cxs">${money(toKrw(+c.amount, c.cur))}</span>`}</td><td class="num cx">${money(toKrw(+c.amount, c.cur))}</td></tr>`).join('')}
      </tbody></table></div>` : '<p class="muted">예수금, CMA 등을 추가하세요.</p>'}
    </section>`;
  },

  returns() {
    const ui = S.ui, s = series(ui.cur, ui.scope);
    const ctl = `<div class="controls">${seg('scope', ui.scope, [['all', '총자산'], ['stock', '주식만']])}</div>`;  // 원화·달러는 맨 위 버튼으로
    if (!s) return `<section class="card">${ctl}<p class="muted" style="margin-top:10px">시세 파일과 보유 자산이 있어야 계산할 수 있습니다.</p></section>`;
    return `<div class="grid">${rtSummary(s, ctl)}${rtFlow(s)}${rtDaily(s)}${rtReal()}${rtFold()}</div>
    <p class="muted small">현재 보유량에서 거래·입출금 기록을 거슬러 계산합니다. 입출금과 매수·매도 금액은 수익으로 잡지 않고, 배당·이자는 실제 들어온 기록(카톡·직접 입력)을 그날 손익으로 넣고, 기록이 없으면 배당은 배당락일 세후 추정, 이자는 계좌 이자율로 추정합니다. 국내 개별주 매도는 거래세(2026년부터 0.20%)를 뺍니다.</p>`;
  },

  divs() {
    const ui = S.ui, scope = divScopeOf(ui.divScope), parts = scopeParts(scope), p = dividendPlan(scope);
    const s = summary(), now = new Date().getMonth();
    const cy = +today().slice(0, 4), yr = divYearNow(), fromJan = ui.divStart === 'jan' || yr !== cy;
    const act = divActual(scope, fromJan), order = [...Array(12)].map((_, i) => act.months[fromJan ? i : (now + i) % 12]);
    const yrs = Array.from({ length: cy + 2 - divFirstYear() }, (_, i) => divFirstYear() + i), yrHead = rtStep('divYear', yrs, yrs.indexOf(yr), yr === cy ? `${yr}년${fromJan ? '' : ' · 이번 달부터'}` : `${yr}년`);
    const yrNote = yr > cy ? '지금 보유 종목·최근 1년 배당 기준 예상' : yr < cy ? '입금 기록, 없으면 야후 배당 기록 × 그날 보유 수량' : '지난 배당은 실제 금액, 앞으로는 최근 1년 기준 예상';
    const partMonths = Object.fromEntries(Object.keys(DIV_PART).map(k => [k, divActual(k, fromJan).months]));
    // 위 요약 칸도 아래 달력과 같은 기간 합계(고른 해 1~12월, 올해 '이번 달부터' 설정이면 이번 달부터 12개월)
    const yTot = sc => divActual(sc, fromJan).months.reduce((t, m) => t + m.krw, 0);
    const yAll = yTot('all'), yBy = { normal: yTot('normal'), isa: yTot('isa'), pension: yTot('pension') };
    const yLabel = yr > cy ? `${yr}년 예상 배당` : yr < cy ? `${yr}년 배당` : fromJan ? `${yr}년 배당` : '앞으로 12개월';
    const orderIdx = order.map(m => m.m - 1), fmtV = v => ui.cur === 'USD' ? '$' + nf(v) : '₩' + nf(v);
    after.push(() => stackedBars($('#divBars'), {
      labels: order.map(m => m.m + '월'), fmtY: shortView, fmtTip: fmtV, height: 200,
      series: [
        ...parts.map(k => ({ name: DIV_PART[k][0], color: DIV_PART[k][1], values: orderIdx.map(i => fromKrw(partMonths[k][i].krw)) })),
      ],
    }));
    const partSyms = Object.fromEntries(parts.map(k => [k, new Set(dividendPlan(k).perHolding.map(r => r.h.sym))]));
    const inParts = sym => parts.length > 1 ? `<span class="dk-row">${parts.filter(k => partSyms[k].has(sym)).map(k => `<i class="dk" style="background:${DIV_PART[k][1]}" title="${DIV_PART[k][0]}"></i>`).join('')}</span>` : '';
    const scopeName = DIV_NAME[scope];
    const box = (k, name, sub) => `<button type="button" class="stat${parts.includes(k) ? '' : ' dim'}" data-act="divScope" data-v="${scope !== k ? k : k === 'normal' ? 'all' : 'tax'}" aria-pressed="${scope !== 'all' && parts.includes(k)}"><div class="k"><i class="dk" style="background:${DIV_PART[k][1]}"></i>${name}</div><div class="v">${money(yBy[k])}</div><div class="s">${sub}</div></button>`;
    return `<section class="card"><div class="controls">${seg('divScope', scope === 'isa' || scope === 'pension' ? 'tax' : scope, [['all', '전체'], ['normal', '일반'], ['tax', '절세']])}${seg('divMode', ui.divMode, [['month', '월별'], ['stock', '종목별']])}<label class="chk"><input type="checkbox" data-chg="afterTax" ${ui.afterTax ? 'checked' : ''}>세후로 보기</label></div></section>
    <section class="card"><div class="stat-row div-stats">
      <button type="button" class="stat" data-act="divScope" data-v="all" aria-pressed="${scope === 'all'}"><div class="k">${yLabel}</div><div class="v">${money(yAll)}</div><div class="s">${yr < cy ? (g => g ? `입금 기록 ${money(g)}` : '야후 배당 기록 기준')(divActual('all', true).got) : `<span class="sl-l">총자산 대비 </span><span class="sl-s">총자산 </span>${share(s.total ? yAll / s.total : 0, 2)}`}</div></button>
      ${box('normal', '일반', `월 ${money(yBy.normal / 12)}`)}
      ${box('isa', 'ISA', `월 ${money(yBy.isa / 12)}`)}
      ${box('pension', '연금', `<span class="sl-l">월 ${money(yBy.pension / 12)} · </span>55세부터`)}
    </div></section>
    ${finCard(scope, yr)}
    ${ui.divMode === 'month' ? `<section class="card"><div class="card-head"><h2>${scopeName} <span class="muted small">${money(parts.reduce((t, k) => t + yBy[k], 0))}</span></h2>${yrHead}</div><p class="muted small" style="margin:2px 0 6px">${yrNote}${act.got ? ` · ${yr === cy ? '올해' : yr + '년'} 받음 <b class="num">${money(act.got)}</b>` : ''}</p><div id="divBars" class="chart"></div><div class="keys">${parts.map(k => lineKey(DIV_PART[k][1], k === 'pension' ? '연금 (55세부터)' : DIV_PART[k][0], true)).join('')}</div></section>
    <section class="months">${order.map(m => {
      return `<div class="month ${m.m - 1 === now && yr === cy ? 'now' : ''}${m.items.length ? ' click' : ''}" ${m.items.length ? `data-act="divMonth" data-v="${m.m}" role="button" tabindex="0"` : ''}><div class="m"><span>${m.m}월${m.items.some(i => !i.got && !i.past) ? '<small class="est">예상</small>' : ''}${m.items.some(i => i.miss) ? '<small class="est miss">미확인</small>' : ''}</span><span class="num">${m.krw ? money(m.krw) : '—'}</span></div>
        ${divSplit(parts, k => partMonths[k][m.m - 1].krw)}
        <ul>${m.items.slice(0, 4).map(i => `<li class="${i.got || i.past ? '' : 'est-i'}" title="${esc((i.h.name || i.h.sym) + (i.got ? ' · ' + i.paid + ' 받음' : i.miss ? ' · 입금 기록 없음(미확인)' : i.past ? ' · 배당락 ' + i.day : ' · 예상' + (i.day ? ' (배당락 ' + i.day + ')' : '')))}"><span class="n">${esc(byNameSym(i.h.sym) ? (i.h.name || i.h.sym) : (i.h.sym || i.h.name))}${i.miss ? '<i class="miss-dot" aria-label="미확인"></i>' : ''}</span><span class="num">${money(i.krw)}</span></li>`).join('')}${m.items.length > 4 ? `<li class="more">외 ${m.items.length - 4}개 보기 ›</li>` : ''}</ul></div>`;
    }).join('')}</section>`
    : `<section class="card"><div class="card-head"><h2>${scopeName} <span class="muted small">${money(p.year)}</span></h2><span class="muted small">최근 1년 기준 예상</span></div>${parts.length > 1 ? `<div class="keys" style="margin:0 0 6px">${parts.map(k => lineKey(DIV_PART[k][1], DIV_PART[k][0], true)).join('')}</div>` : ''}${p.perHolding.length ? `<div class="table-wrap"><table><thead><tr><th>종목</th><th class="hide-f">지급 월</th><th class="num hide-s hide-f">주당 연 배당</th><th class="num">배당률</th><th class="num hide-s hide-f">매수가 대비</th><th class="num">예상 연 배당</th></tr></thead><tbody>
      ${p.perHolding.map(r => { const mo = r.months.length >= 12 ? '매월' : `${monthRuns(r.months)}월`; return `<tr><td class="tkr">${byNameSym(r.h.sym) ? `<span class="${(r.h.name || '').length > 20 ? 'nm-long' : ''}">${esc(r.h.name || r.h.sym)}</span><span class="sub">${esc(r.h.sym)}<span class="mo-f"> · ${mo}</span></span>` : `${esc(r.h.sym)}<span class="sub mo-f">${mo}</span>`}</td><td class="hide-f">${mo}</td><td class="num hide-s hide-f">${native(r.dps, r.h.cur)}</td><td class="num">${share(r.yld, 2)}</td><td class="num hide-s hide-f">${share(r.yoc, 2)}</td><td class="num">${money(r.yearK)}${inParts(r.h.sym)}</td></tr>`; }).join('')}
    </tbody></table></div>` : '<p class="muted">이 범위에 배당 종목이 없습니다.</p>'}</section>`}
    <p class="muted small">표시된 날짜는 배당락일 기준이며 실제 지급은 보통 그 뒤입니다. 올해 지난 배당은 입금 기록이 있으면 그 금액, 없으면 야후 배당 기록 × 그날 보유 수량이고, 앞으로 올 것은 <b>예상</b>, 지급될 때가 지났는데 입금 기록이 없는 것은 <b>미확인</b>으로 표시합니다. 세후는 일반 계좌 국내 15.4%, 미국 15%(절세 계좌도 동일)를 뺀 값이고, ISA·연금저축·IRP의 국내 배당은 바로 떼는 세금이 없어 그대로 둡니다.<br>종합과세 기준은 일반 계좌의 배당과 이자를 세전으로 더한 어림값입니다. 배당락일로 해를 나누므로 연말·연초에 걸친 배당은 실제와 다를 수 있고, 국내 상장 해외 ETF를 팔아 번 돈(배당소득으로 봄)과 이 앱에 없는 예금 이자는 들어 있지 않습니다. 고배당 기업 분리과세(2026년부터)도 따로 빼지 않았습니다.</p>`;
  },

  rebal() {
    const r = rebalance(), ui = S.ui, te = effectiveTargets(), cg = cashGoalNow(), auto = !!cg.ms;
    const names = { stock: '주식', cash: '현금·현금성' }, colors = { stock: 'var(--c1)', cash: BUCKET_COLOR.cash };
    return `<section class="card"><div class="card-head"><h2>목표 비중</h2>${auto ? '<span class="badge good">시장 점수 연동</span>' : ''}</div>
      ${auto ? `<div class="mscore-line ${cg.ms.icon}"><span class="sc-l"><span class="pill-buy">매수</span><b class="sc-n">${cg.ms.total}<small>/12</small></b>${scoreBar(cg.ms.total)}<b>${cg.ms.label}</b></span><span>현금 목표 <b>${cg.goal}%</b></span></div>` : ''}
      <div class="targets two">${Object.keys(names).map(k => `<label><span class="field-l">${names[k]} %</span><input type="number" inputmode="decimal" min="0" max="100" step="1" data-chg="target" data-k="${k}" value="${te[k]}" ${auto ? 'disabled' : ''}></label>`).join('')}</div>
      <p class="small muted" style="margin-top:6px">${auto ? '현금 목표는 시장 점수 구간대로 정해집니다. 직접 정하려면 설정 → 시장 점수별 현금 목표에서 연동을 끄세요.' : '한쪽을 바꾸면 다른 쪽은 100%에 맞춰 자동으로 바뀝니다.'}</p>
      <div class="controls" style="margin-top:10px">
        <label style="flex:1;min-width:200px"><span class="field-l">추가로 넣을 돈 (${ui.cur === 'KRW' ? '원' : '달러'})</span><input type="number" inputmode="decimal" min="0" step="any" data-chg="extra" value="${ui.extra || ''}" placeholder="0"></label>
        <label class="chk" style="align-self:flex-end;padding-bottom:10px"><input type="checkbox" data-chg="buyOnly" ${ui.buyOnly ? 'checked' : ''}>현금 맞추려고 주식을 팔지는 않기</label>
      </div>
      <div class="table-wrap" style="margin-top:6px"><table><thead><tr><th>구분</th><th class="num">현재</th><th class="num">목표</th><th class="num hide-s">차이</th><th class="num">조정 금액</th><th class="num hide-xs">조정 후</th></tr></thead><tbody>
      ${Object.keys(names).map(k => { const b = r.buckets[k]; return `<tr><td class="tkr"><span class="pill"><i style="background:${colors[k]}"></i>${names[k]}</span></td><td class="num">${share(b.now)}</td><td class="num">${te[k]}%</td><td class="num hide-s">${nf((te[k] / 100 - b.now) * 100, 1)}pt</td><td class="num ${dir(b.diff)}">${signedMoney(b.diff)}</td><td class="num hide-xs">${share(b.after)}</td></tr>`; }).join('')}
      </tbody></table></div>
    </section>
    ${(() => {
      const kt = S.kindTargets || {}, kSum = KIND_ORDER.reduce((t, k) => t + (+kt[k] || 0), 0), stock0 = summary().stock || 1;
      const gaps = KIND_ORDER.map(k => { const v = r.kindVal[k] || 0, target = (+kt[k] || 0) / 100, need = target * r.newStock - v; return { k, now: v / stock0, target, need }; });
      return `<section class="card"><div class="card-head"><h2>종류 목표 비중 <span class="muted small">주식 안에서</span></h2><span class="badge ${kSum === 100 ? 'good' : 'bad'}">${kSum === 100 ? '✓ 합계 100%' : `▲ 합계 ${kSum}%`}</span></div>
        ${ktEditor('%')}
        ${kSum === 100 ? `<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>종류</th><th class="num hide-xs">현재</th><th class="num">목표</th><th class="num" title="지금 비중이 목표 ±범위(%p) 안이면 사고팔지 않음 · 0이면 끔">범위</th><th class="num">이번 주문</th></tr></thead><tbody>
          ${gaps.map(g => { const a = r.alloc[g.k] || 0, ib = r.bandKinds.includes(g.k); return `<tr><td class="tkr"><span class="pill"><i style="background:${KIND_COLOR[g.k]}"></i>${KIND[g.k]}</span>${ib ? '<span class="sub">범위 안</span>' : ''}<span class="sub show-xs">현재 ${share(g.now, 0)}</span></td><td class="num hide-xs">${share(g.now)}</td><td class="num">${share(g.target, 0)}</td><td class="num"><input class="band-in" type="number" inputmode="numeric" min="0" max="30" step="1" data-chg="kindBand" data-k="${g.k}" value="${kindBand(g.k)}" placeholder="${bandRec(g.k)}" title="추천 ±${bandRec(g.k)}"></td><td class="num">${Math.abs(a) < 1 ? '—' : a > 0 ? `<span class="up">매수 ${money(a)}</span>` : `<span class="down">매도 ${money(-a)}</span>`}</td></tr>`; }).join('')}
        </tbody></table></div>
        <div class="band-row"><button class="btn sm" data-act="bandOff">초기화</button><span class="small muted">범위: 지금 비중이 목표 ±범위 안이면 사고팔지 않음 · 기본은 추천값(목표의 25%, 2~5%p) · 0이면 끔</span></div>
        <p class="small muted" style="margin-top:8px">현금 목표에 맞춰 주식을 사고 난 뒤(주식 ${money(r.newStock)}) 기준입니다. 아래 주문 계산과 같은 금액입니다.${r.band ? ' "범위 안" 종류는 비중 맞추려고 사고팔지 않고, 남는 현금만 목표 비율대로 나눠 넣습니다.' : ''}${r.step < 1 ? ` 이번에 할 몫 ${r.step === 0.5 ? '1/2' : '1/3'}만 보여 줍니다.` : ''}</p>` : '<p class="small muted" style="margin-top:8px">합계를 100%로 맞추면 현재와 비교합니다.</p>'}
      </section>`;
    })()}
    ${overSectors().length || overKinds().length ? `<div class="notice danger"><span>▲ 기준선 초과: ${[...overSectors().map(x => `${esc(x.k)} 섹터 ${share(x.w, 0)} (최대 ${S.sectorMax || 20}%)`), ...overKinds().map(x => `${KIND[x.k]} ${share(x.w, 0)} (목표 ${x.limit}%)`)].join(', ')}. 비중을 줄이는 쪽으로 조정을 검토하세요.</span></div>` : ''}
    <section class="card"><div class="card-head"><h2>종목별 주문 계산</h2></div>
    <div class="kind-pick step-pick"><span class="muted small">이번에 할 몫</span>${seg('orderStep', ({ '0.5': '0.5', '0.3333': '0.3333' })[S.ui.orderStep] || '1', [['1', '전부'], ['0.5', '1/2'], ['0.3333', '1/3']])}<span class="small muted">나눠서 사려면 1/2·1/3을 고르세요</span></div>
    <div class="kind-pick"><span class="muted small">넣을 종류</span>${(() => { const p = orderKinds(); return KIND_ORDER.map(k => `<button class="kp${p.includes(k) ? ' on' : ''}" data-act="orderKind" data-v="${k}" aria-pressed="${p.includes(k)}"><i style="background:${KIND_COLOR[k]}"></i>${KIND[k]}</button>`).join(''); })()}</div>
    <p class="small muted" style="margin:6px 0 8px">고른 종류 중 목표보다 모자란 종류는 매수, 넘친 종류는 매도합니다. 같은 종류 안에서는 지금 비중대로 나눕니다.</p>
    ${(() => {
      const ov = Array.isArray(S.ui.orderOv) ? S.ui.orderOv : null, rows = orderRows(r);
      const buyK = rows.filter(o => o.buy).reduce((t, o) => t + o.krw, 0), sellK = rows.filter(o => !o.buy).reduce((t, o) => t + o.krw, 0);
      const held = [...new Set(heldLots().filter(h => h.style !== 'cash').map(h => h.sym))].filter(sym => !rows.some(o => o.h.sym === sym));
      return `${rows.length ? `<div class="table-wrap"><table class="order-t"><thead><tr><th>종목</th><th>주문</th><th class="num">수량</th><th class="num hide-xs">현재가</th><th class="num">금액</th><th></th></tr></thead><tbody>
      ${rows.map((o, i) => `<tr><td class="tkr">${esc(o.h.sym)}<span class="sub">${[byNameSym(o.h.sym) ? o.h.name : '', KIND[o.h.kind] || '개별주'].filter(Boolean).map(esc).join(' · ')}</span></td><td><button class="side-btn ${o.buy ? 'up' : 'down'}" data-act="orderSide" data-v="${i}" title="눌러서 매수/매도 바꾸기">${o.buy ? '매수' : '매도'}</button></td><td class="num"><input class="qty-in" type="number" inputmode="numeric" min="0" step="1" data-chg="orderQty" data-i="${i}" value="${o.shares}"></td><td class="num hide-xs">${native(o.price, o.h.cur)}</td><td class="num">${money(o.krw)}</td><td class="num"><button class="del-btn" data-act="orderDel" data-v="${i}" aria-label="빼기">✕</button></td></tr>`).join('')}
    </tbody></table></div>` : '<p class="muted">지금 조건에서는 1주 이상 사고팔 종목이 없습니다.</p>'}
      <div class="order-foot"><span class="small">매수 <b class="up">${money(buyK)}</b>${sellK ? ` · 매도 <b class="down">${money(sellK)}</b>` : ''}</span>
        <select data-chg="orderAdd" aria-label="종목 추가"><option value="">+ 종목 추가</option>${held.map(sym => `<option value="${esc(sym)}">${esc(byNameSym(sym) ? (S.holdings.find(h => h.sym === sym)?.name || sym) : sym)}</option>`).join('')}</select>
        <button class="btn sm" data-act="orderReset" title="처음 계산으로 되돌리기">초기화</button></div>
      ${ov ? '<p class="small warn-t" style="margin-top:6px">직접 고친 주문입니다. 초기화하면 다시 계산합니다.</p>' : ''}
      ${r.heldOver?.length ? `<p class="small" style="margin-top:6px">${(() => { const w = r.heldOver.map(k => KIND[k]).join('·'), c = w.charCodeAt(w.length - 1) - 0xac00; return w + (c >= 0 && c % 28 ? '은' : '는'); })()} 목표보다 많아 사지 않습니다. 매도로 맞추려면 위의 "주식은 팔지 않고 맞추기"를 끄세요.</p>` : ''}`;
    })()}
    ${r.emptyBucket.length ? `<p class="small" style="margin-top:10px">${esc(r.emptyBucket.join(', '))}에 종목이 없어 주문을 만들지 못했습니다.</p>` : ''}
    <p class="muted small" style="margin-top:10px">1주 단위로 내림하며 세금과 수수료는 넣지 않았습니다.</p></section>`;
  },

  log() {
    const ui = S.ui, f = ui.logFilter, grp = ui.logGroup === 'week' ? 'week' : 'month';
    const seq = (x, i) => x.at || (Date.parse(x.date + 'T12:00:00') || 0) + i;  // 예전 기록은 날짜 + 입력 순서
    const trades = S.trades.map((t, i) => ({ t: 'trade', date: t.date, x: t, seq: seq(t, i), amt: toKrw(t.qty * t.price, t.cur, t.fx) }));
    const notes = S.notes.map((n, i) => ({ t: 'note', date: n.date, x: n, seq: seq(n, i), amt: 0 }));
    const flows = S.cashLog.map((l, i) => { const c = S.cash.find(x => x.id === l.cashId); return c && +l.delta ? { t: 'flow', date: l.date, x: l, c, seq: seq(l, i), amt: Math.abs(toKrw(+l.delta, c.cur, fxNow())) } : null; }).filter(Boolean);
    const ord = ['date', 'what', 'qty', 'price', 'amount'].includes(ui.logSort) ? ui.logSort : 'entered', up = ui.logDir === 'asc' ? 1 : -1;
    const val = { date: e => e.date, what: e => e.t === 'trade' ? e.x.sym : e.t === 'flow' ? (e.x.delta > 0 ? '입금' : '출금') : (e.x.sym || '') + ' ' + e.x.text, qty: e => e.t === 'trade' ? +e.x.qty : -Infinity, price: e => e.t === 'trade' ? toKrw(e.x.price, e.x.cur, e.x.fx) : -Infinity, amount: e => e.t !== 'note' ? e.amt : -Infinity }[ord];
    const cmp = !val ? (a, b) => b.seq - a.seq : (a, b) => { const x = val(a), y = val(b); return (typeof x === 'string' ? x.localeCompare(y, 'ko') : x - y) * up || b.seq - a.seq; };
    const th = (k, label, cls = '') => `<th class="sortable${cls}${ord === k ? ' on' : ''}" data-act="logSortBy" data-v="${k}" title="눌러서 정렬">${label}${ord === k ? (up > 0 ? ' ▲' : ' ▼') : ''}</th>`;
    // 확인 필요: 종목 없는 배당 입금 / 검색: 종목·금액·메모·계좌
    const needs = e => e.t === 'flow' && e.x.kind === 'div' && !e.x.sym, nNeed = flows.filter(needs).length;
    const qk = x => String(x).toLowerCase().replace(/[\s,₩$]/g, ''), q = qk(logQ);
    const text = e => e.t === 'trade' ? [e.x.sym, symName(e.x.sym), e.x.note, accountName(e.x.accountId), e.x.qty, e.x.price, e.x.side === 'buy' ? '매수' : '매도'].join(' ')
      : e.t === 'flow' ? [e.x.sym || '', e.x.sym ? symName(e.x.sym) : '', e.x.note, e.c.name, accountName(e.c.accountId), Math.abs(+e.x.delta), e.x.kind === 'div' ? '배당' : e.x.kind === 'int' ? '이자' : e.x.kind === 'tax' ? '배당세' : +e.x.delta > 0 ? '입금' : '출금', e.x.flow || e.x.kind ? '' : '잔액 수정'].join(' ')
      : [e.x.sym || '', e.x.sym ? symName(e.x.sym) : '', e.x.text].join(' ');
    const base = f === 'check' ? flows.filter(needs) : [...(f === 'note' ? [] : [...trades, ...flows]), ...(f === 'trade' ? [] : notes)];
    // 잔액 수정(종목·현금 탭에서 잔액을 고친 기록)은 평소 숨기고 검색하면 보임. 지난 잔액 계산에 쓰여서 기록은 남김
    const adj = e => e.t === 'flow' && !e.x.flow && !e.x.kind;
    const list = base.filter(e => q ? qk(text(e)).includes(q) : !adj(e)).sort((a, b) => b.date.localeCompare(a.date));
    after.push(() => { const el = $('#logQ'); if (!el) return; let tm = 0; el.oninput = () => { clearTimeout(tm); tm = setTimeout(() => { logQ = el.value; refreshLogList(); }, 150); }; });
    // 요약은 월별이면 이번 달, 주별이면 이번 주(누적 실현 손익은 수익률 탭에)
    const realOf = x => x.realized ? toKrw(x.realized, x.cur, x.fx) : 0, nowK = logKey(today(), grp), inNow = x => logKey(x.date, grp) === nowK;
    const pName = grp === 'week' ? '이번 주' : '이번 달', nowT = S.trades.filter(inNow);
    const realized = nowT.reduce((t, x) => t + realOf(x), 0);
    const head = `<section class="card"><div class="card-head log-head" style="margin:0">
      <div class="controls">${seg('logFilter', f === 'check' ? 'all' : f, [['all', '전체'], ['trade', '<span class="lh-l">매수·매도</span><span class="lh-s">매매</span>'], ['note', '메모']])}${seg('logGroup', grp, [['month', '<span class="lh-l">월별</span><span class="lh-s">월</span>'], ['week', '<span class="lh-l">주별</span><span class="lh-s">주</span>']])}${ord === 'entered' ? '<span class="muted small log-hint" style="align-self:center">입력순 · 칸 제목을 누르면 정렬</span>' : '<button class="btn sm" data-act="logSortBy" data-v="entered" title="입력순으로"><span class="lh-l">입력순으로</span><span class="lh-s">입력순</span></button>'}</div>
      <div class="controls"><button class="btn" data-act="addNote" title="메모 쓰기"><span class="lh-l">메모 쓰기</span><span class="lh-s">메모</span></button><button class="btn primary" data-act="addTrade"><span class="lh-l">거래 기록</span><span class="lh-s">거래</span></button></div>
    </div><div class="log-qrow"><input id="logQ" type="search" placeholder="검색: 종목·금액·메모" value="${esc(logQ)}" aria-label="일지 검색">${nNeed || f === 'check' ? `<button class="btn sm${f === 'check' ? ' on' : ''} need-btn" data-act="logCheck">확인 필요 ${nNeed}</button>` : ''}</div></section>
    <section class="card"><div class="stat-row">
      <div class="stat"><div class="k">${pName} 거래</div><div class="v">${nowT.length}건</div></div>
      <div class="stat"><div class="k">${pName} 메모</div><div class="v">${S.notes.filter(inNow).length}건</div></div>
      <div class="stat"><div class="k">${pName} 실현 손익</div><div class="v ${dir(realized)}">${signedMoney(realized)}</div></div>
    </div></section>`;
    const fxOf = x => +x.fx > 100 ? +x.fx : fxNow();  // 거래 기록 때 저장한 환율
    const toW = x => S.ui.cur !== x.cur;  // 보기 통화와 거래 통화가 다르면 환산
    const jv = (v, x) => !toW(x) ? native(v, x.cur) : S.ui.cur === 'KRW' ? '₩' + nf(v * fxOf(x)) : '$' + nf(v / fxOf(x), 2);
    if (!nameBySym.size && S.trades.some(t => byNameSym(t.sym) && !S.holdings.some(h => h.sym === t.sym && h.name))) loadNames().then(() => nameBySym.size && renderSafe());
    const flowRow = e => { const inn = e.x.delta > 0, v = Math.abs(+e.x.delta), dv = e.x.kind === 'div';
      return `<tr class="click" data-act="editFlow" data-v="${e.x.id}" title="눌러서 고치기"><td class="num" style="text-align:left"><span class="hide-xs ly">${esc(e.date.slice(0, 5))}</span>${esc(e.date.slice(5))}</td><td class="lw"><span class="lnm"><b class="flow-t f-${e.x.kind === 'div' ? 'div' : e.x.kind === 'int' ? 'int' : e.x.kind === 'tax' ? 'tax' : inn ? 'in' : 'out'}">${e.x.kind === 'div' ? '배당' : e.x.kind === 'int' ? '이자' : e.x.kind === 'tax' ? '배당세' : inn ? '입금' : '출금'}</b> ${dv ? (e.x.sym ? `<span class="tkr${symName(e.x.sym).length > 20 ? ' long' : ''}">${esc(symName(e.x.sym))}</span>` : '<span class="nosym">종목 없음</span>') : `<span class="tkr">${esc(e.c.name)}</span>`}</span><span class="sub"><span class="ld">${esc(e.date.slice(5))} · </span>${esc(accountName(e.c.accountId))}${dv ? ` · ${esc(e.c.name)}` : ''}${e.x.note ? ` · ${esc(e.x.note)}` : e.x.flow ? '' : ' · 잔액 수정'}</span></td><td class="num"></td><td class="num hide-xs lp"></td><td class="num">${inn ? '+' : '-'}${native(v, e.c.cur)}</td><td class="num"><button class="btn sm danger" data-act="delFlow" data-v="${e.x.id}" aria-label="입출금 취소"><span class="lt">취소</span><span class="lx">✕</span></button></td></tr>`; };
    const rowHtml = e => e.t === 'flow' ? flowRow(e) : e.t === 'trade' ? `<tr class="click" data-act="editTrade" data-v="${e.x.id}" title="눌러서 고치기"><td class="num" style="text-align:left"><span class="hide-xs ly">${esc(e.date.slice(0, 5))}</span>${esc(e.date.slice(5))}</td><td class="lw" title="${esc(symName(e.x.sym))}"><span class="lnm"><b class="${e.x.side === 'buy' ? 'up' : 'down'}">${e.x.side === 'buy' ? '매수' : '매도'}</b> <span class="tkr${symName(e.x.sym).length > 20 ? ' long' : ''}">${esc(symName(e.x.sym))}</span></span><span class="sub"><span class="ld">${esc(e.date.slice(5))} · </span>${esc(accountName(e.x.accountId))}${e.x.note ? ` · ${esc(e.x.note)}` : ''}</span></td><td class="num">${qtyText(e.x.qty)}<span class="sub ln">${jv(e.x.price, e.x)}</span></td><td class="num hide-xs lp">${jv(e.x.price, e.x)}</td><td class="num">${jv(e.x.qty * e.x.price, e.x)}${e.x.realized ? `<span class="rl ${dir(e.x.realized)}" title="실현손익">${e.x.realized > 0 ? '+' : '-'}${jv(Math.abs(e.x.realized), e.x)}</span>` : ''}</td><td class="num"><button class="btn sm danger" data-act="delTrade" data-v="${e.x.id}" aria-label="거래 취소"><span class="lt">취소</span><span class="lx">✕</span></button></td></tr>`
        : `<tr><td class="num" style="text-align:left"><span class="hide-xs ly">${esc(e.date.slice(0, 5))}</span>${esc(e.date.slice(5))}</td><td colspan="3"><span class="sub ld">${esc(e.date.slice(5))}</span>${e.x.sym ? `<span class="tkr${symName(e.x.sym).length > 20 ? ' long' : ''}">${esc(symName(e.x.sym))}</span> · ` : ''}${esc(e.x.text)}</td><td class="hide-xs lp"></td><td class="num"><button class="btn sm" data-act="editNote" data-v="${e.x.id}">수정</button></td></tr>`;
    const keys = [...new Set(list.map(e => logKey(e.date, grp)))].sort().reverse();
    const groups = keys.map(k => ({ k, items: list.filter(e => logKey(e.date, grp) === k).sort(cmp) }));
    return head + `<section class="card" id="logList">${groups.length ? groups.map((g, gi) => {
      const nT = g.items.filter(e => e.t === 'trade').length, nF = g.items.filter(e => e.t === 'flow').length, nN = g.items.length - nT - nF;
      return `<details class="log-group"${gi === 0 ? ' open' : ''}><summary><b>${logLabel(g.k, grp)}</b><span class="muted small">${[nT ? `거래 ${nT}건` : '', nF ? `입출금 ${nF}건` : '', nN ? `메모 ${nN}건` : ''].filter(Boolean).join(' · ')}${(r => g.items.some(e => e.t === 'trade' && e.x.realized != null && e.x.side === 'sell') ? ` · 실현 <b class="${dir(r)}">${signedMoney(r)}</b>` : '')(g.items.reduce((t, e) => t + (e.t === 'trade' ? realOf(e.x) : 0), 0))}</span></summary>
        <div class="table-wrap"><table class="log-table"><thead><tr>${th('date', '날짜')}${th('what', '내용')}${th('qty', '수량', ' num')}${th('price', '단가', ' num hide-xs lp')}${th('amount', '금액', ' num')}<th></th></tr></thead><tbody>${g.items.map(rowHtml).join('')}</tbody></table></div></details>`;
    }).join('') : '<p class="muted">기록이 없습니다.</p>'}</section>`;
  },

  set() {
    const gen = M?.generatedAt ? new Date(M.generatedAt).toLocaleString('ko-KR') : '없음';
    const fx = fxNow();
    const accountRows = S.accounts.map(a => {
      const lots = heldLots().filter(h => h.accountId === a.id), cash = S.cash.filter(c => c.accountId === a.id);
      const total = lots.reduce((t, h) => t + toKrw(h.qty * priceOf(h), h.cur, fx), 0) + cash.reduce((t, c) => t + toKrw(+c.amount, c.cur, fx), 0);
      return `<tr class="click" data-act="editAccount" data-v="${esc(a.id)}"><td class="tkr">${esc(a.name)}<span class="sub">${ACCOUNT_TYPE[a.type] || '일반'}</span></td><td class="num">${lots.length}개</td><td class="num">${cash.length}개</td><td class="num">${money(total)}</td></tr>`;
    }).join('');
    return `<section class="card"><div class="card-head"><h2>계좌 설정</h2><button class="btn primary" data-act="manageAccounts">계좌 관리</button></div>
      <div class="table-wrap"><table><thead><tr><th>계좌</th><th class="num">종목</th><th class="num">현금</th><th class="num">합계</th></tr></thead><tbody>${accountRows}</tbody></table></div>
      <p class="small muted" style="margin-top:10px">추가·삭제·순서는 계좌 관리에서.</p></section>
    <section class="card"><div class="card-head"><h2>기준선</h2></div>
      <h3 class="sub-h" style="margin-top:0">현금은 총자산, 섹터는 주식 기준</h3>
      <div class="targets">
        <label><span class="field-l">현금 최소 %</span><input type="number" min="0" max="100" data-chg="cashMin" value="${S.cashMin}"></label>
        <label><span class="field-l">현금 목표 %</span><input type="number" min="0" max="100" data-chg="cashGoal" value="${S.cashGoal}"></label>
        <label><span class="field-l">섹터 최대 %</span><input type="number" min="5" max="100" data-chg="sectorMax" value="${S.sectorMax || 20}"></label>
      </div>
      <h3 class="sub-h">종류 목표 (주식 안에서)</h3>
      <div class="ko-row"><span class="muted small">보이는 순서</span>${KIND_ORDER.map((k, i) => `<span class="ko"><button type="button" data-act="kindMove" data-v="${k}" data-d="-1" aria-label="${KIND[k]} 앞으로"${i ? '' : ' disabled'}>‹</button><b><i class="kd" style="background:${KIND_COLOR[k]}"></i>${KIND[k]}</b><button type="button" data-act="kindMove" data-v="${k}" data-d="1" aria-label="${KIND[k]} 뒤로"${i < KIND_ORDER.length - 1 ? '' : ' disabled'}>›</button></span>`).join('')}</div>
      ${ktEditor('목표 %')}
      <p class="small muted" style="margin-top:6px">한눈에 세로선·리밸런싱 목표와 같은 값.</p></section>
    <section class="card"><div class="card-head"><h2>배당 탭 월 순서</h2>${seg('divStart', S.ui.divStart === 'jan' ? 'jan' : 'now', [['now', '이번 달부터'], ['jan', '1월부터']])}</div>
      <p class="small muted">배당 탭 막대·달력의 시작 달.</p></section>
    <section class="card"><div class="card-head"><h2>시장 점수별 현금 목표</h2>${(() => { const m = marketScore(); return m ? `<span class="mscore-chip ${m.icon}"><b>${m.total}</b>/12 ${scoreBar(m.total)} ${m.label}</span>` : ''; })()}</div>
      <label class="chk"><input type="checkbox" data-chg="cashAuto" ${S.cashAuto !== false ? 'checked' : ''}>MDD 대시보드 시장 점수로 현금 목표 자동 조정</label>
      <div class="targets five" style="margin-top:10px">${SCORE_LEVELS.slice().reverse().map(([min, key, icon, name]) => `<label><span class="field-l"><i class="lv-sw ${icon}"></i>${name} <span class="muted">${min === 0 ? '0~2점' : min === 3 ? '3점' : min === 4 ? '4~5점' : min === 6 ? '6~7점' : '8점~'}</span></span><input type="number" min="0" max="100" data-chg="cashPlan" data-k="${key}" value="${({ ...CASH_PLAN, ...(S.cashPlan || {}) })[key]}"></label>`).join('')}</div>
      <p class="small muted" style="margin-top:8px">MDD 대시보드 점수(최대 12점). 끄면 기준선의 현금 목표 %.</p></section>
    ${fillCard()}
    <section class="card"><div class="card-head"><h2>기기 간 동기화</h2><span class="badge ${!S.sync?.token ? 'warn' : syncStatus.ok ? 'good' : 'bad'}">${!S.sync?.token ? '● 연결 안 됨' : syncStatus.ok ? '✓ 연결됨' : '▲ 오류'}</span></div>
      ${S.sync?.token ? `<p class="small" style="margin-bottom:12px">${esc(syncStatus.msg || '동기화 준비 중입니다.')}</p>
      <div class="controls"><button class="btn primary" data-act="syncNow">지금 동기화</button><button class="btn" data-act="syncOff">이 기기 연결 해제</button></div>`
      : `<p class="small muted" style="margin-bottom:12px">암호화된 데이터만 비공개 저장소에 올려 기기끼리 맞춥니다. 기기마다 처음 한 번 GitHub 토큰을 입력합니다. 저장소 권한은 portfolio-dashboard-data 하나, Contents 읽기·쓰기만 주세요.</p>
      <div class="controls"><button class="btn primary" data-act="syncConnect">토큰 입력하고 연결</button><a class="btn" style="display:inline-flex;align-items:center;text-decoration:none" href="${SYNC_TOKEN_PAGE}" target="_blank" rel="noopener noreferrer">토큰 만들기</a></div>`}</section>
    <section class="card"><div class="card-head"><h2>백업</h2></div>
      <p class="small muted" style="margin-bottom:12px">동기화를 연결하지 않으면 데이터는 이 브라우저에만 암호화되어 저장됩니다. 브라우저 데이터를 지우기 전에 백업하세요.</p>
      <p class="small" style="margin-bottom:6px"><b>암호화 백업</b> · 복원할 때 같은 비밀번호가 필요합니다.</p>
      <div class="controls"><button class="btn primary" data-act="backup">백업 파일 저장</button><label class="btn" style="display:inline-flex;align-items:center">백업 파일로 복원<input type="file" accept=".json,application/json" data-chg="restore" hidden></label></div></section>
    <section class="card"><div class="card-head"><h2>시세 데이터</h2></div>
      <p class="small">${esc(quoteStatus() || '현재가를 받지 못해 최근 종가로 계산 중입니다.')}</p>
      <p class="small" style="margin-top:4px">과거 이력 수집: ${esc(gen)} · ${Object.keys(M?.s || {}).length}개 종목${M?.failed?.length ? ` · 실패: ${esc(M.failed.join(', '))}` : ''}</p>
      <p class="small muted" style="margin-top:6px">현재가와 환율은 사이트를 열어 둔 동안 1분마다 갱신합니다. 무료 시세라 주가는 미국 약 15분, 한국 약 20분 늦습니다. 조회할 때 금액 없이 티커만 TradingView로 전송합니다. 과거 수익률과 배당 이력은 하루 두 번 수집합니다.</p></section>
    <section class="card"><div class="card-head"><h2>데이터 지우기</h2></div><div class="controls">
      ${S.sample ? '<button class="btn" data-act="clearSample">샘플 데이터 지우기</button>' : ''}
      <button class="btn danger" data-act="wipe">이 브라우저의 모든 데이터 삭제</button></div></section>`;
  },
};

function emptyHome() {
  return `<section class="card empty">
    <h2 style="font-size:18px">포트폴리오가 비어 있습니다</h2>
    <p>보유 종목과 현금 계좌를 넣으면 비중과 수익률이 계산됩니다.</p>
    <div class="controls"><button class="btn primary" data-act="addHolding">종목 추가</button><button class="btn" data-act="addCash">현금 추가</button><button class="btn" data-act="loadSample">샘플로 둘러보기</button>${S.sync?.token ? '' : '<button class="btn" data-act="tab" data-v="set">다른 기기 데이터 불러오기</button>'}</div>
  </section>`;
}

const qtyText = q => nf(q, Math.abs(q % 1) > 1e-9 ? 4 : 0).replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '') + '주';
function holdingTable(s, rows, editable) {
  return `<div class="table-wrap"><table class="${editable ? 'hold-table' : ''}"><thead><tr><th>종목</th><th class="hide-s">종류·섹터</th><th class="num hide-xs hw">비중</th><th class="num hide-s">수량</th><th class="num hide-s">현재가</th><th class="num">평가액</th><th class="num">수익률</th>${editable ? '<th class="num hide-s">평가손익</th><th class="num hide-s">일간</th>' : ''}</tr></thead><tbody>
  ${rows.map(r => `<tr class="click" data-act="editHolding" data-v="${r.h.id}"><td class="tkr hn" title="${esc(r.h.name || r.h.sym)}">${esc(dispName(r.h.sym, r.h.name))}${(() => { const info = [r.h.lots?.length > 1 ? `계좌 ${r.h.lots.length}개` : ''].filter(Boolean).map(esc).join(' · '); return `<span class="sub"><span class="show-s">${qtyText(r.h.qty)}<span class="hwx"> · ${share(r.valK / s.total)}</span>${info ? ' · ' : ''}</span>${info}</span>`; })()}</td><td class="hide-s"><span class="pill"><i style="background:${r.h.kind ? KIND_COLOR[r.h.kind] : BUCKET_COLOR[r.h.style]}"></i>${KIND[r.h.kind] || STYLE[r.h.style]}${r.h.sector ? ` · ${esc(stdSec(r.h.sector))}` : ''}</span></td><td class="num hide-xs hw">${share(r.valK / s.total)}</td><td class="num hide-s">${qtyText(r.h.qty)}</td><td class="num hide-s">${native(r.price, r.h.cur)}${r.live ? '' : '<span class="sub">수동</span>'}</td><td class="num">${money(r.valK)}${editable ? `<span class="sub hpx ${dir(r.pnlK)}">${signedMoney(r.pnlK)}</span>` : ''}</td><td class="num ${dir(r.ret)}">${pct(r.ret, 1)}</td>${editable ? `<td class="num hide-s ${dir(r.pnlK)}">${signedMoney(r.pnlK)}</td><td class="num hide-s ${dir(r.dayP)}">${pct(r.dayP, 2)}</td>` : ''}</tr>`).join('')}
  </tbody></table></div>`;
}

const orderKinds = () => { const p = (S.ui.orderKinds || []).filter(k => KIND_ORDER.includes(k)); return p.length ? KIND_ORDER.filter(k => p.includes(k)) : [...KIND_ORDER]; };
/* 주문 표 줄: 직접 고친 게 있으면 그것, 없으면 계산값. 금액은 지금 가격으로 다시 셉니다. */
function orderRows(r = rebalance()) {
  const src = Array.isArray(S.ui.orderOv) ? S.ui.orderOv : r.orders.map(o => ({ sym: o.h.sym, buy: o.buy, shares: o.shares }));
  return src.map(x => { const h = S.holdings.find(y => y.sym === x.sym && y.qty > 0) || S.holdings.find(y => y.sym === x.sym); if (!h) return null; const price = priceOf(h); return { h, buy: x.buy, shares: x.shares, price, krw: x.shares * toKrw(price, h.cur, fxNow()) }; }).filter(Boolean);
}
const orderOvList = () => orderRows().map(o => ({ sym: o.h.sym, buy: o.buy, shares: o.shares }));
/* 종류별 허용 범위(%p). 예전 한 칸 값(kindBand)이 있으면 모두에 씁니다. 추천 = 목표의 25%, 2~5%p 사이 */
const kindBands = () => ({ ...Object.fromEntries(KIND_ORDER.map(k => [k, bandRec(k)])), ...(S.ui.kindBands || {}) });  // 기본은 추천값
const kindBand = k => Math.max(0, +kindBands()[k] || 0);
const bandRec = k => Math.max(2, Math.min(5, Math.round((+(S.kindTargets || {})[k] || 0) * 0.25)));
function rebalance() {
  const s = summary(), fx = fxNow(), t = effectiveTargets();
  const extra = (S.ui.cur === 'USD' ? (+S.ui.extra || 0) * fx : +S.ui.extra || 0);
  const newTotal = s.total + extra;
  const cur = { stock: s.stock, cash: s.cash };
  const diff = { stock: t.stock / 100 * newTotal - s.stock };
  if (S.ui.buyOnly) diff.stock = Math.min(Math.max(0, diff.stock), Math.max(0, s.cash + extra - t.cash / 100 * newTotal));
  diff.cash = extra - diff.stock;
  const buckets = {};
  for (const k in cur) buckets[k] = { now: s.total ? cur[k] / s.total : 0, diff: diff[k], after: newTotal ? (cur[k] + diff[k]) / newTotal : 0 };
  // 주식 금액을 종류별로: 종류 목표가 100%면 모자란(팔 때는 넘친) 종류부터, 아니면 지금 비중대로
  const rows = s.rows.filter(r => r.h.style !== 'cash'), kindOf = r => r.h.kind || 'single';
  const kt = S.kindTargets || {}, useKind = KIND_ORDER.reduce((x, k) => x + (+kt[k] || 0), 0) === 100;
  const val = k => rows.filter(r => kindOf(r) === k).reduce((x, r) => x + r.valK, 0);
  const newStock = s.stock + diff.stock, sign = Math.sign(diff.stock);
  // 고른 종류만: 목표(주문 후 주식 기준)보다 모자라면 매수, 넘치면 매도. '팔지 않고 맞추기'면 매수만(예산 안에서), 넘친 종류는 그대로.
  const pick = orderKinds(), selVal = pick.reduce((x, k) => x + val(k), 0);
  const need = k => (+kt[k] || 0) / 100 * newStock - val(k);
  const heldOver = [];
  let alloc;
  if (!useKind) alloc = Object.fromEntries(KIND_ORDER.map(k => [k, pick.includes(k) && selVal ? diff.stock * val(k) / selVal : 0]));
  else if (S.ui.buyOnly) {
    // 넘친 종류는 매도, 판 돈 + 남는 현금으로 모자란 종류를 매수 (현금 맞추려고 주식을 팔지는 않음)
    const sells = Object.fromEntries(KIND_ORDER.map(k => [k, pick.includes(k) ? Math.max(0, -need(k)) : 0]));
    const pos = Object.fromEntries(KIND_ORDER.map(k => [k, pick.includes(k) ? Math.max(0, need(k)) : 0]));
    const sellSum = Object.values(sells).reduce((x, v) => x + v, 0), sum = Object.values(pos).reduce((x, v) => x + v, 0);
    const f = sum > 0 ? Math.min(1, (Math.max(0, diff.stock) + sellSum) / sum) : 0;
    alloc = Object.fromEntries(KIND_ORDER.map(k => [k, pos[k] * f - sells[k]]));
  } else alloc = Object.fromEntries(KIND_ORDER.map(k => [k, pick.includes(k) ? need(k) : 0]));
  // 허용 범위: 지금 비중이 목표 ±범위 안이면 그 종류는 비중 맞추려고 사고팔지 않고, 남는 현금만 목표 비율대로 나눠 넣습니다
  const stock0 = s.stock || 1, bandOf = k => kindBand(k) / 100, band = Math.max(...KIND_ORDER.map(bandOf));
  const inBand = k => bandOf(k) > 0 && useKind && Math.abs(val(k) / stock0 - (+kt[k] || 0) / 100) <= bandOf(k);
  const bandKinds = KIND_ORDER.filter(k => pick.includes(k) && inBand(k));
  if (bandKinds.length) {
    const act = k => pick.includes(k) && !inBand(k);
    const sells = Object.fromEntries(KIND_ORDER.map(k => [k, act(k) ? Math.max(0, -need(k)) : 0]));
    const pos = Object.fromEntries(KIND_ORDER.map(k => [k, act(k) ? Math.max(0, need(k)) : 0]));
    const sellSum = Object.values(sells).reduce((x, v) => x + v, 0), sum = Object.values(pos).reduce((x, v) => x + v, 0);
    const budget = diff.stock + sellSum, f = sum > 0 ? Math.min(1, Math.max(0, budget) / sum) : 0;
    alloc = Object.fromEntries(KIND_ORDER.map(k => [k, pos[k] * f - sells[k]]));
    const left = budget - sum * f, share = pick.filter(k => !sells[k]), tsum = share.reduce((x, k) => x + (+kt[k] || 0), 0);
    if (Math.abs(left) > 1 && tsum) share.forEach(k => { alloc[k] += left * (+kt[k] || 0) / tsum; });
  }
  // 이번에 할 몫: 계산된 주문의 1/2·1/3만
  const step = { '1': 1, '0.5': 0.5, '0.3333': 1 / 3 }[S.ui.orderStep] || 1;
  if (step < 1) for (const k of KIND_ORDER) alloc[k] *= step;
  const orders = [], emptyBucket = [];
  for (const k of KIND_ORDER) {
    if (Math.abs(alloc[k]) < 1) continue;
    const list = rows.filter(r => kindOf(r) === k), base = list.reduce((x, r) => x + r.valK, 0);
    if (!list.length || !base) { emptyBucket.push(KIND[k]); continue; }
    for (const r of list) {
      const amt = alloc[k] * r.valK / base;
      const unit = toKrw(r.price, r.h.cur, fx);
      let shares = unit ? Math.floor(Math.abs(amt) / unit) : 0;
      if (amt < 0) shares = Math.min(shares, Math.floor(r.h.qty));
      if (shares > 0) orders.push({ h: r.h, buy: amt > 0, shares, price: r.price, krw: shares * unit });
    }
  }
  orders.sort((a, b) => b.krw - a.krw);
  return { buckets, orders, emptyBucket, alloc, useKind, heldOver, bandKinds, step, band, newStock, kindVal: Object.fromEntries(KIND_ORDER.map(k => [k, val(k)])) };
}

function renderTabs() {
  $('#setBtn')?.classList.toggle('on', S.ui.tab === 'set');
  $('#tabs').innerHTML = TABS.filter(([k]) => k !== 'set').map(([k, l, short]) => `<button data-act="tab" data-v="${k}" class="${S.ui.tab === k ? 'on' : ''}"><span class="t-long">${l}</span><span class="t-short">${short}</span></button>`).join('');
  $$('.top .seg button').forEach(b => b.classList.toggle('on', b.dataset.v === S.ui.cur));
  const fx = fxNow(), isLive = !!live.rate && !!live.src && Date.now() - live.at < 180000;
  $('#fxBadge').innerHTML = `<i class="dot ${isLive ? 'on' : ''}"></i><span class="pair">USD/KRW </span>${nf(fx, 2)} <span class="muted">${isLive ? '실시간' : '최근 종가'}</span>`;
  const notes = [];
  if (S.sample) notes.push(`<div class="notice"><span>샘플 데이터를 보고 있습니다.</span><button class="btn sm" data-act="clearSample">샘플 지우고 시작</button></div>`);
  if (marketError) notes.push(`<div class="notice"><span>${esc(marketError)}</span></div>`);
  if (S.sync?.token && !syncStatus.ok) notes.push(`<div class="notice"><span>${esc(syncStatus.msg)}</span><button class="btn sm" data-act="tab" data-v="set">설정 열기</button></div>`);
  $('#banner').innerHTML = notes.join('');
}
function render() {
  memo.clear(); after = []; applyKindOrder(); fillDivSyms();
  renderTabs();
  $('#main').innerHTML = pages[S.ui.tab]();
  after.forEach(f => f());
}
function renderSafe() {
  if (!S) return;
  const a = document.activeElement;
  if ($('#dlg').open || (a && a.matches('input,select,textarea') && $('#main').contains(a))) { memo.clear(); renderTabs(); return; }
  if ([...document.querySelectorAll('.kt-in')].some(i => (+i.value || 0) !== (+(S.kindTargets || {})[i.dataset.k] || 0))) { memo.clear(); renderTabs(); return; }  // 저장 안 한 종류 목표 입력은 지우지 않습니다
  render();
}

/* ---------- 입력 폼 ---------- */
function openForm({ title, fields, values = {}, onSave, onDelete, deleteLabel = '삭제', init, onClose, head = '' }) {
  const d = $('#dlg');
  const control = f => {
    const v = values[f.k] ?? f.def ?? '';
    const attrs = `name="${f.k}" ${f.req ? 'required' : ''}`;
    if (f.type === 'select') { const vv = f.map ? f.map(v) : v; return `<select ${attrs}>${f.options.map(([a, b]) => `<option value="${esc(a)}" ${String(a) === String(vv) ? 'selected' : ''}>${esc(b)}</option>`).join('')}</select>`; }
    if (f.type === 'textarea') return `<textarea ${attrs}>${esc(v)}</textarea>`;
    return `<input ${attrs} type="${f.type || 'text'}" value="${esc(v)}" ${f.type === 'number' ? 'step="any" inputmode="decimal" min="0"' : ''} placeholder="${esc(f.ph || '')}" autocomplete="off">`;
  };
  const field = f => `<label data-f="${f.k}"><span class="field-l">${esc(f.label)}</span>${control(f)}${f.hint ? `<div class="hint">${esc(f.hint)}</div>` : ''}</label>`;
  d.innerHTML = `<form class="dlg-form" novalidate><h3>${esc(title)}</h3>${head}
    ${fields.map(f => Array.isArray(f) ? `<div class="dlg-two">${f.map(field).join('')}</div>` : field(f)).join('')}
    <p class="err" data-err></p>
    <div class="dlg-actions">${onDelete ? `<button type="button" class="btn danger left" data-del>${esc(deleteLabel)}</button>` : ''}<button type="button" class="btn" data-close>닫기</button><button type="submit" class="btn primary">저장</button></div></form>`;
  const form = $('form', d);
  form.addEventListener('submit', e => {
    e.preventDefault();
    const miss = $$('[required]', form).find(x => !x.value.trim());
    if (miss) { $('[data-err]', form).textContent = '필수 항목을 입력하세요.'; miss.focus(); return; }
    const data = Object.fromEntries(new FormData(form));
    const msg = onSave(data);
    if (msg) { $('[data-err]', form).textContent = msg; return; }
    d.close();
  });
  $('[data-close]', form).onclick = () => { d.close(); if (onClose) onClose(); };
  if (onDelete) $('[data-del]', form).onclick = () => { if (confirm('정말 삭제할까요?')) { onDelete(); d.close(); } };
  $$('[data-trade]', form).forEach(b => { b.onclick = () => { d.close(); setTimeout(() => tradeForm(JSON.parse(b.dataset.trade)), 0); }; });
  if (init) init(form);
  d.showModal();
}

const normSym = s => s.trim().toUpperCase().replace(/\.(KS|KQ)$/, '').replace(/^([1-9][0-9A-Z]{3})$/, '$1.T');  // 4자리 코드는 도쿄 거래소
const isKr = s => /^\d[0-9A-Z]{5}$/.test(s);
/* 일본(도쿄) 종목: 코드.T. 시세·단가·배당을 모두 원화로 바꿔 국내 종목처럼(cur KRW) 계산합니다. 엔화는 입력할 때만 씁니다. */
const isJp = s => /^[1-9][0-9A-Z]{3}\.T$/.test(s || '');
const byNameSym = s => isKr(s) || isJp(s);  // 티커 대신 이름으로 보여 줄 종목
let jpyLive = 0;
const jpyNow = () => jpyLive || +M?.jpy || 0;  // 1엔 = 몇 원
const jpyOk = v => v > 4 && v < 20;
async function refreshJpy() {
  try { const v = (await getJson('https://scanner.tradingview.com/symbol?symbol=FX_IDC:JPYKRW&fields=close')).close; if (jpyOk(v)) jpyLive = v; } catch { /* 시세 파일의 환율을 씁니다 */ }
  return jpyNow();
}

const accountName = id => S.accounts.find(a => a.id === id)?.name || '기본 계좌';
function defaultAccount() {
  const has = id => S.accounts.some(a => a.id === id);
  return has(S.ui.account) ? S.ui.account : has(S.ui.lastAccount) ? S.ui.lastAccount : S.accounts[0].id;
}
const accountFields = () => [
  { k: 'accountId', label: '계좌', type: 'select', def: defaultAccount(), options: [...S.accounts.map(a => [a.id, a.name]), ['__new', '+ 새 계좌 추가']] },
  { k: 'newAccount', label: '새 계좌 이름', ph: '예: ISA, 연금저축' },
];
function wireAccount(form) {
  const box = $('[data-f=newAccount]', form), toggle = () => { box.hidden = form.accountId.value !== '__new'; };
  form.accountId.addEventListener('change', toggle);
  toggle();
}
function resolveAccount(d) {
  let id = d.accountId;
  if (id === '__new') {
    const name = d.newAccount.trim();
    if (!name) return null;
    let a = S.accounts.find(x => x.name === name);
    if (!a) { a = { id: uid(), name, ...(JP_NAME.test(name) ? { jp: true, foreign: true } : {}) }; S.accounts.push(a); }
    id = a.id;
  }
  S.ui.lastAccount = id;
  return id;
}
const FEE_DEF = { KRW: 0.015, USD: 0.07 };  // 기본 수수료율(%)
// 국내 주식 매도 거래세(농특세 포함): 2026년부터 코스피·코스닥 0.20%, 2025년까지 0.15%. ETF·ETN은 없음
const krSellTaxRate = date => String(date) >= '2026-01-01' ? 0.002 : 0.0015;
const KR_FUND = /^(KODEX|TIGER|ACE|RISE|KBSTAR|SOL|HANARO|ARIRANG|PLUS|KOSEF|TIMEFOLIO|KIWOOM|KoAct|1Q|BNK|WON|ITF|VITA|TREX|UNICORN|FOCUS|TRUSTON|DAISHIN343|KCGI|마이다스|에셋플러스|히어로즈)(\s|$)|\bET[FN]\b/i;  // ETF 상표(앞 단어)·ETF/ETN 글자
const krSellTaxed = h => h.cur === 'KRW' && isKr(h.sym) && (h.name ? !KR_FUND.test(h.name) : h.kind === 'single');
// 계좌 현금 이자율(연 %): 원화·달러 따로, 기본 0
const cashRate = (a, cur) => a ? +(cur === 'USD' ? a.rateUs : a.rateKr) || 0 : 0;
// 해외 주식 거래 계좌인지: 직접 정한 값, 없으면 일반 계좌이거나 이미 해외 종목이 있으면 거래함
const acctForeign = a => a ? (a.foreign != null ? !!a.foreign : (a.type || 'normal') === 'normal' || S.holdings.some(h => h.accountId === a.id && h.cur === 'USD' && !isKr(h.sym))) : true;
// 일본 주식 계좌인지: 계좌 설정에서 정한 값, 없으면 이미 일본 종목이 있는 계좌. 일본 종목은 이 계좌에서만 검색·저장합니다
const JP_NAME = /일본|재팬|japan/i;
const acctJp = a => !!a && (a.jp != null ? !!a.jp : S.holdings.some(h => h.accountId === a.id && h.qty > 0 && isJp(h.sym)));
const jpForm = form => form.accountId.value === '__new' ? JP_NAME.test(form.newAccount?.value || '') : acctJp(S.accounts.find(a => a.id === form.accountId.value));
const JP_ONLY = '일본 주식은 일본 주식 계좌에서만 넣을 수 있습니다. 설정 → 계좌에서 해외 주식 거래를 "일본 주식"으로 바꿔 주세요.';
function feeRate(accountId, cur) {
  const a = S.accounts.find(x => x.id === accountId), v = a?.[cur === 'KRW' ? 'feeKr' : 'feeUs'];
  return (v === '' || v == null || isNaN(+v) ? FEE_DEF[cur === 'KRW' ? 'KRW' : 'USD'] : +v) / 100;
}
function accountForm(a, back) {
  const ret = () => { if (back) setTimeout(accountManager, 0); };
  openForm({
    title: a ? '계좌 수정' : '계좌 추가',
    values: a ? { ...a, foreign: acctJp(a) ? 'jp' : acctForeign(a) ? 'yes' : 'no', rateKr: a.rateKr || '', rateUs: a.rateUs || '' } : {},
    fields: [
      { k: 'name', label: '계좌 이름', req: true, ph: '예: 일반, ISA, 연금저축, IRP' },
      { k: 'type', label: '계좌 유형', type: 'select', def: 'normal', options: Object.entries(ACCOUNT_TYPE), hint: '연금저축·IRP·퇴직연금은 "연금"을 고르세요. 배당을 따로 계산합니다.' },
      { k: 'foreign', label: '해외 주식 거래', type: 'select', def: 'yes', options: [['yes', '미국 주식 (환율 반영)'], ['jp', '일본 주식 (엔화를 원화로)'], ['no', '안 함 (국내만)']] },
      [{ k: 'feeKr', label: '국내 수수료 %', type: 'number', ph: `기본 ${FEE_DEF.KRW}` }, { k: 'feeUs', label: '해외 수수료 %', type: 'number', ph: `기본 ${FEE_DEF.USD}` }],
      [{ k: 'rateKr', label: '원화 이자율 (연 %)', type: 'number', ph: '0' }, { k: 'rateUs', label: '달러 이자율 (연 %)', type: 'number', ph: '0' }],
      { k: 'rateNote', label: '', type: 'hidden' },
    ],
    init(form) {
      let touched = !!a, fTouched = !!a;
      const syncF = () => { if (!fTouched) form.foreign.value = form.type.value !== 'normal' ? 'no' : JP_NAME.test(form.name.value) ? 'jp' : 'yes'; $('[data-f=feeUs]', form).hidden = $('[data-f=rateUs]', form).hidden = form.foreign.value === 'no'; };
      // 이자율 설명: 예수금·CMA 등 현금에 붙는 이자, 일반 계좌는 세후(15.4% 뺌)로 수익률에 더함
      const rn = $('[data-f=rateNote]', form); rn.className = 'hint'; rn.textContent = '이 계좌 현금(예수금·CMA 등)에 붙는 이자. 일반 계좌는 이자소득세 15.4%를 뺀 세후로, ISA·연금은 그대로 수익률에 날짜만큼 더합니다. 모르면 0으로 두세요.';
      form.type.addEventListener('change', () => { touched = true; syncF(); });
      form.foreign.addEventListener('change', () => { fTouched = true; syncF(); });
      form.name.addEventListener('input', () => { if (!touched) form.type.value = guessAccountType(form.name.value); syncF(); });
      syncF();
    },
    onSave(d) {
      const name = d.name.trim();
      if (S.accounts.some(x => x !== a && x.name === name)) return '같은 이름의 계좌가 있습니다.';
      const fee = k => (d[k] === '' || isNaN(+d[k]) ? '' : +d[k]);
      delete (a || {}).rate;  // 예전 한 칸 이자율은 원화·달러 두 칸으로 바뀜
      const item = { name, type: d.type, foreign: d.foreign !== 'no', jp: d.foreign === 'jp', feeKr: fee('feeKr'), feeUs: d.foreign === 'no' ? '' : fee('feeUs'), rateKr: Math.max(0, Math.min(20, +d.rateKr || 0)), rateUs: d.foreign === 'no' ? 0 : Math.max(0, Math.min(20, +d.rateUs || 0)) };
      if (a) Object.assign(a, item); else S.accounts.push({ id: uid(), ...item });
      commit(); ret();
    },
    onClose: back ? ret : null,
    onDelete: a && a.id !== 'default' ? () => {
      ret();
      const used = heldLots().filter(h => h.accountId === a.id).length + S.cash.filter(c => c.accountId === a.id).length;
      if (used) { alert(`이 계좌에 종목·현금 ${used}개가 있어 삭제할 수 없습니다. 먼저 다른 계좌로 옮기거나 삭제하세요.`); return; }
      S.holdings.filter(h => h.accountId === a.id).forEach(h => { h.accountId = 'default'; });
      S.accounts = S.accounts.filter(x => x !== a);
      if (S.ui.account === a.id) S.ui.account = 'all';
      commit();
    } : null,
  });
}
/* 계좌 관리 팝업: 순서(▲▼)·수정·삭제·추가 */
function accountManager() {
  const d = $('#dlg'), n = S.accounts.length;
  const usedBy = id => heldLots().filter(h => h.accountId === id).length + S.cash.filter(c => c.accountId === id).length;
  d.innerHTML = `<div class="dlg-form acct-mgr"><h3>계좌 관리</h3>
    <ul class="am-list">${S.accounts.map((a, i) => `<li>
      <button type="button" class="am-name" data-am="edit" data-id="${esc(a.id)}"><b>${esc(a.name)}</b><span class="sub">${ACCOUNT_TYPE[a.type] || '일반'}${acctForeign(a) ? '' : ' · 국내만'} · ${usedBy(a.id)}개</span></button>
      <button type="button" class="mv" data-am="up" data-id="${esc(a.id)}" ${i ? '' : 'aria-disabled="true"'} aria-label="위로">▲</button>
      <button type="button" class="mv" data-am="down" data-id="${esc(a.id)}" ${i < n - 1 ? '' : 'aria-disabled="true"'} aria-label="아래로">▼</button>
      <button type="button" class="mv del" data-am="del" data-id="${esc(a.id)}" ${a.id === 'default' ? 'aria-disabled="true"' : ''} aria-label="삭제">✕</button></li>`).join('')}</ul>
    <p class="small muted">이름을 누르면 이름·유형 변경. 종목·현금이 있는 계좌와 기본 계좌는 삭제할 수 없습니다.</p>
    <div class="dlg-actions"><button type="button" class="btn left" data-am="add">+ 계좌 추가</button><button type="button" class="btn primary" data-am="close">닫기</button></div></div>`;
  d.onclick = e => {
    const b = e.target.closest('[data-am]');
    if (!b || b.getAttribute('aria-disabled') === 'true') return;
    const id = b.dataset.id, i = S.accounts.findIndex(x => x.id === id), acc = S.accounts[i];
    switch (b.dataset.am) {
      case 'close': d.onclick = null; d.close(); return;
      case 'add': d.onclick = null; accountForm(null, true); return;
      case 'edit': d.onclick = null; accountForm(acc, true); return;
      case 'up': case 'down': {
        const j = i + (b.dataset.am === 'up' ? -1 : 1);
        if (j < 0 || j >= n) return;
        [S.accounts[i], S.accounts[j]] = [S.accounts[j], S.accounts[i]]; commit(); accountManager(); return;
      }
      case 'del': {
        const used = usedBy(id);
        if (used) { alert(`"${acc.name}"에 종목·현금 ${used}개가 있어 삭제할 수 없습니다. 먼저 다른 계좌로 옮기거나 삭제하세요.`); return; }
        if (!confirm(`"${acc.name}" 계좌를 삭제할까요?`)) return;
        S.holdings.filter(h => h.accountId === id).forEach(h => { h.accountId = 'default'; });
        S.accounts = S.accounts.filter(x => x !== acc);
        if (S.ui.account === id) S.ui.account = 'all';
        commit(); accountManager(); return;
      }
    }
  };
  if (!d.open) d.showModal();
}
function editLot(id) {
  const lot = S.holdings.find(h => h.id === id);
  const same = S.holdings.filter(h => h.sym === lot.sym && h.qty > 0);
  if (S.ui.account !== 'all' && S.accounts.some(a => a.id === S.ui.account) || same.length < 2) { holdingForm(lot); return; }
  openForm({
    title: `${dispName(lot.sym, lot.name)} 어느 계좌를 편집할까요?`,
    fields: [{ k: 'id', label: '계좌', type: 'select', options: same.map(h => [h.id, `${accountName(h.accountId)} · ${nf(h.qty, 4)}주`]) }],
    onSave(d) { setTimeout(() => holdingForm(S.holdings.find(h => h.id === d.id)), 0); },
  });
}

/* 종목 칸에 한글·영문·티커 검색을 붙이고, 고른 종목의 이름·성격·역할·통화를 채웁니다. */
function wireSymbolSearch(form, { showHeld = false, onChange = () => {} } = {}) {
  const touched = new Set();
  ['style', 'cur', 'kind', 'sector'].forEach(k => form[k].addEventListener('change', () => touched.add(k)));
  let autoName = '';
  const setName = v => { form.name.value = v; autoName = v; };
  const fill = async () => {
    const s = normSym(form.sym.value);
    onChange();
    if (!s || /[가-힣]/.test(s)) return;
    if (!touched.has('cur')) form.cur.value = (M?.s?.[s]?.cur) || (byNameSym(s) ? 'KRW' : form.cur.value);
    const other = S.holdings.find(x => x.sym === s); // 이미 있는 종목이면 성격과 이름을 그대로 씁니다.
    if (other) { setName(other.name); form.style.value = other.style; form.cur.value = other.cur; if (other.kind) form.kind.value = other.kind; if (other.sector) form.sector.value = stdSecVal(other.sector); onChange(); return; }
    const info = await lookupSymbol(s);
    if (!info || !form.isConnected || normSym(form.sym.value) !== s) return;
    if (!form.name.value.trim()) setName(info.name);
    ['style', 'cur', 'kind', 'sector'].forEach(k => { if (!touched.has(k) && info[k]) form[k].value = k === 'sector' ? stdSecVal(info[k]) : info[k]; });
    onChange();
  };
  const only = list => { const jp = jpForm(form); return list.filter(n => isJp(n.sym) === jp); };  // 일본 계좌에서는 일본 종목만, 다른 계좌에서는 일본 종목을 뺌
  const itemsOf = lots => [...new Map(lots.map(h => [h.sym, { sym: h.sym, ko: h.name || h.sym }])).values()];
  const results = query => {
    if (!showHeld) return searchNames(query, only);
    const key = searchKey(query), account = form.accountId.value;
    const here = itemsOf(heldLots().filter(h => h.accountId === account)); // 선택한 계좌의 보유 종목이 먼저입니다.
    if (!key) return here.slice(0, 8);
    const matches = list => list.filter(n => searchKey(`${n.sym} ${n.ko}`).includes(key));
    const seen = new Set();
    return [...matches(here), ...matches(only(itemsOf(heldLots()))), ...searchNames(query, only)].filter(n => !seen.has(n.sym) && seen.add(n.sym)).slice(0, 8);
  };
  const box = document.createElement('div');
  box.className = 'suggest';
  box.hidden = true;
  form.sym.closest('label').after(box);
  let matches = [];
  const show = async () => {
    await loadNames();
    matches = results(form.sym.value);
    box.innerHTML = matches.map((n, i) => `<button type="button" data-i="${i}"><span>${esc(n.ko)}</span><span class="muted small">${esc(n.sym)}</span></button>`).join('');
    box.hidden = !matches.length || document.activeElement !== form.sym;
  };
  const choose = item => { form.sym.value = item.sym; setName(item.ko); box.hidden = true; fill(); };
  form.sym.addEventListener('input', () => {
    if (autoName && form.name.value === autoName) setName('');
    show();
  });
  if (showHeld) form.sym.addEventListener('focus', show);
  box.addEventListener('pointerdown', e => e.preventDefault());
  box.addEventListener('click', e => { const b = e.target.closest('[data-i]'); if (b) choose(matches[+b.dataset.i]); });
  form.sym.addEventListener('keydown', e => { if (e.key === 'Enter' && !box.hidden && matches.length) { e.preventDefault(); choose(matches[0]); } });
  form.sym.addEventListener('blur', () => { box.hidden = true; if (/[가-힣]/.test(form.sym.value) && matches.length === 1) choose(matches[0]); else fill(); });
  loadNames();
}

function holdingForm(h) {
  const r2 = v => (v === '' || v == null || isNaN(+v)) ? v : Math.round(+v * 100) / 100;
  const extra = !!(h && (+h.manualPrice || +h.manualDps || h.manualMonths || h.since));  // 예전에 넣은 수동 값이 있을 때만 그 칸을 보여 줌
  openForm({
    title: h ? `${dispName(h.sym, h.name)} 편집` : '종목 추가',
    head: h ? tradeQuick(h) : '',
    values: h ? { ...h, avg: r2(h.avg), avgFx: r2(h.avgFx) } : { avgFx: nf(fxNow(), 2).replace(/,/g, '') },
    fields: [
      ...accountFields(),
      { k: 'sym', label: h ? '티커' : '종목 검색 (한글·영문·티커)', req: true, ph: '엔비디아, 코덱스 200, 005930, 일본 7203', hint: h ? '' : '목록에서 고르면 아래 칸이 자동으로 채워집니다.' },
      { k: 'name', label: '이름', ph: '자동 입력' },
      { k: 'style', label: '성격', type: 'select', def: 'growth', options: [['growth', '성장주'], ['dividend', '배당주'], ['cash', '현금성 (단기채 등)']] },
      [{ k: 'kind', label: '종류', type: 'select', def: 'single', options: Object.entries(KIND) }, { k: 'sector', label: '섹터', type: 'select', def: '기타', options: STD_SECTORS.map(x => [x, stdSec(x)]), map: stdSecVal }],
      [{ k: 'cur', label: '통화', type: 'select', def: 'USD', options: [['USD', '달러'], ['KRW', '원화']] }, { k: 'qty', label: '보유 수량', type: 'number', req: true }],
      [{ k: 'avg', label: '평균 매수가', type: 'number', req: true }, { k: 'avgFx', label: '매수 시 환율', type: 'number', hint: '원화·달러 수익률 계산에 사용' }],
      ...(extra ? [
        { k: 'since', label: '첫 매수일 (예전에 입력한 값)', type: 'date', hint: '비우면 시세 이력 전체 기간으로 계산합니다.' },
        { k: 'manualPrice', label: '수동 현재가 (예전에 입력한 값)', type: 'number', hint: '0으로 두면 실제 시세를 씁니다.' },
        [{ k: 'manualDps', label: '수동 회당 배당금', type: 'number' }, { k: 'manualMonths', label: '수동 지급 월', ph: '3,6,9,12' }],
      ] : []),
    ],
    init(form) {
      wireAccount(form);
      if (!h) wireSymbolSearch(form);
      // 매수 시 환율은 해외 주식 거래 계좌의 달러 종목일 때만
      const fxL = $('[data-f=avgFx]', form);
      let wasJp = false;
      const syncFx = () => {
        const jp = !h && isJp(normSym(form.sym.value));   // 새로 넣는 일본 종목: 엔화 평단 × 살 때 엔 환율
        if (jp) form.cur.value = 'KRW';
        $('[data-f=cur]', form).hidden = jp;
        fxL.hidden = !jp && !(form.cur.value === 'USD' && acctForeign(S.accounts.find(x => x.id === form.accountId.value)));
        if (jp === wasJp) return;
        wasJp = jp;
        $('.field-l', $('[data-f=avg]', form)).textContent = jp ? '평균 매수가 (엔)' : '평균 매수가';
        $('.field-l', fxL).textContent = jp ? '매수 시 환율 (100엔당 원)' : '매수 시 환율';
        form.avgFx.value = nf(jp ? jpyNow() * 100 : fxNow(), 2).replace(/,/g, '');
        if (jp && !jpyLive) refreshJpy().then(v => { if (v && isJp(normSym(form.sym.value))) form.avgFx.value = nf(v * 100, 2).replace(/,/g, ''); });
      };
      form.cur.addEventListener('change', syncFx); form.accountId.addEventListener('change', syncFx); form.sym.addEventListener('blur', () => setTimeout(syncFx, 300));
      syncFx();
    },
    onSave(d) {
      const sym = normSym(d.sym);
      if (/[가-힣]/.test(sym)) return '검색 목록에서 종목을 골라 주세요.';
      const accountId = resolveAccount(d);
      if (!accountId) return '새 계좌 이름을 입력하세요.';
      const dup = S.holdings.find(x => x !== h && x.sym === sym && x.accountId === accountId);
      if (dup && dup.qty > 0) return '이 계좌에 이미 등록된 종목입니다. 해당 항목을 편집하거나 거래를 기록하세요.';
      const target = h || dup;
      if (isJp(sym)) {
        if (!h && !acctJp(S.accounts.find(x => x.id === accountId))) return JP_ONLY;
        d.cur = 'KRW';
        if (!h) { const r = +d.avgFx / 100; if (!jpyOk(r)) return '엔 환율(100엔당 원)을 확인하세요. 예: 825'; d.avg = Math.round(+d.avg * r * 100) / 100; d.avgFx = fxNow(); }
      }
      const item = { ...(target || { id: uid() }), sym, accountId, name: d.name.trim(), style: d.style, role: target?.role || 'core', kind: d.kind, sector: d.sector, cur: d.cur, qty: +d.qty, avg: +d.avg, avgFx: +d.avgFx || fxNow(), since: 'since' in d ? d.since : (target?.since || ''), manualPrice: 'manualPrice' in d ? +d.manualPrice || 0 : (+target?.manualPrice || 0), manualDps: 'manualDps' in d ? +d.manualDps || 0 : (+target?.manualDps || 0), manualMonths: 'manualMonths' in d ? String(d.manualMonths).trim() : (target?.manualMonths || '') };
      if (target) Object.assign(target, item); else S.holdings.push(item);
      // 이름·성격·통화는 종목 공통 값이라 다른 계좌의 같은 종목에도 맞춥니다.
      for (const x of S.holdings) if (x.sym === sym) Object.assign(x, { name: item.name, style: item.style, role: item.role, kind: item.kind, sector: item.sector, cur: item.cur, manualPrice: item.manualPrice, manualDps: item.manualDps, manualMonths: item.manualMonths });
      commit();
      refreshLive();
    },
    onDelete: h ? () => { S.holdings = S.holdings.filter(x => x !== h); commit(); } : null,
  });
}

const CASH_KINDS = ['예수금', 'CMA', 'MMF', '파킹통장', '예금', '기타'];
function cashForm(c) {
  const base = c ? c.name.replace(/^달러 /, '') : '';
  const known = base !== '기타' && CASH_KINDS.includes(base);
  openForm({
    title: c ? `${c.name} 편집` : '현금 추가',
    values: c ? { ...c, kind: known ? base : '기타', customName: known ? '' : c.name } : {},
    init(form) {
      wireAccount(form);
      const box = $('[data-f=customName]', form), toggle = () => { box.hidden = form.kind.value !== '기타'; };
      form.kind.addEventListener('change', toggle);
      toggle();
    },
    fields: [
      ...accountFields(),
      [{ k: 'kind', label: '종류', type: 'select', def: '예수금', options: CASH_KINDS.map(x => [x, x]) }, { k: 'cur', label: '통화', type: 'select', def: 'KRW', options: [['KRW', '원화'], ['USD', '달러']] }],
      { k: 'customName', label: '이름', ph: '예: 비상금' },
      { k: 'amount', label: '잔액', type: 'number', req: true, hint: '잔액을 바꾸면 오늘 입출금으로 기록되어 수익률에서 제외됩니다.' },
    ],
    onSave(d) {
      const amount = +d.amount;
      const name = d.kind === '기타' ? d.customName.trim() : (d.cur === 'USD' ? `달러 ${d.kind}` : d.kind);
      if (!name) return '이름을 입력하세요.';
      const accountId = resolveAccount(d);
      if (!accountId) return '새 계좌 이름을 입력하세요.';
      if (S.cash.some(x => x !== c && x.accountId === accountId && x.name === name)) return `이 계좌에 ${name}이(가) 이미 있습니다. 해당 항목의 잔액을 수정하세요.`;
      if (c) {
        const delta = amount - +c.amount;
        if (delta) S.cashLog.push({ id: uid(), date: today(), cashId: c.id, delta });
        Object.assign(c, { accountId, name, kind: d.kind, cur: d.cur, amount });
      } else S.cash.push({ id: uid(), accountId, name, kind: d.kind, cur: d.cur, amount });
      commit();
    },
    onDelete: c ? () => { S.cash = S.cash.filter(x => x !== c); S.cashLog = S.cashLog.filter(l => l.cashId !== c.id); commit(); } : null,
  });
}

function tradeForm(pre = {}) {
  let formEl = null;
  openForm({
    title: pre.sym ? `${symName(pre.sym)} ${pre.side === 'sell' ? '매도' : '매수'}` : pre.fill ? `카톡 알림 확인${pre.fillLeft > 1 ? ` (${pre.fillLeft}건)` : ''}` : '거래 기록',
    ...(pre.fillDone ? { onDelete: pre.fillDone, deleteLabel: '버리기' } : {}),
    values: { date: today(), fx: nf(fxNow(), 2).replace(/,/g, ''), ...(pre.fill ? {} : pre) },
    init(form) {
      wireAccount(form);
      formEl = form;
      const usePaste = !pre.sym && wirePaste(form);
      if (pre.sym) setTimeout(() => form.qty.focus(), 50);
      const heldOf = () => S.holdings.find(x => x.sym === normSym(form.sym.value));
      let cashTouched = false;
      const pickCash = () => {
        if (cashTouched) return;
        // 같은 계좌·같은 통화 → 같은 계좌 → 다른 계좌 같은 통화 순서로 고르고, 예수금을 먼저 씁니다.
        const cur = heldOf()?.cur || form.cur.value, account = form.accountId.value;
        const rank = c => (c.accountId === account ? 0 : 2) + (c.cur === cur ? 0 : 1) - (/예수금/.test(c.name) ? 0.5 : 0);
        form.cashId.value = [...S.cash].sort((a, b) => rank(a) - rank(b))[0]?.id || '';
      };
      let feeTouched = false;
      const jpOn = () => isJp(normSym(form.sym.value)), wonOf = v => jpOn() ? v * (+form.fx.value || 0) / 100 : v;  // 일본 종목은 단가 엔화, 환율 칸은 100엔당 원
      const calcFee = () => {
        if (feeTouched) return;
        const amount = wonOf((+form.qty.value || 0) * (+form.price.value || 0)), cur = heldOf()?.cur || form.cur.value;
        const f = amount * feeRate(form.accountId.value, jpOn() ? 'USD' : cur);
        form.fee.value = !amount ? '' : cur === 'KRW' ? Math.round(f) : Math.round(f * 100) / 100;
      };
      const newOnly = [$('[data-f=name]', form), $('[data-f=style]', form), $('[data-f=kind]', form).closest('.dlg-two'), $('[data-f=cur]', form)];
      const refresh = () => {
        const isNew = !form.dataset.flow && !heldOf() && !!form.sym.value.trim() && !/[가-힣]/.test(form.sym.value);
        newOnly.forEach(el => { el.hidden = !isNew; });
        pickCash();
        calcFee();
      };
      form.fee.addEventListener('input', () => { feeTouched = true; });
      form.qty.addEventListener('input', calcFee);
      form.price.addEventListener('input', calcFee);
      form.cashId.addEventListener('change', () => { cashTouched = true; });
      form.accountId.addEventListener('change', () => { cashTouched = false; refresh(); });
      form.cur.addEventListener('change', refresh);
      wireSymbolSearch(form, { showHeld: true, onChange: refresh });
      refresh();
      // 간단하게: 수수료·환율·현금 계좌는 접어 두고, 금액 요약 한 줄만 보여 줍니다
      const feeRow = $('[data-f=fee]', form).closest('.dlg-two'), cashL = $('[data-f=cashId]', form);
      const sum = document.createElement('p'); sum.className = 'trade-sum';
      const more = document.createElement('details'); more.className = 'trade-more';
      more.innerHTML = '<summary>수수료·환율·현금 계좌 바꾸기</summary>';
      feeRow.before(sum); sum.after(more); more.append(feeRow, cashL);
      const fxL = $('[data-f=fx]', form), sumT = $('summary', more);
      let wasJp = false;
      const jpMode = () => {
        const jp = jpOn();
        if (jp) form.cur.value = 'KRW';
        if (jp === wasJp) return;
        wasJp = jp;
        $('.field-l', $('[data-f=price]', form)).textContent = jp ? '단가 (엔)' : '단가';
        $('.field-l', fxL).textContent = jp ? '환율 (100엔당 원)' : '환율';
        form.fx.value = nf(jp ? jpyNow() * 100 : fxNow(), 2).replace(/,/g, '');
        calcFee();
        if (jp && !jpyLive) refreshJpy().then(v => { if (v && jpOn()) { form.fx.value = nf(v * 100, 2).replace(/,/g, ''); calcFee(); upd(); } });
      };
      form.fx.addEventListener('input', calcFee);
      const upd = () => {
        jpMode();
        const usd = (heldOf()?.cur || form.cur.value) === 'USD', foreign = acctForeign(S.accounts.find(x => x.id === form.accountId.value));
        fxL.hidden = !(usd && foreign) && !jpOn();
        if (jpOn()) $('[data-f=cur]', form).hidden = true;
        sumT.textContent = fxL.hidden ? '수수료·현금 계좌 바꾸기' : '수수료·환율·현금 계좌 바꾸기';
        const q = +form.qty.value || 0, p = +form.price.value || 0, cur = heldOf()?.cur || form.cur.value, c = S.cash.find(x => x.id === form.cashId.value);
        sum.innerHTML = q && p ? `<b>${native(wonOf(q * p), cur)}</b> <span class="muted">${jpOn() ? `(¥${nf(q * p)}) ` : ''}· 수수료 ${native(+form.fee.value || 0, cur)}${c ? ` · ${esc(c.name)}에서 ${form.side.value === 'buy' ? '빠짐' : '들어옴'}` : ''}</span>` : '<span class="muted">수량·단가를 넣으면 금액이 나옵니다.</span>';
      };
      form.addEventListener('input', upd); form.addEventListener('change', upd); upd();
      // 입금·출금: 종목·수량·단가·수수료 대신 금액·현금 항목
      const flowRow = $('[data-f=flowAmt]', form).closest('.dlg-two'), qtyRow = $('[data-f=qty]', form).closest('.dlg-two'), symL = $('[data-f=sym]', form);
      const fill = () => {  // 고른 계좌의 현금 항목만(없으면 전체), 예수금 먼저
        const acc = form.accountId.value, list = S.cash.filter(c => c.accountId === acc), use = list.length ? list : S.cash, keep = form.flowCash.value;
        form.flowCash.innerHTML = use.map(c => `<option value="${esc(c.id)}">${esc(list.length ? c.name : `${accountName(c.accountId)} · ${c.name}`)}</option>`).join('');
        if (use.some(c => c.id === keep)) form.flowCash.value = keep;
        else { const dep = use.find(c => /예수금/.test(c.name)); if (dep) form.flowCash.value = dep.id; }
      };
      const mode = () => {
        const flow = /^(in|out|div|tax)$/.test(form.side.value);
        form.dataset.flow = flow ? '1' : '';
        flowRow.hidden = !flow;
        [symL, qtyRow, sum, more].forEach(el => { el.hidden = flow; });
        // 배당 입금: 종목(선택)을 고르면 배당 탭에서 그 종목 배당과 정확히 짝지음
        const taxOut = form.side.value === 'tax', divIn = form.side.value === 'div' || taxOut;
        if (divIn) symL.hidden = false;
        $('.field-l', symL).textContent = taxOut ? '종목 (선택 · 어느 종목 배당의 세금인지)' : divIn ? '종목 (선택 · 고르면 배당 탭에 정확히 반영)' : '종목';
        if (flow) newOnly.forEach(el => { el.hidden = true; }); else refresh();
        form.sym.required = form.qty.required = form.price.required = !flow;
        form.flowAmt.required = flow;
        form.note.placeholder = flow ? '예: 월급 입금' : '매매 이유';
        if (flow) fill();
        // 배당세는 대개 원화 예수금에서 빠짐
        if (taxOut) { const k = [...form.flowCash.options].map(o => S.cash.find(c => c.id === o.value)).filter(c => c?.cur === 'KRW').sort((a, b) => (/예수금/.test(b.name) ? 1 : 0) - (/예수금/.test(a.name) ? 1 : 0))[0]; if (k) form.flowCash.value = k.id; }
      };
      form.side.addEventListener('change', mode);
      form.accountId.addEventListener('change', () => { if (form.dataset.flow) mode(); });
      mode();
      if (usePaste && pre.fill) usePaste(pre.fill, pre.fillWhy);
    },
    fields: [
      [{ k: 'date', label: '날짜', type: 'date', req: true }, { k: 'side', label: '구분', type: 'select', options: pre.sym ? [['buy', '매수'], ['sell', '매도']] : [['buy', '매수'], ['sell', '매도'], ['in', '입금'], ['div', '배당 입금'], ['out', '출금'], ['tax', '배당세']] }],
      ...accountFields(),
      [{ k: 'flowAmt', label: '금액', type: 'number' }, { k: 'flowCash', label: '현금 항목', type: 'select', options: S.cash.map(c => [c.id, c.name]) }],
      { k: 'sym', label: '종목', req: true, ph: '이름·티커 검색' },
      { k: 'name', label: '이름 (신규 종목)', ph: '자동 입력' },
      { k: 'style', label: '성격', type: 'select', def: 'growth', options: [['growth', '성장주'], ['dividend', '배당주'], ['cash', '현금성 (단기채 등)']] },
      [{ k: 'kind', label: '종류', type: 'select', def: 'single', options: Object.entries(KIND) }, { k: 'sector', label: '섹터', type: 'select', def: '기타', options: STD_SECTORS.map(x => [x, stdSec(x)]), map: stdSecVal }],
      { k: 'cur', label: '통화', type: 'select', def: 'USD', options: [['USD', '달러'], ['KRW', '원화']] },
      [{ k: 'qty', label: '수량', type: 'number', req: true }, { k: 'price', label: '단가', type: 'number', req: true }],
      [{ k: 'fee', label: '수수료', type: 'number', ph: '자동 계산' }, { k: 'fx', label: '환율', type: 'number' }],
      { k: 'cashId', label: '현금 계좌 반영', type: 'select', def: '', options: [['', '반영 안 함'], ...S.cash.map(c => [c.id, `${accountName(c.accountId)} · ${c.name}`])] },
      { k: 'note', label: '메모 (선택)', ph: '매매 이유' },
    ],
    onSave(d) {
      // 구분에서 '배당 입금'을 고르면 입금으로 저장하고 일지에 배당으로 표시(이자는 카톡 알림으로만)
      const pick = d.side === 'div' || d.side === 'tax' ? d.side : '';
      if ((d.side === 'buy' || d.side === 'sell') && isJp(normSym(d.sym))) {
        const r = +d.fx / 100;
        if (!jpyOk(r)) return '엔 환율(100엔당 원)을 확인하세요. 예: 825';
        d = { ...d, cur: 'KRW', price: Math.round(+d.price * r * 100) / 100, fx: fxNow() };
      }
      if (pick === 'div' && fillMissingTax(formEl?.dataset.ord, +formEl?.dataset.tax, formEl?.dataset.sym)) { fillNotice('배당은 이미 있어서 빠진 배당세만 넣었습니다'); if (pre.fillDone) pre.fillDone(); return; }
      const msg = saveTrade(pick ? { ...d, side: pick === 'tax' ? 'out' : 'in', note: d.note.trim() || (pick === 'tax' ? '배당세' : '') } : { ...d, tax: formEl?.dataset.stax ?? '' }, { ord: formEl?.dataset.ord || '', kind: pick || (d.side === 'in' || d.side === 'out' ? formEl?.dataset.kind || '' : ''), sym: formEl?.dataset.sym || (pick && S.holdings.some(h => h.sym === normSym(formEl?.sym?.value || '')) ? normSym(formEl.sym.value) : '') });
      if (!msg && +formEl?.dataset.tax > 0 && pick === 'div') saveTax({ date: d.date, tax: +formEl.dataset.tax, sym: formEl.dataset.sym || '', ordTag: formEl.dataset.ord || '' }, resolveAccount(d) || d.accountId);
      if (!msg && pre.fillDone) pre.fillDone();
      return msg;
    },
  });
}

// 거래 기록 저장 (창에서, 또는 카톡 자동 반영에서). 문제가 있으면 이유를 돌려줍니다. auto면 묻지 않고 이유를 돌려줌
function saveTrade(d, meta = {}, auto = false) {
  if (d.side === 'in' || d.side === 'out') {
    if (!S.cash.length) return '현금 항목이 없습니다. 종목·현금 탭에서 현금(예수금 등)을 먼저 추가하세요.';
    const c = S.cash.find(x => x.id === d.flowCash), amt = +d.flowAmt;
    if (!c) return '현금 항목을 고르세요.';
    if (!(amt > 0)) return '금액을 입력하세요.';
    const ord = meta.ord || '';
    if (ord && S.cashLog.some(x => x.ord === ord)) return '이미 기록한 입출금입니다. (같은 알림)';
    const delta = d.side === 'out' ? -amt : amt;
    if (S.cashLog.some(x => x.date === d.date && x.cashId === c.id && Math.abs(+x.delta - delta) < 1e-9) && (auto || !confirm('같은 날 같은 금액 입출금이 이미 있습니다. 그래도 저장할까요?'))) return auto ? '같은 날 같은 거래가 이미 있음' : '저장하지 않았습니다.';
    c.amount = Math.round((+c.amount + delta) * 100) / 100;
    const kind = (d.side === 'in' && /^(div|int)$/.test(meta.kind || '')) || (d.side === 'out' && meta.kind === 'tax') ? meta.kind : '';
    S.cashLog.push({ id: uid(), at: Date.now(), date: d.date, cashId: c.id, delta, flow: true, ...(kind ? { kind } : {}), ...(kind && meta.sym ? { sym: meta.sym } : {}), note: d.note.trim(), ...(ord ? { ord } : {}) });
    commit();
    return;
  }
  const sym = normSym(d.sym);
  if (/[가-힣]/.test(sym)) return '검색 목록에서 종목을 골라 주세요.';
  const qty = +d.qty, price = +d.price, fee = +d.fee || 0, fx = +d.fx || fxNow();
  if (!(qty > 0)) return '수량을 확인하세요.';
  const known = S.holdings.find(x => x.sym === sym);
  if (d.side === 'sell' && !S.holdings.some(x => x.sym === sym && x.qty > 0)) return '보유 중인 종목만 매도할 수 있습니다.';
  const accountId = resolveAccount(d);
  if (!accountId) return '새 계좌 이름을 입력하세요.';
  if (d.side === 'buy' && isJp(sym) && !acctJp(S.accounts.find(x => x.id === accountId))) return JP_ONLY;
  if (!acctForeign(S.accounts.find(x => x.id === accountId)) && (known?.cur || d.cur) === 'USD' && !isKr(sym)) return '이 계좌는 해외 주식을 거래하지 않는 계좌입니다. 계좌를 확인하세요.';
  // 중복 저장 막기
  const ord = meta.ord || '';
  if (ord && S.trades.some(x => x.ord === ord)) return '이미 기록한 체결입니다. (같은 체결 알림)';
  const same = S.trades.find(x => x.date === d.date && x.accountId === accountId && x.side === d.side && x.sym === sym && +x.qty === qty && Math.abs(+x.price - price) < 1e-9);
  if (same && (auto || !confirm('같은 날 같은 계좌·종목·수량·단가 거래가 이미 있습니다. 그래도 저장할까요?'))) return auto ? '같은 날 같은 거래가 이미 있음' : '저장하지 않았습니다.';
  let h = S.holdings.find(x => x.sym === sym && x.accountId === accountId);
  if (d.side === 'sell' && (!h || qty > h.qty + 1e-9)) return `이 계좌의 보유 수량(${h ? h.qty : 0})보다 많이 팔 수 없습니다.`;
  if (!h) {
    const base = known || { sym, name: d.name.trim() || sym, style: d.style, role: 'core', kind: d.kind, sector: d.sector, cur: d.cur, manualPrice: 0, manualDps: 0, manualMonths: '' };
    h = { ...base, id: uid(), accountId, qty: 0, avg: 0, avgFx: fx, since: '' };
    S.holdings.push(h);
  }
  const applied = { holdingId: h.id, qtyDelta: d.side === 'buy' ? qty : -qty, prevAvg: h.avg, prevAvgFx: h.avgFx, cashId: d.cashId || '', cashDelta: 0 };
  let realized = 0, stax = 0;
  if (d.side === 'buy') {
    const nq = h.qty + qty;
    h.avgFx = (h.qty * (h.avgFx || fx) + qty * fx) / nq;
    h.avg = (h.qty * h.avg + qty * price + fee) / nq;
    h.qty = nq;
  } else {
    // 국내 개별주는 거래세를 뺌(알림에 적힌 세금이 있으면 그 금액)
    stax = krSellTaxed(h) ? (d.tax !== '' && d.tax != null && +d.tax >= 0 ? +d.tax : Math.floor(qty * price * krSellTaxRate(d.date))) : 0;
    realized = (price - h.avg) * qty - fee - stax;
    h.qty -= qty;
  }
  if (d.cashId) {
    const c = S.cash.find(x => x.id === d.cashId);
    const flow = (d.side === 'buy' ? -1 : 1) * (qty * price) - fee - stax;
    const inCash = c.cur === h.cur ? flow : c.cur === 'KRW' ? flow * fx : flow / fx;
    c.amount = +c.amount + inCash; applied.cashDelta = inCash;
  }
  S.trades.push({ id: uid(), at: Date.now(), accountId, date: d.date, side: d.side, sym: h.sym, cur: h.cur, qty, price, fee, fx, note: d.note.trim(), realized, ...(stax ? { tax: stax } : {}), applied, ...(ord ? { ord } : {}) });
  commit();
  refreshLive();
}

/* ---------- 거래 기록 편하게 ---------- */
// 종목 편집 창 맨 위 버튼: 종목·계좌·현재가를 채운 거래 기록을 엽니다
function tradeQuick(h) {
  const p = priceOf(h), price = p ? isJp(h.sym) ? (jpyNow() ? Math.round(p / jpyNow()) : '') : (h.cur === 'KRW' ? Math.round(p) : Math.round(p * 100) / 100) : '';
  const pre = side => esc(JSON.stringify({ sym: h.sym, accountId: h.accountId, side, price }));
  return `<div class="trade-quick"><button type="button" class="btn buy" data-trade="${pre('buy')}">매수</button><button type="button" class="btn sell" data-trade="${pre('sell')}" ${h.qty > 0 ? '' : 'disabled'}>매도</button></div>`;
}
/* 체결 알림 글에서 거래 내용을 뽑습니다. 이 기기 안에서만 읽고, 원문은 어디에도 저장하거나 보내지 않습니다.
   FILL-BEGIN ~ FILL-END 부분은 화면·저장 데이터를 쓰지 않는 순수 코드라, 안드로이드 앱도 이 부분만 떼어 카톡 알림을 읽습니다. */
/* FILL-BEGIN */
// ctx: { today: 'YYYY-MM-DD', held: [{ sym, name, qty }], names: [{ sym, ko }], known: sym => bool, sender: '보낸 곳 이름' }
const PfFill = (() => {
  // 짧은 구분값(되돌릴 수 없음): 계좌 끝자리를 그대로 저장하지 않기 위해 사용
  const fp = str => { let h = 0x811c9dc5; for (const ch of str) { h ^= ch.codePointAt(0); h = Math.imul(h, 0x01000193) >>> 0; } return 't:' + h.toString(16).padStart(8, '0'); };
  const key = s => String(s).toLowerCase().replace(/[\s·.,&()\-]/g, '');
  const kr = s => /^\d[0-9A-Z]{5}$/.test(s);
  const num = x => +String(x).replace(/,/g, '');
  // 괄호 속 티커: 괄호가 있는 첫 줄에서 맨 뒤 것. 주식 종류·환헤지·거래소 표시((ADR)·(H)·(NYSE) 등)는 티커가 아님. (USD)는 다른 게 없을 때만(실제 티커이기도 함)
  const NOT_TICK = /^(H|UH|ADR|ADS|GDR|DR|ETF|ETN|REIT|NYSE|NASDAQ|AMEX|KRX|US|USA|KRW)$/;
  const parenTick = x => {
    let usd = '';
    for (const l of String(x || '').split('\n')) {
      const w = [...l.matchAll(/\(([A-Z][A-Z.\-]{0,6})\)/g)].map(m => m[1].replace(/\.$/, '')).filter(v => !NOT_TICK.test(v));
      const hit = w.filter(v => v !== 'USD').pop();
      if (hit) return hit;
      if (w.length) usd = 'USD';
    }
    return usd;
  };
  // 펀드 이름 끝의 '증권상장지수투자신탁·증권자투자신탁'은 증권사가 아님(…머니마켓액티브증권상장지수투자신탁[채권])
  const BROKER = /([가-힣A-Za-z]{1,10}(?:증권|투자증권|금융투자))(?!\s*(?:상장|자?투자신탁|모투자신탁))/;
  // 공개 종목 목록에서 글에 든 이름 찾기(다른 이름 안에 든 짧은 이름은 빼고 가장 긴 것)
  const nameHit = (k, names) => {
    let hits = names.filter(n => n.ko && /[가-힣]/.test(n.ko) && key(n.ko).length >= 3 && k.includes(key(n.ko)));
    hits = hits.filter(n => !hits.some(o => o !== n && key(o.ko).length > key(n.ko).length && key(o.ko).includes(key(n.ko))));
    if (!hits.length) return null;
    hits.sort((a, b) => b.ko.length - a.ko.length);
    return { sym: hits[0].sym, multi: new Set(hits.map(n => n.sym)).size > 1 };
  };
  // 영어 종목명(단어 순서가 달라도): '투자종목·종목명' 줄의 영어 단어가 모두 든 이름 중, 군더더기 단어가 가장 적은 것.
  // 보유 종목이 하나만 걸리면 그것. 비슷한 게 여럿이면(예: Bull/Bear) 확실하지 않음으로 두고 후보만 남김
  const STOP = /^(ETF|INC|CORP|CORPORATION|CO|LTD|PLC|THE|SHARES|USD|KRW|NV|SA|AG|HOLDING|HOLDINGS|TRUST|FUND|ADR|COM|LP|SERIES|\d)$/;
  const tk = x => String(x || '').toUpperCase().match(/[A-Z0-9&]+/g) || [];
  const enHit = (line, names, held) => {
    const all = tk(line), toks = all.filter(w => !STOP.test(w)), want = new Set(all);
    if (!toks.length || (toks.length === 1 && toks[0].length < 4)) return null;
    // 레버리지 표기: 알림은 '2X·3X'로 오지만 공식 이름은 'Ultra·UltraPro'(ProShares)인 경우가 있어 바꿔서도 찾음.
    // BULL은 군더더기로 세지 않음(알림에 BEAR·SHORT·INVERSE가 없으면 정방향으로 봄)
    const lev = toks.find(w => /^\d+X$/.test(w)), rest = toks.filter(w => w !== lev);
    const tries = [toks];
    if (lev) { const u = { '2X': 'ULTRA', '3X': 'ULTRAPRO' }[lev]; if (u) tries.push([...rest, u]); if (rest.length) tries.push(rest); }
    let found = [];
    for (const tw of tries) {
      const ok = new Set([...want, ...tw, 'BULL']);
      for (const n of names) for (const nm of [n.en, n.ko]) {
        if (!nm || /[가-힣]/.test(nm)) continue;
        const nt = tk(nm), set = new Set(nt);
        if (!tw.every(w => set.has(w))) continue;
        found.push({ sym: n.sym, extra: nt.filter(w => !ok.has(w) && !STOP.test(w) && !/^\d+X$/.test(w)).length });
        break;
      }
      if (found.length) break;
    }
    if (!found.length) return null;
    const mine = found.filter(x => held.some(h => h.sym === x.sym));
    if (mine.length === 1) return { sym: mine[0].sym, held: true };
    found.sort((x, y) => x.extra - y.extra);
    const best = found[0], tie = found.filter(x => x.extra === best.extra).length > 1;
    return { sym: best.sym, sure: !tie && (best.extra === 0 || found.length === 1), cands: [...new Set(found.map(x => x.sym))].slice(0, 6) };
  };
  // 한글 종목명(예: '알파벳 A', '버크셔 해서웨이 B'): 줄의 단어가 모두 든 이름 중 군더더기가 가장 적은 것.
  // 끝의 A·B·C 한 글자는 'Class A' 같은 주식 종류로 봄. 보유 종목 우선, 비슷한 게 여럿이면 후보만
  const koHit = (line, names, held) => {
    if (!/[가-힣]/.test(line)) return null;
    const ws = String(line).toUpperCase().split(/[\s·,()\/]+/).filter(Boolean);
    const lk = key(line).toUpperCase();
    const found = [];
    for (const n of names) {
      const nm = n.ko;
      if (!nm || !/[가-힣]/.test(nm)) continue;
      const nk = key(nm).toUpperCase(), nt = nm.toUpperCase().split(/[\s·,()\/]+/).filter(Boolean);
      const ok = ws.every(w => /[가-힣]/.test(w) ? nk.includes(key(w).toUpperCase()) : nt.includes(w));
      // 반대로 이름 단어가 모두 줄에 든 경우(메타 → '메타 플랫폼스'): 줄에 남는 단어 수만큼 군더더기
      if (!ok) { if (nt.length && nt.some(w => /[가-힣]{2,}/.test(w)) && nt.every(w => ws.includes(w))) found.push({ sym: n.sym, extra: ws.length - nt.length }); continue; }
      // 우선주는 줄에 '우선주'가 없으면 멀리 둠
      const extra = nt.filter(w => w !== 'CLASS' && !STOP.test(w) && !(/[가-힣]/.test(w) ? lk.includes(key(w).toUpperCase()) : ws.includes(w))).length + (/우선주/.test(nm) && !/우선/.test(line) ? 2 : 0);
      found.push({ sym: n.sym, extra });
    }
    if (!found.length) return null;
    const mine = found.filter(x => held.some(h => h.sym === x.sym));
    if (mine.length === 1) return { sym: mine[0].sym, held: true };
    found.sort((x, y) => x.extra - y.extra);
    const best = found[0], tie = found.filter(x => x.extra === best.extra).length > 1;
    // 군더더기 0개, 또는 1개인데 다음 후보보다 확실히 적을 때(팔란티어 → 팔란티어 테크놀로지스)만 확실
    return { sym: best.sym, sure: !tie && (best.extra === 0 || (best.extra === 1 && (found[1]?.extra ?? 9) >= 2)), cands: [...new Set(found.map(x => x.sym))].slice(0, 6) };
  };
  // 종목 줄이 보유·공개 목록 이름과 똑같으면 그 종목(TIGER 200 에너지화학을 TIGER 200으로 읽지 않게). 같은 이름이 여럿이면 보유한 것, 없으면 넘어감
  const sameName = (line, names, held) => {
    const k = key(line);
    if (k.length < 2) return '';
    const own = [...new Set(held.filter(h => h.sym && h.name && key(h.name) === k).map(h => h.sym))];
    if (own.length === 1) return own[0];
    const all = [...new Set(names.filter(n => (n.ko && key(n.ko) === k) || (n.en && key(n.en) === k)).map(n => n.sym))];
    const mine = all.filter(x => held.some(h => h.sym === x));
    return all.length === 1 ? all[0] : mine.length === 1 ? mine[0] : '';
  };
  // 삼성증권 배당금 입금 알림: 머리말과 '항목 : 값' 줄, '○○(티커) 종목의 …' 문장만 남기고 안내문은 모두 버림
  // 항목 줄이 2개가 안 되거나 금액 항목이 없으면(문장으로만 온 알림) 원래 글 그대로
  const onlyItems = raw => {
    if (!/(?:배당금?|분배금|배정금|권리)[^\n:：]{0,12}(?:입금|지급)/.test(raw)) return raw;
    const ls = raw.replace(/[ \t]*(?=▶|\[배당 계산)/g, '\n').split('\n').filter(l => l.trim());
    const item = l => /^[\s\-▶•·*○■□]*[가-힣A-Za-z][^:：\n]{0,24}[:：]\s*\S/.test(l);
    const its = ls.filter(item);
    if (its.length < 2 || !its.some(l => /금액|배당금|분배금|배정금/.test(l) && /\d/.test(l))) return raw;
    return ls.filter((l, i) => i === 0 || item(l) || /\)\s*종목의/.test(l)).join('\n');
  };
  // 외화 배당 알림 속 원화 배당세: '10,250 원'과 'KRW(원화) 10,250' 둘 다. 합계·국내세금 줄이 있으면 그것, 소득세·지방소득세만 따로 있으면 더함
  const wonTax = text => {
    const rows = [];
    for (const l of text.split('\n')) {
      if (!/소득세|주민세|세금|세액|원천\s*징수/.test(l) || /세전|세후|미수|연체/.test(l)) continue;
      const m = l.match(/(?:KRW|₩|￦)\s*(?:\([^)\n]*\))?\s*[:：]?\s*(\d[\d,]*)(?![\d,]*\.\d)/i) || l.match(/(?<![\d.,])(\d[\d,]*)\s*(?:원(?!화)|KRW)/);
      if (m) rows.push({ v: num(m[1]), sum: /합계|총/.test(l), local: /지방|주민세/.test(l), inc: /소득세/.test(l) && !/지방/.test(l) });
    }
    if (!rows.length) return null;
    const whole = rows.find(r => r.sum) || rows.find(r => !r.local && !r.inc);
    if (whole) return whole.v;
    return (rows.find(r => r.inc)?.v || 0) + (rows.find(r => r.local)?.v || 0);
  };
  // 엔화 글(일본 주식): 금액 표시만 USD로 바꿔 달러 글과 똑같이 읽은 뒤 통화를 JPY로 되돌림. 4자리 코드는 도쿄 종목(코드.T)
  function read(raw, ctx = {}) {
    raw = String(raw);
    const yen = /(?:JPY|¥|￥|엔화)[ \t]*[:：]?[ \t]*\d|\d[ \t]*(?:JPY|엔(?![가-힣]))/i.test(raw);
    if (!yen) return read0(raw, ctx);
    const r = read0(raw.replace(/(?:JPY|¥|￥|엔화)([ \t]*[:：]?[ \t]*)(?=\d)/gi, 'USD$1').replace(/(\d)[ \t]*(?:JPY|엔(?![가-힣]))/gi, '$1 USD'), ctx);
    if (r.cur === 'USD') r.cur = 'JPY';
    const line = (raw.match(/종목[^:：\n]{0,6}[:：]\s*([^\n]+)/g) || []).join('\n');
    const code = (line.match(/(?:^|[^0-9A-Z.,])([1-9][0-9][0-9A-Z][0-9A-Z])(?:\.T)?(?![0-9A-Z.,])/) || raw.match(/\(([1-9][0-9][0-9A-Z][0-9A-Z])(?:\.T)?\)/) || [])[1];
    if (code && (!r.sym || !/\.T$/.test(r.sym))) { r.sym = code + '.T'; r.symBy = 'code'; delete r.cands; }
    return r;
  }
  function read0(raw, ctx = {}) {
    // ※ 안내 문구·바로 가기 주소 줄은 뺌('매수 등으로', '취소될 수 있습니다' 같은 말에 속지 않게)
    raw = String(raw).split(/\r?\n/).filter(l => !/^\s*※/.test(l) && !/https?:\/\//.test(l)).join('\n');
    // 알림에서 줄이 한 줄로 붙어 오면('… - 종목코드 : SCHD - 체결가격 : …') 항목마다 다시 줄을 나눔
    raw = raw.replace(/[ \t\u00a0]+-[ \t\u00a0]+(?=[가-힣A-Za-z()][^:：\n]{0,15}[:：])/g, '\n- ');
    // 삼성증권만: 아래 안내문(… 주식 매수 등으로 … 취소될 수 …)이 붙어 와도 버리고 필요한 항목만 남김
    if (/^\s*\[?삼성증권/.test(raw) || /삼성증권/.test(ctx.sender || '')) raw = onlyItems(raw.replace(/※[^\n]*/g, ' '));
    const today = ctx.today, held = ctx.held || [], names = ctx.names || [];
    const known = ctx.known || (s => names.some(n => n.sym === s));
    let m;
    // 계좌번호·가린 번호·전화번호·시각은 먼저 지워 숫자로 읽지 않게 합니다
    let t = raw.replace(/\d{2,}(?:-\d{2,}){1,3}/g, ' ').replace(/[*＊]{2,}[\d*＊-]*/g, ' ').replace(/\b\d{1,2}:\d{2}(?::\d{2})?\b/g, ' ');
    const out = {};
    m = raw.match(/\[([^\]\n]{1,20}?(?:증권|투자증권|금융투자))\]/) || raw.match(BROKER);
    if (m) out.broker = m[1].trim();
    if (!out.broker && /(구매|판매)\s*성공/.test(raw)) out.broker = '토스증권';
    if (!out.broker && ctx.sender && (m = String(ctx.sender).match(BROKER))) out.broker = m[1].trim();
    // 가려진 계좌번호에서 보이는 끝자리 모양(예: **12-3)만 읽어 구분값으로 바꿈. 숫자는 남기지 않음
    const acctField = (raw.match(/계좌\s*번호\s*[:：][ \t]*([*＊\d\- \t]+)/) || [])[1] || '';   // 줄을 넘지 않게(다음 줄 '- 종목명'까지 먹지 않게)
    let tail = (acctField.trim().match(/(\d[\d-]*)$/) || [])[1];
    if (!tail) tail = (raw.match(/(?:^|\s)[*＊]{3,}-?(\d+-\d+)(?=\s|$)/) || [])[1];   // 가린 번호만 적힌 글(******12-34)
    if (out.broker && tail) out.acctTag = fp(out.broker + '|' + tail);
    // 자동 반영 판단용: 주문 접수·정정·취소, 인증번호, 광고는 skip / 체결 확정 글은 done
    out.skip = /인증\s*번호|접수|정정|취소|거부|거절|미체결|실패|\(광고\)/.test(raw);
    // 적립식·자동매수 등록·변경·해지 안내(체결 아님)도 버림
    if (/(적립식|자동\s*매수|모으기)[^\n]*(변경|등록|신청|해지|해제|중지|만기)|(변경|등록|해지)\s*안내|투자\s*기간\s*[:：]/.test(raw) && !/체결\s*(되었|완료|안내|수량|단가)/.test(raw)) out.skip = true;
    out.done = /체결|성공/.test(raw) && !/미체결/.test(raw);
    // 수수료는 따로 읽고, 결제·주문번호·문의·주문수량 줄은 빼고 읽습니다
    m = t.match(/수수료[^:：\n\d]*[:：]?\s*(?:\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)(?![\d.,]*\s*%)/i);   // '수수료: 106원'·'수수료 106원' (수수료율 %는 빼고)
    if (m) out.fee = num(m[1]);
    m = t.match(/(?:제세금|거래세|세금)[^:：\n\d]*[:：]?\s*(\d[\d,]*)(?![\d.,]*\s*%)/);
    if (m) out.stax = num(m[1]);
    // 입금·출금 알림 (매수·매도·체결 말이 없을 때)
    // 배당소득세만 따로 빠져나가는 알림(예: 원화 예수금에서 출금) → 세금 출금(kind tax)
    const taxOnly = /소득세|원천\s*징수|세금|세액/.test(t) && /출금|징수|차감|납부/.test(t) && !/입금|지급|세후|세전|실\s*수령/.test(t);
    if ((taxOnly || /배당금|분배금|이자|배정금|권리\s*입금/.test(t)) && !/매수|매도|구매|판매|체결|주문/.test(t)) {
      out.kind = taxOnly ? 'tax' : /이자/.test(t) && !/배당|분배/.test(t) ? 'int' : 'div';
      if (out.kind !== 'int') {
        // 증권사 이름(미래에셋증권 등)이 종목으로 잡히지 않게 빼고 찾음
        const tt = t.replace(/\[[^\]\n]*\]/g, ' ').replace(new RegExp(BROKER.source, 'g'), ' '), kk = key(tt);
        const nl = (raw.match(/(?:종목\s*명|종목)\s*(?:\([^)\n]*\))?\s*[:：]\s*([^\n]+)/) || raw.match(/(?:^|[,\n])\s*([^,\n]+?\))\s*종목의/) || [])[1] || '';   // '종목명(종목코드) :' 도, 없으면 '○○(XLU) 종목의 현금배당…' 문장
        const tick = x => (x.match(/(?<![A-Z&])\b[A-Z][A-Z.]{0,5}\b(?!&)/g) || []).find(w => !/^(USD|KRW|ETF|CMA|ISA|IRP|US|NYSE|NASDAQ|AMEX|KRX|DR|RP|ADR|ADS|GDR)$/.test(w) && known(w));
        const eh = nl && enHit(nl, names, held);
        const own = held.filter(h => h.qty > 0 && h.sym), pt = parenTick(nl), kc = (nl.match(/\(A?(\d[0-9A-Z]{5})\)/) || [])[1];
        const inText = h => new RegExp(`(^|[^A-Z&])${h.sym.replace('.', '\\.')}([^A-Z&]|$)`).test(tt);   // S&P의 S, AT&T의 T는 티커가 아님
        const plain = h => h.sym.length >= 2 && h.sym !== 'USD';
        out.sym = (pt && (held.some(h => h.sym === pt) || known(pt) || (pt.length >= 2 && /USD|달러|\$/.test(t))) ? pt : '')   // 종목 줄 괄호 속 티커를 가장 먼저 믿음
          || (kc && kr(kc) ? kc : '')                                                         // 종목 줄 괄호 속 국내 코드
          || sameName(nl, names, held)                                                        // 종목 줄이 목록 이름과 똑같음
          || (own.find(h => plain(h) && inText(h))
            || own.filter(h => h.name && key(h.name).length >= 2 && kk.includes(key(h.name))).sort((x, y) => key(y.name).length - key(x.name).length)[0]   // 이름이 겹치면 가장 긴 것
            || own.find(h => !plain(h) && inText(h)))?.sym
          || ((x => x && (held.some(h => h.sym === x) || known(x) || x.length >= 2) ? x : '')(pt))   // 종목 줄 괄호 속 티커(… S&P 500 (SPYM))
          || (nl.trim().match(/^[A-Z][A-Z.]{0,5}$/) && known(nl.trim()) ? nl.trim() : '')   // 종목 줄이 티커 하나(SGOV)
          || (eh && (eh.held || eh.sure) ? eh.sym : '')                                     // 종목 줄의 영어 이름
          || nameHit(kk, names)?.sym || (nl ? '' : tick(tt)) || undefined;                  // 한글 이름, 글 속 티커
      }
    }
    if ((out.kind || /입금|출금/.test(t)) && !/매수|매도|구매|판매|체결|주문/.test(t)) {
      out.flow = out.kind === 'tax' ? 'out' : out.kind ? 'in' : /출금|인출|송금/.test(t) && !/입금/.test(t.replace(/입금\s*계좌/g, '')) ? 'out' : 'in';
      const lines = t.split(/\r?\n/).filter(l => !/잔액|잔고|가능|문의|채널|마케팅/.test(l)).join('\n').replace(/(20\d{2})\s*[.\-/년]\s*(\d{1,2})\s*[.\-/월]\s*(\d{1,2})\s*일?/g, ' ');
      m = (out.kind === 'tax' ? lines.match(/(?:소득세|세금|세액|원천\s*징수)[^\d$\n]*?(\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)?/i) : null)
        || lines.match(/(?:세후|실\s*지급|실\s*수령)[^\d$\n]*?(\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)?/i)
        || (out.kind ? lines.match(/(?:배정|분배|배당)\s*금액[^\d$\n]*?(\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)?/i) : null)   // '배정금액(세전) : 9,792원'
        || lines.match(/(?:입금|출금|이체|지급)\s*(?:금액|액)?\s*[:：]?\s*(\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)?/i)
        || (out.kind ? lines.match(/(?:배당금|분배금|이자)\s*(?:금액|액)?\s*[:：]?\s*(\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)?/i) : null);
      // 금액 이름표가 없으면(알림이 중간에 잘려 온 경우 등) 잔고수량 × 주당 금액
      const perSh = !m && out.kind === 'div' && t.match(/주당\s*(?:배정금|배당금|분배금|배당)?[^\d$\n]*?(\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)?/i), shQ = perSh && t.match(/(?:잔고|보유|기준일)?\s*수량[^\d\n]*(\d[\d,]*(?:\.\d+)?)\s*주/);
      if (perSh && shQ) m = [0, perSh[1], String(Math.round(num(perSh[2]) * num(shQ[1]) * 100) / 100), perSh[3]];
      const money = m ? [num(m[2]), m[1] || m[3] || ''] : (() => { const v = [...lines.matchAll(/(\$|USD|US\$)\s*(\d[\d,]*(?:\.\d+)?)|(\d[\d,]*(?:\.\d+)?)\s*(원|달러|USD)/gi)].map(x => [num(x[2] || x[3]), x[1] || x[4]]).sort((a, b) => b[0] - a[0]); return v[0] || [0, '']; })();
      if (money[0] > 0) out.amount = money[0];
      out.cur = /\$|USD|달러/i.test(money[1] || '') || (out.kind !== 'tax' && /USD|달러|외화/.test(lines)) || (!money[1] && out.kind === 'div' && /해외\s*주식/.test(raw)) ? 'USD' : 'KRW';
      // 달러 배당인데 세금은 원화로 따로 빠지는 증권사: 세금 줄의 원화 금액을 같이 기록
      if (out.kind === 'div' && out.cur === 'USD') { const w = wonTax(lines); if (w != null) out.tax = w; }
      // 날짜가 여럿이면(기준일·배당락일·지급일) '지급·입금' 줄의 날짜, 없으면 오늘을 넘지 않는 가장 늦은 날짜
      const ds = raw.split(/\r?\n/).flatMap(l => [...l.matchAll(/(20\d{2})\s*[.\-/년]\s*(\d{1,2})\s*[.\-/월]\s*(\d{1,2})/g)].map(x => ({ d: `${x[1]}-${x[2].padStart(2, '0')}-${x[3].padStart(2, '0')}`, pay: /지급|입금/.test(l) && !/기준|락/.test(l), base: /기준|락/.test(l) })));
      const okd = ds.filter(x => !x.base && (!today || x.d <= today));   // 기준일·배당락일만 있으면 알림 받은 날
      m = (ds.find(x => x.pay) || okd.sort((a, b) => b.d.localeCompare(a.d))[0] || {}).d;
      if (m) out.date = m;
      // 기준일·배당락일('기준일자 : 26/12/14')은 입금일이 아니므로 빼고 찾음(알림이 '일시' 앞에서 잘려 온 경우)
      else if ((m = lines.replace(/(?:기준|락)\s*일자?\s*[:：]?\s*\d{1,4}\s*[.\-/년월]\s*\d{1,2}(?:\s*[.\-/월]\s*\d{1,2})?\s*일?/g, ' ').match(/(?<![\d.])(\d{1,2})\s*(?:\/|월\s*)(\d{1,2})(?![\d/])\s*일?/))) { const y = +today.slice(0, 4), dd = `${y}-${m[1].padStart(2, '0')}-${m[2].padStart(2, '0')}`; out.date = dd > today ? `${y - 1}${dd.slice(4)}` : dd; }
      const tm = (raw.match(/\b(\d{1,2}:\d{2})(?::\d{2})?\b/) || [])[1] || '';
      if (!out.date && today && out.kind) out.date = today;   // 날짜가 없는 배당·분배금 알림(미래에셋 권리 입금)은 받은 날
      if (out.amount) out.ordTag = fp(['f', out.broker || '', out.date || '', tm, out.flow, out.amount].join('|'));
      return out;
    }
    t = t.split(/\r?\n/).filter(l => !/결제|주문\s*번호|문의|수수료|제세금|거래세|세금|주문\s*수량|채널|마케팅/.test(l)).join('\n');
    if (/매도|판매|sell/i.test(t)) out.side = 'sell'; else if (/매수|구매|buy/i.test(t)) out.side = 'buy';
    m = t.match(/(20\d{2})\s*[.\-/년]\s*(\d{1,2})\s*[.\-/월]\s*(\d{1,2})/);
    if (m) out.date = `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
    else if ((m = t.match(/(?<![\d.])(\d{1,2})\s*(?:\/|월\s*)(\d{1,2})(?![\d/])\s*일?/))) {
      const y = +today.slice(0, 4), d = `${y}-${m[1].padStart(2, '0')}-${m[2].padStart(2, '0')}`;
      out.date = d > today ? `${y - 1}${d.slice(4)}` : d;
    }
    if (out.date) t = t.replace(m[0], ' ');
    m = t.match(/체결\s*수량\s*[:：]?\s*(\d[\d,]*(?:\.\d+)?)/) || t.match(/(?:체결\s*)?수량\s*[:：]?\s*(\d[\d,]*(?:\.\d+)?)/) || t.match(/(\d[\d,]*(?:\.\d+)?)\s*주(?![가-힣])/);
    if (m) out.qty = num(m[1]);
    m = t.match(/(?:체결\s*)?(?:단가|가격|체결가|평균가|평단)\s*[:：]?\s*(?:\$|USD|US\$)?\s*(\d[\d,]*(?:\.\d+)?)/i);
    if (m) out.price = num(m[1]);
    else {  // 이름표가 없으면 원·$ 금액 중 가장 작은 값(총액보다 단가가 작음)
      const vals = [...t.matchAll(/(?:\$|USD|US\$)\s*(\d[\d,]*(?:\.\d+)?)|(\d[\d,]*(?:\.\d+)?)\s*(?:원|달러|USD)/gi)].map(x => num(x[1] || x[2])).filter(v => v > 0 && v !== out.qty);
      if (vals.length) out.price = Math.min(...vals);
    }
    if (/\$|USD|달러/i.test(t)) out.cur = 'USD'; else if (/원/.test(t)) out.cur = 'KRW';
    // 종목: 6자리 코드 → 보유 종목 이름·티커 → 공개 종목 목록 이름 (symBy: 어떻게 찾았는지)
    // 증권사 이름(머리말 [삼성증권] 등)은 종목으로 읽지 않음. '종목' 줄의 이름은 그대로(삼성증권 주식을 산 경우)
    const k = key(t.split('\n').map(l => /종목/.test(l) ? l : l.replace(/\[[^\]\n]*\]/g, ' ').replace(new RegExp(BROKER.source, 'g'), ' ')).join('\n'));
    m = t.match(/종목\s*코드\s*[:：]\s*A?([0-9A-Z][0-9A-Z.\-]{0,6})/);
    if (m) { out.sym = m[1].replace(/\.$/, ''); out.symBy = 'code'; }
    // 소수점 수량(예: 4.382072주)의 소수 부분을 종목 코드로 읽지 않게 앞뒤에 점·숫자가 붙은 건 뺌
    m = !out.sym && t.match(/(?:^|[^\d.])A?(\d[0-9A-Z]{5})(?![\d.])/);
    if (m && kr(m[1])) { out.sym = m[1]; out.symBy = 'code'; }
    if (!out.sym && (m = parenTick(t))) { out.sym = m; out.symBy = 'paren'; }  // 브로드컴(AVGO), 국내 ETF의 (H)·(UH)는 환헤지 표시라 뺌
    if (!out.sym) {
      const words = new Set((t.match(/\b[A-Z][A-Z.]{0,5}\b/g) || []).filter(w => !/^(USD|KRW|ETF|US|NYSE|NASDAQ|AMEX|KRX|INC|CORP|LTD|PLC|CLASS|ADR|ADS|GDR|TRUST|FUND|DAILY|BULL|BEAR|SERIES|YEAR|BOND)$/.test(w)));
      const byWord = held.find(h => h.sym && words.has(h.sym));
      // 숫자뿐인 이름(예: 382072)은 수량·금액 숫자와 겹치므로 이름으로 찾지 않음
      const byName = held.filter(h => h.sym && h.name && /[가-힣A-Za-z]/.test(h.name) && key(h.name).length >= 2 && k.includes(key(h.name))).sort((a, b) => b.name.length - a.name.length)[0];
      const nmLine = (raw.match(/(?:투자\s*종목|종목\s*명|종목)\s*(?:\([^)\n]*\))?\s*[:：]\s*([^\n]+)/) || [])[1] || '';
      let eh;
      const same = sameName(nmLine, names, held);
      if (same) { out.sym = same; out.symBy = 'name'; }
      else if (byWord || byName) { out.sym = (byWord || byName).sym; out.symBy = 'held'; }
      else if ((eh = koHit(nmLine, names, held) || enHit(nmLine, names, held))) { out.sym = eh.sym; out.symBy = eh.held ? 'held' : eh.sure ? 'name' : 'guess'; if (!eh.held && !eh.sure) out.cands = eh.cands; }
      else {
        const hit = nameHit(k, names), w = [...words].find(x => known(x));
        if (hit) { out.sym = hit.sym; out.symBy = hit.multi ? 'guess' : 'name'; }
        // 한글 이름 줄에 붙은 'A' 같은 한 글자는 티커로 보지 않음(알파벳 A → 애질런트 A로 잘못 읽던 문제)
        else if (w && w.length >= 2 && !/[가-힣]/.test(nmLine)) { out.sym = w; out.symBy = 'word'; }
        else if (words.size === 1 && [...words][0].length >= 2 && !/[가-힣]/.test(nmLine)) { out.sym = [...words][0]; out.symBy = 'guess'; }
      }
    }
    const ord = (raw.match(/주문\s*번호\s*[:：]\s*(\d{3,})/) || [])[1];
    if (ord && out.qty && out.price) out.ordTag = fp(['o', out.broker || '', ord, out.qty, out.price].join('|'));
    return out;
  }
  return { read, fp };
})();
/* FILL-END */
const fillCtx = () => ({ today: today(), held: S.holdings.filter(h => h.sym).map(h => ({ sym: h.sym, name: h.name, qty: h.qty })), names: nameIndex, known: s => nameBySym.has(s) || !!M?.s?.[s] });
async function parseFill(raw) {
  await loadNames();
  const r = PfFill.read(raw, fillCtx());
  if (r.cur === 'JPY' && !jpyNow()) await refreshJpy();
  return r;
}
function wirePaste(form) {
  const box = document.createElement('label');
  box.className = 'paste-box';
  box.innerHTML = `<span class="field-l">카톡 알림 붙여넣기 <span class="muted">(선택)</span></span><span class="paste-row"><textarea rows="1" autocomplete="off" spellcheck="false" placeholder="카톡 체결·입출금 문자"></textarea><button type="button" class="btn paste-btn">붙여넣기</button></span><div class="hint" data-pr>이 기기 안에서만 읽고 저장하지 않습니다.</div>`;
  $('h3', form).after(box);
  const ta = $('textarea', box), msg = $('[data-pr]', box);
  let broker = '';
  // 저장할 때 이 증권사 카톡은 이 계좌라고 기억(다음부터 자동 선택). 계좌번호는 쓰지 않고 증권사 이름만.
  form.addEventListener('submit', () => {
    if (!broker) return;
    const acc = S.accounts.find(x => x.id === form.accountId.value);
    if (!acc || kakaoOf(acc).includes(broker)) return;
    // 다른 계좌에서 같은 열쇠는 빼고, 이 계좌에는 더함(체결·배당 알림처럼 계좌 표시가 다른 글도 모두 기억)
    S.accounts.forEach(x => { if (x.kakao === broker) delete x.kakao; if (x.kakaoMore) { x.kakaoMore = x.kakaoMore.filter(k => k !== broker); if (!x.kakaoMore.length) delete x.kakaoMore; } });
    if (!acc.kakao) acc.kakao = broker; else acc.kakaoMore = [...(acc.kakaoMore || []), broker].slice(-8);
  }, true);
  // [붙여넣기]: 누를 때만 클립보드를 한 번 읽어 위 칸에 넣습니다(폰 안에서만 처리, 저장 안 함)
  $('.paste-btn', box).addEventListener('click', async e => {
    e.preventDefault();
    try {
      const text = NATIVE?.clip ? (NATIVE.clip() || '') : await navigator.clipboard.readText();
      if (!text.trim()) { msg.textContent = '복사된 글이 없습니다. 카카오톡에서 체결 메시지를 먼저 복사하세요.'; return; }
      ta.value = text; ta.dispatchEvent(new Event('input'));
    } catch { msg.textContent = '클립보드를 읽지 못했습니다. 위 칸을 길게 눌러 붙여넣기 해 주세요.'; ta.focus(); }
  });
  // 읽은 결과로 창 채우기 (붙여넣기, 또는 앱이 카톡 알림에서 읽어 온 '확인 필요' 건)
  const use = (r, why = '') => {
    broker = fillTradeForm(form, r, msg);
    if (why) msg.innerHTML = `<b class="warn-t">확인 필요: ${esc(why)}</b><br>${msg.innerHTML}`;
  };
  let timer = 0;
  ta.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(async () => {
    const text = ta.value.trim();
    if (!text) return;
    const r = await parseFill(text);
    ta.value = '';  // 원문은 바로 지웁니다
    use(r);
  }, 150); });
  return use;
}
// 계좌가 기억한 카톡 열쇠(증권사 이름 또는 계좌 끝자리 구분값) 모두
const kakaoOf = a => [a.kakao, ...(a.kakaoMore || [])].filter(Boolean);
const accByKakao = tag => (tag && S.accounts.find(x => kakaoOf(x).includes(tag))) || null;
// 엔화로 온 알림 금액을 지금 환율로 원화로 바꿉니다(매수·매도 창은 엔화 그대로 받으므로 자동 저장 때만)
function yenToWon(r) {
  if (r.cur !== 'JPY') return r;
  const k = jpyNow(), w = v => v > 0 && k ? Math.round(v * k * 100) / 100 : undefined, won = v => v > 0 && k ? Math.round(v * k) : undefined;
  return { ...r, cur: 'KRW', yen: true, amount: won(r.amount), price: w(r.price), fee: r.fee != null ? won(r.fee) || 0 : r.fee };
}
// 읽은 결과(r)를 거래 기록 창에 채우고, 계좌 기억에 쓸 열쇠(구분값 또는 증권사 이름)를 돌려줍니다
function fillTradeForm(form, r, msg) {
  if (r.flow) r = yenToWon(r);
  const broker = r.acctTag || r.broker || '';
  if (r.flow) {
    form.side.value = r.kind === 'div' ? 'div' : r.flow; form.side.dispatchEvent(new Event('change', { bubbles: true }));
    const byBroker = accByKakao(broker);
    if (byBroker && form.accountId.value !== byBroker.id) { form.accountId.value = byBroker.id; form.accountId.dispatchEvent(new Event('change', { bubbles: true })); }
    const opts = [...form.flowCash.options].map(o => S.cash.find(c => c.id === o.value)).filter(Boolean);
    const hit = opts.filter(c => c.cur === (r.cur || 'KRW')).sort((a, b) => (/예수금/.test(b.name) ? 1 : 0) - (/예수금/.test(a.name) ? 1 : 0))[0];
    if (hit) form.flowCash.value = hit.id;
    if (r.date) form.date.value = r.date;
    if (r.amount) form.flowAmt.value = r.amount;
    form.dataset.ord = r.ordTag || '';
    form.dataset.kind = r.kind || '';
    form.dataset.tax = r.kind === 'div' && r.tax > 0 ? r.tax : '';
    form.dataset.sym = r.sym || '';
    if (r.kind) form.note.value = fillNote(r);
    form.flowAmt.dispatchEvent(new Event('input', { bubbles: true }));
    const got = [r.broker, r.kind === 'div' ? '배당 입금' : r.kind === 'int' ? '이자 입금' : r.kind === 'tax' ? '배당세 출금' : r.flow === 'in' ? '입금' : '출금', /div|tax/.test(r.kind || '') && r.sym && symName(r.sym), r.amount && native(r.amount, r.cur || 'KRW'), r.kind === 'div' && r.tax > 0 && `원화 배당세 ${native(r.tax, 'KRW')} 함께 출금`, r.date && r.date.slice(5).replace('-', '/')].filter(Boolean);
    msg.innerHTML = `<b>읽음:</b> ${esc(got.join(' · '))}${r.amount ? ' · 확인 후 저장하세요' : ' <span class="warn-t">· 금액은 직접 넣어 주세요</span>'}`;
    return broker;
  }
  if (r.side) form.side.value = r.side;
  // 계좌: 이 증권사로 마지막에 저장한 계좌 → 없으면 이 종목을 가진 계좌가 하나뿐일 때
  const byBroker = accByKakao(broker);
  const holders = r.sym ? [...new Set(S.holdings.filter(h => h.sym === r.sym && h.qty > 0).map(h => h.accountId))] : [];
  const pick = byBroker?.id || (holders.length === 1 ? holders[0] : '');
  if (pick && form.accountId.value !== pick) { form.accountId.value = pick; form.accountId.dispatchEvent(new Event('change', { bubbles: true })); }
  if (r.date) form.date.value = r.date;
  if (r.sym) { form.sym.value = r.sym; if (r.cur && !S.holdings.some(h => h.sym === r.sym)) form.cur.value = r.cur; form.sym.dispatchEvent(new Event('blur')); }
  if (r.qty) form.qty.value = r.qty;
  if (r.price) form.price.value = r.price;
  form.qty.dispatchEvent(new Event('input', { bubbles: true }));
  if (r.fee) { form.fee.value = r.fee; form.fee.dispatchEvent(new Event('input', { bubbles: true })); }
  form.dataset.ord = r.ordTag || '';
  form.dataset.stax = r.stax != null ? r.stax : '';
  const got = [r.broker, r.side && (r.side === 'buy' ? '매수' : '매도'), r.sym && (byNameSym(r.sym) ? (S.holdings.find(h => h.sym === r.sym)?.name || nameBySym.get(r.sym)?.ko || r.sym) : r.sym), r.qty && `${r.qty.toLocaleString('ko-KR')}주`, r.price && r.price.toLocaleString('ko-KR', { maximumFractionDigits: 4 }), r.date && r.date.slice(5).replace('-', '/')].filter(Boolean);
  const miss = [!r.side && '구분', !r.sym && '종목', !r.qty && '수량', !r.price && '단가'].filter(Boolean);
  msg.innerHTML = `<b>읽음:</b> ${esc(got.join(' · ') || '없음')}${miss.length ? ` <span class="warn-t">· ${esc(miss.join('·'))}은 직접 넣어 주세요</span>` : ' · 확인 후 저장하세요'}`;
  return broker;
}
const fillNote = r => r.kind === 'div' ? `배당${r.sym ? ' ' + symName(r.sym) : ''}` : r.kind === 'int' ? '이자' : r.kind === 'tax' ? `배당세${r.sym ? ' ' + symName(r.sym) : ''}` : '';

/* ---------- 안드로이드 앱: 증권사 카톡 알림 자동 반영 ----------
   앱이 증권사 카톡 알림만 읽어 결과(종목·수량·단가·금액·날짜·계좌 구분값)만 잠깐 보관합니다(원문은 보관 안 함).
   잠금을 풀면 여기서 받아, 값이 모두 확실한 건 바로 저장하고 애매한 건 채워진 거래 기록 창으로 띄웁니다. */
const NATIVE = window.PfNative || null;
let fillBusy = false;
const fillSeen = new Set();
const nativeJson = (fn, def) => { try { return JSON.parse(NATIVE[fn]() || '') ?? def; } catch { return def; } };
function fillNotice(text) {
  let el = $('#kakao-toast');
  if (!el) { el = document.createElement('div'); el.id = 'kakao-toast'; el.setAttribute('role', 'status'); document.body.append(el); }
  el.textContent = text; el.classList.add('on');
  clearTimeout(el._t); el._t = setTimeout(() => el.classList.remove('on'), 4000);
}
// 달러 배당 알림 속 원화 배당세 → 그 계좌 원화 예수금에서 세금 출금(kind tax)
// 같은 세금이 배당 알림과 세금 출금 알림 두 곳에 적혀 와도 한 번만: 같은 계좌·같은 금액·앞뒤 3일(종목을 둘 다 알면 같은 종목)
const taxSaved = (accountId, amt, date, sym) => S.cashLog.some(l => l.kind === 'tax' && S.cash.find(c => c.id === l.cashId)?.accountId === accountId && Math.abs(+l.delta + amt) < 0.5 && Math.abs(Date.parse(l.date) - Date.parse(date)) <= 3 * 864e5 && (!l.sym || !sym || l.sym === sym));
function saveTax(r, accountId) {
  if (taxSaved(accountId, r.tax, r.date, r.sym)) return '';
  const list = S.cash.filter(c => c.accountId === accountId && c.cur === 'KRW');
  let c = list.find(x => /예수금/.test(x.name)) || list[0];
  // 원화 현금 항목이 없는 계좌: 세금이 조용히 빠지지 않게 원화 예수금을 만들어 넣음(증권사에서도 원화 미수로 잡힘)
  if (!c) { c = { id: uid(), accountId, name: '예수금', kind: '예수금', cur: 'KRW', amount: 0 }; S.cash.push(c); }
  return saveTrade({ side: 'out', date: r.date, accountId, flowCash: c.id, flowAmt: String(r.tax), note: `배당세${r.sym ? ' ' + symName(r.sym) : ''}` }, { ord: r.ordTag ? r.ordTag + 't' : '', kind: 'tax', sym: r.sym || '' }, true);
}
// 자동 저장. 저장하면 '', 이미 있는 건 'dup', 못 하면 이유(→ 확인 필요)
// 배당은 이미 있는데 원화 배당세만 빠진 경우(세금을 못 읽던 때 저장된 알림): 세금만 채움. 채웠으면 true
function fillMissingTax(ord, tax, sym) {
  const l = ord && tax > 0 && S.cashLog.find(x => x.ord === ord && x.kind === 'div'), acc = l && S.cash.find(c => c.id === l.cashId)?.accountId;
  if (!acc || S.cashLog.some(x => x.ord === ord + 't') || taxSaved(acc, tax, l.date, l.sym || sym)) return false;
  return !saveTax({ date: l.date, tax, sym: l.sym || sym || '', ordTag: ord }, acc);
}
function autoFill(r) {
  if (r.ordTag && (S.trades.some(x => x.ord === r.ordTag) || S.cashLog.some(x => x.ord === r.ordTag))) return fillMissingTax(r.ordTag, r.tax, r.sym) ? '' : 'dup';
  if (r.skip) return '주문 접수·정정·취소 글일 수 있음';
  const tag = r.acctTag || r.broker || '', acc = accByKakao(tag);
  if (!acc) return `${r.broker || '증권사'} 계좌를 아직 모름 · 한 번 저장하면 다음부터 자동`;
  if (!r.date) return '날짜를 읽지 못함';
  if (r.cur === 'JPY') { if (!jpyNow()) return '엔화 환율을 아직 받지 못함'; r = yenToWon(r); }
  else if (isJp(r.sym) && !r.flow) return '일본 종목인데 엔화 금액인지 확실하지 않음';
  if (r.flow) {
    if (!(r.amount > 0)) return '금액을 읽지 못함';
    if (r.kind === 'tax' && r.cur !== 'USD' && taxSaved(acc.id, r.amount, r.date, r.sym)) return 'dup';
    const list = S.cash.filter(c => c.accountId === acc.id && c.cur === (r.cur || 'KRW'));
    const c = list.find(x => /예수금/.test(x.name)) || (list.length === 1 ? list[0] : null);
    if (!c) return '넣을 현금 항목(예수금)이 이 계좌에 없음';
    const why = saveTrade({ side: r.flow, date: r.date, accountId: acc.id, flowCash: c.id, flowAmt: String(r.amount), note: fillNote(r) }, { ord: r.ordTag, kind: r.kind, sym: r.sym || '' }, true) || '';
    if (!why && r.tax > 0) saveTax(r, acc.id);
    return why;
  }
  if (!r.done) return '체결 알림인지 확실하지 않음';
  const miss = [!r.side && '구분', !r.sym && '종목', !(r.qty > 0) && '수량', !(r.price > 0) && '단가'].filter(Boolean);
  if (miss.length) return `${miss.join('·')}을 읽지 못함`;
  if (!['code', 'paren', 'held', 'name', 'word'].includes(r.symBy)) return '종목이 확실하지 않음';
  const known = S.holdings.find(h => h.sym === r.sym);
  if (!known) return '처음 사는 종목 · 성격·종류를 골라 주세요';
  if (r.cur && known.cur !== r.cur) return '통화가 보유 종목과 다름';
  const p = priceOf(known);
  if (p > 0 && Math.abs(r.price / p - 1) > 0.4) return '단가가 현재가와 많이 다름';
  // 수수료·현금 계좌는 거래 기록 창과 같은 방식으로 고릅니다
  const cur = known.cur, amount = r.qty * r.price, f = amount * feeRate(acc.id, isJp(r.sym) ? 'USD' : cur);
  const fee = r.fee != null ? r.fee : cur === 'KRW' ? Math.round(f) : Math.round(f * 100) / 100;
  const rank = c => (c.accountId === acc.id ? 0 : 2) + (c.cur === cur ? 0 : 1) - (/예수금/.test(c.name) ? 0.5 : 0);
  const cashId = [...S.cash].sort((a, b) => rank(a) - rank(b))[0]?.id || '';
  return saveTrade({ side: r.side, date: r.date, accountId: acc.id, sym: r.sym, cur, qty: String(r.qty), price: String(r.price), fee: String(fee), fx: String(Math.round(fxNow() * 100) / 100), cashId, note: '', name: '', style: known.style, kind: known.kind, sector: known.sector, tax: r.stax != null ? String(r.stax) : '' }, { ord: r.ordTag }, true) || '';
}
// 앱은 보유 종목을 모른 채 읽으므로, 후보(같은 단어가 든 종목 여럿) 중 보유한 게 하나면 그 종목으로
function pickHeld(r) {
  if (!Array.isArray(r.cands) || S.holdings.some(h => h.sym === r.sym && h.qty > 0)) return;
  const mine = r.cands.filter(x => S.holdings.some(h => h.sym === x && h.qty > 0));
  if (mine.length === 1) { r.sym = mine[0]; r.symBy = 'held'; }
}
async function pullFills() {
  if (!NATIVE || !S || fillBusy) return;
  const list = nativeJson('peek', []);
  if (!Array.isArray(list) || !list.length) return;
  fillBusy = true;
  try {
    await loadNames();
    if (!jpyNow() && list.some(it => it.r?.cur === 'JPY')) await refreshJpy();
    const done = [], review = [];
    let saved = 0;
    for (const it of list) {
      let why;
      try { pickHeld(it.r || {}); why = autoFill(it.r || {}); } catch { why = '자동 저장 중 문제'; }
      if (why === 'dup' || (it.r?.skip && !it.r?.done)) done.push(it.id);   // 같은 알림·체결 아닌 안내(접수·적립식 변경 등)는 조용히 버림
      else if (!why) { done.push(it.id); saved++; }
      else review.push({ ...it, why });
    }
    if (done.length) NATIVE.ack(JSON.stringify(done));
    if (saved) fillNotice(`카톡 알림 ${saved}건 자동 반영${review.length ? ` · 확인 필요 ${review.length}건` : ''}`);
    const next = review.find(x => !fillSeen.has(x.id));
    if (next && !$('#dlg').open) {
      fillSeen.add(next.id);
      tradeForm({ fill: next.r, fillWhy: next.why, fillLeft: review.length, fillDone: () => { NATIVE.ack(JSON.stringify([next.id])); setTimeout(pullFills, 300); } });
    }
  } finally { fillBusy = false; }
}
if (NATIVE) window.pfFillPing = () => { if (!document.hidden) pullFills(); };
function fillCard() {
  if (!NATIVE) return '';
  const st = nativeJson('status', {}) || {};
  return `<section class="card"><div class="card-head"><h2>카톡 자동 반영</h2><span class="badge ${st.on ? 'good' : 'warn'}">${st.on ? '✓ 켜짐' : '● 꺼짐'}</span></div>
      <p class="small muted" style="margin-bottom:8px">증권사 카톡 알림만 읽어 체결·입출금·배당을 기록합니다. 다른 알림은 읽자마자 버리고, 알림 원문은 저장하지 않습니다.</p>
      <p class="small" style="margin-bottom:12px">오늘 읽은 증권사 알림 <b>${+st.today || 0}건</b> · 확인 기다림 <b>${+st.wait || 0}건</b></p>
      <div class="controls"><button class="btn${st.on ? '' : ' primary'}" data-act="fillAccess">알림 접근 설정</button>${+st.wait ? '<button class="btn primary" data-act="fillPull">지금 반영</button>' : ''}</div></section>`;
}

/* 배당 탭: 한 달의 전체 배당 종목 팝업 */
function divMonthPopup(month) {
  const scope = divScopeOf(S.ui.divScope), m = divActual(scope).months[month - 1], d = $('#dlg'), y = divYearNow();
  const scopeName = DIV_NAME[scope];
  const miss = m.items.some(i => i.miss);
  // 날짜순: 받은 배당은 받은 날, 나머지는 배당락일(모르면 그 달 끝)
  const dt = i => i.got ? i.paidD : i.day ? `${y}-${i.day.replace('/', '-')}` : `${y}-${String(month).padStart(2, '0')}-31`;
  const list = [...m.items].sort((a, b) => dt(a).localeCompare(dt(b)) || b.krw - a.krw);
  const row = i => {
    const when = i.got ? i.paid : i.day ? `${+i.day.slice(0, 2)}/${+i.day.slice(3)}` : '—';
    // 간단히: 받음 · 지급 예정 · 예상 (앱 쓰기 전 지난 배당은 받음, 들어왔어야 하는데 기록 없으면 미확인)
    const tag = i.miss ? '<span class="miss-t">미확인</span>' : i.pend ? '지급 예정' : i.got || i.past ? '받음' : '예상';
    // 예상: 배당락일(작년 같은 달 기준이라 '경')과 받으려면 사야 하는 날(배당락 전 영업일, 주말만 건너뜀)
    const buyBy = d => { let t = addDays(d, -1); while ([0, 6].includes(new Date(t + 'T12:00:00').getDay())) t = addDays(t, -1); return `${+t.slice(5, 7)}/${+t.slice(8)}`; };
    const sub = !i.got && !i.past && i.day ? `${buyBy(dt(i))}까지 매수` : '';
    return `<li class="${i.got || (i.past && !i.pend) ? '' : 'est-i'}${!i.h.sym && i.recs ? ' click' : ''}"${!i.h.sym && i.recs ? ` data-act="editFlow" data-v="${esc(i.recs[0])}"` : ''}${!i.got && !i.past && i.day ? ` title="예상 배당락일 ${esc(when)} · 그 전 영업일까지 사면 배당을 받습니다"` : ''}><span class="dp-d"><b>${esc(when)}</b><small>${tag}</small></span><span class="n"><b>${esc(i.h.sym ? dispName(i.h.sym, i.h.name) : '배당 (종목 미지정)')}</b>${!i.h.sym && i.recs ? '<span class="sub need-t">눌러서 종목 지정</span>' : sub ? `<span class="sub">${sub}</span>` : ''}</span><span class="num">${money(i.krw)}<span class="sub">${m.krw ? (i.krw / m.krw * 100).toFixed(0) : 0}%</span></span></li>`;
  };
  d.innerHTML = `<div class="dlg-form div-pop"><h3>${y !== +today().slice(0, 4) ? y + '년 ' : ''}${month}월 배당 <span class="muted small">${esc(scopeName)} · ${m.items.length}종목</span></h3>
    <div class="dp-total num">${money(m.krw)}</div>
    ${divSplit(scopeParts(scope), k => divActual(k).months[month - 1].krw)}
    <ul class="dp-list">${list.map(row).join('')}</ul>
    ${miss ? '<p class="small muted">미확인: 들어왔어야 하는데 입금 기록이 없습니다.</p>' : ''}
    <div class="dlg-actions"><button type="button" class="btn primary" data-close>닫기</button></div></div>`;
  $('[data-close]', d).onclick = () => d.close();
  d.showModal();
}

/* 평가손익·이번 달 실현: 수익 큰 종목과 손실 큰 종목 */
function plPopup(kind) {
  const d = $('#dlg'), fx = fxNow(), ym = today().slice(0, 7);
  let items = [], title, sub;
  if (kind === 'real') {
    const m = new Map();
    for (const t of S.trades) {
      if (!t.realized || !String(t.date).startsWith(ym)) continue;
      const v = toKrw(+t.realized, t.cur, t.fx), gross = toKrw((+t.qty || 0) * (+t.price || 0) - (+t.fee || 0) - (+t.tax || 0), t.cur, t.fx);
      const o = m.get(t.sym) || { sym: t.sym, v: 0, cost: 0, n: 0, acc: new Set() };
      o.v += v; o.cost += gross - v; o.n++; o.acc.add(S.accounts.find(x => x.id === t.accountId)?.name || '');
      m.set(t.sym, o);
    }
    items = [...m.values()].map(o => {
      const h = S.holdings.find(x => x.sym === o.sym);
      return { name: dispName(o.sym, h?.name || symName(o.sym)), sub0: `매도 ${o.n}회${o.acc.size ? ' · ' + [...o.acc].filter(Boolean).join('·') : ''}`, v: o.v, p: o.cost > 0 ? o.v / o.cost : null };
    });
    title = `${+ym.slice(5)}월 실현`; sub = `${S.trades.filter(t => t.realized && String(t.date).startsWith(ym)).length}건`;
  } else {
    items = summary().rows.filter(r => r.h.style !== 'cash' || r.pnlK).map(r => {
      const cost = S.ui.cur === 'USD' ? r.costU * fx : r.costK;
      return { name: dispName(r.h.sym, r.h.name), sub: byNameSym(r.h.sym) ? '' : (r.h.name || ''), v: r.pnlK, p: cost > 0 ? r.pnlK / cost : null };
    });
    title = '평가손익'; sub = `보유 ${items.length}종목`;
  }
  const total = items.reduce((t, x) => t + x.v, 0), gain = items.filter(x => x.v > 0).sort((a, b) => b.v - a.v), loss = items.filter(x => x.v < 0).sort((a, b) => a.v - b.v);
  const gSum = gain.reduce((t, x) => t + x.v, 0), lSum = loss.reduce((t, x) => t + x.v, 0);
  const li = x => `<li><span class="n">${esc(x.name)}</span><span class="v ${dir(x.v)}">${signedMoney(x.v)}</span><span class="p ${dir(x.v)}">${x.p == null ? '' : pct(x.p, 1)}</span></li>`;
  const part = (h, list) => list.length ? `<div class="pl-h">${h}</div><ul class="pl-list">${list.slice(0, 5).map(li).join('')}</ul>` : '';
  d.innerHTML = `<div class="dlg-form pl-pop"><div class="pl-top"><h3>${title}</h3><b class="num">${signedMoney(total)}</b></div>
    ${items.length ? `<div class="pl-sum"><span>수익 <b class="up">${signedMoney(gSum)}</b></span><span>손실 <b class="down">${signedMoney(lSum)}</b></span></div>${part('수익 큰 순', gain)}${part('손실 큰 순', loss)}` : `<p class="muted">${kind === 'real' ? '이번 달 매도 기록이 없습니다.' : '보유 종목이 없습니다.'}</p>`}
    <div class="dlg-actions"><button type="button" class="btn primary" data-close>닫기</button></div></div>`;
  $('[data-close]', d).onclick = () => d.close();
  d.showModal();
}

// 종목 없이 들어온 배당·배당세: 메모에 보유 종목 이름(또는 코드)이 있으면 그 종목으로 채움(같은 통화, 같은 계좌 먼저, 가장 긴 이름)
function divSymGuess(l) {
  const c = S.cash.find(x => x.id === l.cashId), note = String(l.note || '');
  if (!c || !note) return '';
  const k = x => String(x || '').toLowerCase().replace(/[\s·.,&()\-]/g, ''), nk = k(note);
  let best = '', bl = 0;
  for (const h of S.holdings) {
    if (!h.sym || h.cur !== c.cur) continue;
    for (const nm of [h.sym, h.name, symName(h.sym)]) {
      const w = k(nm); if (w.length < 2 || !nk.includes(w)) continue;
      const score = w.length + (h.accountId === c.accountId ? 0.5 : 0);
      if (score > bl) { bl = score; best = h.sym; }
    }
  }
  return best;
}
function fillDivSyms() {
  for (const l of S.cashLog || []) if ((l.kind === 'div' || l.kind === 'tax') && !l.sym) { const g = divSymGuess(l); if (g) l.sym = g; }
}
// [2,3,4,5,9] → "2~5·9" (연속 3개 이상만 묶음)
function monthRuns(ms) {
  const a = [...new Set(ms.map(Number))].sort((x, y) => x - y), out = [];
  for (let i = 0; i < a.length;) { let j = i; while (j + 1 < a.length && a[j + 1] === a[j] + 1) j++; out.push(j - i >= 2 ? `${a[i]}~${a[j]}` : a.slice(i, j + 1).join('·')); i = j + 1; }
  return out.join('·');
}
let logQ = '';
// 일지 검색: 목록 칸만 새로 그림(검색 칸은 손대지 않음)
function refreshLogList() {
  const keep = after; after = [];
  const t = document.createElement('template'); t.innerHTML = pages.log();
  after = keep;
  const nl = t.content.querySelector('#logList'), ol = $('#logList');
  if (nl && ol) ol.replaceWith(nl);
}   // 일지 검색어(저장 안 함)
/* 일지 입출금 고치기: 날짜·금액·메모(배당·배당세는 종목도). 금액을 바꾸면 차이만큼 현금 잔액도 맞춥니다. */
function flowEditForm(l, tried = false) {
  const c = S.cash.find(x => x.id === l.cashId);
  if (!c) return;
  const inn = +l.delta > 0, withSym = l.kind === 'div' || l.kind === 'tax';
  const kindName = l.kind === 'div' ? '배당 입금' : l.kind === 'int' ? '이자 입금' : l.kind === 'tax' ? '배당세' : inn ? '입금' : '출금';
  // 계좌(현금 항목)는 같은 통화끼리만 옮김. 종목 목록은 고른 계좌 종목(없으면 같은 통화 전체)
  const cashes = S.cash.filter(x => x.cur === c.cur);
  const same = h => h.sym && h.cur === c.cur;
  const symsFor = acc => { const here = S.holdings.filter(h => same(h) && h.accountId === acc), list = [...new Map((here.length ? here : S.holdings.filter(same)).map(h => [h.sym, h])).values()]; if (l.sym && !list.some(h => h.sym === l.sym)) list.unshift({ sym: l.sym, name: symName(l.sym) }); return list; };
  const syms = symsFor(c.accountId);
  const symLabel = h => byNameSym(h.sym) ? symName(h.sym) : `${h.sym}${h.name && h.name !== h.sym ? ' · ' + h.name : ''}`;
  // 국내 종목 이름이 아직 없으면 종목명 목록을 받은 뒤 다시 엶(코드 대신 이름으로 보이게)
  if (withSym && !tried && !nameBySym.size && syms.some(h => byNameSym(h.sym) && symName(h.sym) === h.sym)) { loadNames().then(() => flowEditForm(l, true)); return; }
  openForm({
    title: `${kindName} 고치기`,
    values: { date: l.date, amt: Math.abs(+l.delta), cashId: c.id, sym: l.sym || (withSym ? divSymGuess(l) : ''), note: l.note || '' },
    fields: [
      [{ k: 'date', label: inn ? '받은 날' : '날짜', type: 'date', req: true }, { k: 'amt', label: `금액 (${c.cur === 'USD' ? '달러' : '원'})`, type: 'number', req: true }],
      { k: 'cashId', label: '계좌', type: 'select', options: cashes.map(x => [x.id, `${accountName(x.accountId)} · ${x.name}`]) },
      ...(withSym ? [{ k: 'sym', label: '종목', type: 'select', options: [['', '종목 없음'], ...syms.map(h => [h.sym, symLabel(h)])] }] : []),
      { k: 'note', label: '메모 (선택)' },
    ],
    onSave(d) {
      const amt = +d.amt;
      if (!(amt > 0)) return '금액을 확인하세요.';
      const nd = (inn ? 1 : -1) * amt, nc = S.cash.find(x => x.id === d.cashId) || c;
      // 옛 현금에서 빼고 새 현금에 더함(같은 현금이면 차이만)
      c.amount = Math.round((+c.amount - +l.delta) * 100) / 100;
      nc.amount = Math.round((+nc.amount + nd) * 100) / 100;
      l.delta = nd; l.cashId = nc.id;
      l.date = d.date; l.note = d.note.trim();
      if (withSym) { if (d.sym) l.sym = d.sym; else delete l.sym; }
      commit();
    },
    init(form) {
      if (!withSym) return;
      form.cashId.addEventListener('change', () => {
        const acc = S.cash.find(x => x.id === form.cashId.value)?.accountId, cur = form.sym.value, list = symsFor(acc);
        form.sym.innerHTML = [['', '종목 없음'], ...list.map(h => [h.sym, symLabel(h)])].map(([v, t]) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(t)}</option>`).join('');
      });
    },
  });
}

/* 일지 매매 고치기: 날짜·메모는 언제나. 수량·단가·수수료·환율·계좌·종목은 그 종목의 마지막 거래일 때만
   (안에서 취소 → 새 값으로 다시 기록을 한 번에, 안 되면 그대로 되돌림). 앞 거래를 바꾸면 뒤 거래 평단이 틀어지기 때문입니다. */
function tradeEditForm(t) {
  const h0 = S.holdings.find(x => x.id === t.applied?.holdingId);
  const last = !!h0 && S.trades.filter(x => x.applied?.holdingId === t.applied.holdingId).at(-1) === t;
  const usd = t.cur === 'USD';
  const syms = [...new Map(S.holdings.filter(h => h.sym && h.cur === t.cur).map(h => [h.sym, h])).values()];
  openForm({
    title: `${t.side === 'buy' ? '매수' : '매도'} 고치기`,
    head: last ? '' : '<p class="small muted" style="margin:0 0 8px">이 종목은 뒤에 거래가 더 있어서 날짜·메모만 고칠 수 있습니다. 수량·단가를 고치려면 뒤 거래부터 취소하세요.</p>',
    values: { date: t.date, accountId: t.accountId, sym: t.sym, qty: t.qty, price: t.price, fee: t.fee || 0, fx: t.fx, note: t.note || '' },
    fields: [
      { k: 'date', label: '날짜', type: 'date', req: true },
      ...(last ? [
        [{ k: 'accountId', label: '계좌', type: 'select', options: S.accounts.map(a => [a.id, a.name]) }, { k: 'sym', label: '종목', type: 'select', options: syms.map(h => [h.sym, dispName(h.sym, h.name)]) }],
        [{ k: 'qty', label: '수량', type: 'number', req: true }, { k: 'price', label: '단가', type: 'number', req: true }],
        [{ k: 'fee', label: '수수료', type: 'number' }, ...(usd ? [{ k: 'fx', label: '환율', type: 'number' }] : [])],
      ] : []),
      { k: 'note', label: '메모 (선택)' },
    ],
    onSave(d) {
      const core = last && (d.accountId !== t.accountId || d.sym !== t.sym || +d.qty !== +t.qty || +d.price !== +t.price || +(d.fee || 0) !== +(t.fee || 0) || (usd && +d.fx !== +t.fx));
      if (!core) { t.date = d.date; t.note = d.note.trim(); commit(); return; }
      const snap = JSON.stringify(S), keep = { id: t.id, at: t.at };
      // 계좌를 바꾸면 현금도 새 계좌의 같은 통화 현금(예수금 먼저)으로
      let cashId = t.applied.cashId || '';
      const oc = S.cash.find(x => x.id === cashId);
      if (oc && oc.accountId !== d.accountId) { const list = S.cash.filter(x => x.accountId === d.accountId && x.cur === oc.cur); cashId = (list.find(x => /예수금/.test(x.name)) || list[0])?.id || ''; }
      const sameNums = +d.qty === +t.qty && +d.price === +t.price;
      undoTrade(t);
      const msg = saveTrade({ side: t.side, date: d.date, accountId: d.accountId, sym: d.sym, cur: t.cur, name: '', qty: String(d.qty), price: String(d.price), fee: String(d.fee || 0), fx: String(usd ? d.fx : t.fx), cashId, note: d.note, tax: sameNums && t.tax != null ? t.tax : '' }, { ord: t.ord || '' }, true);
      if (msg) { S = JSON.parse(snap); return msg; }
      const nt = S.trades.at(-1); nt.id = keep.id; nt.at = keep.at;
      commit();
    },
  });
}

function noteForm(n) {
  openForm({
    title: n ? '메모 수정' : '메모 쓰기',
    values: n || { date: today() },
    fields: [
      [{ k: 'date', label: '날짜', type: 'date', req: true }, { k: 'sym', label: '종목 (선택)', ph: 'NVDA' }],
      { k: 'text', label: '내용', type: 'textarea', req: true },
    ],
    onSave(d) {
      const item = { date: d.date, sym: normSym(d.sym), text: d.text.trim() };
      if (n) Object.assign(n, item); else S.notes.push({ id: uid(), at: Date.now(), ...item });
      commit();
    },
    onDelete: n ? () => { S.notes = S.notes.filter(x => x !== n); commit(); } : null,
  });
}

function undoTrade(t) {
  const h = S.holdings.find(x => x.id === t.applied.holdingId);
  if (h) { h.qty -= t.applied.qtyDelta; if (t.side === 'buy') { h.avg = t.applied.prevAvg; h.avgFx = t.applied.prevAvgFx; } }
  const c = S.cash.find(x => x.id === t.applied.cashId);
  if (c) c.amount = +c.amount - t.applied.cashDelta;
  S.trades = S.trades.filter(x => x !== t);
}

function loadSample() {
  const H = (accountId, sym, name, style, role, cur, qty, avg) => ({ id: uid(), accountId, sym, name, style, role, cur, qty, avg, avgFx: 1320, since: '', manualPrice: 0, manualDps: 0, manualMonths: '' });
  S.accounts = [{ id: 'default', name: '일반 계좌', type: 'normal' }, { id: uid(), name: 'ISA', type: 'isa' }, { id: uid(), name: '연금저축', type: 'pension' }];
  const isa = S.accounts[1].id, pen = S.accounts[2].id;
  S.holdings = [
    H('default', 'NVDA', '엔비디아', 'growth', 'satellite', 'USD', 40, 110), H(isa, 'NVDA', '엔비디아', 'growth', 'satellite', 'USD', 20, 134), H('default', 'MSFT', '마이크로소프트', 'growth', 'core', 'USD', 25, 385),
    H(isa, '005930', '삼성전자', 'growth', 'core', 'KRW', 180, 62000), H(pen, 'SCHD', '미국 배당 ETF', 'dividend', 'core', 'USD', 320, 26),
    H('default', 'O', '리얼티인컴', 'dividend', 'satellite', 'USD', 130, 55), H(isa, '088980', '맥쿼리인프라', 'dividend', 'core', 'KRW', 600, 11200),
    H('default', 'SGOV', '초단기 국채 ETF', 'cash', 'core', 'USD', 150, 100),
  ];
  S.cash = [
    { id: uid(), accountId: 'default', name: 'CMA', kind: 'CMA·MMF', cur: 'KRW', amount: 70000000 },
    { id: uid(), accountId: 'default', name: '달러 예수금', kind: '외화 예수금', cur: 'USD', amount: 25000 },
  ];
  S.notes = [{ id: uid(), date: addDays(today(), -12), sym: 'NVDA', text: '샘플 메모: 실적 발표 후 비중 유지.' }];
  S.sample = true;
  commit();
  refreshLive();
}

function downloadBackup() {
  const blob = new Blob([localStorage.getItem(VAULT_KEY)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = `portfolio-backup-${today()}.json`;
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ---------- 기기 간 동기화: 암호화한 내용만 비공개 저장소에 올립니다 ---------- */
const SYNC_REPO = 'worship3r/portfolio-dashboard-data';
const SYNC_FILE = 'vault.json';
const SYNC_TOKEN_PAGE = 'https://github.com/settings/personal-access-tokens/new';
var syncKey = null, syncTimer = 0, syncBusy = false, syncStatus = { ok: true, msg: '' };

function hashText(s) { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0).toString(16); }
function syncData() { const { accounts, holdings, cash, cashLog, trades, notes, targets, cashMin, cashGoal, sectorMax, limits, kindTargets, kindOrder, cashAuto, cashPlan, sample } = S; return { accounts, holdings, cash, cashLog, trades, notes, targets, cashMin, cashGoal, sectorMax, limits, kindTargets, kindOrder, cashAuto, cashPlan, sample }; }
function syncHash() { return hashText(JSON.stringify(syncData())); }

async function githubApi(path, options = {}, token = S.sync?.token) {
  const c = new AbortController(), t = setTimeout(() => c.abort(), 12000);
  try {
    return await fetch(`https://api.github.com/repos/${SYNC_REPO}${path}`, {
      ...options, signal: c.signal, cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', ...(options.body ? { 'Content-Type': 'application/json' } : {}) },
    });
  } finally { clearTimeout(t); }
}
async function fetchRemote(token) {
  const r = await githubApi(`/contents/${SYNC_FILE}?ref=main`, {}, token);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('http' + r.status);
  const j = await r.json();
  return { sha: j.sha, file: JSON.parse(td.decode(fromB64(j.content.replace(/\s/g, '')))) };
}
async function openRemote(file) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(file.iv) }, syncKey, fromB64(file.ct));
  return JSON.parse(td.decode(plain));
}
async function pushLocal(sha) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const hash = syncHash(), updatedAt = S.sync.changedAt || Date.now();
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, syncKey, te.encode(JSON.stringify(syncData())));
  const content = toB64(te.encode(JSON.stringify({ v: 1, updatedAt, iv: toB64(iv), ct: toB64(ct) })));
  const r = await githubApi(`/contents/${SYNC_FILE}`, { method: 'PUT', body: JSON.stringify({ message: 'sync', content, branch: 'main', ...(sha ? { sha } : {}) }) });
  if (r.status === 409 || r.status === 422) return false;
  if (!r.ok) throw new Error('http' + r.status);
  S.sync.sha = (await r.json()).content.sha;
  S.sync.hash = hash;
  await save();
  return true;
}
function applyRemote(remote, data) {
  Object.assign(S, data);
  migrateAccounts(S);
  S.sync.sha = remote.sha;
  S.sync.hash = syncHash();
  S.sync.changedAt = remote.file.updatedAt || 0;
  quotes = {};
  save();
  renderSafe();
  refreshLive();
}
function syncErrorText(e) {
  if (e?.name === 'OperationError') return 'GitHub 데이터를 열지 못했습니다. 다른 기기와 비밀번호가 같은지 확인하세요.';
  if (e?.message === 'http401') return 'GitHub 토큰이 만료되었거나 올바르지 않습니다. 연결을 해제하고 새 토큰을 입력하세요.';
  if (e?.message === 'http403' || e?.message === 'http404') return 'GitHub 저장소 권한을 확인하세요. portfolio-dashboard-data의 Contents 읽기·쓰기가 필요합니다.';
  return '동기화에 실패했습니다. 인터넷 연결이 돌아오면 다시 시도합니다.';
}
async function syncNow() {
  if (!S?.sync?.token || !syncKey || syncBusy || $('#dlg').open) return;
  syncBusy = true;
  clearTimeout(syncTimer);
  const wasOk = syncStatus.ok;
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const dirty = S.sync.hash !== syncHash();
      const remote = await fetchRemote();
      const localNewer = dirty && (S.sync.changedAt || 0) > (remote?.file.updatedAt || 0);
      if (!remote || (remote.sha === S.sync.sha && !dirty)) { if (remote || await pushLocal()) break; continue; }
      if (remote.sha === S.sync.sha || localNewer) { if (await pushLocal(remote.sha)) break; continue; }
      applyRemote(remote, await openRemote(remote.file));
      break;
    }
    syncStatus = { ok: true, msg: `마지막 동기화 ${new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' })}` };
  } catch (e) {
    syncStatus = { ok: false, msg: syncErrorText(e) };
  } finally { syncBusy = false; }
  if (S.ui.tab === 'set' || wasOk !== syncStatus.ok) renderSafe();
}
function syncConnectForm() {
  if (!syncKey) { alert('시세 파일을 연 뒤에 연결할 수 있습니다. 비밀번호로 다시 로그인해 주세요.'); return; }
  openForm({
    title: 'GitHub 동기화 연결',
    fields: [{ k: 'token', label: 'GitHub 토큰', type: 'password', req: true, hint: '이 기기에 암호화되어 저장되며 GitHub에만 전송됩니다.' }],
    onSave(d) { connectSync(d.token.trim()); },
  });
}
async function connectSync(token) {
  try {
    const repo = await githubApi('', {}, token);
    if (!repo.ok) throw new Error('http' + repo.status);
    const remote = await fetchRemote(token);
    const fresh = { token, sha: '', hash: '', changedAt: Date.now() };
    if (!remote) { S.sync = fresh; await save(); await syncNow(); renderSafe(); return; }
    const data = await openRemote(remote.file);
    const localEmpty = S.sample || !(S.holdings.length || S.cash.length || S.trades.length || S.notes.length);
    const useRemote = () => { S.sync = fresh; applyRemote(remote, data); syncStatus = { ok: true, msg: '이 기기를 GitHub 데이터로 맞췄습니다.' }; renderSafe(); };
    if (localEmpty) { useRemote(); return; }
    openForm({
      title: 'GitHub에 이미 데이터가 있습니다',
      fields: [{ k: 'pick', label: '어느 쪽을 남길까요?', type: 'select', def: 'remote', options: [['remote', 'GitHub 데이터 사용 (이 기기 내용 교체)'], ['local', '이 기기 데이터 사용 (GitHub 내용 교체)']], hint: '닫으면 연결하지 않습니다.' }],
      onSave(c) {
        if (c.pick === 'remote') { useRemote(); return; }
        S.sync = { ...fresh, sha: remote.sha };
        save();
        setTimeout(syncNow, 50);
      },
    });
  } catch (e) { alert(syncErrorText(e)); }
}

/* ---------- 이벤트 ---------- */
function onClick(e) {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const { act, v } = el.dataset, ui = S.ui;
  if (act === 'orderSide' || act === 'orderDel' || act === 'orderReset') {
    if (act === 'orderReset') { delete S.ui.orderOv; commit(); return; }
    const ov = orderOvList(), i = +v;
    if (!ov[i]) return;
    if (act === 'orderSide') ov[i].buy = !ov[i].buy; else ov.splice(i, 1);
    S.ui.orderOv = ov; commit(); return;
  }
  if (act === 'saveKindTargets') {
    const box = el.closest('[data-kt]'), next = {};
    box.querySelectorAll('.kt-in').forEach(i => { next[i.dataset.k] = Math.max(0, Math.min(100, Math.round(+i.value || 0))); });
    if (KIND_ORDER.reduce((t, k) => t + next[k], 0) !== 100) { alert('종류 목표 합계를 100%로 맞춰 주세요.'); return; }
    S.kindTargets = next; commit(); return;
  }
  const setUi = (k, val) => { ui[k] = val; commit(); };
  const byId = (arr, id) => arr.find(x => x.id === id);
  switch (act) {
    case 'tab': ui.tab = v; commit(); window.scrollTo(0, 0); break;
    case 'cur': setUi('cur', v); break;
    case 'heroMore': setUi('heroMore', !ui.heroMore); break;
    case 'gran': setUi('gran', v); break;
    case 'scope': setUi('scope', v); break;
    case 'divMode': setUi('divMode', v); break;
    case 'logFilter': setUi('logFilter', v); break;
    case 'logGroup': setUi('logGroup', v); break;
    case 'logSortBy': { if (v === 'entered') { S.ui.logDir = 'desc'; setUi('logSort', 'entered'); break; } const same = S.ui.logSort === v; S.ui.logDir = same ? (S.ui.logDir === 'asc' ? 'desc' : 'asc') : (v === 'what' ? 'asc' : 'desc'); setUi('logSort', v); break; }
    case 'lock': forgetDeviceKeys().finally(lockNow); break;
    case 'addHolding': holdingForm(); break;
    case 'editHolding': editLot(v); break;
    case 'account': setUi('account', v); break;
    case 'moverPeriod': setUi('moverPeriod', v); break;
    case 'retMonth': setUi('retMonth', v); break;
    case 'retYear': setUi('retYear', v); break;
    case 'retPer': setUi('retPer', v); break;
    case 'retView': setUi('retView', v); break;
    case 'realYear': setUi('realYear', v); break;
    case 'allocMode': setUi('allocMode', v); break;
    case 'divScope': setUi('divScope', v); break;
    case 'homeDivScope': setUi('homeDivScope', v); break;
    case 'divStart': setUi('divStart', v); break;
    case 'divYear': if (v) { divYearView = +v; render(); } break;
    case 'secAll': secOpen = v === '1'; render(); break;
    case 'secView': setUi('secView', v); break;
    case 'kindMove': { const o = [...KIND_ORDER], i = o.indexOf(v), j = i + (+el.dataset.d || 0); if (i < 0 || j < 0 || j >= o.length) break; [o[i], o[j]] = [o[j], o[i]]; S.kindOrder = o; commit(); break; }
    case 'orderStep': setUi('orderStep', v); break;
    case 'bandOff': delete S.ui.kindBands; commit(); break;
    case 'orderKind': { const p = orderKinds(), next = p.includes(v) ? p.filter(k => k !== v) : [...p, v]; setUi('orderKinds', next.length ? next : [v]); break; }
    case 'editAccount': accountForm(byId(S.accounts, v)); break;
    case 'manageAccounts': accountManager(); break;
    case 'addCash': cashForm(); break;
    case 'editCash': cashForm(byId(S.cash, v)); break;
    case 'addTrade': tradeForm(); break;
    case 'divMonth': divMonthPopup(+v); break;
    case 'editFlow': { const l = S.cashLog.find(x => x.id === v); if (l) { if ($('#dlg').open) $('#dlg').close(); flowEditForm(l); } break; }
    case 'editTrade': { const t = S.trades.find(x => x.id === v); if (t) tradeEditForm(t); break; }
    case 'logCheck': setUi('logFilter', S.ui.logFilter === 'check' ? 'all' : 'check'); break;
    case 'plPop': plPopup(v); break;
    case 'addNote': noteForm(); break;
    case 'delFlow': { const l = byId(S.cashLog, v), c = l && S.cash.find(x => x.id === l.cashId); if (!l || !confirm('이 입출금을 취소하고 현금 잔액을 되돌릴까요?')) break; if (c) c.amount = Math.round((+c.amount - +l.delta) * 100) / 100; S.cashLog = S.cashLog.filter(x => x !== l); commit(); break; }
    case 'editNote': noteForm(byId(S.notes, v)); break;
    case 'delTrade': if (confirm('이 거래를 취소하고 보유량과 현금을 되돌릴까요?')) { undoTrade(byId(S.trades, v)); commit(); } break;
    case 'loadSample': loadSample(); break;
    case 'clearSample': { const ui2 = S.ui, t = S.targets, sync = S.sync; S = emptyState(); S.ui = ui2; S.targets = t; S.sync = sync; S.ui.tab = 'home'; commit(); break; }
    case 'syncConnect': syncConnectForm(); break;
    case 'syncNow': syncNow(); break;
    case 'fillAccess': NATIVE?.openAccess(); break;
    case 'fillPull': fillSeen.clear(); pullFills(); break;
    case 'syncOff': if (confirm('이 기기의 동기화를 해제할까요? 데이터는 이 기기와 GitHub에 그대로 남습니다.')) { clearTimeout(syncTimer); S.sync = null; syncStatus = { ok: true, msg: '' }; commit(); } break;
    case 'backup': downloadBackup(); break;
    case 'wipe': if (confirm('이 브라우저의 포트폴리오 데이터를 영구 삭제합니다. 백업이 없으면 되돌릴 수 없습니다. 계속할까요?')) { localStorage.removeItem(VAULT_KEY); forgetDeviceKeys().finally(lockNow); } break;
  }
}
function onChange(e) {
  const k = e.target.dataset?.chg;
  if (!k) return;
  const num = Math.max(0, +e.target.value || 0);
  if (k === 'target') { const v = Math.min(100, Math.max(0, num)), other = e.target.dataset.k === 'stock' ? 'cash' : 'stock'; S.targets = { ...S.targets, [e.target.dataset.k]: v, [other]: 100 - v }; }
  else if (k === 'extra') S.ui.extra = num;
  else if (k === 'buyOnly') S.ui.buyOnly = e.target.checked;
  else if (k === 'afterTax') S.ui.afterTax = e.target.checked;
  else if (k === 'cashMin') S.cashMin = Math.min(100, num);
  else if (k === 'cashGoal') S.cashGoal = Math.min(100, num);
  else if (k === 'sectorMax') S.sectorMax = Math.min(100, Math.max(5, num));
  else if (k === 'cashAuto') { S.cashAuto = e.target.checked; mkLiveAt = 0; }
  else if (k === 'cashPlan') S.cashPlan = { ...CASH_PLAN, ...(S.cashPlan || {}), [e.target.dataset.k]: Math.min(100, num) };
  else if (k === 'kindBand') S.ui.kindBands = { ...kindBands(), [e.target.dataset.k]: Math.max(0, Math.min(30, Math.round(num))) };
  else if (k === 'orderQty') { const ov = orderOvList(), i = +e.target.dataset.i; if (!ov[i]) return; const q = Math.max(0, Math.floor(num)); if (q) ov[i].shares = q; else ov.splice(i, 1); S.ui.orderOv = ov; }
  else if (k === 'orderAdd') { const sym = e.target.value; if (!sym) return; const ov = orderOvList(); if (!ov.some(x => x.sym === sym)) ov.push({ sym, buy: true, shares: 1 }); S.ui.orderOv = ov; }
  else if (k === 'kindTarget') { const nx = { ...(S.kindTargets || {}), [e.target.dataset.k]: Math.min(100, num) }; if (KIND_ORDER.reduce((t, x) => t + (+nx[x] || 0), 0) !== 100) return; S.kindTargets = nx; }
  else if (k === 'restore') { restoreBackup(e.target.files[0]); return; }
  commit();
}

setupLock();

/* 새 버전 확인: 이 페이지의 app.js?v= 와 서버의 최신 index.html 의 v 가 다르면 한 번만 새로고침합니다. */
(() => {
  const mine = (/[?&]v=([\w]+)/.exec(document.currentScript?.src || '') || [])[1];
  if (!mine || !/^https?:/.test(location.protocol)) return;
  fetch(location.pathname.replace(/[^/]*$/, '') + 'index.html?nv=' + Date.now(), { cache: 'no-store' })
    .then(r => r.ok ? r.text() : '').then(html => {
      const latest = (/app\.js\?v=([\w]+)/.exec(html) || [])[1];
      if (latest && latest !== mine && sessionStorage.getItem('pf.reloadedFor') !== latest) {
        sessionStorage.setItem('pf.reloadedFor', latest);
        location.reload();
      }
    }).catch(() => {});
})();
