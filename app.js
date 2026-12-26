"use strict";
const $app = document.getElementById("app");
const cache = {};
const PILLARS = ["trend", "valuation", "earnings", "strength", "risk"];
const PZH = { trend: "趨勢", valuation: "估值", earnings: "獲利動能", strength: "財務體質", risk: "風險", health: "健康" };
const SECTOR_ZH = {
  "Information Technology": "資訊科技", "Financials": "金融", "Health Care": "醫療保健", "Consumer Discretionary": "非必需消費",
  "Consumer Staples": "必需消費", "Energy": "能源", "Industrials": "工業", "Materials": "原物料", "Utilities": "公用事業",
  "Real Estate": "不動產", "Communication Services": "通訊服務", "Technology": "科技", "Healthcare": "醫療保健",
  "Consumer Cyclical": "非必需消費", "Consumer Defensive": "必需消費", "Basic Materials": "原物料", "Financial Services": "金融",
};

// ---------- data loading (+ decryption when the site is password protected)
// Protected sites publish data/keyinfo.json and data/**/*.bin (AES-256-GCM over gzip, key from
// PBKDF2-SHA256). The key is derived from the password here, in the browser.
let KEYINFO, KEY = null;
const STORE = "mhm_key";
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64e = (u8) => btoa(String.fromCharCode(...new Uint8Array(u8)));
async function keyinfo() {
  if (KEYINFO === undefined) {
    const r = await fetch("data/keyinfo.json", { cache: "no-cache" });
    KEYINFO = r.ok ? await r.json() : null;
  }
  return KEYINFO;
}
async function decryptBuf(key, buf) {
  const u8 = new Uint8Array(buf);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: u8.slice(0, 12) }, key, u8.slice(12));
  const stream = new Blob([pt]).stream().pipeThrough(new DecompressionStream("gzip"));
  return await new Response(stream).text();
}
async function tryKey(key, ki) {
  try { return (await decryptBuf(key, b64d(ki.check))) === "mhm-unlocked"; } catch (e) { return false; }
}
async function deriveKey(pw, ki) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt: b64d(ki.salt), iterations: ki.iter, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
}
async function ensureKey() {
  const ki = await keyinfo();
  if (!ki || KEY) return true;
  const saved = localStorage.getItem(STORE) || sessionStorage.getItem(STORE);
  if (saved) {
    try {
      const k = await crypto.subtle.importKey("raw", b64d(saved), "AES-GCM", true, ["decrypt"]);
      if (await tryKey(k, ki)) { KEY = k; return true; }
    } catch (e) { /* fall through to the password screen */ }
    localStorage.removeItem(STORE); sessionStorage.removeItem(STORE);
  }
  lockScreen(ki);
  return false;
}
function lockScreen(ki) {
  document.getElementById("asof").textContent = "";
  $app.innerHTML = `<section class="p lock"><h3><span class="n">🔒</span>已加密 · 請輸入密碼</h3>
    <form id="unlock"><input id="pw" type="password" autocomplete="current-password" placeholder="密碼" autofocus>
    <label><input id="remember" type="checkbox" checked> 記住這台裝置</label>
    <button type="submit">解鎖</button><div id="pwmsg" class="dim"></div></form>
    <div class="note">資料在你的瀏覽器裡解密，密碼不會傳到任何地方。公用電腦請不要勾「記住」。</div></section>`;
  document.getElementById("pw").focus();
  document.getElementById("unlock").onsubmit = async (e) => {
    e.preventDefault();
    const msg = document.getElementById("pwmsg");
    msg.textContent = "解鎖中…";
    const k = await deriveKey(document.getElementById("pw").value, ki);
    if (!(await tryKey(k, ki))) { msg.textContent = "密碼錯誤"; msg.className = "dn"; return; }
    KEY = k;
    const raw = b64e(await crypto.subtle.exportKey("raw", k));
    (document.getElementById("remember").checked ? localStorage : sessionStorage).setItem(STORE, raw);
    route();
  };
}
function lock() {
  localStorage.removeItem(STORE); sessionStorage.removeItem(STORE);
  KEY = null;
  for (const k in cache) delete cache[k];
  route();
}
async function load(path) {
  if (!cache[path]) {
    const ki = await keyinfo();
    const url = ki ? path.replace(/\.json$/, ".bin") : path;
    const r = await fetch(url, { cache: "no-cache" });
    if (!r.ok) throw new Error(path + " " + r.status);
    cache[path] = ki ? JSON.parse(await decryptBuf(KEY, await r.arrayBuffer())) : await r.json();
  }
  return cache[path];
}

// ---------- formatting
const isNum = (x) => typeof x === "number" && isFinite(x);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x, d = 1, sign = true) => (isNum(x) ? (sign && x > 0 ? "+" : "") + (x * 100).toFixed(d) + "%" : "–");
const num = (x, d = 2) => (isNum(x) ? x.toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d }) : "–");
const big = (x) => {
  if (!isNum(x)) return "–";
  const a = Math.abs(x);
  if (a >= 1e12) return (x / 1e12).toFixed(2) + "T";
  if (a >= 1e9) return (x / 1e9).toFixed(1) + "B";
  if (a >= 1e6) return (x / 1e6).toFixed(1) + "M";
  return x.toFixed(0);
};
const cls = (x) => (isNum(x) ? (x > 0 ? "up" : x < 0 ? "dn" : "") : "dim");
const cpct = (x, d = 1) => `<span class="${cls(x)}">${pct(x, d)}</span>`;
const grade = (x) => (!isNum(x) ? "na" : x >= 67 ? "good" : x >= 34 ? "mid" : "bad");
const hbadge = (x) => `<span class="hb g-${grade(x)}">${isNum(x) ? Math.round(x) : "–"}</span>`;
const tlink = (t) => `<a href="#/stock/${encodeURIComponent(t)}">${esc(t)}</a>`;
const sec = (s) => SECTOR_ZH[s] || s || "–";

function panel(title, n, body, span = "c4", sub = "") {
  return `<section class="p ${span}"><h3>${n ? `<span class="n">${n}</span>` : ""}${esc(title)}${sub ? `<span class="sub">${sub}</span>` : ""}</h3>${body}</section>`;
}
function table(headers, rows, opts = {}) {
  const th = headers.map((h, i) => `<th class="${i === 0 || (opts.left || []).includes(i) ? "l" : ""}">${h}</th>`).join("");
  const tr = rows.map((r) => "<tr>" + r.map((c, i) => `<td class="${i === 0 ? "t" : (opts.left || []).includes(i) ? "l nm" : ""}">${c}</td>`).join("") + "</tr>").join("");
  return `<div class="tw"><table><thead><tr>${th}</tr></thead><tbody>${tr || `<tr><td class="dim">無</td></tr>`}</tbody></table></div>`;
}
function sparkline(canvas, vals, isYield) {
  const ctx = canvas.getContext("2d");
  const w = (canvas.width = 180), h = (canvas.height = 36);
  const v = vals.filter(isNum);
  if (v.length < 2) return;
  const lo = Math.min(...v), hi = Math.max(...v);
  ctx.strokeStyle = v[v.length - 1] >= v[0] ? (isYield ? "#f0a030" : "#4cc26a") : (isYield ? "#5aa9ff" : "#ef5b5b");
  ctx.lineWidth = 2;
  ctx.beginPath();
  v.forEach((y, i) => {
    const X = (i / (v.length - 1)) * (w - 2) + 1, Y = h - 2 - ((y - lo) / (hi - lo || 1)) * (h - 4);
    i ? ctx.lineTo(X, Y) : ctx.moveTo(X, Y);
  });
  ctx.stroke();
}
function heat(x, scale = 0.03) {
  if (!isNum(x)) return "#222";
  const t = Math.max(-1, Math.min(1, x / scale));
  return t >= 0 ? `rgb(${Math.round(30 - 10 * t)},${Math.round(40 + 110 * t)},${Math.round(30 + 20 * t)})`
                : `rgb(${Math.round(40 - 120 * t)},${Math.round(30 + 10 * t)},${Math.round(30 + 10 * t)})`;
}

function updText(o) {
  const u = o.updated;
  const md = (d) => String(d || "").slice(5).replace("-", "/");
  const hm = (t) => String(t || "").slice(5, 16).replace("-", "/");
  if (u && (u.US || u.TW)) {
    const part = (k, label) => (u[k] ? `${label} ${md(u[k].asof)} 收盤 · 更新 ${hm(u[k].at)}` : "");
    const fl = u.TW_flows && u.TW && u.TW_flows.asof === u.TW.asof ? `（法人 ${hm(u.TW_flows.at).slice(6)}）` : "";
    return [part("TW", "台股") + fl, part("US", "美股")].filter(Boolean).join("  ｜  ") + "（台灣時間）";
  }
  let t = o.generated_tw;
  if (!t && o.generated_utc) {
    const d = new Date(o.generated_utc.length <= 16 ? o.generated_utc + ":00Z" : o.generated_utc);
    t = isNaN(d) ? o.generated_utc : new Date(d.getTime() + 8 * 3600e3).toISOString().slice(0, 16).replace("T", " ");
  }
  return `收盤 ${o.asof} · 更新 ${t} 台灣時間`;
}
const lots = (x) => (isNum(x) ? `<span class="${cls(x)}">${(x > 0 ? "+" : "") + Math.round(x).toLocaleString("en-US")}</span>` : "–");
const twName = (x) => (x.t ? tlink(x.t) : `<span class="dim">${esc(x.code)}</span>`) + (x.otc ? ` <span class="dim">櫃</span>` : "");
const twList = (r) => (r.in_tw50 ? "台灣50" : r.in_tw_mid100 ? "中型100" : r.in_tw_otc50 ? "富櫃50" : "台股");
const flowT = (arr, label) => table([label, "名稱", "張"], (arr || []).map((x) => [twName(x), esc(x.name), lots(x.v)]), { left: [1] });
const ST = { new: ["新買進", "up"], add: ["加碼", "up"], cut: ["減碼", "dn"], exit: ["出清", "dn"], hold: ["持平", "dim"], "": ["", "dim"] };
const stTag = (s, chg) => `<span class="${(ST[s] || ST[""])[1]}">${(ST[s] || [s])[0]}${(s === "add" || s === "cut") && isNum(chg) ? " " + pct(chg, 0) : ""}</span>`;
const OWN = { SP: "配偶", JT: "共同", DC: "子女", "": "本人" };
const TXC = { P: "up", S: "dn", "S (partial)": "dn", E: "dim" };
const cgRow = (x, withMember = true) => [esc(String(x.filed || "").slice(0, 10)), esc(String(x.date || "").slice(0, 10)),
  ...(withMember ? [esc(x.member) + ` <span class="dim">${esc(x.district || "")}</span>`] : []), esc(OWN[x.owner ?? ""] ?? x.owner),
  x.in_uni ? tlink(x.t) : esc(x.t), esc(x.name || ""), `<span class="${TXC[x.tx] || ""}">${esc(x.tx_label)}</span>${x.type === "OP" ? ' <span class="dim">選擇權</span>' : ""}`,
  esc(x.amount), `<a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer" title="${esc(x.desc || "")}">申報書</a>`];
const CGH = (withMember = true) => ["申報日", "交易日", ...(withMember ? ["議員"] : []), "持有人", "代號", "名稱", "買賣", "金額 (USD)", ""];

// ---------- overview
const isTWsym = (s) => /\.TWO?$/.test(s) || s === "^TWII" || s === "^TWOII" || s.startsWith("TWD");
async function overview(params = new URLSearchParams()) {
  const o = await load("data/overview.json");
  document.getElementById("asof").textContent = updText(o);
  const mkt = ["us", "tw"].includes(params.get("mkt")) ? params.get("mkt") : "";
  const M = { us: "US", tw: "TW" }[mkt] || "";
  // one market: that market's own lists (o.markets[M]); all: the combined lists
  const D = M && o.markets && o.markets[M] && o.markets[M].breadth ? o.markets[M] : o;
  const mlabel = { US: "美股", TW: "台股" }[M] || "";
  const m = o.market.filter((x) => !x.name.startsWith("Sector") && (!M || (M === "TW") === isTWsym(x.sym)));
  const mk = table(["代號", "名稱", "最新", "1日", "1週", "1月", "今年", "6個月"],
    m.map((x, i) => [esc(x.sym), esc(x.name), num(x.last, x.last > 1000 ? 1 : 2),
      x.is_yield ? `<span class="${cls(x.d1)}">${num(x.d1 * 100, 0)}bp</span>` : cpct(x.d1, 2),
      x.is_yield ? `<span class="${cls(x.w1)}">${num(x.w1 * 100, 0)}bp</span>` : cpct(x.w1),
      x.is_yield ? `<span class="${cls(x.m1)}">${num(x.m1 * 100, 0)}bp</span>` : cpct(x.m1),
      x.is_yield ? `<span class="${cls(x.ytd)}">${num(x.ytd * 100, 0)}bp</span>` : cpct(x.ytd),
      `<canvas class="spark" data-i="${i}"></canvas>`]), { left: [1] });
  const b = D.breadth;
  const mx = Math.max(...b.health_dist, 1);
  const breadth = `<div class="kv">
    <div><span>上漲 / 下跌</span><span><span class="up">${b.adv}</span> / <span class="dn">${b.dec}</span></span></div>
    <div><span>家數</span><span>${b.n}</span></div>
    <div><span>站上 50 日均線</span><span>${pct(b.above50, 0, false)}</span></div>
    <div><span>站上 200 日均線</span><span>${pct(b.above200, 0, false)}</span></div>
    <div><span>52 週新高</span><span class="up">${b.new_hi}</span></div>
    <div><span>52 週新低</span><span class="dn">${b.new_lo}</span></div></div>
    <div style="margin-top:8px" class="dim">健康分數分布（0 → 100）</div>
    <div class="dist">${b.health_dist.map((n) => `<div title="${n}" style="height:${(n / mx) * 100}%"></div>`).join("")}</div>
    <div class="distl"><span>0</span><span>50</span><span>100</span></div>`;
  const tiles = `<div class="tiles">${[...(D.sectors || [])].sort((a, b2) => (b2.d1 ?? -9) - (a.d1 ?? -9)).map((s) =>
    `<a class="tile" href="#/screener?sector=${encodeURIComponent(s.sector)}${mkt ? "&mkt=" + mkt : ""}" style="background:${heat(s.d1, 0.02)}"><b>${esc(sec(s.sector))} · ${s.n}</b><span class="v">${pct(s.d1, 2)}</span><br><span style="color:#ddd">1月 ${pct(s.m1)} · 健康 ${isNum(s.health) ? Math.round(s.health) : "–"}</span></a>`).join("")}</div>`;
  const etf = o.market.filter((x) => x.name.startsWith("Sector"));
  const etft = table(["ETF", "產業", "1日", "1月", "今年"], etf.map((x) => [esc(x.sym), esc(sec(x.name.replace("Sector · ", ""))), cpct(x.d1, 2), cpct(x.m1), cpct(x.ytd)]), { left: [1] });
  const mv = (arr) => table(["代號", "名稱", "1日", "健康"], arr.map((x) => [tlink(x.t), esc(x.name), cpct(x.d1, 2), hbadge(x.health)]), { left: [1] });
  const rv = (arr) => table(["代號", "名稱", "7天", "30天", "健康"], arr.map((x) => [tlink(x.t), esc(x.name), cpct(x.eps_rev_7d, 2), cpct(x.eps_rev_30d, 1), hbadge(x.health)]), { left: [1] });
  const hc = (arr) => table(["代號", "名稱", "變化", "健康"], arr.map((x) => [tlink(x.t), esc(x.name), `<span class="${cls(x.health_chg)}">${isNum(x.health_chg) ? (x.health_chg > 0 ? "+" : "") + Math.round(x.health_chg) : "–"}</span>`, hbadge(x.health)]), { left: [1] });
  const tags = (arr) => arr.length ? arr.map((x) => `${tlink(x.t)} <span class="${cls(x.d1)}">${pct(x.d1)}</span>`).join(" · ") : `<span class="dim">無</span>`;
  const earn = table(["代號", "名稱", "日期", "健康"], (D.earnings_soon || []).slice(0, 30).map((x) => [tlink(x.t), esc(x.name), esc(x.date), hbadge(x.health)]), { left: [1] });
  const L = (k) => D[k] || [];
  const twMcap = o.tw && o.tw.by_mcap ? table(["市值前十", "名稱", "今年", "市值(USD)"], o.tw.by_mcap.map((x) => [tlink(x.t), esc(x.name), cpct(x.ret_ytd), big(x.marketCap_usd)]), { left: [1] }) : "";
  const fl = o.tw && o.tw.flows;
  const flows = fl && fl.date ? `<div class="dim" style="margin:0 0 4px">三大法人 ${esc(fl.date)}（全部上市櫃股票，單位：張）</div>
        <div class="flow4">
        <div>${flowT(fl.foreign_buy, "外資買超")}</div><div>${flowT(fl.foreign_sell, "外資賣超")}</div>
        <div>${flowT(fl.trust_buy, "投信買超")}</div><div>${flowT(fl.trust_sell, "投信賣超")}</div></div>
        <div class="note"><a href="#/smart">法人近 5 日、大戶持股 →</a></div>` : "";
  const btns = `<div class="btns mkt" id="omkt">${[["", "全部"], ["us", "美股"], ["tw", "台股"]].map(([v, l]) =>
    `<button data-v="${v}" class="${v === mkt ? "on" : ""}">${l}</button>`).join("")}</div>`;
  $app.innerHTML = btns + `<div class="grid">
    ${panel("市場 Market", 1, mk, "c8")}
    ${panel("市場寬度 Breadth" + (mlabel ? " · " + mlabel : ""), 2, breadth, "c4")}
    ${panel("產業熱力圖（中位數 1 日報酬）" + (mlabel ? " · " + mlabel : ""), 3, tiles, "c8", "點擊看該產業")}
    ${M === "TW" ? panel("台股市值前十", 4, twMcap, "c4") : panel("產業 ETF（美國）", 4, etft, "c4")}
    ${M === "TW" && flows ? panel("三大法人買賣超", 16, flows, "c12") : ""}
    ${panel("漲幅最大", 5, mv(L("movers_up")), "c3")}
    ${panel("跌幅最大", 6, mv(L("movers_down")), "c3")}
    ${panel("分析師上調預估（未來12月 EPS）", 7, rv(L("rev_up")), "c3", "7 天")}
    ${panel("分析師下調預估", 8, rv(L("rev_down")), "c3", "7 天")}
    ${panel("健康分數上升", 9, hc(L("health_up")), "c3", "vs 前次")}
    ${panel("健康分數下降", 10, hc(L("health_down")), "c3", "vs 前次")}
    ${panel("健康分數最高", 11, table(["代號", "名稱", "產業", "健康"], L("top_health").map((x) => [tlink(x.t), esc(x.name), esc(sec(x.sector)), hbadge(x.health)]), { left: [1, 2] }), "c3")}
    ${panel("未來兩週財報", 12, earn, "c3")}
    ${!M && o.tw && o.tw.breadth.n ? panel("台股 · 台灣50＋中型100＋富櫃50", 14, `<div class="kv">
        <div><span>上漲 / 下跌</span><span><span class="up">${o.tw.breadth.adv}</span> / <span class="dn">${o.tw.breadth.dec}</span></span></div>
        <div><span>站上 200 日線</span><span>${pct(o.tw.breadth.above200, 0, false)}</span></div></div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:6px">
        <div>${table(["代號", "名稱", "1日", "健康"], o.tw.movers_up.map((x) => [tlink(x.t), esc(x.name), cpct(x.d1, 2), hbadge(x.health)]), { left: [1] })}</div>
        <div>${table(["代號", "名稱", "1日", "健康"], o.tw.movers_down.map((x) => [tlink(x.t), esc(x.name), cpct(x.d1, 2), hbadge(x.health)]), { left: [1] })}</div>
        <div>${table(["市值前十", "名稱", "今年", "市值(USD)"], o.tw.by_mcap.map((x) => [tlink(x.t), esc(x.name), cpct(x.ret_ytd), big(x.marketCap_usd)]), { left: [1] })}</div>
        <div>${table(["健康最高", "名稱", "產業", "健康"], o.tw.top_health.map((x) => [tlink(x.t), esc(x.name), esc(sec(x.sector)), hbadge(x.health)]), { left: [1, 2] })}</div>
        </div>${o.tw.flows && o.tw.flows.date ? `<div class="dim" style="margin:10px 0 4px">三大法人 ${esc(o.tw.flows.date)}（全部上市股票，單位：張）</div>
        <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px">
        <div>${flowT(o.tw.flows.foreign_buy, "外資買超")}</div><div>${flowT(o.tw.flows.foreign_sell, "外資賣超")}</div>
        <div>${flowT(o.tw.flows.trust_buy, "投信買超")}</div><div>${flowT(o.tw.flows.trust_sell, "投信賣超")}</div></div>` : ""}
        <div class="note">台股健康分數只和這 200 檔台股互相比較 · <a href="#/screener?mkt=tw">在選股器看全部台股 →</a> · <a href="#/smart">法人近 5 日 →</a></div>`, "c12") : ""}
    ${M !== "TW" && (o.congress_recent || []).length ? panel("美國眾議員最新申報交易", 15, table(CGH(), o.congress_recent.map((x) => cgRow(x)), { left: [2, 3, 5, 7] }) +
        `<div class="note">依 STOCK Act，議員需在 45 天內申報；金額只有區間 · <a href="#/smart">看全部、名人基金持股 →</a></div>`, "c12") : ""}
    ${panel("技術事件", 13, `<div class="note" style="color:var(--ink)">
        <p><b class="up">突破 200 日線：</b>${tags(L("cross_up"))}</p>
        <p><b class="dn">跌破 200 日線：</b>${tags(L("cross_down"))}</p>
        <p><b class="am">異常波動 ≥3σ：</b>${tags(L("big_moves"))}</p>
        <p><b class="up">52 週新高：</b>${tags(L("new_hi"))}</p>
        <p><b class="dn">52 週新低：</b>${tags(L("new_lo"))}</p></div>`, "c12")}
  </div>`;
  document.querySelectorAll("#omkt button").forEach((x) => x.onclick = () => { location.hash = "#/" + (x.dataset.v ? "?mkt=" + x.dataset.v : ""); });
  document.querySelectorAll("canvas.spark").forEach((c) => sparkline(c, m[+c.dataset.i].spark, m[+c.dataset.i].is_yield));
}

// ---------- screener
const SCOLS = [
  ["ticker", "代號"], ["name", "名稱"], ["sector", "產業"], ["close", "價格"], ["ret_1d", "1日"], ["ret_1m", "1月"], ["ret_ytd", "今年"],
  ["health", "健康"], ["health_chg", "Δ"], ["trend", "趨勢"], ["valuation", "估值"], ["earnings", "動能"], ["strength", "體質"], ["risk", "風險"],
  ["forwardPE", "預估PE"], ["eps_rev_30d", "EPS修正30天"], ["last_surprise", "上季驚喜"], ["upside_to_target", "目標價空間"],
  ["from_hi52", "距52週高"], ["marketCap_usd", "市值(USD)"], ["next_earnings", "下次財報"],
];
let scrState = { sort: "health", dir: -1 };
async function screener(params) {
  const s = await load("data/screener.json");
  const idx = Object.fromEntries(s.cols.map((c, i) => [c, i]));
  const rows = s.rows.map((r) => Object.fromEntries(s.cols.map((c) => [c, r[idx[c]]])));
  const sectors = [...new Set(rows.map((r) => r.sector).filter(Boolean))].sort();
  const pre = params.get("sector") || "";
  const mkt = params.get("mkt") || "";
  $app.innerHTML = `<section class="p c12"><h3><span class="n">S</span>選股器<span class="sub">${rows.length} 支 · 點欄位排序</span></h3>
    <div class="btns mkt" id="mkt">${[["", "全部"], ["us", "美股"], ["tw", "台股"], ["wl", "自選股"]].map(([v, l]) =>
      `<button data-v="${v}" class="${v === mkt ? "on" : ""}">${l}</button>`).join("")}</div>
    <div class="filters">
      <input id="fq" placeholder="搜尋代號或名稱">
      <select id="fs"><option value="">全部產業</option>${sectors.map((x) => `<option ${x === pre ? "selected" : ""} value="${esc(x)}">${esc(sec(x))}</option>`).join("")}</select>
      <select id="fi"><option value="">全部指數</option><option value="us">美股（全部）</option><option value="sp">S&amp;P 500</option><option value="ndx">Nasdaq-100</option><option value="wl">自選股</option><option value="tw">台股（全部）</option><option value="tw50">台灣50</option><option value="twm">台灣中型100</option><option value="two">富櫃50</option></select>
      健康 ≥ <input id="fh" type="number" min="0" max="100" value="0" style="width:60px">
      EPS 修正 30 天 ≥ <input id="fr" type="number" step="0.5" value="" placeholder="%" style="width:70px">
      <span id="fcount" class="dim"></span>
    </div><div class="scroll" id="stbl"></div></section>`;
  const draw = () => {
    const q = document.getElementById("fq").value.trim().toUpperCase();
    const fs = document.getElementById("fs").value, fi = document.getElementById("fi").value;
    const fh = +document.getElementById("fh").value || 0;
    const frv = document.getElementById("fr").value;
    let v = rows.filter((r) => (!q || r.ticker.includes(q) || String(r.name || "").toUpperCase().includes(q))
      && (!fs || r.sector === fs) && (!fi || (fi === "sp" ? r.in_sp500 : fi === "ndx" ? r.in_ndx : fi === "tw" ? r.market === "TW" : fi === "tw50" ? r.in_tw50 : fi === "twm" ? r.in_tw_mid100 : fi === "two" ? r.in_tw_otc50 : fi === "us" ? r.market !== "TW" : r.in_watchlist))
      && ((r.health ?? -1) >= fh) && (frv === "" || (isNum(r.eps_rev_30d) && r.eps_rev_30d * 100 >= +frv)));
    const k = scrState.sort, dir = scrState.dir;
    v.sort((a, b) => {
      const x = a[k], y = b[k];
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (x > y ? 1 : x < y ? -1 : 0) * dir;
    });
    document.getElementById("fcount").textContent = `${v.length} 支符合`;
    const fmt = (c, r) => {
      const x = r[c];
      if (c === "ticker") return tlink(x) + (r.market === "TW" ? ` <span class="tag">${twList(r)}</span>` : "");
      if (c === "name") return esc(x);
      if (c === "sector") return esc(sec(x));
      if (c === "close") return num(x) + (r.currency && r.currency !== "USD" ? ` <span class="dim">${esc(r.currency)}</span>` : "");
      if (["ret_1d", "ret_1m", "ret_ytd", "eps_rev_30d", "last_surprise", "upside_to_target", "from_hi52"].includes(c)) return cpct(x, 1);
      if (c === "health") return hbadge(x);
      if (c === "health_chg") return isNum(x) ? `<span class="${cls(x)}">${x > 0 ? "+" : ""}${Math.round(x)}</span>` : "–";
      if (PILLARS.includes(c)) return `<span class="g-${grade(x)}">${isNum(x) ? Math.round(x) : "–"}</span>`;
      if (c === "forwardPE") return num(x, 1);
      if (c === "marketCap_usd") return big(x);
      return esc(x ?? "–");
    };
    const th = SCOLS.map(([c, h]) => `<th class="sort ${c === "name" || c === "sector" || c === "ticker" ? "l" : ""}" data-c="${c}"${PDESC[c] ? ` title="${esc(PDESC[c])}"` : ""}>${h}${scrState.sort === c ? (scrState.dir > 0 ? " ▲" : " ▼") : ""}</th>`).join("");
    const body = v.slice(0, 600).map((r) => "<tr>" + SCOLS.map(([c]) => `<td class="${c === "ticker" ? "t" : c === "name" || c === "sector" ? "l nm" : ""}">${fmt(c, r)}</td>`).join("") + "</tr>").join("");
    document.getElementById("stbl").innerHTML = `<table><thead><tr>${th}</tr></thead><tbody>${body}</tbody></table>`;
    document.querySelectorAll("th.sort").forEach((t) => t.onclick = () => {
      const c = t.dataset.c;
      scrState = { sort: c, dir: scrState.sort === c ? -scrState.dir : (["ticker", "name", "sector", "next_earnings"].includes(c) ? 1 : -1) };
      draw();
    });
  };
  const fiSel = document.getElementById("fi");
  fiSel.value = mkt;
  const syncBtns = () => document.querySelectorAll("#mkt button").forEach((b) => b.classList.toggle("on", b.dataset.v === fiSel.value));
  document.querySelectorAll("#mkt button").forEach((b) => b.onclick = () => {
    fiSel.value = b.dataset.v;
    syncBtns();
    draw();
  });
  fiSel.addEventListener("input", syncBtns);
  ["fq", "fs", "fi", "fh", "fr"].forEach((id) => document.getElementById(id).addEventListener("input", draw));
  draw();
}

// ---------- sectors
async function sectors() {
  const o = await load("data/overview.json");
  const s = await load("data/screener.json");
  const idx = Object.fromEntries(s.cols.map((c, i) => [c, i]));
  const rows = s.rows.map((r) => Object.fromEntries(s.cols.map((c) => [c, r[idx[c]]])));
  const t = table(["產業", "家數", "1日", "1週", "1月", "今年", "站上200日", "健康中位數"],
    o.sectors.sort((a, b) => (b.ytd ?? -9) - (a.ytd ?? -9)).map((x) => [`<a href="#/screener?sector=${encodeURIComponent(x.sector)}">${esc(sec(x.sector))}</a>`, x.n, cpct(x.d1, 2), cpct(x.w1), cpct(x.m1), cpct(x.ytd), pct(x.above200, 0, false), hbadge(x.health)]));
  const bySec = {};
  rows.forEach((r) => (bySec[r.sector] = bySec[r.sector] || []).push(r));
  const blocks = Object.keys(bySec).sort().map((k) => {
    const top = bySec[k].filter((r) => isNum(r.health)).sort((a, b) => b.health - a.health);
    const mk = (arr) => arr.map((r) => `${tlink(r.ticker)} ${hbadge(r.health)}`).join(" ");
    return panel(sec(k), "", `<div class="note" style="color:var(--ink)"><p>最健康：${mk(top.slice(0, 6))}</p><p>最弱：${mk(top.slice(-6).reverse())}</p></div>`, "c4");
  }).join("");
  $app.innerHTML = `<div class="grid">${panel("產業總覽", "F3", t, "c12")}${blocks}</div>`;
}

// ---------- events / calendar
async function calendar() {
  const o = await load("data/overview.json");
  const list = (arr, extra) => table(["代號", "名稱", "1日", "健康", ...(extra ? [extra[0]] : [])], arr.map((x) => [tlink(x.t), esc(x.name), cpct(x.d1, 2), hbadge(x.health), ...(extra ? [extra[1](x)] : [])]), { left: [1] });
  $app.innerHTML = `<div class="grid">
    ${panel("未來兩週財報", "F4", table(["代號", "名稱", "日期", "健康"], o.earnings_soon.map((x) => [tlink(x.t), esc(x.name), esc(x.date), hbadge(x.health)]), { left: [1] }), "c4")}
    ${panel("突破 200 日線", "", list(o.cross_up), "c4")}
    ${panel("跌破 200 日線", "", list(o.cross_down), "c4")}
    ${panel("52 週新高", "", list(o.new_hi), "c4")}
    ${panel("52 週新低", "", list(o.new_lo), "c4")}
    ${panel("異常波動（≥3 倍標準差）", "", list(o.big_moves, ["σ", (x) => num(x.move_sigma, 1)]), "c4")}
  </div>`;
}

// ---------- health score explanations
const PDESC = {
  health: "五個面向分數的平均（各占 1/5）。0–100：50 代表跟同一群股票比剛好在中間，80 代表贏過約 80% 的同類股票。五項等權重只是簡單平均，沒有回測過，不是買賣建議；請以五個分項為主。",
  trend: "股價最近是不是在往上走。看股價在 50 日、200 日均線上方多少，過去一年（扣掉最近一個月）的漲幅，以及離 52 週高點多遠。分數高＝走勢強。",
  valuation: "股價貴不貴。用預估本益比、EV/EBITDA、股價營收比、自由現金流殖利率跟同產業比較。分數高＝比同業便宜；分數低＝比同業貴（成長快的公司常常比較貴，不一定是壞事）。",
  earnings: "分析師最近在調高還是調低它的獲利預估，以及上一次財報有沒有優於預期。分數高＝預估一直被往上調。回測中這是唯一有一點預測力的面向。",
  strength: "公司本身賺不賺錢、財務穩不穩。看營業利益率、ROIC（金融業用 ROE）、負債比、流動比，跟同產業比較。分數高＝體質好。",
  risk: "股價晃得兇不兇。看近 3 個月波動率、Beta（跟大盤連動的幅度）。分數高＝比較穩；分數低＝波動大。",
};
const COMP = {
  trend: [["px_vs_ma200", "股價 vs 200 日線", "pct", 1, "股價高於長期平均線越多越好"], ["px_vs_ma50", "股價 vs 50 日線", "pct", 1, "股價高於短期平均線越多越好"],
    ["mom_12_1", "一年漲幅（不含最近 1 個月）", "pct", 1, "中期動能，越高越好"],
    ["from_hi52", "距 52 週高點", "pct", 1, "離一年最高點越近，走勢越強"]],
  valuation: [["forwardPE", "預估本益比", "x", 0, "股價 ÷ 未來一年每股盈餘，越低越便宜"], ["enterpriseToEbitda", "EV/EBITDA", "x", 0, "公司總價值 ÷ 營業現金獲利，越低越便宜"],
    ["priceToSalesTrailing12Months", "股價/營收", "x", 0, "市值 ÷ 年營收，越低越便宜"], ["fcf_yield", "自由現金流殖利率", "pct", 1, "自由現金流 ÷ 市值，越高越便宜"]],
  earnings: [["eps_rev_30d", "30 天 EPS 預估修正", "pct", 1, "分析師 30 天內把預估調高多少"], ["net_rev", "(上調 − 下調) ÷ 分析師數", "pct", 1, "調高預估的分析師比調低的多多少"],
    ["last_surprise", "上次財報驚喜", "pct", 1, "實際 EPS 比預估高多少"]],
  strength: [["operatingMargins", "營業利益率", "pct", 1, "每 100 元營收賺多少本業利潤"], ["return_on_capital", "ROIC", "pct", 1, "稅後營業利益 ÷（股東權益＋負債）。不像 ROE 那麼容易被買回庫藏股灌高"],
    ["debtToEquity", "負債/權益", "n0", 0, "負債越少越穩"], ["currentRatio", "流動比", "n2", 1, "短期資產 ÷ 短期負債，越高越不怕週轉"]],
  risk: [["vol_63d", "近 3 個月波動率", "pct0", 0, "股價每天上下晃動的幅度，越低越穩"], ["beta", "Beta", "n2", 0, "大盤漲跌 1%，它平均漲跌多少；越低越穩"]],
};
const SECTOR_CMP = { valuation: 1, strength: 1 };
function fmtv(k, v) {
  return k === "pct" ? pct(v, 1) : k === "pct0" ? pct(v, 0, false) : k === "x" ? (isNum(v) && v > 0 ? num(v, 1) + "x" : "–") : k === "n0" ? num(v, 0) : num(v, 2);
}
const tip = (text, inner) => `<span class="tip" tabindex="0" data-tip="${esc(text)}">${inner}</span>`;
function healthPanel(d) {
  const ps = PILLARS.map((p) => d[p]);
  const valid = ps.filter(isNum);
  const bar = (v, cls2 = "") => `<div class="track ${cls2}"><div class="fill g-${grade(v)}" style="width:${isNum(v) ? v : 0}%"></div><i style="left:50%"></i></div>`;
  const mkt = d.market === "TW" ? "台股" : "美股";
  const groupTxt = (p) => SECTOR_CMP[p] ? `同產業（${esc(sec(d.sector))}，${d.cmp_sector_n ?? "–"} 支）` : `全部${mkt}（${d.cmp_market_n ?? "–"} 支）`;
  const head = `<div class="hsum"><div class="big g-${grade(d.health)}">${isNum(d.health) ? Math.round(d.health) : "–"}</div>
      <div>${tip(PDESC.health, `<b>五項平均</b> ⓘ`)} <span class="dim">（未回測，僅供參考）</span>
      <div class="dim">= (${PILLARS.map((p) => isNum(d[p]) ? `<span class="g-${grade(d[p])}">${Math.round(d[p])}</span>` : "–").join(" + ")}) ÷ ${valid.length}</div>
      <div class="dim">${mkt}同產業排名 ${isNum(d.sector_rank) ? Math.round(d.sector_rank) : "–"} / ${d.sector_n ?? "–"}${isNum(d.health_chg) ? ` · 較前次 ${d.health_chg > 0 ? "+" : ""}${Math.round(d.health_chg)}` : ""}</div></div></div>`;
  const rows = PILLARS.map((p) => {
    const comp = COMP[p].map((x) => (x[0] === "return_on_capital" && d.sector === "Financials" ? [x[0], "ROE", x[2], x[3], "股東的錢一年賺多少報酬（金融業的負債是本業，所以不用 ROIC）"] : x));
    const sub = comp.map(([c, label, kind, up, hint]) => `<div class="sr">${tip(hint + (up ? "（越高越好）" : "（越低越好）"), `<span>${label}</span>`)}
        <span class="sv">${fmtv(kind, d[c])}</span>${bar(d["s_" + c], "sm")}<b class="g-${grade(d["s_" + c])}">${isNum(d["s_" + c]) ? Math.round(d["s_" + c]) : "–"}</b></div>`).join("");
    return `<details class="pl"><summary class="r">${tip(PDESC[p], `<span>${PZH[p]} ⓘ</span>`)}${bar(d[p])}<b class="g-${grade(d[p])}">${isNum(d[p]) ? Math.round(d[p]) : "–"}</b></summary>
      <div class="subs"><div class="dim">比較對象：${groupTxt(p)} · 下面每項先換算成 0–100（贏過多少比例），再平均</div>${sub}</div></details>`;
  }).join("");
  return `<div class="bars">${rows}</div>${head}
    <div class="note">點每一列可以展開，看它是怎麼算出來的；滑鼠移到 ⓘ 或項目名稱上有說明。中間的細線是 50 分（平均）。分數是跟同一群股票比較的排名，不是絕對好壞。</div>`;
}

// ---------- stock page
let chart = null;
async function stock(tk) {
  let d;
  try { d = await load(`data/stocks/${encodeURIComponent(tk)}.json`); }
  catch (e) { $app.innerHTML = `<div class="loading">找不到 ${esc(tk)}。試試看 S&amp;P 500 或 Nasdaq-100 的代號。</div>`; return; }
  const bars = healthPanel(d);
  const kv = (pairs) => `<div class="kv">${pairs.map(([k, v]) => `<div><span>${k}</span><span>${v}</span></div>`).join("")}</div>`;
  const val = kv([["本益比 TTM", num(d.trailingPE, 1)], ["預估本益比", num(d.forwardPE, 1)], ["EV/EBITDA", num(d.enterpriseToEbitda, 1)],
    ["股價/營收", num(d.priceToSalesTrailing12Months, 1)], ["股價/淨值", num(d.priceToBook, 1)], ["自由現金流殖利率", pct(d.fcf_yield, 1, false)],
    ["殖利率", isNum(d.dividendYield) ? num(d.dividendYield, 2) + "%" : "–"],
    ["市值", d.currency && d.currency !== "USD" ? `${big(d.marketCap)} ${esc(d.currency)} · ${big(d.marketCap_usd)} USD` : big(d.marketCap)]]);
  const prof = kv([["毛利率", pct(d.grossMargins, 1, false)], ["營業利益率", pct(d.operatingMargins, 1, false)], ["淨利率", pct(d.profitMargins, 1, false)],
    ["ROE", pct(d.returnOnEquity, 1, false)], ["ROIC", d.sector === "Financials" ? "–" : pct(d.roic, 1, false)], ["營收成長(季 YoY)", cpct(d.revenueGrowth)], ["盈餘成長(季 YoY)", cpct(d.earningsGrowth)],
    ["負債/權益", num(d.debtToEquity, 0)], ["流動比", num(d.currentRatio, 2)], ["總負債", big(d.totalDebt) + (d.currency && d.currency !== "USD" ? " " + esc(d.currency) : "")],
    ["現金", big(d.totalCash) + (d.currency && d.currency !== "USD" ? " " + esc(d.currency) : "")]]);
  const tech = kv([["1 日", cpct(d.ret_1d, 2)], ["1 週", cpct(d.ret_1w)], ["1 月", cpct(d.ret_1m)], ["3 月", cpct(d.ret_3m)], ["今年", cpct(d.ret_ytd)], ["1 年", cpct(d.ret_1y)],
    ["vs 50 日線", cpct(d.px_vs_ma50)], ["vs 200 日線", cpct(d.px_vs_ma200)], ["距 52 週高", cpct(d.from_hi52)], ["52 週區間", `${num(d.lo52)} – ${num(d.hi52)}`],
    ["波動率(63天)", pct(d.vol_63d, 0, false)], ["Beta", num(d.beta, 2)], ["量 / 50日均量", isNum(d.vol_ratio) ? d.vol_ratio.toFixed(1) + "x" : "–"], ["放空比例", pct(d.shortPercentOfFloat, 1, false)]]);
  const street = kv([["分析師人數", d.numberOfAnalystOpinions ?? "–"], ["評等", esc(d.recommendationKey || "–")], ["評等均值 (1=強買 5=賣)", num(d.recommendationMean, 2)],
    ["目標價 均/高/低", `${num(d.targetMeanPrice)} / ${num(d.targetHighPrice)} / ${num(d.targetLowPrice)}`], ["距目標價", cpct(d.upside_to_target)],
    ["未來 12 月 EPS", num(d.ntm_eps)], ["EPS 修正 7/30/90 天", `${pct(d.eps_rev_7d)} / ${pct(d.eps_rev_30d)} / ${pct(d.eps_rev_90d)}`],
    ["30 天上調 / 下調", `<span class="up">${d.rev_up_30d ?? "–"}</span> / <span class="dn">${d.rev_down_30d ?? "–"}</span>`], ["下次財報", esc(d.next_earnings || "–")],
    ["內部人持股", pct(d.heldPercentInsiders, 1, false)], ["機構持股", pct(d.heldPercentInstitutions, 1, false)]]);
  const PER = { "0q": "本季", "+1q": "下季", "0y": "今年度", "+1y": "明年度" };
  const est = (d.estimates || []);
  const estT = table(["期間", "項目", "平均", "低", "高", "分析師", "去年同期", "成長"], est.map((e) => [PER[e.period] || esc(e.period), e.metric === "eps" ? "EPS" : "營收",
    e.metric === "eps" ? num(e.avg) : big(e.avg), e.metric === "eps" ? num(e.low) : big(e.low), e.metric === "eps" ? num(e.high) : big(e.high), e.numberOfAnalysts ?? "–",
    e.metric === "eps" ? num(e.year_ago) : big(e.year_ago), cpct(e.growth)]));
  const trT = table(["期間", "現在", "7天前", "30天前", "60天前", "90天前", "90天變化"], (d.eps_trend || []).map((e) => [PER[e.period] || esc(e.period), num(e.current), num(e["7daysAgo"]), num(e["30daysAgo"]), num(e["60daysAgo"]), num(e["90daysAgo"]),
    cpct(isNum(e.current) && isNum(e["90daysAgo"]) && e["90daysAgo"] !== 0 ? e.current / Math.abs(e["90daysAgo"]) - Math.sign(e["90daysAgo"]) : null)]));
  const ernT = table(["日期", "預估 EPS", "實際 EPS", "驚喜"], (d.earnings_hist || []).map((e) => [esc(String(e.date).slice(0, 10)), num(e.estimate), num(e.reported),
    isNum(e.reported) && isNum(e.estimate) && e.estimate !== 0 ? cpct((e.reported - e.estimate) / Math.abs(e.estimate)) : "–"]));
  const insT = table(["日期", "內部人", "職位", "交易", "股數", "金額"], (d.insiders || []).map((e) => [esc(String(e["Start Date"] || "").slice(0, 10)), esc(e.Insider), esc(e.Position),
    esc(e.Text || e.Transaction || ""), big(+e.Shares), big(+e.Value)]), { left: [1, 2, 3] });
  const newsH = `<div class="news">${(d.news || []).map((n) => `<a href="${esc(n.url)}" target="_blank" rel="noopener noreferrer">${esc(n.title)} <span>· ${esc(n.publisher || "")} · ${esc(String(n.published || "").slice(0, 10))}</span></a>`).join("") || `<span class="dim">無</span>`}</div>`;
  const peerT = table(["代號", "名稱", "健康", "1日", "今年", "預估PE", "市值"], (d.peers || []).map((p) => [tlink(p.t), esc(p.name), hbadge(p.health), cpct(p.d1, 2), cpct(p.ytd), num(p.fpe, 1), big(p.mcap)]), { left: [1] });

  $app.innerHTML = `<div class="hdr"><span class="tk">${esc(d.t)}</span><span>${esc(d.name || "")}</span><span class="dim">${esc(sec(d.sector))} · ${esc(d.industry || d.sub_industry || "")}</span>
      <span class="px">${num(d.close)}${d.currency && d.currency !== "USD" ? ` <span class="dim">${esc(d.currency)}</span>` : ""}</span>${d.market === "TW" ? `<span class="tag">台股 · ${twList(d)}</span>` : ""}${cpct(d.ret_1d, 2)}<span>健康 ${hbadge(d.health)}</span><span class="dim">收盤 ${esc(d.asof)}</span></div>
    <div class="grid">
      ${panel("價格走勢", "G", `<div class="btns" id="rng"><button data-n="126">6M</button><button data-n="252" class="on">1Y</button><button data-n="756">3Y</button></div><div id="chart"></div><div class="note">黃：收盤 · 藍：50 日均線 · 灰：200 日均線</div>`, "c8")}
      ${panel("健康分數", "H", bars, "c4")}
      ${panel("估值", "V", val, "c4")}
      ${panel("獲利與財務", "F", prof, "c4")}
      ${panel("價格與風險", "T", tech, "c4")}
      ${panel("華爾街預估", "E", street, "c6")}
      ${panel("預估明細", "", estT, "c6")}
      ${panel("EPS 預估變化（Yahoo 7–90 天）", "", trT, "c6")}
      ${panel("歷次財報", "", ernT, "c6")}
      ${panel("同業比較（同產業市值前 12）", "P", peerT, "c6")}
      ${panel("內部人交易", "I", insT, "c6")}
      ${extraPanels(d)}
      ${panel("新聞", "N", newsH, "c12")}
    </div>`;
  const draw = (n) => {
    const px = d.px.slice(-n), map50 = Object.fromEntries(d.ma50), map200 = Object.fromEntries(d.ma200);
    const xs = px.map((p) => Date.parse(p[0]) / 1000);
    const data = [xs, px.map((p) => p[1]), px.map((p) => map50[p[0]] ?? null), px.map((p) => map200[p[0]] ?? null)];
    const el = document.getElementById("chart");
    if (chart) chart.destroy();
    chart = new uPlot({
      width: el.clientWidth || 700, height: chartH(el.clientWidth || 700),
      series: [{}, { label: "收盤", stroke: "#ffd27a", width: 2 }, { label: "MA50", stroke: "#5aa9ff", width: 1.5 }, { label: "MA200", stroke: "#8a8a8a", width: 1.5 }],
      axes: [{ stroke: "#8a8a8a", grid: { stroke: "#1f1f1f" } }, { stroke: "#8a8a8a", grid: { stroke: "#1f1f1f" } }],
      cursor: { drag: { x: false, y: false } },
    }, data, el);
  };
  draw(252);
  document.querySelectorAll("#rng button").forEach((b) => b.onclick = () => {
    document.querySelectorAll("#rng button").forEach((x) => x.classList.remove("on"));
    b.classList.add("on");
    draw(+b.dataset.n);
  });
}

function extraPanels(d) {
  if (d.market === "TW") {
    const f = d.tw_flows || [];
    const sum = (k, n) => f.slice(-n).reduce((a, x) => a + (isNum(x[k]) ? x[k] : 0), 0);
    const sums = f.length ? kv2([["外資 5 日 / 20 日", `${lots(sum("foreign", 5))} / ${lots(sum("foreign", 20))}`],
      ["投信 5 日 / 20 日", `${lots(sum("trust", 5))} / ${lots(sum("trust", 20))}`], ["自營商 5 日 / 20 日", `${lots(sum("dealer", 5))} / ${lots(sum("dealer", 20))}`]]) : "";
    const ft = table(["日期", "外資", "投信", "自營商", "合計"], f.slice().reverse().map((x) => [esc(x.date), lots(x.foreign), lots(x.trust), lots(x.dealer), lots(x.total)]));
    const h = d.tw_holders || [];
    const last = h[h.length - 1], first = h[0];
    const hk = last ? kv2([["千張大戶持股", `${num(last.pct_1000, 2)}%${h.length > 1 ? ` <span class="${cls(last.pct_1000 - first.pct_1000)}">(${last.pct_1000 - first.pct_1000 >= 0 ? "+" : ""}${num(last.pct_1000 - first.pct_1000, 2)})</span>` : ""}`],
      ["400 張以上持股", `${num(last.pct_400, 2)}%`], ["股東人數", Math.round(last.holders).toLocaleString("en-US")], ["資料週", esc(last.date)]]) : `<span class="dim">無</span>`;
    const ht = h.length > 1 ? table(["週", "千張大戶 %", "400張+ %", "股東人數"], h.slice().reverse().map((x) => [esc(x.date), num(x.pct_1000, 2), num(x.pct_400, 2), Math.round(x.holders).toLocaleString("en-US")])) : `<div class="note">每週累積一筆，之後可以看變化趨勢。</div>`;
    return panel("三大法人買賣超（張）", "L", sums + ft, "c6", "證交所 · 近 20 日") + panel("大戶持股（集保股權分散）", "D", hk + ht, "c6", "每週");
  }
  const fu = d.funds13f || [], cg = d.congress || [];
  const fuT = table(["基金", "經理人", "季底", "股數", "市值 (USD)", "占組合", "本季變化"], fu.map((x) => [esc(x.fund), esc(x.manager), esc(x.period),
    big(x.shares), big(x.value), pct(x.weight, 1, false), stTag(x.status, x.chg)]), { left: [1] });
  const cgT = table(CGH(), cg.map((x) => cgRow(x)), { left: [2, 3, 5, 7] });
  return panel("名人基金持股（13F）", "B", fuT + `<div class="note">每季申報、最多延遲 45 天；只含美股多頭部位 · <a href="#/smart">全部基金 →</a></div>`, "c6") +
    panel("美國眾議員交易", "C", cgT + `<div class="note">近一年申報；金額為區間</div>`, "c6");
}
const kv2 = (pairs) => `<div class="kv">${pairs.map(([k, v]) => `<div><span>${k}</span><span>${v}</span></div>`).join("")}</div>`;

// ---------- smart money (F5)
async function smart(params) {
  const s = await load("data/smart.json");
  const funds = s.funds || [];
  const fi = Math.max(0, funds.findIndex((f) => String(f.cik) === params.get("fund")));
  const f = funds[fi];
  const posT = (arr, extra) => table(["代號", "名稱", "占組合", "市值 (USD)", ...(extra || ["本季變化"])], (arr || []).map((x) => [x.t ? tlink(x.t) : '<span class="dim">–</span>',
    esc(x.name), pct(x.weight, 1, false), big(x.status === "exit" ? x.prev_value : x.value), x.status === "exit" ? '<span class="dn">出清</span>' : stTag(x.status, x.chg)]), { left: [1] });
  const fundSel = `<div class="btns fund">${funds.map((x, i) => `<button data-c="${x.cik}" class="${i === fi ? "on" : ""}">${esc(x.fund.split(" ")[0])}</button>`).join("")}</div>`;
  const fundHdr = f ? `<div class="kv" style="margin:6px 0">
      <div><span>基金</span><span>${esc(f.fund)}</span></div><div><span>經理人</span><span>${esc(f.manager)}</span></div>
      <div><span>持股季底 / 申報日</span><span>${esc(f.period)} / ${esc(f.filed)}</span></div>
      <div><span>美股持股總值 / 檔數</span><span>${big(f.total)} USD / ${f.n}</span></div></div>
      ${f.period && s.asof && (Date.parse(s.asof) - Date.parse(f.period)) / 864e5 > 140 ? `<div class="note am">這家最新申報較舊（季底 ${esc(f.period)}）。</div>` : ""}` : "";
  const tw = s.tw_flows || {};
  const twBlock = tw.date ? `<div class="btns" id="twr"><button data-r="1" class="on">${esc(tw.date)}</button><button data-r="5">近 5 日 (${esc(tw.days5[0])} 起)</button></div>
      <div id="twflows" style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px"></div>
      <div class="note">全部上市＋上櫃股票，單位：張（1 張＝1,000 股）。「櫃」＝上櫃。有連結的是網站追蹤的 200 檔台股（台灣50＋中型100＋富櫃50）。</div>` : `<span class="dim">無資料</span>`;
  const cs = s.congress_stats || {};
  $app.innerHTML = `<div class="grid">
    ${panel("名人基金持股（SEC 13F）", "F5", `${fundSel}${fundHdr}
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
        <div><div class="dim">前 25 大持股</div>${posT(f && f.top)}</div>
        <div><div class="dim">新買進</div>${posT(f && f.new)}<div class="dim" style="margin-top:8px">加碼最多</div>${posT(f && f.add)}</div>
        <div><div class="dim">減碼最多</div>${posT(f && f.cut)}</div>
        <div><div class="dim">出清（顯示上季市值）</div>${posT(f && f.exit)}</div>
      </div>
      <div class="note">資產超過 1 億美元的機構，每季結束後 45 天內要申報季底的美股持股。看不到放空、海外股票、季中買賣和買進價格。「本季變化」是和上一季的股數比較。</div>`, "c12")}
    ${panel("美國眾議員交易（STOCK Act）", "C", `<div class="filters"><input id="cgq" size="34" placeholder="篩選議員或代號，例如 Pelosi、NVDA">
        <select id="cgtx"><option value="">買＋賣</option><option value="P">只看買進</option><option value="S">只看賣出</option></select>
        <span class="dim" id="cgn"></span></div><div id="cgtable"></div>
      <div class="note">近一年申報（共讀取 ${cs.filings ?? "–"} 份申報、${cs.trades ?? "–"} 筆股票交易）。議員本人、配偶、子女的交易需在 45 天內申報，金額只有區間。
      ${cs.unreadable ? `另有 ${cs.unreadable} 份是手寫掃描檔，無法自動讀取：${(s.congress_unreadable || []).slice(0, 15).map((x) => `<a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.member)} ${esc(String(x.filed).slice(5, 10))}</a>`).join("、")}` : ""}
      <br>參議院：官方網站會擋掉所有程式自動讀取，免費的整理資料也已關閉，所以只能手動查 →
      <a href="https://efdsearch.senate.gov/search/" target="_blank" rel="noopener noreferrer">參議院財產申報查詢</a>（勾選同意後，Report Type 選 Periodic Transactions）。</div>`, "c12")}
    ${panel("台股三大法人買賣超", "L", twBlock, "c12", "證交所")}
  </div>`;
  document.querySelectorAll(".btns.fund button").forEach((b) => b.onclick = () => { location.hash = "#/smart?fund=" + b.dataset.c; });
  const drawTw = (r) => {
    const k = r === "5" ? "5" : "";
    document.getElementById("twflows").innerHTML = `<div>${flowT(tw[`foreign${k}_buy`], "外資買超")}</div><div>${flowT(tw[`foreign${k}_sell`], "外資賣超")}</div>
      <div>${flowT(tw[`trust${k}_buy`], "投信買超")}</div><div>${flowT(tw[`trust${k}_sell`], "投信賣超")}</div>`;
  };
  if (tw.date) {
    drawTw("1");
    document.querySelectorAll("#twr button").forEach((b) => b.onclick = () => {
      document.querySelectorAll("#twr button").forEach((x) => x.classList.toggle("on", x === b)); drawTw(b.dataset.r);
    });
  }
  const all = s.congress || [];
  const drawCg = () => {
    const q = document.getElementById("cgq").value.trim().toLowerCase(), tx = document.getElementById("cgtx").value;
    const rows = all.filter((x) => (!q || (x.member || "").toLowerCase().includes(q) || (x.t || "").toLowerCase() === q || (x.name || "").toLowerCase().includes(q))
      && (!tx || (tx === "P" ? x.tx === "P" : String(x.tx).startsWith("S"))));
    document.getElementById("cgn").textContent = `${rows.length} 筆`;
    document.getElementById("cgtable").innerHTML = table(CGH(), rows.slice(0, 200).map((x) => cgRow(x)), { left: [2, 3, 5, 7] });
  };
  if (params.get("q")) document.getElementById("cgq").value = params.get("q");
  document.getElementById("cgq").addEventListener("input", drawCg);
  document.getElementById("cgtx").addEventListener("input", drawCg);
  drawCg();
}

function chartH(w) { return Math.round(Math.max(200, Math.min(300, w * 0.6))); }

// ---------- router
async function route() {
  const h = location.hash.replace(/^#/, "") || "/";
  const [path, qs] = h.split("?");
  const params = new URLSearchParams(qs || "");
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("on", a.getAttribute("href") === "#" + path));
  if (!(await ensureKey())) return;
  document.getElementById("lockbtn").hidden = !KEYINFO;
  try {
    if (!document.getElementById("asof").textContent) {
      const o = await load("data/overview.json");
      document.getElementById("asof").textContent = updText(o);
    }
    if (path.startsWith("/stock/")) await stock(decodeURIComponent(path.slice(7)).toUpperCase());
    else if (path === "/screener") await screener(params);
    else if (path === "/sectors") await sectors();
    else if (path === "/calendar") await calendar();
    else if (path === "/smart") await smart(params);
    else await overview(params);
  } catch (e) {
    $app.innerHTML = `<div class="loading">載入失敗：${esc(e.message)}</div>`;
  }
  window.scrollTo(0, 0);
}
document.getElementById("cmd").addEventListener("submit", (e) => {
  e.preventDefault();
  const v = document.getElementById("cmdin").value.trim().toUpperCase().replace(/\s+US$/, "").replace(/\./g, "-");
  document.getElementById("cmdin").value = "";
  if (!v) return;
  if (v === "SCR" || v === "SCREENER") location.hash = "#/screener";
  else if (v === "TW" || v === "台股") location.hash = "#/screener?mkt=tw";
  else if (v === "HOME" || v === "MAIN") location.hash = "#/";
  else if (v === "13F" || v === "FUNDS" || v === "SMART" || v === "大戶") location.hash = "#/smart";
  else if (v === "PELOSI" || v === "CONGRESS") location.hash = "#/smart?q=" + (v === "PELOSI" ? "pelosi" : "");
  else location.hash = "#/stock/" + encodeURIComponent(v);
});
document.addEventListener("keydown", (e) => {
  const map = { F1: "#/", F2: "#/screener", F3: "#/sectors", F4: "#/calendar", F5: "#/smart" };
  if (map[e.key]) { e.preventDefault(); location.hash = map[e.key]; }
  if (e.key === "/" && document.activeElement.tagName !== "INPUT") { e.preventDefault(); document.getElementById("cmdin").focus(); }
});
document.getElementById("lockbtn").addEventListener("click", lock);
window.addEventListener("hashchange", route);
window.addEventListener("resize", () => { if (chart) { const el = document.getElementById("chart"); if (el) chart.setSize({ width: el.clientWidth, height: chartH(el.clientWidth) }); } });
route();
