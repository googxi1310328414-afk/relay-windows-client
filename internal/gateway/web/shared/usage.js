"use strict";

// Decimal SI units. Raw counts stay intact in the report and exports.
function tokenCount(value, exact = false) {
  const n = Number(value);
  if (!Number.isFinite(n) || value == null) return "—";
  if (exact || n < 1000) return fmtNumber(n);
  const [scale, unit] = n >= 1e9 ? [1e9,"B"] : n >= 1e6 ? [1e6,"M"] : [1e3,"K"];
  const rounded = +(n / scale).toFixed(2);
  if (rounded === 1000 && unit !== "B") return unit === "K" ? "1M" : "1B";
  return rounded + unit;
}
function usageMoney(usd) {
  if (usd == null || !Number.isFinite(Number(usd))) return "—";
  const n = Number(usd);
  if (n > 0 && n < .000001) return "<$0.000001";
  return "$" + n.toLocaleString("en-US", {minimumFractionDigits:2, maximumFractionDigits:n >= 1 ? 2 : 6});
}
function usagePercent(part, total) {
  if (!total || part == null) return "—";
  if (part === total) return "100%";
  const pct = 100 * part / total;
  if (part > 0 && pct < .01) return "<0.01%";
  if (part < total && +pct.toFixed(2) === 100) return ">99.99%";
  if (part > total && +pct.toFixed(2) === 100) return ">100%";
  return +pct.toFixed(2) + "%";
}
// Input already includes cached tokens. Missing output on a legacy record
// is not the same as a measured zero.
function previousTurnTotal(input, output) {
  if (!Number.isSafeInteger(input) || input <= 0 || !Number.isSafeInteger(output) || output < 0) return null;
  const total = input + output;
  return Number.isSafeInteger(total) ? total : null;
}
function cacheRateBase(input, read) {
  return Number.isSafeInteger(input) && input>0 && Number.isSafeInteger(read) && read>=0 && read<=input ? input : null;
}
function cacheRateRead(read, base) {
  return cacheRateBase(base,read) == null ? null : read;
}
function cacheRate(v) {
  if (!v || !(v.cache_reports > 0)) return "—";
  return usagePercent(cacheRateRead(v.cached_tokens,v.cache_input_tokens),v.cache_input_tokens);
}
function cacheRateNote(v,exact) {
  if (cacheRate(v)==="—") return "未上报有效缓存明细";
  return "缓存读取 "+tokenCount(v.cached_tokens,exact)+" ÷ 已上报输入 "+tokenCount(v.cache_input_tokens,exact)+
    " · 命中请求 "+fmtNumber(v.cache_hits)+" / "+fmtNumber(v.cache_reports)+"（"+usagePercent(v.cache_hits,v.cache_reports)+"）";
}
function estimate(v) { return v.priced_tokens ? usageMoney(v.estimated_usd) : "—"; }

const productNames = {
  api:"API 接入",
  antigravity:"Antigravity",
  claude:"Claude",
  dots:"Dot", chatgpt:"ChatGPT", codex:"Codex", "web-chat":"手机 / Web 对话", work:"工作 / Work",
  wham:"账号与额度查询", connectors:"连接器", portal:"应用预览", cloudws:"云端任务",
  bizws:"业务连接", envregistry:"环境注册", nativepush:"消息推送", relay:"网络中继", other:"其他"
};
// Estimates are shown alongside provider counts and excluded from billing.
function tokenRecords(u) {
  return Number(u?.metered_requests||0) + Number(u?.local_requests||0);
}
// Split only measured output. Keep unclassified output visible in mixed history.
function outputBreakdown(u,exact=false) {
  const n=u?.reasoning_output_tokens, text=u?.text_output_tokens;
  if (!u?.output_split_reports || !Number.isSafeInteger(n) || !Number.isSafeInteger(text)) return "";
  const rest=u.output_tokens-n-text;
  return "思考 "+tokenCount(n,exact)+" · 正文 "+tokenCount(text,exact)+(rest>0?" · 未拆分 "+tokenCount(rest,exact):"");
}
function tokenBreakdown(u,exact) {
  const billed=Number(u.input_tokens||0)+Number(u.output_tokens||0);
  const local=Number(u.local_input_tokens||0)+Number(u.local_output_tokens||0);
  if(!local)return tokenCount(billed,exact);
  return (u.metered_requests?tokenCount(billed,exact)+" + ":"")+"≈"+tokenCount(local,exact);
}
function usageSummaryHTML(u,days,exact) {
  const count = n => tokenCount(n,exact);
  const total = u.input_tokens + u.output_tokens;
  const range = days === 1 ? "近 24 小时" : "近 "+days+" 天";
  const cards = [
    [range+"请求数",fmtNumber(u.request_count),fmtNumber(u.error_count)+" 次错误 · "+usagePercent(u.error_count,u.request_count)],
    [u.local_requests?(u.metered_requests?"实报与估算 Token":"可见文字估算 Token"):"Token 总量",tokenBreakdown(u,exact),u.local_requests?"上游实报 "+fmtNumber(u.metered_requests)+" 次 · 本地估算 "+fmtNumber(u.local_requests)+" 次":"输入 "+count(u.input_tokens)+" · 输出 "+count(u.output_tokens)+(u.output_split_reports?" · "+outputBreakdown(u,exact):"")],
    ["缓存命中率",cacheRate(u),cacheRateNote(u,exact)],
    ["API 等效金额",estimate(u),u.priced_tokens ? (u.priced_tokens < total ? "部分计价 · " : "")+(u.priced_cache_reports ? "节省 "+usageMoney(u.saved_usd) : "按普通输入估算") : total ? "模型或档位未定价" : "暂无可计价用量"]
  ];
  return cards.map(([label,value,note])=>'<div><h3>'+esc(label)+'</h3><strong>'+esc(value)+'</strong><small>'+esc(note)+'</small></div>').join("");
}

function usageGroupsHTML(report, dimension, exact, personal=false) {
  const products = dimension === "product";
  const groups = products ? report.by_product : report.by_model;
  if (!groups?.length) return '<p class="meter-empty muted">'+(products ? "当前时段暂无请求。" : "当前时段没有上报 Token 的模型。")+'</p>';
  const total = report.input_tokens + report.output_tokens;
  const labels = ["请求","输入","输出","缓存读取","命中率","等效 USD"];
  const head = '<div class="meter-row meter-head"><span>'+(products ? "应用 / 来源" : "模型")+'</span>' +
    labels.map(s=>'<span>'+s+'</span>').join("")+'</div>';
  const rows = groups.map(g=>{
    const name = products ? productNames[g.key] || "其他" : g.key === "unpriced" ? "未定价 / 未知" : g.key;
    const tokens = g.input_tokens + g.output_tokens;
    const count = n => tokenCount(n,exact);
    const values = [fmtNumber(g.request_count),g.metered_requests ? count(g.input_tokens) : g.local_requests ? "≈"+count(g.local_input_tokens) : "—",
      g.metered_requests ? count(g.output_tokens) : g.local_requests ? "≈"+count(g.local_output_tokens) : "—",g.cache_reports ? count(g.cached_tokens) : "—",
      cacheRate(g),estimate(g)];
    const detail = (g.local_requests ? `可见文本估算 ${fmtNumber(g.local_input_tokens)} 输入 / ${fmtNumber(g.local_output_tokens)} 输出 · ` : "")+"错误 "+fmtNumber(g.error_count)+" 次 · 上游实报 "+fmtNumber(g.metered_requests)+" 次 · "+cacheRateNote(g,exact)+(g.output_split_reports?" · "+outputBreakdown(g,exact):"")+
      " · 计价覆盖 "+usagePercent(g.priced_tokens,tokens)+" · 缓存节省 "+(g.priced_cache_reports ? usageMoney(g.saved_usd) : "—");
    const costs = g.priced_tokens ? '<p>普通输入 '+esc(usageMoney(g.input_usd))+' · 缓存读取 '+
      esc(g.priced_cache_reports ? usageMoney(g.cache_usd) : "—")+(g.cache_write_tokens?' · 缓存写入 '+esc(usageMoney(g.cache_write_usd)):'')+' · 输出 '+esc(usageMoney(g.output_usd))+'</p>' : "";
    return '<details class="meter-line" data-usage-key="'+esc(g.key)+'"><summary class="meter-row"><span class="meter-name"><span>'+
      icon("right",13)+esc(name)+'</span><progress aria-label="Token 占比" value="'+tokens+'" max="'+Math.max(1,total)+'"></progress></span>'+
      values.map((v,i)=>'<span data-label="'+labels[i]+'">'+esc(v)+'</span>').join("")+
      '<span class="meter-total">'+(tokenRecords(g)?tokenBreakdown(g,exact):"—")+'</span></summary><p>'+esc(detail)+'</p>'+costs+
      (personal ? window.RelayRecords.tierTotals(g) : "")+'</details>';
  }).join("");
  return head + rows;
}

// One component for the admin dashboard, employee portal, local UI and PWA.
// The host supplies the authenticated fetch and, where applicable, its trend chart.
function usagePanel(host, {load, summary, onRender, onExpired} = {}) {
  let data = null, days = 30, dimension = "product", exact = false, sequence = 0, controller;
  host.classList.add("meter-panel");
  host.innerHTML = (load ? '<div class="meter-controls"><div class="meter-tabs" role="group" aria-label="用量时间范围">'+
    [1,7,30].map(n=>'<button type="button" data-days="'+n+'">'+(n===1?"24 小时":n+" 天")+'</button>').join("")+
    '</div><button type="button" class="btn small" data-meter-refresh aria-label="刷新用量">'+icon("refresh",15)+'刷新</button></div>' : "")+
    '<p class="meter-status" role="status" hidden></p><div class="meter-content" hidden>'+
    (summary ? "" : '<div class="meter-stats"></div>')+
    '<div class="meter-controls"><div class="meter-tabs" role="group" aria-label="用量分组">'+
    '<button type="button" data-dimension="product">按应用</button><button type="button" data-dimension="model">按模型</button></div>'+
    '<button type="button" class="btn small ghost" data-exact aria-pressed="false">精确数值</button></div>'+
    '<div class="meter-groups"></div><div class="meter-foot"></div>'+
    '<details class="meter-help"><summary>统计与估价说明</summary><p>缓存命中率 = 本轮缓存读取 ÷ 本轮总输入。首轮也可计算。汇总时先分别加总同一批请求的读取量与输入量，再相除。</p>'+
    '<p>输入已包含缓存读取和写入。明确上报零读取算未命中，未上报、无输入或计数异常的请求不参与比率。命中请求占比是有缓存读取的请求数除以有效上报数。</p>'+
    '<p>API 等效金额按标准文本价格逐条估算，分别计算普通输入、缓存读取、写入和输出。支持长上下文费率的模型按单次总输入选档。缓存节省仅表示读取折扣。缺少缓存明细按普通输入估算，未定价的模型或档位不计入。实时语音按文本折算，生成图片按文本输入和图像输出折算。未计入其他模态差价或工具费用。</p>'+
    '<p>Relay 按请求档位估算 Fast 和 Ultrafast 的套餐内点数、购买点数与 API 等效金额。上游回执仅供核对。实际扣除以官方账单为准。</p>'+
    '<p>K = 千，M = 百万，B = 十亿。参考价日期为 2026-12-21。点击分组行可查看详情。</p></details></div>';
  const status = host.querySelector(".meter-status");
  const content = host.querySelector(".meter-content");
  const stats = summary || host.querySelector(".meter-stats");
  const groups = host.querySelector(".meter-groups");
  const dayButtons = [...host.querySelectorAll("[data-days]")];
  const dimensionButtons = [...host.querySelectorAll("[data-dimension]")];
  let summaryHTML = "", groupHTML = "";
  stats.classList.add("meter-stats");
  function mark(buttons, selected) {
    const before = buttons.find(b => b.getAttribute("aria-pressed") === "true");
    for (const b of buttons) b.setAttribute("aria-pressed",String(b === selected));
    window.RelayMotion?.indicate(before,selected);
  }
  function display(message = "", direction = 0, regroup = false) {
    status.textContent = message;
    status.hidden = !message;
    content.hidden = !data;
    mark(dayButtons,dayButtons.find(b => data && +b.dataset.days === days));
    mark(dimensionButtons,dimensionButtons.find(b => b.dataset.dimension === dimension));
    host.querySelector("[data-exact]").setAttribute("aria-pressed",String(exact));
    // The admin overview renders its own interactive summary in onRender.
    const nextSummary = !summary && data ? usageSummaryHTML(data,days,exact) : "";
    if (nextSummary !== summaryHTML || !data) {
      const before = [...stats.querySelectorAll("strong")].map(node => node.textContent);
      stats.innerHTML = summaryHTML = nextSummary;
      stats.querySelectorAll("strong").forEach((node,i) => {
        if (before[i] !== node.textContent) window.RelayMotion?.play(node,[
          {opacity:.5, translate:"0 5px"}, {opacity:1, translate:"0 0"}
        ],{duration:210, delay:i*25, fill:"backwards"});
      });
    }
    const nextGroups = data ? usageGroupsHTML(data,dimension,exact,host.id==="portalUsage") : "";
    if (nextGroups !== groupHTML) {
      const open = new Set([...groups.querySelectorAll("details[open]")].map(row => row.dataset.usageKey));
      const focus = groups.contains(document.activeElement) && document.activeElement.closest("details")?.dataset.usageKey;
      const initial = !groupHTML;
      groups.innerHTML = groupHTML = nextGroups;
      if (!regroup && (open.size || focus)) {
        for (const row of groups.querySelectorAll("details")) {
          row.open = open.has(row.dataset.usageKey);
          if (focus === row.dataset.usageKey) row.querySelector("summary").focus({preventScroll:true});
        }
      }
      if (data && (initial || direction)) {
        window.RelayMotion?.enter(groups,direction);
        [...groups.querySelectorAll("progress")].slice(0,8).forEach((bar,i) =>
          window.RelayMotion?.play(bar,[{clipPath:"inset(0 100% 0 0)"},{clipPath:"inset(0)"}],
            {duration:310,delay:i*20,fill:"backwards"}));
      }
    }
    const info = host.querySelector(".meter-foot");
    if (!data) { info.textContent = ""; return; }
    const date = new Date(data.until);
    const stamp = Number.isFinite(date.getTime()) ? "截至 "+ date.toISOString().slice(5,16).replace("T"," ")+" UTC · " : "";
    info.textContent = stamp+(data.local_requests?`本地估算 ${fmtNumber(data.local_requests)} 次，输入 ${fmtNumber(data.local_input_tokens)}、输出 ${fmtNumber(data.local_output_tokens)}，未计入实报及费用。`:"")+"有 Token 记录 "+fmtNumber(tokenRecords(data))+" / "+fmtNumber(data.request_count)+" 次 · 有缓存读取 "+
      (data.cache_reports ? fmtNumber(data.cache_hits)+" / "+fmtNumber(data.cache_reports)+" 次" : "未上报")+
      " · 计价覆盖 "+usagePercent(data.priced_tokens,data.input_tokens+data.output_tokens)+
      (data.history_limited ? " · 受日志保留上限影响，较早记录可能缺失。" : "");
  }
  function cancel(){
    ++sequence;
    controller?.abort();
    controller=null;
    if (host.hasAttribute("aria-busy")) {
      status.hidden = true;
      status.textContent = "";
    }
    host.removeAttribute("aria-busy");
  }
  function set(report,n=30) {
    cancel();
    const direction = data ? Math.sign(n-days) : 0;
    data = report;
    days = n;
    display(report ? "" : "统计暂不可用，请稍后刷新。",direction);
    if (report) onRender?.(report,days,exact);
  }
  async function refresh(n = days, force = false) {
    cancel();
    controller=new AbortController();
    const id=sequence;
    host.setAttribute("aria-busy","true");
    status.textContent = "正在更新用量…";
    status.hidden = false;
    try {
      const report = await load(n,controller.signal,force);
      if (id === sequence) set(report,n);
    } catch (e) {
      if (id !== sequence) return;
      host.removeAttribute("aria-busy");
      if (e.status===401 && onExpired) return onExpired();
      display(data ? "更新失败，仍显示上一次的统计。" : "暂时无法读取用量，请稍后刷新。");
    }
  }
  function groupBy(key) {
    if (!data || dimension === key) return;
    dimension = key;
    display(status.textContent,key === "model" ? 1 : -1,true);
  }
  window.RelayMotion?.swipe(groups,{next:()=>groupBy("model"),prev:()=>groupBy("product")});
  host.addEventListener("keydown",e=>{
    const btn = e.target.closest(".meter-tabs button");
    if (!btn || e.altKey || e.ctrlKey || e.metaKey || !["ArrowLeft","ArrowRight"].includes(e.key)) return;
    const next = e.key === "ArrowRight" ? btn.nextElementSibling : btn.previousElementSibling;
    if (!next) return;
    e.preventDefault();
    next.focus({preventScroll:true});
    next.click();
  });
  host.addEventListener("click",e=>{
    const btn = e.target.closest("button");
    if (!btn) return;
    if (btn.hasAttribute("data-meter-refresh")) return refresh(days, true);
    if (btn.dataset.days) return refresh(+btn.dataset.days, false);
    if (btn.dataset.dimension) return groupBy(btn.dataset.dimension);
    if (!btn.hasAttribute("data-exact")) return;
    exact = !exact;
    display(status.textContent);
    if (data) onRender?.(data,days,exact);
  });
  return {set,refresh,cancel,clear() {
    cancel();
    data = null;
    days = 30;
    dimension = "product";
    exact = false;
    host.removeAttribute("aria-busy");
    display();
  }};
}
