// Shared by the gateway pages and the enrolled local console. A page refresh
// reads the central snapshot only. No browser ever polls X or a third party.
const RelayResets = (() => {
  const page = document.querySelector("[data-reset-page]");
  const banners = [...document.querySelectorAll("[data-reset-alert]")];
  const local = document.querySelector('[data-tab="overview"]');
  const mine = local ? '<button type="button" data-rf="overview">看我的额度</button>' :
    page?.closest("#dashboardWrap") ? '<a href="#myPlan">看我的额度</a>' : "";
  const zone = new Intl.DateTimeFormat("en-GB", {timeZone:"Asia/Shanghai", year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",hourCycle:"h23"});
  const names = {regular:"已重置",banked:"备用额度",scheduled:"重置预告",reported:"等待核实",related:"重置讨论",post:"其他动态"};
  const filters = [["reset","重置消息"],["banked","备用额度"],["all","全部动态"]];
  const limit=12, day=86400000;
  const sources = '<a href="https://codex-reset.com/" target="_blank" rel="noopener noreferrer">codex-reset.com</a> · <a href="https://codex-resets.com/" target="_blank" rel="noopener noreferrer">codex-resets.com</a>';
  let data, openPage, pending, timer, clockTimer, lastRead=0, shown=limit, tab="reset", offline=false, disconnected=false;
  let read = async signal => {
    const resp=await fetch("/api/public/codex-resets",{cache:"no-store",credentials:"omit",redirect:"error",signal});
    if(!resp.ok) throw Error("读取失败");
    return resp.json();
  };
  function stamp(iso) {
    const parts = Object.fromEntries(zone.formatToParts(new Date(iso)).map(v=>[v.type,v.value]));
    return {date:`${parts.year}年${Number(parts.month)}月${Number(parts.day)}日`, clock:`${parts.hour}:${parts.minute}`};
  }
  function when(iso,before=false) {
    const t=stamp(iso);
    return `<time datetime="${esc(iso)}">${t.date} <span class="rf-clock">${t.clock}${before?" 前":""}</span></time>`;
  }
  function link(p) {
    return `<a class="rf-original" href="https://x.com/thsottiaux/status/${p.id}" target="_blank" rel="noopener noreferrer">X 原帖 ${icon("external")}</a>`;
  }
  function title(p) {
    if(p.arrived_at)return "站内实测 · Codex 周额度已重置";
    const due=Date.parse(p.scheduled_for);
    if(p.kind==="reported")return "Tibo · Codex 重置动态 · 等待核实";
    if(p.kind==="scheduled") {
      if(!Number.isFinite(due))return "Tibo · Codex 重置预告 · 时间待定";
      if(p.next_scheduled_for)return due<=Date.now()?"Tibo · 下一次重置等待确认":"Tibo · 下一次重置预告";
      return due<=Date.now() ? "Tibo · 重置预告时间已过，等待确认" : "Tibo · Codex 重置预告";
    }
    return p.kind==="banked" ? "Tibo · Codex 备用重置额度公告" : "Tibo · Codex 额度已重置";
  }
  function clockLine(p,zoneLabel="北京时间") {
    if(p.arrived_at) {
      const t=stamp(p.arrived_at);
      return `<span>检测于${zoneLabel} ${t.date}</span> <strong>${t.clock}</strong>`;
    }
    const planned=p.kind==="scheduled" && Number.isFinite(Date.parse(p.scheduled_for));
    const t=stamp(planned?p.scheduled_for:p.published_at);
    return `<span>${planned?"":"发布于"}${zoneLabel} ${t.date}</span> <time class="rf-clock"><strong>${t.clock}</strong>${planned && p.before?" 前":""}</time>`;
  }
  function span(ms) {
    const minutes=Math.floor(ms/60000), hours=Math.floor(minutes/60);
    if(minutes<1)return "不到 1 分钟";
    if(!hours)return minutes+" 分钟";
    if(hours<24)return hours+" 小时"+(minutes%60?" "+minutes%60+" 分":"");
    return Math.floor(hours/24)+" 天"+(hours%24?" "+hours%24+" 小时":"");
  }
  // The track follows the forecast. Only an observed arrival can stop it early.
  function timing(p,now,recent) {
    const at=Date.parse(p.published_at), arrived=Date.parse(p.arrived_at);
    const scheduled=p.kind==="scheduled", due=Date.parse(p.scheduled_for||p.next_scheduled_for);
    const elapsed=now-(arrived||at);
    const ago=elapsed<60000?"刚刚":elapsed<3600000?Math.floor(elapsed/60000)+" 分钟前":
      elapsed<day?Math.floor(elapsed/3600000)+" 小时前":Math.floor(elapsed/day)+" 天前";
    const left=arrived?ago+"到账":scheduled&&due?(due>now?"还有 ":"已过 ")+span(Math.abs(due-now)):ago;
    const label=`<strong class="reset-left">${left}</strong>`;
    if(!recent || !at || (!scheduled && !(arrived&&due)))return label;
    const state=arrived?"is-in":!due?"is-open":due<=now?"is-over":"is-on";
    const ratio=due>at?Math.max(0,Math.min(1,((arrived||now)-at)/(due-at))):due?1:0;
    const position=(ratio*100).toFixed(2)+"%";
    const to=arrived?(arrived===due?"和预告同时":(arrived<due?"比预告早 ":"比预告晚 ")+span(Math.abs(due-arrived))):
      !due?"时间待定":(due<=now?"原定 ":"")+when(p.scheduled_for||p.next_scheduled_for,p.before)+(due>now?"重置":"");
    return label+`<div class="reset-run ${state}">
      <span>发帖 ${when(p.published_at)}</span>
      <span class="reset-lane" aria-hidden="true"><svg width="100%" height="28">
        <rect width="100%" height="12" y="8" rx="6" class="rf-ahead"/>
        <rect width="${position}" height="12" y="8" rx="6"/>
        <rect x="${position}" width="20" height="20" y="4" rx="10" class="rf-knob"/>
      </svg></span><span class="reset-to">${to}</span></div>`;
  }
  // Recheck wrapped lines after resizing, changing text size or revealing a hidden view.
  const folds = new ResizeObserver(entries=>{
    for(const {target} of entries) {
      const button=target.nextElementSibling;
      if(button.getAttribute("aria-expanded")==="false")button.hidden=target.scrollHeight<=target.clientHeight+4;
    }
  });
  const expanded = new Set();
  function bodyText(key,text) {
    const open=expanded.has(key);
    return `<p class="rf-content" dir="auto">${text}</p><button type="button" class="rf-expand" data-post="${key}" aria-expanded="${open}"${open?"":" hidden"}>${open?"收起":"展开全文"}</button>`;
  }
  function selected(p,filter=tab) {return filter==="all" || (filter==="reset" ? ["regular","scheduled","banked","reported"].includes(p.kind) : p.kind==="banked")}
  function originalText(p) {
    return esc(p.text.replace(/https?:\/\/t\.co\/[A-Za-z0-9]+/g,"").trim() || "在 X 查看完整内容");
  }
  function line(p) {
    const t=stamp(p.published_at);
    let timing="";
    if(p.arrived_at)timing=`<div class="rf-plan rf-observed">站内确认到账 · ${when(p.arrived_at)}</div>`;
    else if(p.next_scheduled_for)timing=`<div class="rf-plan">下一次预告 · ${when(p.next_scheduled_for,p.before)}</div>`;
    else if(p.kind==="scheduled" && p.scheduled_for)timing=`<div class="rf-plan">预告时间 · ${when(p.scheduled_for,p.before)}</div>`;
    return `<li class="rf-line">
      <time class="rf-published" datetime="${esc(p.published_at)}"><span>${t.date}</span><b>${t.clock}</b></time>
      <div class="rf-body"><span class="rf-kind rf-${p.kind}">${names[p.kind]}</span>${timing}
        ${bodyText(p.id,originalText(p))}</div>${link(p)}</li>`;
  }
  function highlights(now) {
    const posts=data?.posts||[];
    let featured=posts.find(p=>["regular","scheduled","banked","reported"].includes(p.kind));
    const observed=Date.parse(data?.weekly_reset_at);
    // A single post may announce both the current reset and tomorrow's.
    let upcoming=featured?.next_scheduled_for && !featured.arrived_at && now-Date.parse(featured.next_scheduled_for)<day
      ? {...featured,kind:"scheduled",scheduled_for:featured.next_scheduled_for} : null;
    // The current arrival and the next forecast can be separate posts.
    // Keep both clocks and source links, even after a later index refresh.
    const recentArrival=observed<=now && now-observed<day;
    if(recentArrival && featured?.kind==="scheduled" && !featured.scheduled_banked &&
       Date.parse(featured.published_at)>observed && Date.parse(featured.scheduled_for)>observed &&
       !/\b(?:banked|5[ -]?(?:h|hours?)|five[ -]hours?)\b/i.test(featured.text)) {
      upcoming=featured;
    }
    if(Number.isFinite(observed) && (!featured || observed>=Date.parse(featured.published_at) ||
       (recentArrival && upcoming && Date.parse(upcoming.scheduled_for)>observed))) {
      const matched=posts.find(p=>Date.parse(p.arrived_at)===observed);
      if(matched)featured=matched;
      else if(recentArrival && (upcoming || !(Date.parse(featured?.scheduled_for)>observed))) {
        // No matching post. Never attribute a site observation to an X author.
        featured={kind:"regular",arrived_at:data.weekly_reset_at};
      }
    }
    if(upcoming && now-Date.parse(featured.arrived_at||featured.published_at)>=day) {
      featured=upcoming;
      upcoming=null;
    }
    return {featured,upcoming};
  }
  function render(){
    const posts=data?.posts||[], now=Date.now();
    const {featured,upcoming}=highlights(now);
    const nextTime=upcoming?`${when(upcoming.scheduled_for,upcoming.before)}${Date.parse(upcoming.scheduled_for)<=now?" · 等待确认":""}`:"";
    const stale=offline||data?.stale||!Number.isFinite(Date.parse(data?.updated_at))||now-Date.parse(data.updated_at)>2*3600000;
    const recent=featured && (now-Date.parse(featured.arrived_at||featured.published_at)<day ||
      (featured.kind==="scheduled" && now-Date.parse(featured.scheduled_for)<day));
    const symbol=featured?.arrived_at?"check":featured?.kind==="scheduled"?"clock":"calendar";
    const sourcePost=upcoming||featured;
    const bannerCredit=[
      stale?"暂用上次记录":"",
      upcoming?"下一次预告 · 北京时间 "+nextTime:featured?.arrived_at?"站内多数账号已回满，个人额度以账号为准":"",
      sourcePost?.id?link(sourcePost):"",
      sourcePost?.id?`数据 ${sources}`:""
    ].filter(Boolean).join(" · ");
    for(const bar of banners){
      bar.hidden=!recent || !!(!featured.arrived_at && stale && (!data?.updated_at || now-Date.parse(data.updated_at)>2*3600000));
      if(bar.hidden){bar.replaceChildren();continue}
      const p=featured;
      bar.innerHTML=`<div class="rf-banner rf-${p.kind}">
        <button type="button" class="rf-open"><span class="rf-symbol">${icon(symbol)}</span>
          <span class="rf-main"><b>${title(p)}</b><span class="rf-time">${clockLine(p)}</span></span>
          <span class="rf-more">查看动态 ${icon("arrowRight")}</span></button>
        <div class="rf-credit">${bannerCredit}</div></div>`;
      bar.querySelector(".rf-open").addEventListener("click",openPage);
    }
    if(!page)return;
    const items=posts.filter(p=>selected(p)), active=document.activeElement?.dataset?.rf;
    const loading=pending&&!data, failed=!loading&&!posts.length&&stale;
    const status=loading?"正在读取重置动态…":disconnected?"连不上本地服务":stale?"同步暂不可用":data?.partial?"部分来源暂不可用":"每小时同步";
    const checked=Number.isFinite(Date.parse(data?.updated_at))?` · 上次成功 ${when(data.updated_at)}`:"";
    const next=Number.isFinite(Date.parse(data?.next_check))?` · 下次检查 ${when(data.next_check)}`:"";
    const originalPlan=featured?.scheduled_for||featured?.next_scheduled_for;
    const credit=[
      featured?.arrived_at && originalPlan?`原计划 ${when(originalPlan,featured.before)}`:"",
      !recent&&featured?.kind==="scheduled"?"发帖 "+when(featured.published_at):"",
      featured?.id?link(featured):"",
      "具体到账以账号额度为准",mine
    ].filter(Boolean).join(" · ");
    const feature = featured ? `<article class="rf-lead rf-${featured.kind} ${recent?"is-key":"is-old"}">
      <div class="rf-emblem">${icon(symbol)}</div>
      <div class="rf-copy"><div class="rf-tag">${title(featured)}</div>
      <h2>${clockLine(featured,"")}</h2>
      <div class="rf-timing"></div>
      <div class="rf-say">${bodyText("lead-"+featured.id,featured.arrived_at?"站内多数 GPT 账号的周额度已回满，并开始新的 7 天周期。":originalText(featured))}</div>
      <div class="rf-credit">${credit}</div>
      ${upcoming?`<div class="rf-upcoming">${icon("clock")}<span>下一次预告 · ${nextTime}</span>${link(upcoming)}<b></b></div>`:""}</div>
    </article>` : "";
    const empty=loading?'<div class="rf-loading" aria-hidden="true"><i></i><i></i><i></i></div>':
      failed?`<div class="rf-empty" role="alert"><strong>暂时无法获取动态</strong>
        <p>稍后会自动再试，也可以现在重试。</p>
        <button data-rf="retry" type="button">重试</button>
        ${local?'<button data-rf="network" type="button">去网络与诊断</button>':""}</div>`:
      `<p class="rf-empty">${tab==="banked"?"暂无备用额度公告":tab==="all"?"还没有动态":"暂未收录相关动态"}。每小时检查一次，有新公告会排在这里。</p>`;
    folds.disconnect();
    page.innerHTML=`<div class="rf-board">
      <div class="rf-meta"><span role="status">${status}${checked}<span class="rf-due">${next}</span></span><button data-rf="refresh" type="button" title="刷新列表（R）" aria-keyshortcuts="R"${loading?" disabled":""}>${icon("refresh")} ${stale&&!loading?"重新读取":"刷新列表"}</button></div>
      ${disconnected?'<p class="rf-disconnected">请确认客户端是否已启动。在终端运行 <code>relay-client ui</code> 可重新打开本地控制中心。</p>':""}
      ${feature}
      <div class="rf-history"><div class="rf-bar">
        <a href="https://x.com/thsottiaux" target="_blank" rel="noopener noreferrer"><strong>Tibo</strong> @thsottiaux ${icon("external")}</a>
        <div role="group" aria-label="筛选动态">${filters.map(([id,label])=>`<button type="button" data-rf="${id}" aria-pressed="${tab===id}"${loading||failed?" disabled":""}>${label}${loading||failed?"":` <span class="rf-count">${posts.filter(p=>selected(p,id)).length}</span>`}</button>`).join("")}</div>
      </div>
      ${tab==="banked"&&!failed&&!loading?'<p class="rf-info">备用额度对应可重置次数，具体次数和有效期请查看当前订阅。</p>':""}
      ${items.length?`<ol>${items.slice(0,shown).map(line).join("")}</ol>`:empty}
      ${items.length>shown?`<button class="rf-next" type="button" data-rf="more">再显示 ${Math.min(limit,items.length-shown)} 条</button>`:""}
      <div class="rf-info"><span>按发帖时间排列 · 北京时间 UTC+8</span><span>数据 ${sources}</span></div>
      </div></div>`;
    for(const text of page.querySelectorAll(".rf-content"))folds.observe(text);
    if(active)page.querySelector(`[data-rf="${active==="retry"?"refresh":active}"]`)?.focus({preventScroll:true});
    clearTimeout(clockTimer);
    if(featured){
      const elapsed=page.querySelector(".rf-timing"), nextLeft=page.querySelector(".rf-upcoming b");
      function tick(){
        const time=Date.now();
        elapsed.innerHTML=timing(featured,time,recent);
        if(nextLeft)nextLeft.textContent=Date.parse(upcoming.scheduled_for)>time?"还有 "+span(Date.parse(upcoming.scheduled_for)-time):"";
        if(!document.hidden)clockTimer=setTimeout(tick,60000);
      }
      tick();
    }
  }
  function schedule(){
    clearTimeout(timer);
    if(document.hidden)return;
    const now=Date.now(), next=Date.parse(data?.next_check);
    // A small grace interval lets the central hourly job finish before reading.
    // During a forecast only, re-read the site's own snapshot for a
    // potential majority rollover. The central public-source poll stays hourly.
    const {featured,upcoming}=highlights(now);
    const plan=upcoming||featured;
    const waiting=plan && ["scheduled","reported"].includes(plan.kind) &&
      Math.abs(now-(Date.parse(plan.scheduled_for)||Date.parse(plan.published_at)))<day;
    const delay=offline||!Number.isFinite(next)||next<now ? 60000 : Math.min(waiting?60000:3600000,next-now+20000);
    const due=Date.parse(plan?.scheduled_for);
    const expires=Date.parse(featured?.arrived_at||featured?.published_at)+day;
    const changes=[due-day,due,due+day,expires].filter(t=>t>now);
    const earliest=Math.min(...changes)-now;
    timer=earliest<delay ? setTimeout(()=>{render();schedule()},earliest+100) : setTimeout(refresh,delay);
  }
  async function refresh(){
    if(pending||document.hidden)return;
    const controller=new AbortController();
    const timeout=setTimeout(()=>controller.abort(),12000);
    pending=true;
    if(page&&!data)render();
    page?.setAttribute("aria-busy","true");
    try{
      const value=await read(controller.signal);
      if(!Array.isArray(value?.posts))throw Error("数据不可用");
      data={...value,posts:value.posts.filter(p=>p && /^[1-9][0-9]{16,19}$/.test(p.id) && Object.hasOwn(names,p.kind) && typeof p.text==="string" && Number.isFinite(Date.parse(p.published_at)))};
      for(const post of data.posts) {
        for(const field of ["arrived_at","scheduled_for","next_scheduled_for"]) {
          if(!Number.isFinite(Date.parse(post[field])))delete post[field];
        }
      }
      disconnected=offline=false;
    }catch(err){offline=true;disconnected=!!local&&err instanceof TypeError}
    finally{
      lastRead=Date.now();
      pending=false;
      clearTimeout(timeout);
      page?.removeAttribute("aria-busy");
      render();schedule();
    }
  }
  function show(open,fetcher){
    openPage=open;
    if(fetcher) read=fetcher;
    if(!lastRead || Date.now()-lastRead>=60000)refresh();
  }
  page?.addEventListener("click",e=>{
    const expand=e.target.closest(".rf-expand");
    if(expand){
      const open=expand.getAttribute("aria-expanded")!=="true";
      if(open)expanded.add(expand.dataset.post);else expanded.delete(expand.dataset.post);
      expand.setAttribute("aria-expanded",String(open));
      expand.textContent=open?"收起":"展开全文";
      return;
    }
    const action=e.target.closest("[data-rf]")?.dataset.rf;
    if(!action)return;
    if(action==="refresh"||action==="retry"){refresh();return}
    if(action==="overview"||action==="network"){document.querySelector(`[data-tab="${action}"]`)?.click();return}
    if(action==="more")shown+=limit;
    else {tab=action;shown=limit}
    render();
  });
  if(document.body.classList.contains("reset-standalone")){
    document.addEventListener("keydown",e=>{
      if(!e.repeat&&!e.ctrlKey&&!e.altKey&&!e.metaKey&&e.key.toLowerCase()==="r"&&!document.querySelector("dialog[open]")&&!e.target.closest("input,select,textarea,[contenteditable]"))refresh();
    });
  }
  document.addEventListener("visibilitychange",()=>{
    if(document.hidden){clearTimeout(timer);clearTimeout(clockTimer)}
    else if(lastRead){if(Date.now()-lastRead>=60000)refresh();else {render();schedule()}}
  });
  return {show,refresh};
})();
