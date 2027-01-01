// 仅保存本来源下的外观偏好，先于样式表应用，避免首帧闪烁。
(() => {
  "use strict";
  const root = document.documentElement;
  const mobile = matchMedia("(max-width: 960px), (any-pointer: coarse) and (orientation: portrait)");
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const read = key => { try { return localStorage.getItem(key); } catch { return null; } };
  const save = (key,v) => { try { if (v==null) localStorage.removeItem(key); else localStorage.setItem(key,v); } catch {} };
  const styleKey = "relay.style";
  const sizeKey = () => mobile.matches ? "relay.mobile.textSize" : "relay.desktop.textSize";
  const themeKey = "relay.subscription.theme";
  const member = /^\/(?:subscribe|portal)(?:\/|$)/.test(location.pathname);
  const savedTheme = () => (member && read(themeKey)) || read("relay.theme") || (member ? "dark" : "system");
  const validSize = n => Number.isInteger(n) && n>=85 && n<=130 && n%5===0 ? n : 100;
  let preference = savedTheme();
  root.dataset.direction = read(styleKey)==="b" ? "b" : "l";
  root.dataset.theme = ["light","dark"].includes(preference) ? preference : dark.matches ? "dark" : "light";
  function updateSize(n) {
    const value = validSize(n);
    if(value===100) delete root.dataset.uiSize;
    else root.dataset.uiSize = String(value);
    return value;
  }
  updateSize(Number(read(sizeKey())));
  window.addEventListener("DOMContentLoaded", () => {
    if (typeof HTMLDialogElement==="undefined" || !HTMLDialogElement.prototype.showModal) {
      const notice=document.createElement("aside");
      notice.className="look-upgrade";
      notice.setAttribute("role","status");
      notice.textContent="浏览器版本较旧，部分菜单与确认窗口无法打开。请使用更新后的浏览器重新打开此页。";
      document.body.prepend(notice);
      return;
    }
    const palette = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M12 3a9 9 0 0 0 0 18c1.5 0 2.1-.9 1.6-2.1l-.6-1.3c-.7-1.6.4-3.2 2.2-3.2h2.4c2 0 3.4-1.3 3.4-3.1C21 6.6 16.7 3 12 3Z"/><path stroke-width="2.8" d="M7.1 12h.01M9.7 8h.01M14.7 7.8h.01"/></svg>';
    for (const toggle of document.querySelectorAll("[data-theme-toggle]")) {
      const button = document.createElement("button");
      button.type="button";
      button.dataset.appearance="";
      button.className="look-open";
      // Mirror only the visibility classes, never the previous action.
      for (const cls of ["mobile-only","mobile-theme","desktop-only"])
        if(toggle.classList.contains(cls)) button.classList.add(cls);
      button.setAttribute("aria-haspopup","dialog");
      button.setAttribute("aria-label","外观");
      button.title="外观";
      button.innerHTML=palette;
      if(toggle.id==="localTheme") button.id="localAppearance";
      toggle.before(button);
    }

    const dialog=document.createElement("dialog");
    dialog.className="look-dialog";
    dialog.setAttribute("aria-labelledby","lookTitle");
    dialog.innerHTML=`<div class="look-row"><h2 id="lookTitle">外观</h2>
      <button type="button" data-look-close aria-label="关闭外观设置"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="m6 6 12 12m0-12L6 18"/></svg></button></div>
      <fieldset><legend>界面风格</legend><div class="look-picks">
        <button type="button" data-look="l"><span aria-hidden="true" class="look-preview"><i></i><i></i><i></i></span>琉璃</button>
        <button type="button" data-look="b"><span aria-hidden="true" class="look-preview"><i></i><i></i><i></i></span>接力</button>
      </div></fieldset>
      <fieldset><legend>明暗</legend><div class="look-modes">
        <button type="button" data-mode-choice="light">浅色</button><button type="button" data-mode-choice="dark">深色</button><button type="button" data-mode-choice="system">跟随系统</button>
      </div></fieldset>
      <div class="look-row"><label for="lookSize">字号</label><output for="lookSize"></output><button type="button" data-look-reset>恢复默认</button></div>
      <div class="look-scale"><button type="button" data-look-step="-5" aria-label="减小字号">A−</button><input id="lookSize" type="range" min="85" max="130" step="5"><button type="button" data-look-step="5" aria-label="增大字号">A+</button></div>`;
    dialog.addEventListener("close",()=>dialog.remove());
    const range = dialog.querySelector("input");
    const sync = () => {
      for(const b of dialog.querySelectorAll("[data-look]")) b.setAttribute("aria-pressed",String(root.dataset.direction===b.dataset.look));
      for(const b of dialog.querySelectorAll("[data-mode-choice]")) b.setAttribute("aria-pressed",String(preference===b.dataset.modeChoice));
      const value=Number(root.dataset.uiSize||100);
      range.value=String(value);
      range.setAttribute("aria-valuetext",value+"%");
      dialog.querySelector("output").textContent=value+"%";
      dialog.querySelector("[data-look-reset]").disabled=value===100;
      for(const b of dialog.querySelectorAll("[data-look-step]")) b.disabled=value+Number(b.dataset.lookStep)<85 || value+Number(b.dataset.lookStep)>130;
    };
    function resize(n){
      const value=updateSize(n);
      save(sizeKey(),value===100?null:String(value));
      if(mobile.matches) window.dispatchEvent(new CustomEvent("relay:reading",{detail:value}));
      sync();
    }
    function theme(mode){
      preference = ["dark","light"].includes(mode)?mode:"system";
      root.dataset.theme=preference==="system"?(dark.matches?"dark":"light"):preference;
      window.dispatchEvent(new CustomEvent("relay:theme",{detail:preference}));
      sync();
    }
    document.addEventListener("click", e => {
      const button=e.composedPath().find(node=>node instanceof HTMLButtonElement);
      if(!button)return;
      if(button.hasAttribute("data-appearance")){
        sync();
        if(!dialog.open){document.body.append(dialog);dialog.showModal();}
      }else if(button.hasAttribute("data-theme-toggle")||button.dataset.do==="theme"){
        preference=savedTheme();
      }else if(dialog.contains(button)){
        const {look,modeChoice,lookStep}=button.dataset;
        if(look){
          root.dataset.direction=look;
          save(styleKey,look);
          sync();
        } else if(modeChoice) {
          save(themeKey,modeChoice);
          save("relay.theme",modeChoice==="system"?null:modeChoice);
          theme(modeChoice);
        } else if(lookStep)resize(range.valueAsNumber+Number(lookStep));
        else if(button.hasAttribute("data-look-reset"))resize(100);
        else if(button.hasAttribute("data-look-close"))dialog.close();
      }
    });
    dialog.addEventListener("click",e=>{
      if(e.target!==dialog)return;
      const box=dialog.getBoundingClientRect();
      if(e.clientX<box.left||e.clientX>box.right||e.clientY<box.top||e.clientY>box.bottom)dialog.close();
    });
    dialog.addEventListener("keydown",e=>e.stopPropagation());
    range.addEventListener("input",()=>resize(range.valueAsNumber));
    window.addEventListener("relay:reading-change",e=>{if(mobile.matches){updateSize(e.detail);sync();}});
    mobile.addEventListener("change",()=>{updateSize(Number(read(sizeKey())));sync();});
    window.addEventListener("storage",e=>{
      if(e.key===styleKey || e.key===null) root.dataset.direction=read(styleKey)==="b"?"b":"l";
      if(e.key===sizeKey() || e.key===null) updateSize(Number(read(sizeKey())));
      if(e.key===themeKey || e.key==="relay.theme" || e.key===null) theme(savedTheme());
      sync();
    });
    sync();
  },{once:true});
})();
