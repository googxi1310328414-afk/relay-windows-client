"use strict";

(() => {
  const tabs = ["overview", "usage", "resets", "logs", "subapps", "mcp", "network", "maintenance"];
  const motion = window.RelayMotion;
  const localCache = window.RelayCache.create({ maxEntries: 32 });
  const recordTabs = ["usage","logs"];
  const desktop = matchMedia("(min-width: 961px)");
  // Move the existing controls so that listeners and focus order follow the visible shell.
  function alignLocalShell() {
    const sidebar = desktop.matches && !$("dashboard").hidden;
    const actions = $(sidebar ? "localSideActions" : "localHeadActions");
    const brand = sidebar ? $("localBrand") : actions;
    if ($("refreshLocal").parentElement !== actions) actions.append($("portalLink"), $("refreshLocal"));
    const theme = $("localTheme"), appearance = $("localAppearance");
    if (theme.parentElement !== brand) brand.append(theme);
    if (appearance && theme.previousElementSibling !== appearance) theme.before(appearance);
    document.body.classList.toggle("local-sidebar", sidebar);
  }
  desktop.addEventListener("change", alignLocalShell);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", alignLocalShell, { once: true });
  else alignLocalShell();
  const requested = new URLSearchParams(location.search).get("tab") || location.hash.slice(1);
  let current = requested === "doctor" ? "network" : tabs.includes(requested) ? requested : "overview";
  let state, poll, expired = false, settingsDirty = false, lastDoctorReport = null, lastPingInfo = null;
  const text = (id, value) => { $(id).textContent = value ?? "—"; };
  function formatUptime(secs) {
    const s = Math.max(0, Math.floor(Number(secs) || 0));
    if (s < 60) return s + " 秒";
    const m = Math.floor(s / 60);
    if (m < 60) return m + " 分 " + (s % 60) + " 秒";
    const h = Math.floor(m / 60);
    if (h < 24) return h + " 小时 " + (m % 60) + " 分";
    return Math.floor(h / 24) + " 天 " + (h % 24) + " 小时";
  }
  function setDoctorExportEnabled(enabled) {
    for (const id of ["copyDoctorReport", "exportDoctorReport"]) {
      const el = $(id);
      if (el) el.disabled = !enabled;
    }
  }
  function notice(id, message, kind = "") {
    const el = $(id);
    el.className = "notice " + kind;
    el.textContent = message || "";
    el.hidden = !message;
  }
  let oneClickAutoStarted = false;
  let importedBootstrapProfile = false;
  let revealAutoSetupGuide = false;
  let autoSetupTimer, autoSetupPollSeq = 0;
  function stopAutoSetupPoll() {
    ++autoSetupPollSeq;
    clearTimeout(autoSetupTimer);
  }
  function stopPanel(message) {
    stopAutoSetupPoll();
    clearTimeout(updateTimer);
    clearTimeout(toolsTimer);
    ++toolsSeq;
    localCache.clear();
    devicePanel.clear();
    records.clear();
    clearDeviceSummary();
    expired = true;
    stopLoginWatch();
    state = null;
    lastDoctorReport = null;
    lastPingInfo = null;
    setDoctorExportEnabled(false);
    document.querySelectorAll("dialog[open]").forEach(d => d.close());
    for (const id of ["setupWizard","dashboard","portalLink","errorBox","refreshLocal","deviceContext"]) $(id).hidden = true;
    alignLocalShell();
    $("boot").hidden = false;
    text("boot", message);
  }
  // The gateway cannot serve device records without an active account route.
  // Keep the subscription picker and the Claude grant controls usable until then.
  function pendingAccess(s) {
    if (!s || s.claude_binding_active || s.antigravity_binding_active) return "";
    if (s.device_id?.startsWith("dev_claude_")) return "授权 Claude 后可查看本机用量。";
    return s.gpt_selection?.required ? "选择 GPT 订阅后可查看本机用量。" : "";
  }
  function revokeDevice() {
    stopAutoSetupPoll();
    ++gptSequence;
    ++toolsSeq;
    clearTimeout(toolsTimer);
    clearTimeout(updateTimer);
    clearTimeout(desktopTimer);
    stopLoginWatch();
    state = { registered:false, revoked:true, device_id:state?.device_id, server_url:state?.server_url, csrf:state?.csrf };
    localCache.clear();
    devicePanel.clear();
    records.clear();
    clearDeviceSummary();
    pendingComputer = null;
    pickerExpanded = false;
    for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
    for (const id of ["quotaBox","onboardingSteps","onboardingProgress","shortcuts","customShortcuts",
      "gptRows","gptCurrentName","defaultModel","modelCatalogBox","liveModelList","subscriptionTitle",
      "subscriptionDetails","plan","dotStatus","oauthStatus","leaseStatus"]) $(id).replaceChildren();
    $("dashboard").hidden = $("deviceContext").hidden = true;
    alignLocalShell();
    notice("errorBox","设备授权已失效，已清除本机请求明细。请在本机终端运行 relay-client setup --relogin 重新接入，完成后刷新状态。","problem");
  }
  async function api(endpoint, body, signal) {
    if (expired) throw Error("本地会话已结束。");
    const snapshot = state;
    if (pendingAccess(state) && /^(?:\/__relay\/ui\/api\/)?(?:usage|usage-records|request-logs)\?/.test(endpoint)) {
      throw Error(pendingAccess(state));
    }
    const options = { cache:"no-store", mode:"same-origin", credentials:"same-origin", redirect:"error",signal };
    if (body !== undefined) {
      options.method = "POST";
      options.headers = { "Content-Type":"application/json", "X-Relay-UI-CSRF":state.csrf };
      if (endpoint === "apps") options.headers["X-Relay-Apps-Revision"] = appRevision;
      options.body = JSON.stringify(body);
    }
    const response = await fetch(endpoint.startsWith("/__relay/ui/api/") ? endpoint : "/__relay/ui/api/" + endpoint, options);
    if (response.status === 401) {
      stopPanel("会话已过期。请通过托盘或 relay-client ui 重新打开控制中心。");
      throw Error("会话已过期。");
    }
    const data = await response.json().catch(() => null);
    if (expired) throw Error("本地会话已结束。");
    if (snapshot !== state && (state?.revoked || snapshot?.device_id !== state?.device_id)) {
      throw Error("设备状态已变化，请重新读取。");
    }
    if(response.status===403 && data?.error?.code==="device_scope_invalid") {
      revokeDevice();
      throw Error("设备授权已失效。");
    }
    if (!response.ok || !data) {
      const err = Error(data?.error?.message || "操作失败，请重新打开控制中心后重试。");
      err.status = response.status;
      err.code = data?.error?.code || "";
      if (Object.hasOwn(captureErrors,err.code) && !/^[\u4e00-\u9fff]/.test(data?.error?.message)) {
        err.message = captureErrors[err.code];
      }
      throw err;
    }
    return data;
  }
  const captureErrors = {
    capture_tls_conflict: "本机 HTTPS 监听端口被占用。请查看网络自检结果，确认占用程序后再试。",
    capture_dns_conflict: "本机 DNS 监听端口不可用。请在网络自检中检查 TCP 和 UDP 53 端口。",
    capture_bind_denied: "系统拒绝了端口监听。请在网络自检中检查端口限制。",
    capture_target_unavailable: "本地转发服务尚未就绪。请检查本地服务端口后再试。",
    capture_enable_failed: "透明捕获未启用。请打开「网络自检」查看网络助手状态。",
    capture_helper_upgrade: "当前网络助手不支持备用监听地址。请点击下方「安装/修复证书与服务 (管理员)」，核对并确认 Windows 授权后再试。"
  };
  function showCaptureProblem(message) {
    if ($("confirmDialog").open) $("confirmDialog").close();
    if (current !== "maintenance") changeTab("maintenance");
    // Keep a single actionable problem beside the retry controls.
    notice("captureProblem", message, "problem");
    $("captureProblem").scrollIntoView({block:"center"});
  }
  function failure(e) {
    if (!expired && Object.hasOwn(captureErrors,e.code)) return showCaptureProblem(e.message);
    if (!expired && ["helper_unavailable","helper_repair_failed"].includes(e.code)) {
      if ($("confirmDialog").open) $("confirmDialog").close();
      changeTab("maintenance");
      $("installService").scrollIntoView({block:"center"});
      refreshDesktop();
    }
    if (!expired) toast(e instanceof TypeError ? "无法连接本地服务。请确认客户端已启动。" : e.message, "error");
  }
  async function perform(btn, action) {
    if (btn.disabled || expired) return;
    btn.disabled = true;
    btn.setAttribute("aria-busy","true");
    const dialog = btn.closest("dialog");
    if (dialog) dialog.setAttribute("aria-busy","true");
    try { await action(); }
    catch (e) { failure(e); }
    finally {
      if (dialog) dialog.removeAttribute("aria-busy");
      btn.removeAttribute("aria-busy");
      btn.disabled = false;
    }
  }
  function bind(id, action) {
    const btn = $(id);
    btn.addEventListener("click", () => perform(btn, action));
  }
  for (const el of document.querySelectorAll("[data-cancel]")) {
    el.addEventListener("click", () => {
      const dialog = el.closest("dialog");
      if (!dialog.hasAttribute("aria-busy")) dialog.close();
    });
  }
  for (const dialog of document.querySelectorAll("dialog")) {
    dialog.addEventListener("cancel", e => {
      if (dialog.hasAttribute("aria-busy")) e.preventDefault();
    });
  }
  let pendingAction;
  function confirm(title, message, label, action, danger = false) {
    text("confirmTitle", title);
    text("confirmMessage", message);
    text("confirmAction", label);
    $("confirmAction").className = danger ? "btn danger" : "btn primary";
    pendingAction = action;
    $("confirmDialog").showModal();
  }
  bind("confirmAction", async () => {
    await pendingAction();
    $("confirmDialog").close();
  });
  $("confirmDialog").addEventListener("close", () => { pendingAction = null; });

  // One local machine linked to its registered gateway, in the same visual
  // language as the employee portal's download illustration.
  function drawDevice(host, key) {
    host.innerHTML = '<svg aria-hidden="true" viewBox="0 0 310 248" fill="none">' +
      '<defs><linearGradient id="'+key+'Glass" x2="0.88" y2="1"><stop stop-color="#f2ffff"/><stop offset="1" stop-color="#82a8ff"/></linearGradient></defs>' +
      '<g stroke="#c6dfff" stroke-width="1" opacity=".42"><path d="M-20 142 152 232 312 149M6 138 152 215 295 139M42 169 6 188M276 74 245 91m-211 10 54 28m114 55 74 39"/>' +
      '<path d="M8 104 152 29 302 108M38 115 148 55 281 124" stroke-dasharray="4 5"/></g>' +
      '<g fill="#b9f4ff"><circle cx="34" cy="101" r="3"/><circle cx="276" cy="74" r="3"/><circle cx="276" cy="223" r="3"/></g>' +
      '<path d="M66 158 165 106 255 154 155 206Z" fill="#102873" opacity=".44"/>' +
      [56,28,0].map((dy, i) => '<g transform="translate(0 '+dy+')" stroke="#e2f6ff" stroke-linejoin="round">' +
        '<path d="M68 76 155 31 242 76 155 121Z" fill="url(#'+key+'Glass)"/>' +
        '<path d="M68 76 155 121V143L68 98Z" fill="#86c8ff"/><path d="M155 121 242 76V98L155 143Z" fill="#5681ee"/>' +
        '<path d="M178 121l42-22" stroke="#bfd8ff" stroke-width="3" stroke-linecap="round"/>' +
        '<circle cx="83" cy="95" r="3" fill="#fff"/><circle cx="94" cy="101" r="3" fill="#65ffdc"/></g>').join("") +
      '<path fill="#3454d7" d="M113 72 159 56l28 14-18 6-13-7-27 10Z"/><path fill="#127d78" d="M196 80 150 96l-28-14 18-6 13 7 27-10Z"/>' +
      '<path d="M75 26v14m-7-7h14m162 7v12m-6-6h12" stroke="#d8ecff" stroke-width="2" stroke-linecap="round"/></svg>';
  }
  drawDevice(document.querySelector(".setup-art"), "wizard");

  function originOf(value) {
    if (typeof value !== "string" || !/^https:\/\/[^\s\\/?#@%]+\/?$/.test(value)) return "";
    try {
      const u = new URL(value);
      return u.hostname && u.port !== "0" ? u.origin : "";
    } catch { return ""; }
  }
  function preferHostedOrigin(origin, fp) {
    const clean = originOf(origin);
    if (clean === "https://ahtigravity.test.hanhegufei.online" &&
        String(fp || "").trim().toLowerCase() === "ed2a8dfa858332234f2e849b6a992c5f87e11c7fac4d9fb406f9f745a29eaf1d") {
      return "https://relay.hanhegufei.online";
    }
    return clean;
  }
  function setProfile(p, note) {
    $("setupServer").value = p?.server_url || "";
    $("setupFingerprint").value = p?.org_ca_fingerprint || "";
    notice("profileSource", p ? note : "");
  }
  $("setupFile").addEventListener("change", async e => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    try {
      if (file.size > 16384) throw Error();
      const p = JSON.parse(await file.text());
      const origin = originOf(p.server_url);
      const keys = ["schema_version","server_url","server_domain","org_ca_fingerprint","portal_url","ca_download_url","recommended_mode","generated_at"];
      if (!origin || p.schema_version !== 1 || p.recommended_mode !== "auto" ||
          keys.length !== Object.keys(p).length || !keys.every(k => Object.prototype.hasOwnProperty.call(p, k)) ||
          !Number.isFinite(Date.parse(p.generated_at)) || new URL(origin).hostname.replace(/^\[|\]$/g,"") !== p.server_domain.toLowerCase() ||
          !/^[0-9a-f]{64}$/i.test(p.org_ca_fingerprint) || p.portal_url !== p.server_url+"/portal" ||
          p.ca_download_url !== p.server_url+"/api/ca/root.crt") throw Error();
      const preferred = preferHostedOrigin(origin, p.org_ca_fingerprint);
      const migrated = preferred && preferred !== origin;
      const displayProfile = migrated ? { ...p, server_url: preferred } : p;
      importedBootstrapProfile = true;
      setProfile(displayProfile, migrated ? "已导入配置档并自动切换至新网关地址，请核对网关身份。" : "已导入配置档，请核对网关身份。");
      notice("setupMessage","");
    } catch {
      importedBootstrapProfile = false;
      setProfile(null);
      notice("setupMessage","配置档无效。请从可信的用户中心重新下载。","problem");
    }
  });
  function parseHTTPSURL(raw) {
    if (typeof raw !== "string" || !raw) return null;
    try {
      const u = new URL(raw);
      return u.protocol === "https:" && !u.username && !u.password ? u : null;
    } catch { return null; }
  }
  let currentApproveURL = "";
  let currentApproveCode = "";
  let loginEpoch = 0, loginRead, loginFailures = 0;
  function stopLoginWatch() {
    ++loginEpoch;
    clearTimeout(poll);
    loginRead?.abort();
    loginRead = null;
    loginFailures = 0;
    $("checkLogin").hidden = true;
    currentApproveURL = currentApproveCode = "";
    $("approveCode").textContent = "";
    $("approveLink").removeAttribute("href");
    $("approvePanel").hidden = true;
  }
  function scheduleLoginCheck(delay) {
    clearTimeout(poll);
    const epoch = loginEpoch;
    poll = setTimeout(() => {
      if (epoch === loginEpoch) checkLogin();
    }, delay);
  }
  async function checkLogin() {
    if (expired || loginRead || $("setupWizard").hidden) return;
    clearTimeout(poll);
    const epoch = loginEpoch;
    const read = new AbortController();
    loginRead = read;
    const timeout = setTimeout(() => read.abort(), 10000);
    let info;
    try {
      info = await api("state?view=login", undefined, read.signal);
      if (epoch !== loginEpoch) return;
      // Only fetch the full dashboard once the daemon has a binding. Slow
      // desktop and certificate discovery never block the approval code.
      if (info.registered && info.login?.status !== "pending") {
        info = await api("state", undefined, read.signal);
      }
    } catch (e) {
      if (expired || epoch !== loginEpoch) return;
      const delay = Math.min(10000, 1500 * 2 ** Math.min(loginFailures++, 3));
      $("checkLogin").hidden = false;
      notice("setupMessage","暂时无法读取本机审批状态，"+Math.ceil(delay/1000)+" 秒后自动重试。已批准的设备无需再次申请。","problem");
      scheduleLoginCheck(delay);
      return;
    } finally {
      clearTimeout(timeout);
      if (loginRead === read) loginRead = null;
    }
    if (expired || epoch !== loginEpoch) return;
    if (info.registered && info.login?.status !== "pending" && info.login?.status !== "failed") {
      state = info;
      renderDashboard(true);
      toast(info.login?.message || "设备已连接。",info.login?.message ? "info" : "success");
      const autoSetupHandled = Boolean(info.auto_setup && info.auto_setup.status && info.auto_setup.status !== "idle");
      if ($("setupScheme").checked && !autoSetupHandled && !info.uri_installed && info.host_actions && !info.uri_conflict && info.login?.status === "approved") {
        $("setupScheme").checked = false;
        try {
          await api("protocol",{action:"install"});
          if (!expired && state?.device_id === info.device_id) {
            state.uri_installed = true;
            renderMaintenance();
          }
        } catch {
          if (!expired) toast("设备已连接。门户快捷入口注册失败，可在维护页重试。","error");
        }
      }
      return;
    }
    updateLogin(info.login);
    if (info.login?.status === "idle") notice("setupMessage","本机没有待审批的请求。请重新核对并登录。");
  }
  $("checkLogin").addEventListener("click",checkLogin);
  window.addEventListener("online",()=>{
    if (!$("approvePanel").hidden && !loginRead) checkLogin();
  });
  function updateLogin(login) {
    const pending = login?.status === "pending";
    if (!pending) {
      stopLoginWatch();
      notice("oneClickBanner", "");
    }
    loginFailures = 0;
    $("checkLogin").hidden = true;
    for (const id of ["setupSubmit","setupServer","setupFingerprint","setupFile"]) $(id).disabled = pending;
    const panel = $("approvePanel");
    const link = $("approveLink");
    const codeBox = $("approveCodeBox");
    const copyLinkBtn = $("copyApproveLink");
    const cancelBtn = $("cancelLogin");
    currentApproveURL = "";
    currentApproveCode = "";
    link.hidden = true;
    link.removeAttribute("href");
    if (codeBox) codeBox.hidden = true;
    $("approveCode").textContent = "";
    if (copyLinkBtn) copyLinkBtn.hidden = true;
    if (cancelBtn) cancelBtn.hidden = !pending;
    if (panel) panel.hidden = !pending;
    if (pending) {
      // Another tab may already have started approval for a different profile.
      // Always show the actual pending origin and fingerprint together.
      const saved = originOf(login.server_url);
      if (saved && /^[0-9a-f]{64}$/i.test(login.org_ca_fingerprint || "")) {
        const formOrigin = originOf($("setupServer").value.trim());
        const formFP = $("setupFingerprint").value.trim().toLowerCase();
        const loginFP = login.org_ca_fingerprint.toLowerCase();
        if (loginFP === formFP && saved !== formOrigin && saved === preferHostedOrigin(formOrigin, formFP)) {
          setProfile(login, "已自动切换至新网关地址（" + saved + "），请在浏览器完成审批。");
        } else if (saved !== formOrigin || loginFP !== formFP) {
          setProfile(login,"本机已有待审批请求。请重新核对下方网关和指纹，如非本人发起请取消。");
          $("setupScheme").checked = false;
        }
      }
      const expectedOrigin = originOf($("setupServer").value.trim());
      const url = parseHTTPSURL(login.url);
      if (url && url.pathname === "/portal/authorize" && url.origin === expectedOrigin) {
        currentApproveURL = url.href;
        link.href = url.href;
        link.hidden = false;
        if (copyLinkBtn) copyLinkBtn.hidden = false;
      }
      if (login.user_code && /^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(login.user_code)) {
        currentApproveCode = login.user_code;
        text("approveCode", login.user_code);
        if (codeBox) codeBox.hidden = false;
      }
      notice("setupMessage", link.hidden
        ? "正在准备登录请求…如长时间未响应可点击下方「取消并重试」。"
        : login.browser_open_failed
          ? "未能自动打开浏览器，请点击下方「前往用户中心审批」，或在已登录用户中心的另一台电脑「我的设备」中输入 8 位授权码，审批后此页自动更新。"
          : !$("oneClickBanner").hidden
            ? "已自动打开浏览器审批页，请在新打开的页面点击「批准登录」；若未弹出可点击下方按钮或输入 8 位授权码，审批后此页自动更新。"
            : "等待审批。请点击下方「前往用户中心审批」，或在已登录用户中心的另一台电脑「我的设备」中输入 8 位授权码，审批后此页自动更新。");
      scheduleLoginCheck(1800);
    } else {
      notice("setupMessage",login?.status === "failed" ? login.message || "登录未通过，请确认后重试。" : "","problem");
    }
  }
  async function beginOneClickAutoLogin(origin, fp) {
    const host = (() => { try { return new URL(origin).host; } catch { return origin; } })();
    notice("oneClickBanner", "已识别组织预配置档（" + host + "），正在自动发起授权并打开浏览器审批页；批准后将自动完成证书、服务与快捷命令配置。", "success");
    stopLoginWatch();
    let login;
    try {
      login = await api("setup", { server_url: origin, org_ca_fingerprint: fp, auto_finalize: true, open_browser: true });
    } catch (e) {
      if (expired) return;
      notice("oneClickBanner", "");
      if (e.status && e.status < 500 && e.code !== "busy") {
        notice("setupMessage", e.message || "自动发起登录未成功，请点击下方按钮重试。", "problem");
        return;
      }
      updateLogin({ status: "pending" });
      return checkLogin();
    }
    if (login.status === "approved") {
      updateLogin({ status: "pending" });
      return checkLogin();
    }
    updateLogin(login);
  }
  $("setupForm").addEventListener("submit", e => {
    e.preventDefault();
    const origin = originOf($("setupServer").value.trim());
    const fp = $("setupFingerprint").value.trim();
    if (!origin || !/^[0-9a-f]{64}$/i.test(fp)) {
      notice("setupMessage","请填写 HTTPS 网关地址和 64 位十六进制证书指纹。","problem");
      return;
    }
    text("connectServer", origin);
    text("connectFingerprint", fp);
    const canAutoFinalize = !state.registered && !!state.host_actions;
    $("setupAutoFinalizeOpt").hidden = !canAutoFinalize;
    $("setupAutoFinalize").checked = canAutoFinalize && (!!state.one_click_ready || importedBootstrapProfile);
    $("setupScheme").checked = false;
    $("setupSchemeOpt").hidden = state.registered || state.os !== "windows" || !state.host_actions || state.uri_installed || state.uri_conflict;
    $("connectDialog").showModal();
  });
  bind("setupConfirm", async () => {
    const server_url = $("connectServer").textContent;
    const payload = { server_url, org_ca_fingerprint: $("connectFingerprint").textContent };
    if (state.host_actions && !state.registered && $("setupAutoFinalize").checked) {
      payload.auto_finalize = true;
      payload.open_browser = true;
    }
    stopLoginWatch();
    let login;
    try {
      login = await api("setup", payload);
    } catch (e) {
      if (expired || (e.status && e.status < 500 && e.code !== "busy")) throw e;
      // A lost POST response is ambiguous. Read the original request rather
      // than starting a second one or asking the user to click twice.
      $("connectDialog").close();
      updateLogin({status:"pending"});
      return checkLogin();
    }
    $("connectDialog").close();
    if (login.status === "approved") {
      updateLogin({status:"pending"});
      return checkLogin();
    }
    updateLogin(login);
  });
  bind("copyApproveCode", () => {
    if (currentApproveCode) copyText(currentApproveCode, "设备授权码已复制", $("copyApproveCode"));
  });
  bind("copyApproveLink", () => {
    if (currentApproveURL) copyText(currentApproveURL, "审批链接已复制，可在任意已登录用户中心的浏览器打开", $("copyApproveLink"));
  });
  bind("cancelLogin", async () => {
    notice("oneClickBanner", "");
    stopLoginWatch();
    try {
      await api("setup/cancel", {});
    } catch (e) {
      if (!expired) {
        updateLogin({status:"pending"});
        await checkLogin();
      }
      throw e;
    }
    updateLogin({status:"idle"});
    toast("已取消当前审批请求，可重新核对并登录。", "info");
  });
  bind("setupBack", () => renderDashboard(true));

  const records = window.RelayRecords.mount($("deviceRecords"),{
    scope:"local",
    load:(url,options)=>api(url,undefined,options?.signal),
    navigate:(view,filters)=>changeTab(view,true,filters),
    quota:()=>{
      changeTab("overview");
      $("quotaPanel").focus();
    }
  });
  const tabPositions = new Map();
  function changeTab(which, record = true, filters) {
    const previous = current;
    const previousButton = document.querySelector(".tabs [aria-current]");
    current = tabs.includes(which) ? which : "overview";
    clearTimeout(desktopTimer);
    if (state?.registered && state.host_actions && state.os==="windows" && ["overview","maintenance"].includes(current))
      desktopTimer = setTimeout(refreshDesktop,previous===current ? 15000 : 200);
    const changed = previous !== current;
    if (changed || !previousButton) {
      const anchor = current === "subapps" ? $("desktopSettings").querySelector(".bottom-actions") : $("shortcuts");
      anchor.before($("desktopTrustBanner"));
    }
    if (changed) {
      tabPositions.set(previous, window.scrollY);
      if (recordTabs.includes(previous)) records.hide();
    }
    for (const pane of document.querySelectorAll("#dashboard > section")) {
      pane.hidden = pane.id === "deviceRecords" ? !recordTabs.includes(current) : pane.id !== current;
    }
    const active = document.querySelector('.tabs [data-tab="'+current+'"]');
    previousButton?.removeAttribute("aria-current");
    active.setAttribute("aria-current","page");
    if (changed) motion.indicate(previousButton, active);
    const strip = active.closest(".tabs");
    // Scrolling only the tab strip avoids dragging the whole page to the header.
    if ((changed || !previousButton) && strip.scrollWidth > strip.clientWidth + 1) {
      const offset = active.getBoundingClientRect().left - strip.getBoundingClientRect().left;
      strip.scrollTo({left:strip.scrollLeft + offset + (active.offsetWidth-strip.clientWidth)/2,
        behavior:motion.reduced || !previousButton ? "instant" : "smooth"});
    }
    if (record) {
      const url = "/ui"+(current === "overview" ? "" : "?tab="+current);
      if (location.pathname+location.search !== url) history.pushState(null,"",url);
    }
    if(current!=="overview") {
      recentController?.abort();
      if(!recentRows.length){text("recentList","");text("usageTrend","");}
      if($("deviceUsage").hasAttribute("aria-busy")){devicePanel.cancel();usagePending=true;}
    } else if(pendingAccess(state)) {
      text("recentList",pendingAccess(state));
    } else if(usagePending) {
      usagePending=false;
      devicePanel.refresh(usageDays);
    } else if(activeReport && !recentRows.length && recentController?.signal.aborted) loadRecent(activeReport);
    if (recordTabs.includes(current)) records.show(current,filters);
    else if (changed || !previousButton) motion.enter($(current), previousButton ? tabs.indexOf(current)-tabs.indexOf(previous) : 0);
    if (current === "mcp") loadMcp(false).catch(failure);
    if (current === "network" && !$("doctorChecks").childElementCount) runDoctor(false).catch(failure);
    refreshUpdateStatus(false);
    if(current==="maintenance" && state?.managed_updates)refreshTools(false);
    if(current==="overview" || current==="resets") RelayResets.show(()=>changeTab("resets"),signal=>api("codex-resets",undefined,signal));
    if (filters || changed || !previousButton) window.scrollTo(0,filters ? 0 : tabPositions.get(current) || 0);
  }
  addEventListener("popstate",()=>{
    if (!$("dashboard").hidden) changeTab(new URLSearchParams(location.search).get("tab"),false);
  });
  document.querySelectorAll("[data-tab],[data-go]").forEach(b =>
    b.addEventListener("click", () => changeTab(b.dataset.tab || b.dataset.go))
  );

  function badge(value, on = "已开启", off = "未开启") {
    const label = value === true ? on : value === false ? off : "未知";
    return '<span class="badge'+(value === true ? " ok" : "")+'">'+esc(label)+'</span>';
  }
  function normalizeLocalPlanSlug(raw) {
    return typeof normalizePlanSlug === "function" ? normalizePlanSlug(raw) : String(raw || "").trim().toLowerCase();
  }
  function preferSpecificLocalPlan(current, observed) {
    return typeof preferSpecificPlan === "function" ? preferSpecificPlan(current, observed) : normalizeLocalPlanSlug(observed || current);
  }
  function randomLocalID() {
    if (window.crypto && typeof crypto.randomUUID === "function") return crypto.randomUUID();
    const bytes = new Uint8Array(16);
    if (window.crypto && typeof crypto.getRandomValues === "function") crypto.getRandomValues(bytes);
    else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  }
  function planTierMeta(raw) {
    const k = normalizeLocalPlanSlug(raw);
    if (k === "max_5x") return ["Max 5x", "plan-pro plan-max5x"];
    if (k === "max_20x") return ["Max 20x", "plan-pro plan-max20x"];
    if (k === "max") return ["Max", "plan-pro plan-max"];
    if (k === "pro100") return ["Pro 100", "plan-pro plan-pro100"];
    if (k === "pro200") return ["Pro 200", "plan-pro plan-pro200"];
    if (k === "pro500") return ["Pro 500", "plan-pro plan-pro500"];
    if (/^pro([1-9]\d{1,3})$/.test(k)) return ["Pro " + k.slice(3), "plan-pro plan-pro200"];
    switch (k) {
      case "pro": return ["Pro", "plan-pro"];
      case "plus": return ["Plus", "plan-plus"];
      case "team": return ["Team", "plan-team"];
      case "enterprise": return ["Enterprise", "plan-team"];
      case "business": return ["Business", "plan-team"];
      case "edu": return ["Edu", "plan-free"];
      case "go": return ["Go", "plan-free"];
      case "free": return ["Free", "plan-free"];
      default: return [k ? k.toUpperCase() : "未提供套餐", k ? "plan-free" : "accent"];
    }
  }
  function quotaWindowLabel(secs, index) {
    const s = Number(secs) || 0;
    if (s === 18000) return "5 小时窗口";
    if (s === 604800) return "7 天窗口";
    if (s >= 86400 && s % 86400 === 0) return (s / 86400) + " 天窗口";
    if (s >= 3600 && s % 3600 === 0) return (s / 3600) + " 小时窗口";
    if (s >= 60) return Math.round(s / 60) + " 分钟窗口";
    return index === 0 ? "5 小时窗口" : "7 天窗口";
  }
  function quotaResetText(win) {
    let secs = 0;
    if (win?.reset_at && Number.isFinite(Date.parse(win.reset_at))) {
      secs = Math.max(0, Math.round((Date.parse(win.reset_at) - Date.now()) / 1000));
    } else if (Number(win?.reset_after_seconds) > 0) {
      secs = Math.round(Number(win.reset_after_seconds));
    } else {
      return "";
    }
    if (secs <= 0) return "即将重置";
    if (secs >= 86400) {
      const d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600);
      return h > 0 ? d + " 天 " + h + " 小时后重置" : d + " 天后重置";
    }
    if (secs >= 3600) {
      const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60);
      return m > 0 ? h + " 小时 " + m + " 分后重置" : h + " 小时后重置";
    }
    return Math.max(1, Math.ceil(secs / 60)) + " 分钟后重置";
  }
  function quotaRemaining(win) {
    if (win && typeof win.remaining_percent === "number" && Number.isFinite(win.remaining_percent)) {
      return Math.max(0, Math.min(100, Math.round(win.remaining_percent)));
    }
    const used = Number(win?.used_percent) || 0;
    return Math.max(0, Math.min(100, Math.round(100 - used)));
  }
  function renderQuotaBox(quota) {
    const box = $("quotaBox");
    if (pendingAccess(state)) {
      box.textContent = pendingAccess(state);
      return;
    }
    if (!quota) {
      box.innerHTML = !state?.plan_type && state?.claude_binding_active && state?.antigravity_binding_active
        ? '<p class="quota-empty">Claude 与 Antigravity 托管代理已激活（仅代理，不开放 API）；当前未绑定 ChatGPT 账号。</p>'
        : !state?.plan_type && state?.claude_binding_active
          ? '<p class="quota-empty">Claude 托管代理已激活（支持 Claude CLI / Desktop，不开放 API）；当前未绑定 ChatGPT 账号。</p>'
          : !state?.plan_type && state?.antigravity_binding_active
            ? '<p class="quota-empty">Antigravity 托管代理已激活（仅代理，不开放 API）；当前未绑定 ChatGPT 账号。</p>'
            : '<p class="quota-empty">暂未拉取实时额度，点击「刷新额度」获取当前账号剩余配额。</p>';
      return;
    }
    if (quota.error && !quota.rate_limit && !quota.credits && !quota.reset_credits) {
      box.innerHTML = '<p class="quota-empty">额度获取失败：' + esc(quota.error) + "</p>";
      return;
    }
    const parts = [];
    const tags = [];
    const rl = quota.rate_limit;
    const limited = Boolean(rl && (rl.limit_reached || rl.allowed === false));
    if (limited) tags.push('<span class="badge err">已触发限流</span>');
    if (quota.credits?.unlimited) {
      tags.push('<span class="badge ok">无限额度</span>');
    } else if (quota.credits?.has_credits && quota.credits?.balance) {
      tags.push('<span class="badge accent">余额 ' + esc(quota.credits.balance) + "</span>");
    }
    if (tags.length) parts.push('<div class="quota-tags">' + tags.join("") + "</div>");
    const windows = [];
    const groups = [[rl,""],[quota.code_review,"Code Review"]];
    for (const extra of quota.additional || []) groups.push([extra,extra.name || "附加额度"]);
    for (const [bucket,name] of groups) {
      const a = bucket?.primary_window && (bucket.primary_window.remaining_percent != null || bucket.primary_window.used_percent != null) ? bucket.primary_window : null;
      const b = bucket?.secondary_window && (bucket.secondary_window.remaining_percent != null || bucket.secondary_window.used_percent != null) ? bucket.secondary_window : null;
      let pair = [a, b];
      if (a && b) {
        const sa = Number(a.limit_window_seconds) || 0, sb = Number(b.limit_window_seconds) || 0;
        if ((sa > 0 && sb > 0 && sa > sb) || (sa >= 86400 && sb === 0) || (sb > 0 && sb < 86400 && sa === 0)) pair = [b, a];
      } else if (a || b) {
        const only = a || b;
        const sec = Number(only.limit_window_seconds) || 0;
        const resetSec = Number(only.reset_after_seconds) || 0;
        const resetDelta = only.reset_at && Number.isFinite(Date.parse(only.reset_at)) ? (Date.parse(only.reset_at) - Date.now()) / 1000 : 0;
        pair = (sec >= 86400 || (sec === 0 && (resetSec > 86400 || resetDelta > 86400))) ? [null, only] : [only, null];
      }
      pair.forEach((w, idx) => {
        if (w) windows.push({w, idx, name, bucket});
      });
    }
    const resetCreditsHTML = renderResetCreditsHTML(quota, false);
    const renderBucketWin = ({w,idx,name,bucket}) => {
      const rem = quotaRemaining(w);
      const tone = bucket.limit_reached || bucket.allowed === false || rem < 20 ? "err" : rem < 50 ? "warn" : "ok";
      const label = (name ? name+" · " : "")+quotaWindowLabel(w.limit_window_seconds,idx);
      const reset = quotaResetText(w);
      parts.push(
        '<div class="quota-item"><div class="quota-row"><strong>' + esc(label) +
        '</strong><span class="quota-pct ' + tone + '">剩余 ' + rem + '%</span></div>' +
        '<progress class="quota-meter ' + tone + '" value="' + rem + '" max="100" aria-label="' +
        esc(label + " 剩余 " + rem + "%") + '"></progress>' +
        (reset ? '<small class="quota-reset">' + esc(reset) + "</small>" : "") + "</div>"
      );
    };
    windows.filter(item => !item.name).forEach(renderBucketWin);
    if (resetCreditsHTML) parts.push(resetCreditsHTML);
    windows.filter(item => item.name).forEach(renderBucketWin);
    if (!windows.length && !tags.length && !resetCreditsHTML) {
      parts.push('<p class="quota-empty">暂无窗口限额数据。</p>');
    }
    if (quota.error) {
      parts.push('<small class="quota-reset">最近刷新提示：' + esc(quota.error) + "</small>");
    } else if (quota.fetched_at && Number.isFinite(Date.parse(quota.fetched_at))) {
      const t = new Date(quota.fetched_at).toLocaleTimeString("zh-CN", { hour12: false });
      const srcMap = { live: "实时", passive: "同步", cache: "缓存" };
      const src = srcMap[quota.source] ? " · " + srcMap[quota.source] : "";
      parts.push('<small class="quota-meta">更新于 ' + esc(t + src) + "</small>");
    }
    box.innerHTML = parts.join("");
  }
  const guideCollapseStorageKey = "relay_guide_collapsed_v2";
  let guideCollapsed = false;
  try { guideCollapsed = localStorage.getItem(guideCollapseStorageKey) === "1"; } catch {}

  function appVisible(key) {
    if (key === "fingerprint-browser" || key.startsWith("custom-")) return true;
    if (state.device_id?.startsWith("dev_claude_")) return key.startsWith("claude-");
    // A pending GPT choice still needs its settings. A provider-only device has no GPT catalog.
    if (state.plan_type || state.subscription || state.gpt_selection ||
        (!state.claude_binding_active && !state.antigravity_binding_active)) return true;
    return key.startsWith("claude-") ? !!state.claude_binding_active :
      key === "antigravity" && !!state.antigravity_binding_active;
  }
  function liveDefaultModel() {
    if (!appVisible("cli") || state.gpt_selection?.required) return "";
    const m = String(state?.default_model || "").trim();
    if (m && !["gpt-5.4","auto","latest"].includes(m.toLowerCase())) return m;
    return state.available_models?.[0]?.slug || "";
  }

  function renderInstallStepsHTML(res) {
    if (!res || !Array.isArray(res.steps) || !res.steps.length) return "";
    const stamp = res.completed_at && Number.isFinite(Date.parse(res.completed_at))
      ? new Date(res.completed_at).toLocaleString("zh-CN", { hour12: false }) : "";
    const head = '<div class="install-steps-head"><strong>最近管理员安装结果</strong>' +
      '<span class="badge ' + (res.ok ? "ok" : "err") + '">' + (res.ok ? "全部成功" : "部分失败") + '</span>' +
      (stamp ? '<small>' + esc(stamp) + '</small>' : "") + '</div>';
    const items = res.steps.map(st =>
      '<div class="install-step-row"><span class="badge ' + (st.ok ? "ok" : "err") + '">' +
      (st.ok ? "成功" : "失败 " + esc(st.exit_code)) + '</span><strong>' + esc(st.name || st.id) + '</strong>' +
      (st.error ? '<small class="fix-err">' + esc(st.error) + '</small>' : "") + '</div>'
    ).join("");
    return head + '<div class="install-steps-list">' + items + '</div>';
  }

  function desktopProblem() {
    const list = Array.isArray(state.desktop_conflict) ? state.desktop_conflict : [];
    const details = [];
    const stale = windowsManagedDesktop() && state.desktop_session_unconfirmed;
    if (stale) details.push("运行中的 ChatGPT 未能确认本地登录状态。请保存工作并完全退出旧窗口，再从本地控制台启动。");
    if (state.codex_auth_blocked) details.push("近 10 分钟内，本机拦截了 Codex 的非托管凭据（401）。请保存工作，退出旧窗口或 CLI，再从 Relay 启动。");
    if (list.length) {
      const unknown = list.some(x => x.uninspectable);
      const oldProxy = list.some(x => x.managed);
      const processes = list.map(x => (x.process_name || "桌面端")+" · PID "+x.pid).join("、");
      details.push(processes + (unknown ? "。部分进程无法核实，请手动确认并退出旧窗口。" :
        oldProxy ? "。发现仍指向其他代理端口的实例，请先手动退出。" :
        "。未托管的窗口可能接管新启动请求。"));
    }
    if (state.desktop_scan_incomplete) details.push("未完成进程扫描，请重新检测。");
    return { message: details.join(" "), restart: !stale && list.length > 0 && !state.desktop_scan_incomplete && list.every(x => !x.managed && !x.uninspectable),
      status: stale ? "需重新打开" : state.codex_auth_blocked ? "凭据冲突" : state.desktop_scan_incomplete || list.some(x => x.uninspectable) ? "待核实" : "存在冲突" };
  }
  function windowsManagedDesktop() {
    return state?.registered && state.os === "windows" && state.host_actions === true &&
      state.apps?.mode !== "native" && appVisible("desktop");
  }
  function missingDesktopTrust() {
    return windowsManagedDesktop() && state.ca_trusted_user === false && state.ca_trusted_machine === false;
  }
  function renderDesktopProblem() {
    const issue = desktopProblem();
    $("desktopTrustBanner").hidden = !missingDesktopTrust();
    text("desktopConflictText",issue.message);
    $("restartDesktopConflict").hidden = !issue.restart;
    $("desktopConflictBanner").hidden = !issue.message || !appVisible("desktop");
  }
  bind("checkDesktopTrust", async () => {
    // Only a full state read includes certificate status. Keep the app editor's
    // unsaved fields and revision intact when checking from the desktop pane.
    const snapshot = state;
    const next = await api("state");
    if (snapshot !== state || expired || !next.registered || next.device_id !== state.device_id || next.server_url !== state.server_url) return;
    state.ca_trusted_user = next.ca_trusted_user;
    state.ca_trusted_machine = next.ca_trusted_machine;
    renderDesktopProblem();
    renderOnboarding();
    if (state.ca_trusted_user || state.ca_trusted_machine) toast("已检测到本机根证书受信任。");
    else toast("暂未确认本机根证书受信任，可前往维护页查看。", "info");
  });
  bind("desktopTrustMaintenance", () => {
    changeTab("maintenance");
    $("installService").focus({preventScroll:true});
    $("installService").scrollIntoView({block:"center"});
  });
  function helperOffline() {
    return state.os === "windows" && state.host_actions && state.helper_reachable === false;
  }
  function captureAddress() {
    const addr = state.capture_tls_listen || "";
    return state.capture_active && !state.capture_cleanup_needed && /^127\.0\.0\.[12]:443$/.test(addr) ? addr : "";
  }
  function renderCaptureState() {
    const instRes = state.install_service_result;
    text("installServiceStatus", !state.host_actions ? "隔离模式未执行主机安装" :
      state.os !== "windows" ? "仅 Windows 支持一键管理员安装，macOS/Linux 请在终端使用 sudo" :
      helperOffline() ? "网络助手未响应。若组件缺失，将从已绑定的主服务器下载并校验同版本安装包。需要管理员权限时请确认 Windows 提示。" :
      state.capture_helper_upgrade ? "当前网络助手不支持备用地址。点击「安装/修复证书与服务 (管理员)」，在 Windows 授权窗口中确认升级。" :
      instRes ? (instRes.ok ? "最近管理员安装全部成功，点击可重新安装或修复" : "最近管理员安装有步骤失败，请查看下方详情并重新修复") :
      "已就绪，点击可重新安装或修复");
    const cleanup = state.capture_cleanup_needed;
    const label = cleanup ? "有残留规则" : state.helper_repairing ? "正在修复" : "助手未连接";
    $("captureState").innerHTML = $("captureDetail").innerHTML = cleanup || helperOffline() ?
      '<span class="badge warn">'+label+'</span>' : badge(state.capture_active, "已启用", "未启用");
    const addr = captureAddress();
    text("captureHint",cleanup ? "透明捕获未正常运行，请先清理残留的 DNS 规则再启用。" :
      addr ? "当前监听 " + addr : state.os === "windows" ? "用于 Windows 商店版 ChatGPT / Codex (Dot) 自动走中继网关。" :
      "从 Relay 启动的应用会自动使用本地代理。需要透明捕获时，请先在终端运行 sudo relay-net-helper run。");
    if (state.capture_active && !cleanup) notice("captureProblem","");
    $("enableCapture").disabled = !state.host_actions || state.capture_active === true || !!cleanup || !!state.helper_repairing;
    $("disableCapture").disabled = !state.host_actions || !(state.capture_active || cleanup);
    text("disableCapture", cleanup ? "清理残留规则" : "停用捕获");
  }
  let checkingDesktop = false, desktopTimer;
  async function refreshDesktop() {
    clearTimeout(desktopTimer);
    if (checkingDesktop || expired || !state?.registered || !state.host_actions || state.os !== "windows" ||
        document.hidden || !["overview","maintenance"].includes(current)) return;
    checkingDesktop = true;
    const snapshot = state;
    try {
      const fields = await api("state?view=desktop");
      if (snapshot !== state || expired || !Object.hasOwn(fields,"desktop_scan_incomplete")) return;
      if (Object.keys(fields).some(k=>JSON.stringify(state[k])!==JSON.stringify(fields[k]))) {
        Object.assign(state,fields);
        renderDesktopProblem();
        renderOnboarding();
        renderCaptureState();
      }
    } catch (e) {
      if (!expired && state === snapshot && !state.desktop_scan_incomplete) {
        state.desktop_scan_incomplete = true;
        renderDesktopProblem();
        renderOnboarding();
      }
    } finally {
      checkingDesktop = false;
      if (!expired && !document.hidden) desktopTimer = setTimeout(refreshDesktop,15000);
    }
  }
  window.addEventListener("focus",refreshDesktop);
  document.addEventListener("visibilitychange",refreshDesktop);

  function renderOnboarding() {
    const card = $("onboardingCard");
    if (!card || !state) return;
    const caReady = !state.host_actions ||
      state.ca_trusted_user === true || state.ca_trusted_machine === true;
    const helperNeedsUpgrade = Boolean(state.host_actions && state.os === "windows" && (state.helper_legacy_auto_enable || state.helper_needs_upgrade || state.capture_helper_upgrade));
    const installRes = state.install_service_result;
    const installFailed = Boolean(installRes && installRes.ok === false);
    const issue = desktopProblem();
    const liveModel = liveDefaultModel();
    const allPortsReady = Boolean(state.addrs?.api_addr && state.addrs?.proxy_addr && state.addrs?.local_https_addr);
    const restrictedClaude = (state.device_id||"").startsWith("dev_claude_");
    const hasChatGPT = appVisible("desktop");
    const claudeOnly = restrictedClaude || (!hasChatGPT && Boolean(state.claude_binding_active));
    const agyOnly = !hasChatGPT && !state.claude_binding_active && Boolean(state.antigravity_binding_active);
    const dualProvider = hasChatGPT && Boolean(state.claude_binding_active);
    const intro = $("onboardingIntro");
    if (intro) {
      intro.textContent = restrictedClaude && !state.claude_binding_active
        ? "这台设备仅用于 Claude。请先在用户中心的「我的设备」选择订阅并授权，然后刷新绑定状态。"
        : claudeOnly
        ? "按以下步骤完成本机准备后，即可免登录启动 Claude Desktop 与 Claude CLI（已自动配置隔离代理环境，不会影响本机原有配置）。"
        : agyOnly
          ? "按以下步骤完成本机准备后，即可免登录启动 Antigravity 托管代理。"
          : dualProvider
            ? "按以下步骤完成本地配置后，即可免登录使用 ChatGPT / Codex（桌面端 / Web / CLI）与 Claude（Desktop / CLI）。"
            : "按以下步骤完成本地配置后，即可免登录使用 ChatGPT / Codex 统一桌面端、Web 端与 CLI。";
    }

    const addr = captureAddress();
    const step3 = state.capture_cleanup_needed ? {
      num: "3",
      title: "透明捕获",
      status: "warn",
      badge: "有残留规则",
      desc: "透明捕获未正常运行，残留的 DNS 规则可能影响联网。请先清理再启用。",
      action: '<button type="button" class="btn small" data-guide-action="disable-capture"' + (!state.host_actions ? " disabled" : "") + '>清理残留规则</button>'
    } : claudeOnly ? {
      num: "3",
      title: "透明捕获（免开）",
      status: "ok",
      badge: "无需开启",
      desc: "透明捕获仅用于微软商店版 ChatGPT / Codex (Dot)。Claude Desktop 与 Claude CLI 使用独立隔离代理，无需启用此项。",
      action: ""
    } : agyOnly ? {
      num: "3",
      title: "透明捕获（免开）",
      status: "ok",
      badge: "无需开启",
      desc: "透明捕获仅用于微软商店版 ChatGPT / Codex (Dot)。Antigravity 托管代理无需启用此项。",
      action: ""
    } : {
      num: "3",
      title: "透明捕获（商店版桌面端 / Dot）",
      status: helperOffline() ? "warn" : state.capture_active ? "ok" : (state.host_actions ? "warn" : "ok"),
      badge: helperOffline() ? (state.helper_repairing ? "正在修复" : "助手未连接") : state.capture_active ? "已启用" : (!state.host_actions ? "隔离模式" : (state.capture_active === null ? "服务未运行" : "未启用")),
      desc: !state.host_actions
        ? "隔离模式已禁用本机透明捕获，原开关仍保留在「维护与更新」。"
        : helperOffline()
          ? "网络助手未响应。可尝试自动修复，缺少权限时请在「维护与更新」中授权安装。"
        : state.capture_active
          ? (addr ? "当前监听 " + addr + "。" : "") + "商店版 ChatGPT / Codex (Dot) 将自动走中继网关。"
          : state.capture_active === null
            ? "未检测到运行中的网络助手服务（relay-net-helper）。请先完成第 2 步安装/启动服务，再点击开启或在「维护与更新」中切换。"
            : "仅在使用微软商店版 ChatGPT / Codex (Dot) 时需要开启；仅使用网页版或 CLI 可保持关闭。",
      action: helperOffline() && !state.capture_active
        ? '<button type="button" class="btn small primary" data-guide-action="enable-capture">修复并启用</button>'
        : state.capture_active
        ? '<button type="button" class="btn small ghost" data-guide-action="disable-capture"' + (!state.host_actions ? " disabled" : "") + '>停用透明捕获</button>'
        : '<button type="button" class="btn small primary" data-guide-action="enable-capture"' + (!state.host_actions ? " disabled" : "") + '>启用透明捕获</button>'
    };

    const steps = [
      {
        num: "1",
        title: "连接网关与设备审批",
        status: "ok",
        badge: "已完成",
        desc: "已绑定 " + (state.server_domain || state.server_url || "组织网关") + "（" + (state.employee_email || state.device_id || "当前设备") + "）。",
        action: ""
      },
      {
        num: "2",
        title: "受信任根证书与本地服务",
        status: installFailed ? "err" : (caReady && !helperNeedsUpgrade && !helperOffline() ? "ok" : "warn"),
        badge: installFailed ? "有步骤失败" : helperOffline() ? "需检查服务" : (helperNeedsUpgrade ? "需升级服务" : (caReady ? "已就绪" : "待安装")),
        desc: !state.host_actions ? "隔离模式已跳过主机证书检测。" :
          installFailed ? "最近一次管理员安装存在失败步骤，请展开下方结果或重新运行安装。" :
          helperOffline() ? "网络助手未响应。请尝试修复，若服务尚未安装，请在本机确认管理员授权。" :
          state.capture_helper_upgrade ? "当前网络助手不支持备用地址。请点击「升级网络助手服务」，核对 Windows 管理员授权后再试。" :
          helperNeedsUpgrade ? "检测到旧版网络助手服务（含 --auto-enable=true 或缺少守护监控），停止本地服务后可能影响官方账号登录。请点击右侧按钮一键升级为安全待机服务。" :
          caReady ? "本机根证书已受信任，本地代理与 HTTPS 端口正常运行。" :
          (state.os === "windows" ? "尚未检测到系统信任根证书。点击右侧按钮单次 UAC 完成证书信任、回环豁免与服务部署。" : "请在终端运行 relay-client cert install 完成证书信任。"),
        action: state.host_actions && state.os === "windows"
          ? '<button type="button" class="btn small ' + (caReady && !installFailed && !helperNeedsUpgrade ? "ghost" : "primary") + '" data-guide-action="install-service">' +
            (helperNeedsUpgrade ? "升级网络助手服务" : (caReady && !installFailed ? "重新安装/修复" : "管理员一键安装")) + '</button>'
          : ""
      },
      step3,
      {
        num: "4",
        title: hasChatGPT ? "环境与单实例检查" : "环境与网络自检",
        status: hasChatGPT && (issue.message || helperOffline()) ? "warn" : (allPortsReady ? "ok" : "warn"),
        badge: hasChatGPT && issue.message ? issue.status : hasChatGPT && helperOffline() ? "待修复" : (allPortsReady ? "正常" : "待检查"),
        desc: hasChatGPT && issue.message ? issue.message : !hasChatGPT
          ? "检查 " + (agyOnly ? "Antigravity" : "Claude") + " 的本地端口与网络环境。"
          : helperOffline() ? "请先恢复网络助手，再检查桌面连接。" : "检查 ChatGPT、Codex 桌面实例及本地端口。可在环境自检中查看详细结果。",
        action: hasChatGPT && issue.restart
          ? '<button type="button" class="btn small primary" data-guide-action="restart-desktop">关闭旧窗口并启动桌面端</button>'
          : '<button type="button" class="btn small" data-guide-action="run-doctor">运行环境自检</button>'
      },
      restrictedClaude && !state.claude_binding_active ? {
        num: "5",
        title: "授权 Claude",
        status: "warn",
        badge: "待授权",
        desc: "请在用户中心的「我的设备」授权给这台电脑，回来后刷新授权。"
      } : claudeOnly ? {
        num: "5",
        title: "启动 Claude Desktop / CLI",
        status: "ok",
        badge: "已就绪",
        desc: "Claude 托管代理已就绪（独立隔离配置，免输官方账号密码），点击下方即可启动 Claude Desktop 或 Claude CLI。",
        action: '<div class="row"><button type="button" class="btn small primary" data-launch="claude-desktop">启动 Claude Desktop</button><button type="button" class="btn small" data-launch="claude-cli">启动 Claude CLI</button></div>'
      } : agyOnly ? {
        num: "5",
        title: "启动 Antigravity 托管代理",
        status: "ok",
        badge: "已就绪",
        desc: "Antigravity 托管代理已就绪（隔离配置，不开放 API），可直接从下方启动。",
        action: '<button type="button" class="btn small primary" data-launch="antigravity">启动 Antigravity</button>'
      } : dualProvider ? {
        num: "5",
        title: "启动桌面端 / Web / CLI",
        status: liveModel ? "ok" : "warn",
        badge: liveModel ? "模型已同步" : "待刷新模型",
        desc: liveModel
          ? "ChatGPT / Codex（当前最新模型 " + liveModel + "）与 Claude 托管代理均已就绪，可直接点击下方启动。"
          : "ChatGPT / Codex 与 Claude 均已绑定，点击下方即可启动应用（可刷新拉取官方最新模型）。",
        action: '<div class="row"><button type="button" class="btn small primary" data-launch="desktop">启动桌面端</button><button type="button" class="btn small" data-launch="claude-desktop">启动 Claude Desktop</button></div>'
      } : {
        num: "5",
        title: "启动统一桌面端 / Web / CLI",
        status: liveModel ? "ok" : "warn",
        badge: liveModel ? "模型已同步" : "待刷新模型",
        desc: liveModel
          ? "当前实时跟随官方最新模型 " + liveModel + "，可直接从下方启动统一桌面端（含 Dot）或 Web 端。"
          : "点击「刷新额度与模型」实时拉取官方最新模型列表，随后直接启动应用即可。",
        action: '<button type="button" class="btn small primary" data-launch="desktop">启动桌面端</button>'
      }
    ];

    if (windowsManagedDesktop() && (!caReady || issue.message)) {
      const step = steps.find(s => s.num === "5");
      step.status = "warn";
      step.badge = issue.message ? issue.status : "待核对证书";
      step.desc = issue.message ? "请先检查第 4 步的桌面端状态，再尝试启动。" :
        missingDesktopTrust() ? "本机根证书信任未确认，桌面端可能无法登录。可在快速启动区重新检测。" :
          "请先核对第 2 步的本机证书状态。";
    }
    if (state.os === "darwin" && !claudeOnly && !agyOnly) {
      const step = steps.find(s => s.num === "3");
      Object.assign(step, {
        title:"Skydive 与 Spot 分流", badge:"按需配置", status:"ok",
        desc:"原生应用可能经系统代理直连。使用 Clash 时，请在「子应用 → 桌面端」复制进程规则，不要改动全机 DNS。",
        action:'<button type="button" class="btn small" data-guide-action="mac-routes">查看分流</button>'
      });
    }
    const doneCount = steps.filter(s => s.status === "ok").length;
    const prog = $("onboardingProgress");
    prog.textContent = doneCount + " / " + steps.length + " 已就绪";
    prog.className = "badge " + (doneCount === steps.length ? "ok" : "warn");

    const autoSetup = state.auto_setup || { status: "idle" };
    const autoRunning = autoSetup.status === "running";
    const needsAuto = Boolean(state.host_actions && (
      !caReady || helperNeedsUpgrade || helperOffline() || installFailed ||
      !state.cli_command?.installed || !state.cli_command?.path_configured ||
      (state.os === "windows" && !state.uri_installed && !state.uri_conflict)
    ));
    const autoBtn = $("btnAutoFinalize");
    if (autoBtn) {
      autoBtn.hidden = !needsAuto || autoRunning;
      autoBtn.textContent = autoSetup.status === "partial" || autoSetup.status === "failed" ? "重试一键补齐" : "一键补齐本机配置";
    }
    renderAutoSetupPanel(autoSetup);
    if (autoRunning) scheduleAutoSetupPoll();

    const body = $("onboardingBody");
    const hideBody = guideCollapsed && !autoRunning && !revealAutoSetupGuide;
    body.hidden = hideBody;
    $("toggleGuide").setAttribute("aria-expanded",String(!hideBody));
    text("toggleGuide", hideBody ? "展开新手引导" : "收起引导");

    $("onboardingSteps").innerHTML = steps.map(s =>
      '<div class="guide-step ' + s.status + '">' +
        '<div class="guide-step-head"><span class="guide-num">' + s.num + '</span><strong>' + esc(s.title) + '</strong><span class="badge ' + s.status + '">' + esc(s.badge) + '</span></div>' +
        '<p class="muted">' + esc(s.desc) + '</p>' +
        (s.action ? '<div class="guide-step-act">' + s.action + '</div>' : "") +
      '</div>'
    ).join("");

    const instBox = $("guideInstallSteps");
    const instHTML = renderInstallStepsHTML(installRes);
    instBox.innerHTML = instHTML;
    instBox.hidden = !instHTML;
  }

  function renderAutoSetupPanel(autoSetup) {
    const panel = $("autoSetupPanel");
    if (!panel) return;
    if (!autoSetup || !autoSetup.status || autoSetup.status === "idle") {
      panel.hidden = true;
      panel.replaceChildren();
      return;
    }
    const statusMap = {
      running: ["自动配置中", "accent"],
      done: ["全部完成", "ok"],
      partial: ["已完成（含降级/提示）", "warn"],
      failed: ["未完成", "err"]
    };
    const stepMap = {
      pending: ["等待中", ""],
      running: ["执行中…", "accent"],
      ok: ["已完成", "ok"],
      fallback: ["已降级", "warn"],
      skipped: ["已跳过", ""],
      failed: ["待处理", "err"]
    };
    const [headLabel, headTone] = statusMap[autoSetup.status] || ["状态未知", ""];
    panel.className = "auto-setup-panel is-" + autoSetup.status;
    const rows = (Array.isArray(autoSetup.steps) ? autoSetup.steps : []).map(st => {
      const [sLabel, sTone] = stepMap[st.status] || ["等待中", ""];
      return '<div class="auto-setup-row"><span class="badge ' + sTone + '">' + esc(sLabel) + '</span>' +
        '<strong>' + esc(st.name || st.id) + '</strong>' +
        (st.detail ? '<small>' + esc(st.detail) + '</small>' : "") + '</div>';
    }).join("");
    panel.innerHTML =
      '<div class="auto-setup-head"><strong>一键自动初始化进度</strong><span class="badge ' + headTone + '">' + esc(headLabel) + '</span></div>' +
      (autoSetup.summary ? '<p class="auto-setup-summary">' + esc(autoSetup.summary) + '</p>' : "") +
      (rows ? '<div class="auto-setup-steps">' + rows + '</div>' : "");
    panel.hidden = false;
  }

  function scheduleAutoSetupPoll() {
    clearTimeout(autoSetupTimer);
    if (expired || !state?.registered || state.auto_setup?.status !== "running") return;
    const seq = ++autoSetupPollSeq;
    const snapshot = state;
    autoSetupTimer = setTimeout(async () => {
      if (expired || seq !== autoSetupPollSeq || state !== snapshot) return;
      try {
        const res = await api("state?view=auto-setup");
        if (expired || seq !== autoSetupPollSeq || state !== snapshot) return;
        const nextAuto = res?.auto_setup || { status: "idle" };
        state.auto_setup = nextAuto;
        renderAutoSetupPanel(nextAuto);
        if (nextAuto.status === "running") {
          scheduleAutoSetupPoll();
          return;
        }
        stopAutoSetupPoll();
        await loadState(false);
        if (!expired) {
          toast(
            nextAuto.status === "done" ? "一键初始化已全部完成，可直接启动应用！" : (nextAuto.summary || "一键配置已执行完毕，请查看最新状态。"),
            nextAuto.status === "done" ? "success" : "info"
          );
        }
      } catch {
        if (!expired && seq === autoSetupPollSeq && state === snapshot) {
          autoSetupTimer = setTimeout(scheduleAutoSetupPoll, 2000);
        }
      }
    }, 1200);
  }
  bind("btnAutoFinalize", async () => {
    const res = await api("auto-finalize", {});
    if (res && res.auto_setup) {
      revealAutoSetupGuide = true;
      state.auto_setup = res.auto_setup;
      renderOnboarding();
    }
    toast("已开始一键补齐本机配置，仅在需要系统权限时请求你确认授权。", "info");
  });

  function renderModelsSection() {
    const model = liveDefaultModel();
    const list = appVisible("cli") && !state.gpt_selection?.required && Array.isArray(state.available_models) ? state.available_models : [];
    const defaultEl = $("defaultModel");
    if (model) {
      defaultEl.innerHTML = '<code>' + esc(model) + '</code> <span class="badge ok">官方实时</span>';
    } else {
      defaultEl.textContent = state.gpt_selection?.required ? "请先选择 GPT 订阅" :
        appVisible("cli") ? "刷新额度与模型后显示" : "暂无可用的 GPT 模型";
    }
    const box = $("modelCatalogBox");
    if (!list.length) {
      box.hidden = true;
      box.innerHTML = "";
    } else {
      const pills = list.map((m,i) =>
        '<button type="button"' + (i >= 6 ? " hidden" : "") + ' class="model-chip' + (m.slug === model ? " latest" : "") + '" data-use-model="' + esc(m.slug) +
        '" title="填入 CLI 模型偏好" aria-label="将 ' + esc(m.slug) + ' 填入 CLI 偏好">' + esc(m.slug) + '</button>'
      ).join("");
      const more = list.length > 6 ? '<button type="button" class="model-chip" data-more-models aria-label="再显示 ' +
        (list.length - 6) + ' 个模型">+' + (list.length - 6) + '</button>' : "";
      const updated = state.models_updated_at && Number.isFinite(Date.parse(state.models_updated_at))
        ? " · 更新于 " + new Date(state.models_updated_at).toLocaleTimeString("zh-CN", { hour12: false }) : "";
      box.innerHTML = '<div class="model-catalog-head"><small>可用模型（' + list.length + ' 个' + esc(updated) + '）· 点击填入 Codex CLI，保存后生效</small></div><div class="model-chips">' + pills + more + '</div>';
      box.hidden = false;
    }
    const dl = $("liveModelList");
    if (dl) {
      dl.innerHTML = list.map(m => '<option value="' + esc(m.slug) + '">' + esc(m.display_name || m.slug) + '</option>').join("");
    }
    const cliModelInput = $("cliModel");
    if (cliModelInput) {
      cliModelInput.placeholder = "自动跟随最新";
      updateModelChoice();
    }
  }

  function renderOverview() {
    renderGPTSelection();
    const system = {windows:"Windows",darwin:"macOS",linux:"Linux"}[state.os];
    text("machineName", system ? system+" 设备" : "本机");
    text("employeeName",state.employee_name || "已注册设备");
    text("employeeEmail",state.employee_email);
    text("mobileIdentity",[state.employee_name,state.employee_email].filter(Boolean).join(" · "));
    text("gatewayName",state.server_domain || state.server_url);
    text("deviceID",state.device_id);
    text("clientVersion",state.version ? "v"+state.version : "");
    const quotaSlug = normalizeLocalPlanSlug(state.quota?.plan_type);
    const quotaIsChatGPTOnly = Boolean(quotaSlug) && (quotaSlug === "plus" || quotaSlug === "go" || quotaSlug === "edu" || /^pro[1-9]\d{1,3}$/.test(quotaSlug));
    const isClaudeOnlyPlan = !state.plan_type && !state.subscription && state.claude_binding_active && !quotaIsChatGPTOnly;
    const claudePlanSlug = preferSpecificLocalPlan(state.claude_plan_type, isClaudeOnlyPlan ? state.quota?.plan_type : "");
    const [planLabel, planCls] = isClaudeOnlyPlan
      ? (claudePlanSlug
        ? ["Claude · " + planTierMeta(claudePlanSlug)[0], planTierMeta(claudePlanSlug)[1]]
        : ["Claude", "plan-max"])
      : !state.quota?.plan_type && !state.plan_type && state.antigravity_binding_active
        ? [state.antigravity_plan_type ? state.antigravity_plan_type.toUpperCase() : "Antigravity", "accent"]
        : planTierMeta(preferSpecificLocalPlan(state.plan_type, state.quota?.plan_type));
    const planEl = $("plan");
    planEl.className = "badge " + planCls;
    planEl.textContent = planLabel;
    const sub = state.subscription || state.claude_subscription;
    const extraClaudeSub = state.subscription && state.claude_subscription ? state.claude_subscription : null;
    $("deviceSubscription").hidden = !sub;
    const origin = originOf(state.server_url);
    const manage = $("subscriptionLink");
    manage.hidden = !sub || !origin;
    if (!manage.hidden) manage.href = origin+"/subscribe/dashboard";
    else manage.removeAttribute("href");
    text("subscriptionTitle",sub ? [...new Set([sub.plan,sub.name].filter(Boolean))].join(" · ") : "");
    const expiry = Date.parse(sub?.expires_at);
    const expired = Number.isFinite(expiry) && expiry <= Date.now();
    text("subscriptionDetails", sub ? [
      expired ? "已到期，请刷新额度" : state.gpt_selection?.current_id===sub.id ? (sub.preferred?"本机已指定 · 首选订阅":"本机已指定") : sub.preferred ? "首选订阅" : "自动选择",
      Number.isFinite(expiry) && !expired ? new Date(expiry).toLocaleDateString("zh-CN")+" 到期" : "",
      sub.max_devices ? "最多 "+sub.max_devices+" 台设备" : "",
      extraClaudeSub ? "Claude：" + [...new Set([extraClaudeSub.plan,extraClaudeSub.name].filter(Boolean))].join(" · ") : "",
      "已有会话保留原订阅"
    ].filter(Boolean).join(" · ") : "");
    renderModelsSection();
    $("dotStatus").innerHTML = badge(state.allow_dots);
    $("oauthStatus").innerHTML = badge(state.allow_third_party_oauth);
    $("leaseStatus").innerHTML = badge(state.web_single_device);
    renderQuotaBox(state.quota);
    renderOnboarding();
    renderUpdateBanner();

    renderDesktopProblem();

    const ports = [["api_addr","控制面板"],["proxy_addr","本地代理"],["local_https_addr","本地 HTTPS"],["transparent_addr","透明服务"]];
    const claudeProxy = state.addrs?.claude_proxy_addr;
    const claudeProxyActive = claudeProxy && !claudeProxy.endsWith(":0");
    const claudeDesktopProxy = state.addrs?.claude_desktop_proxy_addr;
    const claudeDesktopProxyActive = claudeDesktopProxy && !claudeDesktopProxy.endsWith(":0");
    $("ports").innerHTML = ports.map(([key,label]) => {
      const addr = state.addrs?.[key];
      const active = addr && !addr.endsWith(":0");
      let sub = "";
      if (key === "proxy_addr") {
        const subParts = [];
        if (claudeProxyActive) subParts.push('<small class="port-sub" title="Claude CLI 隔离代理监听地址">Claude 隔离 ' + esc(claudeProxy) + '</small>');
        if (claudeDesktopProxyActive) subParts.push('<small class="port-sub" title="Claude Desktop 严格零直连隔离代理监听地址">Desktop 严格 ' + esc(claudeDesktopProxy) + '</small>');
        sub = subParts.join("");
      }
      return '<div class="port'+(active?" on":"")+'" data-port="'+key+'"><div class="toolbar">'+label+'<i title="'+
        (active?"监听中":"未监听")+'"></i></div><strong>'+esc(active?addr:"未监听")+'</strong>'+sub+'</div>';
    }).join("");
    renderCaptureState();
    const rtBox = $("localRuntime");
    if (rtBox) {
      const rt = state.runtime;
      if (rt && typeof rt === "object") {
        const items = [
          '<span>运行时长 <b>' + esc(formatUptime(rt.uptime_seconds)) + '</b></span>',
          '<span>活跃连接 <b>' + esc(fmtNumber(rt.active_conns || 0)) + '</b></span>',
          '<span>WS 预热池 <b>' + esc(fmtNumber(rt.ws_prewarm_standby || 0)) + '</b>' +
            (rt.ws_prewarm_warming > 0 ? ' <small>+' + esc(rt.ws_prewarm_warming) + ' 预热中</small>' : '') + '</span>'
        ];
        if (typeof rt.last_ping_ms === "number" && Number.isFinite(rt.last_ping_ms)) {
          const stCode = Number(rt.last_ping_status) || 0;
          const statusNote = stCode > 0 && (stCode < 200 || stCode >= 300) ? ' <small>(HTTP ' + esc(stCode) + ')</small>' : '';
          items.push('<span>最近网关延迟 <b>' + esc(rt.last_ping_ms) + ' ms</b>' + statusNote + '</span>');
        }
        rtBox.innerHTML = items.join("");
        rtBox.hidden = false;
      } else {
        rtBox.innerHTML = "";
        rtBox.hidden = true;
      }
    }
  }
  function renderShortcuts() {
    const cliDirHint = appConfig?.cli_work_dir ? "打开终端（" + appConfig.cli_work_dir + "）" : "打开终端";
    const shortcuts = [
      ["desktop","ChatGPT / Codex","desktop","启动桌面端（含 Dot）"],
      ["cli","Codex CLI","terminal",cliDirHint],
      ["web","ChatGPT Web","globe","打开独立浏览器窗口"]
    ];
    if (state.os === "windows" && state.skydive_available && appConfig.windows_skydive_unlock !== false) {
      shortcuts.push(["skydive","Windows Skydive","desktop","通过中继启动 Windows Skydive（支持语音与 Clash 共存）"]);
    }
    if (state.claude_binding_active) {
      const claudeDirHint = appConfig?.claude_cli_work_dir ? "启动 Claude CLI（" + appConfig.claude_cli_work_dir + "）" : "启动 Claude CLI 托管终端（隔离配置）";
      shortcuts.push(["claude-cli","Claude CLI","terminal",claudeDirHint]);
      shortcuts.push(["claude-desktop","Claude Desktop","desktop","启动 Claude Desktop 托管客户端（隔离配置）"]);
    }
    if (state.antigravity_binding_active) {
      shortcuts.push(["antigravity","Antigravity","shield","启动 Antigravity 托管代理（隔离配置，不开放 API）"]);
    }
    shortcuts.push(["fingerprint-browser","指纹浏览器","shield","启动抗检测指纹浏览器（内置 Chromium / AdsPower）"]);
    const launcher = ([key,name,glyph,caption]) =>
      '<button type="button" class="launcher" data-launch="'+esc(key)+'" title="'+esc(caption)+'">'+
      icon(glyph,19)+'<span>'+esc(name)+'</span>'+icon("external",15)+'</button>';
    $("shortcuts").innerHTML = shortcuts.filter(([key]) => appVisible(key)).map(launcher).join("");
    const origin = originOf(state.server_url);
    $("claudeGrant").hidden = !appVisible("claude-cli") || !!state.claude_binding_active;
    $("claudeGrantLink").hidden = !origin;
    if (origin) $("claudeGrantLink").href = origin+"/portal#myDevices";
    else $("claudeGrantLink").removeAttribute("href");
    const custom = state.apps_error ? [] : appConfig.custom || [];
    $("quickCustom").hidden = !custom.length;
    $("customShortcuts").innerHTML = custom.map(app=>launcher([app.id,app.name,"grid","启动 "+app.name])).join("");
  }
  bind("toggleGuide", () => {
    guideCollapsed = !$("onboardingBody").hidden;
    if (guideCollapsed) revealAutoSetupGuide = false;
    try { localStorage.setItem(guideCollapseStorageKey, guideCollapsed ? "1" : "0"); } catch {}
    const body = $("onboardingBody");
    body.hidden = guideCollapsed;
    if (!guideCollapsed) motion.enter(body);
    $("toggleGuide").setAttribute("aria-expanded",String(!guideCollapsed));
    text("toggleGuide", guideCollapsed ? "展开新手引导" : "收起引导");
  });
  function confirmDesktopRestart() {
    confirm("关闭未托管的旧窗口", "请先保存工作。关闭旧窗口会中断其中正在进行的任务，之后会从 Relay 重新启动桌面端。", "关闭并重新启动", () => launch("desktop", true), true);
  }
  bind("restartDesktopConflict", confirmDesktopRestart);
  let usagePending=true, recentController;
  let usageDays = 1, activeReport = null, recentRows = [], selectedID = "", usageSequence = 0;
  const recentTones = {success:"ok",updated:"accent",connected:"accent",interrupted:"warn",denied:"err",timeout:"err",error:"err"};
  function clearDeviceSummary() {
    recentController?.abort();
    usagePending=true;
    usageSequence++;
    activeReport = null;
    recentRows = [];
    selectedID = "";
    for (const id of ["usageTotal","usageRate","usageUSD"]) text(id,"—");
    for (const id of ["lastSync","usageTrend","recentList","recentInspector","usageCoverage"]) text(id,"");
    $("recentInspector").hidden = true;
  }
  function renderUsageTrend(buckets, animate) {
    const values = buckets.map(b=>Number(b.tokens) || 0);
    const peak = Math.max(0,...values);
    if (!peak || values.length < 2) {
      text("usageTrend",peak ? "当前时段仅有一个数据点" : "当前时段没有上报 Token 的请求");
      return;
    }
    const points = values.map((n,i)=>[i*500/(values.length-1),64-58*n/peak]);
    const d = "M"+points.map(([x,y])=>x.toFixed(2)+" "+y.toFixed(2)).join("L");
    const periodLabel = t=>new Date(t).toLocaleString("zh-CN",usageDays === 1
      ? {hour:"2-digit",minute:"2-digit",hour12:false} : {month:"numeric",day:"numeric"});
    $("usageTrend").innerHTML = '<svg role="img" viewBox="0 0 500 70" preserveAspectRatio="none" aria-label="本机 Token 趋势，单时段峰值 '+
      fmtNumber(peak)+'"><defs><linearGradient id="localTrendFill" x1="0" y1="0" x2="0" y2="1">'+
      '<stop stop-color="currentColor" stop-opacity=".2"/><stop offset="1" stop-color="currentColor" stop-opacity=".01"/></linearGradient></defs>'+
      '<path d="'+d+'L500 70H0Z" fill="url(#localTrendFill)"/><path d="'+d+'" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-width="2" vector-effect="non-scaling-stroke"/>'+
      points.map(([x,y],i)=>'<circle cx="'+x+'" cy="'+y+'" r="6" fill="transparent"><title>'+
        esc(new Date(buckets[i].start).toLocaleString("zh-CN",{hour12:false}))+" 起 · "+fmtNumber(values[i])+" Token</title></circle>").join("")+'</svg>'+
      '<div class="toolbar"><span>'+esc(periodLabel(buckets[0].start))+'</span><span>峰值 '+tokenCount(peak)+' Token</span><span>'+
      esc(periodLabel(activeReport.until))+'</span></div>';
    if (animate) motion.play($("usageTrend").querySelector("svg"), [
      {clipPath:"inset(0 100% 0 0)"}, {clipPath:"inset(0 0% 0 0)"}
    ], 410);
  }
  function recordRange() {
    return activeReport?.since && activeReport?.until ? {since:activeReport.since,until:activeReport.until} : {};
  }
  function showRecent(row) {
    selectedID = row.id;
    for (const btn of $("recentList").querySelectorAll("[data-recent]")) {
      btn.setAttribute("aria-pressed",String(recentRows[btn.dataset.recent].id === selectedID));
    }
    $("recentInspector").hidden = false;
    const {kind,outcome,detail} = window.RelayRecords;
    $("recentInspector").innerHTML = '<div class="row recent-heading"><h2>'+esc(kind(row))+'</h2><span class="badge '+(recentTones[row.result]||"")+'">'+
      esc(outcome(row))+'</span></div><small class="recent-stamp">'+
      esc([new Date(row.timestamp).toLocaleString("zh-CN",{hour12:false}),row.model].filter(Boolean).join(" · "))+'</small>'+
      '<div class="rec-panel">'+detail(row)+'</div>'+
      '<div class="row recent-actions"><button type="button" class="btn small" data-recent-copy>'+icon("copy",15)+
      '复制请求编号</button><button type="button" class="btn small ghost" data-recent-log>查看日志 '+icon("right",14)+'</button></div>';
  }
  $("recentList").addEventListener("click",event=>{
    const button = event.target.closest("[data-recent]");
    if (!button) return;
    const row = recentRows[button.dataset.recent];
    if (matchMedia("(max-width:780px)").matches) return changeTab("logs",true,{...recordRange(),id:row.id});
    if (selectedID !== row.id) {
      showRecent(row);
      motion.enter($("recentInspector"));
    }
  });
  $("recentInspector").addEventListener("click",event=>{
    const copyBtn = event.target.closest("[data-recent-copy]");
    if (copyBtn) copyText(selectedID,"请求编号已复制",copyBtn);
    if (event.target.closest("[data-recent-log]")) changeTab("logs",true,{...recordRange(),id:selectedID});
  });
  async function loadRecent(report, animate = false, force = false) {
    const query = new URLSearchParams({limit:"4",...recordRange()});
    const cacheKey = "recent:" + query.toString();
    const cached = !force ? localCache.peek(cacheKey) : null;
    if (!cached?.fresh) {
      text("recentList","正在读取请求…");
      text("usageTrend","正在读取用量趋势…");
      recentRows = [];
      $("recentInspector").replaceChildren();
      $("recentInspector").hidden = true;
    }
    let page;
    recentController?.abort();
    recentController=new AbortController();
    const {signal}=recentController;
    try {
      page = await localCache.get(cacheKey, sig => api("request-logs?"+query,undefined,sig), { ttl: 20000, force, signal });
    } catch {
      if (!signal.aborted && activeReport === report) {
        text("recentList","请求明细暂不可用，请检查网关版本和连接状态。");
        text("usageTrend","趋势暂不可用");
      }
      return;
    }
    if (signal.aborted || activeReport !== report) return;
    renderUsageTrend(page.buckets || [], animate);
    recentRows = page.rows || [];
    if (!recentRows.length) return text("recentList","当前时段没有本机请求。");
    const {kind,summary,outcome} = window.RelayRecords;
    const glyph = {model:"stack",quota:"clock",dot:"sparkles",catalog:"grid",connection:"activity",connector:"external"};
    $("recentList").innerHTML = recentRows.map((row,i)=>{
      const time = new Date(row.timestamp);
      const label = time.toLocaleTimeString("zh-CN",{hour12:false});
      const operation = row.kind === "model" ? ({codex:"Codex",chatgpt:"ChatGPT",antigravity:"Antigravity",claude:"Claude"}[row.product] || kind(row)) : kind(row);
      const result = outcome(row);
      const brief = summary(row);
      const caption = brief === result ? (row.status_code ? "HTTP "+row.status_code+" · " : "")+row.latency_ms+" ms" : brief;
      return '<button class="recent-row" data-recent="'+i+'" type="button"><time title="'+esc(time.toLocaleString("zh-CN"))+'">'+
        esc(label)+'</time><span class="row">'+icon(glyph[row.kind] || "audit",16)+esc(operation)+'</span>'+
        '<span class="recent-summary">'+esc(caption)+'</span><span class="badge '+(recentTones[row.result]||"")+'">'+esc(result)+'</span></button>';
    }).join("");
    showRecent(recentRows.find(r=>r.id === selectedID) || recentRows.find(r=>["err","warn"].includes(recentTones[r.result])) || recentRows[0]);
    if (animate) motion.enter($("recentList"));
  }
  function renderDeviceSummary(report,days,exact) {
    const changed = !activeReport || usageDays !== days;
    $("localRange").value = String(days);
    usageDays = days;
    text("usageTotal",tokenBreakdown(report,exact));
    text("usageRate",cacheRate(report));
    text("usageUSD",estimate(report));
    const notes = [];
    if (report.local_requests) notes.push("另有 "+fmtNumber(report.local_requests)+" 次本地估算，输入 "+tokenCount(report.local_input_tokens,exact)+"、输出 "+tokenCount(report.local_output_tokens,exact)+" Token，未计入实报和费用");
    if (report.history_limited) notes.push("较早记录可能缺失");
    if (report.priced_tokens < report.input_tokens+report.output_tokens) notes.push(report.priced_tokens ? "部分模型或档位未计价" : "模型或档位未定价");
    text("usageCoverage",notes.join(" · "));
    $("usageCoverage").hidden = !notes.length;
    if (activeReport === report) return;
    activeReport = report;
    const stamp = new Date(report.until);
    text("lastSync",Number.isFinite(stamp.getTime()) ? "仅本机 · "+stamp.toLocaleTimeString("zh-CN",{hour:"2-digit",minute:"2-digit",hour12:false})+" 同步" : "仅本机");
    loadRecent(report, changed);
  }
  const devicePanel = usagePanel($("deviceUsage"), {
    load:async (days,signal,force=false)=>{
      const seq = ++usageSequence;
      if (force) localCache.invalidate("recent:");
      try {
        return await localCache.get(
          "usage:" + days,
          sig => api("usage?days="+days,undefined,sig),
          { ttl: 30000, force, signal }
        );
      }
      catch (error) {
        if (!signal.aborted && !expired && seq === usageSequence) {
          $("localRange").value = String(usageDays);
          const unboundMsg = error?.code === "usage_unavailable" ? (error.message || "当前账号尚未绑定可用订阅或上游账号，绑定后即可查看本机用量。") : "";
          text("usageCoverage", unboundMsg || (activeReport ? "更新失败，仍显示上次用量。" : "本机用量暂不可用。"));
          $("usageCoverage").hidden = false;
          if (!activeReport) text("recentList", unboundMsg || "本机用量暂不可用。请刷新或打开全部请求日志。");
        }
        throw error;
      }
    },
    onRender:renderDeviceSummary
  });
  $("localRange").addEventListener("change",()=>devicePanel.refresh(+$("localRange").value));
  $("openDeviceUsage").addEventListener("click",()=>changeTab("usage",true,recordRange()));
  let pickerExpanded=false, changingGPT=false, gptSequence=0, pendingComputer=null;
  function gptName(o){
    return [...new Set([o.name,o.plan].filter(Boolean))].join(" · ")+" · 尾号 "+o.id.slice(-6);
  }
  function gptWindows(o){
    const q=o?.quota, rl=q?.rate_limit;
    if(!rl)return [];
    return [rl.primary_window,rl.secondary_window].filter(w=>w&&[18000,604800].includes(w.limit_window_seconds)&&!quotaWindowExpired(w,q)&&Number.isFinite(w.remaining_percent))
      .sort((a,b)=>a.limit_window_seconds-b.limit_window_seconds);
  }
  function gptBlocked(o){
    const windows=gptWindows(o),rl=o?.quota?.rate_limit;
    if(windows.some(w=>w.remaining_percent<=0 || Date.parse(w.blocked_until)>Date.now()))return true;
    if(!rl || !(rl.limit_reached||rl.allowed===false))return false;
    return ![rl.primary_window,rl.secondary_window].some(w=>w&&quotaWindowExpired(w,o.quota));
  }
  function gptMeters(o){
    const windows=gptWindows(o);
    if(!windows.length)return '<span class="muted">暂无本期额度</span>';
    return windows.map(w=>{
      const pct=Math.min(100,Math.max(0,w.remaining_percent)),label=w.limit_window_seconds===18000?"5h":"7d";
      return `<div class="gpt-meter ${pct===0?"empty":pct<25?"low":""}"><span>${label}</span><progress max="100" value="${pct}" aria-label="${label} 剩余"></progress><b>${Math.round(pct*10)/10}%</b></div>`;
    }).join("");
  }
  function renderGPTSelection(){
    const choice=state?.gpt_selection, section=$("gptPicker");
    section.hidden=!choice;
    if(!choice)return;
    const options=choice.options||[],selected=options.find(o=>o.id===choice.current_id);
    const required=!!choice.required||!selected,exhausted=gptBlocked(selected);
    const expanded=required||pickerExpanded;
    text("gptCurrentName",selected?gptName(selected):"请选择本机使用的 GPT 订阅");
    $("gptChoose").hidden=required;
    text("gptChoose",expanded?"收起列表":exhausted?"改用其他订阅":"切换订阅");
    $("gptChoose").setAttribute("aria-expanded",String(expanded));
    $("gptOptions").hidden=!expanded;
    $("gptNotice").hidden=!required&&!exhausted;
    text("gptNotice",choice.displaced?"这台电脑的 GPT 名额已被替换。Relay 仍已登录，请选择其他可用订阅。":required?(options.some(o=>!o.unavailable)?
      "请选择一份订阅。此电脑的桌面端、CLI 和 Web 将默认用它开始新会话。":"暂无可用的 GPT 订阅，请在用户中心核对订阅和授权。"):
      exhausted?"本期额度已用完，仍可查看已有内容。请等待重置，或确认切换到有额度的订阅后再新建任务。":"");
    $("gptRows").innerHTML=options.map((o,i)=>{
      const current=o.id===choice.current_id,full=o.used>=o.max_devices,blocked=gptBlocked(o);
      const disabled=!!o.unavailable||full&&o.legacy;
      const label=full?"选择替换":exhausted&&!blocked?"确认改用":required?"本机使用":"切换";
      const due=Date.parse(o.expires_at);
      return `<div class="gpt-option${current?" current":""}">
        <div><strong>${esc([...new Set([o.plan,o.name].filter(Boolean))].join(" · ")||"GPT 订阅")}</strong><small><code>${esc(o.id.slice(-6))}</code>${Number.isFinite(due)?" · "+new Date(due).toLocaleDateString("zh-CN")+" 到期":""}${o.legacy?" · 历史授权":""}</small></div>
        <div class="gpt-quota">${gptMeters(o)}${blocked?'<small>额度已用完</small>':""}</div>
        <div class="gpt-count"><strong>${Number(o.used)} / ${Number(o.max_devices)} 台</strong><small>${full?"名额已满":"可用 "+Math.max(0,o.max_devices-o.used)+" 台"}</small></div>
        <div class="gpt-action">${current?'<span class="gpt-current-mark">✓ 本机使用中</span>':disabled?`<span class="muted">${esc(o.unavailable||"名额已满")}</span>`:`<button class="btn small ${full?"":"primary"}" type="button" data-gpt-use="${i}" aria-label="${esc(label+" "+gptName(o))}">${label}</button>`}</div>
      </div>`;
    }).join("")||'<p class="gpt-footnote">暂无可选订阅，请在用户中心查看授权。</p>';
  }
  async function syncGPTOptions(){
    const snapshot=state,seq=++gptSequence;
    const res=await api("gpt/options",{});
    if(expired || snapshot!==state || seq!==gptSequence || !res)return;
    if(res.picker_only){
      state.gpt_selection=res.gpt_selection;
      renderGPTSelection();
    }else applyQuotaResult(res);
  }
  async function switchGPT(selection,o,replace){
    if(changingGPT||expired)return;
    if(selection.revision!==state?.gpt_selection?.revision)throw Error("名额已变更，请刷新后重新选择。");
    const snapshot=state;
    ++gptSequence;changingGPT=true;
    $("gptPicker").inert=true;
    try{
      const cmd={revision:selection.revision,subscription_id:o.id,binding_id:o.binding_id};
      if(replace){cmd.replace_device_id=replace.id;cmd.replace_revision=replace.revision;}
      const res=await api("gpt/switch",cmd);
      if(snapshot!==state)return;
      pickerExpanded=false;
      applyQuotaResult(res);
      if(res.restart_issues?.length)toast("已切换订阅。"+res.restart_issues.join("。"),"error");
      else toast("本机已切到 "+gptName(o)+(res.restarted?.length?"，已重启 "+res.restarted.join(" 和 "):"。"));
    }catch(err){
      if(!expired && snapshot===state)await syncGPTOptions().catch(()=>{});
      throw err;
    }finally{
      changingGPT=false;
      $("gptPicker").inert=false;
    }
  }
  bind("gptSync",syncGPTOptions);
  bind("gptChoose",async()=>{
    pickerExpanded=!pickerExpanded;renderGPTSelection();
    if(pickerExpanded)await syncGPTOptions();
  });
  $("gptRows").addEventListener("click",e=>{
    const button=e.target.closest("[data-gpt-use]");
    if(!button||changingGPT)return;
    const choice=state.gpt_selection,o=choice.options[Number(button.dataset.gptUse)];
    if(!o||o.unavailable||o.id===choice.current_id)return;
    if(o.used>=o.max_devices){
      pendingComputer={choice,o};
      text("gptReplacePlan",gptName(o)+" 已满。确认后，本机将切到这份订阅并重启已打开的托管应用。");
      $("gptComputers").innerHTML="<legend>选择要释放名额的电脑</legend>"+(o.devices||[]).map((d,i)=>`<label><input type="radio" name="gpt-computer" value="${i}"><span>${esc(d.hostname||"未命名电脑")}<small>${esc(d.os||"电脑")} · 尾号 ${esc(d.id.slice(-6))}</small></span></label>`).join("");
      $("gptReplaceOK").disabled=true;
      $("gptReplace").showModal();return;
    }
    const active=choice.options.find(x=>x.id===choice.current_id);
    if(gptBlocked(active)&&!gptBlocked(o)){
      confirm("改用其他订阅","确认后本机将改用 "+gptName(o)+"，并重启已打开的托管应用。原任务不会自动重发。","确认切换",()=>switchGPT(choice,o));
    }else perform(button,()=>switchGPT(choice,o));
  });
  $("gptComputers").addEventListener("change",()=>{$("gptReplaceOK").disabled=false;});
  $("gptReplace").addEventListener("close",()=>{pendingComputer=null;});
  bind("gptReplaceOK",async()=>{
    const picked=$("gptComputers").querySelector("input:checked");
    if(!picked||!pendingComputer)return;
    const {choice,o}=pendingComputer,other=o.devices[Number(picked.value)];
    if(!other)return;
    try{await switchGPT(choice,o,other);}finally{$("gptReplace").close();}
  });
  function applyQuotaResult(res){
    if("gpt_selection" in res)state.gpt_selection=res.gpt_selection;
    if (state.subscription || res.subscription || state.gpt_selection) {
      state.available_models = [];
      state.models_updated_at = "";
      state.allow_dots = res.permissions?.allow_dots;
      state.allow_third_party_oauth = res.permissions?.allow_third_party_oauth;
      state.web_single_device = res.permissions?.web_single_device;
    }
    state.subscription = res.subscription || null;
    state.plan_type = res.plan_type || "";
    state.default_model = res.default_model || "";
    if (Array.isArray(res.available_models)) state.available_models = res.available_models;
    if (res.models_updated_at) state.models_updated_at = res.models_updated_at;
    if (typeof res.antigravity_binding_active === "boolean") state.antigravity_binding_active = res.antigravity_binding_active;
    if (typeof res.antigravity_account_active === "boolean") state.antigravity_account_active = res.antigravity_account_active;
    if (typeof res.antigravity_plan_type === "string") state.antigravity_plan_type = res.antigravity_plan_type;
    if (typeof res.claude_binding_active === "boolean") state.claude_binding_active = res.claude_binding_active;
    if (typeof res.claude_account_active === "boolean") state.claude_account_active = res.claude_account_active;
    if (typeof res.claude_plan_type === "string") state.claude_plan_type = res.claude_plan_type;
    if ("claude_subscription" in res) state.claude_subscription = res.claude_subscription || null;
    if (typeof res.claude_account_epoch === "string" && res.claude_account_epoch) {
      state.claude_account_epoch = res.claude_account_epoch;
      if (state.claude_geo_hardening) state.claude_geo_hardening.account_epoch = res.claude_account_epoch;
    }
    if (typeof res.claude_egress_timezone === "string" && res.claude_egress_timezone) {
      state.claude_egress_timezone = res.claude_egress_timezone;
      if (state.claude_geo_hardening) state.claude_geo_hardening.egress_timezone = res.claude_egress_timezone;
    }
    state.quota = res.quota || null;
    localCache.invalidate("usage:");
    localCache.invalidate("recent:");
    records.invalidate();
    if (pendingAccess(state)) {
      devicePanel.clear();
      records.clear();
      clearDeviceSummary();
      text("recentList",pendingAccess(state));
    } else devicePanel.refresh(usageDays);
    renderOverview();
    if (appConfig) renderApps();
  }
  async function refreshQuota(checkGrant = false) {
    const snapshot=state, seq=++gptSequence;
    const res = await api("quota/refresh", {});
    if(snapshot!==state || seq!==gptSequence)return;
    applyQuotaResult(res);
    if (res.quota?.error) {
      toast("刷新提示：" + res.quota.error, "error");
    } else if (checkGrant) {
      toast(state.claude_binding_active ? "这台电脑已获 Claude 授权。" : "这台电脑尚未获 Claude 授权。", state.claude_binding_active ? "success" : "info");
    } else {
      const m = liveDefaultModel();
      toast(m ? "已刷新剩余额度与最新官方模型（" + m + "）。" : "已刷新订阅等级与剩余额度。");
    }
  }
  bind("refreshQuota", refreshQuota);
  bind("refreshClaudeGrant", () => refreshQuota(true));
  bind("copyDevice", () => copyText(state.device_id,"设备 ID 已复制",$("copyDevice")));
  function renderDashboard(fromSetup = false) {
    stopLoginWatch();
    if (fromSetup && state?.auto_setup && state.auto_setup.status && state.auto_setup.status !== "idle") {
      revealAutoSetupGuide = true;
    }
    $("setupWizard").hidden = true;
    $("dashboard").hidden = false;
    alignLocalShell();
    $("deviceContext").hidden = false;
    const origin = originOf(state.server_url);
    $("portalLink").hidden = !origin;
    if (origin) $("portalLink").href = origin+"/portal";
    renderOverview();
    appConfig = state.apps;
    appRevision = state.apps_revision;
    renderApps();
    renderNetwork();
    renderMaintenance();
    usagePending=true;
    changeTab(fromSetup ? "overview" : current, fromSetup);
    refreshVisibleGPT();
  }
  function refreshVisibleGPT(){
    if(expired || changingGPT || document.hidden || !state?.registered || state.device_id?.startsWith("dev_claude_") || current!=="overview" || $("gptReplace").open)return;
    syncGPTOptions().catch(e=>{if(!expired && state?.gpt_selection)failure(e);});
  }
  document.addEventListener("visibilitychange", refreshVisibleGPT);
  setInterval(refreshVisibleGPT, 45000);
  async function loadState(wizard) {
    const epoch = loginEpoch;
    ++gptSequence;
    localCache.clear();
    records.invalidate();
    const next = await api("state");
    // A cached local binding alone cannot restore an invalidated device.
    if (state?.revoked && next.registered && state.device_id === next.device_id && !pendingAccess(next)) await api("usage?days=1");
    if (epoch !== loginEpoch || expired) return;
    if (state && (state.device_id !== next.device_id || state.server_url !== next.server_url || !next.registered)) {
      ++toolsSeq;
      toolsPending=false;
      clearTimeout(toolsTimer);
      edited.clear();
      tabPositions.clear();
      devicePanel.clear();
      records.clear();
      clearDeviceSummary();
      lastDoctorReport = null;
      lastPingInfo = null;
      notice("captureProblem","");
      setDoctorExportEnabled(false);
    } else if (pendingAccess(next)) {
      devicePanel.clear();
      records.clear();
      clearDeviceSummary();
    }
    state = next;
    notice("errorBox","");
    $("boot").hidden = true;
    if (!state.registered || (wizard && state.login?.status !== "approved")) {
      const entering = $("setupWizard").hidden;
      $("dashboard").hidden = $("portalLink").hidden = $("deviceContext").hidden = true;
      alignLocalShell();
      $("setupWizard").hidden = false;
      if (entering) motion.enter($("setupWizard").firstElementChild);
      $("setupBack").hidden = !state.registered;
      importedBootstrapProfile = false;
      const pendingProfile = state.login?.status==="pending" && state.login.server_url
        ? { server_url: state.login.server_url, org_ca_fingerprint: state.login.org_ca_fingerprint || "" }
        : null;
      const source = pendingProfile ? "正在等待审批，已恢复本次登录的网关配置。" :
        state.one_click_ready ? "已核对本机预配置档（relay-bootstrap.json），网关地址与证书指纹一致。" :
        state.profile_source==="uri" ? "此地址来自网页，请核对后再继续。" :
        state.profile_source==="binding" ? "已填入当前网关。更换网关前请在本机终端确认。" :
        "已发现 relay-bootstrap.json，请检查下方信息。";
      setProfile(pendingProfile || state.profile, source);
      updateLogin(state.login);
      const autoOrigin = originOf(state.profile?.server_url);
      const autoFP = (state.profile?.org_ca_fingerprint || "").trim();
      if (!state.registered && state.host_actions && state.one_click_ready && !oneClickAutoStarted &&
          state.login?.status === "idle" && autoOrigin && /^[0-9a-f]{64}$/i.test(autoFP)) {
        oneClickAutoStarted = true;
        beginOneClickAutoLogin(autoOrigin, autoFP);
      }
    } else renderDashboard();
  }
  bind("refreshLocal", async () => {
    // A slow read must finish before either editor can submit a new snapshot.
    $("appForm").inert = $("customApps").inert = true;
    try { await loadState(!$("setupWizard").hidden); }
    finally { $("appForm").inert = $("customApps").inert = false; }
  });

  // Both editors share one file. Saving custom tools must never submit the built-in draft.
  const pathFields = [
    ["desktopPath","desktop_path","desktop","desktopSettings","desktopHint"],
    ["cliPath","cli_path","cli","cliSettings","cliHint"],
    ["browserPath","browser_path","web","webSettings","webHint"],
    ["antigravityPath","antigravity_path","antigravity","antigravitySettings","antigravityHint"],
    ["claudeCliPath","claude_cli_path","claude-cli","claudeCliSettings","claudeCliHint"],
    ["claudeDesktopPath","claude_desktop_path","claude-desktop","claudeDesktopSettings","claudeDesktopHint"]
  ];
  const appFields = [...pathFields, ["cliWorkDir","cli_work_dir"], ["cliModel","model"], ["appMode","mode"],
    ["winSkydiveUnlock","windows_skydive_unlock"],
    ["cliProvider","provider"], ["cliUseProxy","cli_use_proxy"], ["allowRemote","allow_remote"],
    ["claudeCliWorkDir","claude_cli_work_dir"], ["claudeModel","claude_model"],
    ["fpEngine","fingerprint_engine"], ["fpUrl","fingerprint_url"], ["fpTimezone","fingerprint_timezone"],
    ["adsPowerApiUrl","adspower_api_url"], ["adsPowerProfileId","adspower_profile_id"]];
  // Keep the exact configuration shown to the editor, independent of background status reads.
  let appConfig, appRevision, customID, savingApps = false;
  const edited = new Set();
  // Keep directional keys and swipes local to the two switchers. Native horizontal
  // scrolling of command text and the main navigation takes precedence.
  function bindSwitcher(buttons, surface) {
    const move = delta => {
      const visible = buttons.filter(b => !b.hidden);
      visible[visible.findIndex(b => b.getAttribute("aria-pressed") === "true")+delta]?.click();
    };
    motion.swipe(surface, {
      prev:()=>move(-1), next:()=>move(1),
      ignore:"a,label,pre,code,button:not([data-app],[data-env])"
    });
    buttons.forEach(button => button.addEventListener("keydown", event => {
      if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
      const offset = {ArrowLeft:-1, ArrowUp:-1, ArrowRight:1, ArrowDown:1}[event.key];
      const visible = buttons.filter(b => !b.hidden);
      const target = visible[event.key === "Home" ? 0 : event.key === "End" ? visible.length-1 :
        (visible.indexOf(button)+offset+visible.length)%visible.length];
      if (!target) return;
      event.preventDefault();
      target.click();
      target.focus({preventScroll:true});
    }));
  }
  const appButtons = [...document.querySelectorAll(".app-switcher [data-app]")];
  function selectApp(key) {
    const previous = appButtons.find(b => b.getAttribute("aria-pressed") === "true");
    const active = appButtons.find(b => b.dataset.app === key);
    if (!active || active.hidden || previous === active) return;
    for (const button of appButtons) {
      button.setAttribute("aria-pressed", String(button === active));
      $(button.getAttribute("aria-controls")).hidden = button !== active;
    }
    motion.indicate(previous, active);
    motion.enter($(active.getAttribute("aria-controls")), appButtons.indexOf(active) - appButtons.indexOf(previous));
  }
  bindSwitcher(appButtons, $("appForm").querySelector(".app-grid"));
  for (const button of appButtons)
    button.addEventListener("click",()=>selectApp(button.dataset.app));
  const appLabels = {
    desktopPath:"桌面程序路径", cliPath:"CLI 程序路径", cliWorkDir:"CLI 默认工作目录", browserPath:"浏览器路径", antigravityPath:"Antigravity 程序路径",
    claudeCliPath:"Claude CLI 程序路径", claudeCliWorkDir:"Claude CLI 默认工作目录", claudeDesktopPath:"Claude Desktop 程序路径", claudeModel:"Claude 模型",
    cliModel:"CLI 模型", appMode:"桌面启动方式", winSkydiveUnlock:"Windows Skydive 解锁", cliProvider:"模型提供方",
    cliUseProxy:"CLI 本地代理", allowRemote:"CLI 远程连接",
    fpEngine:"指纹浏览器引擎", fpUrl:"指纹浏览器默认站点", fpTimezone:"指纹浏览器时区",
    adsPowerApiUrl:"AdsPower Local API 地址", adsPowerProfileId:"AdsPower 环境 ID"
  };
  for (const id of [...pathFields.map(([id])=>id), "cliWorkDir", "claudeCliWorkDir", "customPath", "customWorkdir"]) {
    $(id).addEventListener("input", e => {
      // Windows “Copy as path” wraps a single absolute path in double quotes.
      const path = e.target.value.trim();
      if (/^"(?:[a-zA-Z]:[\\/]|\/)[^"]+"$/.test(path)) e.target.value = path.slice(1,-1);
    });
  }
  function updateModelChoice() {
    const pinned = !!$("cliModel").value.trim(), model = liveDefaultModel();
    text("modelSource", pinned ? "使用指定模型" : model ? "自动跟随 · "+model : "留空自动跟随最新模型");
    $("followModel").hidden = !pinned;
  }
  function chooseModel(slug) {
    selectApp("cli");
    const field = $("cliModel");
    field.value = slug;
    field.dispatchEvent(new Event("input",{bubbles:true}));
    field.focus();
  }
  $("modelCatalogBox").addEventListener("click", e => {
    const more = e.target.closest("[data-more-models]");
    if (more) {
      const rest = $("modelCatalogBox").querySelectorAll("[data-use-model][hidden]");
      for (const chip of rest) chip.hidden = false;
      more.remove();
      rest[0]?.focus();
      return;
    }
    const button = e.target.closest("[data-use-model]");
    if (!button || savingApps || $("appForm").inert) return;
    changeTab("subapps");
    chooseModel(button.dataset.useModel);
  });
  $("followModel").addEventListener("click", () => chooseModel(""));
  function fieldValue(id) {
    const el = $(id);
    return el.type === "checkbox" ? el.checked : el.value.trim();
  }
  function savedField(key) {
    const a = appConfig;
    if (key === "desktop_path") return a.desktop_path || a.chatgpt_path || a.codex_path || "";
    if (key === "cli_use_proxy") return a.cli_use_proxy !== false;
    if (key === "windows_skydive_unlock") return a.windows_skydive_unlock !== false;
    if (key === "allow_remote") return !!a.allow_remote;
    return a[key] || "";
  }
  function displayPreference(id, value) {
    if (typeof value === "boolean") return value ? "开启" : "关闭";
    if (!value) {
      if (id === "cliModel") return "自动跟随";
      if (id === "claudeModel") return "Claude 默认";
      if (id === "cliWorkDir" || id === "claudeCliWorkDir") return "用户主目录";
      if (id === "fpEngine") return "自动";
      if (id === "fpUrl") return "按绑定自动选择";
      if (id === "fpTimezone") return "America/New_York";
      if (id === "adsPowerApiUrl") return "http://127.0.0.1:50325";
      if (id === "adsPowerProfileId") return "自动创建/复用";
      return "自动探测";
    }
    const el = $(id);
    return el.options ? Array.from(el.options).find(o=>o.value === value)?.textContent || value : value;
  }
  function showAppReview(open) {
    $("reviewApps").setAttribute("aria-expanded",String(open));
    $("appReview").hidden = !open;
    $("appReview").innerHTML = open ? appFields.filter(([id]) => edited.has(id)).map(([id,key]) =>
      '<div class="app-diff"><strong>'+appLabels[id]+'</strong><button class="btn small" type="button" data-revert="'+id+
      '" aria-label="撤销'+appLabels[id]+'">撤销</button><div class="change-values"><code class="muted">'+
      esc(displayPreference(id,savedField(key)))+'</code>'+icon("arrowRight",16)+'<code>'+
      esc(displayPreference(id,fieldValue(id)))+'</code></div></div>').join("") : "";
  }
  $("reviewApps").addEventListener("click", () => {
    showAppReview($("appReview").hidden);
    if (!$("appReview").hidden) {
      $("appReview").scrollIntoView({block:"nearest",behavior:motion.reduced ? "instant" : "smooth"});
      motion.enter($("appReview"));
    }
  });
  $("appReview").addEventListener("click", e => {
    const btn = e.target.closest("[data-revert]");
    if (!btn) return;
    edited.delete(btn.dataset.revert);
    renderApps();
    ($("appReview").querySelector("button") || $("saveApps")).focus();
  });
  function updateAppChanges() {
    edited.clear();
    for (const [id,key] of appFields) {
      if (fieldValue(id) !== savedField(key)) edited.add(id);
      $(id).classList.toggle("is-edited",edited.has(id));
    }
    settingsDirty = edited.size > 0;
    const changed = $("appChanges").hidden && settingsDirty;
    $("appChanges").hidden = !settingsDirty;
    if (changed) motion.enter($("appChanges"));
    text("appSummary",edited.size + " 项待保存");
    showAppReview(settingsDirty && !$("appReview").hidden);
    updateModelChoice();
    document.querySelector('[data-tab="subapps"]').classList.toggle("dirty",settingsDirty);
    const cliWorkDirClear = document.querySelector('[data-auto="cliWorkDir"]');
    if (cliWorkDirClear) cliWorkDirClear.hidden = !fieldValue("cliWorkDir");
    const claudeCliWorkDirClear = document.querySelector('[data-auto="claudeCliWorkDir"]');
    if (claudeCliWorkDirClear) claudeCliWorkDirClear.hidden = !fieldValue("claudeCliWorkDir");
    const canPickDir = state.os === "windows" && !!state.host_actions;
    if ($("browseCliWorkDir")) $("browseCliWorkDir").hidden = !canPickDir;
    if ($("launchCliPickDir")) $("launchCliPickDir").hidden = !canPickDir;
    if ($("browseClaudeCliWorkDir")) $("browseClaudeCliWorkDir").hidden = !canPickDir;
    if ($("launchClaudeCliPickDir")) $("launchClaudeCliPickDir").hidden = !canPickDir || !state.claude_binding_active;
    document.querySelector('[data-auto="claudeModel"]').hidden = !fieldValue("claudeModel");
    for (const [id,key,target,panelID,hintID] of pathFields) {
      const manual = !!fieldValue(id);
      // Detection uses the saved override, so it cannot predict a cleared override until save.
      const reset = !manual && !!savedField(key);
      const detected = reset ? "" : state.detected?.[target];
      $(id).placeholder = detected || "留空自动探测";
      $(id).title = fieldValue(id) || detected || "";
      const hint = $(id+"Hint");
      hint.textContent = manual ? "手动指定" : reset ? "保存后重新探测" : detected ? "已自动探测" :
        state.host_actions ? "未发现程序，可填写本机绝对路径" : "隔离模式下不探测安装路径";
      hint.classList.toggle("found",!manual && !!detected);
      document.querySelector('[data-auto="'+id+'"]').hidden = !manual;
      const dirty = !!$(panelID).querySelector(".is-edited");
      text(hintID,dirty ? "待保存" : manual ? "已配置" : detected ? "已探测" : state.host_actions ? "未发现" : "未探测");
      $(hintID).classList.toggle("pending",dirty);
    }
    const fpPanel = $("fingerprintBrowserSettings");
    const fpHint = $("fingerprintBrowserHint");
    if (fpPanel && fpHint) {
      const fpDirty = !!fpPanel.querySelector(".is-edited");
      const adsReady = !!state.adspower?.api_ready;
      const fpDetected = !!state.detected?.["fingerprint-browser"];
      text("fingerprintBrowserHint", fpDirty ? "待保存" : adsReady ? "AdsPower" : fpDetected ? "已就绪" : state.host_actions ? "自动" : "隔离模式");
      fpHint.classList.toggle("pending", fpDirty);
    }
  }
  $("appForm").addEventListener("input", () => {
    notice("appError","");
    updateAppChanges();
  });
  for (const btn of document.querySelectorAll("[data-auto]")) {
    btn.addEventListener("click", () => {
      const el = $(btn.dataset.auto);
      el.value = "";
      el.dispatchEvent(new Event("input",{bubbles:true}));
      el.focus();
    });
  }
  $("discardApps").addEventListener("click", () => {
    edited.clear();
    renderApps();
  });
  window.addEventListener("beforeunload", e => {
    if (settingsDirty && !expired) {
      e.preventDefault();
      e.returnValue = true;
    }
  });
  function normAppPath(p) {
    const raw = String(p || "").trim();
    return state?.os === "windows" ? raw.replace(/\//g, "\\").toLowerCase() : raw;
  }
  function renderPresets() {
    const bar = $("presetBar");
    const presets = (state.presets || []).filter(p => p && p.detected && p.path);
    if (!presets.length) {
      bar.innerHTML = '<small class="muted">' + (!state.host_actions ? "隔离模式未探测本机安装路径" :
        "未在默认路径发现常用 IDE / 工具，可点击「重新探测」或手动添加。") + "</small>";
      return;
    }
    const addedPaths = new Set((appConfig.custom || []).map(a => normAppPath(a.path)));
    bar.innerHTML = presets.map(p => {
      const added = addedPaths.has(normAppPath(p.path));
      const disabled = added || state.apps_error || (appConfig.custom || []).length >= 64;
      return '<button type="button" class="preset-pill' + (added ? " added" : "") + '"' +
        (disabled ? ' disabled' : ' data-add-preset="' + esc(p.id) + '"') + ' title="' + esc(p.path) + '"' +
        '><span class="preset-cat">' + esc(p.category || "工具") + '</span><span>' + esc(p.name) +
        '</span><span class="preset-mark">' + (added ? "已添加" : "+ 添加") + "</span></button>";
    }).join("");
  }
  function renderCustomList() {
    const list = appConfig.custom || [];
    if (!list.length) $("customSearch").value = "";
    const q = $("customSearch").value.trim().toLowerCase();
    const matches = list.filter(app => !q || [app.name,app.path].some(v=>v.toLowerCase().includes(q)));
    $("customFilter").hidden = list.length < 2 && !q;
    text("customCount",list.length+" / 64");
    text("customMatches","显示 "+matches.length+" 个，共 "+list.length+" 个");
    $("customList").innerHTML = matches.map(app => {
      const id = esc(app.id), name = esc(app.name);
      return '<div class="custom-item"><div><strong>'+name+'</strong><code>'+esc(app.path)+'</code></div>' +
        '<button type="button" class="btn small" data-launch="'+id+'" aria-label="启动 '+name+'">启动</button>' +
        '<button type="button" class="icon-btn" data-edit-app="'+id+'" aria-label="编辑 '+name+'">'+icon("edit",16)+'</button>' +
        '<button type="button" class="icon-btn" data-delete-app="'+id+'" aria-label="删除 '+name+'">'+icon("trash",16)+'</button></div>';
    }).join("") || '<p class="muted note">'+(q ? "没有匹配的应用，请更换关键词或清空搜索。" : "从上方添加已发现的工具，或手动填写应用路径。")+'</p>';
  }
  $("customSearch").addEventListener("input",renderCustomList);
  function cliDirBaseName(p) {
    const raw = String(p || "");
    const clean = raw.replace(/[\\/]+$/, "");
    const parts = clean.split(/[\\/]/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : (clean || raw);
  }
  function quoteCLIArg(s) {
    let v = String(s || "");
    if (!v) return v;
    if (v.length > 1 && /[\\/]+$/.test(v) && !(v.length === 3 && /^[a-zA-Z]:[\\/]$/.test(v))) {
      v = v.replace(/[\\/]+$/, "");
    }
    if (!/[\s"'&|<>^$();`#%]/.test(v)) return v;
    return '"' + v.replace(/"/g, '\\"') + '"';
  }
  function renderCLICommand() {
    const info = state.cli_command || {};
    const hostOk = !!state.host_actions;
    const statusEl = $("cliShortcutStatus");
    const toggleBtn = $("toggleCliShortcut");
    const ctxBtn = $("toggleContextMenu");
    if (statusEl && toggleBtn) {
      if (!hostOk) {
        statusEl.textContent = "隔离模式下不修改本机 PATH 与右键菜单。";
        toggleBtn.disabled = true;
        toggleBtn.textContent = "安装全局 rcodex";
      } else {
        toggleBtn.disabled = false;
        if (info.installed && info.path_configured) {
          statusEl.textContent = "已安装并加入 PATH（" + (info.bin_path || "rcodex") + "）";
          toggleBtn.textContent = "卸载 rcodex";
        } else if (info.installed) {
          statusEl.textContent = "已安装至 " + (info.bin_dir || "~/.chatgpt-relay/bin") + "，点击可补齐 PATH";
          toggleBtn.textContent = "修复 PATH";
        } else {
          statusEl.textContent = "尚未安装全局命令，安装后可在任意目录直接运行 rcodex";
          toggleBtn.textContent = "安装全局 rcodex";
        }
      }
    }
    if (ctxBtn) {
      const showCtx = hostOk && !!info.context_menu_supported;
      ctxBtn.hidden = !showCtx;
      if (showCtx) {
        ctxBtn.textContent = info.context_menu_installed ? "移除文件夹右键菜单" : "开启文件夹右键菜单";
      }
    }
    const recentBox = $("cliRecentBox");
    const recentEl = $("cliRecentDirs");
    if (recentBox && recentEl) {
      const dirs = (appConfig?.cli_recent_dirs || []).filter(Boolean);
      recentBox.hidden = !dirs.length;
      recentEl.innerHTML = dirs.map(d =>
        '<button type="button" class="preset-pill" data-launch-cli-dir="' + esc(d) + '" title="' + esc(d) + '">' +
        '<span class="preset-cat">目录</span><span>' + esc(cliDirBaseName(d)) + '</span><span class="preset-mark">打开</span></button>'
      ).join("");
    }
  }
  function renderMacRoutes() {
    const mac = state.os === "darwin";
    $("desktopProxyTip").hidden = mac;
    $("macAppRouting").hidden = !mac;
    if (!mac) return;
    const match = /^(127\.0\.0\.1|localhost|\[::1\]):([1-9]\d{0,4})$/.exec(state.addrs?.proxy_addr || "");
    const ready = !!match && Number(match[2]) <= 65535;
    $("macRouteActions").hidden = !ready;
    text("macRouteHint", ready ? "仅对这两个进程访问 chatgpt.com 生效。浏览器保持原有路由。" : "请先在本机回环地址启动 Relay 代理。");
    text("macProxyNode",ready ? `- name: ChatGPT-Relay-Local\n  type: http\n  server: "${match[1].replace(/[\[\]]/g,"")}"\n  port: ${match[2]}` : "");
    text("macProxyRules", ready ? ["Skydive","Spot"].map(name =>
      `- AND,((PROCESS-NAME,${name}),(DOMAIN,chatgpt.com)),ChatGPT-Relay-Local`).join("\n") : "");
  }
  bind("copyMacNode",()=>copyText($("macProxyNode").textContent,"已复制本地节点",$("copyMacNode")));
  bind("copyMacRules",()=>copyText($("macProxyRules").textContent,"已复制分流规则",$("copyMacRules")));

  function renderApps() {
    for (const button of appButtons) button.hidden = !appVisible(button.dataset.app);
    if (!appButtons.some(b => !b.hidden && b.getAttribute("aria-pressed") === "true")) {
      selectApp(appButtons.find(b => !b.hidden).dataset.app);
    }
    for (const button of $("appForm").querySelectorAll('[data-launch^="claude-"]')) {
      button.hidden = !state.claude_binding_active;
    }
    renderMacRoutes();
    notice("errorBox",state.apps_error,"problem");
    notice("appError","");
    const invalid = !!state.apps_error;
    $("saveApps").disabled = invalid;
    $("addApp").disabled = invalid || (appConfig.custom || []).length >= 64;
    $("customList").inert = invalid;
    // Retain only the fields the user edited across a status refresh.
    for (const [id,key] of appFields) {
      if (!edited.has(id)) {
        const el = $(id);
        el[el.type === "checkbox" ? "checked" : "value"] = savedField(key);
      }
    }
    if ($("winSkydiveRow")) $("winSkydiveRow").hidden = state.os !== "windows";
    if ($("launchSkydiveBtn")) $("launchSkydiveBtn").hidden = !(state.os === "windows" && state.skydive_available);
    text("browserProfile",state.browser_profile);
    if ($("antigravityProfile")) text("antigravityProfile",state.antigravity_profile || "");
    if ($("antigravityStatusNote")) {
      text("antigravityStatusNote", state.antigravity_binding_active
        ? "已绑定 Antigravity 托管账号（" + (state.antigravity_plan_type || "已激活") + "），启动时使用独立隔离目录与假凭证，不开放 API 接口。"
        : "启动时使用独立目录与假凭证，不读写本机个人 Antigravity 配置；仅支持托管代理，不开放 API 接口。");
    }
    const claudePlan = state.claude_plan_type ? planTierMeta(state.claude_plan_type)[0] : "已激活";
    if ($("claudeCliProfile")) text("claudeCliProfile", state.claude_cli_profile || "");
    if ($("claudeCliStatusNote")) {
      text("claudeCliStatusNote", state.claude_binding_active
        ? "已绑定 Claude 托管账号（" + claudePlan + "），启动时使用独立 CLAUDE_CONFIG_DIR 与假凭证，不读写本机个人 ~/.claude，不开放 API 接口。"
        : "请在用户中心的「我的设备」中单独授权此设备使用 Claude，然后刷新绑定状态。每份 Claude 订阅限 1 台设备。");
    }
    if ($("claudeDesktopProfile")) text("claudeDesktopProfile", state.claude_desktop_profile || "");
    if ($("claudeDesktopStatusNote")) {
      text("claudeDesktopStatusNote", state.claude_binding_active
        ? "已绑定 Claude 托管账号（" + claudePlan + "），启动时使用独立 --user-data-dir 与严格零逃逸隔离代理，不读写本机个人 Claude Desktop 配置。"
        : "请在用户中心的「我的设备」中单独授权此设备使用 Claude，然后刷新绑定状态。每份 Claude 订阅限 1 台设备。");
    }
    if ($("claudeGeoHardeningNote")) {
      const gh = state.claude_geo_hardening;
      if (state.claude_binding_active && gh) {
        const parts = ["风控防泄漏已启用"];
        if (gh.strict_egress_enforced) parts.push("严格零直连代理已就绪");
        if (gh.egress_timezone) parts.push("时区对齐 " + gh.egress_timezone);
        if (gh.worker_tz_guard) parts.push("Worker/Iframe 时区隔离");
        if (gh.local_appdata_isolated) parts.push("LOCALAPPDATA 已隔离");
        if (typeof gh.local_blocked_risk_count === "number" && gh.local_blocked_risk_count > 0) {
          parts.push("本机已拦截风控/遥测请求 " + gh.local_blocked_risk_count + " 次");
        }
        text("claudeGeoHardeningNote", parts.join(" · "));
        $("claudeGeoHardeningNote").hidden = false;
        $("claudeGeoHardeningNote").classList.add("found");
      } else {
        $("claudeGeoHardeningNote").hidden = true;
      }
    }
    if ($("fingerprintBrowserProfile")) text("fingerprintBrowserProfile", state.fingerprint_browser_profile || "");
    if ($("adsPowerStatusNote")) {
      const ads = state.adspower || {};
      const adsNote = !state.host_actions
        ? "隔离模式未探测本机 AdsPower 服务"
        : ads.api_ready
          ? "AdsPower Local API 已就绪（" + (ads.api_url || "http://127.0.0.1:50325") + "）"
          : ads.binary_path
            ? "已检测到 AdsPower（" + ads.binary_path + "），但 Local API 未运行；自动模式将回退至内置抗检测 Chromium"
            : "未检测到 AdsPower，自动模式将使用内置抗检测 Chromium（含 MV3 指纹盾）";
      text("adsPowerStatusNote", adsNote);
      $("adsPowerStatusNote").classList.toggle("found", !!ads.api_ready);
    }
    updateAppChanges();
    renderCLICommand();
    renderPresets();
    renderCustomList();
    renderShortcuts();
  }
  bind("refreshPresets", async () => {
    const revision = appRevision;
    const res = await api("apps/presets");
    if (revision !== appRevision || savingApps) return;
    state.presets = res.presets || [];
    state.detected = res.detected || {};
    if (res.adspower) state.adspower = res.adspower;
    renderApps();
    const found = state.presets.filter(p => p && p.detected && p.path).length;
    toast(found > 0 ? "已探测到 " + found + " 个本机常用工具。" : "已完成重新探测，未发现新的常用工具。", found > 0 ? "success" : "info");
  });
  async function saveApps(custom) {
    if (savingApps || state.apps_error) throw Error(state.apps_error || "正在保存应用偏好，请稍后重试。");
    const builtIn = custom === undefined;
    const c = {...appConfig};
    if (builtIn) {
      // Migrate separate legacy desktop paths only on an explicit path change.
      for (const [id,key] of appFields) {
        if (id === "desktopPath") {
          if (!edited.has(id)) continue;
          c.chatgpt_path = c.codex_path = "";
        }
        if (id === "winSkydiveUnlock" && state.os !== "windows" && !edited.has(id)) continue;
        c[key] = fieldValue(id);
      }
    } else c.custom = custom;
    savingApps = true;
    $("appForm").inert = $("customApps").inert = true;
    $("refreshLocal").disabled = true;
    try {
      const result = await api("apps",c);
      if (builtIn && typeof result.cli_work_dir === "string") c.cli_work_dir = result.cli_work_dir;
      if (Array.isArray(result.cli_recent_dirs)) c.cli_recent_dirs = result.cli_recent_dirs;
      appConfig = c;
      appRevision = result.apps_revision;
      state.apps=c;
      state.apps_revision=appRevision;
      if (builtIn) {
        edited.clear();
        state.detected = {};
      } else $("customSearch").value = "";
      if(builtIn) {
        renderApps();
        renderDesktopProblem();
        renderOnboarding();
      }
      else {
        $("addApp").disabled=(appConfig.custom||[]).length>=64;
        renderCLICommand();
        renderCustomList();
        renderShortcuts();
      }
      toast(builtIn ? "应用偏好已保存。" : "自定义应用已更新。");
      if (builtIn) {
        const res = await api("apps/presets").catch(() => null);
        if (res) {
          state.detected = res.detected;
          state.presets = res.presets;
          if (res.adspower) state.adspower = res.adspower;
          renderApps();
        } else if (!expired) notice("appError","偏好已保存。无法更新路径，请重新探测。","problem");
      }
    } finally {
      $("appForm").inert = $("customApps").inert = false;
      $("refreshLocal").disabled = false;
      savingApps = false;
    }
  }
  $("appForm").addEventListener("submit",e => {
    e.preventDefault();
    perform($("saveApps"), async () => {
      try { await saveApps(); }
      catch (err) {
        if (!["invalid_apps","apps_conflict"].includes(err.code)) throw err;
        notice("appError",err.message,"problem");
        $("appError").scrollIntoView({block:"center"});
      }
    });
  });
  async function launch(target, restart = false, workDir = "") {
    if (!state?.registered) throw Error("请先重新接入设备。");
    if (!appVisible(target)) throw Error("当前设备没有此应用的授权，请先核对账号和订阅。");
    if (target.startsWith("claude-") && !state.claude_binding_active) {
      throw Error("请先在用户中心的「我的设备」授权 Claude，然后刷新授权。");
    }
    if(["desktop","codex","chatgpt","web","cli","skydive","fingerprint-browser"].includes(target) && state.gpt_selection?.required){
      changeTab("overview");
      $("gptPicker").scrollIntoView({block:"center"});
      throw Error("请先选择本机使用的 GPT 订阅。");
    }
    if (settingsDirty && !target.startsWith("custom-")) {
      changeTab("subapps");
      throw Error("请先保存或撤销应用偏好再启动。");
    }
    try {
      const payload = { target };
      if (restart) payload.restart = true;
      if (workDir) payload.work_dir = workDir;
      const res = await api("launch", payload);
      if (res && Array.isArray(res.cli_recent_dirs)) {
        appConfig.cli_recent_dirs = res.cli_recent_dirs;
        if (state.apps) state.apps.cli_recent_dirs = res.cli_recent_dirs;
        if (res.apps_revision) {
          appRevision = res.apps_revision;
          state.apps_revision = res.apps_revision;
        }
        renderCLICommand();
      }
      const managedDesktop = ["desktop","chatgpt","codex"].includes(target) && windowsManagedDesktop();
      if (managedDesktop && missingDesktopTrust()) {
        toast("已发送启动请求。若无法登录，请检查本机根证书。", "info");
      } else {
        toast(restart ? "已关闭未托管旧实例并重新启动桌面端。" : workDir ? ("已在指定目录打开 " + (target === "claude-cli" ? "Claude CLI" : "Codex CLI") + " 终端。") : "已发送启动请求。");
      }
      if (restart) {
        state = await api("state");
        renderOverview();
      } else if (managedDesktop) {
        clearTimeout(desktopTimer);
        desktopTimer = setTimeout(refreshDesktop,1500);
      }
    } catch (e) {
      if (e.code === "gpt_selection_required" && !expired) {
        // The subscription may have changed on another device after this
        // panel opened. Show the fresh picker without replaying the launch.
        if ($("confirmDialog").open) $("confirmDialog").close();
        await syncGPTOptions();
        changeTab("overview");
        if (!$("gptPicker").hidden) $("gptPicker").scrollIntoView({block:"center"});
        throw e;
      }
      if (e.code === "desktop_instance_conflict" && !restart) {
        confirm(
          "检测到未托管的桌面端实例",
          e.message || "已有未托管的 ChatGPT 桌面端正在运行，直接启动会被旧窗口接管并提示登录。",
          "关闭未托管实例并重新启动",
          () => launch(target, true),
          false
        );
        return;
      }
      throw e;
    }
  }
  bind("browseCliWorkDir", async () => {
    const res = await api("pick-dir", { title: "选择 Codex CLI 默认工作目录", initial_dir: fieldValue("cliWorkDir") });
    if (res && !res.cancelled && res.path) {
      const el = $("cliWorkDir");
      el.value = res.path;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.focus();
    }
  });
  bind("launchCliPickDir", async () => {
    if (settingsDirty) {
      changeTab("subapps");
      throw Error("请先保存或撤销应用偏好再启动。");
    }
    const res = await api("pick-dir", { title: "选择 Codex CLI 启动目录", initial_dir: fieldValue("cliWorkDir") });
    if (res && !res.cancelled && res.path) {
      await launch("cli", false, res.path);
    }
  });
  bind("browseClaudeCliWorkDir", async () => {
    const res = await api("pick-dir", { title: "选择 Claude CLI 默认工作目录", initial_dir: fieldValue("claudeCliWorkDir") });
    if (res && !res.cancelled && res.path) {
      const el = $("claudeCliWorkDir");
      el.value = res.path;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.focus();
    }
  });
  bind("launchClaudeCliPickDir", async () => {
    if (settingsDirty) {
      changeTab("subapps");
      throw Error("请先保存或撤销应用偏好再启动。");
    }
    const res = await api("pick-dir", { title: "选择 Claude CLI 启动目录", initial_dir: fieldValue("claudeCliWorkDir") });
    if (res && !res.cancelled && res.path) {
      await launch("claude-cli", false, res.path);
    }
  });
  bind("copyRclaude", () => {
    const parts = ["rclaude"];
    const dir = fieldValue("claudeCliWorkDir");
    if (dir) parts.push("-C", quoteCLIArg(dir));
    const model = $("claudeModel").value.trim();
    if (model) parts.push("--model", model);
    copyText(parts.join(" "), "已复制 rclaude 快捷启动命令。", $("copyRclaude"));
  });
  bind("toggleCliShortcut", async () => {
    const info = state.cli_command || {};
    const action = (info.installed && info.path_configured) ? "uninstall" : "install";
    const res = await api("cli-shortcut", { action });
    if (res && res.cli_command) state.cli_command = res.cli_command;
    renderCLICommand();
    toast(action === "install" ? "已安装全局 rcodex 命令（新开终端即可在任意目录直接运行 rcodex）。" : "已卸载全局 rcodex 命令。");
  });
  bind("toggleContextMenu", async () => {
    const info = state.cli_command || {};
    const action = info.context_menu_installed ? "context-menu-uninstall" : "context-menu-install";
    const res = await api("cli-shortcut", { action });
    if (res && res.cli_command) state.cli_command = res.cli_command;
    renderCLICommand();
    toast(action === "context-menu-install" ? "已添加文件夹右键菜单：在此处打开 Codex CLI (Relay)。" : "已移除文件夹右键菜单。");
  });
  $("cliRecentDirs")?.addEventListener("click", e => {
    const btn = e.target.closest("[data-launch-cli-dir]");
    if (!btn) return;
    perform(btn, () => launch("cli", false, btn.dataset.launchCliDir));
  });
  bind("copyRcodex", () => {
    const parts = ["rcodex"];
    const dir = fieldValue("cliWorkDir");
    if (dir) parts.push("-C", quoteCLIArg(dir));
    const provider = $("cliProvider").value || "openai";
    if (provider !== "openai") parts.push("--provider", provider);
    if (!$("cliUseProxy").checked) parts.push("--no-proxy");
    if ($("allowRemote").checked) parts.push("--allow-remote");
    const model = $("cliModel").value.trim();
    if (model) parts.push("-m", model);
    copyText(parts.join(" "), "已复制 rcodex 快捷启动命令。", $("copyRcodex"));
  });
  bind("copyCLI", () => {
    const bin = state.os === "windows" ? ".\\relay-client.exe" : "./relay-client";
    const parts = [bin, "codex", "--provider", $("cliProvider").value || "openai"];
    if (!$("cliUseProxy").checked) parts.push("--no-proxy");
    if ($("allowRemote").checked) parts.push("--allow-remote");
    const dir = fieldValue("cliWorkDir");
    if (dir) parts.push("--dir", quoteCLIArg(dir));
    const model = $("cliModel").value.trim();
    if (model) parts.push("--", "--model", model);
    copyText(parts.join(" "), "已复制受管 Codex CLI 启动命令。", $("copyCLI"));
  });
  function customArgs() {
    return $("customArgs").value.split("\n").map(v=>v.trim()).filter(Boolean);
  }
  function countArgs() {
    const n = customArgs().length;
    text("argumentCount","已填 "+n+" / 32 项 · 每行一个参数");
    $("argumentCount").classList.toggle("over",n > 32);
    $("customArgs").setCustomValidity(n > 32 ? "启动参数最多 32 项。" : "");
  }
  $("customArgs").addEventListener("input", countArgs);
  function editCustom(app) {
    customID = app?.id || "custom-"+randomLocalID();
    $("reloadCustom").hidden = true;
    text("saveCustom","保存应用");
    text("customTitle",app ? "编辑应用" : "添加应用");
    $("customName").value = app?.name || "";
    $("customPath").value = app?.path || "";
    $("customWorkdir").value = app?.work_dir || "";
    $("customArgs").value = (app?.args || []).join("\n");
    countArgs();
    $("customInjectProxy").checked = app?.inject_proxy !== false;
    notice("customError","");
    $("customDialog").showModal();
    $("customName").focus();
  }
  bind("addApp", () => editCustom());
  bind("reloadCustom", async () => {
    $("saveCustom").disabled = true;
    try {
      const next = await api("state");
      if (next.apps_error || !next.registered) {
        notice("customError",next.apps_error || "设备状态已改变，请重新打开控制中心。","problem");
        return;
      }
      const original = appConfig.custom.find(a => a.id === customID);
      const latest = next.apps.custom.find(a => a.id === customID);
      const changed = original && (!latest || original.name !== latest.name || original.path !== latest.path ||
        original.work_dir !== latest.work_dir || original.inject_proxy !== latest.inject_proxy ||
        JSON.stringify(original.args) !== JSON.stringify(latest.args));
      state = next;
      appConfig = next.apps;
      appRevision = next.apps_revision;
      renderApps();
      $("reloadCustom").hidden = true;
      if (changed) {
        customID = "custom-"+randomLocalID();
        text("customTitle","另存应用");
        text("saveCustom","另存为新应用");
        notice("customError","原应用已在别处更改或移除。可将当前输入另存为新应用，原记录保持不变。");
      } else {
        notice("customError","已读取最新配置，当前输入已保留。核对后可再次保存。","success");
      }
      $("customName").focus();
    } catch (err) {
      if (!expired) notice("customError","读取失败，请检查本地服务后重试。","problem");
    } finally { $("saveCustom").disabled = false; }
  });
  $("customDialog").addEventListener("close",()=> $("customForm").reset());
  $("customForm").addEventListener("submit",e => {
    e.preventDefault();
    perform($("saveCustom"), async () => {
      const item = {id:customID, name:$("customName").value.trim(), path:$("customPath").value.trim(),
        work_dir:$("customWorkdir").value.trim(), args:customArgs(),
        inject_proxy:$("customInjectProxy").checked};
      const list = [...(appConfig.custom || [])];
      const index = list.findIndex(a=>a.id === customID);
      if (index < 0) list.push(item);
      else list[index] = item;
      $("customForm").inert = true;
      try {
        await saveApps(list);
        $("customDialog").close();
      } catch (err) {
        $("reloadCustom").hidden = err.code !== "apps_conflict";
        notice("customError",err instanceof TypeError ? "无法连接本地服务，请稍后重试。" : err.message,"problem");
        $("customError").scrollIntoView({block:"nearest"});
      } finally { $("customForm").inert = false; }
    });
  });
  $("dashboard").addEventListener("click", e => {
    const guideBtn = e.target.closest("[data-guide-action]");
    if (guideBtn) {
      const act = guideBtn.dataset.guideAction;
      if (act === "mac-routes" && state.os === "darwin") {
        changeTab("subapps");
        selectApp("desktop");
        $("macAppRouting").open = true;
        $("macAppRouting").scrollIntoView({block:"nearest"});
      } else if (act === "install-service") {
        if (state?.host_actions && $("btnAutoFinalize") && !$("btnAutoFinalize").hidden) {
          $("btnAutoFinalize").click();
        } else {
          $("installService").click();
        }
      } else if (act === "enable-capture") {
        if (state?.host_actions && !state.capture_active && !state.capture_cleanup_needed) requestEnableCapture();
      } else if (act === "disable-capture") {
        if (state?.host_actions && (state.capture_active || state.capture_cleanup_needed)) requestDisableCapture();
      } else if (act === "run-doctor") {
        changeTab("network");
        runDoctor(false).catch(failure);
      } else if (act === "restart-desktop") {
        confirmDesktopRestart();
      }
      return;
    }
    const presetBtn = e.target.closest("[data-add-preset]");
    if (presetBtn) {
      const preset = (state.presets || []).find(p => p && p.id === presetBtn.dataset.addPreset && p.detected && p.path);
      if (!preset) return;
      const list = appConfig.custom || [];
      if (list.some(a => normAppPath(a.path) === normAppPath(preset.path))) {
        toast("该应用已在自定义列表中。", "info");
        renderPresets();
        return;
      }
      const slug = String(preset.id || "app").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) || "app";
      const item = {
        id: "custom-" + slug + "-" + randomLocalID().slice(0, 8),
        name: preset.name,
        path: preset.path,
        work_dir: "",
        args: Array.isArray(preset.args) ? preset.args : [],
        inject_proxy: true
      };
      perform(presetBtn, () => saveApps([...list, item]));
      return;
    }
    const removeMcpBtn = e.target.closest("[data-remove-mcp]");
    if (removeMcpBtn) {
      const name = removeMcpBtn.dataset.removeMcp;
      perform(removeMcpBtn, async () => {
        const diff = await api("mcp/preview", { action: "remove", name });
        mcpRemovePending = { action: "remove", name, revision: diff.revision };
        text("mcpRemoveLabel", "config.toml · [mcp_servers." + name + "]");
        $("mcpRemovePreview").innerHTML = diffHTML(diff.before || "[mcp_servers." + name + "]", "");
        $("mcpRemoveDialog").showModal();
      });
      return;
    }
    const btn = e.target.closest("[data-launch],[data-edit-app],[data-delete-app]");
    if (!btn) return;
    const {launch:target,editApp,deleteApp} = btn.dataset;
    const list = appConfig.custom || [];
    const app = list.find(a=>a.id === (editApp || deleteApp || target));
    if (editApp && app) editCustom(app);
    else if (deleteApp && app) {
      confirm("移除应用", "仅移除「"+app.name+"」的本地启动偏好，已安装的程序会保留。","移除",
        ()=>saveApps(list.filter(a=>a.id !== deleteApp)),true);
    } else if (target && app) {
      confirm("启动「"+app.name+"」", [app.path,...(app.args || []),app.work_dir].filter(Boolean).join("\n"),"启动",()=>launch(target));
    } else if (target) perform(btn,()=>launch(target));
  });

  // Codex preferences are only applied against the revision in the preview.
  let codex, preview, mcpRequest = 0, mcpAddPending = null, mcpRemovePending = null;
  function diffHTML(beforeText, afterText) {
    let html = "";
    if (beforeText) html += '<code class="diff-del">− ' + esc(beforeText) + "</code>";
    if (afterText) html += '<code class="diff-add">+ ' + esc(afterText) + "</code>";
    return html;
  }
  async function loadMcp(force = false) {
    const request = ++mcpRequest;
    const cached = !force ? localCache.peek("mcp") : null;
    if (!cached?.fresh) {
      $("xaaToggle").disabled = true;
      text("serverList","正在读取本地配置…");
      text("serverCount","—");
      text("skillsCount","—");
      text("xaaStatus","—");
    }
    try {
      const result = await localCache.get("mcp", sig => api("mcp", undefined, sig), { ttl: 30000, force });
      if (request !== mcpRequest) return;
      codex = result;
      const servers = codex.servers || [];
      text("skillsCount",fmtNumber(codex.skills));
      text("serverCount",servers.length+" 个");
      $("serverList").innerHTML = servers.map(server => {
        const canRemove = /^[A-Za-z0-9_-]{1,64}$/.test(server.name || "");
        return '<div class="mcp-row"><div class="toolbar"><div class="row"><strong>'+esc(server.name)+'</strong><span class="badge">'+
          esc(server.transport)+'</span></div>'+
          (canRemove ? '<button type="button" class="btn small ghost mcp-remove" data-remove-mcp="'+esc(server.name)+'">移除</button>' : '')+
          '</div><code>'+esc(server.command || server.url || "—")+'</code></div>';
      }).join("") || '<p class="mcp-row muted">尚未配置 MCP 服务。</p>';
      $("xaaStatus").innerHTML = badge(codex.use_xaa);
      text("xaaToggle",codex.use_xaa ? "预览关闭 XAA" : "预览开启 XAA");
      $("xaaToggle").disabled = false;
    } catch (e) {
      if (request === mcpRequest) text("serverList","无法读取配置。请检查配置文件后重试。");
      throw e;
    }
  }
  bind("reloadMcp",() => loadMcp(true));
  bind("xaaToggle",async () => {
    const enabled = !codex.use_xaa;
    const diff = await api("xaa/preview",{enabled});
    if (!diff.changed) {
      await loadMcp(true);
      return toast("配置已经更新，无需变更。","info");
    }
    preview = {enabled,revision:diff.revision};
    $("xaaPreview").innerHTML = diffHTML(diff.before || "未设置", diff.after);
    $("xaaDialog").showModal();
  });
  bind("applyXaa",async () => {
    const result = await api("xaa/apply",preview);
    $("xaaDialog").close();
    toast(result.backup ? "已保存配置，备份文件为 "+result.backup : "已保存配置。");
    await loadMcp(true);
  });
  function syncMcpTransport() {
    const isStdio = $("mcpTransport").value === "stdio";
    $("mcpHttpFields").hidden = isStdio;
    $("mcpStdioFields").hidden = !isStdio;
    if ($("mcpTransport").closest("dialog").open) motion.enter($(isStdio ? "mcpStdioFields" : "mcpHttpFields"));
  }
  function clearMcpAddPreview() {
    mcpAddPending = null;
    $("applyMcp").disabled = true;
    $("mcpPreviewBox").hidden = true;
    $("mcpDiffPreview").innerHTML = "";
  }
  bind("resetClaudeProfile", () => confirm(
    "重置 Claude 隔离环境",
    "将清理本机 Relay 管理的 Claude Desktop / Claude CLI 隔离目录（不会触碰个人 ~/.claude 或系统目录），下次启动将按当前绑定账号重建全新环境。",
    "确认重置",
    async () => {
      await api("claude/reset-profile", {});
      toast("已清理 Claude 隔离环境，下次启动将生成全新干净配置。", "success");
      await loadState();
    },
    true
  ));
  bind("addMcpServer", () => {
    $("mcpForm").reset();
    $("mcpTransport").value = "http";
    syncMcpTransport();
    clearMcpAddPreview();
    notice("mcpFormNotice", "");
    $("mcpDialog").showModal();
  });
  $("mcpTransport").addEventListener("change", () => {
    syncMcpTransport();
    clearMcpAddPreview();
    notice("mcpFormNotice", "");
  });
  $("mcpForm").addEventListener("input", () => {
    clearMcpAddPreview();
    notice("mcpFormNotice", "");
  });
  $("mcpDialog").addEventListener("close", () => {
    $("mcpForm").reset();
    clearMcpAddPreview();
    notice("mcpFormNotice", "");
  });
  function readMcpAddPayload() {
    const name = $("mcpName").value.trim();
    const transport = $("mcpTransport").value;
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) {
      throw Error("服务名称仅允许 1-64 位字母、数字、下划线或连字符。");
    }
    if (transport === "http") {
      const url = $("mcpUrl").value.trim();
      if (!url) throw Error("请填写 HTTP/HTTPS 服务地址。");
      return { action: "add", name, transport: "http", url };
    }
    const command = $("mcpCommand").value.trim();
    if (!command) throw Error("请填写 Stdio 启动命令。");
    const args = $("mcpArgs").value.split("\n").map(v => v.trim()).filter(Boolean);
    if (args.length > 16) throw Error("命令参数最多支持 16 项。");
    return { action: "add", name, transport: "stdio", command, args };
  }
  $("mcpForm").addEventListener("submit", e => {
    e.preventDefault();
    perform($("previewMcp"), async () => {
      notice("mcpFormNotice", "");
      clearMcpAddPreview();
      let payload;
      try {
        payload = readMcpAddPayload();
      } catch (err) {
        notice("mcpFormNotice", err.message, "problem");
        return;
      }
      try {
        const diff = await api("mcp/preview", payload);
        mcpAddPending = { ...payload, revision: diff.revision };
        $("mcpDiffPreview").innerHTML = diffHTML(diff.before || "", diff.after);
        $("mcpPreviewBox").hidden = false;
        $("applyMcp").disabled = false;
      } catch (err) {
        notice("mcpFormNotice", err.message, "problem");
      }
    });
  });
  bind("applyMcp", async () => {
    if (!mcpAddPending) return;
    const result = await api("mcp/apply", mcpAddPending);
    $("mcpDialog").close();
    toast(result.backup ? "已添加 MCP 服务，备份文件为 " + result.backup : "已添加 MCP 服务。");
    await loadMcp(true);
  });
  bind("confirmRemoveMcp", async () => {
    if (!mcpRemovePending) return;
    const result = await api("mcp/apply", mcpRemovePending);
    $("mcpRemoveDialog").close();
    toast(result.backup ? "已移除 MCP 服务，备份文件为 " + result.backup : "已移除 MCP 服务。");
    await loadMcp(true);
  });
  $("mcpRemoveDialog").addEventListener("close", () => { mcpRemovePending = null; });

  let envMode = "ps";
  function proxyValid(value) {
    if (!value) return true;
    if (!/^(https?|socks5h?):\/\/(?:[A-Za-z0-9.-]+|\[[a-fA-F0-9:]+\])(?::\d+)?\/?$/i.test(value)) return false;
    try { return new URL(value).port !== "0"; } catch { return false; }
  }
  function effectiveProxyURL() {
    const proxyAddr = state?.addrs?.proxy_addr;
    if (proxyAddr && !proxyAddr.endsWith(":0")) return "http://" + proxyAddr;
    if (state?.upstream_proxy && proxyValid(state.upstream_proxy)) return state.upstream_proxy;
    return "";
  }
  const envButtons = [...document.querySelectorAll("[data-env]")];
  function showEnv(mode) {
    const previous = envButtons.find(b => b.dataset.env === envMode);
    const active = envButtons.find(b => b.dataset.env === mode);
    envMode = mode;
    const vars = {};
    const proxyAddr = state.addrs?.proxy_addr;
    if (proxyAddr && !proxyAddr.endsWith(":0")) {
      vars.HTTP_PROXY = "http://" + proxyAddr;
      vars.HTTPS_PROXY = "http://" + proxyAddr;
    } else if (state.upstream_proxy && proxyValid(state.upstream_proxy)) {
      vars.HTTPS_PROXY = state.upstream_proxy;
    }
    vars.NO_PROXY = "localhost,127.0.0.1,::1";
    if (state.ca_extra) vars.NODE_EXTRA_CA_CERTS = state.ca_extra;
    if (state.ca_bundle) {
      vars.SSL_CERT_FILE = state.ca_bundle;
      vars.REQUESTS_CA_BUNDLE = state.ca_bundle;
      vars.CURL_CA_BUNDLE = state.ca_bundle;
      vars.CODEX_CA_CERTIFICATE = state.ca_bundle;
    }
    const escSingle = v => String(v).replace(/'/g, mode === "ps" ? "''" : "'\"'\"'");
    const snippet = mode === "vscode" ?
      JSON.stringify({["terminal.integrated.env."+({windows:"windows",darwin:"osx",linux:"linux"}[state.os] || "linux")]:vars}, null, 2) :
      Object.entries(vars).map(([name,value]) => mode === "ps" ?
        "$env:"+name+" = '"+escSingle(value)+"'" : "export "+name+"='"+escSingle(value)+"'").join("\n");
    text("envSnippet",snippet);
    $("copyProxyAddr").disabled = !effectiveProxyURL();
    for (const b of envButtons) b.setAttribute("aria-pressed", b === active);
    if (previous !== active) {
      motion.indicate(previous, active);
      motion.enter($("envSnippet"), envButtons.indexOf(active) - envButtons.indexOf(previous));
    }
  }
  bindSwitcher(envButtons, envButtons[0].closest("article"));
  envButtons.forEach(b=>b.addEventListener("click",()=>showEnv(b.dataset.env)));
  bind("copyProxyAddr",()=>{
    const target = effectiveProxyURL();
    if (target) copyText(target, "已复制本地代理地址：" + target, $("copyProxyAddr"));
  });
  bind("copyEnv",()=>copyText($("envSnippet").textContent,"已复制环境变量片段。",$("copyEnv")));

  function renderNetwork() {
    $("proxyURL").value = state.upstream_proxy || "";
    $("proxyURL").removeAttribute("aria-invalid");
    text("networkServer",state.server_url);
    text("proxyState",state.upstream_proxy ? "使用代理" : "直连");
    text("caBundle",state.ca_bundle);
    showEnv(envMode);
    notice("networkMessage","");
    notice("pingResult","");
  }
  function validateProxy() {
    const valid = proxyValid($("proxyURL").value.trim());
    $("proxyURL").setAttribute("aria-invalid",!valid);
    $("saveProxy").disabled = !valid;
    notice("networkMessage",valid ? "" : "地址格式无效。请检查协议、主机名和端口。","problem");
    return valid;
  }
  $("proxyURL").addEventListener("input",validateProxy);
  bind("directMode",() => {
    $("proxyURL").value = "";
    validateProxy();
    $("proxyURL").focus();
  });
  $("networkForm").addEventListener("submit",e => {
    e.preventDefault();
    if ($("saveProxy").disabled || !validateProxy()) return;
    perform($("saveProxy"),async () => {
      $("networkForm").inert = true;
      try {
        await api("network",{upstream_proxy:$("proxyURL").value.trim()});
        state = await api("state");
        renderNetwork();
        notice("networkMessage","已保存，新的连接设置已生效。","success");
      } catch (err) {
        notice("networkMessage",err.message,"problem");
      } finally { $("networkForm").inert = false; }
    });
  });
  bind("testGateway",async () => {
    notice("pingResult","正在测试已保存的设置…");
    try {
      const response = await api("ping",{});
      const ok = response.status >= 200 && response.status < 300;
      lastPingInfo = { status: response.status, latency_ms: response.latency_ms, checked_at: new Date().toISOString() };
      if (state && state.runtime && typeof state.runtime === "object") {
        state.runtime.last_ping_ms = response.latency_ms;
        state.runtime.last_ping_status = response.status;
        renderOverview();
      }
      notice("pingResult",(ok?"连接正常":"网关异常")+" · HTTP "+response.status+" · "+response.latency_ms+" ms",ok?"success":"problem");
    } catch (err) { notice("pingResult",err.message,"problem"); }
  });
  function buildSanitizedDiagnosticReport() {
    const checks = Array.isArray(lastDoctorReport?.checks) ? lastDoctorReport.checks.map(c => ({
      id: c.id || "",
      name: c.name || "",
      status: c.status || "",
      detail: c.detail || "",
      fixed: Boolean(c.fixed),
      fix_action: c.fix_action || "",
      fix_error: c.fix_error || "",
      remediation: c.remediation || ""
    })) : [];
    const rt = state?.runtime && typeof state.runtime === "object" ? {
      uptime_seconds: state.runtime.uptime_seconds ?? 0,
      active_conns: state.runtime.active_conns ?? 0,
      ws_prewarm_standby: state.runtime.ws_prewarm_standby ?? 0,
      goroutines: state.runtime.goroutines ?? 0,
      go_version: state.runtime.go_version || ""
    } : null;
    return {
      schema: "chatgpt-relay-local-diagnostic-v1",
      generated_at: new Date().toISOString(),
      client_version: state?.version || "",
      os: state?.os || "",
      device_id: state?.device_id || "",
      gateway_domain: state?.server_domain || "",
      upstream_proxy: state?.upstream_proxy || "",
      addrs: state?.addrs || {},
      capture_active: state?.capture_active ?? null,
      capture_cleanup_needed: !!state?.capture_cleanup_needed,
      capture_helper_upgrade: !!state?.capture_helper_upgrade,
      capture_tls_listen: state ? captureAddress() : "",
      ca_trusted_user: state?.ca_trusted_user ?? null,
      ca_trusted_machine: state?.ca_trusted_machine ?? null,
      runtime: rt,
      last_ping: lastPingInfo || (state?.runtime?.last_ping_at ? {
        status: state.runtime.last_ping_status ?? 0,
        latency_ms: state.runtime.last_ping_ms ?? 0,
        checked_at: state.runtime.last_ping_at
      } : null),
      doctor: {
        summary: lastDoctorReport?.summary || {},
        checks
      }
    };
  }
  const severity = { ok:["通过","ok"], warn:["注意","warn"], fail:["失败","err"], skip:["跳过",""] };
  async function runDoctor(fix) {
    if ($("doctorChecks").hasAttribute("aria-busy")) return;
    $("doctorChecks").setAttribute("aria-busy","true");
    $("runDoctor").disabled = $("repair").disabled = true;
    setDoctorExportEnabled(false);
    text("doctorSummary","正在检查设备配置…");
    try {
      const report = await api(fix ? "repair" : "doctor",{});
      lastDoctorReport = report;
      const checks = report.checks || [];
      const tags = Object.entries(severity).map(([key,[label,tone]])=>{
        const count = checks.filter(c=>c.status===key).length;
        return '<span class="badge '+tone+'">'+label+" "+count+"</span>";
      });
      $("doctorSummary").innerHTML = tags.join("");
      $("doctorChecks").innerHTML = checks.map(c => {
        const [label,tone] = Object.hasOwn(severity,c.status) ? severity[c.status] : ["未知",""];
        const isIssue = c.status === "warn" || c.status === "fail";
        const fixNote = c.fixed && c.fix_action ? '<p class="fix-ok">' + (c.fix_error || isIssue ? "已执行 " : "已修复 ") + esc(c.fix_action) + '</p>' : "";
        const fixErr = c.fix_error ? '<p class="fix-err">修复异常：' + esc(c.fix_error) + '</p>' : "";
        return '<div class="diagnostic"><div><strong>'+esc(c.name || c.id)+'</strong><p>'+esc(c.detail)+'</p>'+
          fixNote + fixErr +
          (c.remediation ? '<details' + (isIssue ? " open" : "") + '><summary>处理建议</summary><p>'+esc(c.remediation)+'</p></details>' : "")+
          '</div><span class="badge '+tone+'">'+label+'</span></div>';
      }).join("") || '<p class="mcp-row muted">没有可用的自检结果。</p>';
      if (current === "network") motion.enter($("doctorChecks"));
      setDoctorExportEnabled(checks.length > 0);
      if (fix) {
        if (!checks.length) {
          toast("未收到自检结果，请重新检查。","error");
        } else if (checks.some(c => c.fix_error || c.status === "fail")) {
          toast("部分问题未修复，请查看失败项和处理建议。","error");
        } else if (checks.some(c => c.status === "warn")) {
          toast("修复已执行，仍有项目需要检查。","info");
        } else {
          toast("已完成本地修复，请查看最新检查结果。");
        }
      }
    } catch (e) {
      text("doctorSummary","自检未完成，请重试。");
      setDoctorExportEnabled(Boolean(lastDoctorReport?.checks?.length));
      throw e;
    } finally {
      $("doctorChecks").removeAttribute("aria-busy");
      $("runDoctor").disabled = $("repair").disabled = false;
    }
  }
  bind("runDoctor",()=>runDoctor(false));
  bind("copyDoctorReport",()=>{
    if (!lastDoctorReport) return;
    const textOut = JSON.stringify(buildSanitizedDiagnosticReport(), null, 2);
    return copyText(textOut, "已复制脱敏诊断报告。", $("copyDoctorReport"));
  });
  bind("exportDoctorReport",()=>{
    if (!lastDoctorReport) return;
    const textOut = JSON.stringify(buildSanitizedDiagnosticReport(), null, 2);
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    const blob = new Blob([textOut + "\n"], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "chatgpt-relay-diagnostic-" + stamp + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("已导出脱敏诊断报告 JSON。");
  });
  bind("repair",()=>confirm("一键修复本机配置","将重建客户端 CA 证书包、执行受管自检自动修复并重新加载守护进程配置。","开始修复",()=>runDoctor(true)));

  let updateTimer, updateRead = 0, updateBusy = false;
  const releaseLabel = v => "v"+String(v).replace(/^[vV]/,"");
  const updateFresh = () => Date.parse(state.update_info?.expires_at) > Date.now();
  const canUpdate = () => Boolean(state.update_available && state.latest_version && !state.update_error &&
    !state.update_checking && (!state.update_info || updateFresh()));
  function showUpdate(result) {
    state.update_error = result.update_error || "";
    state.update_checking = Boolean(result.update_checking);
    state.latest_version = result.latest_version || "";
    state.update_available = Boolean(result.update_available);
    state.update_info = result.update_info || (result.expires_at ? { expires_at:result.expires_at } : null);
    renderUpdateBanner();
    renderVersion();
    clearTimeout(updateTimer);
    if (state.update_checking || updateFresh()) {
      updateTimer = setTimeout(() => refreshUpdateStatus(true), state.update_checking ? 800 :
        Math.min(600000,Math.max(1000,Date.parse(state.update_info.expires_at)-Date.now())));
    }
  }
  async function refreshUpdateStatus(force = true) {
    clearTimeout(updateTimer);
    if (updateBusy || expired || !state?.registered || !state.host_actions || document.hidden ||
        !["overview","maintenance"].includes(current)) return;
    const ticket=++updateRead, snapshot=state;
    try {
      // Only fetch the version fields. Never replace application drafts or re-scan the host.
      const result=await localCache.get(
        "state:update",
        sig => api("state?view=update", undefined, sig),
        { ttl: 15000, force: force || Boolean(state.update_checking) }
      );
      if (ticket===updateRead && state===snapshot) showUpdate(result);
    } catch (e) {
      if (ticket===updateRead && state===snapshot && !expired && e.name !== "AbortError") showUpdate({update_error:"无法读取查更状态，请重试。"});
    }
  }
  document.addEventListener("visibilitychange",() => refreshUpdateStatus(false));
  function renderUpdateBanner() {
    const box = $("overviewUpdateBanner");
    if (!box) return;
    const avail = canUpdate();
    box.hidden = !avail;
    if (avail) {
      text("overviewUpdateTitle", "发现客户端新版本 " + releaseLabel(state.latest_version));
      text("overviewUpdateText", "当前版本 v" + (state.version || "未知") + "，点击右侧按钮自动下载、校验 SHA-256 并重启更新。");
      $("overviewApplyUpdate").hidden = false;
      $("overviewApplyUpdate").disabled = !state.host_actions;
    }
  }
  function renderVersion() {
    const avail = canUpdate();
    const curVer = state.version ? releaseLabel(state.version) : "未知";
    let detail = "尚未确认最新版本";
    if (state.update_checking) detail = "正在检查更新…";
    else if (state.update_error) detail = "检查更新失败 · "+state.update_error;
    else if (avail) detail = "发现新版本 "+releaseLabel(state.latest_version);
    else if (state.update_info?.updated) detail = "更新已安装，请重启客户端";
    else if (state.latest_version && updateFresh()) {
      detail = releaseLabel(state.latest_version)===curVer ? "已是最新版本" : "网关发布版本 "+releaseLabel(state.latest_version);
    }
    text("updateResult", "当前版本 "+curVer+" · "+detail);
    $("applyUpdate").hidden = !avail;
    $("applyUpdate").disabled = !state.host_actions;
  }
  let toolsTimer,toolsPending=false,toolsSeq=0;
  const toolNames={desktop:"ChatGPT / Codex 桌面端",codex:"Codex CLI","claude-desktop":"Claude 桌面端","claude-cli":"Claude Code CLI",antigravity:"Antigravity 桌面端",agy:"Antigravity CLI"};
  function renderTools(){
    clearTimeout(toolsTimer);
    const d=state?.managed_updates, enabled=!!(state?.registered && state.host_actions && d), busy=!enabled||d.busy||toolsPending;
    $("probeTools").disabled=busy;
    // Keep controls and keyboard focus stable on background version reads.
    const host=$("toolVersions");
    if (!host.childElementCount) host.innerHTML=Object.entries(toolNames).map(([id,name])=>
      `<article><div><strong>${name}</strong><p class="muted" id="version-${id}"></p></div><div class="row">
        <label><input type="checkbox" data-policy="${id}" aria-label="自动更新 ${name}"> 自动更新</label>
        <button class="btn" data-upgrade="${id}" type="button" aria-label="立即更新 ${name}" hidden>立即更新</button></div></article>`
    ).join("");
    for (const id of Object.keys(toolNames)) {
      const row=d?.tools?.find(item=>item.id===id);
      text("version-"+id,row?[row.channel, row.current?"本机 "+row.current:"",row.latest?(id.startsWith("claude-")?"渠道版本 ":"最新 ")+row.latest:"",row.message].filter(Boolean).join(" · "):"尚未检查");
      const button=host.querySelector(`[data-upgrade="${id}"]`);
      button.hidden=!row?.can_update;
      button.disabled=busy;
    }
    for(const input of $("managedUpdates").querySelectorAll("[data-policy]")){
      input.checked=!!d?.policy?.[input.dataset.policy];
      input.disabled=busy||(!["monitor","relay"].includes(input.dataset.policy)&&!d?.policy?.monitor);
    }
    const at=Date.parse(d?.checked);
    text("toolUpdateStatus",enabled?[(at>0?"上次检查 "+new Date(at).toLocaleString():""),d.message].filter(Boolean).join(" · "):"隔离模式或未连接，已关闭主机操作。");
    if(enabled&&current==="maintenance"&&!expired&&!document.hidden)toolsTimer=setTimeout(() => refreshTools(true),d.busy?1400:60000);
  }
  async function fetchTools(endpoint,body,force=true){
    if(expired || !state?.managed_updates || toolsPending || !state.host_actions)return;
    const seq=++toolsSeq, device=state.device_id;
    const read=new AbortController();
    const timeout=setTimeout(()=>read.abort(),10000);
    clearTimeout(toolsTimer);
    toolsPending=body!==undefined;
    if(toolsPending)renderTools();
    let failure="";
    try{
      const data=body===undefined
        ? await localCache.get("state:managed-updates", sig => api(endpoint, undefined, sig), { ttl: 15000, force: force || Boolean(state.managed_updates?.busy), signal: read.signal })
        : (localCache.invalidate("state:managed-updates"), await api(endpoint,body,read.signal));
      if(seq===toolsSeq && device===state?.device_id)state.managed_updates=data;
    }catch(e){failure=e.name==="AbortError"||e instanceof TypeError?"版本状态暂不可用，请稍后重新检查。":e.message}
    finally{
      clearTimeout(timeout);
      if(seq===toolsSeq && !expired && device===state?.device_id){
        toolsPending=false;
        renderTools();
        if(failure)text("toolUpdateStatus",failure);
      }
    }
  }
  function refreshTools(force = true){if(!expired&&!document.hidden&&current==="maintenance")fetchTools("state?view=managed-updates", undefined, force)}
  document.addEventListener("visibilitychange",() => refreshTools(false));
  $("managedUpdates").addEventListener("change",e=>{
    const key=e.target.dataset.policy;
    if(!key||!state?.managed_updates)return;
    const policy={...state.managed_updates.policy,[key]:e.target.checked};
    fetchTools("update-policy",policy);
  });
  $("managedUpdates").addEventListener("click",e=>{
    const b=e.target.closest("button");if(!b)return;
    if(b.id==="probeTools"||b.dataset.upgrade)fetchTools("managed-updates",{target:b.dataset.upgrade||""});
  });
  function renderMaintenance() {
    renderVersion();
    renderTools();
    for (const id of ["toggleProtocol","toggleAutostart","installService"]) {
      $(id).closest("article").hidden = state.os !== "windows";
    }
    text("toggleProtocol",state.uri_installed ? "注销协议" : "注册协议");
    text("protocolStatus",!state.host_actions ? "隔离模式未访问系统注册表" : state.uri_conflict ? "协议由其他安装位置占用" :
      state.os === "windows" ? (state.uri_installed ? "当前用户已注册" : "当前用户未注册") : "此平台暂不支持协议注册");
    $("toggleProtocol").disabled = state.os !== "windows" || !state.host_actions || !!state.uri_conflict;
    text("autostartStatus", !state.host_actions ? "隔离模式未访问系统注册表" :
      state.os === "windows" ? (state.autostart_enabled ? "当前用户已开启（登录 Windows 自动启动托盘）" : "当前用户未开启") :
      "仅 Windows 支持开机自动启动托盘");
    text("toggleAutostart", state.autostart_enabled ? "关闭自启" : "开启自启");
    $("toggleAutostart").disabled = !state.host_actions || state.os !== "windows";
    $("checkUpdate").disabled = !state.host_actions || updateBusy;
    renderCaptureState();
    const instRes = state.install_service_result;
    const instDetails = $("installServiceDetails");
    if (instDetails) {
      const html = renderInstallStepsHTML(instRes);
      instDetails.innerHTML = html;
      instDetails.hidden = !html;
    }
    $("installService").disabled = !state.host_actions || state.os !== "windows";
  }
  bind("toggleAutostart", async () => {
    const nextEnabled = !state.autostart_enabled;
    await api("autostart", { enabled: nextEnabled });
    state = await api("state");
    renderMaintenance();
    toast(nextEnabled ? "已开启开机自动启动托盘。" : "已关闭开机自动启动托盘。");
  });
  bind("checkUpdate",async () => {
    ++updateRead;
    localCache.invalidate("state:update");
    updateBusy=true;
    const snapshot=state;
    showUpdate({update_checking:true});
    try {
      const result=await api("update",{apply:false});
      if(state===snapshot)showUpdate(result);
    } catch(e) {
      if(!expired && state===snapshot)showUpdate({update_error:e instanceof TypeError ? "无法连接本地服务。" : e.message});
    } finally {
      updateBusy=false;
      if(state!==snapshot)refreshUpdateStatus();
    }
  });
  function setRestartProgress(title, detail) {
    text("updateResult", detail);
    const box = $("overviewUpdateBanner");
    if (box) {
      box.hidden = false;
      text("overviewUpdateTitle", title);
      text("overviewUpdateText", detail);
      $("overviewApplyUpdate").hidden = true;
    }
  }
  async function waitForDaemonRestart(result, synced) {
    const targetVer = String(result.latest_version || "").trim();
    const prevPid = Number(result.previous_pid) || 0;
    const token = typeof result.relaunch_token === "string" && /^[0-9a-f]{64}$/i.test(result.relaunch_token) ? result.relaunch_token : "";
    const deadline = Date.now() + 25000;
    let sawDown = false;
    await new Promise(r => setTimeout(r, 550));
    while (Date.now() < deadline && !expired) {
      let timer = 0;
      try {
        const ac = typeof AbortController === "function" ? new AbortController() : null;
        if (ac) timer = setTimeout(() => ac.abort(), 2500);
        const resp = await fetch("/healthz", { cache: "no-store", mode: "same-origin", credentials: "omit", signal: ac?.signal });
        if (resp.ok) {
          const info = await resp.json().catch(() => null);
          const pid = Number(info?.pid) || 0;
          const isOldProcess = prevPid > 0 && pid > 0 && pid === prevPid;
          const ready = info && info.status === "ok" && !isOldProcess && (
            (targetVer && info.version === targetVer) ||
            (prevPid > 0 && pid > 0 && pid !== prevPid) ||
            sawDown
          );
          if (ready) {
            const ver = info.version || targetVer;
            if (token) {
              settingsDirty = false;
              setRestartProgress("客户端已自动重启至 v" + ver, "已重启至 v" + ver + synced + "，正在自动重新载入控制中心…");
              toast("已自动重启至 v" + ver + "，正在刷新页面。", "success");
              location.replace("/ui?token=" + encodeURIComponent(token) + "&tab=" + encodeURIComponent(current));
              return;
            }
            setRestartProgress("客户端已重启至 v" + ver, "已更新至 v" + ver + synced + " 并完成重启，请从托盘重新打开控制中心查看新版本。");
            toast("本地服务已重启至 v" + ver + "。", "success");
            return;
          }
        } else {
          sawDown = true;
        }
      } catch {
        sawDown = true;
      } finally {
        if (timer) clearTimeout(timer);
      }
      await new Promise(r => setTimeout(r, 400));
    }
    if (!expired) {
      setRestartProgress("等待自动重启超时", "等待新版本自动重启超时，请检查客户端目录权限或通过系统托盘手动重启本地服务。");
      toast("自动重启超时，请通过系统托盘手动启动本地服务。", "error");
    }
  }
  function triggerAutoUpdate() {
    confirm("自动更新并重启客户端","将从中央服务器下载发布包并校验 SHA-256，自动替换客户端与托盘组件，随后重启本地服务。","立即更新",async () => {
      ++updateRead;
      clearTimeout(updateTimer);
      const result = await api("update",{apply:true,restart:true});
      if (!result.updated) {
        showUpdate(result);
        return;
      }
      state.update_available = false;
      state.latest_version = result.latest_version || state.latest_version;
      renderUpdateBanner();
      $("applyUpdate").hidden = true;
      const synced = Array.isArray(result.updated_binaries) && result.updated_binaries.length ? "（已更新 " + result.updated_binaries.join("、") + "）" : "";
      if (result.restarting) {
        setRestartProgress("正在自动重启至 v" + result.latest_version, "已安装 v"+result.latest_version+synced+"，本地服务正在自动重启并等待新版本就绪…");
        toast("已自动更新至 v"+result.latest_version+"，正在重启本地服务。","success");
        waitForDaemonRestart(result, synced);
      } else {
        text("updateResult","更新已安装（v"+result.latest_version+"）"+synced+"，请重新启动客户端。");
        toast("更新已安装，请重启客户端生效。","success");
      }
    });
  }
  bind("applyUpdate", triggerAutoUpdate);
  bind("overviewApplyUpdate", triggerAutoUpdate);
  bind("toggleProtocol",()=> {
    const uninstall = state.uri_installed;
    const action = uninstall ? "uninstall" : "install";
    const title = uninstall ? "注销协议" : "注册协议";
    confirm(title, "此操作仅影响当前用户的 chatgpt-relay:// 快捷入口。",title,async () => {
      await api("protocol",{action});
      state = await api("state");
      renderMaintenance();
      toast("协议设置已更新。");
    });
  });
  async function helperAction(endpoint) {
    const btn = $("confirmAction");
    const before = btn.textContent;
    const timer = setTimeout(()=>{btn.textContent="正在恢复服务，请稍候…";},800);
    try { return await api(endpoint,{}); }
    finally { clearTimeout(timer); btn.textContent=before; }
  }
  bind("installService",()=>confirm(
    "安装/修复证书与服务（管理员）",
    "将弹出一次 Windows 管理员（UAC）授权窗口，依次执行：\n1. 安装本机与组织根证书到系统根证书存储（LocalMachine\\Root）；\n2. 为 OpenAI.Codex / ChatGPT Desktop 启用 MSIX CheckNetIsolation 环回豁免；\n3. 安装并启动 relay-net-helper Windows 系统服务，并运行自动修复自检。",
    "发起管理员安装",
    async () => {
      try {
        const result = await helperAction("install-service");
        toast(result.message || "已发起管理员权限安装，请在弹出的授权窗口中确认。","info");
      } catch (e) {
        if (e.code === "uac_cancelled") {
          toast(e.message || "已取消管理员授权。","info");
          return;
        }
        throw e;
      }
    }
  ));
  function requestEnableCapture() {
    const detail = state.os === "windows"
      ? "开启本地网络助手的透明路由规则，以便 Windows 商店版 ChatGPT / Codex (Dot) 自动走中继网关。助手失联时将尝试恢复原服务，组件缺失时会连接已绑定的主服务器校验并补齐。"
      : "开启本地网络助手的透明路由规则，让没有配置代理的桌面应用也能通过 Relay 连接。请先在终端运行 sudo relay-net-helper run。";
    confirm("启用透明捕获",detail,"启用",async () => {
      notice("captureProblem","");
      await helperAction("capture/enable");
      state = await api("state");
      renderOverview();
      renderMaintenance();
      if (!state.capture_active || state.capture_cleanup_needed) {
        return showCaptureProblem("网络助手尚未确认启用，请查看网络自检结果。");
      }
      toast("已启用透明捕获。");
    });
  }
  function requestDisableCapture() {
    const cleanup = state.capture_cleanup_needed;
    confirm(cleanup ? "清理残留规则" : "停用透明捕获","恢复本机网络规则，正在使用这些规则的连接可能中断。",cleanup ? "清理" : "停用",async () => {
      await api("capture/disable",{});
      state = await api("state");
      renderOverview();
      renderMaintenance();
      if (state.capture_active || state.capture_cleanup_needed) {
        return showCaptureProblem("本机网络规则仍未恢复，请检查网络助手。");
      }
      notice("captureProblem","");
      toast(cleanup ? "已清理残留规则。" : "已停用透明捕获。");
    },true);
  }
  bind("enableCapture", requestEnableCapture);
  bind("disableCapture", requestDisableCapture);
  bind("stopService",()=>confirm("安全停止","将停止本地服务、回滚透明捕获规则、关闭由中继启动的桌面端实例并恢复 ~/.codex/auth.json，以便恢复官方账号登录。请先保存正在进行的工作。","停止",async () => {
    const result = await api("shutdown",{});
    stopPanel("已提交停止请求。"+(result.warning || "网络规则与本地凭证已恢复，可直接登录官方账号或稍后通过系统托盘重新启动。"));
  },true));

  document.addEventListener("keydown", e => {
    if (expired || $("dashboard").hidden || e.ctrlKey || e.metaKey || e.altKey) return;
    if (document.querySelector('dialog[open],.rec-panel[aria-modal="true"]')) return;
    const t = e.target;
    if (t && (t.isContentEditable || ["INPUT","TEXTAREA","SELECT"].includes(t.tagName))) return;
    if (e.key === "r" || e.key === "R") {
      e.preventDefault();
      if (!$("resets").hidden) RelayResets.refresh();
      else $("refreshLocal").click();
    }
  });

  loadState(requested === "setup").catch(e=>{
    if (!expired) text("boot",e instanceof TypeError ? "无法连接本地服务，请刷新页面重试。" : e.message);
  });
})();
