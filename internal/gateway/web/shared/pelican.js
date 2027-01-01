// Keep layout, CSS timelines and JS in a desktop-size browsing context.
// Only its outer box scales. Generated markup never enters a console DOM.
const RelayPelican = (() => {
  const pageSize = 16;
  function frame(title, src) {
    return `<iframe width="1200" height="800" inert sandbox="allow-scripts" referrerpolicy="no-referrer" title="${esc(title)}" data-preview="${esc(src)}"></iframe><span class="pelican-wait">正在加载完整文档…</span>`;
  }
  function watch(root, authorize) {
    const visible = new IntersectionObserver(entries => {
      for (const {target,isIntersecting} of entries) {
        if (!root.contains(target) || target.closest("[hidden]")) continue;
        const child = target.querySelector("iframe");
        if (isIntersecting) {
          if (!child.hasAttribute("src") && !child.loadingPreview) load(child);
        } else {
          child.loadingPreview?.abort();
          child.loadingPreview = null;
          child.removeAttribute("src");
          child.classList.remove("pelican-ready");
        }
      }
    }, {rootMargin:"80px"});
    async function load(child) {
      const ctrl = child.loadingPreview = new AbortController();
      try {
        const url = authorize ? await authorize(child, ctrl.signal) : child.dataset.preview;
        if (root.contains(child) && !ctrl.signal.aborted) child.src = url;
      } catch (e) {
        if (!ctrl.signal.aborted) child.nextElementSibling.textContent = "文档加载失败，请刷新重试";
      } finally {
        if (ctrl === child.loadingPreview) child.loadingPreview = null;
      }
    }
    root.addEventListener("load", e => {
      if (e.target.matches?.("iframe[data-preview][src]")) e.target.classList.add("pelican-ready");
    }, true);
    function disconnect() {
      visible.disconnect();
    }
    function observe() {
      disconnect();
      for (const box of root.querySelectorAll(".pelican-viewport")) {
        if (!box.closest("[hidden]")) {
          visible.observe(box);
        }
      }
    }
    return {observe,disconnect};
  }

  // Preserve the live first page separately. Older-page responses must never
  // replace a different subscription, binding or single-account selection.
  function pager(root, get, render) {
    let page = 1, rows, pending, error = "";
    function reset() {
      pending?.abort();
      pending = null;
      page = 1;
      rows = null;
      error = "";
    }
    function controls(count, cls) {
      const pages = Math.max(1, Math.ceil(count / pageSize));
      if (page > pages) reset();
      if (!(pages > 1)) return "";
      const button = (number,label) => `<button type="button" class="${cls}" data-pelican-page="${number}" ${pending||number<1||number>pages?"disabled":""}>${label}</button>`;
      return `<nav class="pelican-pages" aria-label="鹈鹕检测翻页">${button(page-1,"上一页")}<span role="status">${error||(pending?"加载中…":`鹈鹕 ${page} / ${pages} · 共 ${count} 条`)}</span>${button(page+1,"下一页")}</nav>`;
    }
    root.addEventListener("click", async e => {
      const btn = e.target.closest("[data-pelican-page]");
      if (!btn || pending || btn.disabled) return;
      const next = Number(btn.dataset.pelicanPage);
      if (next === 1) {
        reset();
        render();
        return;
      }
      const ctrl = pending = new AbortController();
      error = "";
      render();
      try {
        const doc = await get(next,ctrl.signal);
        if (ctrl.signal.aborted) return;
        if (!doc.results?.length) throw Error();
        page = next;
        rows = doc.results;
      } catch (e) {
        if (!ctrl.signal.aborted) error = "读取失败，请重试";
      } finally {
        if (ctrl === pending) {
          pending = null;
          render();
        }
      }
    });
    return {controls, reset, get rows(){return rows;}};
  }
  return {frame,watch,pager,pageSize};
})();
