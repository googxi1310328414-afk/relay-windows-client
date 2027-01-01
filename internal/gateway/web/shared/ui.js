"use strict";

if (typeof Object.hasOwn !== "function") {
  try {
    Object.defineProperty(Object, "hasOwn", {
      value: (obj, prop) => Object.prototype.hasOwnProperty.call(Object(obj), prop),
      configurable: true,
      writable: true
    });
  } catch { /* Non-configurable Object.hasOwn */ }
}

const $ = id => document.getElementById(id);
function esc(v) {
  return String(v ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}
const numberFormat = new Intl.NumberFormat("zh-CN");
function fmtNumber(n) { return numberFormat.format(Number(n) || 0); }

// A frozen subscription keeps its original expiry. Never count down
// against the browser clock while the administrator reviews the account.
function claudeFrozenTerm(sub) {
  if (sub?.status !== "paused" || !sub.claude_frozen_at) return "";
  const ms = Date.parse(sub.expires_at) - Date.parse(sub.claude_frozen_at);
  if (!Number.isFinite(ms) || ms <= 0) return "时长待核对";
  const minutes = Math.max(1, Math.floor(ms / 60000));
  const parts = [[Math.floor(minutes / 1440), "天"], [Math.floor(minutes / 60) % 24, "小时"], [minutes % 60, "分钟"]];
  return parts.filter(([n]) => n).map(([n, unit]) => n + " " + unit).join(" ");
}

// Scoped in-memory TTL cache with in-flight request deduplication.
// Mirrors the sub-console memo pattern; never persists sensitive payloads to storage.
window.RelayCache = (() => {
  function create({ maxEntries = 48 } = {}) {
    const entries = new Map();

    function dropEntry(key, item) {
      if (item) {
        item.invalidated = true;
        if (item.ctrl) item.ctrl.abort();
      }
      entries.delete(key);
    }

    function trim() {
      while (entries.size > maxEntries) {
        const oldest = entries.keys().next().value;
        dropEntry(oldest, entries.get(oldest));
      }
    }

    function peek(key) {
      const item = entries.get(key);
      if (!item || !item.hasValue) return null;
      const now = Date.now();
      return { value: item.value, fresh: item.until > now, age: Math.max(0, now - item.storedAt) };
    }

    function set(key, value, ttl = 30000) {
      dropEntry(key, entries.get(key));
      const now = Date.now();
      entries.set(key, { hasValue: true, value, storedAt: now, until: now + Math.max(0, ttl), ctrl: null, task: null, invalidated: false });
      trim();
      return value;
    }

    function invalidate(match) {
      if (match === undefined || match === null || match === "") {
        for (const [k, item] of [...entries]) dropEntry(k, item);
        return;
      }
      const pred = typeof match === "function"
        ? match
        : match instanceof RegExp
          ? k => match.test(k)
          : k => k === match || k.startsWith(String(match));
      for (const [k, item] of [...entries]) {
        if (pred(k)) dropEntry(k, item);
      }
    }

    function get(key, fetcher, { ttl = 30000, force = false, signal } = {}) {
      if (signal?.aborted) {
        return Promise.reject(new DOMException("Aborted", "AbortError"));
      }
      const existing = entries.get(key);
      const now = Date.now();
      if (!force && existing) {
        if (existing.hasValue && existing.until > now) {
          return Promise.resolve(existing.value);
        }
        if (existing.task) {
          if (!signal) return existing.task;
          return new Promise((resolve, reject) => {
            const onAbort = () => reject(new DOMException("Aborted", "AbortError"));
            signal.addEventListener("abort", onAbort, { once: true });
            existing.task.then(
              val => { signal.removeEventListener("abort", onAbort); resolve(val); },
              err => { signal.removeEventListener("abort", onAbort); reject(err); }
            );
          });
        }
      }
      if (existing) dropEntry(key, existing);
      const ctrl = new AbortController();
      const entry = {
        hasValue: false,
        value: undefined,
        storedAt: 0,
        until: 0,
        ctrl,
        task: null,
        invalidated: false
      };
      const task = Promise.resolve().then(() => fetcher(ctrl.signal)).then(value => {
        if (ctrl.signal.aborted || entry.invalidated) {
          throw new DOMException("Stale cache read", "AbortError");
        }
        const savedAt = Date.now();
        entry.hasValue = true;
        entry.value = value;
        entry.storedAt = savedAt;
        entry.until = savedAt + Math.max(0, ttl);
        entry.ctrl = null;
        entry.task = null;
        return value;
      }).catch(err => {
        if (entries.get(key) === entry) entries.delete(key);
        throw err;
      });
      entry.task = task;
      entries.set(key, entry);
      trim();
      if (!signal) return task;
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          reject(new DOMException("Aborted", "AbortError"));
        };
        signal.addEventListener("abort", onAbort, { once: true });
        task.then(
          val => { signal.removeEventListener("abort", onAbort); resolve(val); },
          err => { signal.removeEventListener("abort", onAbort); reject(err); }
        );
      });
    }

    return Object.freeze({ get, peek, set, invalidate, clear: () => invalidate(), size: () => entries.size });
  }
  return Object.freeze({ create });
})();

// State, focus and network work never wait on animation completion.
window.RelayMotion = (() => {
  const preference = matchMedia("(prefers-reduced-motion: reduce)");
  const running = new Map();
  const reduced = () => preference.matches || document.hidden;
  const interrupt = () => {
    if (reduced()) {
      for (const animation of running.values()) animation.cancel();
      running.clear();
    }
  };
  preference.addEventListener("change", interrupt);
  document.addEventListener("visibilitychange", interrupt);

  function play(el, frames, options = {}) {
    running.get(el)?.cancel();
    if (reduced() || !el?.isConnected || !el.animate) return null;
    const animation = el.animate(frames, {
      duration:220, easing:"cubic-bezier(.2,.8,.25,1)",
      ...(typeof options === "number" ? {duration:options} : options)
    });
    running.set(el, animation);
    const cleanup = () => {
      if (running.get(el) === animation) running.delete(el);
    };
    animation.finished.then(cleanup, cleanup);
    return animation;
  }

  function enter(el, direction = 0) {
    if (!el || reduced()) return null;
    // Keep an edge-to-edge view inside the viewport while it moves.
    const dx = direction > 0 ? Math.min(14, Math.max(0, innerWidth - el.getBoundingClientRect().right)) :
      direction < 0 ? -14 : 0;
    return play(el, [
      {opacity:.55, translate:dx ? dx+"px 0" : "0 6px"},
      {opacity:1, translate:"0 0"}
    ]);
  }

  // Move only the colour behind the label. A second selection picks up
  // from the mark's current position, without duplicating interactive nodes.
  const marks = new WeakMap();
  function indicate(previous, active) {
    if (!previous || !active || previous === active || reduced()) return;
    const prior = marks.get(previous);
    const from = (prior?.mark || previous).getBoundingClientRect();
    prior?.remove();
    const to = active.getBoundingClientRect();
    if (!from.width || !to.width || !from.height || !to.height) return;
    const style = getComputedStyle(active);
    const color = style.backgroundColor;
    // Keep contrast on solid tabs and leave underline-only controls intact.
    if (style.color === "rgb(255, 255, 255)" || color === "rgba(0, 0, 0, 0)") {
      play(active, [{scale:".96"}, {scale:"1"}], 165);
      return;
    }
    const mark = document.createElement("span");
    mark.className = "relay-selection";
    mark.setAttribute("aria-hidden", "true");
    active.classList.add("relay-mark-host");
    active.append(mark);
    const start = "translate("+(from.x-to.x)+"px,"+(from.y-to.y)+"px) scale("+
      from.width/to.width+"," +from.height/to.height+")";
    const animation = play(mark, [
      {transform:start,backgroundColor:color,opacity:.18},
      {transform:"none",backgroundColor:color,opacity:1}
    ], {duration:260});
    const remove = () => {
      animation?.cancel();
      mark.remove();
      if (marks.get(active)?.mark !== mark) return;
      active.classList.remove("relay-mark-host");
      marks.delete(active);
    };
    marks.set(active, {mark, remove});
    if (animation) animation.finished.then(remove, remove);
    else remove();
  }

  // Listen only on explicitly registered surfaces. Native scrolling, pinch,
  // selection, edge navigation and carousels nested inside them take priority.
  const surfaces = new WeakSet();
  function swipe(el, {next, prev, ignore, track}) {
    let start;
    function cancel() {
      const {drag, pane, offset} = start || {};
      start = null;
      if (!drag || running.get(pane) !== drag) return;
      drag.cancel();
      if (offset) play(pane, [{translate:offset+"px 0"}, {translate:"0 0"}], 175);
    }
    function begin(event) {
      cancel();
      if (event.touches.length !== 1 || event.defaultPrevented || !getSelection()?.isCollapsed) return;
      const {clientX:x, clientY:y, identifier:id} = event.touches[0];
      if (x < 24 || x > innerWidth-24) return;
      const target = event.target;
      if (target.isContentEditable || target.closest("input,textarea,select,video,audio,[role=slider],[draggable=true]") ||
          (ignore && target.closest(ignore))) return;
      for (let node = target; node && node !== el; node = node.parentElement) {
        if (surfaces.has(node) || (node.scrollWidth > node.clientWidth+1 &&
            /^(auto|scroll)$/.test(getComputedStyle(node).overflowX))) return;
      }
      if (el.scrollWidth > el.clientWidth+1 && /^(auto|scroll)$/.test(getComputedStyle(el).overflowX)) return;
      start = {x, y, id, time:event.timeStamp};
    }
    function move(event) {
      if (!start) return;
      const point = event.touches[0];
      if (event.touches.length !== 1 || point.identifier !== start.id || event.defaultPrevented) return cancel();
      const dx = point.clientX-start.x;
      const dy = Math.abs(point.clientY-start.y);
      if (dy > Math.max(10, Math.abs(dx)*.75) || !getSelection()?.isCollapsed) return cancel();
      // Claim only a clear horizontal gesture on a paging surface. Otherwise
      // Chromium can treat it as a fling and consume the next navigation tap.
      if (event.cancelable && Math.abs(dx) > Math.max(8, dy*1.6) && (dx < 0 ? next : prev)) {
        event.preventDefault();
      }
      if (!track || reduced() || (!start.drag && Math.abs(dx) < 10)) return;
      if (!start.drag) {
        start.pane = track === true ? el : track();
        start.drag = play(start.pane, [{translate:"-14px 0"},{translate:"14px 0"}],
          {duration:28,easing:"linear",fill:"both"});
        start.drag?.pause();
      }
      if (!start.drag) return;
      if (running.get(start.pane) !== start.drag) return cancel();
      start.offset = 14*Math.tanh(dx/62);
      start.drag.currentTime = 14+start.offset;
    }
    function end(event) {
      const first = start;
      cancel();
      if (!first || event.touches.length || event.defaultPrevented || !getSelection()?.isCollapsed) return;
      const point = event.changedTouches[0];
      if (!point || first.id !== point.identifier) return;
      const dx = point.clientX-first.x, dy = point.clientY-first.y;
      const elapsed = event.timeStamp-first.time;
      const threshold = Math.min(88, Math.max(48, el.clientWidth*.17));
      if (elapsed > 900 || Math.abs(dx) < Math.abs(dy)*1.6 ||
          Math.abs(dx) < (elapsed < 220 ? 42 : threshold)) return;
      (dx < 0 ? next : prev)?.();
    }
    surfaces.add(el);
    const handlers = {touchstart:begin, touchmove:move, touchend:end, touchcancel:cancel};
    for (const [name, fn] of Object.entries(handlers)) el.addEventListener(name, fn, {passive:name !== "touchmove"});
    return () => {
      cancel();
      surfaces.delete(el);
      for (const [name, fn] of Object.entries(handlers)) el.removeEventListener(name, fn);
    };
  }

  return Object.freeze({get reduced() { return reduced(); }, play, enter, indicate, swipe});
})();

const glyphs = {
  sun: "M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0",
  moon: "M20.8 14.2A9 9 0 0 1 9.8 3.2a9.1 9.1 0 1 0 11 11Z",
  eye: "M2 12q10-15 20 0-10 15-20 0M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  eyeOff: "M3 3l18 18M9 5Q17 4 22 12l-3 4m-3 2Q7 21 2 12l3-4m4 2a3.5 3.5 0 0 0 5 5",
  arrowRight: "M4 12h16m-7-7 7 7-7 7", right:"M9 5l7 7-7 7", left:"M15 5l-7 7 7 7", chevronDown:"M5 9l7 7 7-7",
  paperclip:"M21.4 11.1l-9.2 9.2a6 6 0 0 1-8.5-8.5l9.2-9.2a4 4 0 0 1 5.7 5.7l-9.2 9.2a2 2 0 1 1-2.8-2.8l8.5-8.5",
  file:"M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8Zm0 0v5h5M9 13h6m-6 4h4",
  bolt:"M13 2 4 14h7l-1 8 9-12h-7Z",
  bulb:"M9 18h6m-5 3h4M12 3a6 6 0 0 0-3.8 10.6c.7.6 1.3 1.4 1.5 2.4h4.6c.2-1 .8-1.8 1.5-2.4A6 6 0 0 0 12 3Z",
  gem:"M6 4h12l4 6-10 11L2 10Zm-4 6h20M12 21 8 10l4-6 4 6Z",
  infinity:"M18.18 8c5.1 0 5.1 8 0 8-5.1 0-7.14-8-12.74-8-4.58 0-4.58 8 0 8 5.6 0 7.64-8 12.74-8Z",
  copy: "M9 8h10q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2V10q0-2 1-2M15 5V4q0-1-2-1H5Q3 3 3 5v8q0 2 2 2",
  check: "M4 12l5 5L20 6", close:"M5 5l14 14M19 5 5 19", plus:"M12 4v16M4 12h16", dots:"M5 12h.2M12 12h.2M19 12h.2",
  alert: "M10 4q2-3 4 0l8 14q1 2-2 2H4q-3 0-2-2ZM12 9v4m0 3v.1",
  download:"M3 15v4q0 2 2 2h14q2 0 2-2v-4M12 3v12m-5-5 5 5 5-5",
  desktop:"M4 4h16q1 0 1 1v11H3V5q0-1 1-1ZM12 16v4m-5 0h10",
  windows:"M3 5l18-3v20L3 19ZM3 12h18M11 4v16",
  apple:"M17 2q-4 0-5 4 4 0 5-4ZM12 8C7 5 2 9 4 15s5 8 8 6c3-2 5 4 9-5-4-1-5-6-1-8-3-3-6 0-8 0Z",
  linux:"M8 8c0-7 8-7 8 0 0 4 6 9 3 11-2 3-4 1-7 1s-5 2-7-1c-3-2 3-7 3-11Zm2 2 2 1 2-1m-4-3h.1m3.9 0h.1",
  terminal:"M2 4h20v16H2ZM6 9l3 3-3 3m6 0h5",
  shield:"M12 2 3.5 5v6q0 7 8.5 11 8.5-4 8.5-11V5ZM8.5 12l2.5 2.5 5-5",
  key:"M14 13a6 6 0 1 0-3-3l-9 9v3h4v-3h3v-3h2ZM17 7h.1",
  clock:"M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M12 6v6l4 2",
  users:"M3 20v-1q0-5 6-5t6 5v1M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0m4-3q5 3 0 6m1 4q4 1 4 6",
  user:"M4 21q0-7 8-7t8 7M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
  device:"M19 7V5q0-2-2-2H4Q2 3 2 5v10h9M4 19h7m4-10h7v12h-7Zm3 9h1",
  globe:"M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-8 10 0 20 8-10 0-20",
  refresh:"M21 5v5h-5m5 0a9 9 0 0 0-17-2M3 19v-5h5m-5 0a9 9 0 0 0 17 2",
  logout:"M10 4H4v16h6m-1-8h13m-5-5 5 5-5 5",
  activity:"M2 12h5l3-9 4 18 3-9h5",
  settings:"M3 7h3m5 0h10M3 17h10m5 0h3M6 4h5v6H6ZM13 14h5v6h-5Z",
  chart:"M4 20V4m0 16h17M9 16v-5m5 5V6m5 10V9",
  more:"M5 12h.3M12 12h.3M19 12h.3", search:"M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
  mail:"M2 5h20v14H2Zm0 1 10 7L22 6",
  lock:"M5 10h14v11H5Zm3 0V7a4 4 0 0 1 8 0v3m-4 5v2",
  trash:"M3 6h18M9 6V3h6v3m4 0-1 15H6L5 6m5 5v6m4-6v6",
  edit:"M4 16 17 3l4 4L8 20l-5 1ZM14 6l4 4",
  filter:"M3 4h18l-7 9v7l-4 1v-8Z", swap:"M3 7h17l-4-4M21 17H4l4 4",
  calendar:"M3 5h18v16H3Zm0 5h18M7 3v4m10-4v4",
  grid:"M3 3h7v7H3Zm11 0h7v7h-7ZM3 14h7v7H3Zm11 0h7v7h-7Z",
  audit:"M5 3h14v18H5Zm4 5h6m-6 4h6m-6 4h3",
  stack:"M12 2 2 7l10 5 10-5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  external:"M13 3h8v8m0-8L10 14m0-9H4v15h15v-6",
  chat:"M4 6q0-2 2-2h12q2 0 2 2v9q0 2-2 2H9l-5 4V6Zm4 4h8m-8 3h5",
  menu:"M4 6h16M4 12h16M4 18h16",
  send:"M4 12 20 4l-4 16-4-6-8-2Zm8 2 8-10",
  stop:"M7 7h10v10H7Z",
  image:"M4 5h16q1 0 1 1v12q0 1-1 1H4q-1 0-1-1V6q0-1 1-1Zm3 11 4-4 3 3 2-2 4 3M9 9.5a1 1 0 1 1 0 .1",
  camera:"M4 8h3l2-3h6l2 3h3q1 0 1 1v10q0 1-1 1H4q-1 0-1-1V9q0-1 1-1Zm8 9.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7",
  phone:"M7 3h10q1 0 1 1v16q0 1-1 1H7q-1 0-1-1V4q0-1 1-1Zm4 15h2",
  sparkles:"M12 3l1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6ZM19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8ZM5 15l.8 2.2L8 18l-2.2.8L5 21l-.8-2.2L2 18l2.2-.8Z",
  mic:"M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3ZM6 11a6 6 0 0 0 12 0M12 17v4m-4 0h8",
  micOff:"M3 3l18 18M9 9v3a3 3 0 0 0 5.1 2.1M15 11.3V6a3 3 0 0 0-5.4-1.8M6 11a6 6 0 0 0 9.6 4.8M18 11a6 6 0 0 1-.5 2.4M12 17v4m-4 0h8",
  waveform:"M4 10v4M8 6v12M12 3v18M16 7v10M20 10v4",
  phoneOff:"M3 3l18 18M6.6 6.6A15 15 0 0 1 20.5 11l-2.6 2.6a1.5 1.5 0 0 1-2 .1l-1.9-1.4M3.5 11l2.6 2.6a1.5 1.5 0 0 0 2 .1l1.7-1.2",
  pause:"M7 5h3v14H7ZM14 5h3v14h-3Z",
  volume:"M4 9v6h4l5 4V5L8 9H4Zm12.5-1.5a6 6 0 0 1 0 9m2.5-11.5a9.5 9.5 0 0 1 0 14"
};
function icon(name, size = 18) {
  if (name === "relay") return '<svg aria-hidden="true" width="'+Number(size)+'" height="'+Number(size)+'" viewBox="0 0 28 28"><path fill="#2664ee" d="M3 10 23 2q2-1 2 1v12L5 24q-2 1-2-1Z"/><path fill="#57a1ff" d="m3 3 17 8v11L3 15Z"/><path fill="#1749ce" d="M3 10 10 7l10 4-7 4Z"/></svg>';
  const shape = name === "logo"
    ? '<rect width="24" height="24" rx="7" fill="#4262f0"/><path fill="white" d="M4 15 11 5h9l-3 4h-4L9 15Z"/><path fill="#8df3d6" d="M20 9 13 19H4l3-4h4l4-6Z"/>'
    : '<path fill="none" stroke="currentColor" stroke-width="' + (name === "more" || name === "dots" ? 3.2 : 1.75) + '" stroke-linecap="round" stroke-linejoin="round" d="' + (glyphs[name] || glyphs.activity) + '"/>';
  return '<svg aria-hidden="true" width="'+Number(size)+'" height="'+Number(size)+'" viewBox="0 0 24 24">'+shape+'</svg>';
}
// Both record bounds are inclusive. Preserve sub-millisecond timestamps
// when drilling from a chart point into a single UTC bucket.
function beforeBucket(start) {
  const [seconds,fraction = ""] = start.slice(0,-1).split(".");
  const ns = Number(fraction.padEnd(9,"0"));
  if (ns) return seconds+"."+String(ns-1).padStart(9,"0")+"Z";
  return new Date(Date.parse(start)-1).toISOString().replace(".999Z",".999999999Z");
}

function meter(used, max) {
  const n = Math.max(0,Number(used)||0), total = Math.max(1,Number(max)||1);
  return '<progress aria-label="配额 '+n+' / '+total+'" class="'+(n>total ? "over" : n===total ? "full" : "")+'" value="'+Math.min(n,total)+'" max="'+total+'"></progress>';
}

function normalizePlanSlug(planType) {
  const raw = String(planType ?? "").trim();
  if (!raw) return "";
  const lower = raw.toLowerCase();
  if (/^[a-z0-9_\- /.]+$/.test(lower)) {
    let compact = lower.replace(/[_\- /.]+/g, "");
    if (compact.startsWith("chatgpt") && compact.length > 7) compact = compact.slice(7);
    for (;;) {
      let next = compact;
      for (const suffix of ["monthly", "annual", "yearly", "usd", "plan", "tier", "subscription"]) {
        if (next.length > suffix.length && next.endsWith(suffix)) {
          next = next.slice(0, -suffix.length);
        }
      }
      if (next === compact) break;
      compact = next;
    }
    if (["free", "go", "plus", "pro", "team", "business", "enterprise", "edu"].includes(compact)) return compact;
    if (["pro100", "prolite", "prolite100", "pro5x"].includes(compact)) return "pro100";
    if (["pro200", "pro20x"].includes(compact)) return "pro200";
    if (["pro500", "promax", "promax500", "proultra"].includes(compact)) return "pro500";
    if (compact.startsWith("pro")) {
      let rest = compact.slice(3);
      if (rest.startsWith("plan")) rest = rest.slice(4);
      else if (rest.startsWith("tier")) rest = rest.slice(4);
      if (rest === "lite" || rest === "lite100" || rest === "5x") return "pro100";
      if (rest === "20x") return "pro200";
      if (rest === "max" || rest === "max500" || rest === "ultra") return "pro500";
      if (/^[1-9]\d{1,3}$/.test(rest)) return "pro" + rest;
    }
    let claudeCompact = compact;
    if (claudeCompact.startsWith("defaultclaude")) claudeCompact = claudeCompact.slice(13);
    else if (claudeCompact.startsWith("claude") && claudeCompact.length > 6) claudeCompact = claudeCompact.slice(6);
    if (claudeCompact === "max5x" || claudeCompact === "max5") return "max_5x";
    if (claudeCompact === "max20x" || claudeCompact === "max20") return "max_20x";
    if (claudeCompact === "max") return "max";
    if (compact !== claudeCompact && ["free", "pro", "team", "enterprise"].includes(claudeCompact)) return claudeCompact;
  }
  return lower.replace(/^chatgpt_/, "");
}

function isFineProPlan(planType) {
  return /^pro[1-9]\d{1,3}$/.test(normalizePlanSlug(planType));
}

function preferSpecificPlan(current, observed) {
  const cur = normalizePlanSlug(current);
  const obs = normalizePlanSlug(observed);
  if (!obs) return cur;
  if (!cur) return obs;
  if (obs === "pro" && isFineProPlan(cur)) return cur;
  if (obs === "max" && (cur === "max_5x" || cur === "max_20x")) return cur;
  return obs;
}

function planMeta(planType) {
  const raw = String(planType ?? "").trim();
  const key = normalizePlanSlug(raw);
  if (!key) return { key: "", label: "未标注", cls: "tier-neutral" };
  if (key === "max_5x") return { key, label: "Max 5x", cls: "tier-pro tier-max5x" };
  if (key === "max_20x") return { key, label: "Max 20x", cls: "tier-pro tier-max20x" };
  if (key === "max") return { key, label: "Max", cls: "tier-pro tier-max" };
  if (key === "claude_pro") return { key: "pro", label: "Pro", cls: "tier-pro" };
  if (key === "pro100") return { key, label: "Pro 100", cls: "tier-pro tier-pro100" };
  if (key === "pro200") return { key, label: "Pro 200", cls: "tier-pro tier-pro200" };
  if (key === "pro500") return { key, label: "Pro 500", cls: "tier-pro tier-pro500" };
  if (/^pro([1-9]\d{1,3})$/.test(key)) {
    return { key, label: "Pro " + key.slice(3), cls: "tier-pro tier-pro200" };
  }
  if (key === "pro" || key.startsWith("pro_") || key.startsWith("pro-")) {
    return { key: "pro", label: "Pro", cls: "tier-pro" };
  }
  if (key === "team" || key.startsWith("team_") || key.startsWith("team-")) {
    return { key: "team", label: "Team", cls: "tier-team" };
  }
  if (key === "enterprise" || key.startsWith("enterprise")) {
    return { key: "enterprise", label: "Enterprise", cls: "tier-team" };
  }
  if (key === "business" || key.startsWith("business")) {
    return { key: "business", label: "Business", cls: "tier-team" };
  }
  if (key === "plus" || key.startsWith("plus_") || key.startsWith("plus-")) {
    return { key: "plus", label: "Plus", cls: "tier-plus" };
  }
  if (key === "free" || key === "edu" || key === "go") {
    return { key, label: key.charAt(0).toUpperCase() + key.slice(1), cls: "tier-neutral" };
  }
  return { key, label: raw.charAt(0).toUpperCase() + raw.slice(1), cls: "tier-neutral" };
}

function planLabel(planType) {
  const raw = String(planType ?? "").trim();
  return raw ? planMeta(raw).label : "";
}

function planBadge(planType) {
  const meta = planMeta(planType);
  return '<span class="badge tier-badge ' + meta.cls + '">' + esc(meta.label) + '</span>';
}

function quotaWindowLabel(seconds, fallback, compact) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  if (s === 18000) return compact ? "5h" : "5 小时";
  if (s === 604800) return compact ? "7d" : "7 天";
  if (s >= 86400 && s % 86400 === 0) return (s / 86400) + (compact ? "d" : " 天");
  if (s >= 3600) return Math.round(s / 3600) + (compact ? "h" : " 小时");
  if (s >= 60) return Math.round(s / 60) + (compact ? "m" : " 分钟");
  return fallback || (compact ? "周期" : "窗口");
}

function quotaResetTimestamp(win, quota) {
  const at = Date.parse(win?.reset_at);
  if (at > 0) return at;
  const observed = Date.parse(win?.observed_at) || Date.parse(quota?.fetched_at);
  return observed > 0 && win?.reset_after_seconds > 0 ? observed + win.reset_after_seconds * 1000 : NaN;
}

function quotaWindowExpired(win, quota) {
  const reset = quotaResetTimestamp(win, quota);
  if (Number.isFinite(reset)) return reset <= Date.now();
  // A full period without a fresh sample is stale, not a known reset time.
  const at = Date.parse(win?.observed_at) || Date.parse(quota?.fetched_at);
  return at > 0 && win?.limit_window_seconds > 0 && at + win.limit_window_seconds * 1000 <= Date.now();
}

function quotaResetText(win, quota) {
  if (!win) return "";
  const target = quotaResetTimestamp(win, quota);
  let secs = Math.floor((target - Date.now()) / 1000);
  if (!Number.isFinite(secs) && win.reset_after_seconds !== undefined && win.reset_after_seconds !== null) {
    const raw = Number(win.reset_after_seconds);
    if (Number.isFinite(raw)) secs = Math.floor(raw);
  }
  if (!Number.isFinite(secs)) return "";
  if (secs <= 0) return "即将重置";
  if (secs >= 86400) {
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    return h > 0 ? d + " 天 " + h + " 小时后重置" : d + " 天后重置";
  }
  if (secs >= 3600) {
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return m > 0 ? h + " 小时 " + m + " 分后重置" : h + " 小时后重置";
  }
  return Math.max(1, Math.ceil(secs / 60)) + " 分钟后重置";
}

function hasQuotaWindowValue(win) {
  if (!win) return false;
  return (win.remaining_percent !== undefined && win.remaining_percent !== null && Number.isFinite(Number(win.remaining_percent))) ||
    (win.used_percent !== undefined && win.used_percent !== null && Number.isFinite(Number(win.used_percent)));
}

function alignQuotaWindows(bucket) {
  const a = hasQuotaWindowValue(bucket?.primary_window) ? bucket.primary_window : null;
  const b = hasQuotaWindowValue(bucket?.secondary_window) ? bucket.secondary_window : null;
  if (a && b) {
    const sa = Number(a.limit_window_seconds) || 0;
    const sb = Number(b.limit_window_seconds) || 0;
    if (sa > 0 && sb > 0 && sa > sb) return [b, a];
    if (sa >= 86400 && sb === 0) return [b, a];
    if (sb > 0 && sb < 86400 && sa === 0) return [b, a];
    return [a, b];
  }
  const only = a || b;
  if (!only) return [null, null];
  const sec = Number(only.limit_window_seconds) || 0;
  const resetSec = Number(only.reset_after_seconds) || 0;
  const resetDelta = only.reset_at && Number.isFinite(Date.parse(only.reset_at))
    ? (Date.parse(only.reset_at) - Date.now()) / 1000 : 0;
  const isLong = sec >= 86400 || (sec === 0 && (resetSec > 86400 || resetDelta > 86400));
  return isLong ? [null, only] : [only, null];
}

function orderedQuotaWindows(bucket, primaryFallback = ["5h", "5 小时"], secondaryFallback = ["7d", "7 天"]) {
  const [shortWin, longWin] = alignQuotaWindows(bucket);
  const list = [];
  if (shortWin) list.push({ win: shortWin, slot: 0, fallbackCompact: primaryFallback[0], fallbackFull: primaryFallback[1] });
  if (longWin) list.push({ win: longWin, slot: 1, fallbackCompact: secondaryFallback[0], fallbackFull: secondaryFallback[1] });
  return list;
}

function quotaRemainingPct(win) {
  let pct = NaN;
  if (win && win.remaining_percent !== undefined && win.remaining_percent !== null) {
    pct = Number(win.remaining_percent);
  } else if (win && win.used_percent !== undefined && win.used_percent !== null) {
    pct = 100 - Number(win.used_percent);
  }
  if (!Number.isFinite(pct)) return 0;
  return Math.max(0, Math.min(100, pct));
}

function resetCreditExpiryList(rc) {
  if (!rc || typeof rc !== "object") return [];
  const raw = Array.isArray(rc.expires_at) ? rc.expires_at : [];
  const list = raw
    .map(v => Date.parse(v))
    .filter(Number.isFinite)
    .sort((a, b) => a - b);
  if (!list.length && rc.next_expires_at) {
    const t = Date.parse(rc.next_expires_at);
    if (Number.isFinite(t)) list.push(t);
  }
  return list;
}

function formatResetCreditExpiry(ts, compact = false) {
  const d = new Date(ts);
  if (!Number.isFinite(d.getTime())) return "";
  const pad = n => String(n).padStart(2, "0");
  const mmdd = pad(d.getMonth() + 1) + "/" + pad(d.getDate());
  const hhmm = pad(d.getHours()) + ":" + pad(d.getMinutes());
  if (compact) return mmdd + " " + hhmm;
  const nowYear = new Date().getFullYear();
  const prefix = d.getFullYear() !== nowYear ? d.getFullYear() + "/" : "";
  return prefix + mmdd + " " + hhmm;
}

function resetCreditInfo(quota) {
  const rc = quota?.reset_credits;
  if (!rc || typeof rc !== "object") return null;
  const count = Math.max(0, Math.floor(Number(rc.available_count) || 0));
  const list = resetCreditExpiryList(rc);
  const now = Date.now();
  const upcoming = list.filter(t => t > now);
  const nextTs = upcoming.length ? upcoming[0] : (list.length ? list[0] : NaN);
  const detailsFetched = !!rc.details_fetched;
  const expiringSoon = count > 0 && Number.isFinite(nextTs) && nextTs > now && (nextTs - now) <= 3 * 86400000;
  const expired = count > 0 && Number.isFinite(nextTs) && nextTs <= now && !upcoming.length;
  return { count, list, upcoming, nextTs, detailsFetched, expiringSoon, expired };
}

function formatResetCreditDates(info, compact = false) {
  if (!info || info.count <= 0) return { text: "无", title: "当前无可重置次数" };
  if (!info.list.length) {
    if (info.detailsFetched) return { text: "无过期时间", title: "无固定过期时间" };
    return { text: "待刷新获取", title: "暂未获取到过期时间，可点击刷新重试" };
  }
  const activeList = info.upcoming.length ? info.upcoming : info.list;
  const counts = new Map();
  const order = [];
  for (const ts of activeList) {
    const label = formatResetCreditExpiry(ts, compact);
    if (!counts.has(label)) {
      counts.set(label, 0);
      order.push(label);
    }
    counts.set(label, counts.get(label) + 1);
  }
  const grouped = order.map(label => {
    const n = counts.get(label);
    return n > 1 ? label + " ×" + n : label;
  });
  const fullParts = [...grouped];
  const noExpiryCount = info.detailsFetched ? Math.max(0, info.count - activeList.length) : 0;
  if (noExpiryCount > 0) fullParts.push("另 " + noExpiryCount + " 次无过期时间");
  const fullText = fullParts.join(" · ") + (info.expired ? "（已过期）" : "");
  if (compact) {
    const nextText = formatResetCreditExpiry(info.nextTs, true);
    const shortText = info.expired ? nextText + " 已过期" : nextText + " 过期";
    return { text: shortText, title: "过期时间：" + fullText };
  }
  const shown = grouped.slice(0, 3);
  let text = shown.join(" · ");
  if (grouped.length > 3) text += " 等 " + activeList.length + " 项";
  if (noExpiryCount > 0) text += " · 另 " + noExpiryCount + " 次无过期时间";
  if (info.expired) text += "（已过期）";
  return { text, title: "过期时间：" + fullText };
}

function renderResetCreditsHTML(quota, compact = false) {
  const info = resetCreditInfo(quota);
  if (!info) return "";
  const dates = formatResetCreditDates(info, compact);
  if (compact) {
    if (info.count <= 0) {
      return '<div class="quota-reset-compact is-empty" title="可重置次数：0 次"><small>可重置 0 次</small></div>';
    }
    const tone = info.expired ? "err" : info.expiringSoon ? "warn" : "accent";
    const tip = "可重置 " + info.count + " 次 · " + dates.title;
    return '<div class="quota-reset-compact is-available" title="' + esc(tip) + '">' +
      '<span class="badge ' + tone + ' quota-flag">可重置 ' + esc(info.count) + ' 次</span>' +
      '<small>' + esc(dates.text) + '</small></div>';
  }
  const stateCls = info.count <= 0 ? "is-empty" : info.expired ? "is-expired" : info.expiringSoon ? "is-soon" : "is-available";
  return '<div class="quota-reset-credits ' + stateCls + '">' +
    '<div class="quota-reset-row"><span class="quota-reset-label">可重置次数</span><strong>' + esc(info.count) + ' 次</strong></div>' +
    '<div class="quota-reset-row"><span class="quota-reset-label">过期时间</span><span class="quota-reset-dates" title="' + esc(dates.title) + '">' + esc(dates.text) + '</span></div>' +
    '</div>';
}

// Keep the projection separate from the provider's credit balance.
const quotaDollars = new Intl.NumberFormat("en-US", { style:"currency", currency:"USD" });
function renderQuotaEstimate(win, compact = false, renderDetail) {
  if (!win || ![18000,604800].includes(win.limit_window_seconds)) return "";
  const a = win.estimate;
  const expired = Date.parse(win.reset_at) <= Date.now();
  const cls = "quota-estimate" + (compact ? " is-short" : "");
  const money = n => n > 0 && n < 0.01 ? "<$0.01" : quotaDollars.format(n);
  // Older snapshots can still contain weekly projections at zero remaining.
  if (expired) return `<span class="${cls} is-pending">周期已结束 · 待刷新</span>`;
  if (win.estimate_status === "exhausted" || (hasQuotaWindowValue(win) && quotaRemainingPct(win) === 0)) {
    const priced = a?.remaining_usd === 0 && Number.isFinite(a.used_usd) && a.used_usd > 0;
    if (priced && renderDetail) return renderDetail(win, {money, exhausted:true});
    const partial = priced && a.unpriced_tokens > 0;
    const used = priced ? money(a.used_usd) : "";
    const label = partial ? "已计价" : "已用";
    const info = priced ? `本期${label} API 等值 ${used}。` : "暂无完整的本期计价记录。";
    const note = partial ? `${Number(a.unpriced_tokens).toLocaleString("zh-CN")} Token 缺少参考价，未计入。` : "";
    const plan = priced && Number.isFinite(a.plan_used_usd) && a.plan_used_usd > 0 ? `按套餐倍率折算已用 ${money(a.plan_used_usd)}。` : "";
    const image = priced && a.image_unsplit_tokens > 0 ? "图片输入未拆分，按文本输入计价。" : "";
    const tip = `本周期额度已耗尽，剩余 0%。${info}${note}${plan}${image}`;
    const amount = priced ? `${compact ? label : "本期" + label + " API 等值"} <b>${esc(used)}</b>` : "";
    const details = compact ? "" : [priced ? "剩余 $0.00" : info, note, plan, image].filter(Boolean).map(s=>`<span>${esc(s)}</span>`).join("");
    return `<span class="${cls} is-exhausted" title="${esc(tip)}"><span>已耗尽${amount ? " · " + amount : ""}</span>${details}</span>`;
  }
  const valid = a && Number.isFinite(a.total_usd) && a.total_usd > 0 &&
    Number.isFinite(a.remaining_usd) && a.remaining_usd >= 0 && Number.isFinite(a.used_usd) && a.used_usd > 0;
  if (!valid) {
    const reason = ({
      no_consumption:"上游已用 0%", no_usage:"暂无本期用量", unpriced:"缺少参考价",
      invalid_window:"周期数据不足", ledger_unavailable:"用量暂不可用", invalid_amount:"计价数据不足"
    })[win.estimate_status] || (win.used_percent === 0 ? "上游已用 0%" : "样本不足");
    return `<span class="${cls} is-pending" title="${esc(reason)}">总额待估 · ${esc(reason)}</span>`;
  }
  const checkpoints=(a.checkpoints||[]).filter(p=>Number.isFinite(p.used_percent)&&p.used_percent>=5&&p.used_percent<win.used_percent&&Number.isFinite(p.total_usd)&&p.total_usd>0);
  if (renderDetail) return renderDetail(win, {money, checkpoints});
  const total = money(a.total_usd), left = money(a.remaining_usd), used = money(a.used_usd);
  const planNote=Number.isFinite(a.plan_total_usd)&&a.plan_total_usd>0?`按套餐倍率折算，已用 ${money(a.plan_used_usd)}，预计总额 ${money(a.plan_total_usd)}。`:"";
  const imageNote=a.image_unsplit_tokens>0?`图片输入未拆分 ${Number(a.image_unsplit_tokens).toLocaleString("zh-CN")} Token，按文本输入估算。`:"";
  const extra=compact?"":[planNote,imageNote].filter(Boolean).map(text=>`<span>${esc(text)}</span>`).join("");
  if(checkpoints.length){
    const series=[...checkpoints,{used_percent:win.used_percent,total_usd:a.total_usd}];
    const values=series.map(p=>p.total_usd);
    const range=money(Math.min(...values))+" – "+money(Math.max(...values));
    const history=series.map(p=>`已用 ${Number(p.used_percent.toFixed(2))}% 时约 ${money(p.total_usd)}`).join("，");
    const note=a.unpriced_tokens>0?`本期 ${Number(a.unpriced_tokens).toLocaleString("zh-CN")} Token 缺少参考价，未计价。`:"";
    const tip=`本周按已计价 API 等值除以当时的上游消耗比例，每 5 个百分点保留首次观测并加入当前值。${history}。${note}实际共享额度还受模型、档位与其他用量影响，区间不是固定余额。`;
    const info=compact?"":`<span>当前已计价 ${esc(used)} · 对应剩余约 ${esc(left)}</span><span>${esc(history)}</span>`;
    return `<span class="${cls} is-variable" title="${esc(tip+planNote+imageNote)}"><span>本期折算 <b>${esc(range)}</b></span><span>当前约 ${esc(total)}${note?" · 部分计价":""}</span>${info}${extra}</span>`;
  }
  if (a.unpriced_tokens > 0) {
    const excluded = Number(a.unpriced_tokens).toLocaleString("zh-CN");
    const note = `本期 ${excluded} Token 缺少参考价，未计入估算`;
    const tip = `仅按本期已计价用量 ${used} 除以已用比例估算。${note}。两个周期独立计算，不能相加。`;
    const details = compact ? "" : `<span>已计价 ${esc(used)}</span><span>对应剩余约 ${esc(left)}</span><span>${esc(note)}</span>`;
    return `<span class="${cls} is-partial" title="${esc(tip+planNote+imageNote)}"><span>总额约 <b>${esc(total)}</b></span><span>部分计价</span>${details}${extra}</span>`;
  }
  const tip = `按本周期内已记录的 API 等值用量除以已用比例估算。已用 ${used}，预计剩余 ${left}，预计总额 ${total}。两个周期独立计算，不能相加。`;
  const details = compact ? "" : `<span>已用 ${esc(used)}</span><span>预计剩余 ${esc(left)}</span>`;
  return `<span class="${cls}" title="${esc(tip+planNote+imageNote)}"><span>${compact ? "总额约" : "API 等值总额约"} <b>${esc(total)}</b></span>${details}${extra}</span>`;
}

function renderQuotaSummary(quota, opts = {}) {
  const compact = !!opts.compact;
  if (!quota) return '<span class="quota-empty muted">暂未拉取</span>';
  if (quota.error) {
    const msg = String(quota.error).trim().slice(0, 80);
    return '<span class="quota-error"><span class="badge err" title="' + esc(msg) + '">获取失败</span>' +
      (compact ? "" : '<small>' + esc(msg) + '</small>') + '</span>';
  }
  const fmtPct = pct => {
    if (pct > 0 && pct < 0.1) return "<0.1%";
    const rounded = Math.round(pct * 10) / 10;
    return (Math.abs(rounded - Math.round(rounded)) < 0.05 ? Math.round(rounded) : rounded) + "%";
  };
  const resetPassed = win => opts.checkReset && quotaWindowExpired(win, quota);
  const renderWin = (win, fallbackLabel, hitLimit, estimate = "") => {
    const pct = quotaRemainingPct(win);
    const pctText = fmtPct(pct);
    const tone = (hitLimit || pct < 20) ? "low" : pct < 50 ? "mid" : "high";
    const label = quotaWindowLabel(win.limit_window_seconds, fallbackLabel, compact);
    if (resetPassed(win)) {
      return `<div class="quota-bar is-past muted" title="上个周期已结束，请刷新额度">${esc(label)} 待刷新</div>`;
    }
    const reset = quotaResetText(win, quota);
    if (compact) {
      const tip = label + " 剩余 " + pctText + (reset ? " · " + reset : "");
      return '<div class="quota-bar is-' + tone + '" title="' + esc(tip) + '">' +
        '<div class="quota-bar-head"><span>' + esc(label) + '</span> <strong>' + esc(pctText) + '</strong></div>' +
        '<progress class="quota-meter is-' + tone + '" value="' + pct + '" max="100" aria-label="' + esc(label) + ' 剩余 ' + esc(pctText) + '"></progress>' + estimate + '</div>';
    }
    return '<div class="quota-bar is-' + tone + '">' +
      '<div class="quota-bar-head"><span>' + esc(label) + ' 剩余</span>' +
      '<span class="quota-win-meta"><strong>' + esc(pctText) + '</strong>' + (reset ? '<small>' + esc(reset) + '</small>' : '') + '</span></div>' +
      '<progress class="quota-meter is-' + tone + '" value="' + pct + '" max="100" aria-label="' + esc(label) + ' 剩余 ' + esc(pctText) + '"></progress>' + estimate + '</div>';
  };

  const parts = [];
  const rl = quota.rate_limit;
  const rateWins = orderedQuotaWindows(rl);
  const hasReset = rateWins.some(({win}) => resetPassed(win));
  const limited = !!(rl && (rl.limit_reached || rl.allowed === false)) &&
    (!hasReset || rateWins.some(({win}) => !resetPassed(win) && quotaRemainingPct(win) === 0));
  rateWins.forEach((entry, i) => {
    const fallback = compact ? entry.fallbackCompact : entry.fallbackFull;
    const hitLimit = limited && (quotaRemainingPct(entry.win) <= 0 || (!opts.checkReset && (rateWins.length === 1 || i === 0)));
    parts.push(renderWin(entry.win, fallback, hitLimit, renderQuotaEstimate(entry.win, compact, opts.renderEstimateDetail)));
  });

  const flags = [];
  if (limited) flags.push('<span class="badge err quota-flag">已触达限额</span>');
  const credits = quota.credits;
  if (credits?.unlimited) {
    flags.push('<span class="badge ok quota-flag">无限额度</span>');
  } else if (credits?.has_credits && credits?.balance) {
    flags.push('<span class="badge accent quota-flag">余额 ' + esc(credits.balance) + '</span>');
  }
  if (flags.length) parts.push('<div class="quota-flags">' + flags.join("") + '</div>');

  const resetCreditsHTML = renderResetCreditsHTML(quota, compact);
  if (resetCreditsHTML) parts.push(resetCreditsHTML);

  if (!compact) {
    const cr = quota.code_review;
    const crWins = orderedQuotaWindows(cr, ["主窗口", "主窗口"], ["副窗口", "副窗口"]);
    if (crWins.length) {
      const crLimited = !!(cr.limit_reached || cr.allowed === false);
      const crBars = crWins.map((entry, i) =>
        renderWin(entry.win, entry.fallbackFull, crLimited && (quotaRemainingPct(entry.win) <= 0 || i === 0))
      ).join("");
      parts.push('<div class="quota-sub"><span class="quota-sub-title">Code Review</span>' + crBars + '</div>');
    }
    if (Array.isArray(quota.additional)) {
      for (const bucket of quota.additional) {
        const bWins = orderedQuotaWindows(bucket, ["主窗口", "主窗口"], ["副窗口", "副窗口"]);
        if (!bWins.length) continue;
        const bLimited = !!(bucket.limit_reached || bucket.allowed === false);
        const bBars = bWins.map((entry, i) =>
          renderWin(entry.win, entry.fallbackFull, bLimited && (quotaRemainingPct(entry.win) <= 0 || i === 0))
        ).join("");
        parts.push('<div class="quota-sub"><span class="quota-sub-title">' + esc(bucket.name || "附加额度") + '</span>' + bBars + '</div>');
      }
    }
    if (opts.showMeta !== false && quota.fetched_at) {
      const d = new Date(quota.fetched_at);
      if (Number.isFinite(d.getTime()) && d.getFullYear() >= 1970) {
        const sourceText = { live: "实时拉取", passive: "流量同步", cache: "缓存" }[quota.source] || "";
        parts.push('<div class="quota-meta-line"><span>更新于 ' + esc(d.toLocaleTimeString("zh-CN", {hour12:false})) + '</span>' +
          (sourceText ? '<span>' + esc(sourceText) + '</span>' : '') + '</div>');
      }
    }
  }
  if (!parts.length) return '<span class="quota-empty muted">暂无额度窗口</span>';
  return '<div class="quota-summary' + (compact ? ' is-compact' : '') + '">' + parts.join("") + '</div>';
}

function removeToast(node) {
  const host = node.parentElement;
  if (!host) return;
  const following = [];
  if (!RelayMotion.reduced) {
    for (let item = node.nextElementSibling; item; item = item.nextElementSibling) {
      following.push([item, item.getBoundingClientRect().top]);
    }
  }
  node.remove();
  for (const [item, top] of following) {
    const dy = top - item.getBoundingClientRect().top;
    RelayMotion.play(item, [{translate:"0 "+dy+"px"}, {translate:"0 0"}], 190);
  }
}

function toast(message, kind = "success") {
  const next = document.createElement("div");
  next.className = "toast " + kind;
  next.innerHTML = icon(kind === "error" ? "alert" : kind === "info" ? "activity" : "check") +
    "<span>"+esc(message)+'</span><button aria-label="关闭通知" type="button">'+icon("close",16)+'</button>';
  next.querySelector("button").addEventListener("click", () => removeToast(next));
  const host = $("toasts");
  const parent = document.querySelector("dialog[open]:modal") || document.body;
  if (host.parentElement !== parent) {
    parent.append(host);
    if (parent !== document.body) parent.addEventListener("close", () => {
      if (host.parentElement === parent) document.body.append(host);
    }, {once: true});
  }
  if (host.childElementCount >= 3) removeToast(host.firstElementChild);
  host.append(next);
  RelayMotion.play(next, [{opacity:0,translate:"0 -8px"}, {opacity:1,translate:"0 0"}]);
  setTimeout(() => removeToast(next), kind === "error" ? 5200 : 2800);
}

// Compare SemVer precedence. A missing or malformed version is not evidence
// that an upgrade is needed. Compare decimal strings to avoid JS rounding.
function compareClientVersions(left, right) {
  const pattern = /^[vV]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
  const a = typeof left === "string" && pattern.exec(left.trim());
  const b = typeof right === "string" && pattern.exec(right.trim());
  if (!a || !b) return null;
  const preA = a[4]?.split(".") || [], preB = b[4]?.split(".") || [];
  if ([...preA, ...preB].some(part => /^0\d+$/.test(part))) return null;
  function compareID(x, y) {
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx !== ny) return nx ? -1 : 1;
    if (nx && x.length !== y.length) return x.length < y.length ? -1 : 1;
    return x < y ? -1 : x > y ? 1 : 0;
  }
  for (let i = 1; i <= 3; i++) {
    if (a[i] !== b[i]) return compareID(a[i], b[i]);
  }
  if (!preA.length) return preB.length ? 1 : 0;
  if (!preB.length) return -1;
  for (let i = 0; i < Math.min(preA.length, preB.length); i++) {
    if (preA[i] !== preB[i]) return compareID(preA[i], preB[i]);
  }
  return Math.sign(preA.length - preB.length);
}

function debounce(fn, delay = 100) {
  let timer;
  const wrapped = (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => { timer = 0; fn(...args); }, delay);
  };
  wrapped.cancel = () => { clearTimeout(timer); timer = 0; };
  wrapped.flush = (...args) => { clearTimeout(timer); timer = 0; fn(...args); };
  return wrapped;
}

const copyFeedbackTimers = new WeakMap();
function flashCopied(trigger) {
  if (!(trigger instanceof HTMLElement)) return;
  clearTimeout(copyFeedbackTimers.get(trigger));
  trigger.dataset.copied = "1";
  copyFeedbackTimers.set(trigger, setTimeout(() => {
    delete trigger.dataset.copied;
    copyFeedbackTimers.delete(trigger);
  }, 1600));
}

async function copyText(value, successMsg = "已复制", trigger = null, isCurrent = () => true) {
  const text = String(value ?? "");
  if (!text || !isCurrent()) return false;
  let copied = false;
  try {
    await navigator.clipboard.writeText(text);
    copied = true;
  } catch {
    // A permission prompt can outlive the dialog or the signed-in user.
    if (!isCurrent()) return false;
    const field = document.createElement("textarea");
    field.className = "copy-buffer";
    field.value = text;
    const focused = document.activeElement;
    (document.querySelector("dialog[open]:modal") || document.body).append(field);
    try {
      field.select();
      copied = document.execCommand("copy");
    } catch { copied = false; }
    field.remove();
    focused?.focus({preventScroll:true});
  }
  if (!isCurrent()) return false;
  if (copied) flashCopied(trigger);
  toast(copied ? successMsg : "无法访问剪贴板，请手动复制。", copied ? "success" : "error");
  return copied;
}

let themeTimer;
function applyTheme(mode) {
  const dark = mode === "dark";
  const root = document.documentElement;
  const changing = root.dataset.theme && root.dataset.theme !== mode && !RelayMotion.reduced;
  if (changing) {
    root.classList.add("theme-changing");
    clearTimeout(themeTimer);
    themeTimer = setTimeout(() => root.classList.remove("theme-changing"), 240);
  }
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  const themeBar = document.querySelector('meta[name="theme-color"]');
  if (themeBar) themeBar.content = getComputedStyle(document.documentElement).getPropertyValue("--panel").trim();
  for (const button of document.querySelectorAll("[data-theme-toggle]")) {
    button.innerHTML = icon(dark ? "sun" : "moon");
    if (changing && button.getClientRects().length) RelayMotion.play(button.firstElementChild, [
      {rotate:dark ? "-60deg" : "60deg", scale:.6}, {rotate:"0deg", scale:1}
    ], 280);
    button.title = dark ? "切换到浅色主题" : "切换到深色主题";
    button.setAttribute("aria-label",button.title);
  }
}
let initialTheme;
try { initialTheme = localStorage.getItem("relay.theme"); } catch { /* Storage is optional. */ }
const memberTheme=!!document.getElementById("portalNav");
if(memberTheme){
  try{
    const choice=localStorage.getItem("relay.subscription.theme");
    initialTheme=choice==="system"?null:["dark","light"].includes(choice)?choice:initialTheme||"dark";
  }catch{initialTheme="dark"}
}
const systemScheme = window.matchMedia("(prefers-color-scheme: dark)");
function syncTheme() {
  applyTheme(initialTheme || (systemScheme.matches ? "dark" : "light"));
}
window.addEventListener("relay:theme",event=>{
  initialTheme = ["dark","light"].includes(event.detail) ? event.detail : null;
  syncTheme();
});
systemScheme.addEventListener("change", syncTheme);
window.addEventListener("storage", event => {
  if (event.key !== "relay.theme" && !(memberTheme && event.key === "relay.subscription.theme")) return;
  initialTheme = ["dark","light"].includes(event.newValue) ? event.newValue : null;
  syncTheme();
});
syncTheme();
document.querySelectorAll("[data-theme-toggle]").forEach(button => button.addEventListener("click", () => {
  const target = document.documentElement.dataset.theme !== "dark";
  // Switching back to the OS colour scheme releases the manual override.
  initialTheme = target === systemScheme.matches ? null : target ? "dark" : "light";
  syncTheme();
  try {
    if(memberTheme || document.getElementById("adminApp")) localStorage.setItem("relay.subscription.theme", initialTheme||"system");
    if (initialTheme) localStorage.setItem("relay.theme",initialTheme);
    else localStorage.removeItem("relay.theme");
  } catch { /* Session-only theme. */ }
}));
document.querySelectorAll("[data-icon]").forEach(el => { el.innerHTML = icon(el.dataset.icon); });

// Notify the user cleanly on browser connectivity transitions.
let wasOffline = false;
window.addEventListener("offline", () => {
  wasOffline = true;
  document.documentElement.dataset.network = "offline";
  toast("网络连接已断开，待恢复后可刷新同步。", "error");
});
window.addEventListener("online", () => {
  delete document.documentElement.dataset.network;
  if (wasOffline) {
    wasOffline = false;
    toast("网络已恢复连接。", "success");
  }
});

// Two bands of paths converge behind the entrance to each workspace.
document.querySelector(".login-page:not(#loginSection)")?.insertAdjacentHTML("afterbegin",
  '<svg class="login-art" aria-hidden="true" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice">' +
  '<defs><pattern id="grid" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="currentColor" opacity=".14"/></pattern></defs>' +
  '<rect width="1440" height="900" fill="url(#grid)"/>' +
  Array.from({length: 17}, (_, i) =>
    '<path d="M-80 '+(205+i*11)+' C270 '+(180+i*18)+' 325 '+(755-i*7)+' 720 452 S1190 '+(95+i*15)+' 1530 '+(500+i*10)+'" fill="none" stroke="currentColor" stroke-width="1.25" opacity=".16"/>' +
    '<path d="M-80 '+(730-i*8)+' C280 '+(460+i*10)+' 480 '+(300-i*6)+' 720 452 S1190 '+(900-i*18)+' 1530 '+(648-i*11)+'" fill="none" stroke="var(--success)" stroke-width="1.1" opacity=".14"/>'
  ).join("") +
  '<g class="login-light" fill="none" stroke-width="2.5" stroke-linecap="round">' +
  '<path pathLength="100" stroke="currentColor" d="M-80 249 C270 252 325 727 720 452 S1190 155 1530 540"/>' +
  '<path pathLength="100" stroke="var(--success)" d="M-80 634 C280 580 480 372 720 452 S1190 684 1530 516"/></g></svg>');
