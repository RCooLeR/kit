/* First-party consent runtime. The host supplies a same-origin config endpoint. */
(() => {
  "use strict";
  const script = document.currentScript;
  if (!script || window.top !== window.self || location.search || location.hash) return;
  const documentURL = location.origin + location.pathname;
  let invalidated = false, monitoring = true;
  const eligible = () => !invalidated && location.origin + location.pathname === documentURL && !location.search && !location.hash;
  const source = script.dataset.measurementConfig;
  if (!source) return;
  let endpoint;
  try {
    endpoint = new URL(source, location.origin);
    if (endpoint.origin !== location.origin || endpoint.username || endpoint.password || endpoint.hash) return;
  } catch (_) { return; }

  let key, config, current, started = false, starting = false, choice, queue;
  const allowedID = /^G-[A-Z0-9]{1,32}$/;
  async function readConfig() {
    if (!eligible()) return null;
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 4000);
    try {
      const response = await fetch(endpoint.href, {credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal});
      if (!response.ok || response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json" || !response.body) return null;
      const reader = response.body.getReader(), parts = [];
      let length = 0;
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        length += chunk.value.length;
        if (length > 16384) { await reader.cancel(); return null; }
        parts.push(chunk.value);
      }
      if (!eligible()) return null;
      const bytes = new Uint8Array(length);
      let offset = 0;
      for (const part of parts) { bytes.set(part, offset); offset += part.length; }
      return JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(bytes));
    } catch (_) { return null; }
    finally { clearTimeout(timer); }
  }
  const deny = () => {
    if (queue) queue("consent", "update", {analytics_storage: "denied", ad_storage: "denied",
      ad_user_data: "denied", ad_personalization: "denied"});
  };
  function read() {
    try {
      const value = JSON.parse(localStorage.getItem(key) || "null");
      if (!value || value.policy !== config.policy || value.id !== config.id || value.epoch !== config.epoch || typeof value.allow !== "boolean") return null;
      return value.allow;
    } catch (_) { return null; }
  }
  function save(allow) {
    try {
      localStorage.setItem(key, JSON.stringify({policy: config.policy, id: config.id, epoch: config.epoch, allow}));
      return true;
    } catch (_) { return false; }
  }
  function forget() {
    try { localStorage.removeItem(key); } catch (_) {}
  }
  function button(text, fn) {
    const el = document.createElement("button");
    el.type = "button"; el.textContent = text; el.addEventListener("click", fn);
    return el;
  }
  async function start() {
    if (started || starting || read() !== true || !eligible()) return;
    starting = true;
    let fresh;
    try { fresh = await readConfig(); } finally { starting = false; }
    if (!fresh || fresh.enabled !== true || fresh.policy !== config.policy || fresh.id !== config.id ||
        fresh.scope !== config.scope || fresh.epoch !== config.epoch || read() !== true || !eligible()) return;
    if (Object.prototype.hasOwnProperty.call(window, "rcoolerMeasurementLayer")) return;
    started = true;
    window.rcoolerMeasurementLayer = [];
    queue = function () { window.rcoolerMeasurementLayer.push(arguments); };
    queue("consent", "default", {analytics_storage: "denied", ad_storage: "denied",
      ad_user_data: "denied", ad_personalization: "denied"});
    queue("consent", "update", {analytics_storage: "granted", ad_storage: "denied",
      ad_user_data: "denied", ad_personalization: "denied"});
    queue("js", new Date());
    const page = location.origin + location.pathname;
    queue("config", config.id, {send_page_view: false, allow_google_signals: false,
      allow_ad_personalization_signals: false, page_location: page, page_referrer: ""});
    queue("event", "page_view", {send_to: config.id, page_location: page, page_referrer: ""});
    const remote = document.createElement("script");
    remote.async = true;
    remote.src = "https://www.googletagmanager.com/gtag/js?id=" + encodeURIComponent(config.id) + "&l=rcoolerMeasurementLayer";
    document.head.append(remote);
    let checking = false;
    window.setInterval(async () => {
      if (checking || !started) return;
      checking = true;
      try {
        const live = await readConfig();
        if (!live || live.enabled !== true || live.policy !== config.policy || live.id !== config.id ||
            live.scope !== config.scope || live.epoch !== config.epoch || read() !== true || !eligible()) { deny(); location.reload(); }
      } finally { checking = false; }
    }, 10000);
  }
  function show(focusControls = false, opener = null) {
    if (current) return;
    const close = () => { current.remove(); current = null; if (opener && opener.isConnected) opener.focus(); };
    current = document.createElement("section");
    current.className = "rcooler-measurement-prompt";
    current.setAttribute("role", "region");
    current.setAttribute("aria-label", config.text.title);
    const title = document.createElement("h2"); title.textContent = config.text.title;
    const description = document.createElement("p"); description.textContent = config.text.description;
    const actions = document.createElement("div");
    actions.className = "rcooler-measurement-actions";
    const accept = button(config.text.accept, () => {
      if (!save(true)) { close(); return; }
      choice = true; close(); start();
    });
    const reject = button(config.text.reject, () => {
      // A refusal that cannot be written must not leave an earlier grant to be read after the reload.
      if (!save(false)) forget();
      choice = false; deny(); close();
      if (started) location.reload();
    });
    accept.className = reject.className = "rcooler-measurement-action";
    actions.append(accept, reject);
    current.append(title, description, actions);
    document.body.append(current);
    if (focusControls) accept.focus();
  }
  function mount() {
    const reopen = button(config.text.settings, () => show(true, reopen));
    reopen.className = "rcooler-measurement-preferences";
    reopen.setAttribute("aria-label", config.text.settings);
    document.body.append(reopen);
    if (choice === null) show(); else if (choice) start();
  }
  endpoint.searchParams.set("lang", document.documentElement.lang || "en");
  endpoint.searchParams.set("path", location.pathname);
  const invalidate = () => {
    if (!monitoring || eligible()) return;
    invalidated = true;
    deny();
    location.reload();
  };
  for (const method of ["pushState", "replaceState"]) {
    const original = history[method];
    history[method] = function (...args) {
      const result = original.apply(this, args);
      invalidate();
      return result;
    };
  }
  window.addEventListener("hashchange", invalidate);
  window.addEventListener("popstate", invalidate);
  readConfig()
    .then(data => {
      if (!data || data.enabled !== true || !allowedID.test(data.id) ||
          !Number.isSafeInteger(data.policy) || data.policy <= 0 ||
          typeof data.scope !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(data.scope) ||
          typeof data.epoch !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(data.epoch) ||
          !data.text || !["title", "description", "accept", "reject", "settings"].every(k =>
            typeof data.text[k] === "string" && data.text[k].length > 0 && data.text[k].length <= 512)) { monitoring = false; return; }
      config = data; key = "rcooler.measurement-consent.v1." + data.scope; choice = read();
      if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount, {once: true}); else mount();
    }).catch(() => { monitoring = false; });
  window.addEventListener("storage", event => {
    if ((event.key !== key && event.key !== null) || !config) return;
    const now = read();
    if (now !== choice) { if (!now) deny(); location.reload(); }
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted && config) { deny(); location.reload(); }
  });
})();
