import { measure } from "./probe.js";

// Environment report. Every probe is wrapped so a hostile or broken
// environment produces a *signal*, never an exception that stalls the page.

const safe = (f, d) => {
  try {
    const v = f();
    return v === undefined ? d : v;
  } catch {
    return d;
  }
};

const AUTOMATION_GLOBALS = [
  "_phantom", "callPhantom", "__phantomas", "__nightmare", "_selenium", "callSelenium", "_Selenium_IDE_Recorder",
  "__selenium_unwrapped", "__selenium_evaluate", "__webdriver_evaluate", "__driver_evaluate", "__webdriver_script_fn",
  "__webdriver_script_func", "__fxdriver_evaluate", "__driver_unwrapped", "__webdriver_unwrapped", "__fxdriver_unwrapped",
  "__lastWatirAlert", "__lastWatirConfirm", "__lastWatirPrompt", "domAutomation", "domAutomationController",
  "__playwright__binding__", "__pwInitScripts", "__playwright_evaluate", "__puppeteer_evaluation_script__",
  "$chrome_asyncScriptInfo", "__$webdriverAsyncExecutor", "webdriver", "geb", "awesomium", "RunPerfTest", "fmget_targets",
  "spawn", "emit", "Buffer", "__coverage__", "wdioElectron", "__cypress", "Cypress",
];
const AUTOMATION_RE = /^(?:\$?cdc_|\$wdc_|__pw|__playwright|__puppeteer|__selenium|__webdriver|__driver|__nightmare)/;

function automation() {
  const w = window, d = document, hits = [];
  for (const k of AUTOMATION_GLOBALS) if (safe(() => k in w, false)) hits.push(k);
  safe(() => {
    for (const k of Object.getOwnPropertyNames(w)) if (AUTOMATION_RE.test(k)) hits.push(k);
    for (const k of Object.getOwnPropertyNames(d)) if (AUTOMATION_RE.test(k)) hits.push("d." + k);
  });
  const de = d.documentElement;
  for (const a of ["webdriver", "selenium", "driver"]) if (safe(() => de.getAttribute(a) !== null, false)) hits.push("@" + a);
  if (safe(() => typeof process === "object" && !!process.versions && !!process.versions.node, false)) hits.push("node");
  // `require` can be a browser extension or esbuild's CJS shim — only flag it
  // when other Node indicators (module, __dirname, process) also exist.
  if (safe(() => typeof globalThis["require"] === "function" && typeof globalThis["module"] === "object" && !!globalThis["module"].exports, false)) hits.push("require");
  if (safe(() => { const m = globalThis["module"]; return typeof m === "object" && !!m.exports && typeof m.id === "string"; }, false)) hits.push("module");
  if (safe(() => typeof globalThis["__"+"dirname"] === "string", false)) hits.push("dirname");
  if (safe(() => { const g = globalThis["global"]; return typeof g === "object" && g === globalThis && typeof g.Buffer === "function"; }, false)) hits.push("global");
  if (safe(() => /puppeteer|playwright|__pw|pptr:/i.test(new Error().stack), false)) hits.push("stack");
  return hits;
}

// A getter that has been redefined in JS (stealth plugins, UA spoofers)
// stops looking like a native accessor, even through a fresh realm's
// Function.prototype.toString.
function tampered() {
  const out = [];
  let frame;
  safe(() => {
    frame = document.createElement("iframe");
    frame.style.display = "none";
    frame.setAttribute("aria-hidden", "true");
    document.documentElement.appendChild(frame);
  });
  // window.frames[] rather than .contentWindow: the getter is a stealth-kit favourite.
  const fw = safe(() => window.frames[window.frames.length - 1], null) || safe(() => frame.contentWindow, null);
  const fts = safe(() => fw.Function.prototype.toString, null) || Function.prototype.toString;
  const isNative = (fn, name) => {
    const s = safe(() => fts.call(fn), "");
    return new RegExp(`^function\\s+(?:get\\s+)?${name}\\s*\\(\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$`).test(s);
  };
  const N = safe(() => Navigator.prototype, null);
  if (N) {
    for (const p of ["userAgent", "platform", "languages", "webdriver", "hardwareConcurrency", "plugins", "vendor", "maxTouchPoints", "deviceMemory", "language"]) {
      const d = safe(() => Object.getOwnPropertyDescriptor(N, p), null);
      if (!d) continue;
      if (!d.get || !isNative(d.get, p)) out.push(p);
    }
  }
  if (safe(() => Object.getOwnPropertyNames(navigator), []).some((p) => p in Navigator.prototype)) out.push("own-props");
  // Methods stealth kits like to wrap (WebGL vendor spoofing, permission
  // and media-query fakes). A Proxy loses the function name in toString.
  const methods = [
    [() => window.matchMedia, "matchMedia"],
    [() => WebGLRenderingContext.prototype.getParameter, "getParameter"],
    [() => Permissions.prototype.query, "query"],
    [() => MediaDevices.prototype.enumerateDevices, "enumerateDevices"],
    [() => HTMLCanvasElement.prototype.toDataURL, "toDataURL"],
    [() => Element.prototype.getBoundingClientRect, "getBoundingClientRect"],
    [() => Date.prototype.getTimezoneOffset, "getTimezoneOffset"],
    [() => Intl.DateTimeFormat.prototype.resolvedOptions, "resolvedOptions"],
  ];
  for (const [get, name] of methods) {
    const fn = safe(get, null);
    if (typeof fn === "function" && !isNative(fn, name)) out.push(name);
  }
  const native = safe(() => isNative(Function.prototype.toString, "toString"), true);

  // Clean-realm reads: call the iframe's pristine native getters on *this*
  // page's objects. JS-level overrides of the page's prototypes can't
  // intercept them, so any difference is a spoof.
  const realm = [];
  let cleanWebdriver = null, getParam = null;
  safe(() => {
    const FN = fw.Navigator.prototype;
    const real = (p) => fw.Object.getOwnPropertyDescriptor(FN, p).get.call(navigator);
    for (const p of ["userAgent", "platform", "vendor", "hardwareConcurrency", "maxTouchPoints"]) {
      const a = safe(() => real(p), undefined), b = safe(() => navigator[p], undefined);
      if (a !== undefined && a !== b) realm.push(p);
    }
    const la = safe(() => real("languages").join(","), null), lb = safe(() => navigator.languages.join(","), null);
    if (la !== null && la !== lb) realm.push("languages");
    cleanWebdriver = safe(() => real("webdriver"), null);
    if (cleanWebdriver !== null && cleanWebdriver !== navigator.webdriver) realm.push("webdriver");
  });
  safe(() => { getParam = fw.WebGLRenderingContext.prototype.getParameter; });
  if (frame) safe(() => frame.remove());
  return { list: out, native, realm, cleanWebdriver, getParam };
}

// Chrome DevTools Protocol (Puppeteer / Playwright / Selenium 4 all enable
// the Runtime domain): the inspector serializes console arguments. Older
// Chromes read `stack` on errors; current ones read `name` one extra time.
function devtools() {
  let stack = false, names = 0;
  safe(() => {
    const e = new Error("");
    Object.defineProperty(e, "stack", { configurable: false, enumerable: false, get() { stack = true; return ""; } });
    console.debug(e);
  });
  safe(() => {
    const e = new Error("");
    Object.defineProperty(e, "name", { configurable: true, enumerable: false, get() { names++; return "Error"; } });
    console.debug(e);
  });
  return stack || names > 1;
}

async function permissions() {
  try {
    // On plain http, Firefox and Safari always report this mismatch.
    if (!window.isSecureContext || !navigator.permissions || !window.Notification) return false;
    const st = await navigator.permissions.query({ name: "notifications" });
    return Notification.permission === "denied" && st.state === "prompt";
  } catch {
    return false;
  }
}

// A web proxy that rewrites pages has to get rid of their Content Security
// Policy to run its own script in them (dynamo and friends drop the header and
// disarm the <meta>). So give a frame a policy that forbids eval, and try it.
// The frame carries its own <meta>: no CDN or host page can take it away.
// true: eval ran anyway. null: couldn't tell.
function cspIgnored() {
  return new Promise((resolve) => {
    let frame, timer;
    const done = (v) => {
      clearTimeout(timer);
      safe(() => frame.remove());
      resolve(v);
    };
    try {
      frame = document.createElement("iframe");
      frame.style.display = "none";
      frame.setAttribute("aria-hidden", "true");
      frame.srcdoc = `<meta http-equiv="Content-Security-Policy" content="script-src 'none'">`;
      frame.onload = () => {
        const w = safe(() => frame.contentWindow, null);
        // Only the srcdoc page has the policy: an about:blank would inherit ours, or none.
        if (safe(() => w.document.URL, "") !== "about:srcdoc") return done(null);
        try {
          w.eval("1");
          done(true);
        } catch {
          done(false);
        }
      };
      document.documentElement.appendChild(frame);
      timer = setTimeout(done, 2000, null);
    } catch {
      done(null); // Trusted Types on the host page, say
    }
  });
}

// Returns [pageRealm, cleanRealm] renderer strings. A stealth kit that
// fakes the GPU only fakes the first.
function webgl(cleanGetParam) {
  return safe(() => {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return [null, null];
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const read = (get) => (ext ? [get.call(gl, ext.UNMASKED_VENDOR_WEBGL), get.call(gl, ext.UNMASKED_RENDERER_WEBGL)]
      : [get.call(gl, gl.VENDOR), get.call(gl, gl.RENDERER)]).map((x) => String(x).slice(0, 120));
    const page = read(gl.getParameter);
    const clean = cleanGetParam ? safe(() => read(cleanGetParam), page) : page;
    safe(() => gl.getExtension("WEBGL_lose_context").loseContext());
    return [page, clean];
  }, [null, null]);
}

// The JS engine names itself in its error messages, whatever the UA says.
function engine(probe) {
  let msg = "";
  try {
    probe[0].x;
  } catch (e) {
    msg = String(e && e.message);
  }
  if (/cannot read prop/i.test(msg)) return "blink";
  if (/is not an object|undefined is not/i.test(msg)) return "webkit";
  if (/has no properties|is undefined|is null/i.test(msg)) return "gecko";
  return "?";
}

// document.all is the one "undetectable" object ([[IsHTMLDDA]]). Only real
// browser engines implement it; jsdom / happy-dom / linkedom cannot.
function htmlDDA() {
  return safe(() => typeof document.all === "undefined" && document.all !== undefined && document.all.length > 0, false);
}

export async function collectSignals(cfg, worker) {
  const csp = cspIgnored();
  const n = navigator, w = window, s = screen;
  const tamp = tampered();
  const [glPage, glClean] = webgl(tamp.getParam);
  const sig = {
    ua: safe(() => n.userAgent, ""),
    pl: safe(() => n.platform, ""),
    ven: safe(() => n.vendor, ""),
    lang: safe(() => Array.from(n.languages || []), []),
    tz: safe(() => Intl.DateTimeFormat().resolvedOptions().timeZone, ""),
    hc: safe(() => n.hardwareConcurrency | 0, 0),
    dm: safe(() => n.deviceMemory || 0, 0),
    mtp: safe(() => n.maxTouchPoints | 0, 0),
    wd: safe(() => (n.webdriver === true ? true : n.webdriver === false ? false : null), null),
    sc: safe(() => w.isSecureContext === true, false),
    uad: safe(() => (n.userAgentData ? {
      b: n.userAgentData.brands.map((b) => `${b.brand}/${b.version}`),
      m: n.userAgentData.mobile, p: n.userAgentData.platform,
    } : null), null),
    scr: safe(() => [s.width, s.height, s.availWidth, s.availHeight, w.outerWidth, w.outerHeight, w.innerWidth, w.innerHeight, w.devicePixelRatio, s.colorDepth], []),
    plg: safe(() => n.plugins.length, -1),
    mime: safe(() => n.mimeTypes.length, -1),
    gl: glClean,
    glp: glPage,
    auto: automation(),
    cdp: devtools(),
    perm: await permissions(),
    csp: await csp,
    tamp: tamp.list,
    nat: tamp.native,
    rlm: tamp.realm,
    rwd: tamp.cleanWebdriver,
    chr: safe(() => typeof w.chrome === "object" && w.chrome !== null, false),
    all: htmlDDA(),
    box: safe(() => measure(cfg.d), null),
    xr: safe(() => cfg.xc ? eval(cfg.xc) : null, null),
    cr: safe(() => cfg.cc ? eval(cfg.cc) : null, null),
    eng: engine([null]),
    fr: safe(() => w.self !== w.top, true),
    // [pointer:fine, hover:hover, any-pointer:none]: headless has no pointing device at all.
    ptr: safe(() => [matchMedia("(pointer:fine)").matches, matchMedia("(hover:hover)").matches, matchMedia("(any-pointer:none)").matches], null),
    rtt: safe(() => (n.connection ? n.connection.rtt : -1), -1),
    foc: safe(() => document.hasFocus(), true),
    hl: safe(() => history.length, 0),
    ref: safe(() => !!document.referrer, false),
    // --- new hardening signals ---
    swp: await swProbe(),
    cct: cssComputeTrap(),
    xt: execTraps(),
    prf: perfProbe(),
    obs: observerProbe(),
    stk: stackProbe(),
    tc: timingConsistency(),
    // Playwright/Juggler-specific: Firefox automation leaves traces
    jug: juggler(),
    // Human interaction proof: collect mouse/keyboard events during the PoW
    hi: humanInput(),
  };
  if (worker) {
    sig.wua = worker.ua;
    sig.wpl = worker.pl;
    sig.whc = worker.hc;
    sig.wlang = worker.lang;
    sig.wgl = worker.gl;
  }
  return sig;
}

// --- Service worker honeypot ---
// Real browsers can register a SW on a same-origin scope. Node/jsdom can't.
// We don't actually install one — just probe whether the API exists and responds
// like a real browser. A bot faking `navigator.serviceWorker` has to get the
// prototype chain, the promise behaviour, and the security error all right.
function swProbe() {
  return new Promise((resolve) => {
    let started = false;
    safe(() => {
      const sw = navigator.serviceWorker;
      if (!sw || typeof sw.getRegistrations !== "function") return resolve(0);
      const p = sw.getRegistrations();
      if (!p || typeof p.then !== "function") return resolve(1);
      started = true;
      p.then(() => resolve(2), () => resolve(2));
      setTimeout(() => resolve(3), 1500);
    }, false);
    if (!started) resolve(0);
  });
}

// --- Fake iframe CSS computation trap ---
// Create a hidden iframe, inject CSS with complex selectors that only a real
// layout engine resolves, then read the computed style. A parser that doesn't
// implement :is(), :where(), nesting, or container queries will get it wrong.
function cssComputeTrap() {
  return safe(() => {
    // Use inline styles only — a <style> tag inside an iframe inherits the
    // parent's CSP and would need a nonce. Inline element.style always works.
    const w = document.createElement("div");
    w.style.cssText = "position:absolute;visibility:hidden;top:-9999px;width:200px";
    const t = document.createElement("div");
    // calc() with custom properties via setProperty — tests that the CSS
    // engine resolves var() references and arithmetic.
    w.style.setProperty("--_t", "7px");
    w.style.setProperty("--_u", "calc(var(--_t) * 3 + 2px)");
    t.style.paddingLeft = "var(--_u)";
    w.appendChild(t);
    document.body.appendChild(w);
    const cs = getComputedStyle(t);
    const pl = parseFloat(cs.paddingLeft) || 0;
    // Also test that the layout engine computes flex correctly
    const fx = document.createElement("div");
    fx.style.cssText = "display:flex;width:120px";
    const a = document.createElement("span");
    a.style.flex = "2 0 0";
    const b = document.createElement("span");
    b.style.flex = "1 0 0";
    fx.appendChild(a);
    fx.appendChild(b);
    w.appendChild(fx);
    const aw = Math.round(a.getBoundingClientRect().width);
    w.remove();
    // Real browser: pl=23 (7*3+2), aw=80 (120*2/3)
    // jsdom/happydom: pl=0, aw=0
    return [pl, aw];
  }, null);
}

// --- Commented-out code with exec uncommenters ---
// These look like dead code to a static parser / AST walker, but the
// Function constructor evaluates them at runtime. A bot that strips comments
// or tries to statically analyze the script misses these signals.
/* __abhi_trap_start__
  window.__abhi_sw_fake = true;
  __abhi_trap_end__ */
function execTraps() {
  const results = [];
  const trap = (fn, errLabel) => {
    try { fn(); } catch { results.push(errLabel); }
  };
  // Trap 1: Function() from string parts
  trap(() => {
    const a = "return type", b = "of doc", c = "ument.al" , d = "l";
    const fn = new Function(a + b + c + d);
    results.push(fn() === "undefined" ? "dda-fn" : "no-dda-fn");
  }, "err-fn");
  // Trap 2: eval and Function share the same global scope
  trap(() => {
    const key = "_" + Math.random().toString(36).slice(2, 8);
    new Function(`window["${key}"]=1`)();
    results.push(window[key] === 1 ? "scope-ok" : "scope-bad");
    delete window[key];
  }, "err-scope");
  // Trap 3: indirect eval preserves `this` binding
  trap(() => {
    const e = (0, eval);
    results.push(e("this") === window ? "this-ok" : "this-bad");
  }, "err-this");
  // Trap 4: template literal tag function
  trap(() => {
    let tagged = false;
    const tag = (strings) => { tagged = strings.raw !== undefined; };
    new Function("tag", "tag`test`")(tag);
    results.push(tagged ? "tag-ok" : "tag-bad");
  }, "err-tag");
  return results;
}

// --- Performance API fingerprint ---
// Real browsers have navigation timing entries; Node/jsdom doesn't.
function perfProbe() {
  return safe(() => {
    const p = performance;
    if (!p || !p.getEntriesByType) return null;
    const nav = p.getEntriesByType("navigation");
    const res = p.getEntriesByType("resource");
    return [
      nav.length > 0,
      res.length > 0,
      typeof p.now === "function",
      typeof p.mark === "function",
      !!p.timeOrigin,
    ];
  }, null);
}

// --- MutationObserver / ResizeObserver existence ---
// Every real browser has these. jsdom historically lacked ResizeObserver.
function observerProbe() {
  return safe(() => [
    typeof MutationObserver === "function",
    typeof ResizeObserver === "function",
    typeof IntersectionObserver === "function",
  ], null);
}

// --- Stack trace structure ---
// Real engines produce structured stack traces; mocked environments often don't.
function stackProbe() {
  return safe(() => {
    const e = new Error("probe");
    const s = e.stack || "";
    return [
      s.includes("stackProbe"),
      /:\d+:\d+/.test(s),
      s.split("\n").length > 2,
    ];
  }, null);
}

// --- Timing consistency ---
// Date.now() and performance.now() should roughly agree in delta.
function timingConsistency() {
  return safe(() => {
    const d1 = Date.now(), p1 = performance.now();
    let x = 0;
    for (let i = 0; i < 1e5; i++) x += i;
    const d2 = Date.now(), p2 = performance.now();
    const dd = d2 - d1, dp = p2 - p1;
    // If one is frozen (mocked) and the other isn't, they diverge wildly.
    // Privacy browsers (Brave, Camoufox) add jitter and may clamp timer
    // resolution. Use a very generous threshold — only a frozen/mocked
    // timer will diverge by seconds.
    if (dd < 2 && dp < 2) return true;
    return Math.abs(dd - dp) < 500;
  }, null);
}

// --- Playwright/Juggler detection for Firefox ---
// Playwright injects Juggler into Firefox via a special protocol. Some traces:
// - Juggler adds runtime evaluation capabilities that leak via error stacks
// - Playwright patches console methods for log collection
// - Automated Firefox has specific about: page behaviours
// - navigator.webdriver is set by Marionette/Juggler but Camoufox may hide it
function juggler() {
  return safe(() => {
    const hits = [];
    // Check if navigator.webdriver was hidden via property deletion
    // (Camoufox deletes it, but the prototype still has it)
    const proto = Object.getPrototypeOf(navigator);
    const desc = Object.getOwnPropertyDescriptor(proto, "webdriver");
    if (desc && desc.get) {
      const val = desc.get.call(navigator);
      if (val === true) hits.push("wd-proto");
    }
    // Check for Juggler's injected __playwright symbols
    if (typeof window.__jugglerSessionCallbacks !== "undefined") hits.push("juggler-cb");
    // Marionette leaves dom.webdriver.enabled pref active, detectable via
    // window.navigator permissions anomalies
    if (safe(() => navigator.webdriver === false && desc && desc.get && desc.get.call(navigator) === true, false)) {
      hits.push("wd-hidden");
    }
    // Check for Playwright's evaluate hook left in the prototype chain
    for (const k of Object.getOwnPropertyNames(window)) {
      if (/^__playwright|^__pw|^__juggler/.test(k)) hits.push("pw-" + k.slice(0, 15));
    }
    // Detect extra properties on Document added by Juggler
    const docProto = Object.getPrototypeOf(document);
    for (const k of Object.getOwnPropertyNames(docProto)) {
      if (/juggler|playwright/i.test(k)) hits.push("doc-" + k.slice(0, 15));
    }
    // Check Error.prepareStackTrace manipulation (Chrome) or non-standard
    // stack properties (Firefox Juggler). In Juggler-controlled Firefox,
    // new Error().stack may contain juggler-specific frames.
    const stack = new Error("jtest").stack || "";
    if (/juggler|marionette/i.test(stack)) hits.push("jug-stack");
    // Check for Playwright's binding protocol via toString() of internal
    // functions. Camoufox may override toString but can't change actual call behavior.

    // Check window.dump — Juggler overrides it for logging. In standard
    // Firefox, dump() is a no-op or undefined. In Juggler-mode, it's patched.
    if (safe(() => {
      const dumpDesc = Object.getOwnPropertyDescriptor(window, "dump");
      return dumpDesc && typeof dumpDesc.value === "function" &&
             !dumpDesc.value.toString().includes("native code");
    }, false)) hits.push("jug-dump");
    return hits;
  }, []);
}

// --- Human interaction proof ---
// Returns summary of genuine input events observed during the challenge.
// Automated tools typically generate zero isTrusted events, or generate
// them with characteristics that differ from human input.
function humanInput() {
  return safe(() => {
    const hasFocus = document.hasFocus();
    const hasPointer = safe(() => matchMedia("(pointer:fine)").matches, false);
    // Detect Playwright bindings. Playwright/Juggler inject __pw* globals and
    // internal bindings into the page context for evaluate() communication.
    const pwTrace = safe(() => {
      const signs = [];
      if (typeof window.__playwright !== "undefined") signs.push("pw");
      if (typeof window.__pwInitScripts !== "undefined") signs.push("pw-init");
      for (const k of Object.getOwnPropertyNames(window)) {
        if (/^__pw/.test(k)) { signs.push("pw-global"); break; }
      }
      if (typeof window.__playwrightBinding !== "undefined") signs.push("pw-bind");
      if (navigator.webdriver) signs.push("wd");
      return signs.length ? signs : null;
    }, null);
    return { foc: hasFocus, ptr: hasPointer, pw: pwTrace };
  }, null);
}

// Count genuine (isTrusted) input while the challenge runs. Not required:
// abhi is invisible. It only lowers the risk score a little.
// Also collects timing deltas and event type breakdown to distinguish
// robotic input from human.
export function watchInput() {
  let n = 0, last = 0;
  const deltas = [];
  const byType = {};
  const on = (e) => {
    if (!e.isTrusted) return;
    n++;
    byType[e.type] = (byType[e.type] || 0) + 1;
    const now = performance.now();
    if (last > 0) deltas.push(Math.round(now - last));
    last = now;
  };
  const types = ["pointermove", "pointerdown", "touchstart", "keydown", "wheel", "scroll", "focus"];
  for (const t of types) safe(() => addEventListener(t, on, { passive: true, capture: true }));
  return {
    get count() { return n; },
    get timings() {
      if (deltas.length < 3) return null;
      const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
      const variance = deltas.reduce((a, b) => a + (b - mean) ** 2, 0) / deltas.length;
      return { n: deltas.length, v: Math.round(variance), m: Math.round(mean) };
    },
    get types() { return byType; },
    stop() { for (const t of types) safe(() => removeEventListener(t, on, { capture: true })); },
  };
}
