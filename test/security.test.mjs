import assert from "node:assert/strict";
import test from "node:test";
import { abhi, classifyUA, parseUA } from "../src/server/index.js";
import { signalRisk, SCORES } from "../src/server/risk.js";

const SECRET = "test-secret-0123456789";
const visit = (g, headers, ip = "198.51.100.5", origin = "http://x.test") =>
  g.fetch(new Request(origin + "/", { headers: { accept: "text/html", ...headers } }), { ip });

test("a huge User-Agent is turned away without running the patterns over it", () => {
  const ua = "Mozilla/5.0 applewebkit " + "yandex".repeat(2500);
  assert.deepEqual(classifyUA(ua), { cat: "tool", name: "oversized-ua" });
  const t = performance.now();
  for (let i = 0; i < 200; i++) { classifyUA(ua); parseUA("android".repeat(2500)); }
  // 200 unguarded rounds take over 10 seconds.
  assert.ok(performance.now() - t < 1000);
});

test("a mistyped range is refused instead of matching every address", () => {
  for (const bad of ["203.0.113.5/", "203.0.113.5/ ", "10.0.0.0/8/8", "10.0.0.0/0x8", "2001:db8::/"]) {
    assert.throws(() => abhi({ secret: SECRET, ranges: { allow: [bad] } }), /bad CIDR/, bad);
  }
});

test("an allowed bot's User-Agent doesn't get past a block list", async () => {
  const g = abhi({ secret: SECRET, ranges: { block: ["198.51.100.0/24"] }, bots: { preview: "allow" } });
  const slack = { "user-agent": "Slackbot 1.0" };
  assert.equal((await visit(g, slack))?.status, 403);
  assert.equal(await visit(g, slack, "203.0.113.5"), null);
});

test("the panel password isn't asked for over plain HTTP through a proxy", async () => {
  const g = abhi({ secret: SECRET, panel: "correct horse battery" });
  const panel = (headers) => g.fetch(new Request("http://localhost/.abhi/panel", { headers }), { ip: "127.0.0.1" });
  assert.equal((await panel({})).status, 401);
  assert.equal((await panel({ "x-forwarded-for": "203.0.113.9" })).status, 403);
});

test("an exempted folder can't be left through an encoded slash", async () => {
  const g = abhi({ secret: SECRET, protect: (ctx) => !ctx.url.pathname.startsWith("/webhooks/") });
  const get = (path) => g.fetch(new Request("http://x.test" + path, { headers: { "user-agent": "curl/8.0" } }), { ip: "198.51.100.5" });
  for (const path of ["/webhooks/..%2Fadmin", "/webhooks/%2e%2e%2fadmin", "/webhooks/a%2F..%2F..%2Fadmin", "/webhooks/..%5cadmin", "/webhooks%2F..%2Fx"]) {
    assert.notEqual(await get(path), null, path);
  }
  for (const path of ["/webhooks/github", "/webhooks/a%2Fb", "/webhooks/..hidden", "/webhooks/v1..v2%2Fdiff"]) {
    assert.equal(await get(path), null, path);
  }
});

// A clean report from a real browser with this User-Agent.
const BOXES = [10, 20, 300, 40, -5.25, 60, 70, 80];
function report(ua, extra = {}) {
  const sig = {
    ua, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8, scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960],
    plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true, eng: "blink", box: BOXES, ...extra,
  };
  return signalRisk(sig, { headers: new Headers({ "user-agent": ua }) }, BOXES);
}
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

test("a scaled or zoomed screen isn't mistaken for a missing layout engine", () => {
  // They round every box to a fraction of a device pixel.
  for (const off of [-1, 1, 2]) assert.equal(report(CHROME, { box: BOXES.map((v) => v + off) }).block, null, `off by ${off}`);
  for (const box of [undefined, null, "", [], {}, BOXES.slice(1), [...BOXES, 0]]) assert.equal(report(CHROME, { box }).block, "sig:layout", JSON.stringify(box));
  for (const [i, v] of [[0, 25], [5, NaN], [6, null], [7, "80"], [7, [80]]]) {
    assert.match(report(CHROME, { box: BOXES.with(i, v) }).block, /^sig:layout:1-of-2$/, `${i} ${v}`);
  }
});

test("an iPad asking for desktop sites isn't taken for a faked Chrome", () => {
  const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Version/17.0 Safari/605.1.15";
  const r = report(ua, { pl: "MacIntel", eng: "webkit", chr: false, plg: 0, sc: true, mtp: 5 });
  assert.equal(r.block, null);
  assert.ok(r.score < 30, r.reasons.join(" "));
});

test("an iPad reporting zero outer size and a different worker platform or GPU isn't blocked", () => {
  const ua = "Mozilla/5.0 (iPad; CPU OS 26_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.8154.57 Mobile/15E148 Safari/604.1";
  const sig = {
    ua, pl: "MacIntel", lang: ["en-US", "en"], tz: "America/New_York", hc: 4, mtp: 5, sc: true,
    scr: [820, 1180, 820, 1180, 0, 0, 820, 1180, 2, 24], plg: 0, gl: ["Apple Inc.", "Apple GPU"],
    glp: ["Apple Inc.", "Apple GPU"], auto: [], csp: false, tamp: [], nat: true, rlm: [], rwd: null,
    chr: false, all: true, eng: "webkit", box: BOXES, fr: false, ptr: [false, false, false],
    rtt: -1, hl: 2, ref: false, wua: ua, wpl: "iPad", whc: 4, wlang: "en-US,en", wgl: ["Apple GPU"],
  };
  const r = signalRisk(sig, { headers: new Headers({ "user-agent": ua }) }, BOXES);
  assert.equal(r.block, null);
  assert.ok(r.score < 30, r.reasons.join(" "));
});

test("Opera's own version number isn't a mismatch with its Chromium one", () => {
  const ua = CHROME + " OPR/117.0.0.0";
  const r = report(ua, { sc: true, uad: { b: ["Opera/117", "Chromium/131", "Not_A Brand/24"], m: false } });
  assert.ok(!r.reasons.includes("sig:uadata-version-mismatch"), r.reasons.join(" "));
});

test("a path respelled to slip past protect is still guarded", async () => {
  const g = abhi({ secret: SECRET, protect: (ctx) => ctx.url.pathname.startsWith("/members/") });
  const get = (path) => g.fetch(new Request("http://x.test" + path, { headers: { "user-agent": "curl/8.0" } }), { ip: "198.51.100.5" });
  for (const path of ["/members/x", "/%6Dembers/x", "/member%73/x", "//members/x", "/members%5F/../members/x"]) {
    assert.notEqual(await get(path), null, path);
  }
  for (const path of ["/", "/blog/a%2Fb", "/blog//post", "/%62log"]) assert.equal(await get(path), null, path);
});

test("an allowed bot's User-Agent doesn't open an API route", async () => {
  const g = abhi({ secret: SECRET, bots: { preview: "allow" }, ranges: { allow: ["10.9.9.9"] } });
  const call = (api, ip) => api.fetch(new Request("http://x.test/api", { method: "POST", headers: { "user-agent": "Discordbot 2.0", origin: "https://evil.test" } }), { ip });
  assert.equal((await call(g.api({ captcha: true }), "198.51.100.5")).status, 403);
  assert.equal((await call(g.api(), "198.51.100.5")).status, 403);
  assert.equal(await call(g.api(), "10.9.9.9"), null, "an allowed network still does");
  assert.equal(await visit(g, { "user-agent": "Discordbot 2.0" }), null, "pages stay open to it");
});

test("settings that would quietly trust or allow too much are refused", () => {
  const bad = [
    { trustProxy: "false" }, { trustProxy: "true" }, { trustProxy: "Cloudflare" }, { trustProxy: -1 },
    { bots: { ai: "blocked" } }, { bots: { crawlers: "block" } }, { networks: { block: "Block" } }, { ranges: { deny: ["203.0.113.0/24"] } },
    { thresholds: { block: NaN } }, { thresholds: { stepup: 10 } }, { strikes: NaN }, { rateLimit: { challenge: 5 } },
  ];
  for (const options of bad) assert.throws(() => abhi({ secret: SECRET, ...options }), /abhi: /, JSON.stringify(options));
  abhi({ secret: SECRET, trustProxy: 2, strikes: undefined, thresholds: { block: Infinity }, bots: { ai: undefined } });
});

test("a patched language setting with DevTools open gets a harder puzzle, not a block", () => {
  const score = (tamp) => report(CHROME, { sc: true, uad: { b: ["Google Chrome/131"], m: false }, tamp, cdp: true }).score;
  assert.ok(score(["languages", "language"]) < 70);
  assert.ok(score(["languages", "userAgent"]) >= 70, "anything more than the locale still blocks");
});

// --- scoring never produces NaN ---
test("signalRisk never returns a non-finite score", () => {
  const cases = [
    { auto: ["emit"] },
    { auto: ["spawn"] },
    { auto: ["emit", "spawn"] },
    { auto: ["__coverage__"] },
    { auto: ["unknown_thing_not_in_scores"] },
    { auto: [] },
    {},
  ];
  for (const extra of cases) {
    const r = report(CHROME, extra);
    assert.ok(Number.isFinite(r.score), `non-finite score for auto: ${JSON.stringify(extra.auto)}: ${r.score}`);
  }
});

// --- a single generic automation global does not block ---
test("a single generic global is a hint, not a block", () => {
  for (const name of ["emit", "spawn", "geb", "__coverage__"]) {
    const r = report(CHROME, { auto: [name] });
    assert.equal(r.block, null, `${name} should not block`);
    assert.ok(r.score > 0, `${name} should add points`);
    assert.ok(r.reasons.some((x) => x.startsWith("sig:automation-hint")), `${name} should produce a hint`);
  }
});

// --- a single tool marker still blocks ---
test("a single automation tool marker blocks", () => {
  for (const name of ["__pwInitScripts", "__puppeteer_evaluation_script__", "_phantom", "domAutomationController"]) {
    const r = report(CHROME, { auto: [name] });
    assert.equal(r.block, `sig:automation:${name}`, `${name} should block`);
  }
});

// --- operator can lower a blocking finding to points ---
test("lowering a block finding to points via scores config works (signalRisk)", () => {
  const custom = { ...SCORES, "sig:webdriver": 10 };
  const sig = {
    ua: CHROME, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8,
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960],
    plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", box: BOXES, wd: true,
  };
  const r = signalRisk(sig, { headers: new Headers({ "user-agent": CHROME }) }, BOXES, custom);
  assert.equal(r.block, null, "should not hard-block when lowered to points");
  assert.ok(r.score >= 10, "should still score");
});

// --- reviewed regressions ---
test("headless-combo is scored, not a hard block", () => {
  const ctx = { headers: new Headers({ "user-agent": CHROME }), secure: true };
  const sig = {
    ua: CHROME, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8,
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960, 1, 24],
    plg: 0, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: false, all: true, nat: true,
    eng: "blink", box: BOXES, hl: 1, ref: false, ptr: [true, true, false], ev: 0,
  };
  const r = signalRisk(sig, ctx, BOXES, SCORES, true);
  assert.equal(r.block, null);
  assert.ok(r.reasons.includes("sig:headless-combo") || r.reasons.includes("sig:no-browser-chrome") || r.reasons.includes("sig:no-plugins"));
});

test("juggler stack text containing a hostname word is ignored", () => {
  const ctx = { headers: new Headers({ "user-agent": CHROME }), secure: true };
  const sig = {
    ua: CHROME, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8,
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960],
    plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", box: BOXES, hl: 2, ref: true, jug: ["no-real-marker-for-hostname"], ev: 0,
  };
  const r = signalRisk(sig, ctx, BOXES, SCORES, true);
  assert.ok(!r.reasons.includes("sig:juggler"));
});

// --- automation-combo needs 4 markers ---
test("automation-combo requires 4 markers, not 3", () => {
  const ctx3 = { headers: new Headers({ "user-agent": CHROME }), secure: true };
  const sig3 = {
    ua: CHROME, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8,
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960],
    plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", box: BOXES,
    hl: 1, ref: false, swp: 0, foc: false, tc: true, ev: 0,
  };
  const r3 = signalRisk(sig3, ctx3, BOXES, SCORES, true);
  assert.ok(!r3.reasons.some((x) => x === "sig:automation-combo"), "3 markers (fresh+no-sw+no-focus) should not trigger");

  const sig4 = { ...sig3, tc: false };
  const r4 = signalRisk(sig4, ctx3, BOXES, SCORES, true);
  assert.ok(r4.reasons.some((x) => x === "sig:automation-combo"), "4 markers (fresh+no-sw+no-focus+timing) should trigger");
});

test("no-sw does not count toward automation-combo on plain HTTP", () => {
  const ctxInsecure = { headers: new Headers({ "user-agent": CHROME }), secure: false };
  const sig = {
    ua: CHROME, pl: "Win32", lang: ["en-US"], tz: "Europe/Paris", hc: 8,
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960],
    plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", box: BOXES,
    hl: 1, ref: false, swp: 0, foc: false, tc: false, ev: 0,
  };
  const r = signalRisk(sig, ctxInsecure, BOXES, SCORES, true);
  assert.ok(!r.reasons.some((x) => x === "sig:automation-combo"), "no-sw should not count on insecure context");
});

// --- input heuristics: scroll and touch don't count as injected ---
test("wheel/scroll/touch events are excluded from injected-input count", () => {
  const r = report(CHROME, {
    hl: 1, ref: false, ev: 50, ms: 5000,
    eb: { pointermove: 10, pointerdown: 2, wheel: 20, scroll: 10, touchstart: 8 },
  });
  assert.ok(!r.reasons.some((x) => x === "sig:injected-input"), "scroll/wheel/touch should not count");
});

test("real non-pointer input above threshold does trigger injected-input", () => {
  const r = report(CHROME, {
    hl: 1, ref: false, ev: 30, ms: 5000,
    eb: { pointermove: 5, pointerdown: 2, keydown: 23 },
  });
  assert.ok(r.reasons.some((x) => x === "sig:injected-input"), "23 keydowns should trigger");
});
