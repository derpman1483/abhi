// Ways past the check that worked once, or that someone would try next.
import assert from "node:assert/strict";
import { createHash, createHmac, scryptSync } from "node:crypto";
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import test from "node:test";
import { abhi } from "../src/server/index.js";
import { createProbe, wrongBoxes } from "../src/server/probe.js";

const SECRET = "test-secret-0123456789", ORIGIN = "https://site.test";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const BROWSER = {
  "user-agent": UA, accept: "text/html", "accept-language": "en-US,en;q=0.9", "accept-encoding": "gzip, br",
  "sec-fetch-site": "none", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131"', "sec-ch-ua-mobile": "?0",
};
const API = { ...BROWSER, accept: "*/*", "sec-fetch-site": "same-origin", "sec-fetch-dest": "empty", "sec-fetch-mode": "cors" };
const mk = (options) => abhi({ secret: SECRET, strikes: 1000, pow: { N: 16, count: 4, bits: [2, 2, 2] }, ...options });
const send = (g, path, headers, body, ip = "203.0.113.9") =>
  g.fetch(new Request(ORIGIN + path, { headers, ...(body && { method: "POST", body: JSON.stringify(body) }) }), { ip });
const page = async (g) => JSON.parse(/id="abhi-d">(.*?)<\/script>/.exec(await (await send(g, "/", BROWSER)).text())[1]);

// The script that got through 0.6.0: no browser, the puzzle solved natively, and
// a report that says what a clean Chrome would. It uses nothing from src/.
function forge(c, extra) {
  const seed = Buffer.from(c.s, "base64url"), n = [];
  for (let i = 0; i < c.c; i++) {
    for (let x = 0; ; x++) {
      const p = Buffer.alloc(21);
      seed.copy(p);
      p[16] = i;
      p.writeUInt32LE(x, 17);
      if (scryptSync(p, seed, 32, { N: c.n, r: c.r, p: 1 }).readUInt32BE() >>> (32 - c.b) === 0) { n.push(x); break; }
    }
  }
  const sig = Buffer.from(JSON.stringify({
    ua: UA, pl: "Win32", lang: ["en-US", "en"], tz: "Europe/Paris", hc: 8, sc: true, uad: { b: ["Chromium/131"], m: false },
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960], plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", hl: 2, ev: 3, wua: UA, csp: false, ...extra,
  }));
  for (let o = 0; o < sig.length; o += 32) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(o / 32);
    const key = createHash("sha256").update(Buffer.concat([seed, Buffer.from("abhi-sig"), counter])).digest();
    for (let i = 0; i < 32 && o + i < sig.length; i++) sig[o + i] ^= key[i];
  }
  return { t: c.t, n, g: sig.toString("base64url") };
}
const idOf = (c) => JSON.parse(Buffer.from(c.t.split(".")[0], "base64url")).id;
const probeSeed = (c) => createHmac("sha256", SECRET).update(`probe.${idOf(c)}`).digest();
const right = (c) => createProbe(probeSeed(c)).boxes;
const asked = (tree) => (tree[2] ? 4 : 0) + tree[1].reduce((n, kid) => n + asked(kid), 0);

test("a script without a browser gets no pass, whatever it says about itself", async () => {
  const g = mk();
  const earlier = right(await page(g));
  const tries = {
    "the original": () => ({}),
    "nothing measured": () => ({ box: null }),
    "jsdom, which has no layout": (c) => ({ box: Array(asked(c.d)).fill(0) }),
    "a guess": (c) => ({ box: Array(asked(c.d)).fill(100) }),
    "the answer to another challenge": () => ({ box: earlier }),
    "our own code, without the secret": (c) => ({ box: createProbe(Buffer.from(idOf(c))).boxes }),
    "all but one box": (c) => ({ box: right(c).with(2, -1) }),
  };
  for (const [name, extra] of Object.entries(tries)) {
    const c = await page(g);
    const res = await send(g, "/.abhi/verify", API, forge(c, extra(c)));
    assert.equal(res.status, 403, name);
    assert.equal(res.headers.get("set-cookie"), null, name);
    assert.equal((await res.json()).cookie, undefined, name);
  }
  // The same script with the right boxes does pass: it's them that stop it.
  const c = await page(g);
  assert.equal((await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).status, 200);
});

test("nor by the ways around the checking page: the widget and the GET for CDNs", async () => {
  const g = mk();
  const { challenge } = await (await send(g, "/.abhi/challenge", API, {})).json();
  const widget = await send(g, "/.abhi/verify", API, forge(challenge));
  assert.equal(widget.status, 403);
  assert.equal((await widget.json()).token, undefined);
  const c = await page(g);
  assert.equal((await send(g, "/.abhi/verify/x", { ...API, "x-abhi-body": JSON.stringify(forge(c)) })).status, 403);
});

test("the answer is judged by its own headers, not only by those of the page", async () => {
  const events = [];
  const g = mk({ log: (e) => events.push(e) });
  const c = await page(g);
  const data = await (await send(g, "/.abhi/verify", { "user-agent": UA }, forge(c, { box: right(c) }))).json();
  assert.notEqual(data.ok, true);
  assert.equal(data.cookie, undefined);
  assert.notEqual(events.at(-1).type, "pass");
});

test("a challenge from another release reloads the page instead of blocking the visitor", async () => {
  const g = mk();
  const c = await page(g);
  const body = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(c.t.split(".")[0], "base64url")), v: "other" })).toString("base64url");
  c.t = `${body}.${createHmac("sha256", SECRET).update(`chl.${body}`).digest().subarray(0, 24).toString("base64url")}`;
  const res = await send(g, "/.abhi/verify", API, forge(c));
  assert.equal((await res.json()).r, "binding");
  assert.equal(await g.store.get("st:203.0.113.9/32"), undefined, "no strike");
});

test("no challenge is easier than the others: each uses every layout rule", () => {
  const seen = new Set();
  for (let i = 0; i < 500; i++) {
    const { tree, boxes } = createProbe(createHash("sha256").update(`rules ${i}`).digest());
    const css = JSON.stringify(tree);
    for (const rule of ["display:flex", "display:grid", "display:inline-block", "float:", "margin-block-end:auto|margin-(?:block|top|left|right)", "position:absolute;(?:left|right|top|bottom|width|height)"]) {
      assert.match(css, new RegExp(rule), `${i}: ${rule}`);
    }
    assert.equal(css.match(/box-sizing/g).length, 6, "one container per rule");
    assert.equal(asked(tree), boxes.length);
    assert.ok(boxes.every(Number.isFinite));
    assert.doesNotMatch(css, /NaN|undefined|Infinity|null/);
    seen.add(css);
  }
  assert.equal(seen.size, 500);
});

// Verified against Firefox 162 and Brave (Chromium). Re-measure with scripts/probe.mjs after probe changes.
const MEASURED = [
  [-10.719128913574565,475.7109564691174,210.43825782714913,233.57808706176525,37.14372088789437,486.7955263892726,34.5503746432427,46.12427060704181,66.86261469438506,492.4127014814625,31.382221213182262,44.82613041039133,91.87528607727093,491.26878719758906,36.6827534722715,46.895893085649504,130.46552506386678,495.3781128134438,44.454750458453645,43.584073650217476,279.93414165023546,450.6713758478397,553.1317166995291,378.65724830432055,349.0462858626304,460.44568108555035,171.36565492206603,178.2429289943189,400.22039778516864,498.04039607134285,26.50546803764297,31.069477194683543,423.5401348112303,471.03994917391617,49.16120228108775,60.790047530533684,429.24169306681773,548.9195019666419,47.72290135478613,50.661373003839685,350.3951927214639,501.5589668550245,35.71175734918182,57.34391034008655,486.9580032546985,538.0773096273282,142.27316422031492,107.26158712520908,523.6818886243173,565.2951163334167,30.712806791174216,30.13421744716493,567.4743987485178,542.5324056910008,19.44087189540278,19.10462540092408,340.371825305545,496.5580565230317,274.5430206991709,224.52648199187672,351.12067946255763,564.6259700428999,44.10300642839195,28.688789139802907,473.25489800168526,500.0114408904775,104.30826596082596,73.9258950192991,408.81710081140227,535.7099148777307,72.21124095573788,42.72317309930679,357.6949060938143,581.7899905241128,47.71739551014639,36.033366484140856,825.2895127311401,581.2906557135702,180.42097453771976,220.41868857285954],
  [119.54194487502048,427.6641774918513,590.1161102499591,359.17164501629736,396.9223157472703,467.94678122561027,166.2873708705855,67.69447936199072,524.2386358788407,468.37792708882023,18.32028186798118,31.04020085765353,522.261812600264,455.5911082886837,26.20323836754835,16.63249393178944,497.70098193821457,444.84263731958896,33.58599868179033,32.32622387683705,482.4296849299433,456.74171558082367,22.403601939980604,23.83132205833209,239.2693682203232,461.31751442875395,187.0225892410187,71.78549291017225,338.4853064847066,494.3971423450252,26.78093621934039,16.334379154854446,302.1717132934631,482.62377163918035,40.38278128299959,18.355932560087297,255.74058086662637,478.2526429986741,55.46198908274681,32.88731474173426,273.80229417844663,464.48620832911575,45.829075316442584,17.154246547953278,300.7121971559339,517.9991755191413,193.5836404405306,54.788535568684324,211.70808349484193,520.1507225249885,103.42609997836885,52.052416768197986,201.01434075989104,526.4641305270266,19.21757909306811,30.560111386512745,237.75689997398112,531.0922996077927,14.535312157562572,13.403395674747685,281.78438043171633,526.4793166110535,13.214048043917728,18.774449476250197,288.05490514186545,523.4010574677677,24.461609815600923,29.684564206749315,738.801294886612,55.5596175861956,453.5974102267761,303.3807648276088,833.4366839549216,148.06806666411939,121.20133301577994,95.44580702079878,786.5600719762801,120.90125376111814,125.24591992938872,125.18596180708812,913.0970743050938,76.8423798282945,109.59539556135542,101.00200885441018,647.3728181316632,439.53436231802533,366.4543637366737,335.4312753639493],
  [607.113354177636,204.80529064821462,366.77329164472803,241.38941870357075,571.2348119221622,228.23702878598618,125.65757441193148,60.36331749462903,546.376747944364,214.15314682202145,23.235202824604812,13.439322354180888,581.6202401324513,222.6595779427114,71.93839130159517,35.15369487019899,546.0837319809789,222.8925611299575,10.932065777095204,7.969353974367209,557.7990053810763,226.6990842044026,71.78138343286639,32.15780626593528,694.2262402997542,223.3310779980346,139.27203620479486,54.10561413874828,764.7693598801382,235.41826881980754,20.413080223703673,7.063178742194424,731.8840658548601,234.95971149429928,28.210819302251586,5.943437465874808,698.0029218815233,232.42341572331168,34.16274800662734,5.773940651278367,697.7657245884208,234.1150317622808,55.03266730400617,14.474688536742235,857.0040496330358,222.1029580215349,59.05576311174502,62.00294897790229,809.1179555579614,269.8265291912121,52.207975784607336,65.1972818558271,608.6108891885008,440.5312089309972,393.77822162299844,109.93758213800561,946.705417849405,460.01866118782215,52.91271140375147,44.90277051484594,855.227393314652,483.4765340714155,68.72021615849962,31.60791309768408,762.1182502474436,477.93461224768237,72.58893186586216,50.97633112204601,607.3232820366887,22.577304866308083,396.3534359266225,145.84539026738383,657.2404632673342,90.74554687021865,118.49859296101579,25.967078514206037,650.8016526783127,90.92456379568667,165.3841033232275,29.245632780179932,716.670986064695,58.52138673259028,120.55419537842522,29.833104382857904],
];
test("the server expects what a browser measures", () => {
  MEASURED.forEach((boxes, i) => {
    assert.equal(wrongBoxes(createProbe(createHash("sha256").update(`fixture ${i}`).digest()).boxes, boxes), 0, `fixture ${i}`);
  });
});

const IP = "203.0.113.9", ELSEWHERE = "198.51.100.77";
const passed = async (g) => {
  const c = await page(g);
  return (await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).headers.get("set-cookie").split(";")[0];
};
const formToken = async (g) => {
  const c = (await (await send(g, "/.abhi/challenge", API, {})).json()).challenge;
  return (await (await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).json()).token;
};

test("a form token only works for whoever solved it, given the request", async () => {
  const g = mk(), token = await formToken(g);
  const form = (headers) => new Request(`${ORIGIN}/signup`, { method: "POST", headers: { ...API, ...headers }, body: "x" });
  assert.deepEqual(await g.validate(token, form(), { ip: ELSEWHERE }), { ok: false, binding: true });
  assert.deepEqual(await g.validate(token, form({ "user-agent": "curl/8" }), { ip: IP }), { ok: false, binding: true });
  assert.equal((await g.validate(token, form(), { ip: IP })).ok, true, "and wasn't used up by the others");
  const req = { method: "POST", url: "/signup", headers: { host: "site.test", "user-agent": UA }, socket: { remoteAddress: IP } };
  assert.equal((await g.validate(await formToken(g), req)).ok, true, "Node's req");
  assert.equal((await g.validate(await formToken(g))).ok, true, "without a request, as before");
});

test("a pass copied into an HTTP library is refused", async () => {
  const g = mk(), cookie = await passed(g);
  const without = (name) => Object.fromEntries(Object.entries(BROWSER).filter(([k]) => !k.startsWith(name)));
  assert.equal(await send(g, "/", { ...BROWSER, cookie }), null);
  assert.notEqual(await send(g, "/", { "user-agent": UA, accept: "*/*", "accept-encoding": "gzip, deflate", cookie }), null, "python-requests");
  assert.notEqual(await send(g, "/", { ...without("sec-fetch"), cookie }), null);
  assert.notEqual(await send(g, "/", { ...without("accept-language"), cookie }), null);
  // What Chrome 150 sends for a download and for a WebSocket.
  assert.equal(await send(g, "/f.zip", { ...without("sec-ch"), accept: "", cookie }), null);
  assert.equal(await send(g, "/ws", { ...without("sec-"), upgrade: "websocket", cookie }), null);
});

test("a pass from a browser that never sent those headers still works", async () => {
  const g = mk(), old = Object.fromEntries(Object.entries(BROWSER).filter(([k]) => !k.startsWith("sec-fetch")));
  const c = JSON.parse(/id="abhi-d">(.*?)<\/script>/.exec(await (await send(g, "/", old)).text())[1]);
  const res = await send(g, "/.abhi/verify", { ...old, origin: ORIGIN }, forge(c, { box: right(c) }));
  const { retry } = await res.json(); // no fetch metadata from a new Chrome is suspicious, so one harder puzzle
  const cookie = (retry ? await send(g, "/.abhi/verify", { ...old, origin: ORIGIN }, forge(retry, { box: right(retry) })) : res).headers.get("set-cookie").split(";")[0];
  assert.equal(await send(g, "/", { ...old, cookie }), null);
});

test("a sibling subdomain's cookie of the same name doesn't lock a visitor out", async () => {
  const g = mk(), cookie = await passed(g);
  assert.equal(await send(g, "/", { ...BROWSER, cookie: `abhi_pass=junk; abhi_pass=a.b; ${cookie}` }), null);
});

test("another site can't use up its visitors' allowances", async () => {
  const g = mk({ rateLimit: { challenges: 3 } }), away = { ...API, "sec-fetch-site": "cross-site" };
  for (let i = 0; i < 9; i++) assert.equal((await send(g, `/?${i}`, { ...away, "sec-purpose": "prefetch" })).status, 403);
  assert.equal((await send(g, "/", BROWSER)).headers.get("x-abhi"), "challenge", "prefetches");
  const h = mk(), cookie = await passed(h), api = h.api({ limit: 3 });
  const buy = (headers) => api.fetch(new Request(`${ORIGIN}/buy`, { method: "POST", headers: { ...headers, cookie }, body: "x" }), { ip: IP });
  for (let i = 0; i < 9; i++) assert.equal((await buy(away)).status, 403);
  assert.equal(await buy(API), null, "api()");
});

test("the panel limits guesses without an address, too", async () => {
  const g = mk({ panel: "correct horse battery" });
  const guess = (i) => g.fetch(new Request(`${ORIGIN}/.abhi/panel`, { headers: { ...BROWSER, authorization: `Basic ${btoa(`x:guess ${i}`)}` } }));
  for (let i = 0; i < 120; i++) assert.equal((await guess(i)).status, 401);
  assert.equal((await guess(121)).status, 429);
});

test("one network with slow reverse DNS doesn't keep real crawlers out", async (t) => {
  const { resolvePtr, resolve4 } = dns;
  t.after(() => { Object.assign(dns, { resolvePtr, resolve4 }); syncBuiltinESMExports(); });
  let release;
  const stuck = new Promise((r) => { release = () => r([]); });
  dns.resolvePtr = (name) => (name === "1.66.249.66.in-addr.arpa" ? Promise.resolve(["crawl-66-249-66-1.googlebot.com"]) : stuck);
  dns.resolve4 = async () => ["66.249.66.1"];
  syncBuiltinESMExports();
  const g = mk(), bot = { ...BROWSER, "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" };
  const flood = Array.from({ length: 60 }, (_, i) => send(g, "/", bot, null, `2001:db8:1:${i.toString(16)}::1`));
  assert.equal(await send(g, "/", bot, null, "66.249.66.1"), null);
  release();
  await Promise.all(flood);
});

test("trustProxy set too high doesn't make every visitor the proxy", async () => {
  for (const [header, hops, ip] of [["198.51.100.9", 2, "198.51.100.9"], ["198.51.100.9, 10.0.0.2", 3, "198.51.100.9"], ["6.6.6.6, 198.51.100.9, 10.0.0.2", 2, "198.51.100.9"]]) {
    const seen = [], g = mk({ trustProxy: hops, log: (e) => seen.push(e.ip) });
    await g.fetch(new Request(ORIGIN, { headers: { ...BROWSER, "x-forwarded-for": header } }), { remoteAddress: "127.0.0.1" });
    assert.deepEqual(seen, [ip], `${header} with ${hops}`);
  }
});

test("protect: a path the app reads differently than we do is still guarded", async () => {
  const g = mk({ protect: (ctx) => /^\/(?:members|@staff)\//.test(ctx.url.pathname) });
  const curl = { "user-agent": "curl/8" };
  const guarded = [
    "/members%2Fx", "/members%2fx", "/members%5Cx", "/%2Fmembers%2Fx", "/%6Dembers%2Fx", // file servers
    "/%40staff/x", "/%40staff%2Fx",
    "//h/members/x", "///h/members/x", "//h//members/x", "//h/%6Dembers/x", "//h/members%2Fx", // new URL(req.url, base)
  ];
  for (const path of guarded) assert.equal((await send(g, path, curl))?.status, 403, path);
  for (const path of ["/", "/blog/a%2Fb", "//cdn/x", "/caf%C3%A9", "/100%25", "/%FF", "/a%3Fb%23c", "/%2Fblog"]) assert.equal(await send(g, path, curl), null, path);
  // Node hands us the raw target, which is what the app sees too.
  const passes = (url) => new Promise((resolve) => {
    const req = { method: "GET", url, headers: { host: "site.test", ...curl }, socket: { remoteAddress: "203.0.113.9" }, complete: true };
    g.node()(req, { req, writeHead() {}, end: () => resolve(false) }, () => resolve(true));
  });
  assert.equal(await passes("//h/members/x"), false);
  assert.equal(await passes("/members%2Fx"), false);
  assert.equal(await passes("/open"), true);
});

test("an old challenge isn't an endless supply of new ones, nor a way past the waiting line", async (t) => {
  let now = 2_000_000_000_000;
  t.mock.method(Date, "now", () => now);
  const g = mk({ shield: { maxNewPerSecond: 1 } });
  const late = async (c) => send(g, "/.abhi/verify", API, { t: c.t, n: [], g: "" });
  const a = await page(g);
  now += 1000;
  const b = await page(g);
  now += 301_000;
  await send(g, "/", BROWSER, null, "198.51.100.1"); // this second's only place
  const shed = await late(a);
  assert.equal(shed.status, 503);
  now += 6000;
  const cookie = shed.headers.get("set-cookie").split(";")[0];
  await send(g, "/", BROWSER, null, "198.51.100.1");
  assert.equal((await send(g, "/.abhi/verify", { ...API, cookie }, { t: a.t, n: [], g: "" })).status, 410, "whoever waited gets one, with the same answer");
  now += 1000;
  assert.equal((await late(a)).status, 409, "once");
  now += 600_000;
  const old = await late(b);
  assert.equal(old.status, 403);
  assert.equal((await old.json()).r, "binding", "too old: the page reloads");
});

test("a spent challenge stays spent on a server whose clock runs behind", async (t) => {
  let now = 2_000_000_000_000;
  t.mock.method(Date, "now", () => now);
  const seen = [], store = { get: async () => undefined, set: async () => {}, incr: async () => 1, add: async (key, ttl) => { seen.push([key, ttl]); return true; } };
  const g = mk({ store }), c = await page(g);
  now += 299_000;
  await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }));
  const [[key, ttl]] = seen;
  assert.equal(key, `sp:${idOf(c)}`);
  assert.ok(ttl >= 1000 + 30_000, `kept for ${ttl} ms`);
});

test("claiming plain HTTP in X-Forwarded-Proto doesn't switch off the HTTPS header checks", async () => {
  const seen = [], g = mk({ trustProxy: 1, log: (e) => seen.push(e.reasons) });
  const headers = { "user-agent": UA, accept: "text/html", "accept-language": "en", "accept-encoding": "gzip", "x-forwarded-for": IP };
  for (const proto of ["https", "http, https", "http"]) await g.fetch(new Request("http://site.test/", { headers: { ...headers, "x-forwarded-proto": proto } }));
  const missing = ["hdr:no-fetch-metadata", "hdr:no-client-hints"];
  assert.deepEqual(seen, [missing, missing, []]);
});

test("a browser that can't answer two of the checks gets a harder puzzle", async () => {
  const g = mk(), attempt = async (extra) => {
    const c = await page(g);
    return (await send(g, "/.abhi/verify", API, forge(c, { box: right(c), ev: 0, ...extra }))).json();
  };
  assert.equal((await attempt({ csp: null })).ok, true, "a slow device");
  assert.equal((await attempt({ wua: undefined })).ok, true, "workers switched off");
  assert.ok((await attempt({ csp: null, wua: undefined })).retry, "jsdom has neither");
  const { challenge } = await (await send(g, "/.abhi/challenge", API, {})).json();
  const form = await send(g, "/.abhi/verify", API, forge(challenge, { box: right(challenge), ev: 0, csp: null, wua: undefined }));
  assert.equal((await form.json()).ok, true, "a form's page may have a policy against both");
});

test("isVerified: a network blocked after it got a pass is out, as it is for pages", async () => {
  const cookie = await passed(mk());
  const g = mk({ ranges: { block: ["203.0.113.0/24"] } }), socket = { ...BROWSER, cookie, upgrade: "websocket" };
  assert.equal((await send(g, "/", socket)).status, 403);
  assert.equal(await g.isVerified(new Request(`${ORIGIN}/ws`, { headers: socket }), { ip: IP }), false);
  assert.equal(await mk().isVerified(new Request(`${ORIGIN}/ws`, { headers: socket }), { ip: IP }), true);
});

test("a limit of 0 is refused instead of meaning no limit", () => {
  assert.throws(() => mk({ passLimit: 0 }), /passLimit/);
  assert.throws(() => mk({ rateLimit: { windowMs: 0 } }), /windowMs/);
  mk({ passLimit: false });
});

test("scores: findings can be made to block, or be ignored", async () => {
  const attempt = async (scores, extra) => {
    const g = mk({ scores }), c = await page(g);
    return (await send(g, "/.abhi/verify", API, forge(c, { box: right(c), ev: 0, ...extra }))).json();
  };
  assert.ok((await attempt({}, { cdp: true })).retry, "a debugger: one harder puzzle");
  assert.equal((await attempt({ "sig:devtools-protocol": "block" }, { cdp: true })).r, "blocked");
  assert.equal((await attempt({ "sig:layout": 0 }, { box: null })).ok, true);
  assert.equal((await attempt({ "sig:tampered-language": 70 }, { tamp: ["language"] })).r, "blocked");
  assert.throws(() => mk({ scores: { "sig:devtool-protocol": "block" } }), /unknown scores/);
  assert.throws(() => mk({ scores: { "sig:layout": NaN } }), /must be a number/);
});
