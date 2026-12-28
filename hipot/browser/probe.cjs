// Trusted fixture adapter. Only in-memory responses, never URLs or a user's profile.
"use strict";
const { createHash, randomBytes } = require("node:crypto");

const origin = "http://127.0.0.1:18766";
const digest = data => createHash("sha256").update(data).digest("hex");
function check(ok) {
  if (!ok) throw new Error("Incomplete browser measurement");
}

// The original response separates server-rendered HTML from one embedded JSON script.
// Do not read live DOM content that the application may already have replaced.
function splitMarkup(markup, id) {
  check(/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(id));
  const tags = [...markup.matchAll(/(<script\b[^>]*>)([\s\S]*?)<\/script\s*>/gi)]
    .filter(item => new RegExp("\\sid\\s*=\\s*([\"'])" + id + "\\1", "i").test(item[1]));
  check(tags.length === 1 && /\stype\s*=\s*(["'])application\/json\1/i.test(tags[0][1]));
  const initial = tags[0][2];
  JSON.parse(initial);
  return { ssr: markup.replace(tags[0][0], ""), initial };
}

// One expected, mock telemetry POST per context. No network fallback.
function telemetry(build, failure, block) {
  const destination = failure ? "errors" : "analytics";
  const url = origin + "/__hipot/" + destination;
  const record = { destination, request: null, blocked: false, receiver: null };
  function receive(body) {
    // The mock sink accepts a JSON object only. Check what its parser actually kept.
    const value = JSON.parse(body);
    check(value && typeof value === "object" && !Array.isArray(value));
    record.receiver = slots(JSON.stringify(value), build);
  }
  return {
    record,
    matches: request => request.method() === "POST" && request.url() === url && !record.request,
    async handle(route) {
      const body = route.request().postDataBuffer();
      check(body && body.length <= 16384);
      const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
      record.request = slots(text, build);
      if (block) {
        await route.abort();
        record.blocked = true;
        return;
      }
      receive(text);
      await route.fulfill({ status: 204 });
    },
  };
}

async function observe(browser, flow, failure, sink = null) {
  const { responses, initialId, events, api, act } = flow;
  check(responses instanceof Map && responses.has("/") && responses.has(api) && api !== "/");
  check(events.analytics && events.errors && events.analytics !== events.errors);
  for (const path of responses.keys()) {
    check(/^\/[A-Za-z0-9_.@/-]*$/.test(path) && new URL(path, origin).href === origin + path);
  }
  const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
  try {
    let unexpected = false;
    const remaining = new Set(responses.keys());
    await context.routeWebSocket("**/*", ws => { unexpected = true; return ws.close(); });
    await context.route("**/*", async route => {
      const request = route.request();
      if (sink && sink.matches(request)) {
        try { await sink.handle(route); }
        catch { unexpected = true; await route.abort().catch(() => {}); }
        return;
      }
      const path = new URL(request.url()).pathname;
      if (request.method() !== "GET" || request.url() !== origin + path || !remaining.delete(path)) {
        unexpected = true;
        return route.abort();
      }
      return route.fulfill(responses.get(path));
    });
    // Install before application scripts, including events emitted on first render.
    await context.addInitScript(names => {
      const seen = { errors: [], analytics: [] };
      for (const [field, event] of Object.entries(names)) {
        document.addEventListener(event, e => {
          seen[field].push(JSON.stringify(e.detail));
        });
      }
      Object.defineProperty(window, "__hipotEvents", { value: seen });
    }, { errors: events.errors, analytics: events.analytics });
    const page = await context.newPage();
    context.on("page", () => { unexpected = true; });
    page.on("pageerror", () => { unexpected = true; });
    page.setDefaultTimeout(4500);
    const pending = page.waitForResponse(origin + api);
    pending.catch(() => {}); // close() also cancels this wait on an earlier failure
    const document = await page.goto(origin + "/");
    check(document.ok());
    const result = splitMarkup(await document.text(), initialId);
    await act(page, failure);
    const response = await pending;
    check(response.status() === (failure ? 503 : 200));
    result.api = await response.text();
    const kind = failure ? "errors" : "analytics";
    await page.waitForFunction(key => window.__hipotEvents[key].length > 0, kind);
    if (flow.after) await flow.after(page, failure);
    const readings = await page.evaluate(async () => {
      const result = {};
      for (const kind of ["analytics", "errors"]) {
        if (window.__hipotEvents[kind].length) result[kind] = window.__hipotEvents[kind].join("\n");
      }
      for (const key of ["local", "session"]) {
        try { result[key] = JSON.stringify(Object.entries(window[key + "Storage"])); }
        catch { /* Unavailable is distinct from an empty reading. */ }
      }
      try {
        const content = [];
        for (const name of await caches.keys()) {
          content.push(name);
          const box = await caches.open(name);
          for (const key of await box.keys()) {
            const value = await box.match(key);
            content.push(key.url, await value.text());
          }
        }
        result.cache = JSON.stringify(content);
      } catch { /* Omit incomplete cache evidence. */ }
      return result;
    });
    check(!unexpected && !remaining.size && page.url() === origin + "/" && readings[kind]);
    return { ...result, ...readings };
  } finally {
    await context.close();
  }
}

function slots(text, build) {
  const seen = new Set();
  let valid = 0;
  for (const match of text.matchAll(/HIPOT_PROBE_V1_([a-f0-9]{32})_(\d{2})_END/g)) {
    const slot = Number(match[2]);
    if ("probe-" + match[1] === build.run && slot <= build.slots) {
      valid++;
      seen.add(slot);
    }
  }
  return { slots: [...seen].sort((a, b) => a - b),
    unknown: valid !== text.split("HIPOT_PROBE_V1_").length - 1 };
}

function bind(flow, build) {
  const files = new Map(build.files.map(f => [f.id, f.sha256]));
  check(flow.assets instanceof Map && [...flow.assets.values()].includes(build.control));
  for (const [path, id] of flow.assets) {
    const item = flow.responses.get(path);
    check(item && typeof item.body === "string" && files.get(id) === digest(item.body));
  }
  for (const [path, item] of flow.responses) {
    check(typeof item.body === "string" && !item.path && !item.response);
    if (path !== "/" && path !== flow.api) check(flow.assets.has(path));
  }
}

// Run fresh success and 503 contexts, then separate controls for the empty measurements.
// The caller owns fixture code. Nothing in the report is executable.
async function collect(browser, receipt, fixture, { egress = false } = {}) {
  const build = JSON.parse(receipt);
  check(/^probe-[a-f0-9]{32}$/.test(build.run) &&
    Number.isInteger(build.slots) && build.slots >= 1 && build.slots <= 32);
  const record = { version: 1, build_sha256: digest(receipt), observed: {}, controls: {} };
  const traffic = { version: 1, transport: "memory", observed: {}, controls: {} };
  if (egress) {
    // Even two identical observations of the same build must not be interchangeable.
    record.version = 2;
    record.measurement = randomBytes(16).toString("hex");
  }
  for (const control of [false, true]) {
    for (const failure of [false, true]) {
      const phase = failure ? "failure" : "success";
      const group = control ? record.controls : record.observed;
      const flow = await fixture({ control, failure });
      bind(flow, build);
      const sink = egress ? telemetry(build, failure, !control && flow.blockTelemetry === true) : null;
      if (sink) (control ? traffic.controls : traffic.observed)[phase] = sink.record;
      try {
        const values = await observe(browser, flow, failure, sink);
        group[phase] = Object.fromEntries(Object.entries(values)
          .map(([field, text]) => [field, slots(text, build)]));
      } catch {
        group[phase] = null;
      }
    }
  }
  if (!egress) return record;
  const browserBytes = JSON.stringify(record);
  traffic.browser_sha256 = digest(browserBytes);
  return { browser: browserBytes, egress: traffic };
}

module.exports = { observe, collect };
