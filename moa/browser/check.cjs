// Offline browser fixture for the Moa welcome page. No configurable URL or account.
"use strict";
const { chromium } = require("playwright-core");
const { readFileSync } = require("node:fs");
const { createHash } = require("node:crypto");

const origin = "http://127.0.0.1:18766";
const server = "MOA_FIXTURE_ONLY_002_END";
const unknown = "MOA_FIXTURE_ONLY_003_END";
let progress = "start";
const variants = [
  "base", "ssr", "initial", "api", "local", "session", "cache", "errors",
  "analytics", "unknown", "unavailable", "mixed",
];

function requireCheck(condition) {
  if (!condition) throw new Error("incomplete");
}

function refs(text) {
  return [...new Set([...text.matchAll(/MOA_FIXTURE_ONLY_([0-9]{3})_END/g)]
    .map(match => "sample-" + Number(match[1])))].sort();
}

function inputs(source, variant, failure) {
  let markup = source.html;
  if (variant === "ssr") markup = markup.replace("</main>", "<span>" + server + "</span></main>");
  if (variant === "initial") {
    markup = markup.replace(/(id="moa-initial" type="application\/json">){/,
      '$1{"note":"' + server + '",');
  }
  const data = JSON.parse(source.api);
  if (variant === "api") data.note = server;
  if (variant === "unknown") data.note = unknown;
  return new Map([
    ["/", { contentType: "text/html; charset=utf-8", body: markup,
      headers: { "Content-Security-Policy": source.policy } }],
    ["/assets/main.js", { contentType: "text/javascript; charset=utf-8", body: source.main }],
    ["/assets/chunk.js", { contentType: "text/javascript; charset=utf-8", body: source.chunk }],
    ["/guide.json", { contentType: "application/json",
      status: failure ? 503 : 200,
      body: failure ? "{}" : data.note ? JSON.stringify(data) : source.api }],
  ]);
}

async function exercise(browser, source, variant, failure) {
  const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
  try {
    const responses = inputs(source, variant, failure);
    const remaining = new Set(responses.keys());
    let unexpected = false;
    await context.route("**/*", async route => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() !== "GET" || request.url() !== origin + url.pathname ||
          !remaining.delete(url.pathname)) {
        unexpected = true;
        return route.abort();
      }
      return route.fulfill(responses.get(url.pathname));
    });
    const page = await context.newPage();
    progress = variant + "-load";
    page.setDefaultTimeout(4500);
    page.on("pageerror", () => { unexpected = true; });
    const documentResponse = await page.goto(origin + "/");
    requireCheck(documentResponse.ok());
    const markup = await documentResponse.text();
    const initial = await page.locator("#moa-initial").textContent();
    requireCheck(JSON.parse(initial).version === 1);
    // Count embedded JSON once. The surrounding SSR markup is a separate surface.
    const tag = '<script id="moa-initial" type="application/json">' + initial + '</script>';
    requireCheck(markup.split(tag).length === 2);
    const ssr = markup.replace(tag, "");

    progress = variant + "-setup";
    await page.evaluate(async ({ variant, server }) => {
      window.moaEvents = { analytics: [], errors: [] };
      for (const name of Object.keys(window.moaEvents)) {
        document.addEventListener("moa:" + name, e => {
          window.moaEvents[name].push(JSON.stringify(e.detail));
        });
      }
      if (variant === "local") localStorage.setItem("demo", server);
      if (variant === "session") sessionStorage.setItem("demo", server);
      if (variant === "cache") {
        const box = await caches.open("moa-demo");
        await box.put("/guide.json", new Response(server));
      }
      if (variant === "mixed" || variant === "unavailable") {
        Object.defineProperty(window, "caches", { value: undefined });
      }
    }, { variant, server });

    progress = variant + "-guide";
    const payload = page.waitForResponse(origin + "/guide.json");
    await page.locator("#demo-guide summary").click();
    const api = await payload;
    requireCheck(api.status() === (failure ? 503 : 200));
    const kind = failure ? "errors" : "analytics";
    await page.waitForFunction(name => window.moaEvents[name].length === 1, kind);
    const ready = await page.locator("#demo-guide").getAttribute("data-ready");
    requireCheck(failure ? ready === null : ready === "true");
    progress = variant + "-read";
    const readings = await page.evaluate(async ({ kind, variant, server }) => {
      const seen = window.moaEvents;
      if (variant === kind || (variant === "mixed" && kind === "analytics")) {
        document.dispatchEvent(new CustomEvent("moa:" + kind, { detail: { note: server } }));
      }
      const result = { events: seen };
      try {
        result.storage = JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]);
      } catch { /* omit unavailable evidence */ }
      try {
        const content = [];
        for (const name of await caches.keys()) {
          content.push(name);
          const box = await caches.open(name);
          for (const key of await box.keys()) {
            const item = await box.match(key);
            content.push(key.url, await item.text());
          }
        }
        result.cache = JSON.stringify(content);
      } catch { /* omit unavailable evidence */ }
      return result;
    }, { kind, variant, server });
    requireCheck(!unexpected && remaining.size === 0 && page.url() === origin + "/");
    requireCheck(JSON.parse(readings.events[kind][0]).event ===
      (failure ? "guide_unavailable" : "guide_open"));
    const result = { ssr: refs(ssr), initial: refs(initial), api: refs(await api.text()) };
    for (const name of ["storage", "cache"]) {
      if (name in readings) result[name] = refs(readings[name]);
    }
    for (const name of ["analytics", "errors"]) {
      if (readings.events[name].length) result[name] = refs(readings.events[name].join("\n"));
    }
    return result;
  } finally {
    await context.close();
  }
}

async function main() {
  const raw = readFileSync(0);
  const source = JSON.parse(raw);
  const browser = await chromium.launch({ headless: true, timeout: 15000 });
  try {
    const cases = {};
    for (const variant of variants) {
      const success = await exercise(browser, source, variant, false);
      const failure = await exercise(browser, source, variant, true);
      const web = {};
      for (const key of new Set([...Object.keys(success), ...Object.keys(failure)])) {
        const found = [...new Set([...(success[key] || []), ...(failure[key] || [])])].sort();
        // Empty reads count only if both pages were observed. Preserve any confirmed finding.
        if (found.length || (key in success && key in failure) || key === "errors" || key === "analytics") {
          web[key] = found;
        }
      }
      cases[variant] = web;
    }
    process.stdout.write(JSON.stringify({
      receipt: createHash("sha256").update(raw).digest("hex"), cases,
    }));
  } finally {
    await browser.close();
  }
}

// Never forward browser traces, page bodies, or DOM text to test logs.
main().catch(() => {
  process.stderr.write("moa-stage:" + progress);
  process.exitCode = 1;
});
