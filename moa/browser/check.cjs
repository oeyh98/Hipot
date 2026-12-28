// Offline browser fixture for the Moa welcome page. No configurable URL or account.
"use strict";
const { chromium } = require("playwright-core");
const { readFileSync } = require("node:fs");
const { createHash } = require("node:crypto");

const { observe } = require("../../hipot/browser/probe.cjs");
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
  progress = variant + "-guide";
  const kind = failure ? "errors" : "analytics";
  const readings = await observe(browser, {
    responses: inputs(source, variant, failure),
    initialId: "moa-initial",
    events: { analytics: "moa:analytics", errors: "moa:errors" },
    api: "/guide.json",
    async act(page) {
      await page.evaluate(async ({ variant, server }) => {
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
      await page.locator("#demo-guide summary").click();
    },
    async after(page) {
      const ready = await page.locator("#demo-guide").getAttribute("data-ready");
      requireCheck(failure ? ready === null : ready === "true");
      if (variant === kind || (variant === "mixed" && kind === "analytics")) {
        await page.evaluate(({ kind, server }) => {
          document.dispatchEvent(new CustomEvent("moa:" + kind, { detail: { note: server } }));
        }, { kind, server });
      }
    },
  }, failure);
  requireCheck(JSON.parse(readings.initial).version === 1);
  requireCheck(JSON.parse(readings[kind].split("\n")[0]).event ===
    (failure ? "guide_unavailable" : "guide_open"));
  const { local, session, ...other } = readings;
  const result = Object.fromEntries(Object.entries(other).map(([key, text]) => [key, refs(text)]));
  const storage = refs([local, session].join("\n"));
  if (storage.length || (local !== undefined && session !== undefined)) result.storage = storage;
  return result;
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
