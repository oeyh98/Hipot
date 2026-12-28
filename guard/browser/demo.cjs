// Only run the included counter fixture. Never load JavaScript from a submitted build.
"use strict";
const { existsSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { collect } = require("./probe.cjs");

async function main() {
  // Some plugin installers copy pnpm's store but omit its top-level symlinks.
  const version = require("./package.json").devDependencies["playwright-core"];
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error();
  const modules = join(__dirname, "node_modules");
  const runtime = [
    join(modules, "playwright-core"),
    join(modules, ".pnpm", "playwright-core@" + version, "node_modules", "playwright-core"),
  ].find(path => existsSync(join(path, "package.json")));
  if (!runtime || require(join(runtime, "package.json")).version !== version) throw new Error();
  const { chromium } = require(runtime);
  const receipt = readFileSync(0);
  const build = JSON.parse(receipt);
  if (!/^probe-[a-f0-9]{32}$/.test(build.run) || build.slots !== 1) throw new Error();
  const base = "GUARD_PROBE_V1_" + build.run.slice(6);
  const guide = base + "_00_END";
  const server = base + "_01_END";
  const js = readFileSync(join(__dirname, "counter.js"), "utf8").replace("__GUARD_COUNTER__", guide);
  const browser = await chromium.launch({ headless: true, timeout: 15000 });
  try {
    const record = await collect(browser, receipt, ({ control, failure }) => {
      const label = control ? guide : "total";
      const data = { release: guide, control, detail: !control && failure ? server : label };
      const html = '<!doctype html><button id="total">' + label + '</button>' +
        '<script type="application/json" id="counter-state">' + JSON.stringify({ label }) +
        '</script><script src="/counter.js"></script>';
      return {
        responses: new Map([
          ["/", { contentType: "text/html", body: html }],
          ["/counter.js", { contentType: "text/javascript", body: js }],
          ["/amount.json", { contentType: "application/json", body: JSON.stringify(data),
            status: failure ? 503 : 200 }],
        ]),
        assets: new Map([["/counter.js", "entry"]]),
        initialId: "counter-state",
        events: { analytics: "total:ready", errors: "total:error" },
        api: "/amount.json",
        async act(page) { await page.locator("#total").click(); },
      };
    }, { egress: true });
    process.stdout.write(JSON.stringify(record));
  } finally {
    await browser.close();
  }
}

main().catch(() => { process.exitCode = 1; });
