// Run against the local worksheet with Moa's existing Playwright installation.
"use strict";
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("../moa/browser/node_modules/playwright-core");

const file = pathToFileURL(path.resolve(__dirname, "../outputs/hipot-first-run.html")).href;

async function exercise(browser, width) {
  const page = await browser.newPage({ viewport: { width, height: 780 }, offline: true });
  page.setDefaultTimeout(4000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("request", request => {
    if (request.url() !== file) errors.push("Unexpected request");
  });
  // Keep layout and button events on a real clock. Only the exercise clock is synthetic.
  await page.addInitScript(() => {
    window.tick = 0;
    performance.now = () => window.tick;
  });
  const at = ms => page.evaluate(t => { window.tick = t; }, ms);
  async function checkLayout() {
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  await page.goto(file);
  await checkLayout();
  assert(await page.evaluate(() =>
    [...document.querySelectorAll("aside b")].every(b => b.offsetHeight < 30)
  ));
  await at(12000);
  await page.click("#start");
  for (let i = 0; i < 3; i++) {
    assert.equal(await page.locator("article:visible").count(), 1);
    assert(await page.locator("article").nth(i).isVisible());
    assert(await page.isHidden("#result"));
    assert(!await page.isChecked("#help"));
    if (i === 0) {
      const output = await page.locator("article:visible pre").first().innerText();
      assert(output.includes("확인한 범위 2곳") && output.includes("하위 경로 포함 1곳"));
      assert(output.includes("--metadata-only --list-roots"));
    }
    if (i === 2) {
      const output = await page.locator("article:visible pre").innerText();
      assert(output.includes("설정 권한은 승인 범위 내") && output.includes("악용 여부 미확인"));
      assert(output.includes("종료 코드 0") && output.includes("배포 보류"));
    }
    await checkLayout();
    if (i === 0) {
      await page.locator("#done").scrollIntoViewIfNeeded();
      const mark = await page.locator("#mark").boundingBox();
      assert(mark.y >= 0 && mark.y + mark.height <= 780);
      await at(31000);
      await page.click("#mark");
      await page.check("#help");
    }
    assert(await page.isHidden("#mark"));
    await at([71000, 312000, 312001][i]);
    await page.click("#done");
  }
  await checkLayout();
  assert.equal(await page.innerText("#first"), "00:19");
  assert.equal(await page.innerText("#duration"), "05:01");
  assert.equal(await page.innerText("#count"), "2 / 3");
  assert.equal(await page.innerText("#timing"), "5분 안에 답하지 못한 문항 · 3번");
  await page.locator("select").first().selectOption({ index: 1 });
  const report = await page.innerText("#report");
  assert(report.includes("1번 · 답변 · 도움 받음 · 00:59 경과 · 근거까지 일치"));
  assert(!report.includes("브라우저") && !report.includes("file:"));
  await Promise.all([page.waitForEvent("load"), page.click("#reset")]);
  assert(await page.isVisible("#intro"));
  assert.equal(await page.textContent("#report"), "");
  await page.click("#start");
  await page.click("#skip");
  await page.click("#done");
  await page.click("#done");
  assert.equal(await page.innerText("#first"), "미기록");
  assert.equal(await page.innerText("#count"), "2 / 3");
  assert.equal(await page.locator("select:visible").count(), 2);
  assert((await page.innerText("#report")).includes("1번 · 미답변 · 도움 없음"));
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  assert.deepEqual(errors, []);
  await page.close();
  console.log(width, "px OK");
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    for (const width of [320, 375, 768, 1180]) await exercise(browser, width);
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
