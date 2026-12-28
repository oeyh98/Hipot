// Reference integration for the synthetic Moa build. Only fixed in-memory fixtures.
"use strict";
const { chromium } = require("./node_modules/playwright-core");
const { readFileSync } = require("node:fs");
const { collect } = require("../../guard/browser/probe.cjs");

function fixture(data, variant, { control, failure }) {
  const build = JSON.parse(data.receipt);
  const marker = number => "GUARD_PROBE_V1_" + build.run.slice(6) + "_0" + number + "_END";
  const guide = marker(0);
  const mix = !control && variant === "mixed";
  const blocked = !control && failure && variant === "blocked";
  const missing = control && failure && variant === "missing";
  const api = { version: 1, guide };
  if (!control && failure && variant === "api") api.note = marker(1);
  const initial = JSON.stringify({ version: 1, label: control ? guide : "Welcome" });
  const html = '<!doctype html><details id="demo-guide"><summary>' + (control ? guide : "open") +
    '</summary><p></p></details><script id="moa-initial" type="application/json">' + initial +
    '</script><script type="module" src="/assets/main.js"></script>';
  return {
    responses: new Map([
      ["/", { contentType: "text/html", body: html }],
      ["/assets/main.js", { contentType: "text/javascript", body: data.main }],
      ["/assets/chunk.js", { contentType: "text/javascript", body: data.chunk }],
      ["/guide.json", { contentType: "application/json", body: JSON.stringify(api),
        status: failure ? 503 : 200 }],
    ]),
    assets: new Map([["/assets/main.js", "main.js"], ["/assets/chunk.js", "chunk.js"]]),
    initialId: "moa-initial",
    events: { analytics: "moa:analytics", errors: "moa:errors" },
    api: "/guide.json",
    blockTelemetry: blocked,
    async act(page) {
      // Test-only event adapter. The interactive Moa app has no telemetry endpoint.
      const detail = control ? guide : blocked ? marker(2) : api.note || guide;
      if (!missing) {
        await page.evaluate(({ failure, detail }) => {
          const key = failure ? "errors" : "analytics";
          document.addEventListener("moa:" + key, event => {
            window.__delivery = fetch("/__guard/" + key, {
              method: "POST", credentials: "omit", headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ event: event.detail.event, detail }),
            }).then(() => true, () => false);
          }, { once: true });
        }, { failure, detail });
      }
      if (control) {
        await page.evaluate(async value => {
          localStorage.setItem("test", value);
          sessionStorage.setItem("test", value);
          const cache = await caches.open("test");
          await cache.put("/guide.json", new Response(value));
        }, guide);
      }
      if (mix) {
        await page.evaluate(value => {
          Object.defineProperty(window, "caches", { value: undefined });
          sessionStorage.setItem("test", value);
        }, marker(2));
      }
      if (!control && !failure && variant === "extra") {
        await page.evaluate(() => fetch("/unlisted").catch(() => {}));
      }
      await page.locator("#demo-guide summary").click();
    },
    async after(page) {
      if (!missing && await page.evaluate(() => window.__delivery) !== !blocked) throw new Error();
      if (!control) return;
      await page.evaluate(({ name, value }) => {
        document.dispatchEvent(new CustomEvent(name, { detail: { value } }));
      }, { name: failure ? "moa:errors" : "moa:analytics", value: guide });
    },
  };
}

async function checkReport(browser, html, expected) {
  for (const width of [375, 1000]) {
    const page = await browser.newPage({
      offline: true, javaScriptEnabled: false, viewport: { width, height: 820 },
    });
    try {
      await page.setContent(html);
      const text = await page.locator("body").innerText();
      const fits = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
      if (!fits || !expected.every(label => text.includes(label))) throw new Error("Report rendering");
    } finally {
      await page.close();
    }
  }
}

async function main() {
  const data = JSON.parse(readFileSync(0));
  const browser = await chromium.launch({ headless: true, timeout: 15000 });
  try {
    await checkReport(browser, data.previews.recovery,
      ["수집 확인 158초", "누락 4건", "보충 3건", "잔여 1건", "복구 가능 여부 미확인"]);
    await checkReport(browser, data.previews.revocation,
      ["취소 기록과 재사용 차단 확인", "대상 2번 회수 후 접근 허용", "별도 권한으로 회수 전후 접근 성공"]);
    await checkReport(browser, data.previews.suspension,
      ["파일 일괄 공유 중지", "중지 대상 링크 2개 · 전체 차단 1개 · 열람 가능 1개 · 미확인 0개",
        "링크 2번 · 미리보기 중지 후 열람 허용", "링크 3번 · 원본 정상 열람 차단",
        "소유자 열람 유지", "대상 7건 · 유지 7건 · 차단 0건 · 미확인 0건"]);
    await checkReport(browser, data.previews.grants,
      ["외부 연동 신규 권한 경보", "신규 권한 2건 · 감사 기록 일치",
        "기한 30초 · 경보 4초 · 담당자 수신 42초 · 담당자 수신 기한 초과",
        "경보 내용 일치 1건 · 누락 1건 · 잘못 표시 1건", "누락된 시험 권한 2번 · 두 권한의 차이 · 고객사"]);
    await checkReport(browser, data.previews.restoration,
      ["파일 일괄 공유 중지와 접근 정책 복원", "파일 3개 · 일치 2개 · 불일치 1개 · 미확인 0개",
        "파일 1번 · 미승인 열람자 포함", "파일 1번 · 승인 열람자 누락",
        "링크 2번 · 미리보기 복원 후 열람 허용", "링크 1번 · 다운로드본 복원 후 정상 열람 차단",
        "복원 후 무관한 파일 공유", "대상 2건 · 열람 성공 2건 · 차단 0건 · 미확인 0건"]);
    await checkReport(browser, data.previews.downloads,
      ["비정상 다운로드 경보", "같은 파일 반복 다운로드", "시험 시작 65초 후 최초 초과 · 전송 3회 · 파일 1개",
        "기한 30초 · 경보 4초 · 담당자 수신 25초", "여러 파일 연속 다운로드",
        "시험 시작 70초 후 최초 초과 · 전송 4회 · 파일 3개", "경보 5초 · 담당자 수신 42초 · 담당자 수신 기한 초과"]);
    await checkReport(browser, data.previews.volume,
      ["최근 60초 동안 100행 초과 기준", "시험 시작 65초 후 최초 초과 · 4건 합계 120행",
        "기한 30초 · 경보 5초 · 담당자 수신 42초", "담당자 수신 기한 초과"]);
    await checkReport(browser, data.previews.purposes,
      ["필드 사용 목적과 승인 근거", "이메일 · 승인 번호 미확인 · 전달 확인",
        "승인 목적 연락 · 검토 목적 이용 분석", "전화번호 · 불필요한 필드 허용 · 이번 응답 미포함"]);
    await checkReport(browser, data.previews.exposure,
      ["과거 영향 대상 집계", "전체 경로 중복 제거 9명", "수정본 전달 필드 재검사",
        "API 응답 · 기존 노출 필드 1개 제거 · 필수 필드 유지", "분석 이벤트 · 기존 노출 필드 1개 잔존"]);
    await checkReport(browser, data.previews.noise,
      ["기한 내 수신", "오경보 없음", "사용자별 최대 70행 · 합산 시 최대 130행",
        "오경보 확인 · 경보 발생 24초", "담당자 수신 관찰 49초 · 기한 전 종료"]);
    await checkReport(browser, data.previews.exports,
      ["관리자 승인 기준 1회 100행", "관리자 100행 요청 · 파일 발급 · 100행 전달",
        "관리자 101행 요청 거부 기록 · 파일 발급 · 1행 전달", "회원 1행 요청 거부(권한 없음) · 파일 미발급 · 0행 전달"]);
    await checkReport(browser, data.previews.admin,
      ["다중 인증 필수 승인 → 필수 적용", "로그인·관리자 세션 발급·기능 접근 성공",
        "다중 인증 미충족 상태에서 관리자 세션 발급·관리자 기능 접근 허용", "통합 로그인 미충족 시 관리자 세션과 기능 접근 차단 확인"]);
    await checkReport(browser, data.previews.sessions,
      ["대상 3건 · 차단 3건", "차단 2건 · 접근 허용 1건", "기기 2번 · 세션 2번 접근 허용", "전체 차단 1대 · 접근 허용 1대",
        "승인 후 새 세션으로 로그인과 정상 접근 성공", "다른 사용자의 같은 세션으로 회수 전후 접근 성공"]);
    const results = {};
    for (const variant of ["clean", "api", "mixed", "extra", "blocked", "missing"]) {
      results[variant] = await collect(browser, data.receipt, opts => fixture(data, variant, opts),
        { egress: true });
    }
    process.stdout.write(JSON.stringify(results));
  } finally {
    await browser.close();
  }
}

main().catch(() => { process.exitCode = 1; });
