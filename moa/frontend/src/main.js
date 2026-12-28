const guideId = "__MOA_GUIDE_ID__";
const guide = document.querySelector("#demo-guide");
const initial = JSON.parse(document.querySelector("#moa-initial").textContent);

guide.addEventListener("toggle", async () => {
  if (!guide.open || guide.dataset.ready) return;
  const text = guide.querySelector("p");
  try {
    const [{ readGuide }, response] = await Promise.all([
      import("./chunk.js"),
      fetch("/guide.json", { credentials: "omit", cache: "no-store" }),
    ]);
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (data.version !== initial.version || data.guide !== guideId) throw new Error();
    text.textContent = readGuide(data.guide);
    guide.dataset.ready = "true";
    // Local demo events only. No remote collector or user data.
    document.dispatchEvent(new CustomEvent("moa:analytics", { detail: { event: "guide_open" } }));
  } catch {
    text.textContent = "안내를 불러오지 못했어요. 접었다가 다시 열어 주세요.";
    document.dispatchEvent(new CustomEvent("moa:errors", { detail: { event: "guide_unavailable" } }));
  }
});
