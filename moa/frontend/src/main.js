const guideId = "__MOA_GUIDE_ID__";
const guide = document.querySelector("#demo-guide");

guide.addEventListener("toggle", async () => {
  if (!guide.open || guide.dataset.ready) return;
  const text = guide.querySelector("p");
  try {
    const { readGuide } = await import("./chunk.js");
    text.textContent = readGuide(guideId);
    guide.dataset.ready = "true";
  } catch {
    text.textContent = "안내를 불러오지 못했어요. 접었다가 다시 열어 주세요.";
  }
});
