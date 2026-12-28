// A synthetic browser-only example. It never runs outside a test context.
const release = "__GUARD_COUNTER__";
document.querySelector("#total").addEventListener("click", async () => {
  const response = await fetch("/amount.json");
  const data = await response.json();
  if (release !== data.release) throw new Error("version");
  const status = { code: response.status, detail: data.detail };
  if (data.control) {
    localStorage.setItem("counter", release);
    const cache = await caches.open("counter");
    await cache.put("/total", new Response(release));
  }
  sessionStorage.setItem("status", JSON.stringify(status));
  await fetch(response.ok ? "/__guard/analytics" : "/__guard/errors", {
    method: "POST", credentials: "omit", body: JSON.stringify(status),
    headers: { "Content-Type": "application/json" },
  });
  document.dispatchEvent(new CustomEvent(response.ok ? "total:ready" : "total:error", { detail: status }));
});
