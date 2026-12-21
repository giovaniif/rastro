// Rastro browser adapter. Use a same-origin relay. Never embed write tokens.
function createRastro({ endpoint, version, routes, canSend = () => true }) {
  const id = () => globalThis.crypto?.randomUUID?.();
  const session = id();
  const queue = [];
  let sending = false,
    timer;
  function event(kind, fields = {}) {
    if (!session) return;
    queue.push({ kind, at: Date.now(), ...fields });
    if (queue.length > 80) queue.shift();
    if (!timer) timer = setTimeout(flush, 2500);
  }
  function log(level, component, message, requestId) {
    event("log", { level, component, message, requestId });
  }
  async function flush() {
    clearTimeout(timer);
    timer = null;
    if (sending || !queue.length || !canSend()) return;
    sending = true;
    const events = queue.slice(0, 32);
    try {
      const r = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        mode: "same-origin",
        redirect: "error",
        keepalive: true,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session, version, platform: "web", events }),
      });
      if (r.ok || [400, 413, 422].includes(r.status)) {
        for (const e of events) if (queue[0] === e) queue.shift();
      }
    } catch {
      /* Retry on the next app event. */
    } finally {
      sending = false;
    }
  }
  async function request(route, init = {}) {
    if (
      !session ||
      !routes.includes(route) ||
      !/^\/[a-zA-Z0-9._/-]+$/.test(route) ||
      route.startsWith("//")
    )
      return fetch(route, init);
    const requestId = id(),
      headers = new Headers(init.headers);
    headers.set("X-App-Platform", "web");
    headers.set("X-App-Version", version);
    headers.set("X-Session-ID", session);
    headers.set("X-Request-ID", requestId);
    const start = performance.now();
    let status = 0;
    try {
      const res = await fetch(route, {
        ...init,
        headers,
        mode: "same-origin",
        redirect: "error",
      });
      status = res.status;
      return res;
    } catch (error) {
      event("error", { error: "ConnectionError", requestId, route });
      throw error;
    } finally {
      event("network", {
        requestId,
        route,
        status,
        durationMs: Math.round(performance.now() - start),
      });
      log(
        !status || status >= 500 ? "error" : status >= 400 ? "warn" : "info",
        "http",
        status && status < 400 ? "request.completed" : "request.failed",
        requestId,
      );
    }
  }
  addEventListener("error", () => event("error", { error: "ScriptError" }));
  addEventListener("unhandledrejection", () =>
    event("error", { error: "UnhandledRejection" }),
  );
  addEventListener("pagehide", flush);
  event("startup", { durationMs: Math.round(performance.now()) });
  log("info", "app", "app.started");
  return { request, event, log, flush };
}
