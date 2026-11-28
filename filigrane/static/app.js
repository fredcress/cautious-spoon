// filigrane – progressive enhancement only; every form also works without JS.
(function () {
  "use strict";
  const csrf = (document.querySelector('meta[name="csrf"]') || {}).content;

  // --- Idle lock: mirror the server-side timeout so documents don't stay on screen.
  const idle = parseInt(document.body.dataset.idle || "0", 10);
  let idleTimer = null;
  function armIdle() {
    if (!idle) return;
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => { window.location.href = "/unlock?expired=1"; }, idle * 1000);
  }
  armIdle();

  async function post(url, body, json) {
    const headers = { "X-CSRF-Token": csrf, "X-Requested-With": "fetch" };
    if (json) headers["Content-Type"] = "application/json";
    const res = await fetch(url, { method: "POST", body, headers, credentials: "same-origin" });
    armIdle(); // the server reset its idle clock too
    if (res.status === 401) { window.location.href = "/unlock?expired=1"; throw new Error("locked"); }
    return res;
  }

  // --- Confirm dialogs on destructive forms.
  document.querySelectorAll("form[data-confirm]").forEach((f) => {
    f.addEventListener("submit", (e) => { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); });
  });

  // --- Live preview on Generate / One-off.
  const form = document.getElementById("gen-form");
  if (form && form.dataset.previewUrl) {
    const img = document.getElementById("preview-img");
    const status = document.getElementById("preview-status");
    let timer = null, seq = 0, lastUrl = null;

    function ready() {
      const fd = new FormData(form);
      const hasDoc = fd.getAll("doc").length > 0 || (fd.get("file") && fd.get("file").size > 0);
      return hasDoc && (fd.get("recipient") || "").trim() && (fd.get("purpose") || "").trim();
    }
    async function refresh() {
      if (!ready()) { status.textContent = "Pick a document and fill in recipient and purpose."; return; }
      const mine = ++seq;
      status.textContent = "Rendering preview…";
      try {
        const res = await post(form.dataset.previewUrl, new FormData(form));
        if (mine !== seq) return;
        if (!res.ok) { status.textContent = await res.text(); return; }
        const url = URL.createObjectURL(await res.blob());
        if (lastUrl) URL.revokeObjectURL(lastUrl);
        lastUrl = url;
        img.src = url;
        img.hidden = false;
        status.textContent = "Watermark shows #PREV; the real file gets its own ID.";
      } catch (err) {
        if (mine === seq && err.message !== "locked") status.textContent = "Preview failed.";
      }
    }
    function schedule() { clearTimeout(timer); timer = setTimeout(refresh, 600); }
    form.addEventListener("input", schedule);
    form.addEventListener("change", schedule);
    schedule();
  }

  // --- Redaction mask editor.
  const editor = document.getElementById("mask-editor");
  if (editor) {
    const layer = editor.querySelector(".mask-layer");
    const statusEl = document.getElementById("mask-status");
    let rects = JSON.parse(editor.dataset.rects || "[]");
    let drawing = null, dirty = false;

    const clamp = (v) => Math.min(1, Math.max(0, v));
    function rel(e) {
      const b = layer.getBoundingClientRect();
      return [clamp((e.clientX - b.left) / b.width), clamp((e.clientY - b.top) / b.height)];
    }
    function place(el, r) {
      const [x0, x1] = [Math.min(r[0], r[2]), Math.max(r[0], r[2])];
      const [y0, y1] = [Math.min(r[1], r[3]), Math.max(r[1], r[3])];
      el.style.left = x0 * 100 + "%"; el.style.top = y0 * 100 + "%";
      el.style.width = (x1 - x0) * 100 + "%"; el.style.height = (y1 - y0) * 100 + "%";
    }
    function paint() {
      layer.replaceChildren();
      rects.forEach((r, i) => {
        const el = document.createElement("div");
        el.className = "mask";
        el.title = "Tap to remove";
        place(el, r);
        el.addEventListener("pointerdown", (e) => e.stopPropagation());
        el.addEventListener("click", () => { rects.splice(i, 1); dirty = true; paint(); note(); });
        layer.appendChild(el);
      });
    }
    function note(msg) { statusEl.textContent = msg || (dirty ? "Unsaved changes" : ""); }

    layer.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      layer.setPointerCapture(e.pointerId);
      const [x, y] = rel(e);
      const el = document.createElement("div");
      el.className = "mask drawing";
      layer.appendChild(el);
      drawing = { r: [x, y, x, y], el };
      place(el, drawing.r);
    });
    layer.addEventListener("pointermove", (e) => {
      if (!drawing) return;
      const [x, y] = rel(e);
      drawing.r[2] = x; drawing.r[3] = y;
      place(drawing.el, drawing.r);
    });
    function finish() {
      if (!drawing) return;
      const r = drawing.r;
      const n = [Math.min(r[0], r[2]), Math.min(r[1], r[3]), Math.max(r[0], r[2]), Math.max(r[1], r[3])];
      drawing = null;
      if (n[2] - n[0] > 0.005 && n[3] - n[1] > 0.005) { rects.push(n); dirty = true; }
      paint(); note();
    }
    layer.addEventListener("pointerup", finish);
    layer.addEventListener("pointercancel", finish);

    document.getElementById("mask-clear").addEventListener("click", () => { rects = []; dirty = true; paint(); note(); });
    document.getElementById("mask-save").addEventListener("click", async () => {
      note("Saving…");
      try {
        const res = await post(editor.dataset.saveUrl,
          JSON.stringify({ page: parseInt(editor.dataset.page, 10), rects }), true);
        if (!res.ok) throw new Error(await res.text());
        dirty = false;
        note("Saved ✓");
      } catch (err) { if (err.message !== "locked") note("Save failed: " + err.message); }
    });
    window.addEventListener("beforeunload", (e) => { if (dirty) { e.preventDefault(); e.returnValue = ""; } });
    paint();
  }
})();
