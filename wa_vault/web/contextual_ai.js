(() => {
  "use strict";

  const ACTIONS = [
    { id: "ask", label: "Ask", placeholder: "Ask a question about this item…" },
    { id: "summarize", label: "Summarize", placeholder: "Optional focus for summary…" },
    { id: "extract_event", label: "Extract Event", placeholder: "Optional event details or hint…" },
    { id: "extract_task", label: "Extract Task", placeholder: "Optional task details or hint…" },
    { id: "extract_receipt", label: "Extract Receipt", placeholder: "Optional receipt hint or correction…" },
  ];

  const ANNOTATION_KINDS = [
    { id: "context", label: "Context" },
    { id: "correction", label: "Correction" },
    { id: "comment", label: "Comment" },
  ];

  const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?$/i;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function isValidIcsStart(raw) {
    const s = String(raw || "").trim();
    return Boolean(s && ISO_DATE_RE.test(s));
  }

  function buildIcsUrl(ev) {
    const obj = ev && typeof ev === "object" ? ev : {};
    const title = String(obj.title || obj.summary || "").trim();
    const start = String(obj.start || obj.due_or_start || "").trim();
    if (!title || !isValidIcsStart(start)) return "";

    const params = new URLSearchParams();
    params.set("title", title);
    params.set("start", start);
    const isDateOnly = /^\d{4}-\d{2}-\d{2}$/.test(start);
    const allDay = Boolean(obj.all_day) || isDateOnly;
    params.set("all_day", allDay ? "1" : "0");

    const end = String(obj.end || "").trim();
    if (end && isValidIcsStart(end)) params.set("end", end);
    const location = String(obj.location || "").trim();
    if (location) params.set("location", location);
    const desc = String(obj.description ?? obj.notes ?? "").trim();
    if (desc) params.set("description", desc);
    const uidSeed = String(obj.uid_seed || "").trim();
    if (uidSeed) params.set("uid_seed", uidSeed);

    return `/api/calendar/event.ics?${params.toString()}`;
  }

  function buildReminderText(task) {
    const obj = task && typeof task === "object" ? task : {};
    const title = String(obj.title || "").trim();
    if (!title) return "";
    const lines = [title];
    const due = String(obj.due || "").trim();
    const notes = String(obj.notes || "").trim();
    if (due) lines.push(`Due: ${due}`);
    if (notes) lines.push(notes);
    return lines.join("\n");
  }

  function buildShortcutUrl(task, shortcutName) {
    const text = buildReminderText(task);
    if (!text) return "";
    const cleanShortcut = String(shortcutName || "").trim() || "Add WhatsApp Reminder";
    return (
      "shortcuts://run-shortcut"
      + `?name=${encodeURIComponent(cleanShortcut)}`
      + "&input=text"
      + `&text=${encodeURIComponent(text)}`
    );
  }

  if (typeof document === "undefined") {
    if (typeof module !== "undefined" && module.exports) {
      module.exports = {
        ACTIONS,
        ANNOTATION_KINDS,
        buildIcsUrl,
        buildReminderText,
        buildShortcutUrl,
        isValidIcsStart,
      };
    }
    return;
  }

  const cfg = {
    getVaultParam: () => "",
    getMediaUrl: null,
    onJumpToMessage: null,
    onEnrichStatus: null,
    showToast: (msg) => console.log(msg),
  };

  function withVault(url) {
    const raw = typeof cfg.getVaultParam === "function" ? String(cfg.getVaultParam() || "").trim() : "";
    if (!raw) return url;
    const stripped = raw.replace(/^[?&]+/, "");
    if (!stripped) return url;
    const param = stripped.includes("=") ? stripped : `vault=${encodeURIComponent(stripped)}`;
    return url + (url.includes("?") ? "&" : "?") + param;
  }

  async function apiFetch(url, opts = {}) {
    const headers = opts.body !== undefined
      ? { "Content-Type": "application/json", ...(opts.headers || {}) }
      : { ...(opts.headers || {}) };
    const res = await fetch(withVault(url), { ...opts, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return Boolean(ok);
    } catch (_) {
      return false;
    }
  }

  function formatProviderBadge(providerInfo) {
    const p = providerInfo && typeof providerInfo === "object" ? providerInfo : {};
    const id = String(p.ai_provider || "apple-fm-26");
    if (p.is_cloud) {
      return { text: "Cloud opt-in", cls: "ctx-ai-badge-cloud" };
    }
    if (id === "apple-fm-26") return { text: "Apple FM (local)", cls: "ctx-ai-badge-local" };
    if (id === "mlx-local") return { text: "MLX local", cls: "ctx-ai-badge-local" };
    if (id === "openai-compatible") return { text: "Local OpenAI-compatible", cls: "ctx-ai-badge-local" };
    return { text: id, cls: "ctx-ai-badge-local" };
  }

  const sheetState = {
    open: false,
    target: null,
    activeAction: "ask",
    contextLoadSeq: 0,
    contextLoading: false,
    contextText: "",
    contextItem: null,
    runSeq: 0,
    running: false,
    provider: null,
    annotations: [],
    editingAnnotId: null,
    lastRun: null,
    lastError: null,
    eventDraft: null,
    taskDraft: null,
    receiptResult: null,
  };

  let sheetOverlay = null;
  let settingsOverlay = null;
  let enrichPollTimer = null;

  function ensureSheetDom() {
    if (sheetOverlay) return sheetOverlay;
    const el = document.createElement("div");
    el.id = "ctx-ai-overlay";
    el.className = "ctx-ai-overlay hidden";
    el.setAttribute("role", "dialog");
    el.setAttribute("aria-modal", "true");
    el.setAttribute("aria-label", "Contextual AI and Notes");
    el.innerHTML = `
      <div class="ctx-ai-sheet">
        <div class="ctx-ai-grabber" aria-hidden="true"></div>
        <header class="ctx-ai-header">
          <div class="ctx-ai-title-wrap">
            <div class="ctx-ai-title-row">
              <span id="ctx-ai-type-badge" class="badge ctx-ai-type-badge"></span>
              <h3 id="ctx-ai-title" class="ctx-ai-title">Contextual AI</h3>
            </div>
            <div class="ctx-ai-header-meta">
              <button id="ctx-ai-provider-badge" type="button" class="ctx-ai-provider-badge" title="Configure AI provider settings">Loading…</button>
            </div>
          </div>
          <button id="ctx-ai-close" type="button" class="icon-btn" title="Close" aria-label="Close">✕</button>
        </header>

        <div class="ctx-ai-body">
          <div id="ctx-ai-context" class="ctx-ai-context"></div>
          <div id="ctx-ai-actions" class="ctx-ai-actions" role="tablist" aria-label="AI actions"></div>

          <form id="ctx-ai-prompt-form" class="ctx-ai-prompt-row">
            <input id="ctx-ai-prompt-input" type="text" class="compact-input flex-1" placeholder="Ask a question about this item…">
            <button id="ctx-ai-run-btn" type="submit" class="btn btn-primary btn-sm">Run</button>
          </form>

          <div id="ctx-ai-result" class="ctx-ai-result hidden"></div>
          <div id="ctx-ai-preview" class="ctx-ai-preview hidden"></div>

          <section class="ctx-ai-annotations-section" aria-label="Notes and Corrections">
            <div class="ctx-ai-section-head">
              <strong>Notes &amp; Corrections</strong>
              <span id="ctx-ai-annot-count" class="badge-chat">0</span>
            </div>
            <p class="muted small ctx-ai-annot-hint">AI reads these notes first when answering or extracting from this item.</p>
            <div id="ctx-ai-annot-list" class="ctx-ai-annot-list"></div>
            <form id="ctx-ai-annot-form" class="ctx-ai-annot-form">
              <div class="ctx-ai-annot-form-row">
                <select id="ctx-ai-annot-kind" class="compact-select" aria-label="Note type">
                  ${ANNOTATION_KINDS.map((k) => `<option value="${esc(k.id)}">${esc(k.label)}</option>`).join("")}
                </select>
                <span class="muted small">Applies to this target</span>
              </div>
              <textarea id="ctx-ai-annot-text" rows="2" class="ctx-ai-textarea" placeholder="Add context, a correction, or a comment…"></textarea>
              <div class="ctx-ai-annot-form-actions">
                <button id="ctx-ai-annot-save" type="submit" class="btn btn-sm btn-primary">Save Note</button>
              </div>
            </form>
          </section>
        </div>
      </div>
    `;
    document.body.appendChild(el);
    sheetOverlay = el;

    el.addEventListener("click", (ev) => {
      if (ev.target === el) closeSheet();
    });
    el.querySelector("#ctx-ai-close").addEventListener("click", closeSheet);
    el.querySelector("#ctx-ai-provider-badge").addEventListener("click", () => openSettings());

    const actionsEl = el.querySelector("#ctx-ai-actions");
    actionsEl.innerHTML = ACTIONS.map((a) =>
      `<button type="button" class="pill ctx-ai-action-pill" data-action="${esc(a.id)}">${esc(a.label)}</button>`
    ).join("");
    actionsEl.addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-action]");
      if (!btn || sheetState.running) return;
      const act = btn.dataset.action;
      if (!act) return;
      setActiveAction(act);
      if (act === "ask") {
        const inp = el.querySelector("#ctx-ai-prompt-input");
        if (inp) inp.focus();
      } else {
        runAction();
      }
    });

    el.querySelector("#ctx-ai-prompt-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      runAction();
    });

    el.querySelector("#ctx-ai-annot-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      await saveNewAnnotation();
    });

    return el;
  }

  function setActiveAction(actionId) {
    const valid = ACTIONS.some((a) => a.id === actionId) ? actionId : "ask";
    sheetState.activeAction = valid;
    if (!sheetOverlay) return;
    sheetOverlay.querySelectorAll(".ctx-ai-action-pill").forEach((b) => {
      b.classList.toggle("active", b.dataset.action === valid);
    });
    const meta = ACTIONS.find((a) => a.id === valid) || ACTIONS[0];
    const inp = sheetOverlay.querySelector("#ctx-ai-prompt-input");
    if (inp) inp.placeholder = meta.placeholder;
  }

  function _clipText(raw, maxLen = 220) {
    const s = String(raw || "").replace(/\s+/g, " ").trim();
    if (!s) return "";
    return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
  }

  const SECTION_LABEL_MAP = {
    summary: "Summary",
    key_points: "Key Point",
    decisions: "Decision",
    open_questions: "Open Question",
    key_updates: "Key Update",
  };

  function _mediaThumbUrl(sha, extraParams = "") {
    if (!sha) return "";
    if (typeof cfg.getMediaUrl === "function") {
      return cfg.getMediaUrl(sha, extraParams);
    }
    const parts = [];
    if (extraParams) parts.push(extraParams);
    const vp = ((cfg.getVaultParam && cfg.getVaultParam()) || "").replace(/^[?&]+/, "");
    if (vp) parts.push(vp);
    return `/media/${encodeURIComponent(sha)}${parts.length ? `?${parts.join("&")}` : ""}`;
  }

  function _firstMatchingLine(text, pred) {
    const lines = String(text || "").split(/\r?\n/);
    for (const ln of lines) {
      const t = ln.trim();
      if (t && pred(t)) return t;
    }
    return "";
  }

  function formatContextSummary(target, item, contextText) {
    const tt = String(target?.target_type || "").trim();
    const it = item && typeof item === "object" ? item : {};
    const ctxLines = String(contextText || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    let meta = "";
    let text = "";

    if (tt === "message") {
      const sender = it.is_from_me ? "You" : (it.sender_name || "");
      const body = it.text || it.caption || it.media_filename || "";
      if (body) {
        text = sender ? `${sender}: ${body}` : body;
      } else {
        text = _firstMatchingLine(contextText, (l) => l.startsWith(">>>")) || ctxLines[0] || "";
      }
      if (it.window_key) meta = it.window_key;
    } else if (tt === "media") {
      const fn = it.media_filename || it.filename || it.messages?.[0]?.media_filename || "";
      const mime = it.media_mime || it.mime || it.blob?.mime || it.messages?.[0]?.media_mime || "";
      meta = mime;
      const parts = [];
      if (fn) parts.push(fn);
      const enrichLine = _firstMatchingLine(
        contextText,
        (l) => /^(OCR|Scene|Action|Transcript|Description):/i.test(l) || /^Enrichment \[/i.test(l)
      );
      if (enrichLine) parts.push(enrichLine);
      text = parts.join(" · ") || ctxLines.slice(0, 2).join(" · ");
    } else if (tt === "receipt") {
      const amt = it.total ?? it.amount;
      const amtStr = amt !== undefined && amt !== null && amt !== ""
        ? `${it.currency ? `${it.currency} ` : ""}${amt}`
        : "";
      meta = [it.date || it.window_key, amtStr].filter(Boolean).join(" · ");
      const details = [
        it.merchant || it.title || "",
        it.payer ? `Payer: ${it.payer}` : "",
        it.category || "",
        it.summary || it.notes || "",
      ].filter(Boolean);
      text = details.join(" · ") || ctxLines[0] || "";
    } else if (tt === "action") {
      meta = [it.kind, it.due_or_start || it.start].filter(Boolean).join(" · ");
      const details = [
        it.title || it.summary || "",
        it.owner ? `Owner: ${it.owner}` : "",
        it.location ? `Loc: ${it.location}` : "",
        it.notes || "",
      ].filter(Boolean);
      text = details.join(" · ") || ctxLines[0] || "";
    } else if (tt === "minutes") {
      const d = it.data && typeof it.data === "object" ? it.data : it;
      if (it.selected_text) {
        const secLabel = SECTION_LABEL_MAP[it.selected_section] || it.selected_section || "";
        meta = [it.window_key || target?.window_key, secLabel].filter(Boolean).join(" · ");
        text = it.selected_text;
      } else {
        meta = it.window_key || target?.window_key || "";
        text = [d.title || "", d.summary || it.text || ""].filter(Boolean).join(" — ") || ctxLines[0] || "";
      }
    } else if (tt === "topic") {
      const topicObj = it.topic && typeof it.topic === "object" ? it.topic : it;
      const chats = Array.isArray(topicObj.chats) ? topicObj.chats : (Array.isArray(it.chats) ? it.chats : []);
      meta = [topicObj.kind, chats.length ? `${chats.length} chat${chats.length === 1 ? "" : "s"}` : ""].filter(Boolean).join(" · ");
      text = [topicObj.name || "", topicObj.summary || ""].filter(Boolean).join(" — ") || ctxLines[0] || "";
    } else if (tt === "briefing") {
      if (it.selected_text) {
        const secLabel = SECTION_LABEL_MAP[it.selected_section] || it.selected_section || "";
        meta = [it.window_key || target?.window_key, secLabel].filter(Boolean).join(" · ");
        text = it.selected_text;
      } else {
        meta = it.window_key || target?.window_key || "";
        const d = it.data && typeof it.data === "object" ? it.data : it;
        text = [d.title || "", d.summary || it.text || ""].filter(Boolean).join(" — ") || ctxLines[0] || "";
      }
    } else if (tt === "profile") {
      meta = [it.relevance, it.category].filter(Boolean).join(" · ");
      text = [it.chat_name || it.display_name || "", it.summary || ""].filter(Boolean).join(" — ") || ctxLines[0] || "";
    } else if (tt === "chat") {
      const prof = it.profile && typeof it.profile === "object" ? it.profile : null;
      const cnt = Number(it.recent_message_count || 0);
      meta = cnt > 0 ? `${cnt} recent msgs` : "";
      text = prof?.summary || it.chat?.display_name || ctxLines.slice(0, 2).join(" · ");
    } else {
      text = ctxLines.slice(0, 2).join(" · ");
    }

    if (!text) text = String(target?.label || target?.target_key || "");
    const mime = String(
      it.media_mime || it.mime || it.blob?.mime || it.messages?.[0]?.media_mime || ""
    ).toLowerCase();
    const thumbSha = target?.sha256 || it.media_sha256 || it.sha256 || "";
    let thumbUrl = "";
    if (thumbSha && mime.startsWith("image/")) {
      thumbUrl = _mediaThumbUrl(thumbSha);
    } else if (thumbSha && mime.startsWith("video/")) {
      thumbUrl = _mediaThumbUrl(thumbSha, "thumb=1");
    }
    return {
      meta,
      text: _clipText(text, 240),
      thumbUrl,
    };
  }

  function renderContextCard() {
    if (!sheetOverlay) return;
    const box = sheetOverlay.querySelector("#ctx-ai-context");
    if (!box) return;
    const t = sheetState.target;
    if (!t) {
      box.innerHTML = "";
      return;
    }

    const rawText = String(sheetState.contextText || "");
    const lineCount = rawText ? rawText.split(/\r?\n/).length : 0;
    const info = formatContextSummary(t, sheetState.contextItem || t.structured_item, rawText);
    const metaHtml = info.meta
      ? `<span class="ctx-ai-context-meta">${esc(info.meta)}</span>`
      : (sheetState.contextLoading && !rawText ? `<span class="ctx-ai-context-meta">Loading context…</span>` : "");
    const thumbHtml = info.thumbUrl
      ? `<img class="ctx-ai-context-thumb" src="${esc(info.thumbUrl)}" alt="">`
      : "";
    const rawHtml = rawText
      ? `<details class="ctx-ai-context-raw"><summary>Full query context (${lineCount} line${lineCount === 1 ? "" : "s"})</summary><pre class="ctx-ai-context-pre">${esc(rawText)}</pre></details>`
      : "";

    box.innerHTML = `
      <div class="ctx-ai-context-card">
        <div class="ctx-ai-context-head">
          <span class="ctx-ai-context-label">Query Context</span>
          ${metaHtml}
        </div>
        <div class="ctx-ai-context-row">
          ${thumbHtml}
          <div class="ctx-ai-context-text">${esc(info.text)}</div>
        </div>
        ${rawHtml}
      </div>
    `;
    const thumbImg = box.querySelector(".ctx-ai-context-thumb");
    if (thumbImg) {
      thumbImg.addEventListener("error", () => thumbImg.remove());
    }
  }

  function renderHeader() {
    if (!sheetOverlay || !sheetState.target) return;
    const t = sheetState.target;
    sheetOverlay.querySelector("#ctx-ai-type-badge").textContent = String(t.target_type || "item");
    sheetOverlay.querySelector("#ctx-ai-title").textContent = String(t.label || t.target_key || "Contextual AI");

    const badgeBtn = sheetOverlay.querySelector("#ctx-ai-provider-badge");
    if (sheetState.provider) {
      const meta = formatProviderBadge(sheetState.provider);
      badgeBtn.textContent = meta.text;
      badgeBtn.className = `ctx-ai-provider-badge ${meta.cls}`;
    } else {
      badgeBtn.textContent = "Checking provider…";
      badgeBtn.className = "ctx-ai-provider-badge";
    }
  }

  function renderResult() {
    if (!sheetOverlay) return;
    const box = sheetOverlay.querySelector("#ctx-ai-result");
    if (sheetState.running) {
      const actMeta = ACTIONS.find((a) => a.id === sheetState.activeAction);
      box.classList.remove("hidden");
      box.innerHTML = `
        <div class="ctx-ai-loading">
          <span class="loading-spinner" aria-hidden="true"></span>
          <span>Running ${esc(actMeta ? actMeta.label : sheetState.activeAction)}…</span>
        </div>
      `;
      return;
    }

    if (sheetState.lastError) {
      const err = sheetState.lastError;
      const isCloud403 = err.status === 403;
      box.classList.remove("hidden");
      box.innerHTML = `
        <div class="ctx-ai-error" role="alert">
          <div class="ctx-ai-error-text">${esc(err.message || "AI request failed.")}</div>
          ${isCloud403 ? `<button type="button" id="ctx-ai-err-settings-btn" class="btn btn-sm btn-ghost">Open AI Settings</button>` : ""}
        </div>
      `;
      const sBtn = box.querySelector("#ctx-ai-err-settings-btn");
      if (sBtn) sBtn.addEventListener("click", () => openSettings());
      return;
    }

    const run = sheetState.lastRun;
    if (!run || !run.result) {
      box.classList.add("hidden");
      box.innerHTML = "";
      return;
    }

    const res = run.result;
    const metaLine = `${run.model || run.provider || "AI"} · ${Number(run.elapsed_ms || 0)} ms`;

    if (run.action === "ask" || run.action === "summarize") {
      const kps = Array.isArray(res.key_points) ? res.key_points.filter(Boolean) : [];
      const refs = Array.isArray(res.source_refs) ? res.source_refs : [];
      const jumpRefs = refs.filter((r) => r && (r.chat_jid || r.stanza_id));
      const chipsHtml = jumpRefs.length
        ? `<div class="ctx-ai-source-chips">${jumpRefs.map((r, idx) => {
            const cjid = r.chat_jid || sheetState.target?.chat_jid || "";
            const stz = r.stanza_id || "";
            const chipLabel = stz ? `↗ Source #${idx + 1}` : "↗ Open chat";
            return `<button type="button" class="source-chip-btn" data-ctx-jump-chat="${esc(cjid)}" data-ctx-jump-stanza="${esc(stz)}">${esc(chipLabel)}</button>`;
          }).join("")}</div>`
        : "";
      const kpHtml = kps.length
        ? `<ul class="ctx-ai-key-points">${kps.map((k) => `<li>${esc(k)}</li>`).join("")}</ul>`
        : "";
      box.classList.remove("hidden");
      box.innerHTML = `
        <div class="ctx-ai-result-card">
          <div class="ctx-ai-result-meta muted small">${esc(metaLine)}</div>
          <div class="ctx-ai-answer">${esc(res.answer || "(No answer returned)")}</div>
          ${kpHtml}
          ${chipsHtml}
        </div>
      `;
      box.querySelectorAll("[data-ctx-jump-chat]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const cjid = btn.dataset.ctxJumpChat;
          const stz = btn.dataset.ctxJumpStanza || null;
          if (cjid && typeof cfg.onJumpToMessage === "function") {
            closeSheet();
            cfg.onJumpToMessage(cjid, stz);
          }
        });
      });
      return;
    }

    // For extract_* actions, show compact run status above the structured preview
    box.classList.remove("hidden");
    box.innerHTML = `<div class="ctx-ai-result-meta muted small">Extracted with ${esc(metaLine)}</div>`;
  }

  function renderPreview() {
    if (!sheetOverlay) return;
    const box = sheetOverlay.querySelector("#ctx-ai-preview");

    if (sheetState.eventDraft) {
      const ev = sheetState.eventDraft;
      const uidSeed = `${sheetState.target?.target_type || "event"}:${sheetState.target?.target_key || ""}`;
      const icsUrl = buildIcsUrl({ ...ev, uid_seed: uidSeed });
      box.classList.remove("hidden");
      box.innerHTML = `
        <div class="ctx-ai-preview-card">
          <div class="ctx-ai-preview-head">
            <strong>Calendar Event</strong>
            <span class="badge badge-kind-event">Event</span>
          </div>
          <div class="ctx-ai-form-grid">
            <label class="field">
              <span class="field-label">Title</span>
              <input id="ctx-ev-title" type="text" class="compact-input" value="${esc(ev.title || "")}">
            </label>
            <div class="ctx-ai-form-2col">
              <label class="field">
                <span class="field-label">Start (YYYY-MM-DD or THH:MM)</span>
                <input id="ctx-ev-start" type="text" class="compact-input" placeholder="2025-05-01T15:00" value="${esc(ev.start || "")}">
              </label>
              <label class="field">
                <span class="field-label">End (optional)</span>
                <input id="ctx-ev-end" type="text" class="compact-input" placeholder="Optional" value="${esc(ev.end || "")}">
              </label>
            </div>
            <label class="ctx-ai-checkbox-row">
              <input id="ctx-ev-allday" type="checkbox"${ev.all_day ? " checked" : ""}>
              <span>All-day event</span>
            </label>
            <label class="field">
              <span class="field-label">Location</span>
              <input id="ctx-ev-location" type="text" class="compact-input" value="${esc(ev.location || "")}">
            </label>
            <label class="field">
              <span class="field-label">Notes</span>
              <textarea id="ctx-ev-notes" rows="2" class="ctx-ai-textarea">${esc(ev.notes || "")}</textarea>
            </label>
          </div>
          <div class="ctx-ai-preview-actions">
            <a id="ctx-ev-ics-link" class="btn btn-primary btn-sm${icsUrl ? "" : " disabled"}" href="${esc(icsUrl || "#")}"${icsUrl ? "" : ' aria-disabled="true"'}>Add to Calendar (.ics)</a>
          </div>
        </div>
      `;

      const syncEventLink = () => {
        ev.title = box.querySelector("#ctx-ev-title").value;
        ev.start = box.querySelector("#ctx-ev-start").value;
        ev.end = box.querySelector("#ctx-ev-end").value;
        ev.all_day = box.querySelector("#ctx-ev-allday").checked;
        ev.location = box.querySelector("#ctx-ev-location").value;
        ev.notes = box.querySelector("#ctx-ev-notes").value;
        const nextUrl = buildIcsUrl({ ...ev, uid_seed: uidSeed });
        const link = box.querySelector("#ctx-ev-ics-link");
        if (nextUrl) {
          link.setAttribute("href", nextUrl);
          link.classList.remove("disabled");
          link.removeAttribute("aria-disabled");
        } else {
          link.setAttribute("href", "#");
          link.classList.add("disabled");
          link.setAttribute("aria-disabled", "true");
        }
      };
      ["#ctx-ev-title", "#ctx-ev-start", "#ctx-ev-end", "#ctx-ev-allday", "#ctx-ev-location", "#ctx-ev-notes"].forEach((sel) => {
        const inp = box.querySelector(sel);
        if (inp) {
          inp.addEventListener("input", syncEventLink);
          inp.addEventListener("change", syncEventLink);
        }
      });
      box.querySelector("#ctx-ev-ics-link").addEventListener("click", (e) => {
        if (!buildIcsUrl({ ...ev, uid_seed: uidSeed })) {
          e.preventDefault();
          cfg.showToast("Enter a title and YYYY-MM-DD (or THH:MM) start time.");
        }
      });
      return;
    }

    if (sheetState.taskDraft) {
      const tk = sheetState.taskDraft;
      const shortcutName = sheetState.provider?.reminders_shortcut_name || "Add WhatsApp Reminder";
      const scUrl = buildShortcutUrl(tk, shortcutName);
      const canShare = typeof navigator !== "undefined" && typeof navigator.share === "function";
      box.classList.remove("hidden");
      box.innerHTML = `
        <div class="ctx-ai-preview-card">
          <div class="ctx-ai-preview-head">
            <strong>Reminder / Task</strong>
            <span class="badge badge-kind-reminder">Reminder</span>
          </div>
          <div class="ctx-ai-form-grid">
            <label class="field">
              <span class="field-label">Title</span>
              <input id="ctx-tk-title" type="text" class="compact-input" value="${esc(tk.title || "")}">
            </label>
            <label class="field">
              <span class="field-label">Due (optional)</span>
              <input id="ctx-tk-due" type="text" class="compact-input" placeholder="YYYY-MM-DD or YYYY-MM-DDTHH:MM" value="${esc(tk.due || "")}">
            </label>
            <label class="field">
              <span class="field-label">Notes</span>
              <textarea id="ctx-tk-notes" rows="2" class="ctx-ai-textarea">${esc(tk.notes || "")}</textarea>
            </label>
          </div>
          <div class="ctx-ai-preview-actions">
            <a id="ctx-tk-shortcut-link" class="btn btn-primary btn-sm${scUrl ? "" : " disabled"}" href="${esc(scUrl || "#")}"${scUrl ? "" : ' aria-disabled="true"'}>Open Shortcut</a>
            ${canShare ? `<button id="ctx-tk-share-btn" type="button" class="btn btn-ghost btn-sm">Share</button>` : ""}
            <button id="ctx-tk-copy-btn" type="button" class="btn btn-ghost btn-sm">Copy</button>
          </div>
        </div>
      `;

      const syncTaskLinks = () => {
        tk.title = box.querySelector("#ctx-tk-title").value;
        tk.due = box.querySelector("#ctx-tk-due").value;
        tk.notes = box.querySelector("#ctx-tk-notes").value;
        const nextUrl = buildShortcutUrl(tk, sheetState.provider?.reminders_shortcut_name || "Add WhatsApp Reminder");
        const link = box.querySelector("#ctx-tk-shortcut-link");
        if (nextUrl) {
          link.setAttribute("href", nextUrl);
          link.classList.remove("disabled");
          link.removeAttribute("aria-disabled");
        } else {
          link.setAttribute("href", "#");
          link.classList.add("disabled");
          link.setAttribute("aria-disabled", "true");
        }
      };
      ["#ctx-tk-title", "#ctx-tk-due", "#ctx-tk-notes"].forEach((sel) => {
        const inp = box.querySelector(sel);
        if (inp) inp.addEventListener("input", syncTaskLinks);
      });
      box.querySelector("#ctx-tk-shortcut-link").addEventListener("click", (e) => {
        if (!buildReminderText(tk)) {
          e.preventDefault();
          cfg.showToast("Enter a reminder title first.");
        }
      });
      const shareBtn = box.querySelector("#ctx-tk-share-btn");
      if (shareBtn) {
        shareBtn.addEventListener("click", async () => {
          const text = buildReminderText(tk);
          if (!text) return cfg.showToast("Enter a reminder title first.");
          try {
            await navigator.share({ title: tk.title || "Reminder", text });
          } catch (err) {
            if (err && err.name !== "AbortError") cfg.showToast("Share cancelled or unavailable.");
          }
        });
      }
      box.querySelector("#ctx-tk-copy-btn").addEventListener("click", async () => {
        const text = buildReminderText(tk);
        if (!text) return cfg.showToast("Nothing to copy.");
        const ok = await copyText(text);
        cfg.showToast(ok ? "Copied reminder text" : "Copy failed");
      });
      return;
    }

    if (sheetState.receiptResult) {
      const r = sheetState.receiptResult;
      const fields = [
        ["Merchant", r.merchant || "—"],
        ["Date", r.date || "—"],
        ["Amount", `${r.currency ? r.currency + " " : ""}${r.total || "—"}`.trim()],
        ["Payer", r.payer || "—"],
        ["Category", r.category || "—"],
        ["Summary", r.summary || "—"],
      ];
      box.classList.remove("hidden");
      box.innerHTML = `
        <div class="ctx-ai-preview-card">
          <div class="ctx-ai-preview-head">
            <strong>Extracted Receipt</strong>
            <span class="badge badge-category">${esc(r.category || "receipt")}</span>
          </div>
          <dl class="ctx-ai-receipt-grid">
            ${fields.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}
          </dl>
          <div class="ctx-ai-preview-actions">
            <button id="ctx-rcpt-save-note" type="button" class="btn btn-primary btn-sm">Save as correction note</button>
          </div>
        </div>
      `;
      box.querySelector("#ctx-rcpt-save-note").addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        const summaryParts = [
          r.merchant ? `Merchant: ${r.merchant}` : "",
          r.date ? `Date: ${r.date}` : "",
          (r.currency || r.total) ? `Amount: ${[r.currency, r.total].filter(Boolean).join(" ")}` : "",
          r.payer ? `Payer: ${r.payer}` : "",
          r.category ? `Category: ${r.category}` : "",
          r.summary ? `Summary: ${r.summary}` : "",
        ].filter(Boolean);
        const noteText = `Receipt correction — ${summaryParts.join(" · ") || "Confirmed receipt details"}`;
        try {
          const created = await apiFetch("/api/annotations", {
            method: "POST",
            body: JSON.stringify({
              target_type: sheetState.target.target_type,
              target_key: sheetState.target.target_key,
              chat_jid: sheetState.target.chat_jid || null,
              kind: "correction",
              note_text: noteText,
            }),
          });
          sheetState.annotations = [created, ...sheetState.annotations.filter((a) => a.id !== created.id)];
          renderAnnotations();
          cfg.showToast("Saved receipt correction note");
        } catch (err) {
          cfg.showToast(err.message || "Failed to save note");
        } finally {
          btn.disabled = false;
        }
      });
      return;
    }

    box.classList.add("hidden");
    box.innerHTML = "";
  }

  function isInheritedAnnotation(annot) {
    const t = sheetState.target;
    if (!t || !annot) return false;
    if (annot.target_type === "chat" && (t.target_type !== "chat" || t.target_key !== annot.target_key)) {
      return true;
    }
    return false;
  }

  function renderAnnotations() {
    if (!sheetOverlay) return;
    const listEl = sheetOverlay.querySelector("#ctx-ai-annot-list");
    const countEl = sheetOverlay.querySelector("#ctx-ai-annot-count");
    const rows = Array.isArray(sheetState.annotations) ? sheetState.annotations : [];
    countEl.textContent = String(rows.length);

    if (!rows.length) {
      listEl.innerHTML = `<div class="muted small ctx-ai-annot-empty">No notes yet for this item.</div>`;
      return;
    }

    listEl.innerHTML = rows.map((a) => {
      const inherited = isInheritedAnnotation(a);
      const isEditing = sheetState.editingAnnotId === a.id;
      const kindCls = `ctx-ai-annot-kind-${esc(a.kind || "context")}`;
      if (isEditing) {
        return `
          <div class="ctx-ai-annot-item" data-annot-id="${esc(a.id)}">
            <div class="ctx-ai-annot-form-row">
              <select class="compact-select ctx-ai-edit-kind">
                ${ANNOTATION_KINDS.map((k) => `<option value="${esc(k.id)}"${a.kind === k.id ? " selected" : ""}>${esc(k.label)}</option>`).join("")}
              </select>
              ${inherited ? `<span class="badge ctx-ai-badge-inherited">Inherited from chat</span>` : ""}
            </div>
            <textarea rows="2" class="ctx-ai-textarea ctx-ai-edit-text">${esc(a.note_text || "")}</textarea>
            <div class="ctx-ai-annot-actions">
              <button type="button" class="btn btn-sm btn-primary" data-annot-save="${esc(a.id)}">Save</button>
              <button type="button" class="btn btn-sm btn-ghost" data-annot-cancel="${esc(a.id)}">Cancel</button>
            </div>
          </div>
        `;
      }
      return `
        <div class="ctx-ai-annot-item" data-annot-id="${esc(a.id)}">
          <div class="ctx-ai-annot-top">
            <div class="ctx-ai-annot-badges">
              <span class="badge ${kindCls}">${esc(a.kind || "context")}</span>
              ${inherited ? `<span class="badge ctx-ai-badge-inherited">Inherited from chat</span>` : ""}
            </div>
            <div class="ctx-ai-annot-btns">
              <button type="button" class="link-btn" data-annot-edit="${esc(a.id)}">Edit</button>
              <button type="button" class="link-btn ctx-ai-delete-link" data-annot-delete="${esc(a.id)}">Delete</button>
            </div>
          </div>
          <div class="ctx-ai-annot-body">${esc(a.note_text || "")}</div>
        </div>
      `;
    }).join("");

    listEl.querySelectorAll("[data-annot-edit]").forEach((btn) => {
      btn.addEventListener("click", () => {
        sheetState.editingAnnotId = Number(btn.dataset.annotEdit);
        renderAnnotations();
      });
    });
    listEl.querySelectorAll("[data-annot-cancel]").forEach((btn) => {
      btn.addEventListener("click", () => {
        sheetState.editingAnnotId = null;
        renderAnnotations();
      });
    });
    listEl.querySelectorAll("[data-annot-save]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.annotSave);
        const row = btn.closest(".ctx-ai-annot-item");
        const kind = row.querySelector(".ctx-ai-edit-kind").value;
        const noteText = row.querySelector(".ctx-ai-edit-text").value.trim();
        if (!noteText) return cfg.showToast("Note text cannot be empty.");
        btn.disabled = true;
        try {
          const updated = await apiFetch(`/api/annotations/${id}`, {
            method: "PUT",
            body: JSON.stringify({ kind, note_text: noteText }),
          });
          sheetState.annotations = sheetState.annotations.map((a) => (a.id === id ? updated : a));
          sheetState.editingAnnotId = null;
          renderAnnotations();
          cfg.showToast("Note updated");
        } catch (err) {
          cfg.showToast(err.message || "Update failed");
          btn.disabled = false;
        }
      });
    });
    listEl.querySelectorAll("[data-annot-delete]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.annotDelete);
        btn.disabled = true;
        try {
          await apiFetch(`/api/annotations/${id}`, { method: "DELETE" });
          sheetState.annotations = sheetState.annotations.filter((a) => a.id !== id);
          if (sheetState.editingAnnotId === id) sheetState.editingAnnotId = null;
          renderAnnotations();
          cfg.showToast("Note deleted");
        } catch (err) {
          cfg.showToast(err.message || "Delete failed");
          btn.disabled = false;
        }
      });
    });
  }

  async function saveNewAnnotation() {
    if (!sheetOverlay || !sheetState.target) return;
    const kindEl = sheetOverlay.querySelector("#ctx-ai-annot-kind");
    const textEl = sheetOverlay.querySelector("#ctx-ai-annot-text");
    const saveBtn = sheetOverlay.querySelector("#ctx-ai-annot-save");
    const noteText = textEl.value.trim();
    if (!noteText) {
      cfg.showToast("Enter a note or correction first.");
      textEl.focus();
      return;
    }
    saveBtn.disabled = true;
    try {
      const created = await apiFetch("/api/annotations", {
        method: "POST",
        body: JSON.stringify({
          target_type: sheetState.target.target_type,
          target_key: sheetState.target.target_key,
          chat_jid: sheetState.target.chat_jid || null,
          kind: kindEl.value || "context",
          note_text: noteText,
        }),
      });
      textEl.value = "";
      sheetState.annotations = [created, ...sheetState.annotations.filter((a) => a.id !== created.id)];
      renderAnnotations();
      cfg.showToast("Note saved");
    } catch (err) {
      cfg.showToast(err.message || "Failed to save note");
    } finally {
      saveBtn.disabled = false;
    }
  }

  async function loadTargetContext() {
    const t = sheetState.target;
    if (!t) return;
    const seq = ++sheetState.contextLoadSeq;
    const qs = new URLSearchParams({
      target_type: t.target_type,
      target_key: t.target_key,
    });
    if (t.chat_jid) qs.set("chat_jid", t.chat_jid);
    if (t.stanza_id) qs.set("stanza_id", t.stanza_id);
    if (t.window_key) qs.set("window_key", t.window_key);
    if (t.sha256) qs.set("sha256", t.sha256);
    if (t.engine) qs.set("engine", t.engine);

    try {
      const data = await apiFetch(`/api/contextual-ai/context?${qs.toString()}`);
      if (seq !== sheetState.contextLoadSeq || !sheetState.open) return;
      sheetState.provider = data.provider || null;
      sheetState.annotations = Array.isArray(data.annotations) ? data.annotations : [];
      sheetState.contextLoading = false;
      sheetState.contextText = String(data.context_text || "");
      sheetState.contextItem = data.structured_item || t.structured_item || null;
      if (!t.label && data.label) t.label = data.label;
      if (!t.chat_jid && data.chat_jid) t.chat_jid = data.chat_jid;
      if (!t.stanza_id && data.stanza_id) t.stanza_id = data.stanza_id;
      if (!t.window_key && data.window_key) t.window_key = data.window_key;
      if (!t.sha256 && data.sha256) t.sha256 = data.sha256;
      renderHeader();
      renderContextCard();
      renderAnnotations();
      if (sheetState.taskDraft) renderPreview();
    } catch (err) {
      if (seq !== sheetState.contextLoadSeq || !sheetState.open) return;
      sheetState.contextLoading = false;
      renderContextCard();
      if (sheetOverlay) {
        const badge = sheetOverlay.querySelector("#ctx-ai-provider-badge");
        badge.textContent = "Provider unknown";
      }
      cfg.showToast(err.message || "Failed to load context");
    }
  }

  async function runAction() {
    if (!sheetOverlay || !sheetState.target || sheetState.running) return;
    const t = sheetState.target;
    const act = sheetState.activeAction;
    const promptInput = sheetOverlay.querySelector("#ctx-ai-prompt-input");
    const promptVal = promptInput ? promptInput.value.trim() : "";

    const seq = ++sheetState.runSeq;
    sheetState.running = true;
    sheetState.lastError = null;
    sheetState.lastRun = null;
    if (act === "extract_event") {
      sheetState.taskDraft = null;
      sheetState.receiptResult = null;
    } else if (act === "extract_task") {
      sheetState.eventDraft = null;
      sheetState.receiptResult = null;
    } else if (act === "extract_receipt") {
      sheetState.eventDraft = null;
      sheetState.taskDraft = null;
    } else {
      sheetState.eventDraft = null;
      sheetState.taskDraft = null;
      sheetState.receiptResult = null;
    }

    const runBtn = sheetOverlay.querySelector("#ctx-ai-run-btn");
    if (runBtn) runBtn.disabled = true;
    renderResult();
    renderPreview();

    try {
      const data = await apiFetch("/api/contextual-ai/run", {
        method: "POST",
        body: JSON.stringify({
          action: act,
          target_type: t.target_type,
          target_key: t.target_key,
          prompt: promptVal,
          chat_jid: t.chat_jid || null,
          stanza_id: t.stanza_id || null,
          window_key: t.window_key || null,
          sha256: t.sha256 || null,
          engine: t.engine || null,
        }),
      });
      if (seq !== sheetState.runSeq || !sheetState.open) return;
      sheetState.lastRun = data;
      const r = data.result || {};
      if (act === "extract_event") {
        sheetState.eventDraft = {
          title: r.title || "",
          start: r.start || "",
          end: r.end || "",
          all_day: Boolean(r.all_day),
          location: r.location || "",
          notes: r.notes || "",
        };
      } else if (act === "extract_task") {
        sheetState.taskDraft = {
          title: r.title || "",
          due: r.due || "",
          notes: r.notes || "",
        };
      } else if (act === "extract_receipt") {
        sheetState.receiptResult = r;
      }
      if (Array.isArray(data.annotations_used)) {
        sheetState.annotations = data.annotations_used;
        renderAnnotations();
      }
    } catch (err) {
      if (seq !== sheetState.runSeq || !sheetState.open) return;
      sheetState.lastError = {
        message: err.message || "AI request failed.",
        status: err.status || 0,
      };
    } finally {
      if (seq === sheetState.runSeq) {
        sheetState.running = false;
        if (runBtn) runBtn.disabled = false;
        renderResult();
        renderPreview();
      }
    }
  }

  function closeSheet() {
    sheetState.open = false;
    sheetState.contextLoadSeq += 1;
    sheetState.runSeq += 1;
    sheetState.running = false;
    if (sheetOverlay) sheetOverlay.classList.add("hidden");
  }

  function open(target, opts = {}) {
    if (!target || !target.target_type || !target.target_key) return;
    ensureSheetDom();

    sheetState.open = true;
    sheetState.target = {
      target_type: String(target.target_type).trim(),
      target_key: String(target.target_key).trim(),
      label: target.label || "",
      chat_jid: target.chat_jid || null,
      stanza_id: target.stanza_id || null,
      window_key: target.window_key || null,
      sha256: target.sha256 || null,
      engine: target.engine || null,
      structured_item: target.structured_item || null,
    };
    sheetState.running = false;
    sheetState.runSeq += 1;
    sheetState.contextLoading = true;
    sheetState.contextText = "";
    sheetState.contextItem = sheetState.target.structured_item || null;
    sheetState.provider = null;
    sheetState.annotations = [];
    sheetState.editingAnnotId = null;
    sheetState.lastRun = null;
    sheetState.lastError = null;
    sheetState.eventDraft = null;
    sheetState.taskDraft = null;
    sheetState.receiptResult = null;

    const si = sheetState.target.structured_item;
    let initialAction = opts.action || "ask";
    if (si && typeof si === "object") {
      const kind = String(si.kind || "").toLowerCase();
      if (sheetState.target.target_type === "action" && kind === "event") {
        const startRaw = String(si.due_or_start || si.start || "").trim();
        sheetState.eventDraft = {
          title: si.title || si.summary || "",
          start: startRaw,
          end: si.end || "",
          all_day: Boolean(si.all_day) || /^\d{4}-\d{2}-\d{2}$/.test(startRaw),
          location: si.location || "",
          notes: si.notes || si.summary || "",
        };
        if (!opts.action) initialAction = "extract_event";
      } else if (sheetState.target.target_type === "action" && (kind === "task" || kind === "reminder")) {
        sheetState.taskDraft = {
          title: si.title || si.summary || "",
          due: String(si.due_or_start || si.due || "").trim(),
          notes: si.notes || si.summary || "",
        };
        if (!opts.action) initialAction = "extract_task";
      }
    }

    const promptInp = sheetOverlay.querySelector("#ctx-ai-prompt-input");
    if (promptInp) promptInp.value = opts.prompt || "";
    const annotInp = sheetOverlay.querySelector("#ctx-ai-annot-text");
    if (annotInp) annotInp.value = "";

    setActiveAction(initialAction);
    renderHeader();
    renderContextCard();
    renderResult();
    renderPreview();
    renderAnnotations();

    sheetOverlay.classList.remove("hidden");
    const bodyEl = sheetOverlay.querySelector(".ctx-ai-body");
    if (bodyEl) bodyEl.scrollTop = 0;
    loadTargetContext();
  }

  function ensureSettingsDom() {
    if (settingsOverlay) return settingsOverlay;
    const el = document.createElement("div");
    el.id = "ctx-ai-settings-overlay";
    el.className = "modal hidden";
    el.setAttribute("role", "dialog");
    el.setAttribute("aria-modal", "true");
    el.setAttribute("aria-label", "AI Provider Settings");
    el.innerHTML = `
      <div class="modal-card modal-card-sm ctx-ai-settings-card">
        <header class="modal-header">
          <h3>AI Provider Settings</h3>
          <button id="ctx-set-close" type="button" class="icon-btn" title="Close" aria-label="Close">✕</button>
        </header>
        <form id="ctx-set-form" class="modal-body ctx-ai-settings-body">
          <label class="field">
            <span class="field-label">AI Provider</span>
            <select id="ctx-set-provider" class="compact-select">
              <option value="apple-fm-26">Apple FM (local, on-device)</option>
              <option value="mlx-local">MLX local (offline)</option>
              <option value="openai-compatible">OpenAI-compatible (local or cloud)</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">Base URL (for OpenAI-compatible)</span>
            <input id="ctx-set-base-url" type="url" class="compact-input" placeholder="http://127.0.0.1:11434/v1">
          </label>
          <label class="field">
            <span class="field-label">Model (optional)</span>
            <input id="ctx-set-model" type="text" class="compact-input" placeholder="Default for provider">
          </label>
          <div class="ctx-ai-cloud-box">
            <label class="ctx-ai-checkbox-row">
              <input id="ctx-set-allow-cloud" type="checkbox">
              <span>Allow cloud endpoints</span>
            </label>
            <p class="muted small" style="margin:4px 0 0">Cloud endpoints receive only the selected context when explicitly enabled.</p>
          </div>
          <div class="field">
            <div class="ctx-ai-key-head">
              <span class="field-label">API Key (write-only)</span>
              <span id="ctx-set-key-badge" class="badge hidden">Saved</span>
            </div>
            <div class="ctx-ai-key-row">
              <input id="ctx-set-api-key" type="password" class="compact-input flex-1" autocomplete="new-password" placeholder="Optional API key">
              <button id="ctx-set-key-clear" type="button" class="btn btn-sm btn-danger-ghost hidden">Clear saved key</button>
            </div>
          </div>
          <label class="field">
            <span class="field-label">Apple Reminders Shortcut Name</span>
            <input id="ctx-set-shortcut" type="text" class="compact-input" placeholder="Add WhatsApp Reminder">
          </label>
          <section class="ctx-enrich-section" aria-label="Incremental Enrichment">
            <div class="ctx-enrich-header">
              <strong>Incremental Enrichment</strong>
              <span id="ctx-enrich-status-text" class="ctx-enrich-status">Checking status…</span>
            </div>
            <div class="ctx-enrich-actions">
              <button type="button" id="ctx-enrich-run-deep" class="btn btn-sm btn-primary">Run Deep Now</button>
              <button type="button" id="ctx-enrich-cancel" class="btn btn-sm hidden">Cancel</button>
            </div>
            <label class="ctx-ai-checkbox-row">
              <input id="ctx-set-enrich-auto-fast" type="checkbox">
              <span>Auto-run Fast pass (Apple on-device)</span>
            </label>
            <label class="field">
              <span class="field-label">Deep pass mode</span>
              <select id="ctx-set-enrich-auto-deep" class="compact-select">
                <option value="idle_ac">Idle + AC Power</option>
                <option value="manual">Manual only</option>
                <option value="off">Off</option>
              </select>
            </label>
            <div class="ctx-enrich-grid">
              <label class="field">
                <span class="field-label">Active window (days, 0 = full archive)</span>
                <input id="ctx-set-enrich-active-days" type="number" min="0" max="3650" class="compact-input">
              </label>
              <label class="field">
                <span class="field-label">Idle wait (sec)</span>
                <input id="ctx-set-enrich-idle-seconds" type="number" min="60" max="3600" class="compact-input">
              </label>
              <label class="field">
                <span class="field-label">Coalesce window (sec)</span>
                <input id="ctx-set-enrich-coalesce-seconds" type="number" min="60" max="7200" class="compact-input">
              </label>
            </div>
            <label class="ctx-ai-checkbox-row">
              <input id="ctx-set-enrich-fast-vlm" type="checkbox">
              <span>Recent photo/video VLM in Fast pass</span>
            </label>
            <div class="ctx-enrich-grid">
              <label class="field">
                <span class="field-label">VLM lookback (days)</span>
                <input id="ctx-set-enrich-vlm-lookback" type="number" min="1" max="30" class="compact-input">
              </label>
              <label class="field">
                <span class="field-label">VLM max blobs/run</span>
                <input id="ctx-set-enrich-vlm-max-blobs" type="number" min="1" max="50" class="compact-input">
              </label>
            </div>
            <label class="ctx-ai-checkbox-row">
              <input id="ctx-set-enrich-vlm-backfill" type="checkbox">
              <span>Opt-in historical bulk VLM backfill</span>
            </label>
          </section>
          <div class="modal-footer-actions">
            <button id="ctx-set-cancel" type="button" class="btn btn-ghost">Cancel</button>
            <button id="ctx-set-save" type="submit" class="btn btn-primary">Save Settings</button>
          </div>
        </form>
      </div>
    `;
    document.body.appendChild(el);
    settingsOverlay = el;

    el.addEventListener("click", (ev) => {
      if (ev.target === el) closeSettings();
    });
    el.querySelector("#ctx-set-close").addEventListener("click", closeSettings);
    el.querySelector("#ctx-set-cancel").addEventListener("click", closeSettings);

    el.querySelector("#ctx-set-key-clear").addEventListener("click", async () => {
      const btn = el.querySelector("#ctx-set-key-clear");
      btn.disabled = true;
      try {
        const updated = await apiFetch("/api/settings", {
          method: "POST",
          body: JSON.stringify({ ai_api_key: "" }),
        });
        applyKeyStatus(Boolean(updated.ai_api_key_set));
        el.querySelector("#ctx-set-api-key").value = "";
        cfg.showToast("Saved API key cleared");
      } catch (err) {
        cfg.showToast(err.message || "Failed to clear key");
      } finally {
        btn.disabled = false;
      }
    });

    el.querySelector("#ctx-enrich-run-deep").addEventListener("click", async () => {
      const btn = el.querySelector("#ctx-enrich-run-deep");
      btn.disabled = true;
      try {
        await apiFetch("/api/enrich/run", {
          method: "POST",
          body: JSON.stringify({ tier: "deep", bypass_gates: true }),
        });
        cfg.showToast("Deep enrichment started");
      } catch (err) {
        if (err && err.status === 409) {
          cfg.showToast(err.data?.reason === "already_running" ? "Enrichment already running" : (err.message || "Enrichment busy"));
        } else {
          cfg.showToast(err.message || "Failed to start Deep enrichment");
        }
      } finally {
        await refreshEnrichStatus();
      }
    });

    el.querySelector("#ctx-enrich-cancel").addEventListener("click", async () => {
      const btn = el.querySelector("#ctx-enrich-cancel");
      btn.disabled = true;
      try {
        await apiFetch("/api/enrich/cancel", { method: "POST" });
        cfg.showToast("Enrichment cancellation requested");
      } catch (err) {
        cfg.showToast(err.message || "Failed to cancel enrichment");
      } finally {
        await refreshEnrichStatus();
      }
    });

    el.querySelector("#ctx-set-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const saveBtn = el.querySelector("#ctx-set-save");
      saveBtn.disabled = true;
      const intField = (selector, fallback) => {
        const parsed = parseInt(el.querySelector(selector).value, 10);
        return Number.isFinite(parsed) ? parsed : fallback;
      };
      const body = {
        ai_provider: el.querySelector("#ctx-set-provider").value,
        ai_base_url: el.querySelector("#ctx-set-base-url").value.trim(),
        ai_model: el.querySelector("#ctx-set-model").value.trim(),
        ai_allow_cloud: el.querySelector("#ctx-set-allow-cloud").checked,
        reminders_shortcut_name: el.querySelector("#ctx-set-shortcut").value.trim() || "Add WhatsApp Reminder",
        enrich_auto_fast: el.querySelector("#ctx-set-enrich-auto-fast").checked,
        enrich_auto_deep: el.querySelector("#ctx-set-enrich-auto-deep").value || "idle_ac",
        enrich_active_days: intField("#ctx-set-enrich-active-days", 60),
        enrich_idle_seconds: intField("#ctx-set-enrich-idle-seconds", 300),
        enrich_coalesce_seconds: intField("#ctx-set-enrich-coalesce-seconds", 900),
        enrich_fast_vlm_enabled: el.querySelector("#ctx-set-enrich-fast-vlm").checked,
        enrich_fast_vlm_lookback_days: intField("#ctx-set-enrich-vlm-lookback", 3),
        enrich_fast_vlm_max_blobs: intField("#ctx-set-enrich-vlm-max-blobs", 10),
        enrich_vlm_backfill_enabled: el.querySelector("#ctx-set-enrich-vlm-backfill").checked,
      };
      const rawKey = el.querySelector("#ctx-set-api-key").value;
      if (rawKey.trim()) {
        body.ai_api_key = rawKey.trim();
      }
      try {
        const updated = await apiFetch("/api/settings", {
          method: "POST",
          body: JSON.stringify(body),
        });
        applyKeyStatus(Boolean(updated.ai_api_key_set));
        closeSettings();
        cfg.showToast("AI settings saved");
        refreshEnrichStatus();
        if (sheetState.open) {
          loadTargetContext();
        }
      } catch (err) {
        cfg.showToast(err.message || "Failed to save AI settings");
      } finally {
        saveBtn.disabled = false;
      }
    });

    return el;
  }

  function applyKeyStatus(isSet) {
    if (!settingsOverlay) return;
    const badge = settingsOverlay.querySelector("#ctx-set-key-badge");
    const clearBtn = settingsOverlay.querySelector("#ctx-set-key-clear");
    const keyInput = settingsOverlay.querySelector("#ctx-set-api-key");
    badge.classList.toggle("hidden", !isSet);
    clearBtn.classList.toggle("hidden", !isSet);
    keyInput.placeholder = isSet ? "Leave blank to keep saved key" : "Optional API key";
  }

  function formatEnrichStatusLabel(st) {
    if (!st || typeof st !== "object") return "Status unavailable";
    const activeDays = Number(st.active_days ?? st?.pending?.active_days ?? 60) || 0;
    const scopeTag = activeDays > 0 ? `${activeDays}d` : "all";
    if (st.running) {
      const tier = String(st.running_tier || st.active_tier || "").toLowerCase();
      if (tier === "deep") return `Running Deep (${scopeTag})…`;
      if (tier === "fast") return `Running Fast (${scopeTag})…`;
      return `Running (${scopeTag})…`;
    }
    const deepTotal = Number(st?.pending?.deep_total ?? st?.pending?.deep?.total ?? 0) || 0;
    const fastTotal = Number(st?.pending?.fast_total ?? st?.pending?.fast?.total ?? 0) || 0;
    if (fastTotal > 0 && deepTotal > 0) return `${fastTotal} Fast · ${deepTotal} Deep pending (${scopeTag})`;
    if (deepTotal > 0) return `${deepTotal} Deep pending (${scopeTag})`;
    if (fastTotal > 0) return `${fastTotal} Fast pending (${scopeTag})`;
    return `Up to date (${scopeTag})`;
  }

  async function refreshEnrichStatus() {
    if (!settingsOverlay) return null;
    const statusEl = settingsOverlay.querySelector("#ctx-enrich-status-text");
    const runBtn = settingsOverlay.querySelector("#ctx-enrich-run-deep");
    const cancelBtn = settingsOverlay.querySelector("#ctx-enrich-cancel");
    try {
      const st = await apiFetch("/api/enrich/status");
      if (!settingsOverlay) return st;
      statusEl.textContent = formatEnrichStatusLabel(st);
      const isRunning = Boolean(st?.running);
      runBtn.disabled = isRunning;
      cancelBtn.classList.toggle("hidden", !isRunning);
      cancelBtn.disabled = !isRunning;
      if (typeof cfg.onEnrichStatus === "function") cfg.onEnrichStatus(st);
      return st;
    } catch (_) {
      if (settingsOverlay) {
        statusEl.textContent = "Inactive";
        runBtn.disabled = true;
        cancelBtn.classList.add("hidden");
      }
      if (typeof cfg.onEnrichStatus === "function") cfg.onEnrichStatus(null);
      return null;
    }
  }

  function closeSettings() {
    if (enrichPollTimer !== null) {
      clearInterval(enrichPollTimer);
      enrichPollTimer = null;
    }
    if (settingsOverlay) settingsOverlay.classList.add("hidden");
  }

  async function openSettings() {
    ensureSettingsDom();
    settingsOverlay.classList.remove("hidden");
    if (enrichPollTimer !== null) clearInterval(enrichPollTimer);
    enrichPollTimer = setInterval(() => {
      refreshEnrichStatus();
    }, 2500);
    refreshEnrichStatus();
    try {
      const s = await apiFetch("/api/settings");
      settingsOverlay.querySelector("#ctx-set-provider").value = s.ai_provider || "apple-fm-26";
      settingsOverlay.querySelector("#ctx-set-base-url").value = s.ai_base_url || "";
      settingsOverlay.querySelector("#ctx-set-model").value = s.ai_model || "";
      settingsOverlay.querySelector("#ctx-set-allow-cloud").checked = Boolean(s.ai_allow_cloud);
      settingsOverlay.querySelector("#ctx-set-api-key").value = "";
      settingsOverlay.querySelector("#ctx-set-shortcut").value = s.reminders_shortcut_name || "Add WhatsApp Reminder";
      settingsOverlay.querySelector("#ctx-set-enrich-auto-fast").checked = Boolean(s.enrich_auto_fast ?? true);
      settingsOverlay.querySelector("#ctx-set-enrich-auto-deep").value = s.enrich_auto_deep || "idle_ac";
      settingsOverlay.querySelector("#ctx-set-enrich-active-days").value = String(s.enrich_active_days ?? 60);
      settingsOverlay.querySelector("#ctx-set-enrich-idle-seconds").value = String(s.enrich_idle_seconds ?? 300);
      settingsOverlay.querySelector("#ctx-set-enrich-coalesce-seconds").value = String(s.enrich_coalesce_seconds ?? 900);
      settingsOverlay.querySelector("#ctx-set-enrich-fast-vlm").checked = Boolean(s.enrich_fast_vlm_enabled ?? true);
      settingsOverlay.querySelector("#ctx-set-enrich-vlm-lookback").value = String(s.enrich_fast_vlm_lookback_days ?? 3);
      settingsOverlay.querySelector("#ctx-set-enrich-vlm-max-blobs").value = String(s.enrich_fast_vlm_max_blobs ?? 10);
      settingsOverlay.querySelector("#ctx-set-enrich-vlm-backfill").checked = Boolean(s.enrich_vlm_backfill_enabled);
      applyKeyStatus(Boolean(s.ai_api_key_set));
    } catch (err) {
      cfg.showToast(err.message || "Failed to load AI settings");
    }
  }

  let suppressContextMenuUntil = 0;
  let globalTriggersBound = false;

  function parseAiTarget(el) {
    if (!el || !el.dataset || !el.dataset.aiTarget) return null;
    try {
      const parsed = JSON.parse(el.dataset.aiTarget);
      if (parsed && typeof parsed === "object" && parsed.target_type && parsed.target_key) {
        return parsed;
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  function attachLongPress(container, selector, getTarget) {
    if (!container || !selector || typeof getTarget !== "function") return () => {};
    let timer = null;
    let startX = 0;
    let startY = 0;
    let activeTargetEl = null;
    let activePointerId = null;
    let firedPointerId = null;
    let suppressClickUntil = 0;

    const cancelTimer = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      activeTargetEl = null;
      activePointerId = null;
    };

    const hasSelection = () => {
      try {
        return Boolean(window.getSelection && String(window.getSelection()).trim());
      } catch (_) {
        return false;
      }
    };

    const onPointerDown = (ev) => {
      if (ev.pointerType === "mouse") return;
      if (activePointerId !== null && ev.pointerId !== activePointerId) {
        cancelTimer();
        return;
      }
      const rawTarget = ev.target && ev.target.closest ? ev.target : null;
      if (!rawTarget) return;
      if (rawTarget.closest("input, select, textarea, [contenteditable]")) return;
      const matched = rawTarget.closest(selector);
      if (!matched || !container.contains(matched)) return;
      // Allow long-press directly on <button data-ai-target>, but ignore inner interactive controls.
      const interactive = rawTarget.closest("a, button, audio, video");
      if (interactive && interactive !== matched && matched.contains(interactive)) return;
      cancelTimer();
      startX = ev.clientX;
      startY = ev.clientY;
      activeTargetEl = matched;
      activePointerId = ev.pointerId;
      timer = setTimeout(() => {
        const el = activeTargetEl;
        const pid = activePointerId;
        timer = null;
        activeTargetEl = null;
        activePointerId = null;
        if (!el || hasSelection()) return;
        const target = getTarget(el, ev);
        if (target) {
          firedPointerId = pid;
          suppressContextMenuUntil = Date.now() + 1000;
          open(target);
        }
      }, 500);
    };

    const onPointerMove = (ev) => {
      if (timer === null || ev.pointerId !== activePointerId) return;
      if (hasSelection() || Math.hypot(ev.clientX - startX, ev.clientY - startY) > 10) {
        cancelTimer();
      }
    };

    const onPointerUp = (ev) => {
      if (ev.pointerId === firedPointerId) {
        suppressClickUntil = Date.now() + 450;
        firedPointerId = null;
      }
      if (ev.pointerId === activePointerId) {
        cancelTimer();
      }
    };

    const onPointerCancel = (ev) => {
      if (ev.pointerId === firedPointerId) firedPointerId = null;
      if (ev.pointerId === activePointerId) cancelTimer();
    };

    const onClickCapture = (ev) => {
      if (Date.now() < suppressClickUntil) {
        ev.preventDefault();
        ev.stopPropagation();
        suppressClickUntil = 0;
      }
    };

    container.addEventListener("pointerdown", onPointerDown, { passive: true });
    container.addEventListener("pointermove", onPointerMove, { passive: true });
    container.addEventListener("pointerup", onPointerUp, { passive: true });
    container.addEventListener("pointercancel", onPointerCancel, { passive: true });
    container.addEventListener("scroll", cancelTimer, { passive: true, capture: true });
    container.addEventListener("click", onClickCapture, { capture: true });

    return () => {
      cancelTimer();
      firedPointerId = null;
      container.removeEventListener("pointerdown", onPointerDown);
      container.removeEventListener("pointermove", onPointerMove);
      container.removeEventListener("pointerup", onPointerUp);
      container.removeEventListener("pointercancel", onPointerCancel);
      container.removeEventListener("scroll", cancelTimer, { capture: true });
      container.removeEventListener("click", onClickCapture, { capture: true });
    };
  }

  function bindGlobalTriggers() {
    if (globalTriggersBound) return;
    globalTriggersBound = true;

    document.addEventListener("click", (ev) => {
      const btn = ev.target && ev.target.closest ? ev.target.closest(".card-ai-btn, .msg-ai-btn") : null;
      if (!btn) return;
      const host = btn.closest("[data-ai-target]");
      if (!host) return;
      const target = parseAiTarget(host);
      if (!target) return;
      ev.preventDefault();
      ev.stopPropagation();
      open(target);
    });

    document.addEventListener("contextmenu", (ev) => {
      if (Date.now() < suppressContextMenuUntil) {
        ev.preventDefault();
        return;
      }
      try {
        if (window.getSelection && String(window.getSelection()).trim()) return;
      } catch (_) {}
      const rawTarget = ev.target && ev.target.closest ? ev.target : null;
      if (!rawTarget) return;
      if (rawTarget.closest("input, textarea, select, [contenteditable]")) return;
      const host = rawTarget.closest("[data-ai-target]");
      if (!host) return;
      const innerMedia = rawTarget.closest("a, audio, video");
      if (innerMedia && innerMedia !== host && host.contains(innerMedia)) return;
      const target = parseAiTarget(host);
      if (!target) return;
      ev.preventDefault();
      open(target);
    });

    if (document.body) {
      attachLongPress(document.body, "[data-ai-target]", (el) => parseAiTarget(el));
    }
  }

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (settingsOverlay && !settingsOverlay.classList.contains("hidden")) {
      closeSettings();
    } else if (sheetOverlay && !sheetOverlay.classList.contains("hidden")) {
      closeSheet();
    }
  });

  function configure(options = {}) {
    if (typeof options.getVaultParam === "function") cfg.getVaultParam = options.getVaultParam;
    if (typeof options.getMediaUrl === "function") cfg.getMediaUrl = options.getMediaUrl;
    if (typeof options.onJumpToMessage === "function") cfg.onJumpToMessage = options.onJumpToMessage;
    if (typeof options.onEnrichStatus === "function") cfg.onEnrichStatus = options.onEnrichStatus;
    if (typeof options.showToast === "function") cfg.showToast = options.showToast;
    bindGlobalTriggers();
  }

  window.ContextualAI = {
    configure,
    open,
    close: closeSheet,
    openSettings,
    closeSettings,
    buildIcsUrl,
    attachLongPress,
    parseAiTarget,
    bindGlobalTriggers,
  };
})();
