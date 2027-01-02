(() => {
  "use strict";

  const ENRICH_TASK_META = [
    { key: "transcript", badge: "Transcript", label: "Transcript" },
    { key: "ocr", badge: "OCR", label: "OCR text" },
    { key: "describe", badge: "Scene", label: "Scene description" },
    { key: "action", badge: "Action", label: "Action" },
    { key: "labels", badge: "Label", label: "Labels" },
    { key: "summary", badge: "Summary", label: "Summary" },
    { key: "minutes", badge: "Minutes", label: "Minutes" },
    { key: "actions", badge: "Actions", label: "Actions" },
    { key: "receipt", badge: "Receipt", label: "Receipt" },
  ];
  const ENRICH_BADGE_BY_TASK = {
    ...Object.fromEntries(ENRICH_TASK_META.map((t) => [t.key, t.badge])),
    faces: "Person",
  };

  // Pure helper: derive WhatsApp Web & desktop/mobile app URLs.
  // Returns mode "direct" when phone digits are known, "copy_open" when only
  // display_name is available (groups @g.us and unmapped @lid), or null otherwise.
  // Exported for Node unit tests when loaded outside a browser DOM.
  function deriveWhatsAppLinks(target) {
    const info = target && typeof target === "object" ? target : {};
    const jid = typeof info.chat_jid === "string" ? info.chat_jid.trim() : "";
    const canonJid = typeof info.canonical_jid === "string" ? info.canonical_jid.trim() : "";
    const rawPhone = typeof info.phone_number === "string" ? info.phone_number : "";
    const displayName = typeof info.display_name === "string" ? info.display_name.trim() : "";

    const effectiveJid = canonJid || jid;
    const jidMatch = /^(\d+)@s\.whatsapp\.net$/.exec(effectiveJid);
    let digits = jidMatch ? jidMatch[1] : "";
    if (!digits && !jid.endsWith("@g.us") && !canonJid.endsWith("@g.us") && rawPhone) {
      const cleaned = rawPhone.replace(/\D+/g, "");
      if (cleaned.length >= 5) {
        digits = cleaned;
      }
    }

    if (digits) {
      return {
        mode: "direct",
        digits,
        displayName,
        web: `https://web.whatsapp.com/send?phone=${digits}`,
        app: `whatsapp://send?phone=${digits}`,
      };
    }
    if (displayName) {
      return {
        mode: "copy_open",
        digits: "",
        displayName,
        web: "https://web.whatsapp.com/",
        app: "whatsapp://",
      };
    }
    return null;
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderRichText(text, mentions) {
    const raw = String(text || "");
    if (!raw) return "";
    const mentionMap = mentions && typeof mentions === "object" ? mentions : null;
    const tokenRe = /https?:\/\/[^\s<>"]+|(\d{10,16}(?::\d+)?@lid)\b|@(\d{8,})/g;
    let out = "";
    let lastIdx = 0;
    let m;
    while ((m = tokenRe.exec(raw)) !== null) {
      if (m.index > lastIdx) {
        out += escapeHtml(raw.slice(lastIdx, m.index));
      }
      if (m[1]) {
        const lidToken = m[1];
        const name = mentionMap && Object.prototype.hasOwnProperty.call(mentionMap, lidToken)
          ? mentionMap[lidToken]
          : null;
        if (name) {
          out += `<span class="mention">${escapeHtml(name)}</span>`;
        } else {
          out += escapeHtml(m[0]);
        }
      } else if (m[2]) {
        const prev = m.index > 0 ? raw[m.index - 1] : "";
        const validBoundary = !prev || !/[A-Za-z0-9/.\-]/.test(prev);
        const name = validBoundary && mentionMap && Object.prototype.hasOwnProperty.call(mentionMap, m[2])
          ? mentionMap[m[2]]
          : null;
        if (name) {
          out += `<span class="mention">@${escapeHtml(name)}</span>`;
        } else {
          out += escapeHtml(m[0]);
        }
      } else {
        const safeUrl = escapeHtml(m[0]);
        out += `<a href="${safeUrl}" target="_blank" rel="noopener noreferrer">${safeUrl}</a>`;
      }
      lastIdx = tokenRe.lastIndex;
    }
    if (lastIdx < raw.length) {
      out += escapeHtml(raw.slice(lastIdx));
    }
    return out;
  }

  const VIEW_RETURN_LABELS = {
    chats: "Chats",
    media: "Media",
    people: "People",
    topics: "Topics",
    profiles: "Profiles",
    receipts: "Receipts",
    actions: "Actions",
    storage: "Storage",
    sources: "Backups",
    locations: "Locations",
    ai: "AI",
  };

  function deriveJumpReturnLabel(origin) {
    const o = origin && typeof origin === "object" ? origin : {};
    if (o.label) return String(o.label);
    if (o.view === "topics") {
      return o.activeTopicId ? "Topic" : (o.topicsMode === "profiles" ? "Profiles" : "Topics");
    }
    if (o.view === "chats") {
      if (o.infoOpen) {
        return o.infoView === "media"
          ? "Chat Media"
          : o.infoView === "starred"
            ? "Starred"
            : o.infoView === "minutes"
              ? "Minutes"
              : "Info";
      }
      if (o.globalSearchMode && o.mobileChatOpen === false) return "Search";
      if (o.fromStanzaId) return "Previous";
      return "Chats";
    }
    return VIEW_RETURN_LABELS[o.view] || "Back";
  }

  function pushJumpReturnFrame(stack, origin, maxDepth = 20) {
    const nextStack = Array.isArray(stack) ? stack.slice() : [];
    const o = origin && typeof origin === "object" ? origin : {};
    const frame = {
      id: o.id,
      view: o.view || "chats",
      label: deriveJumpReturnLabel(o),
      scrollTop: Number.isFinite(o.scrollTop) ? Math.max(0, o.scrollTop) : 0,
      chatJid: o.chatJid || null,
      fromStanzaId: o.fromStanzaId || null,
      infoOpen: Boolean(o.infoOpen),
      infoView: o.infoView || "main",
      infoMediaTab: o.infoMediaTab || "media",
      infoScrollTop: Number.isFinite(o.infoScrollTop) ? Math.max(0, o.infoScrollTop) : 0,
      mobileChatOpen: o.mobileChatOpen == null ? null : Boolean(o.mobileChatOpen),
      globalSearchMode: Boolean(o.globalSearchMode),
      topicsMode: o.topicsMode || "topics",
      activeTopicId: o.activeTopicId || null,
    };
    const top = nextStack.length ? nextStack[nextStack.length - 1] : null;
    if (
      top &&
      top.view === frame.view &&
      top.chatJid === frame.chatJid &&
      top.fromStanzaId === frame.fromStanzaId &&
      top.infoOpen === frame.infoOpen &&
      top.infoView === frame.infoView &&
      top.mobileChatOpen === frame.mobileChatOpen
    ) {
      nextStack[nextStack.length - 1] = frame;
    } else {
      nextStack.push(frame);
    }
    const capped = maxDepth > 0 && nextStack.length > maxDepth ? nextStack.slice(-maxDepth) : nextStack;
    return { stack: capped, frame };
  }

  function popJumpReturnFramesAfter(stack, targetId) {
    const nextStack = Array.isArray(stack) ? stack.slice() : [];
    let restoredFrame = null;
    while (nextStack.length > 0 && nextStack[nextStack.length - 1].id > targetId) {
      restoredFrame = nextStack.pop();
    }
    return { stack: nextStack, restoredFrame };
  }

  if (typeof document === "undefined") {
    if (typeof module !== "undefined" && module.exports) {
      module.exports = {
        deriveWhatsAppLinks,
        renderRichText,
        deriveJumpReturnLabel,
        pushJumpReturnFrame,
        popJumpReturnFramesAfter,
      };
    }
    return;
  }

  const SENDER_COLORS = [
    "#1f7a8c", "#c84b31", "#6a4c93", "#2b9348", "#d97706",
    "#0f766e", "#be185d", "#2563eb", "#9333ea", "#b45309",
  ];

  const SIDEBAR_PAGE_SIZE = 250;
  const STORAGE_PAGE_SIZE = 200;
  const THEME_STORAGE_KEY = "wa_vault_theme";
  const SIDEBAR_BADGE_STATUSES = new Set(["safe_to_clear", "needs_import", "vault_only"]);

  const state = {
    view: "chats",
    allChats: [],
    chats: [],
    sidebarLimit: SIDEBAR_PAGE_SIZE,
    storageChats: [],
    storageByJid: new Map(),
    storageLimit: STORAGE_PAGE_SIZE,
    selectedStorageJids: new Set(),
    storageSort: "overlap_desc",
    sidebarFilter: "all",
    activeChatJid: null,
    activeChat: null,
    infoOpen: false,
    infoView: "main",
    infoMediaTab: "media",
    infoCounts: { media: 0, links: 0, docs: 0, starred: 0 },
    infoMediaItems: [],
    infoMediaHasMore: false,
    infoStarredItems: [],
    infoStarredHasMore: false,
    infoThreadData: null,
    infoThreadWindow: null,
    infoThreadEngineByTask: {},
    receiptsCategory: "",
    receiptsTopic: "",
    receiptsSort: "date_desc",
    receiptsItems: [],
    actionsKind: "",
    actionsTopic: "",
    actionsSort: "date_asc",
    actionsItems: [],
    actionsCounts: { event: 0, task: 0, reminder: 0 },
    topicsMode: "topics",
    topicsKind: "",
    topicsSort: "default",
    topicsItems: [],
    topicsCounts: null,
    activeTopicId: null,
    activeTopicDetail: null,
    activeTopicBriefingWindow: null,
    profilesRelevance: "",
    profilesSort: "default",
    profilesItems: [],
    profilesCounts: null,
    infoMediaPersonUuid: "",
    syncedPeople: [],
    activePersonUuids: [],
    peopleMatchMode: "all",
    peopleMediaType: "all",
    personMediaItems: [],
    personMediaTotal: 0,
    personMediaHasMore: false,
    mediaBucket: "in",
    mediaStatus: "unsaved",
    mediaLikelyQuality: "all",
    mediaLibraryId: "",
    mediaType: "all",
    mediaHasNamedPerson: false,
    mediaHasPriorityPerson: false,
    mediaPersonUuid: "",
    mediaChatJid: "",
    mediaSort: "priority",
    mediaQ: "",
    mediaFromDate: "",
    mediaToDate: "",
    mediaLoaded: false,
    mediaFiltersDrawerOpen: false,
    mediaBulkSheetOpen: false,
    mediaItems: [],
    mediaTotal: 0,
    mediaCounts: {
      unsaved: 0,
      likely: 0,
      likely_vault_better: 0,
      likely_same: 0,
      likely_photos_better: 0,
      queued: 0,
      queued_likely: 0,
      saved: 0,
      ignored: 0,
      total: 0,
      queued_bytes: 0,
      in_total: 0,
      out_total: 0,
      ignored_chats_count: 0,
      hidden_by_ignored_chats: 0,
      priority_people_count: 0,
    },
    queuedSummary: {
      queued_count: 0,
      queued_bytes: 0,
      queued_likely: 0,
    },
    ignoredChatJids: new Set(),
    ignoredChatsData: {
      ignored_chats: [],
      noise_suggestions: [],
    },
    mediaLastToggledSha: null,
    mediaLibrariesOpen: false,
    photosSyncStatus: null,
    mediaBulkErrorsExpanded: false,
    mediaBulkAlert: null,
    mediaBulkLikelyWarnOpen: false,
    lightboxVisualCompareCollapsed: false,
    lightboxVisualMatch: null,
    latestSnapshotDate: null,
    snapshotCount: 0,
    sourcesCache: [],
    lastBackupCheck: null,
    bulkImportTargetJids: [],
    bulkImportScope: "chats",
    bannerDismissed: false,
    lightboxStanzaId: null,
    lightboxChatJid: null,
    lightboxItems: [],
    lightboxIndex: -1,
    messages: [],
    hasMoreBefore: false,
    hasMoreAfter: false,
    globalSearchMode: false,
    jumpReturnStack: [],
    importTimer: null,
    folderCurrentPath: "",
    folderParentPath: null,
    locations: [],
    accounts: [],
    activeLocationId: null,
    activeLocation: null,
    moveTimer: null,
    folderModalConfig: null,
    pendingLocationChoice: null,
    pendingMoveConflict: null,
    pendingAccountMismatch: null,
  };

  function vaultQueryParam(prefix = "?") {
    return state.activeLocationId
      ? `${prefix}vault=${encodeURIComponent(state.activeLocationId)}`
      : "";
  }

  function mediaUrlFor(sha256, extraParams = "") {
    const parts = [];
    if (extraParams) parts.push(extraParams);
    if (state.activeLocationId) {
      parts.push(`vault=${encodeURIComponent(state.activeLocationId)}`);
    }
    const qs = parts.length ? `?${parts.join("&")}` : "";
    return `/media/${encodeURIComponent(sha256)}${qs}`;
  }

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function fmtBytes(bytes) {
    let val = Number(bytes || 0);
    const units = ["B", "KB", "MB", "GB", "TB"];
    for (let i = 0; i < units.length; i++) {
      if (val < 1024 || i === units.length - 1) {
        return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[i]}`;
      }
      val /= 1024;
    }
    return "0 B";
  }

  function fmtFilesBytes(count, bytes) {
    const n = Number(count || 0);
    if (n === 0 && Number(bytes || 0) === 0) return "0 files · 0 B";
    return `${n.toLocaleString()} file${n === 1 ? "" : "s"} · ${fmtBytes(bytes || 0)}`;
  }

  function fmtDate(ts) {
    if (!ts) return "—";
    const d = new Date(ts * 1000);
    return d.toISOString().slice(0, 10);
  }

  function fmtTime(ts) {
    if (!ts) return "";
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  }

  function fmtDayPill(ts) {
    if (!ts) return "Unknown date";
    const d = new Date(ts * 1000);
    return d.toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
  }

  function fmtSnapshotDateTime(raw) {
    if (!raw) return "";
    const s = String(raw).trim();
    if (!/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(s)) return s;
    let iso = s.replace(" ", "T");
    if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(iso)) iso += "Z";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return s;
    const pad2 = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }

  function fmtLocalDateTime(rawTs) {
    const n = Number(rawTs || 0);
    if (!n) return "";
    const sec = n > 1e12 ? n / 1000 : n;
    const d = new Date(sec * 1000);
    if (Number.isNaN(d.getTime())) return "";
    const pad2 = (v) => String(v).padStart(2, "0");
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }

  function isIosUserAgent() {
    const ua = navigator.userAgent || "";
    if (/iPhone|iPad|iPod/i.test(ua)) return true;
    return navigator.platform === "MacIntel" && Number(navigator.maxTouchPoints || 0) > 1;
  }

  function colorFor(seed) {
    let h = 0;
    const s = String(seed || "");
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return SENDER_COLORS[h % SENDER_COLORS.length];
  }

  function initials(name) {
    const clean = String(name || "?").trim().replace(/^[\u202a-\u202e+]/g, "");
    const parts = clean.split(/\s+/).filter(Boolean);
    if (!parts.length) return "?";
    return parts.slice(0, 2).map((p) => p[0]).join("").toUpperCase();
  }

  function storageStatusLabel(status) {
    switch (status) {
      case "safe_to_clear": return "Safe to Clear";
      case "needs_import": return "Needs Import";
      case "vault_only": return "Vault Only";
      case "text_only":
      default:
        return "Text Only";
    }
  }

  function backupStatusMeta(status) {
    switch (status) {
      case "new_backup": return { label: "New Backup", cls: "badge-backup-new", action: true };
      case "updated_backup": return { label: "Updated Backup", cls: "badge-backup-updated", action: true };
      case "imported": return { label: "Imported", cls: "badge-backup-imported", action: false };
      case "in_progress": return { label: "Backup in Progress", cls: "badge-backup-progress", action: false };
      case "offline":
      default:
        return { label: "Offline", cls: "badge-backup-offline", action: false };
    }
  }

  function isVideoType(msgType) {
    const t = Number(msgType);
    return t === 2 || t === 11;
  }

  function isVideoMediaItem(item) {
    if (!item || typeof item !== "object") return false;
    return isVideoType(item.msgType ?? item.msg_type) || String(item.mime || "").toLowerCase().startsWith("video/");
  }

  function mediaThumbUrlFor(sha256, msgType) {
    if (!sha256) return null;
    if (isVideoType(msgType)) return mediaUrlFor(sha256, "thumb=1");
    const t = Number(msgType);
    if (t === 1 || t === 15) return mediaUrlFor(sha256);
    return null;
  }

  function mediaTypeIcon(msgType) {
    switch (Number(msgType)) {
      case 1: return "📷";
      case 2: return "🎬";
      case 3: return "🎤";
      case 8: return "📄";
      case 11: return "GIF";
      case 15: return "🏷️";
      case 46: return "📊";
      default: return "";
    }
  }

  function mediaTypeLabel(msgType) {
    switch (Number(msgType)) {
      case 1: return "Photo";
      case 2: return "Video";
      case 3: return "Voice Note";
      case 8: return "Document";
      case 11: return "GIF";
      case 15: return "Sticker";
      case 46: return "Poll";
      default: return "Media";
    }
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3400);
  }

  async function api(url, opts = {}) {
    const method = String(opts.method || "GET").toUpperCase();
    const isGet = method === "GET";
    const headers = opts.body !== undefined
      ? { "Content-Type": "application/json", ...(opts.headers || {}) }
      : { ...(opts.headers || {}) };
    const fetchOpts = { ...opts, headers };
    let res;
    try {
      res = await fetch(url, fetchOpts);
    } catch (err) {
      if (isGet && err && err.name === "TypeError") {
        await new Promise((r) => setTimeout(r, 80));
        res = await fetch(url, fetchOpts);
      } else {
        throw err;
      }
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function extractDomain(rawUrl) {
    try {
      return new URL(rawUrl).hostname.replace(/^www\./, "");
    } catch (_) {
      return rawUrl || "Link";
    }
  }

  // Theme persistence & toggle (strictly UI preference only)
  function initTheme() {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") {
        document.documentElement.setAttribute("data-theme", saved);
      }
    } catch (_) {}
  }
  initTheme();

  $("#theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch (_) {}
  });

  // Mobile chat navigation state (single responsive DOM)
  function setMobileChatOpen(open) {
    const isOpen = !!open;
    document.body.classList.toggle("mobile-chat-open", isOpen);
    $("#view-chats").classList.toggle("mobile-chat-open", isOpen);
    $("#app-shell").classList.toggle("mobile-chat-open", isOpen);
  }

  // View switching
  let jumpReturnSeq = 0;

  function getViewScrollContainer(viewName) {
    if (viewName === "media") return $("#media-panel-scroll");
    if (viewName === "chats") return $("#messages-scroll");
    return $(`#view-${viewName} .panel-page`);
  }

  function renderJumpReturnButton() {
    const btn = $("#mobile-chat-back-btn");
    const labelEl = $("#mobile-chat-back-label");
    if (!btn) return;
    const top = state.jumpReturnStack.length ? state.jumpReturnStack[state.jumpReturnStack.length - 1] : null;
    if (top) {
      const label = top.label || "Back";
      btn.classList.add("has-return-target");
      btn.title = `Back to ${label}`;
      btn.setAttribute("aria-label", `Back to ${label}`);
      if (labelEl) labelEl.textContent = label;
    } else {
      btn.classList.remove("has-return-target");
      btn.title = "Back to chats";
      btn.setAttribute("aria-label", "Back to chats");
      if (labelEl) labelEl.textContent = "";
    }
  }

  function captureAndPushJumpReturn(extra = {}) {
    const view = extra.view || state.view || "chats";
    const scrollEl = getViewScrollContainer(view);
    const infoBody = $("#info-drawer-body");
    const isMobileOpen = $("#view-chats")?.classList.contains("mobile-chat-open");
    const origin = {
      view,
      scrollTop: scrollEl ? scrollEl.scrollTop : 0,
      chatJid: state.activeChatJid || null,
      fromStanzaId: null,
      infoOpen: Boolean(state.infoOpen),
      infoView: state.infoView || "main",
      infoMediaTab: state.infoMediaTab || "media",
      infoScrollTop: infoBody ? infoBody.scrollTop : 0,
      mobileChatOpen: extra.mobileChatOpen !== undefined ? extra.mobileChatOpen : (view === "chats" ? Boolean(isMobileOpen) : null),
      globalSearchMode: Boolean(state.globalSearchMode),
      topicsMode: state.topicsMode || "topics",
      activeTopicId: state.activeTopicId || null,
      ...extra,
      id: ++jumpReturnSeq,
    };
    const res = pushJumpReturnFrame(state.jumpReturnStack, origin);
    state.jumpReturnStack = res.stack;
    try {
      window.history.pushState({ waJumpReturnId: res.frame.id }, "");
    } catch (_) {}
    renderJumpReturnButton();
    return res.frame;
  }

  function clearJumpReturnStack() {
    state.jumpReturnStack = [];
    renderJumpReturnButton();
  }

  async function restoreJumpReturnFrame(frame) {
    if (!frame) return;
    if (frame.view !== "chats") {
      switchView(frame.view, { skipLoad: true });
      if (state.infoOpen) toggleInfoDrawer(false);
      const scrollEl = getViewScrollContainer(frame.view);
      if (scrollEl) {
        scrollEl.scrollTop = frame.scrollTop || 0;
        requestAnimationFrame(() => {
          scrollEl.scrollTop = frame.scrollTop || 0;
        });
      }
      renderJumpReturnButton();
      return;
    }

    if (state.view !== "chats") {
      switchView("chats", { skipLoad: true });
    }
    if (frame.mobileChatOpen === false) {
      if (state.infoOpen) toggleInfoDrawer(false);
      setMobileChatOpen(false);
      renderJumpReturnButton();
      return;
    }

    setMobileChatOpen(true);
    const scrollEl = $("#messages-scroll");
    if (frame.chatJid && frame.chatJid !== state.activeChatJid) {
      if (state.infoOpen) toggleInfoDrawer(false);
      await openChat(frame.chatJid, {
        preserveReturnStack: true,
        ...(frame.fromStanzaId ? { aroundStanzaId: frame.fromStanzaId } : {}),
      });
      if (!frame.fromStanzaId && scrollEl && state.activeChatJid === frame.chatJid) {
        scrollEl.scrollTop = frame.scrollTop || 0;
        requestAnimationFrame(() => {
          scrollEl.scrollTop = frame.scrollTop || 0;
        });
      }
    } else if (frame.fromStanzaId) {
      await jumpToStanza(frame.fromStanzaId, { preserveReturnStack: true });
    } else if (scrollEl) {
      cancelJumpAnchor();
      scrollEl.scrollTop = frame.scrollTop || 0;
      requestAnimationFrame(() => {
        scrollEl.scrollTop = frame.scrollTop || 0;
      });
    }

    if (frame.infoOpen) {
      state.infoView = frame.infoView || "main";
      state.infoMediaTab = frame.infoMediaTab || "media";
      await toggleInfoDrawer(true, { preserveView: true });
      const infoBody = $("#info-drawer-body");
      if (infoBody) {
        infoBody.scrollTop = frame.infoScrollTop || 0;
        requestAnimationFrame(() => {
          infoBody.scrollTop = frame.infoScrollTop || 0;
        });
      }
    } else if (state.infoOpen) {
      toggleInfoDrawer(false);
    }

    renderJumpReturnButton();
  }

  function navigateBackFromChat() {
    if (state.jumpReturnStack.length > 0) {
      const frame = state.jumpReturnStack.pop();
      renderJumpReturnButton();
      restoreJumpReturnFrame(frame);
      if (window.history && window.history.state && window.history.state.waJumpReturnId === frame.id) {
        try {
          window.history.back();
        } catch (_) {}
      }
      return;
    }
    setMobileChatOpen(false);
    if (state.infoOpen) toggleInfoDrawer(false);
  }

  window.addEventListener("popstate", (ev) => {
    const targetId = ev.state && typeof ev.state.waJumpReturnId === "number" ? ev.state.waJumpReturnId : 0;
    const res = popJumpReturnFramesAfter(state.jumpReturnStack, targetId);
    state.jumpReturnStack = res.stack;
    renderJumpReturnButton();
    if (res.restoredFrame) {
      restoreJumpReturnFrame(res.restoredFrame);
    }
  });

  function switchView(viewName, opts = {}) {
    state.view = viewName;
    setMobileChatOpen(false);
    $$(".rail-btn[data-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    $$(".view").forEach((v) => v.classList.remove("active"));
    $(`#view-${viewName}`).classList.add("active");
    if (viewName !== "media") {
      const st = state.photosSyncStatus;
      const activeJob = Boolean(st && (st.sync_running || st.running || st.save_job?.running));
      if (!activeJob) clearMediaStatusPoll();
    }
    if (viewName !== "media" && viewName !== "people") {
      state.mediaBulkSheetOpen = false;
    }
    renderMediaBulkBar();
    if (viewName !== "ai") {
      clearEnrichStatusPoll();
      clearFaceSyncPoll();
    }
    if (opts.skipLoad) return;
    if (viewName === "topics") {
      loadTopicsSection();
    }
    if (viewName === "people") {
      loadPeopleView(opts.personUuid || null);
      loadPhotosSyncStatus({ schedulePoll: false });
    }
    if (viewName === "media") {
      loadMediaView();
    }
    if (viewName === "receipts") {
      loadReceiptsView();
    }
    if (viewName === "actions") {
      loadActionsView();
    }
    if (viewName === "storage") {
      loadStorageTable();
      loadStorageMaintenance();
    }
    if (viewName === "sources") {
      loadSources();
      if (opts.skipBackupCheck && state.lastBackupCheck) {
        renderWatchedBackups(state.lastBackupCheck);
      } else {
        checkBackups();
      }
      loadDesktopSyncStatus();
    }
    if (viewName === "locations") {
      refreshLocations();
    }
    if (viewName === "ai") {
      loadEnrichStatus();
      loadFaceSyncStatus();
      loadFaceSettings();
      if (window.ContextualAI) window.ContextualAI.loadSettings();
    }
  }

  function reloadActivePanelView() {
    if (state.view === "topics") loadTopicsSection();
    if (state.view === "people") loadPeopleView(state.activePersonUuids);
    if (state.view === "media") loadMediaView();
    if (state.view === "receipts") loadReceiptsView();
    if (state.view === "actions") loadActionsView();
    if (state.view === "storage") loadStorageTable();
    if (state.view === "sources") loadSources();
    if (state.view === "ai") {
      loadEnrichStatus();
      loadFaceSyncStatus();
      loadFaceSettings();
      if (window.ContextualAI) window.ContextualAI.loadSettings();
    }
  }

  $$(".rail-btn[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      clearJumpReturnStack();
      switchView(btn.dataset.view);
    });
  });

  // Global Backup Check & Startup Banner
  let backupHighlightTimer = null;
  function selectBackupForImport(uri, isEncrypted) {
    if (!uri) return;
    $("#add-source-uri").value = uri;
    const rows = $$("#watched-backups-list .disc-row");
    let matchedRow = null;
    rows.forEach((row) => {
      row.classList.remove("disc-row-highlight");
      if (!matchedRow && (row.dataset.uri || "") === uri) {
        matchedRow = row;
      }
    });
    if (matchedRow) {
      matchedRow.classList.add("disc-row-highlight");
      clearTimeout(backupHighlightTimer);
      backupHighlightTimer = setTimeout(() => {
        matchedRow.classList.remove("disc-row-highlight");
      }, 2400);
    }
    $("#add-source-form").scrollIntoView({ behavior: "smooth", block: "center" });
    const focusEl = isEncrypted ? $("#add-source-password") : $("#add-source-submit");
    if (focusEl) focusEl.focus({ preventScroll: true });
  }

  function renderWatchedBackups(data) {
    const listEl = $("#watched-backups-list");
    const checkedEl = $("#backups-checked-at");
    if (checkedEl) {
      checkedEl.textContent = data.checked_at ? `Last checked: ${data.checked_at}` : "";
    }
    const backups = data.backups || [];
    if (!listEl) return;
    if (!backups.length) {
      listEl.innerHTML = `<div class="muted small">No local Finder or watched backups detected yet. Add a folder or <code>ssh://</code> path below.</div>`;
      return;
    }
    listEl.innerHTML = backups.map((b) => {
      const meta = backupStatusMeta(b.status);
      const title = b.device_name || b.name || b.uri || b.path || "iPhone Backup";
      const targetUri = b.uri || b.path || "";
      const subParts = [];
      if (b.status === "in_progress") {
        if (b.in_progress_date) subParts.push(`Started: ${fmtSnapshotDateTime(b.in_progress_date)}`);
        subParts.push("Finder backup is still uploading — finish it, then click Check for New Backups.");
      } else if (b.status === "offline" && b.error) {
        subParts.push(b.error);
      }
      if (b.snapshot_date) subParts.push(`Snapshot: ${fmtSnapshotDateTime(b.snapshot_date)}`);
      if (b.is_encrypted != null) subParts.push(b.is_encrypted ? "Encrypted" : "Unencrypted");
      if (b.device_udid) subParts.push(b.device_udid);
      const isEncryptedAttr = b.is_encrypted === false ? "false" : "true";
      const btnHtml = meta.action && targetUri
        ? `<button type="button" class="btn btn-sm btn-primary watched-select-btn" data-uri="${escapeHtml(targetUri)}" data-encrypted="${isEncryptedAttr}">Select / Import</button>`
        : "";
      return `
        <div class="disc-row" data-uri="${escapeHtml(targetUri)}">
          <div class="disc-info">
            <div class="disc-title-row">
              <strong>${escapeHtml(title)}</strong>
              <span class="badge ${meta.cls}">${escapeHtml(meta.label)}</span>
            </div>
            <div class="muted small"><code>${escapeHtml(targetUri)}</code>${subParts.length ? ` · ${escapeHtml(subParts.join(" · "))}` : ""}</div>
          </div>
          ${btnHtml}
        </div>
      `;
    }).join("");

    listEl.querySelectorAll(".watched-select-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectBackupForImport(btn.dataset.uri || "", btn.dataset.encrypted !== "false");
      });
    });
  }

  async function checkBackups(showFeedback = false) {
    try {
      const data = await api("/api/backups/check");
      state.lastBackupCheck = data;
      const unimported = Number(data.unimported_count || 0);
      const badge = $("#backups-badge");
      if (unimported > 0) {
        badge.textContent = unimported > 99 ? "99+" : String(unimported);
        badge.classList.remove("hidden");
      } else {
        badge.classList.add("hidden");
      }

      const banner = $("#new-backup-banner");
      const openBtn = $("#new-backup-open-btn");
      const backups = data.backups || [];
      const pendingList = backups
        .filter((b) => b.status === "new_backup" || b.status === "updated_backup")
        .sort((a, b) => String(b.snapshot_date || "").localeCompare(String(a.snapshot_date || "")));
      const pending = pendingList[0] || null;
      if (openBtn) {
        openBtn.dataset.uri = pending ? (pending.uri || "") : "";
        openBtn.dataset.encrypted = pending && pending.is_encrypted === false ? "false" : "true";
      }
      if (unimported > 0 && !state.bannerDismissed) {
        const ref = pending || backups[0];
        const dev = ref?.device_name || ref?.name || "iPhone Backup";
        const dt = ref?.snapshot_date ? ` (${fmtSnapshotDateTime(ref.snapshot_date)})` : "";
        $("#new-backup-text").textContent = unimported === 1
          ? `New un-imported backup found: ${dev}${dt}`
          : `${unimported} un-imported backups found — latest: ${dev}${dt}`;
        banner.classList.remove("hidden");
      } else {
        banner.classList.add("hidden");
      }

      renderWatchedBackups(data);
      if (showFeedback) {
        showToast(unimported > 0 ? `Found ${unimported} un-imported backup(s).` : "All watched backups are up to date.");
      }
    } catch (e) {
      console.error(e);
      if (showFeedback) showToast(e.message || "Could not check backup locations.");
    }
  }

  $("#new-backup-open-btn").addEventListener("click", () => {
    const btn = $("#new-backup-open-btn");
    const targetUri = btn.dataset.uri || "";
    const cachedBackups = state.lastBackupCheck?.backups || [];
    const matched = targetUri
      ? cachedBackups.find(
          (b) => (b.uri || "") === targetUri && (b.status === "new_backup" || b.status === "updated_backup")
        )
      : null;
    state.bannerDismissed = true;
    $("#new-backup-banner").classList.add("hidden");
    switchView("sources", { skipBackupCheck: true });
    if (matched) {
      selectBackupForImport(targetUri, matched.is_encrypted !== false);
      showToast("Path filled below — enter backup password (if encrypted) and click Add & Import Backup.");
    }
  });
  $("#new-backup-dismiss-btn").addEventListener("click", () => {
    state.bannerDismissed = true;
    $("#new-backup-banner").classList.add("hidden");
  });
  $("#backups-check-btn").addEventListener("click", async () => {
    const btn = $("#backups-check-btn");
    btn.disabled = true;
    state.bannerDismissed = false;
    try {
      await checkBackups(true);
    } finally {
      btn.disabled = false;
    }
  });

  // Status & KPI rendering
  function updateBackupNote(snapshotDate, snapshotCount) {
    if (snapshotDate) {
      state.latestSnapshotDate = snapshotDate;
      if (snapshotCount != null) state.snapshotCount = Number(snapshotCount);
    }
    const noteEl = $("#storage-backup-note");
    if (!noteEl) return;
    if (state.latestSnapshotDate) {
      const snaps = Math.max(1, Number(state.snapshotCount || 1));
      noteEl.textContent = `Compared against latest backup: ${fmtSnapshotDateTime(state.latestSnapshotDate)} (${snaps} snapshot${snaps === 1 ? "" : "s"}).`;
    } else {
      noteEl.textContent = "";
    }
  }

  function renderStorageKpis(storage) {
    const st = storage || {};
    const onCompCount = Number(st.on_computer_count || 0);
    const onCompBytes = Number(st.on_computer_bytes || 0);
    const vaultOnlyCount = Number(st.vault_only_count || 0);
    const vaultOnlyBytes = Number(st.vault_only_bytes || 0);
    const overlapCount = Number(st.overlap_count || 0);
    const overlapBytes = Number(st.overlap_bytes || 0);
    const newCount = Number(st.new_on_iphone_count || 0);
    const newBytes = Number(st.new_on_iphone_bytes || 0);
    const safeChats = Number(st.safe_to_clear_chats || 0);
    const needsChats = Number(st.needs_import_chats || 0);

    $("#kpi-on-computer").textContent = fmtFilesBytes(onCompCount, onCompBytes);
    $("#kpi-on-computer-sub").textContent = `${vaultOnlyCount.toLocaleString()} Vault-only · ${overlapCount.toLocaleString()} Overlap`;

    $("#kpi-overlap").textContent = fmtFilesBytes(overlapCount, overlapBytes);
    $("#kpi-overlap-sub").textContent = `${safeChats.toLocaleString()} chat${safeChats === 1 ? "" : "s"} 100% safe to clear`;

    $("#kpi-new-iphone").textContent = fmtFilesBytes(newCount, newBytes);
    $("#kpi-new-iphone-sub").textContent = `${needsChats.toLocaleString()} chat${needsChats === 1 ? "" : "s"} need import`;

    $("#kpi-vault-only").textContent = fmtFilesBytes(vaultOnlyCount, vaultOnlyBytes);
    $("#kpi-vault-only-sub").textContent = "Cleaned or older backups";
  }

  async function refreshStatus() {
    try {
      const s = await api("/api/status");
      if (s.needs_location) {
        $("#vault-summary-pill").textContent = "No vault location";
      } else {
        const summaryParts = [];
        if (s.account_phone) summaryParts.push(s.account_phone);
        summaryParts.push(`${Number(s.chats || 0).toLocaleString()} chats`);
        summaryParts.push(`${Number(s.messages || 0).toLocaleString()} msgs`);
        $("#vault-summary-pill").textContent = summaryParts.join(" · ");
      }

      renderStorageKpis(s.storage);
      updateBackupNote(s.latest_backup?.snapshot_date, s.latest_backup?.source_count);

      renderImportStatus(s.import);
      if (s.import && s.import.running && !state.importTimer) {
        startImportPolling();
      }
      return s;
    } catch (e) {
      console.error(e);
      return null;
    }
  }

  // Sidebar chats
  function filterChatsClientSide(chats, q, filter) {
    const qLower = (q || "").trim().toLowerCase();
    return chats.filter((c) => {
      if (filter === "safe_to_clear" && c.storage_status !== "safe_to_clear") return false;
      if (filter === "needs_import" && c.storage_status !== "needs_import") return false;
      if (filter === "vault_only" && c.storage_status !== "vault_only") return false;
      if (filter === "group" && c.chat_type !== "group") return false;
      if (qLower) {
        const name = (c.display_name || "").toLowerCase();
        const jid = (c.chat_jid || "").toLowerCase();
        if (!name.includes(qLower) && !jid.includes(qLower)) return false;
      }
      return true;
    });
  }

  async function loadSidebarChats() {
    if (state.globalSearchMode) return;
    const params = new URLSearchParams();
    const q = $("#sidebar-search-input").value.trim();
    if (q) params.set("q", q);
    if (state.sidebarFilter === "safe_to_clear" || state.sidebarFilter === "needs_import" || state.sidebarFilter === "vault_only") {
      params.set("storage_status", state.sidebarFilter);
    }
    if (state.sidebarFilter === "group") params.set("type", "group");
    params.set("sort", "last_post_desc");

    const data = await api(`/api/chats?${params}`);
    state.chats = data.chats || [];
    state.sidebarLimit = SIDEBAR_PAGE_SIZE;
    if (!q && state.sidebarFilter === "all") {
      state.allChats = state.chats;
    }
    renderSidebarList(state.chats);
  }

  function avatarInnerHtml(sha256, name) {
    if (sha256) {
      return `<img class="avatar-img" loading="lazy" src="${escapeHtml(mediaUrlFor(sha256))}" alt="">`;
    }
    return escapeHtml(initials(name));
  }

  function renderSidebarList(chats) {
    const el = $("#chat-list");
    if (!chats.length) {
      el.innerHTML = `<div style="padding:20px;color:var(--text-muted);text-align:center">No chats match filter.</div>`;
      return;
    }
    const visible = chats.slice(0, state.sidebarLimit);
    const rowsHtml = visible.map((c) => {
      const active = c.chat_jid === state.activeChatJid ? "active" : "";
      const bg = colorFor(c.chat_jid);
      const status = c.storage_status || "text_only";
      const badge = SIDEBAR_BADGE_STATUSES.has(status)
        ? `<span class="badge badge-${escapeHtml(status)}">${escapeHtml(storageStatusLabel(status))}</span>`
        : "";
      const compBytes = Number(c.on_computer_bytes || 0);
      const sizeStr = compBytes > 0 ? fmtBytes(compBytes) : "";
      const fallback = `${Number(c.post_count || 0).toLocaleString()} posts${sizeStr ? " · " + sizeStr : ""}`;
      const preview = c.last_message_preview && String(c.last_message_preview).trim()
        ? c.last_message_preview
        : fallback;
      return `
        <div class="chat-item ${active}" data-jid="${escapeHtml(c.chat_jid)}" role="listitem" ${aiTargetAttr(buildChatAiTarget(c.chat_jid, c.display_name))}>
          <div class="avatar" style="background:${bg}">${avatarInnerHtml(c.avatar_sha256, c.display_name)}</div>
          <div class="chat-item-body">
            <div class="chat-item-top">
              <span class="chat-name">${escapeHtml(c.display_name)}</span>
              <span class="chat-date">${fmtDate(c.last_post_ts)}</span>
            </div>
            <div class="chat-item-sub">
              <span class="chat-preview">${escapeHtml(preview)}</span>
              ${badge}
            </div>
          </div>
        </div>
      `;
    }).join("");

    const remaining = chats.length - visible.length;
    const moreHtml = remaining > 0
      ? `<div class="show-more-wrap"><button id="sidebar-show-more" class="btn btn-ghost btn-sm">Show more chats (${remaining.toLocaleString()} remaining)</button></div>`
      : "";

    el.innerHTML = rowsHtml + moreHtml;

    el.querySelectorAll(".chat-item").forEach((node) => {
      node.addEventListener("click", () => openChat(node.dataset.jid));
    });
    const moreBtn = el.querySelector("#sidebar-show-more");
    if (moreBtn) {
      moreBtn.addEventListener("click", () => {
        state.sidebarLimit += SIDEBAR_PAGE_SIZE;
        renderSidebarList(state.chats);
      });
    }
  }

  // Global FTS5 Search
  async function runGlobalSearch(q) {
    const data = await api(`/api/search?q=${encodeURIComponent(q)}&limit=50`);
    state.globalSearchMode = true;
    $("#global-search-banner").classList.remove("hidden");
    $("#global-search-clear").classList.remove("hidden");
    $("#global-search-count").textContent = `${data.results.length} message hits for "${q}"`;

    const el = $("#chat-list");
    if (!data.results.length) {
      el.innerHTML = `<div style="padding:20px;color:var(--text-muted);text-align:center">No matching messages.</div>`;
      return;
    }
    el.innerHTML = data.results.map((r) => {
      const snippet = r.text || r.caption || r.media_filename || "";
      const srcTag = r.match_source
        ? `<span class="search-src-badge">${escapeHtml(ENRICH_BADGE_BY_TASK[r.match_source] || r.match_source)}</span> `
        : "";
      const bodyPreview = r.match_source && r.match_snippet
        ? escapeHtml(r.match_snippet)
        : (r.text || r.caption ? renderRichText(r.text || r.caption, r.mentions) : escapeHtml(snippet));
      const hitAiTarget = r.stanza_id
        ? {
            target_type: "message",
            target_key: `${r.chat_jid}:${r.stanza_id}`,
            label: `Message in ${r.chat_name || r.chat_jid}`,
            chat_jid: r.chat_jid,
            stanza_id: r.stanza_id,
            sha256: r.media_sha256 || null,
          }
        : buildChatAiTarget(r.chat_jid, r.chat_name);
      return `
        <div class="chat-item" data-jid="${escapeHtml(r.chat_jid)}" data-stanza="${escapeHtml(r.stanza_id || "")}" ${aiTargetAttr(hitAiTarget)}>
          <div class="avatar" style="background:${colorFor(r.chat_jid)}">${escapeHtml(initials(r.chat_name))}</div>
          <div class="chat-item-body">
            <div class="chat-item-top">
              <span class="chat-name">${escapeHtml(r.chat_name)}</span>
              <span class="chat-date">${fmtDate(r.sent_ts)}</span>
            </div>
            <div class="search-snippet">${escapeHtml(r.is_from_me ? "You: " : (r.sender_name ? r.sender_name + ": " : ""))}${srcTag}${bodyPreview}</div>
          </div>
        </div>
      `;
    }).join("");

    el.querySelectorAll(".chat-item").forEach((node) => {
      node.addEventListener("click", () => {
        const sid = node.dataset.stanza;
        const isMobileGlobalSearch = state.globalSearchMode && window.innerWidth <= 768;
        if (isMobileGlobalSearch) {
          captureAndPushJumpReturn({ mobileChatOpen: false, globalSearchMode: true });
        }
        openChat(
          node.dataset.jid,
          sid
            ? { aroundStanzaId: sid, preserveReturnStack: isMobileGlobalSearch }
            : { preserveReturnStack: isMobileGlobalSearch },
        );
      });
    });
  }

  function exitGlobalSearch() {
    state.globalSearchMode = false;
    $("#global-search-banner").classList.add("hidden");
    $("#global-search-clear").classList.add("hidden");
    $("#sidebar-search-input").value = "";
    loadSidebarChats();
  }

  let sidebarDebounce = null;
  $("#sidebar-search-input").addEventListener("input", () => {
    clearTimeout(sidebarDebounce);
    if (state.globalSearchMode) {
      state.globalSearchMode = false;
      $("#global-search-banner").classList.add("hidden");
    }
    const val = $("#sidebar-search-input").value.trim();
    $("#global-search-clear").classList.toggle("hidden", !val);
    if (state.allChats.length) {
      state.chats = filterChatsClientSide(state.allChats, val, state.sidebarFilter);
      state.sidebarLimit = SIDEBAR_PAGE_SIZE;
      renderSidebarList(state.chats);
    } else {
      sidebarDebounce = setTimeout(loadSidebarChats, 180);
    }
  });
  $("#sidebar-search-input").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      const q = ev.target.value.trim();
      if (q) runGlobalSearch(q);
    }
  });
  $("#global-search-clear").addEventListener("click", exitGlobalSearch);
  $("#global-search-exit").addEventListener("click", exitGlobalSearch);

  $$("#sidebar-filters .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      $$("#sidebar-filters .pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.sidebarFilter = pill.dataset.filter;
      state.globalSearchMode = false;
      $("#global-search-banner").classList.add("hidden");
      if (state.allChats.length && !$("#sidebar-search-input").value.trim()) {
        state.chats = filterChatsClientSide(state.allChats, "", state.sidebarFilter);
        state.sidebarLimit = SIDEBAR_PAGE_SIZE;
        renderSidebarList(state.chats);
      } else {
        loadSidebarChats();
      }
    });
  });

  // Conversation reader
  let chatLoadSeq = 0;
  let infoLoadSeq = 0;
  let inchatDebounce = null;

  function findCachedChatMeta(jid) {
    return (
      state.allChats.find((c) => c.chat_jid === jid) ||
      state.chats.find((c) => c.chat_jid === jid) ||
      null
    );
  }

  function loadingMarkup(label) {
    return `<div class="chat-loading-state" role="status" aria-live="polite"><span class="loading-spinner" aria-hidden="true"></span><span>${escapeHtml(label)}</span></div>`;
  }

  function renderChatLoadingState(jid) {
    $("#conversation-empty").classList.add("hidden");
    $("#conversation-active").classList.remove("hidden");

    state.activeChat = null;
    state.messages = [];
    state.hasMoreBefore = false;
    state.hasMoreAfter = false;

    $("#load-older-btn").classList.add("hidden");
    $("#load-newer-btn").classList.add("hidden");
    $("#scroll-bottom-btn").classList.add("hidden");
    const waActions = $("#conv-wa-actions");
    waActions.innerHTML = "";
    waActions.classList.add("hidden");
    $("#conv-footer")?.classList.add("hidden");

    const meta = findCachedChatMeta(jid);
    const av = $("#conv-avatar");
    av.style.background = colorFor(jid);
    const badge = $("#conv-status-badge");
    if (meta) {
      av.innerHTML = avatarInnerHtml(meta.avatar_sha256, meta.display_name);
      $("#conv-title").textContent = meta.display_name;
      const status = meta.storage_status || "text_only";
      badge.className = `badge badge-${status}`;
      badge.textContent = storageStatusLabel(status);
    } else {
      av.innerHTML = escapeHtml(initials(jid));
      $("#conv-title").textContent = "Loading…";
      badge.className = "badge";
      badge.textContent = "";
    }
    $("#conv-subtitle").textContent = "Loading messages…";

    $("#messages-list").innerHTML = loadingMarkup("Loading messages…");
    $("#messages-scroll").scrollTop = 0;

    if (state.infoOpen) {
      $("#info-drawer-back").classList.add("hidden");
      $("#info-drawer-body").innerHTML = loadingMarkup("Loading…");
    }
    renderJumpReturnButton();
  }

  async function openChat(jid, opts = {}) {
    clearTimeout(inchatDebounce);
    cancelJumpAnchor();
    if (!opts.preserveReturnStack) {
      clearJumpReturnStack();
    }
    const isNewChat = state.activeChatJid !== jid;
    const seq = ++chatLoadSeq;
    if (isNewChat) {
      infoLoadSeq++;
    }

    state.activeChatJid = jid;
    if (isNewChat) {
      state.infoView = "main";
      state.infoMediaPersonUuid = "";
    }
    switchView("chats");
    setMobileChatOpen(true);
    $("#inchat-search").value = "";
    $$("#chat-list .chat-item").forEach((n) => {
      n.classList.toggle("active", n.dataset.jid === jid);
    });

    const showLoading = isNewChat || !state.activeChat || !opts.aroundStanzaId;
    if (showLoading) {
      renderChatLoadingState(jid);
    }

    const params = new URLSearchParams({ limit: "100" });
    if (opts.aroundStanzaId) params.set("around_stanza_id", opts.aroundStanzaId);

    let data;
    try {
      data = await api(`/api/chats/${encodeURIComponent(jid)}/messages?${params}`);
    } catch (err) {
      if (seq !== chatLoadSeq || state.activeChatJid !== jid) {
        return;
      }
      if (!isNewChat && opts.aroundStanzaId) {
        throw err;
      }
      $("#messages-list").innerHTML =
        `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load messages: ${escapeHtml(err.message || "Request failed")}</div>`;
      return;
    }

    if (seq !== chatLoadSeq || state.activeChatJid !== jid) return;

    state.activeChat = data.chat;
    state.messages = data.messages || [];
    state.hasMoreBefore = !!data.has_more_before;
    state.hasMoreAfter = !!data.has_more_after;

    renderConversationHeader();
    renderMessages();

    const scrollEl = $("#messages-scroll");
    if (opts.aroundStanzaId) {
      highlightStanza(opts.aroundStanzaId, { anchor: true });
    } else {
      cancelJumpAnchor();
      scrollEl.scrollTop = scrollEl.scrollHeight;
    }
    if (state.infoOpen && (isNewChat || state.infoView === "main")) loadInfoDrawer();
  }

  function createWaSvgIcon(kind, size, extraClass) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (extraClass) svg.setAttribute("class", extraClass);

    const add = (tag, attrs) => {
      const el = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      svg.appendChild(el);
    };

    if (kind === "web") {
      add("circle", { cx: "12", cy: "12", r: "9" });
      add("path", { d: "M3.6 9h16.8M3.6 15h16.8" });
      add("path", { d: "M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18" });
    } else if (kind === "ext") {
      add("path", { d: "M7 17L17 7M9 7h8v8" });
    } else {
      add("path", { d: "M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 20.5l1.5-5.3A8.5 8.5 0 1 1 21 11.5z" });
    }
    return svg;
  }

  function renderWhatsAppActions(container, target, variant = "bar") {
    if (!container) return false;
    const links = deriveWhatsAppLinks(target);
    container.replaceChildren();
    if (!links) {
      container.classList.add("hidden");
      return false;
    }
    container.classList.remove("hidden");

    const isCopyOpen = links.mode === "copy_open";
    const items = isCopyOpen
      ? [
          {
            kind: "web",
            title: "Copy & Open Web",
            subtitle: "Copies name · paste in search",
            href: links.web,
            aria: "Copies chat name and opens WhatsApp Web",
          },
          {
            kind: "app",
            title: "Copy & Open App",
            subtitle: "Copies name · paste in search",
            href: links.app,
            aria: "Copies chat name and opens WhatsApp app",
          },
        ]
      : [
          {
            kind: "web",
            title: "WhatsApp Web",
            subtitle: "Open in browser",
            href: links.web,
            aria: "Open this chat in WhatsApp Web (new tab)",
          },
          {
            kind: "app",
            title: "WhatsApp App",
            subtitle: "Open on device",
            href: links.app,
            aria: "Open this chat in the WhatsApp app",
          },
        ];

    if (variant === "bar") {
      const label = document.createElement("span");
      label.className = "wa-handoff-label";
      label.textContent = isCopyOpen ? "No direct link —" : "Continue live:";
      container.appendChild(label);
    }

    const iconSize = variant === "tiles" ? 18 : 15;
    for (const item of items) {
      const a = document.createElement("a");
      a.href = item.href;
      a.title = item.aria;
      a.setAttribute("aria-label", item.aria);
      a.dataset.waKind = item.kind;
      a.dataset.waMode = links.mode;
      if (item.kind === "web") {
        a.target = "_blank";
        a.rel = "noopener noreferrer";
      }
      if (isCopyOpen) {
        a.addEventListener("click", () => {
          copyTextToClipboard(links.displayName).then((ok) => {
            showToast(
              ok
                ? `Copied "${links.displayName}" — paste in search`
                : `Open WhatsApp and search for "${links.displayName}"`
            );
          });
        });
      }

      if (variant === "tiles") {
        a.className = `wa-handoff-tile wa-handoff-tile--${item.kind}`;
        const iconWrap = document.createElement("span");
        iconWrap.className = "wa-handoff-tile-icon";
        iconWrap.appendChild(createWaSvgIcon(item.kind, iconSize));
        const titleEl = document.createElement("span");
        titleEl.className = "wa-handoff-tile-title";
        titleEl.textContent = item.title;
        const subEl = document.createElement("span");
        subEl.className = "wa-handoff-tile-sub";
        subEl.textContent = item.subtitle;
        a.append(iconWrap, titleEl, subEl);
      } else {
        a.className = `wa-handoff-pill wa-handoff-pill--${item.kind}`;
        a.appendChild(createWaSvgIcon(item.kind, iconSize));
        const textEl = document.createElement("span");
        textEl.textContent = item.title;
        a.appendChild(textEl);
        if (item.kind === "web") {
          a.appendChild(createWaSvgIcon("ext", 12, "wa-handoff-ext"));
        }
      }
      container.appendChild(a);
    }
    return true;
  }

  function renderConversationHeader() {
    const c = state.activeChat;
    if (!c) return;
    $("#conversation-empty").classList.add("hidden");
    $("#conversation-active").classList.remove("hidden");

    const av = $("#conv-avatar");
    av.style.background = colorFor(c.chat_jid);
    av.innerHTML = avatarInnerHtml(c.avatar_sha256, c.display_name);
    $("#conv-title").textContent = c.display_name;

    const status = c.storage_status || "text_only";
    const badge = $("#conv-status-badge");
    badge.className = `badge badge-${status}`;
    badge.textContent = storageStatusLabel(status);

    $("#conv-subtitle").textContent =
      `${c.chat_type === "group" ? "Group" : "DM"} · ${Number(c.post_count || 0).toLocaleString()} posts · ` +
      `${fmtDate(c.first_post_ts)} → ${fmtDate(c.last_post_ts)}`;

    const hasWaActions = renderWhatsAppActions($("#conv-wa-actions"), c, "bar");
    $("#conv-footer")?.classList.toggle("hidden", !hasWaActions);
    renderJumpReturnButton();
  }

  function getReactionGroups(ex) {
    if (!ex) return [];
    if (Array.isArray(ex.reaction_groups) && ex.reaction_groups.length) {
      return ex.reaction_groups;
    }
    if (!Array.isArray(ex.reactions) || !ex.reactions.length) {
      return [];
    }
    const byEmoji = new Map();
    for (const r of ex.reactions) {
      if (!r || !r.emoji) continue;
      let g = byEmoji.get(r.emoji);
      if (!g) {
        g = { emoji: r.emoji, count: 0, senders: [], reacted_by_me: false };
        byEmoji.set(r.emoji, g);
      }
      g.count += 1;
      const sender = r.is_from_me ? "You" : (r.sender_name || "WhatsApp Member");
      if (!g.senders.includes(sender)) g.senders.push(sender);
      if (r.is_from_me || r.reacted_by_me) g.reacted_by_me = true;
    }
    return Array.from(byEmoji.values());
  }

  function renderMessages() {
    const list = $("#messages-list");
    $("#load-older-btn").classList.toggle("hidden", !state.hasMoreBefore);
    $("#load-newer-btn").classList.toggle("hidden", !state.hasMoreAfter);

    const isGroup = state.activeChat && state.activeChat.chat_type === "group";
    let lastDay = "";
    let lastSenderKey = null;
    const parts = [];

    for (const m of state.messages) {
      const day = fmtDate(m.sent_ts);
      if (day !== lastDay) {
        lastDay = day;
        lastSenderKey = null;
        parts.push(`<div class="date-pill">${escapeHtml(fmtDayPill(m.sent_ts))}</div>`);
      }

      if (m.msg_type === 6 || m.msg_type === 10) {
        lastSenderKey = null;
        const fallbackLabel = m.msg_type === 10 ? "System / security code or chat status event" : "Group event";
        parts.push(`<div class="system-pill" data-stanza="${escapeHtml(m.stanza_id)}" ${aiTargetAttr(buildMessageAiTarget(m))}>${m.text ? renderRichText(m.text, m.mentions) : escapeHtml(fallbackLabel)}<button type="button" class="msg-ai-btn" title="Ask AI &amp; Notes" aria-label="Ask AI for this event">AI</button></div>`);
        continue;
      }

      const side = m.is_from_me ? "out" : "in";
      const senderKey = m.is_from_me ? "__me__" : (m.sender_jid || m.sender_name || "__in__");
      const tailAttr = senderKey !== lastSenderKey ? ' data-tail="1"' : "";
      lastSenderKey = senderKey;

      let senderHtml = "";
      if (isGroup && !m.is_from_me && m.sender_name) {
        senderHtml = `<div class="sender-name" style="color:${colorFor(m.sender_jid || m.sender_name)}">${escapeHtml(m.sender_name)}</div>`;
      }

      let quoteHtml = "";
      if (m.quote) {
        const qSender = m.quote.sender_name || "Quoted message";
        const qType = Number(m.quote.msg_type || 0);
        const qThumbUrl = mediaThumbUrlFor(m.quote.media_sha256, qType);
        const qPrefixMap = {
          1: "📷 ",
          2: "🎬 ",
          3: "🎤 ",
          8: "📄 ",
          11: "GIF · ",
          15: "Sticker · ",
        };
        const qEmptyMap = {
          1: "📷 Photo",
          2: "🎬 Video",
          3: "🎤 Voice Note",
          8: "📄 Document",
          11: "GIF",
          15: "Sticker",
          46: "📊 Poll",
        };
        let qPreviewHtml;
        if (m.quote.preview) {
          const prefix = qPrefixMap[qType] || "";
          qPreviewHtml = `${escapeHtml(prefix)}${renderRichText(m.quote.preview, m.mentions)}`;
        } else if (qType) {
          qPreviewHtml = escapeHtml(qEmptyMap[qType] || `[${mediaTypeLabel(qType)}]`);
        } else {
          qPreviewHtml = escapeHtml("(message unavailable)");
        }
        const qThumbHtml = qThumbUrl
          ? `<div class="quote-thumb-wrap"><img class="quote-thumb${qType === 15 ? " quote-thumb-sticker" : ""}" loading="lazy" src="${escapeHtml(qThumbUrl)}" alt="">${isVideoType(qType) ? `<span class="quote-play-badge">${qType === 11 ? "GIF" : "▶"}</span>` : ""}</div>`
          : "";
        const clickAttr = m.quote.stanza_id ? `data-jump-stanza="${escapeHtml(m.quote.stanza_id)}"` : "";
        quoteHtml = `
          <div class="quote-box" ${clickAttr} title="${m.quote.exists ? "Click to jump to original message" : "Original message not in this slice"}">
            <div class="quote-body">
              <div class="quote-sender">${escapeHtml(qSender)}</div>
              <div class="quote-preview">${qPreviewHtml}</div>
            </div>
            ${qThumbHtml}
          </div>
        `;
      }

      let bodyHtml = "";
      let bubbleExtraClass = "";
      if (m.media_sha256) {
        const mediaUrl = mediaUrlFor(m.media_sha256);
        if (m.msg_type === 1) {
          bubbleExtraClass = "bubble-media";
          bodyHtml += `<img class="media-photo" loading="lazy" src="${escapeHtml(mediaUrl)}" data-lightbox="${escapeHtml(mediaUrl)}" data-caption="${escapeHtml(m.caption || "")}" alt="Photo">`;
        } else if (m.msg_type === 2 || m.msg_type === 11) {
          bubbleExtraClass = "bubble-media";
          const posterUrl = mediaUrlFor(m.media_sha256, "thumb=1");
          bodyHtml += `<div class="media-video-wrap"><video class="media-video" controls playsinline preload="metadata" poster="${escapeHtml(posterUrl)}" src="${escapeHtml(mediaUrl)}"></video><button type="button" class="video-lightbox-btn" title="Open video &amp; people" aria-label="Open video in lightbox" data-video-lightbox="${escapeHtml(mediaUrl)}" data-sha="${escapeHtml(m.media_sha256)}" data-msg-type="${escapeHtml(String(m.msg_type))}" data-mime="${escapeHtml(m.media_mime || "")}" data-caption="${escapeHtml(m.caption || "")}" data-poster="${escapeHtml(posterUrl)}">⤢</button></div>`;
        } else if (m.msg_type === 3) {
          const audioUrl = mediaUrlFor(m.media_sha256, "compat=m4a");
          const dur = m.media_duration_s ? ` <span class="muted small audio-dur">${Math.floor(m.media_duration_s / 60)}:${String(m.media_duration_s % 60).padStart(2, "0")}</span>` : "";
          bodyHtml += `<div class="audio-row"><audio class="media-audio" controls preload="metadata" src="${escapeHtml(audioUrl)}"></audio>${dur}</div>`;
        } else if (m.msg_type === 15) {
          bubbleExtraClass = "bubble-sticker";
          bodyHtml += `<img class="media-sticker" loading="lazy" src="${escapeHtml(mediaUrl)}" alt="Sticker">`;
        } else {
          const fname = m.media_filename || "Attachment";
          bodyHtml += `<div class="doc-card"><span>📄 ${escapeHtml(fname)} (${fmtBytes(m.media_size)})</span><a class="btn btn-sm btn-ghost" href="${escapeHtml(mediaUrl)}" target="_blank">Open</a></div>`;
        }
      } else if (m.media_rel_path) {
        const label = mediaTypeLabel(m.msg_type);
        const fname = m.media_filename ? ` · ${m.media_filename}` : "";
        bodyHtml += `<div class="media-placeholder">${escapeHtml(label)}${escapeHtml(fname)} · ${fmtBytes(m.media_size)} — import in Storage or Backups tab to view</div>`;
      } else if ([1, 2, 3, 8, 11, 15].includes(Number(m.msg_type))) {
        bodyHtml += `<div class="media-placeholder">${escapeHtml(mediaTypeLabel(m.msg_type))} · Not downloaded</div>`;
      }

      const msgType = Number(m.msg_type);
      let ex = m.extra || null;
      if (!ex && typeof m.extra_json === "string") {
        try { ex = JSON.parse(m.extra_json); } catch (_) {}
      }
      const isPollCard = msgType === 46 && ex && ex.poll;
      if (msgType === 4 && ex) {
        const phonesHtml = (ex.phones || []).map((p) => `<div class="muted small">${escapeHtml(p)}</div>`).join("");
        bodyHtml += `<div class="contact-card"><span class="card-icon">👤</span><div><div class="card-title">${escapeHtml(ex.vcard_name || "Contact")}</div>${phonesHtml}</div></div>`;
      } else if (msgType === 5 && ex) {
        const hasCoords = ex.lat != null && ex.lng != null;
        const coordText = hasCoords ? `${Number(ex.lat).toFixed(5)}, ${Number(ex.lng).toFixed(5)}` : "";
        const mapLinks = hasCoords
          ? `<div class="map-links"><a href="https://maps.google.com/?q=${ex.lat},${ex.lng}" target="_blank" rel="noopener noreferrer">Google Maps</a> · <a href="https://maps.apple.com/?ll=${ex.lat},${ex.lng}" target="_blank" rel="noopener noreferrer">Apple Maps</a></div>`
          : "";
        bodyHtml += `<div class="location-card"><span class="card-icon">📍</span><div><div class="card-title">${escapeHtml(ex.place || "Shared location")}</div>${coordText ? `<div class="muted small">${escapeHtml(coordText)}</div>` : ""}${mapLinks}</div></div>`;
      } else if (msgType === 14) {
        bodyHtml += `<div class="deleted-msg">⊘ ${m.is_from_me ? "You deleted this message" : "This message was deleted"}</div>`;
      } else if (msgType === 38) {
        bodyHtml += `<div class="deleted-msg">① View-once photo (expired)</div>`;
      } else if (isPollCard) {
        const poll = ex.poll;
        const question = poll.question || m.text || "Poll";
        const subLabel = Number(poll.selectable_count) === 1 ? "Select one" : "Select multiple";
        const options = Array.isArray(poll.options) ? poll.options : [];
        const totalVotes = Number(poll.total_votes ?? options.reduce((acc, o) => acc + Number(o.votes || 0), 0));
        const maxVotes = options.reduce((mx, o) => Math.max(mx, Number(o.votes || 0)), 0);
        const optionsHtml = options.map((opt) => {
          const votes = Number(opt.votes || 0);
          const pct = maxVotes > 0 ? Math.round((votes / maxVotes) * 100) : 0;
          const check = opt.voted_by_me ? `<span class="poll-opt-check">✓</span>` : "";
          return `
            <div class="poll-opt-row">
              <div class="poll-opt-top">
                <span class="poll-opt-label">${check}<span>${escapeHtml(opt.text || "")}</span></span>
                <span class="poll-opt-votes">${votes.toLocaleString()}</span>
              </div>
              <div class="poll-bar-track"><div class="poll-bar-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        }).join("");
        bodyHtml += `
          <div class="poll-card">
            <div class="poll-header">
              <span class="poll-icon">📊</span>
              <div class="poll-head-text">
                <div class="poll-question">${escapeHtml(question)}</div>
                <div class="poll-subtitle">${escapeHtml(subLabel)}</div>
              </div>
            </div>
            <div class="poll-options">${optionsHtml}</div>
            <div class="poll-footer">${totalVotes.toLocaleString()} vote${totalVotes === 1 ? "" : "s"}</div>
          </div>
        `;
      } else if (msgType === 59) {
        const isVideo = ex && ex.is_video;
        const missed = ex && ex.missed;
        const dur = ex && ex.duration_s ? ` · ${Math.floor(ex.duration_s / 60)}:${String(ex.duration_s % 60).padStart(2, "0")}` : "";
        const label = missed
          ? `Missed ${isVideo ? "video" : "voice"} call`
          : `${isVideo ? "Video" : "Voice"} call${dur}`;
        bodyHtml += `<div class="call-card ${missed ? "missed" : ""}"><span class="card-icon">${isVideo ? "📹" : "📞"}</span><div><div class="card-title">${escapeHtml(label)}</div></div></div>`;
      } else if (msgType === 12) {
        bodyHtml += `<div class="deleted-msg">⌛ Waiting for this message</div>`;
      }

      if (m.link_title || m.link_summary) {
        bodyHtml += `
          <div class="link-card">
            ${m.link_title ? `<div class="link-title">${escapeHtml(m.link_title)}</div>` : ""}
            ${m.link_summary ? `<div class="link-summary">${escapeHtml(m.link_summary)}</div>` : ""}
          </div>
        `;
      }

      const tpl = ex && ex.template && typeof ex.template === "object" ? ex.template : null;
      const tplButtonsHtml = tpl && Array.isArray(tpl.buttons)
        ? tpl.buttons.map((btn) => {
            if (!btn || typeof btn !== "object" || !btn.label) return "";
            if (btn.kind === "url" && typeof btn.url === "string") {
              const safeUrl = btn.url.trim();
              if (/^https?:\/\//i.test(safeUrl) && !/[\s\u0000-\u001f]/.test(safeUrl)) {
                return `<a class="tpl-btn tpl-btn-url" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(btn.label)}</a>`;
              }
              return "";
            }
            if (btn.kind === "reply") {
              return `<span class="tpl-btn tpl-btn-reply">${escapeHtml(btn.label)}</span>`;
            }
            return "";
          }).filter(Boolean).join("")
        : "";
      const hasTplChrome = Boolean(tpl && (tpl.title || tpl.footer || tplButtonsHtml));
      if (tpl && tpl.title) {
        bodyHtml += `<div class="tpl-title">${escapeHtml(tpl.title)}</div>`;
      }

      const displayText = msgType === 8 ? m.caption : (m.caption || m.text);
      if (displayText && !isPollCard) {
        bodyHtml += `<div class="msg-text">${renderRichText(displayText, m.mentions)}</div>`;
      } else if (!bodyHtml && !hasTplChrome && m.media_rel_path) {
        bodyHtml += `<div class="msg-text muted">[${escapeHtml(mediaTypeLabel(msgType))}]</div>`;
      }

      if (tpl && tpl.footer) {
        bodyHtml += `<div class="tpl-footer">${escapeHtml(tpl.footer)}</div>`;
      }
      if (tplButtonsHtml) {
        bodyHtml += `<div class="tpl-buttons">${tplButtonsHtml}</div>`;
      }

      const reactionGroups = getReactionGroups(ex);
      const hasReactions = reactionGroups.length > 0;
      const reactionsHtml = hasReactions
        ? `<div class="bubble-reactions">${reactionGroups.map((g) => {
            const senders = Array.isArray(g.senders) ? g.senders : [];
            const sendersText = senders.join(", ");
            const countHtml = Number(g.count || 0) > 1 ? `<span class="reaction-count">${Number(g.count).toLocaleString()}</span>` : "";
            const mineCls = g.reacted_by_me ? " reacted-by-me" : "";
            const toastMsg = sendersText ? `${g.emoji} ${sendersText}` : g.emoji;
            return `<button type="button" class="reaction-pill${mineCls}" title="${escapeHtml(sendersText)}" data-reaction-toast="${escapeHtml(toastMsg)}">${escapeHtml(g.emoji)}${countHtml}</button>`;
          }).join("")}</div>`
        : "";

      const ticks = m.is_from_me ? `<span class="ticks">✓✓</span>` : "";
      const star = m.is_starred ? "★ " : "";
      let enrichHtml = "";
      if (m.enrichments && typeof m.enrichments === "object") {
        const sections = [];
        for (const { key: taskKey, label: taskLabel } of ENRICH_TASK_META) {
          const entries = Array.isArray(m.enrichments[taskKey]) ? m.enrichments[taskKey].filter((e) => e && e.text) : [];
          if (!entries.length) continue;
          const uid = `${m.stanza_id}-${taskKey}`.replace(/[^a-zA-Z0-9_-]/g, "_");
          const tabs = entries.length > 1
            ? `<div class="enrich-tabs">${entries.map((e, idx) => `<button type="button" class="enrich-tab${idx === 0 ? " active" : ""}" data-enrich-target="${escapeHtml(uid)}" data-enrich-idx="${idx}">${escapeHtml(e.engine)}</button>`).join("")}</div>`
            : `<span class="enrich-engine-tag">${escapeHtml(entries[0].engine)}</span>`;
          const panes = entries.map((e, idx) => `<div class="enrich-pane${idx === 0 ? "" : " hidden"}" data-enrich-pane="${escapeHtml(uid)}" data-enrich-idx="${idx}">${escapeHtml(e.text)}</div>`).join("");
          sections.push(`<details class="enrich-box"><summary>${escapeHtml(taskLabel)} ${tabs}</summary>${panes}</details>`);
        }
        if (sections.length) enrichHtml = `<div class="enrich-wrap">${sections.join("")}</div>`;
      }
      parts.push(`
        <div class="msg-row ${side}${hasReactions ? " has-reactions" : ""}"${tailAttr} data-stanza="${escapeHtml(m.stanza_id)}" ${aiTargetAttr(buildMessageAiTarget(m))}>
          <div class="bubble ${bubbleExtraClass}">
            ${senderHtml}
            ${quoteHtml}
            ${bodyHtml}
            ${enrichHtml}
            <div class="msg-meta">${star}${fmtTime(m.sent_ts)} ${ticks}<button type="button" class="msg-ai-btn" title="Ask AI &amp; Notes" aria-label="Ask AI for this message">AI</button></div>
            ${reactionsHtml}
          </div>
        </div>
      `);
    }

    list.innerHTML = parts.join("");

    list.querySelectorAll("[data-jump-stanza]").forEach((el) => {
      el.addEventListener("click", () => {
        const targetStanza = el.dataset.jumpStanza;
        const row = el.closest(".msg-row");
        const fromStanzaId = row ? (row.dataset.stanzaId || row.dataset.stanza || null) : null;
        if (targetStanza && fromStanzaId && targetStanza !== fromStanzaId) {
          captureAndPushJumpReturn({ fromStanzaId });
        } else if (targetStanza && !fromStanzaId) {
          captureAndPushJumpReturn();
        }
        jumpToStanza(targetStanza);
      });
    });
    list.querySelectorAll("[data-reaction-toast]").forEach((el) => {
      el.addEventListener("click", () => showToast(el.dataset.reactionToast));
    });
    list.querySelectorAll(".enrich-tab").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        const target = btn.dataset.enrichTarget;
        const idx = btn.dataset.enrichIdx;
        const box = btn.closest(".enrich-box");
        if (!box) return;
        box.open = true;
        box.querySelectorAll(".enrich-tab").forEach((b) => b.classList.toggle("active", b === btn));
        box.querySelectorAll(`[data-enrich-pane="${CSS.escape(target)}"]`).forEach((p) => p.classList.toggle("hidden", p.dataset.enrichIdx !== idx));
      });
    });
    const msgByStanza = new Map(state.messages.map((m) => [m.stanza_id, m]));
    const lbEls = Array.from(list.querySelectorAll("[data-lightbox], [data-video-lightbox]"));
    const lbItems = lbEls.map((el) => {
      const row = el.closest(".msg-row");
      const stanzaId = row ? row.dataset.stanza : null;
      const msg = stanzaId ? msgByStanza.get(stanzaId) : null;
      const isVidBtn = el.hasAttribute("data-video-lightbox");
      return {
        src: isVidBtn ? el.dataset.videoLightbox : el.dataset.lightbox,
        caption: el.dataset.caption || "",
        stanzaId,
        sha256: el.dataset.sha || (msg ? (msg.media_sha256 || null) : null),
        chatJid: state.activeChatJid || null,
        mentions: msg ? (msg.mentions || null) : null,
        msgType: isVidBtn ? (el.dataset.msgType ?? (msg ? msg.msg_type : null)) : (msg ? msg.msg_type : 1),
        mime: isVidBtn ? (el.dataset.mime || (msg ? (msg.media_mime || "") : "")) : (msg ? (msg.media_mime || "") : ""),
        poster: isVidBtn ? (el.dataset.poster || "") : "",
      };
    });
    lbEls.forEach((el, idx) => {
      el.addEventListener("click", (ev) => {
        if (el.hasAttribute("data-video-lightbox")) {
          ev.preventDefault();
          ev.stopPropagation();
        }
        const item = lbItems[idx];
        openLightbox(item.src, item.caption, item.stanzaId, lbItems, idx, item);
      });
    });
  }

  let activeJumpAnchorCleanup = null;

  function cancelJumpAnchor() {
    if (activeJumpAnchorCleanup) {
      activeJumpAnchorCleanup();
      activeJumpAnchorCleanup = null;
    }
  }

  function highlightStanza(stanzaId, opts = {}) {
    const row = $(`.msg-row[data-stanza="${CSS.escape(stanzaId)}"], .system-pill[data-stanza="${CSS.escape(stanzaId)}"]`);
    if (!row) return false;
    const isAnchor = Boolean(opts.anchor);
    const centerRow = (behavior) => {
      const liveRow = $(`.msg-row[data-stanza="${CSS.escape(stanzaId)}"], .system-pill[data-stanza="${CSS.escape(stanzaId)}"]`);
      if (!liveRow) return false;
      const scroller = $("#messages-scroll");
      if (scroller && behavior === "auto") {
        // Compute exact target scrollTop so layout shifts don't fight smooth-scroll animation.
        const sRect = scroller.getBoundingClientRect();
        const rRect = liveRow.getBoundingClientRect();
        const delta = (rRect.top + rRect.height / 2) - (sRect.top + sRect.height / 2);
        scroller.scrollTop += delta;
      } else {
        liveRow.scrollIntoView({ behavior, block: "center" });
      }
      return true;
    };

    const pulseTarget = () => {
      const liveRow = $(`.msg-row[data-stanza="${CSS.escape(stanzaId)}"], .system-pill[data-stanza="${CSS.escape(stanzaId)}"]`);
      if (!liveRow) return;
      const target = liveRow.querySelector(".bubble") || liveRow;
      target.classList.remove("highlight");
      void target.offsetWidth;
      target.classList.add("highlight");
    };

    if (!isAnchor) {
      cancelJumpAnchor();
      centerRow("smooth");
      pulseTarget();
      return true;
    }

    cancelJumpAnchor();
    centerRow("auto");
    pulseTarget();

    // Keep the target stanza centered while lazy images/videos above it finish decoding.
    const scroller = $("#messages-scroll");
    const list = $("#messages-list");
    let stopped = false;
    let observer = null;
    let timer = null;
    let rafId = requestAnimationFrame(() => {
      if (!stopped) centerRow("auto");
    });

    const onUserInteract = () => stop();
    const stop = () => {
      if (stopped) return;
      stopped = true;
      if (rafId) cancelAnimationFrame(rafId);
      if (timer) clearTimeout(timer);
      if (observer) observer.disconnect();
      if (scroller) {
        scroller.removeEventListener("wheel", onUserInteract);
        scroller.removeEventListener("touchstart", onUserInteract);
        scroller.removeEventListener("pointerdown", onUserInteract);
        scroller.removeEventListener("keydown", onUserInteract);
      }
      if (activeJumpAnchorCleanup === stop) activeJumpAnchorCleanup = null;
    };

    if (typeof ResizeObserver !== "undefined" && list) {
      observer = new ResizeObserver(() => {
        if (!stopped) centerRow("auto");
      });
      observer.observe(list);
    }
    if (scroller) {
      scroller.addEventListener("wheel", onUserInteract, { passive: true, once: true });
      scroller.addEventListener("touchstart", onUserInteract, { passive: true, once: true });
      scroller.addEventListener("pointerdown", onUserInteract, { passive: true, once: true });
      scroller.addEventListener("keydown", onUserInteract, { passive: true, once: true });
    }
    timer = setTimeout(stop, 4000);
    activeJumpAnchorCleanup = stop;
    return true;
  }

  async function jumpToStanza(stanzaId, opts = {}) {
    if (!stanzaId || !state.activeChatJid) return;
    if (window.innerWidth <= 768 && state.infoOpen) toggleInfoDrawer(false);
    if (highlightStanza(stanzaId)) return;
    try {
      await openChat(state.activeChatJid, { aroundStanzaId: stanzaId, preserveReturnStack: true });
    } catch (e) {
      showToast("Original quoted message is not stored in this chat.");
    }
  }

  $("#load-older-btn").addEventListener("click", async () => {
    cancelJumpAnchor();
    if (!state.activeChatJid || !state.messages.length) return;
    const reqJid = state.activeChatJid;
    const reqSeq = chatLoadSeq;
    const scrollEl = $("#messages-scroll");
    const prevHeight = scrollEl.scrollHeight;
    const firstId = state.messages[0].id;
    const data = await api(`/api/chats/${encodeURIComponent(reqJid)}/messages?before_id=${firstId}&limit=100`);
    if (state.activeChatJid !== reqJid || chatLoadSeq !== reqSeq) return;
    state.messages = [...(data.messages || []), ...state.messages];
    state.hasMoreBefore = !!data.has_more_before;
    renderMessages();
    scrollEl.scrollTop = scrollEl.scrollHeight - prevHeight;
  });

  $("#load-newer-btn").addEventListener("click", async () => {
    cancelJumpAnchor();
    if (!state.activeChatJid || !state.messages.length) return;
    const reqJid = state.activeChatJid;
    const reqSeq = chatLoadSeq;
    const lastId = state.messages[state.messages.length - 1].id;
    const data = await api(`/api/chats/${encodeURIComponent(reqJid)}/messages?after_id=${lastId}&limit=100`);
    if (state.activeChatJid !== reqJid || chatLoadSeq !== reqSeq) return;
    state.messages = [...state.messages, ...(data.messages || [])];
    state.hasMoreAfter = !!data.has_more_after;
    renderMessages();
  });

  $("#messages-scroll").addEventListener("scroll", (ev) => {
    const el = ev.target;
    const distBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    $("#scroll-bottom-btn").classList.toggle("hidden", distBottom < 260);
  });
  $("#scroll-bottom-btn").addEventListener("click", () => {
    cancelJumpAnchor();
    const el = $("#messages-scroll");
    el.scrollTop = el.scrollHeight;
  });

  $("#inchat-search").addEventListener("input", (ev) => {
    clearTimeout(inchatDebounce);
    const q = ev.target.value.trim();
    const reqJid = state.activeChatJid;
    const reqSeq = chatLoadSeq;
    inchatDebounce = setTimeout(async () => {
      if (!reqJid || state.activeChatJid !== reqJid || chatLoadSeq !== reqSeq) return;
      if (!q) {
        openChat(reqJid);
        return;
      }
      const data = await api(`/api/chats/${encodeURIComponent(reqJid)}/messages?q=${encodeURIComponent(q)}&limit=100`);
      if (state.activeChatJid !== reqJid || chatLoadSeq !== reqSeq) return;
      state.messages = data.messages || [];
      state.hasMoreBefore = false;
      state.hasMoreAfter = false;
      renderMessages();
    }, 200);
  });

  // Info Drawer (Overview + Media/Links/Docs + Starred sub-views)
  function renderMemberRowsHtml(members, query = "") {
    const q = query.trim().toLowerCase();
    const filtered = q
      ? members.filter((m) =>
          (m.display_name || "").toLowerCase().includes(q) ||
          (m.push_name || "").toLowerCase().includes(q) ||
          (m.phone_number || "").toLowerCase().includes(q) ||
          (m.about_text || "").toLowerCase().includes(q) ||
          (m.member_tag || "").toLowerCase().includes(q) ||
          (m.member_jid || "").toLowerCase().includes(q)
        )
      : members;
    if (!filtered.length) {
      return `<div class="muted small">${q ? "No matching members." : "No member records in backup."}</div>`;
    }
    return filtered.map((m) => {
      const cleanPhone = m.phone_number || "";
      const title = m.display_name || "WhatsApp Member";
      const subParts = [];
      if (cleanPhone && cleanPhone !== title) subParts.push(cleanPhone);
      if (m.about_text) subParts.push(m.about_text);
      if (m.message_count > 0) subParts.push(`${m.message_count.toLocaleString()} msgs`);
      const subText = subParts.join(" · ");
      const subHtml = subText ? `<div class="member-sub">${escapeHtml(subText)}</div>` : "";
      const tagBadge = m.member_tag ? ` <span class="member-tag-badge">${escapeHtml(m.member_tag)}</span>` : "";
      const badges = tagBadge +
        (m.is_admin ? ` <span class="badge badge-admin">Admin</span>` : "") +
        (!m.is_active ? ` <span class="badge badge-former">Former</span>` : "");
      return `
        <div class="member-row ${m.has_dm ? "clickable" : ""}" ${m.has_dm ? `data-open-dm="${escapeHtml(m.member_jid)}"` : ""} ${aiTargetAttr(buildChatAiTarget(m.member_jid, title))}>
          <div class="member-avatar" style="background:${colorFor(m.member_jid)}">${avatarInnerHtml(m.avatar_sha256, title)}</div>
          <div class="member-meta">
            <div class="member-name">${escapeHtml(title)}${badges}</div>
            ${subHtml}
          </div>
        </div>
      `;
    }).join("");
  }

  function wireMemberClicks(container) {
    container.querySelectorAll("[data-open-dm]").forEach((el) => {
      el.addEventListener("click", () => {
        captureAndPushJumpReturn();
        openChat(el.dataset.openDm, { preserveReturnStack: true });
      });
    });
  }

  function renderInfoOverview(data) {
    const c = data.chat;
    const ct = data.contact || {};
    const counts = data.counts || { media: 0, links: 0, docs: 0, starred: 0 };
    state.infoCounts = counts;
    const mediaPreview = (data.media_preview || []).slice(0, 6);
    const mldTotal = Number(counts.media || 0) + Number(counts.links || 0) + Number(counts.docs || 0);
    const starredTotal = Number(counts.starred || 0);

    $("#info-drawer-back").classList.add("hidden");
    $("#info-drawer-title").textContent = c.chat_type === "group" ? "Group Info" : "Contact Info";
    const body = $("#info-drawer-body");

    const avatarSha = c.chat_type === "group" ? c.avatar_sha256 : (ct.avatar_sha256 || c.avatar_sha256);
    const avatarAttr = avatarSha ? ` data-avatar-src="${escapeHtml(mediaUrlFor(avatarSha))}" title="Click to enlarge"` : "";
    const members = data.members || [];
    const activeCount = members.filter((m) => m.is_active).length;

    const subtitleHtml = c.chat_type === "group"
      ? `<div class="muted small">Group · ${members.length.toLocaleString()} members${members.length ? ` (${activeCount.toLocaleString()} active)` : ""}</div>`
      : `${ct.phone_number ? `<div class="muted small">${escapeHtml(ct.phone_number)}</div>` : ""}` +
        `${ct.push_name && ct.push_name !== c.display_name && `~${ct.push_name}` !== c.display_name ? `<div class="muted small">~${escapeHtml(ct.push_name)}</div>` : ""}`;

    const detailsSection = c.chat_type === "group"
      ? `
        <div class="info-section">
          <div class="info-section-title">Group Details</div>
          <div class="info-kv"><span>Created:</span> ${fmtDate(c.created_ts)}</div>
          <div class="info-kv"><span>Creator:</span> ${escapeHtml(c.creator_name || "—")}</div>
          <div class="info-kv"><span>Owner:</span> ${escapeHtml(c.owner_name || "—")}</div>
        </div>
      `
      : (ct.about_text
          ? `<div class="info-section"><div class="info-section-title">About</div><div class="info-kv">${escapeHtml(ct.about_text)}</div></div>`
          : "");

    const stripHtml = mediaPreview.length
      ? `<div class="info-media-strip">${mediaPreview.map((item) => {
          const isVideo = isVideoType(item.msg_type);
          const aiAttr = aiTargetAttr(item.media_sha256
            ? buildMediaAiTarget(item.media_sha256, { chat_jid: c.chat_jid, stanza_id: item.stanza_id, label: item.media_filename || "Media" })
            : buildMessageAiTarget(item));
          if (item.media_sha256 && !isVideo) {
            const url = mediaUrlFor(item.media_sha256);
            return `<div class="info-media-thumb" data-preview-lightbox="${escapeHtml(url)}" data-caption="${escapeHtml(item.caption || "")}" data-stanza="${escapeHtml(item.stanza_id || "")}" data-sha="${escapeHtml(item.media_sha256)}" ${aiAttr}><img loading="lazy" src="${escapeHtml(url)}" alt=""></div>`;
          }
          if (item.media_sha256 && isVideo) {
            const thumbUrl = mediaUrlFor(item.media_sha256, "thumb=1");
            const badge = Number(item.msg_type) === 11 ? "GIF" : "▶";
            return `<div class="info-media-thumb" data-open-media="media" ${aiAttr}><img loading="lazy" src="${escapeHtml(thumbUrl)}" alt=""><span class="info-play-badge">${badge}</span></div>`;
          }
          return `<div class="info-media-thumb" data-open-media="media" ${aiAttr}>${isVideo ? "🎬" : "📷"}</div>`;
        }).join("")}</div>`
      : "";

    const snapDate = data.latest_backup?.snapshot_date || state.latestSnapshotDate;
    const status = c.storage_status || "text_only";
    const newCount = Number(c.new_on_iphone_count || 0);
    const importBtnHtml = newCount > 0
      ? `<button type="button" class="btn btn-sm btn-primary" data-import-chat-jid="${escapeHtml(c.chat_jid)}" style="width:100%;justify-content:center;margin-top:10px">Import New Media (${newCount.toLocaleString()})</button>`
      : "";

    const mediaBreakdownSection = `
      <div class="info-section">
        <div class="info-section-title">Media Breakdown (vs Latest Backup)</div>
        <div class="info-status-card">
          <div class="row-between">
            <span class="badge badge-${escapeHtml(status)}">${escapeHtml(storageStatusLabel(status))}</span>
            <span class="muted small">${Number(c.post_count || 0).toLocaleString()} posts</span>
          </div>
          <div class="info-breakdown-list">
            <div class="info-breakdown-row">
              <span class="info-breakdown-label">On Computer</span>
              <span class="info-breakdown-val">${escapeHtml(fmtFilesBytes(c.on_computer_count, c.on_computer_bytes))}</span>
            </div>
            <div class="info-breakdown-row">
              <span class="info-breakdown-label">Overlap · Safe to Clear</span>
              <span class="info-breakdown-val accent-ok">${escapeHtml(fmtFilesBytes(c.overlap_count, c.overlap_bytes))}</span>
            </div>
            <div class="info-breakdown-row">
              <span class="info-breakdown-label">New on Backup</span>
              <span class="info-breakdown-val accent-warn">${escapeHtml(fmtFilesBytes(c.new_on_iphone_count, c.new_on_iphone_bytes))}</span>
            </div>
            <div class="info-breakdown-row">
              <span class="info-breakdown-label">Vault Only</span>
              <span class="info-breakdown-val">${escapeHtml(fmtFilesBytes(c.vault_only_count, c.vault_only_bytes))}</span>
            </div>
          </div>
          ${snapDate ? `<div class="info-kv small muted" style="margin-top:8px">Latest backup: ${escapeHtml(fmtSnapshotDateTime(snapDate))}</div>` : ""}
          <div class="info-kv small muted">${fmtDate(c.first_post_ts)} → ${fmtDate(c.last_post_ts)}</div>
          ${importBtnHtml}
        </div>
      </div>
    `;

    let bottomSection = "";
    if (c.chat_type === "group") {
      const searchHtml = members.length > 8
        ? `<input id="info-member-search" type="search" class="compact-input info-member-search" placeholder="Search members…">`
        : "";
      bottomSection = `
        <div class="info-section" style="border-bottom:none">
          <div class="info-section-title">Members (${members.length})</div>
          ${searchHtml}
          <div id="info-members-list">${renderMemberRowsHtml(members)}</div>
        </div>
      `;
    } else {
      const shared = data.shared_groups || [];
      const sharedHtml = shared.map((g) => `
        <div class="member-row clickable" data-open-group="${escapeHtml(g.chat_jid)}" ${aiTargetAttr(buildChatAiTarget(g.chat_jid, g.display_name))}>
          <div class="member-avatar" style="background:${colorFor(g.chat_jid)}">${avatarInnerHtml(g.avatar_sha256, g.display_name)}</div>
          <div class="member-meta">
            <div class="member-name">${escapeHtml(g.display_name)}</div>
            <div class="member-sub">${Number(g.post_count || 0).toLocaleString()} posts${g.is_admin ? " · Admin" : ""}</div>
          </div>
        </div>
      `).join("");
      bottomSection = `
        <div class="info-section" style="border-bottom:none">
          <div class="info-section-title">Groups in Common (${shared.length})</div>
          ${sharedHtml || `<div class="muted small">None in this vault.</div>`}
        </div>
      `;
    }

    body.innerHTML = `
      <div class="info-hero">
        <div class="info-avatar-lg${avatarSha ? " clickable" : ""}" style="background:${colorFor(c.chat_jid)}"${avatarAttr}>${avatarInnerHtml(avatarSha, c.display_name)}</div>
        <div class="info-name">${escapeHtml(c.display_name)}</div>
        ${subtitleHtml}
        <div class="wa-handoff-tiles hidden" data-wa-actions></div>
      </div>
      ${detailsSection}
      <div class="info-section">
        <button id="info-open-media" class="info-action-row" type="button">
          <span>Media, links and docs</span>
          <span class="info-action-meta">${mldTotal.toLocaleString()} <span class="info-chevron">›</span></span>
        </button>
        <div class="info-kv small muted" style="margin-top:4px">
          Vault: ${Number(counts.media_vault ?? counts.media ?? 0).toLocaleString()} media · ${Number(counts.links || 0).toLocaleString()} links · ${Number(counts.docs_vault ?? counts.docs ?? 0).toLocaleString()} docs
        </div>
        <div class="info-kv small muted">
          Backup (WhatsApp): ${Number(counts.media_backup ?? counts.media ?? 0).toLocaleString()} media · ${Number(counts.links || 0).toLocaleString()} links · ${Number(counts.docs_backup ?? counts.docs ?? 0).toLocaleString()} docs
        </div>
        ${(Number(counts.media_not_downloaded || 0) + Number(counts.docs_not_downloaded || 0)) > 0 ? `<div class="info-kv small muted">${(Number(counts.media_not_downloaded || 0) + Number(counts.docs_not_downloaded || 0)).toLocaleString()} not downloaded in WhatsApp</div>` : ""}
        ${stripHtml}
      </div>
      <div class="info-section">
        <button id="info-open-starred" class="info-action-row" type="button">
          <span>★ Starred messages</span>
          <span class="info-action-meta">${starredTotal.toLocaleString()} <span class="info-chevron">›</span></span>
        </button>
      </div>
      <div class="info-section">
        <button id="info-open-minutes" class="info-action-row" type="button">
          <span>Minutes &amp; Actions</span>
          <span class="info-action-meta"><span class="info-chevron">›</span></span>
        </button>
      </div>
      ${mediaBreakdownSection}
      ${bottomSection}
    `;

    const waTarget = {
      chat_jid: c.chat_jid,
      canonical_jid: ct.canonical_jid || c.canonical_jid || "",
      phone_number: ct.phone_number || c.phone_number,
      display_name: c.display_name || ct.display_name || "",
    };
    renderWhatsAppActions(body.querySelector("[data-wa-actions]"), waTarget, "tiles");
    if ((ct.phone_number || ct.canonical_jid) && state.activeChat && state.activeChat.chat_jid === c.chat_jid) {
      if (ct.phone_number && !state.activeChat.phone_number) state.activeChat.phone_number = ct.phone_number;
      if (ct.canonical_jid && !state.activeChat.canonical_jid) state.activeChat.canonical_jid = ct.canonical_jid;
      const hasWaActions = renderWhatsAppActions($("#conv-wa-actions"), state.activeChat, "bar");
      $("#conv-footer")?.classList.toggle("hidden", !hasWaActions);
    }

    const avatarEl = body.querySelector("[data-avatar-src]");
    if (avatarEl) {
      avatarEl.addEventListener("click", () => openLightbox(avatarEl.dataset.avatarSrc, c.display_name));
    }
    body.querySelector("#info-open-media").addEventListener("click", () => openInfoMedia("media"));
    body.querySelector("#info-open-starred").addEventListener("click", () => openInfoStarred());
    body.querySelector("#info-open-minutes").addEventListener("click", () => openInfoMinutes());
    body.querySelectorAll("[data-open-media]").forEach((el) => {
      el.addEventListener("click", () => openInfoMedia(el.dataset.openMedia || "media"));
    });
    const previewEls = Array.from(body.querySelectorAll("[data-preview-lightbox]"));
    const previewItems = previewEls.map((el) => ({
      src: el.dataset.previewLightbox,
      caption: el.dataset.caption || "",
      stanzaId: el.dataset.stanza || null,
      sha256: el.dataset.sha || null,
      chatJid: c.chat_jid || null,
    }));
    previewEls.forEach((el, idx) => {
      el.addEventListener("click", () => openLightbox(el.dataset.previewLightbox, el.dataset.caption, el.dataset.stanza || null, previewItems, idx));
    });
    body.querySelectorAll("[data-open-group]").forEach((el) => {
      el.addEventListener("click", () => {
        captureAndPushJumpReturn();
        openChat(el.dataset.openGroup, { preserveReturnStack: true });
      });
    });
    const importChatBtn = body.querySelector("[data-import-chat-jid]");
    if (importChatBtn) {
      importChatBtn.addEventListener("click", () => {
        openBulkImportModal([c.chat_jid], {
          scope: "chat",
          summary: `Import ${Number(c.new_on_iphone_count || 0).toLocaleString()} new media file(s) (${fmtBytes(c.new_on_iphone_bytes || 0)}) for "${c.display_name}".`,
        });
      });
    }
    const listWrap = body.querySelector("#info-members-list");
    if (listWrap) {
      wireMemberClicks(listWrap);
      const memSearch = body.querySelector("#info-member-search");
      if (memSearch) {
        memSearch.addEventListener("input", () => {
          listWrap.innerHTML = renderMemberRowsHtml(members, memSearch.value);
          wireMemberClicks(listWrap);
        });
      }
    }
  }

  async function loadInfoDrawer() {
    if (!state.activeChatJid) return;
    if (state.infoView === "media") return openInfoMedia(state.infoMediaTab);
    if (state.infoView === "starred") return openInfoStarred();
    if (state.infoView === "minutes") return openInfoMinutes();

    const reqJid = state.activeChatJid;
    const seq = ++infoLoadSeq;

    state.infoView = "main";
    $("#info-drawer-back").classList.add("hidden");
    const body = $("#info-drawer-body");
    body.innerHTML = loadingMarkup("Loading…");
    let data;
    try {
      data = await api(`/api/chats/${encodeURIComponent(reqJid)}/info`);
    } catch (err) {
      if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) {
        return;
      }
      body.innerHTML = `<div class="muted small" style="padding:12px 0">${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) return;
    renderInfoOverview(data);
  }

  async function openInfoMedia(tab = "media", append = false) {
    if (!state.activeChatJid) return;
    const reqJid = state.activeChatJid;
    const seq = ++infoLoadSeq;

    state.infoView = "media";
    state.infoMediaTab = tab;
    $("#info-drawer-back").classList.remove("hidden");
    $("#info-drawer-title").textContent = "Media, links and docs";
    const body = $("#info-drawer-body");
    if (!append) {
      state.infoMediaItems = [];
      body.innerHTML = loadingMarkup("Loading…");
    }

    const offset = append ? state.infoMediaItems.length : 0;
    const activePersonFilter = tab === "media" ? (state.infoMediaPersonUuid || "") : "";
    const personParam = activePersonFilter ? `&person_uuid=${encodeURIComponent(activePersonFilter)}` : "";
    let data;
    let peopleList = state.syncedPeople || [];
    try {
      const mediaReq = api(
        `/api/chats/${encodeURIComponent(reqJid)}/media?tab=${encodeURIComponent(tab)}&offset=${offset}&limit=60${personParam}`,
      );
      if (tab === "media" && !append) {
        const peopleReq = api("/api/people" + vaultQueryParam("?")).catch(() => null);
        const [mData, pData] = await Promise.all([mediaReq, peopleReq]);
        data = mData;
        if (pData && Array.isArray(pData.people)) {
          peopleList = pData.people;
          state.syncedPeople = peopleList;
        }
      } else {
        data = await mediaReq;
      }
    } catch (err) {
      if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) {
        return;
      }
      body.innerHTML = `<div class="muted small" style="padding:12px 0">${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) return;

    const newItems = data.items || data.messages || [];
    state.infoMediaItems = append ? [...state.infoMediaItems, ...newItems] : newItems;
    state.infoMediaHasMore = !!data.has_more;
    const counts = data.counts || state.infoCounts || { media: 0, links: 0, docs: 0 };
    const selectedPerson = peopleList.some((p) => p.person_uuid === state.infoMediaPersonUuid)
      ? state.infoMediaPersonUuid
      : "";
    if (tab === "media" && state.infoMediaPersonUuid && !selectedPerson) {
      state.infoMediaPersonUuid = "";
    }
    const personFilterOptions = [
      `<option value="">All people</option>`,
      ...peopleList.map(
        (p) => `<option value="${escapeHtml(p.person_uuid)}"${p.person_uuid === selectedPerson ? " selected" : ""}>${escapeHtml(p.display_name)} (${Number(p.matched_photo_count || 0).toLocaleString()})</option>`,
      ),
    ].join("");
    const personFilterHtml = tab === "media"
      ? `<div class="info-media-filter-row${peopleList.length ? "" : " hidden"}">
          <select id="info-media-person-filter" class="compact-select info-media-person-filter" aria-label="Filter media by person">${personFilterOptions}</select>
        </div>`
      : "";

    const tabsHtml = `
      <div class="drawer-tabs">
        <button class="drawer-tab ${tab === "media" ? "active" : ""}" data-tab="media">Media (${Number(counts.media || 0).toLocaleString()})</button>
        <button class="drawer-tab ${tab === "links" ? "active" : ""}" data-tab="links">Links (${Number(counts.links || 0).toLocaleString()})</button>
        <button class="drawer-tab ${tab === "docs" ? "active" : ""}" data-tab="docs">Docs (${Number(counts.docs || 0).toLocaleString()})</button>
      </div>
      ${personFilterHtml}
      ${tab === "media"
        ? `<div class="muted small" style="padding:6px 0 8px">Vault: ${Number(counts.media_vault ?? counts.media ?? 0).toLocaleString()} · Backup (WhatsApp): ${Number(counts.media_backup ?? counts.media ?? 0).toLocaleString()}${Number(counts.media_not_downloaded || 0) > 0 ? ` · ${Number(counts.media_not_downloaded).toLocaleString()} not downloaded` : ""}</div>`
        : (tab === "docs"
            ? `<div class="muted small" style="padding:6px 0 8px">Vault: ${Number(counts.docs_vault ?? counts.docs ?? 0).toLocaleString()} · Backup (WhatsApp): ${Number(counts.docs_backup ?? counts.docs ?? 0).toLocaleString()}${Number(counts.docs_not_downloaded || 0) > 0 ? ` · ${Number(counts.docs_not_downloaded).toLocaleString()} not downloaded` : ""}</div>`
            : "")}
    `;

    let contentHtml = "";
    if (!state.infoMediaItems.length) {
      contentHtml = `<div class="muted small" style="padding:16px 0;text-align:center">No ${escapeHtml(tab)} in this chat.</div>`;
    } else if (tab === "media") {
      contentHtml = `<div class="drawer-media-grid">${state.infoMediaItems.map((item) => {
        const isVideo = isVideoType(item.msg_type);
        const aiTarget = item.media_sha256
          ? buildMediaAiTarget(item.media_sha256, { chat_jid: state.activeChatJid, stanza_id: item.stanza_id, label: item.media_filename || "Media" })
          : buildMessageAiTarget(item);
        const aiAttr = aiTargetAttr(aiTarget);
        const aiBtn = aiAttr ? `<button type="button" class="card-ai-btn drawer-tile-ai" title="Ask AI &amp; Notes">AI</button>` : "";
        const jumpBtn = item.stanza_id
          ? `<button class="drawer-tile-jump" data-jump-stanza="${escapeHtml(item.stanza_id)}" title="Jump to message">↗</button>`
          : "";
        if (item.media_sha256 && !isVideo) {
          const url = mediaUrlFor(item.media_sha256);
          return `
            <div class="drawer-media-tile has-thumb" data-tile-lightbox="${escapeHtml(url)}" data-caption="${escapeHtml(item.caption || "")}" data-stanza="${escapeHtml(item.stanza_id || "")}" data-sha="${escapeHtml(item.media_sha256)}" ${aiAttr}>
              <img loading="lazy" src="${escapeHtml(url)}" alt="">
              ${aiBtn}
              ${jumpBtn}
            </div>
          `;
        }
        if (item.media_sha256 && isVideo) {
          const thumbUrl = mediaUrlFor(item.media_sha256, "thumb=1");
          const badge = Number(item.msg_type) === 11 ? "GIF" : "▶";
          return `
            <div class="drawer-media-tile has-thumb" data-jump-stanza="${escapeHtml(item.stanza_id || "")}" ${aiAttr}>
              <img loading="lazy" src="${escapeHtml(thumbUrl)}" alt="">
              ${aiBtn}
              <span class="info-play-badge">${badge}</span>
            </div>
          `;
        }
        return `
          <div class="drawer-media-tile" data-jump-stanza="${escapeHtml(item.stanza_id || "")}" ${aiAttr}>
            ${aiBtn}
            <div style="font-size:18px">${isVideo ? "🎬" : "📷"}</div>
            <div>${escapeHtml(mediaTypeLabel(item.msg_type))}</div>
          </div>
        `;
      }).join("")}</div>`;
    } else if (tab === "links") {
      contentHtml = `<div class="drawer-list">${state.infoMediaItems.map((item) => {
        const url = item.url || "";
        const title = item.link_title || extractDomain(url);
        const snippet = item.link_summary || item.text || item.caption || "";
        const aiAttr = aiTargetAttr(buildMessageAiTarget(item));
        return `
          <div class="drawer-card" ${aiAttr}>
            <div class="drawer-card-top">
              <span class="drawer-card-title">${escapeHtml(title)}</span>
              <span class="muted small">${fmtDate(item.sent_ts)}</span>
            </div>
            ${url ? `<a class="drawer-card-url" href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(url)}</a>` : ""}
            ${snippet ? `<div class="muted small" style="margin-top:3px">${renderRichText(snippet, item.mentions)}</div>` : ""}
            <div class="card-foot-actions" style="margin-top:6px;justify-content:flex-end">
              ${item.stanza_id ? `<button class="link-btn" data-jump-stanza="${escapeHtml(item.stanza_id)}">Jump to message ↗</button>` : ""}
              ${aiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
            </div>
          </div>
        `;
      }).join("")}</div>`;
    } else {
      contentHtml = `<div class="drawer-list">${state.infoMediaItems.map((item) => {
        const fname = item.media_filename || "Document";
        const openLink = item.media_sha256
          ? `<a class="btn btn-sm btn-ghost" href="${escapeHtml(mediaUrlFor(item.media_sha256))}" target="_blank" rel="noopener noreferrer">Open</a>`
          : "";
        const aiAttr = aiTargetAttr(item.media_sha256
          ? buildMediaAiTarget(item.media_sha256, { chat_jid: state.activeChatJid, stanza_id: item.stanza_id, label: fname })
          : buildMessageAiTarget(item));
        return `
          <div class="drawer-card" ${aiAttr}>
            <div class="drawer-card-top">
              <span class="drawer-card-title">📄 ${escapeHtml(fname)}</span>
              <span class="muted small">${fmtDate(item.sent_ts)}</span>
            </div>
            <div class="row-between" style="margin-top:4px">
              <span class="muted small">${fmtBytes(item.media_size)}</span>
              <div class="card-foot-actions">
                ${openLink}
                ${item.stanza_id ? `<button class="link-btn" data-jump-stanza="${escapeHtml(item.stanza_id)}">Jump ↗</button>` : ""}
                ${aiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
              </div>
            </div>
          </div>
        `;
      }).join("")}</div>`;
    }

    const loadMoreHtml = state.infoMediaHasMore
      ? `<div class="drawer-load-more"><button id="drawer-media-more" class="btn btn-ghost btn-sm">Load more</button></div>`
      : "";

    body.innerHTML = tabsHtml + contentHtml + loadMoreHtml;

    body.querySelectorAll(".drawer-tab").forEach((btn) => {
      btn.addEventListener("click", () => openInfoMedia(btn.dataset.tab));
    });
    const personFilterEl = body.querySelector("#info-media-person-filter");
    if (personFilterEl) {
      personFilterEl.addEventListener("change", () => {
        state.infoMediaPersonUuid = personFilterEl.value || "";
        openInfoMedia("media", false);
      });
    }
    const mediaByStanza = new Map(state.infoMediaItems.map((it) => [it.stanza_id, it]));
    const tileEls = Array.from(body.querySelectorAll("[data-tile-lightbox]"));
    const tileItems = tileEls.map((el) => {
      const stanzaId = el.dataset.stanza || null;
      const mediaItem = stanzaId ? mediaByStanza.get(stanzaId) : null;
      return {
        src: el.dataset.tileLightbox,
        caption: el.dataset.caption || "",
        stanzaId,
        sha256: el.dataset.sha || (mediaItem ? (mediaItem.media_sha256 || null) : null),
        chatJid: state.activeChatJid || null,
        mentions: mediaItem ? (mediaItem.mentions || null) : null,
      };
    });
    tileEls.forEach((tile, idx) => {
      tile.addEventListener("click", () => openLightbox(tile.dataset.tileLightbox, tile.dataset.caption, tile.dataset.stanza || null, tileItems, idx));
    });
    body.querySelectorAll("[data-jump-stanza]").forEach((el) => {
      el.addEventListener("click", (ev) => {
        ev.stopPropagation();
        captureAndPushJumpReturn();
        jumpToStanza(el.dataset.jumpStanza);
      });
    });
    const moreBtn = body.querySelector("#drawer-media-more");
    if (moreBtn) {
      moreBtn.addEventListener("click", () => openInfoMedia(tab, true));
    }
  }

  async function openInfoStarred(append = false) {
    if (!state.activeChatJid) return;
    const reqJid = state.activeChatJid;
    const seq = ++infoLoadSeq;

    state.infoView = "starred";
    $("#info-drawer-back").classList.remove("hidden");
    $("#info-drawer-title").textContent = "Starred messages";
    const body = $("#info-drawer-body");
    if (!append) {
      state.infoStarredItems = [];
      body.innerHTML = loadingMarkup("Loading…");
    }

    const offset = append ? state.infoStarredItems.length : 0;
    let data;
    try {
      data = await api(
        `/api/chats/${encodeURIComponent(reqJid)}/starred?offset=${offset}&limit=50`,
      );
    } catch (err) {
      if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) {
        return;
      }
      body.innerHTML = `<div class="muted small" style="padding:12px 0">${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) return;

    const newItems = data.items || data.messages || [];
    state.infoStarredItems = append ? [...state.infoStarredItems, ...newItems] : newItems;
    state.infoStarredHasMore = !!data.has_more;

    if (!state.infoStarredItems.length) {
      body.innerHTML = `<div class="muted small" style="padding:16px 0;text-align:center">No starred messages in this chat.</div>`;
      return;
    }

    const listHtml = `<div class="drawer-list">${state.infoStarredItems.map((m) => {
      const sender = m.is_from_me ? "You" : (m.sender_name || "Contact");
      const preview = m.text || m.caption || m.media_filename || `[${mediaTypeLabel(m.msg_type)}]`;
      const thumbUrl = mediaThumbUrlFor(m.media_sha256, m.msg_type);
      const thumbHtml = thumbUrl
        ? `<img class="drawer-starred-thumb" loading="lazy" src="${escapeHtml(thumbUrl)}" alt="">`
        : "";
      const aiAttr = aiTargetAttr(buildMessageAiTarget(m));
      return `
        <div class="drawer-starred-item" data-jump-stanza="${escapeHtml(m.stanza_id)}" ${aiAttr}>
          ${thumbHtml}
          <div style="flex:1;min-width:0">
            <div class="drawer-card-top">
              <span class="drawer-card-title">★ ${escapeHtml(sender)}</span>
              <span class="muted small">${fmtDate(m.sent_ts)} ${fmtTime(m.sent_ts)}</span>
            </div>
            <div class="small" style="color:var(--text-main);word-break:break-word">${m.text || m.caption ? renderRichText(m.text || m.caption, m.mentions) : escapeHtml(preview)}</div>
            ${aiAttr ? `<div style="margin-top:6px;display:flex;justify-content:flex-end"><button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button></div>` : ""}
          </div>
        </div>
      `;
    }).join("")}</div>`;

    const loadMoreHtml = state.infoStarredHasMore
      ? `<div class="drawer-load-more"><button id="drawer-starred-more" class="btn btn-ghost btn-sm">Load more</button></div>`
      : "";

    body.innerHTML = listHtml + loadMoreHtml;
    body.querySelectorAll("[data-jump-stanza]").forEach((el) => {
      el.addEventListener("click", () => {
        captureAndPushJumpReturn();
        jumpToStanza(el.dataset.jumpStanza);
      });
    });
    const moreBtn = body.querySelector("#drawer-starred-more");
    if (moreBtn) {
      moreBtn.addEventListener("click", () => openInfoStarred(true));
    }
  }

  function parseEnrichEntryData(entry) {
    if (!entry || typeof entry !== "object") return {};
    let parsed = entry.data && typeof entry.data === "object" ? entry.data : null;
    if (!parsed && entry.data_json && typeof entry.data_json === "object") {
      parsed = entry.data_json;
    } else if (!parsed && typeof entry.data_json === "string" && entry.data_json.trim()) {
      try {
        const obj = JSON.parse(entry.data_json);
        if (obj && typeof obj === "object") parsed = obj;
      } catch (_) {}
    }
    return { ...entry, ...(parsed || {}) };
  }

  function normalizeThreadEnrichments(data) {
    const windowMap = new Map();
    const ensureWindow = (key) => {
      const k = String(key || "all");
      if (!windowMap.has(k)) {
        windowMap.set(k, { window_key: k, tasks: { minutes: [], actions: [], receipt: [] } });
      }
      return windowMap.get(k);
    };
    const pushEntry = (w, taskKey, entry) => {
      const t = String(taskKey || entry?.task || "").toLowerCase();
      if (!t || !w.tasks[t]) return;
      w.tasks[t].push(parseEnrichEntryData(entry));
    };

    if (Array.isArray(data?.windows)) {
      for (const wItem of data.windows) {
        if (typeof wItem === "string") {
          const w = ensureWindow(wItem);
          const bucket = data.by_window?.[wItem] || data.enrichments?.[wItem];
          if (bucket && typeof bucket === "object") {
            for (const [taskKey, arr] of Object.entries(bucket)) {
              if (Array.isArray(arr)) arr.forEach((e) => pushEntry(w, taskKey, e));
            }
          }
        } else if (wItem && typeof wItem === "object") {
          const w = ensureWindow(wItem.window_key || wItem.key || wItem.window || "all");
          const taskSource = wItem.tasks || wItem.enrichments || wItem;
          for (const taskKey of ["minutes", "actions", "receipt"]) {
            const arr = taskSource[taskKey];
            if (Array.isArray(arr)) arr.forEach((e) => pushEntry(w, taskKey, e));
          }
        }
      }
    }

    const flatRows = data?.items || data?.rows || [];
    if (Array.isArray(flatRows)) {
      for (const row of flatRows) {
        if (!row || typeof row !== "object") continue;
        const w = ensureWindow(row.window_key || row.window || "all");
        pushEntry(w, row.task, row);
      }
    }

    const windows = Array.from(windowMap.values()).filter(
      (w) => w.tasks.minutes.length || w.tasks.actions.length || w.tasks.receipt.length
    );
    windows.sort((a, b) => String(b.window_key).localeCompare(String(a.window_key)));
    return windows;
  }

  function renderSourceChipsHtml(stanzaIds, chatJid = null) {
    const ids = Array.isArray(stanzaIds)
      ? stanzaIds.filter(Boolean)
      : (stanzaIds ? [stanzaIds] : []);
    if (!ids.length) return "";
    const cname = chatJid ? (state.activeChat?.display_name || chatJid) : "";
    return `<span class="minutes-source-chips">${ids.map((sid, idx) => {
      const chipAiAttr = chatJid
        ? aiTargetAttr({
            target_type: "message",
            target_key: `${chatJid}:${sid}`,
            label: `Message in ${cname}`,
            chat_jid: chatJid,
            stanza_id: sid,
          })
        : "";
      return `<button type="button" class="source-chip-btn" data-jump-stanza="${escapeHtml(sid)}" title="Jump to source message" ${chipAiAttr}>↗ ${ids.length > 1 ? `#${idx + 1}` : "Msg"}</button>`;
    }).join("")}</span>`;
  }

  function renderMinutesBulletListHtml(title, items, opts = {}) {
    if (!Array.isArray(items) || !items.length) return "";
    const buildItemTarget = typeof opts.buildItemTarget === "function" ? opts.buildItemTarget : null;
    const chatJid = opts.chatJid || null;
    const liHtml = items.map((it, idx) => {
      let txt = "";
      let sids = null;
      if (typeof it === "string") {
        txt = it.trim();
      } else if (it && typeof it === "object") {
        txt = String(it.text || it.summary || it.title || it.question || it.decision || "").trim();
        sids = it.source_stanza_ids || it.stanza_ids || it.stanza_id;
      }
      if (!txt) return "";
      const itemTarget = buildItemTarget ? buildItemTarget(txt, sids, idx) : null;
      const itemAiAttr = aiTargetAttr(itemTarget);
      const aiBtn = itemAiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : "";
      const chips = sids ? renderSourceChipsHtml(sids, chatJid) : "";
      return `<li class="minutes-bullet-item minutes-selectable-item" ${itemAiAttr}><span class="minutes-item-text">${escapeHtml(txt)}${chips}</span>${aiBtn}</li>`;
    }).filter(Boolean).join("");
    if (!liHtml) return "";
    return `<div class="minutes-subhead">${escapeHtml(title)}</div><ul class="minutes-bullets">${liHtml}</ul>`;
  }

  function formatActionKindMeta(kind) {
    const k = String(kind || "task").toLowerCase();
    if (k === "event") return { key: "event", label: "Event", cls: "badge-kind-event" };
    if (k === "reminder") return { key: "reminder", label: "Reminder", cls: "badge-kind-reminder" };
    return { key: "task", label: "Task", cls: "badge-kind-task" };
  }

  function formatReceiptAmount(amount, currency) {
    if (amount === null || amount === undefined || amount === "") {
      return currency ? escapeHtml(String(currency).toUpperCase()) : "—";
    }
    const num = Number(amount);
    const cur = currency ? `${String(currency).trim().toUpperCase()} ` : "";
    if (!Number.isFinite(num)) return escapeHtml(`${cur}${amount}`);
    return escapeHtml(`${cur}${num.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`);
  }

  function renderTierPillHtml(item) {
    return item && item.deep_pending
      ? '<span class="badge badge-fast-pending" title="Provisional Fast tier — awaiting Deep enrichment">Fast · Deep pending</span>'
      : "";
  }

  function renderTaskEngineTabsHtml(taskKey, entries, activeEngine) {
    if (!Array.isArray(entries) || entries.length <= 1) return "";
    return `<div class="enrich-tabs">${entries.map((e) => {
      const eng = String(e.engine || "");
      const active = eng === activeEngine ? " active" : "";
      return `<button type="button" class="enrich-tab${active}" data-minutes-task="${escapeHtml(taskKey)}" data-minutes-engine="${escapeHtml(eng)}">${escapeHtml(eng || "engine")}</button>`;
    }).join("")}</div>`;
  }

  function renderMinutesDrawerBody(reqJid) {
    const body = $("#info-drawer-body");
    const windows = state.infoThreadData || [];
    if (!windows.length) {
      const cmd = `wa-vault enrich --scope thread --chat ${reqJid}`;
      body.innerHTML = `
        <div class="domain-empty-state">
          <h3>No Thread Minutes Yet</h3>
          <p>Run local thread extraction for this chat to generate minutes, action items, and receipts.</p>
          <div class="cmd-snippet">
            <code>${escapeHtml(cmd)}</code>
            <button type="button" class="btn btn-sm btn-ghost" data-copy-cmd="${escapeHtml(cmd)}">Copy</button>
          </div>
        </div>
      `;
      const copyBtn = body.querySelector("[data-copy-cmd]");
      if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
          const ok = await copyTextToClipboard(copyBtn.dataset.copyCmd || "");
          showToast(ok ? "Copied CLI command" : "Copy failed");
        });
      }
      return;
    }

    const activeWinKey = windows.some((w) => w.window_key === state.infoThreadWindow)
      ? state.infoThreadWindow
      : windows[0].window_key;
    state.infoThreadWindow = activeWinKey;
    const win = windows.find((w) => w.window_key === activeWinKey) || windows[0];

    const pickEntry = (taskKey) => {
      const entries = win.tasks[taskKey] || [];
      if (!entries.length) return { entries: [], entry: null, engine: "" };
      const chosen = state.infoThreadEngineByTask[taskKey];
      const match = entries.find((e) => String(e.engine || "") === chosen) || entries[0];
      return { entries, entry: match, engine: String(match.engine || "") };
    };

    const windowSelectorHtml = windows.length > 1
      ? `<div class="minutes-toolbar">
           <label class="field-label" for="minutes-window-select">Window</label>
           <select id="minutes-window-select" class="compact-select minutes-window-select">
             ${windows.map((w) => `<option value="${escapeHtml(w.window_key)}"${w.window_key === activeWinKey ? " selected" : ""}>${escapeHtml(w.window_key)}</option>`).join("")}
           </select>
         </div>`
      : `<div class="minutes-toolbar"><span class="badge-chat">Window: ${escapeHtml(activeWinKey)}</span></div>`;

    const sectionsHtml = [];
    const buildMinutesTarget = (engine = null) => ({
      target_type: "minutes",
      target_key: `${reqJid}|${activeWinKey}`,
      label: `Minutes: ${state.activeChat?.display_name || reqJid} (${activeWinKey})`,
      chat_jid: reqJid,
      window_key: activeWinKey,
      engine: engine || null,
    });

    // Minutes section
    const minPick = pickEntry("minutes");
    if (minPick.entry) {
      const d = minPick.entry;
      const sectionLabelByKey = {
        summary: "Summary",
        key_points: "Key Point",
        decisions: "Decision",
        open_questions: "Open Question",
      };
      const buildMinutesSubTarget = (sectionKey, idx, snippet, firstSid = null) => ({
        target_type: "minutes",
        target_key: `${reqJid}|${activeWinKey}|${sectionKey}|${idx}`,
        label: `${sectionLabelByKey[sectionKey] || sectionKey}: ${String(snippet || "").slice(0, 60)}`,
        chat_jid: reqJid,
        window_key: activeWinKey,
        stanza_id: firstSid || null,
        engine: minPick.engine || null,
      });
      const title = d.title ? `<div class="minutes-title">${escapeHtml(d.title)}</div>` : "";
      const rawSummary = d.summary || (!d.title && !d.key_points && d.text ? d.text : "");
      const summaryLines = String(rawSummary || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const summary = summaryLines.length
        ? `<div class="minutes-summary">${summaryLines.map((line, idx) =>
            `<div class="minutes-summary-item minutes-selectable-item" ${aiTargetAttr(buildMinutesSubTarget("summary", idx, line))}><span class="minutes-item-text">${escapeHtml(line)}</span><button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button></div>`
          ).join("")}</div>`
        : "";
      const makeBulletOpts = (sectionKey) => ({
        sectionKey,
        chatJid: reqJid,
        buildItemTarget: (txt, sids, idx) => {
          const firstSid = Array.isArray(sids) ? sids.find(Boolean) : sids;
          return buildMinutesSubTarget(sectionKey, idx, txt, firstSid || null);
        },
      });
      const bullets = [
        renderMinutesBulletListHtml("Key Points", d.key_points, makeBulletOpts("key_points")),
        renderMinutesBulletListHtml("Decisions", d.decisions, makeBulletOpts("decisions")),
        renderMinutesBulletListHtml("Open Questions", d.open_questions, makeBulletOpts("open_questions")),
      ].join("");
      sectionsHtml.push(`
        <section class="minutes-section" ${aiTargetAttr(buildMinutesTarget(minPick.engine))}>
          <div class="minutes-section-head">
            <span class="minutes-section-title">Minutes</span>
            <div class="minutes-section-tools">
              ${renderTierPillHtml(minPick.entry)}
              ${renderTaskEngineTabsHtml("minutes", minPick.entries, minPick.engine)}
              <button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>
            </div>
          </div>
          ${title}${summary}${bullets}
          ${renderSourceChipsHtml(d.source_stanza_ids || d.stanza_ids || d.stanza_id, reqJid)}
        </section>
      `);
    }

    // Actions section
    const actPick = pickEntry("actions");
    if (actPick.entry) {
      const d = actPick.entry;
      const rawItems = Array.isArray(d.items) ? d.items : (Array.isArray(d.actions) ? d.actions : (d.title ? [d] : []));
      const cardsHtml = rawItems.length
        ? `<div class="drawer-list">${rawItems.map((it) => {
            const km = formatActionKindMeta(it.kind);
            const sids = it.source_stanza_ids || it.stanza_ids || it.stanza_id || d.stanza_id;
            const firstSid = Array.isArray(sids) ? sids[0] : sids;
            const itemTarget = buildActionAiTarget({ ...it, chat_jid: reqJid, window_key: activeWinKey, stanza_id: firstSid || it.stanza_id || null });
            return `
              <div class="drawer-card" ${aiTargetAttr(itemTarget)}>
                <div class="drawer-card-top">
                  <span class="badge ${km.cls}">${escapeHtml(km.label)}</span>
                  ${it.due_or_start ? `<span class="muted small">${escapeHtml(it.due_or_start)}</span>` : ""}
                </div>
                <div class="drawer-card-title" style="white-space:normal">${escapeHtml(it.title || it.summary || "Action item")}</div>
                <div class="minutes-meta-row" style="margin-top:4px">
                  ${it.owner ? `<span class="meta-chip">${escapeHtml(it.owner)}</span>` : ""}
                  ${it.location ? `<span class="meta-chip">${escapeHtml(it.location)}</span>` : ""}
                </div>
                ${it.notes ? `<div class="muted small" style="margin-top:4px">${escapeHtml(it.notes)}</div>` : ""}
                <div class="card-foot-actions" style="margin-top:6px;justify-content:flex-end">
                  ${firstSid ? `<button type="button" class="link-btn" data-jump-stanza="${escapeHtml(firstSid)}">Jump to message ↗</button>` : ""}
                  <button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>
                </div>
              </div>
            `;
          }).join("")}</div>`
        : (d.text ? `<div class="minutes-summary">${escapeHtml(d.text)}</div>` : "");
      sectionsHtml.push(`
        <section class="minutes-section" ${aiTargetAttr(buildMinutesTarget(actPick.engine))}>
          <div class="minutes-section-head">
            <span class="minutes-section-title">Actions</span>
            <div class="minutes-section-tools">
              ${renderTierPillHtml(actPick.entry)}
              ${renderTaskEngineTabsHtml("actions", actPick.entries, actPick.engine)}
              <button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>
            </div>
          </div>
          ${cardsHtml}
        </section>
      `);
    }

    // Receipts section
    const recPick = pickEntry("receipt");
    if (recPick.entry) {
      const d = recPick.entry;
      const rawItems = Array.isArray(d.items) ? d.items : (Array.isArray(d.receipts) ? d.receipts : (d.merchant || d.amount !== undefined || d.total !== undefined ? [d] : []));
      const cardsHtml = rawItems.length
        ? `<div class="drawer-list">${rawItems.map((it) => {
            const sids = it.source_stanza_ids || it.stanza_ids || it.stanza_id || d.stanza_id;
            const firstSid = Array.isArray(sids) ? sids[0] : sids;
            const itemTarget = buildReceiptAiTarget({ ...it, chat_jid: reqJid, window_key: activeWinKey, stanza_id: firstSid || it.stanza_id || null });
            return `
              <div class="drawer-card" ${aiTargetAttr(itemTarget)}>
                <div class="drawer-card-top">
                  <span class="drawer-card-title">${escapeHtml(it.merchant || it.title || "Receipt")}</span>
                  <span class="receipt-amount" style="font-size:13px">${formatReceiptAmount(it.amount ?? it.total, it.currency)}</span>
                </div>
                <div class="minutes-meta-row" style="margin-top:4px">
                  ${it.date ? `<span class="muted small">${escapeHtml(it.date)}</span>` : ""}
                  ${it.category ? `<span class="badge-category">${escapeHtml(it.category)}</span>` : ""}
                </div>
                ${it.summary ? `<div class="muted small" style="margin-top:4px">${escapeHtml(it.summary)}</div>` : ""}
                <div class="card-foot-actions" style="margin-top:6px;justify-content:flex-end">
                  ${firstSid ? `<button type="button" class="link-btn" data-jump-stanza="${escapeHtml(firstSid)}">Jump to message ↗</button>` : ""}
                  <button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>
                </div>
              </div>
            `;
          }).join("")}</div>`
        : (d.text ? `<div class="minutes-summary">${escapeHtml(d.text)}</div>` : "");
      sectionsHtml.push(`
        <section class="minutes-section" ${aiTargetAttr(buildMinutesTarget(recPick.engine))}>
          <div class="minutes-section-head">
            <span class="minutes-section-title">Receipts</span>
            <div class="minutes-section-tools">
              ${renderTierPillHtml(recPick.entry)}
              ${renderTaskEngineTabsHtml("receipt", recPick.entries, recPick.engine)}
              <button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>
            </div>
          </div>
          ${cardsHtml}
        </section>
      `);
    }

    body.innerHTML = windowSelectorHtml + sectionsHtml.join("");

    const winSel = body.querySelector("#minutes-window-select");
    if (winSel) {
      winSel.addEventListener("change", () => {
        state.infoThreadWindow = winSel.value;
        renderMinutesDrawerBody(reqJid);
      });
    }
    body.querySelectorAll("[data-minutes-task]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.infoThreadEngineByTask[btn.dataset.minutesTask] = btn.dataset.minutesEngine;
        renderMinutesDrawerBody(reqJid);
      });
    });
    body.querySelectorAll("[data-jump-stanza]").forEach((el) => {
      el.addEventListener("click", () => {
        captureAndPushJumpReturn();
        jumpToStanza(el.dataset.jumpStanza);
      });
    });
  }

  async function openInfoMinutes() {
    if (!state.activeChatJid) return;
    const reqJid = state.activeChatJid;
    const seq = ++infoLoadSeq;

    state.infoView = "minutes";
    $("#info-drawer-back").classList.remove("hidden");
    $("#info-drawer-title").textContent = "Minutes & Actions";
    const body = $("#info-drawer-body");
    body.innerHTML = loadingMarkup("Loading…");

    let data;
    try {
      data = await api(`/api/chats/${encodeURIComponent(reqJid)}/thread-enrichments`);
    } catch (err) {
      if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) return;
      body.innerHTML = `<div class="muted small" style="padding:12px 0">${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== infoLoadSeq || state.activeChatJid !== reqJid) return;

    state.infoThreadData = data && data.has_enrich === false ? [] : normalizeThreadEnrichments(data);
    renderMinutesDrawerBody(reqJid);
  }

  function toggleInfoDrawer(force, opts = {}) {
    if (!state.activeChatJid) return;
    state.infoOpen = typeof force === "boolean" ? force : !state.infoOpen;
    $("#info-drawer").classList.toggle("hidden", !state.infoOpen);
    if (state.infoOpen) {
      if (!opts.preserveView) state.infoView = "main";
      return loadInfoDrawer();
    }
    return Promise.resolve();
  }
  $("#mobile-chat-back-btn").addEventListener("click", navigateBackFromChat);
  $("#conv-minutes-btn").addEventListener("click", () => {
    if (!state.activeChatJid) return;
    if (state.infoOpen && state.infoView === "minutes") {
      toggleInfoDrawer(false);
      return;
    }
    state.infoOpen = true;
    $("#info-drawer").classList.remove("hidden");
    openInfoMinutes();
  });
  $("#conv-info-btn").addEventListener("click", () => toggleInfoDrawer());
  $("#conv-avatar").addEventListener("click", () => toggleInfoDrawer());
  $("#conv-meta-btn").addEventListener("click", () => toggleInfoDrawer());
  $("#info-drawer-close").addEventListener("click", () => toggleInfoDrawer(false));
  $("#info-drawer-back").addEventListener("click", () => {
    state.infoView = "main";
    loadInfoDrawer();
  });

  // Lightbox
  let lightboxFacesSeq = 0;
  function applyLightboxItem(src, caption, stanzaId, mentions = null, meta = null) {
    const imgEl = $("#lightbox-img");
    const videoEl = $("#lightbox-video");
    const sha = meta && meta.sha256 ? String(meta.sha256).trim() : "";
    const isVideo = isVideoMediaItem(meta);

    if (videoEl) {
      videoEl.pause();
    }
    if (isVideo && videoEl) {
      imgEl.classList.add("hidden");
      imgEl.removeAttribute("src");
      const poster = (meta && meta.poster) || (sha ? mediaUrlFor(sha, "thumb=1") : "");
      if (poster) {
        videoEl.poster = poster;
      } else {
        videoEl.removeAttribute("poster");
      }
      videoEl.src = src;
      videoEl.classList.remove("hidden");
    } else {
      if (videoEl) {
        videoEl.classList.add("hidden");
        videoEl.removeAttribute("src");
        videoEl.removeAttribute("poster");
        videoEl.load();
      }
      imgEl.src = src;
      imgEl.classList.remove("hidden");
    }

    $("#lightbox-caption").innerHTML = renderRichText(caption || "", mentions);
    state.lightboxStanzaId = stanzaId || null;
    const cj = (meta && meta.chatJid) || state.activeChatJid || null;
    state.lightboxChatJid = cj;
    $("#lightbox-jump").classList.toggle("hidden", !state.lightboxStanzaId);
    const muteChatBtn = $("#lightbox-mute-chat-btn");
    if (muteChatBtn) {
      muteChatBtn.classList.toggle("hidden", !cj);
    }

    const aiBtn = $("#lightbox-ai-btn");
    const lbTarget = sha
      ? buildMediaAiTarget(sha, { chat_jid: cj, stanza_id: stanzaId || null, label: caption || (isVideo ? "Video" : "Media") })
      : (stanzaId && cj ? { target_type: "message", target_key: `${cj}:${stanzaId}`, label: caption || "Message", chat_jid: cj, stanza_id: stanzaId } : null);
    if (lbTarget) {
      const encoded = JSON.stringify(lbTarget);
      aiBtn.dataset.aiTarget = encoded;
      if (isVideo && videoEl) {
        videoEl.dataset.aiTarget = encoded;
        delete imgEl.dataset.aiTarget;
      } else {
        imgEl.dataset.aiTarget = encoded;
        if (videoEl) delete videoEl.dataset.aiTarget;
      }
      aiBtn.classList.remove("hidden");
    } else {
      delete aiBtn.dataset.aiTarget;
      delete imgEl.dataset.aiTarget;
      if (videoEl) delete videoEl.dataset.aiTarget;
      aiBtn.classList.add("hidden");
    }

    const peopleEl = $("#lightbox-people");
    const faceSeq = ++lightboxFacesSeq;
    peopleEl.innerHTML = "";
    peopleEl.classList.add("hidden");
    updateLightboxPhotosBar(sha, meta);
    if (sha) {
      api(`/api/media/${encodeURIComponent(sha)}/faces${vaultQueryParam("?")}`)
        .then((data) => {
          if (faceSeq !== lightboxFacesSeq || $("#lightbox").classList.contains("hidden")) return;
          const faces = Array.isArray(data?.faces) ? data.faces : [];
          const seen = new Set();
          const people = [];
          for (const f of faces) {
            const puuid = String(f.person_uuid || "").trim();
            const dname = String(f.display_name || "").trim();
            if (!puuid || !dname || seen.has(puuid)) continue;
            seen.add(puuid);
            people.push({ person_uuid: puuid, display_name: dname });
          }
          if (!people.length) return;
          peopleEl.innerHTML = people
            .map(
              (p) =>
                `<button type="button" class="lightbox-person-chip" data-person-uuid="${escapeHtml(p.person_uuid)}">${escapeHtml(p.display_name)}</button>`,
            )
            .join("");
          peopleEl.classList.remove("hidden");
          peopleEl.querySelectorAll("[data-person-uuid]").forEach((btn) => {
            btn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              const puuid = btn.dataset.personUuid || "";
              closeLightbox();
              if (puuid) openPersonGallery(puuid);
            });
          });
        })
        .catch(() => {});
    }
  }
  function openLightbox(src, caption, stanzaId = null, items = null, index = -1, meta = null) {
    if (Array.isArray(items) && items.length && index >= 0 && index < items.length) {
      state.lightboxItems = items;
      state.lightboxIndex = index;
      applyLightboxItem(src, caption, stanzaId, items[index].mentions || null, items[index]);
    } else {
      const entry = { src, caption: caption || "", stanzaId: stanzaId || null, mentions: null, ...(meta || {}) };
      state.lightboxItems = [entry];
      state.lightboxIndex = 0;
      applyLightboxItem(src, caption, stanzaId, null, entry);
    }
    $("#lightbox").classList.remove("hidden");
  }
  function stepLightbox(delta) {
    if (!state.lightboxItems.length || state.lightboxIndex < 0) return;
    const next = state.lightboxIndex + delta;
    if (next < 0 || next >= state.lightboxItems.length) return;
    state.lightboxIndex = next;
    const item = state.lightboxItems[next];
    applyLightboxItem(item.src, item.caption, item.stanzaId, item.mentions || null, item);
  }
  function closeLightbox() {
    lightboxFacesSeq++;
    const lbEl = $("#lightbox");
    lbEl.classList.add("hidden");
    lbEl.classList.remove("has-visual-compare");
    const imgEl = $("#lightbox-img");
    imgEl.removeAttribute("src");
    imgEl.classList.remove("hidden");
    delete imgEl.dataset.aiTarget;
    const videoEl = $("#lightbox-video");
    if (videoEl) {
      videoEl.pause();
      videoEl.removeAttribute("src");
      videoEl.removeAttribute("poster");
      videoEl.load();
      videoEl.classList.add("hidden");
      delete videoEl.dataset.aiTarget;
    }
    const aiBtn = $("#lightbox-ai-btn");
    delete aiBtn.dataset.aiTarget;
    aiBtn.classList.add("hidden");
    const peopleEl = $("#lightbox-people");
    peopleEl.innerHTML = "";
    peopleEl.classList.add("hidden");
    const photosBar = $("#lightbox-photos-bar");
    if (photosBar) photosBar.classList.add("hidden");
    const photosBadge = $("#lightbox-photos-badge");
    if (photosBadge) photosBadge.innerHTML = "";
    const vcPanel = $("#lightbox-visual-compare");
    if (vcPanel) vcPanel.classList.add("hidden");
    const vcImg = $("#lightbox-vc-photos-img");
    if (vcImg) {
      vcImg.onload = null;
      vcImg.onerror = null;
      vcImg.removeAttribute("src");
      vcImg.classList.add("hidden");
    }
    const vcOff = $("#lightbox-vc-photos-offline");
    if (vcOff) vcOff.classList.add("hidden");
    state.lightboxVisualMatch = null;
    const vcStatusEl = $("#lightbox-vc-open-status");
    if (vcStatusEl) {
      vcStatusEl.textContent = "";
      vcStatusEl.className = "lightbox-vc-open-status hidden";
    }
    state.lightboxStanzaId = null;
    state.lightboxChatJid = null;
    state.lightboxItems = [];
    state.lightboxIndex = -1;
    $("#lightbox-jump").classList.add("hidden");
    const muteChatBtn = $("#lightbox-mute-chat-btn");
    if (muteChatBtn) muteChatBtn.classList.add("hidden");
  }
  $("#lightbox-close").addEventListener("click", closeLightbox);
  $("#lightbox-jump").addEventListener("click", () => {
    const stanzaId = state.lightboxStanzaId;
    const chatJid = state.lightboxChatJid;
    closeLightbox();
    if (!stanzaId) return;
    if (state.view !== "chats" || (chatJid && state.activeChatJid !== chatJid) || state.infoOpen) {
      captureAndPushJumpReturn();
    }
    if (chatJid && (state.view !== "chats" || state.activeChatJid !== chatJid)) {
      switchView("chats");
      openChat(chatJid, { aroundStanzaId: stanzaId, preserveReturnStack: true });
    } else {
      jumpToStanza(stanzaId);
    }
  });
  $("#lightbox-mute-chat-btn").addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const chatJid = state.lightboxChatJid;
    if (!chatJid) return;
    const chatMeta = findCachedChatMeta(chatJid);
    const label = chatMeta?.display_name || chatJid;
    if (!window.confirm(`Mute / ignore "${label}" in Media Gallery? (Messages remain untouched in Chats.)`)) {
      return;
    }
    try {
      const res = await api("/api/media/ignored-chats" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ chat_jids: [chatJid], ignored: true }),
      });
      applyIgnoredChatsResponse(res);
      state.mediaLoaded = false;
      closeLightbox();
      showToast(`Muted "${label}" in Media Gallery`);
      if (state.view === "media") {
        loadMediaGallery({ preserveScroll: true });
      }
    } catch (err) {
      showToast(`Failed to mute chat: ${err.message}`);
    }
  });
  $("#lightbox").addEventListener("click", (ev) => {
    if (ev.target.id === "lightbox") closeLightbox();
  });
  $("#lightbox-video")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
  });
  let lbTouchStartX = 0;
  let lbTouchStartY = 0;
  let lbTouchIgnoreSwipe = false;
  $("#lightbox").addEventListener("touchstart", (ev) => {
    if (ev.touches.length !== 1) return;
    lbTouchIgnoreSwipe = Boolean(
      ev.target && ev.target.closest && ev.target.closest("#lightbox-video, #lightbox-visual-compare"),
    );
    lbTouchStartX = ev.touches[0].clientX;
    lbTouchStartY = ev.touches[0].clientY;
  }, { passive: true });
  $("#lightbox").addEventListener("touchend", (ev) => {
    if (lbTouchIgnoreSwipe || ev.changedTouches.length !== 1) {
      lbTouchIgnoreSwipe = false;
      return;
    }
    const dx = ev.changedTouches[0].clientX - lbTouchStartX;
    const dy = ev.changedTouches[0].clientY - lbTouchStartY;
    if (Math.abs(dx) > 50 && Math.abs(dx) > Math.abs(dy)) {
      stepLightbox(dx < 0 ? 1 : -1);
    }
  }, { passive: true });
  document.addEventListener("keydown", (ev) => {
    if (!$("#lightbox").classList.contains("hidden")) {
      if (ev.key === "ArrowRight") stepLightbox(1);
      if (ev.key === "ArrowLeft") stepLightbox(-1);
    }
    if (ev.key === "Escape") {
      closeAccountSwitcher();
      if (!$("#bulk-import-modal").classList.contains("hidden")) closeBulkImportModal();
      if (!$("#folder-modal").classList.contains("hidden")) closeFolderModal();
      if (!$("#location-choice-modal").classList.contains("hidden")) closeLocationChoiceModal();
      if (!$("#move-conflict-modal").classList.contains("hidden")) closeMoveConflictModal();
      if (!$("#account-mismatch-modal").classList.contains("hidden")) closeAccountMismatchModal();
      if (!$("#priority-people-modal").classList.contains("hidden")) $("#priority-people-modal").classList.add("hidden");
      if (!$("#ignored-chats-modal").classList.contains("hidden")) $("#ignored-chats-modal").classList.add("hidden");
      if (state.mediaBulkSheetOpen) toggleBulkSheet(false);
      closeLightbox();
    }
  });

  // Storage Manager
  function updateExportChecklistLink() {
    const inactive = $("#storage-inactive").value;
    const params = new URLSearchParams();
    if (inactive) params.set("inactive_months", inactive);
    if (state.activeLocationId) params.set("vault", state.activeLocationId);
    const qs = params.toString();
    $("#export-checklist-link").href = qs
      ? `/api/export/cleanup-checklist?${qs}`
      : "/api/export/cleanup-checklist";
  }

  function updateStorageSelectionSummary() {
    let newFiles = 0;
    let newBytes = 0;
    for (const jid of state.selectedStorageJids) {
      const c = state.storageByJid.get(jid);
      if (c) {
        newFiles += Number(c.new_on_iphone_count || 0);
        newBytes += Number(c.new_on_iphone_bytes || 0);
      }
    }
    $("#storage-selected-label").textContent =
      `${state.selectedStorageJids.size.toLocaleString()} selected · ${newFiles.toLocaleString()} new files (${fmtBytes(newBytes)})`;
    $("#storage-import-selected-btn").disabled = state.selectedStorageJids.size === 0;
  }

  const ASC_FIRST_SORT_COLS = new Set(["name", "type"]);

  function normalizeStorageSort(sort) {
    if (sort === "new_iphone_desc") return "new_backup_desc";
    if (sort === "new_iphone_asc") return "new_backup_asc";
    if (sort === "media_desc") return "on_computer_desc";
    return sort || "overlap_desc";
  }

  function updateStorageSortUI() {
    const sort = normalizeStorageSort(state.storageSort);
    state.storageSort = sort;
    const sel = $("#storage-sort");
    if (sel) {
      sel.querySelectorAll("option[data-dynamic-sort]").forEach((opt) => opt.remove());
      const matching = Array.from(sel.options).find((opt) => opt.value === sort);
      if (matching) {
        sel.value = sort;
      } else {
        const dyn = document.createElement("option");
        dyn.value = sort;
        dyn.dataset.dynamicSort = "1";
        dyn.hidden = true;
        const dirLabel = sort.endsWith("_asc") ? "↑" : "↓";
        const colRaw = sort.replace(/_(asc|desc)$/, "").replace(/_/g, " ");
        dyn.textContent = `Sort: ${colRaw} ${dirLabel}`;
        sel.appendChild(dyn);
        sel.value = sort;
      }
    }
    $$(".th-sort-btn[data-sort-col]").forEach((btn) => {
      const col = btn.dataset.sortCol;
      const isAsc = sort === `${col}_asc`;
      const isDesc = sort === `${col}_desc`;
      btn.classList.toggle("active", isAsc || isDesc);
      const ind = btn.querySelector(".sort-ind");
      if (ind) ind.textContent = isAsc ? "▲" : isDesc ? "▼" : "⇅";
    });
  }

  async function loadStorageTable() {
    updateExportChecklistLink();
    updateStorageSortUI();
    const params = new URLSearchParams();
    const inactive = $("#storage-inactive").value;
    const storageStatus = $("#storage-status-filter").value;
    const sort = state.storageSort;
    const q = $("#storage-search").value.trim();

    if (inactive) params.set("inactive_months", inactive);
    if (storageStatus) params.set("storage_status", storageStatus);
    if (sort) params.set("sort", sort);
    if (q) params.set("q", q);

    const data = await api(`/api/chats?${params}`);
    state.storageChats = data.chats || [];
    state.storageByJid = new Map(state.storageChats.map((c) => [c.chat_jid, c]));
    state.storageLimit = STORAGE_PAGE_SIZE;
    state.selectedStorageJids.clear();
    $("#storage-select-all").checked = false;

    if (data.latest_backup?.snapshot_date) {
      updateBackupNote(data.latest_backup.snapshot_date, data.latest_backup.source_count);
    } else {
      const noteEl = $("#storage-backup-note");
      if (noteEl) {
        noteEl.textContent = "No iPhone Finder backup imported yet — back up in Finder to unlock Safe to Clear.";
      }
    }
    renderFreshnessBanner(data.latest_backup);
    if (data.storage) {
      renderStorageKpis(data.storage);
    }
    renderStorageTable();
  }

  function renderFreshnessBanner(latestBackup) {
    const banner = $("#storage-freshness-banner");
    const textEl = $("#storage-freshness-text");
    if (!banner || !textEl) return;
    if (latestBackup && latestBackup.backup_stale && latestBackup.backup_age_days != null) {
      textEl.textContent = `Last iPhone Finder backup was ${latestBackup.backup_age_days} day${latestBackup.backup_age_days === 1 ? "" : "s"} ago — back up in Finder to refresh Safe to Clear.`;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
      textEl.textContent = "";
    }
  }

  async function loadStorageMaintenance() {
    const card = $("#storage-dedup-card");
    const summaryEl = $("#storage-dedup-summary");
    const toggleBtn = $("#storage-dedup-toggle");
    const listEl = $("#storage-dedup-list");
    if (!card || !summaryEl || !toggleBtn || !listEl) return;
    try {
      const data = await api("/api/storage/maintenance");
      renderFreshnessBanner(
        data.latest_backup
          ? {
              ...data.latest_backup,
              backup_age_days: data.backup_age_days,
              backup_stale: data.backup_stale,
              reminder_days: data.reminder_days,
            }
          : null
      );
      const dedup = data.dedup || {};
      const totalRefs = Number(dedup.total_media_refs || 0);
      const uniqBlobs = Number(dedup.unique_blobs || 0);
      const dupRefs = Number(dedup.duplicate_refs || 0);
      const savedBytes = Number(dedup.saved_bytes || 0);
      if (totalRefs === 0) {
        card.classList.add("hidden");
        return;
      }
      card.classList.remove("hidden");
      summaryEl.textContent = `${uniqBlobs.toLocaleString()} unique files stored for ${totalRefs.toLocaleString()} message references · ${dupRefs.toLocaleString()} duplicate${dupRefs === 1 ? "" : "s"} · ${fmtBytes(savedBytes)} saved`;
      const top = dedup.top_duplicates || [];
      if (!top.length) {
        toggleBtn.classList.add("hidden");
        listEl.classList.add("hidden");
        listEl.innerHTML = "";
        return;
      }
      toggleBtn.classList.remove("hidden");
      listEl.innerHTML = top.map((d) => {
        const label = d.sample_filename || `${d.mime || "media"}${d.ext ? ` (${d.ext})` : ""}`;
        return `
          <div class="dedup-row">
            <span class="dedup-name">${escapeHtml(label)}</span>
            <span class="muted small">${Number(d.ref_count || 0)}× across ${Number(d.chat_count || 0)} chat${Number(d.chat_count || 0) === 1 ? "" : "s"} · ${fmtBytes(d.size)} each · <strong>${fmtBytes(d.saved_bytes)} saved</strong></span>
          </div>
        `;
      }).join("");
    } catch (_err) {
      card.classList.add("hidden");
    }
  }

  $("#storage-dedup-toggle")?.addEventListener("click", () => {
    const listEl = $("#storage-dedup-list");
    const btn = $("#storage-dedup-toggle");
    if (!listEl || !btn) return;
    const isHidden = listEl.classList.toggle("hidden");
    btn.textContent = isHidden ? "Show Top Duplicates" : "Hide Top Duplicates";
  });

  function renderStorageTable() {
    $("#storage-filtered-count").textContent = state.storageChats.length.toLocaleString();
    updateStorageSelectionSummary();

    const tbody = $("#storage-tbody");
    const visible = state.storageChats.slice(0, state.storageLimit);
    if (!visible.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="muted" style="text-align:center;padding:24px">No chats match these filters.</td></tr>`;
    } else {
      tbody.innerHTML = visible.map((c) => {
        const checked = state.selectedStorageJids.has(c.chat_jid) ? "checked" : "";
        const status = c.storage_status || "text_only";
        const newCount = Number(c.new_on_iphone_count || 0);
        const importOneBtn = newCount > 0
          ? ` <button type="button" class="link-btn storage-import-one" data-jid="${escapeHtml(c.chat_jid)}">Import</button>`
          : "";
        return `
          <tr>
            <td><input type="checkbox" class="storage-row-check" data-jid="${escapeHtml(c.chat_jid)}" ${checked}></td>
            <td><button type="button" class="chat-link" data-open-jid="${escapeHtml(c.chat_jid)}">${escapeHtml(c.display_name)}</button></td>
            <td>${c.chat_type === "group" ? "Group" : "DM"}</td>
            <td>${fmtDate(c.last_post_ts)}</td>
            <td>${escapeHtml(fmtFilesBytes(c.on_computer_count, c.on_computer_bytes))}</td>
            <td>${escapeHtml(fmtFilesBytes(c.overlap_count, c.overlap_bytes))}</td>
            <td>${escapeHtml(fmtFilesBytes(c.new_on_iphone_count, c.new_on_iphone_bytes))}${importOneBtn}</td>
            <td>${escapeHtml(fmtFilesBytes(c.vault_only_count, c.vault_only_bytes))}</td>
            <td><span class="badge badge-${escapeHtml(status)}">${escapeHtml(storageStatusLabel(status))}</span></td>
          </tr>
        `;
      }).join("");
    }

    const moreWrap = $("#storage-more-wrap");
    const remaining = state.storageChats.length - visible.length;
    if (remaining > 0) {
      moreWrap.classList.remove("hidden");
      moreWrap.innerHTML = `
        <button id="storage-show-more" type="button" class="btn btn-ghost btn-sm">Show more (${remaining.toLocaleString()} remaining)</button>
        <button id="storage-show-all" type="button" class="btn btn-ghost btn-sm">Show all (${state.storageChats.length.toLocaleString()})</button>
      `;
      moreWrap.querySelector("#storage-show-more").addEventListener("click", () => {
        state.storageLimit += STORAGE_PAGE_SIZE;
        renderStorageTable();
      });
      moreWrap.querySelector("#storage-show-all").addEventListener("click", () => {
        state.storageLimit = state.storageChats.length;
        renderStorageTable();
      });
    } else {
      moreWrap.classList.add("hidden");
      moreWrap.innerHTML = "";
    }

    tbody.querySelectorAll(".storage-row-check").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedStorageJids.add(cb.dataset.jid);
        else state.selectedStorageJids.delete(cb.dataset.jid);
        $("#storage-select-all").checked =
          state.storageChats.length > 0 && state.selectedStorageJids.size === state.storageChats.length;
        updateStorageSelectionSummary();
      });
    });
    tbody.querySelectorAll(".chat-link").forEach((btn) => {
      btn.addEventListener("click", () => {
        captureAndPushJumpReturn();
        openChat(btn.dataset.openJid, { preserveReturnStack: true });
      });
    });
    tbody.querySelectorAll(".storage-import-one").forEach((btn) => {
      btn.addEventListener("click", () => {
        const c = state.storageByJid.get(btn.dataset.jid);
        if (!c) return;
        openBulkImportModal([c.chat_jid], {
          scope: "chats",
          summary: `Import ${Number(c.new_on_iphone_count || 0).toLocaleString()} new file(s) (${fmtBytes(c.new_on_iphone_bytes || 0)}) from "${c.display_name}".`,
        });
      });
    });
  }

  ["#storage-inactive", "#storage-status-filter"].forEach((sel) => {
    $(sel).addEventListener("change", loadStorageTable);
  });
  $("#storage-sort").addEventListener("change", () => {
    state.storageSort = normalizeStorageSort($("#storage-sort").value);
    loadStorageTable();
  });
  $$(".th-sort-btn[data-sort-col]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const col = btn.dataset.sortCol;
      const current = normalizeStorageSort(state.storageSort);
      if (current === `${col}_asc`) state.storageSort = `${col}_desc`;
      else if (current === `${col}_desc`) state.storageSort = `${col}_asc`;
      else state.storageSort = ASC_FIRST_SORT_COLS.has(col) ? `${col}_asc` : `${col}_desc`;
      loadStorageTable();
    });
  });
  updateStorageSortUI();
  let storageSearchTimer = null;
  $("#storage-search").addEventListener("input", () => {
    clearTimeout(storageSearchTimer);
    storageSearchTimer = setTimeout(loadStorageTable, 180);
  });
  $("#storage-select-all").addEventListener("change", (ev) => {
    state.selectedStorageJids.clear();
    if (ev.target.checked) {
      state.storageChats.forEach((c) => state.selectedStorageJids.add(c.chat_jid));
    }
    $("#storage-tbody").querySelectorAll(".storage-row-check").forEach((cb) => {
      cb.checked = ev.target.checked;
    });
    updateStorageSelectionSummary();
  });
  $("#storage-import-selected-btn").addEventListener("click", () => {
    const jids = Array.from(state.selectedStorageJids);
    if (!jids.length) return showToast("Select one or more chats first.");
    let newFiles = 0;
    let newBytes = 0;
    for (const jid of jids) {
      const c = state.storageByJid.get(jid);
      if (c) {
        newFiles += Number(c.new_on_iphone_count || 0);
        newBytes += Number(c.new_on_iphone_bytes || 0);
      }
    }
    if (newFiles === 0) {
      return showToast("Selected chats have no remaining un-imported media on iPhone.");
    }
    openBulkImportModal(jids, {
      scope: "chats",
      summary: `Import ${newFiles.toLocaleString()} new media file(s) (${fmtBytes(newBytes)}) across ${jids.length.toLocaleString()} selected chat(s).`,
    });
  });

  // Bulk Import Password Modal
  async function ensureSourcesLoaded() {
    if (state.sourcesCache.length) return state.sourcesCache;
    const data = await api("/api/sources");
    state.sourcesCache = data.sources || [];
    return state.sourcesCache;
  }

  async function openBulkImportModal(chatJids, opts = {}) {
    state.bulkImportTargetJids = [...chatJids];
    state.bulkImportScope = opts.scope || "chats";
    $("#bulk-import-summary").textContent = opts.summary || `${chatJids.length} chat(s) selected.`;
    $("#bulk-import-password").value = "";

    const sel = $("#bulk-import-source");
    sel.innerHTML = `<option value="">Loading backup sources…</option>`;
    $("#bulk-import-modal").classList.remove("hidden");

    try {
      const sources = await ensureSourcesLoaded();
      if (!sources.length) {
        sel.innerHTML = `<option value="">No backup sources scanned yet</option>`;
      } else {
        sel.innerHTML = sources.map((s) => {
          const pending = Number(s.pending_media_files || 0);
          const label = `${s.device_name || s.label} (${fmtSnapshotDateTime(s.snapshot_date) || "latest"}) — ${pending.toLocaleString()} pending`;
          return `<option value="${escapeHtml(s.source_id)}" data-encrypted="${s.is_encrypted ? "1" : "0"}">${escapeHtml(label)}</option>`;
        }).join("");
      }
    } catch (err) {
      sel.innerHTML = `<option value="">Failed to load sources</option>`;
      showToast(err.message);
    }
    $("#bulk-import-password").focus();
  }

  function closeBulkImportModal() {
    $("#bulk-import-password").value = "";
    $("#bulk-import-modal").classList.add("hidden");
  }

  $("#bulk-import-close").addEventListener("click", closeBulkImportModal);
  $("#bulk-import-cancel").addEventListener("click", closeBulkImportModal);
  $("#bulk-import-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "bulk-import-modal") closeBulkImportModal();
  });

  $("#bulk-import-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const sourceId = $("#bulk-import-source").value;
    const pwInput = $("#bulk-import-password");
    const password = pwInput.value;
    pwInput.value = "";

    if (!sourceId) return showToast("Add and scan a backup first in the Backups tab.");
    const selectedOpt = $("#bulk-import-source").selectedOptions[0];
    const isEncrypted = selectedOpt && selectedOpt.dataset.encrypted === "1";
    if (isEncrypted && !password) return showToast("Enter the iPhone backup password.");

    const btn = $("#bulk-import-submit");
    btn.disabled = true;
    btn.textContent = "Starting import…";
    try {
      const payload = {
        source_id: sourceId,
        scope: state.bulkImportScope,
      };
      if (password) payload.password = password;
      if (state.bulkImportScope === "chat") {
        payload.chat_jid = state.bulkImportTargetJids[0];
      } else {
        payload.chat_jids = state.bulkImportTargetJids;
      }
      const res = await api("/api/import", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      closeBulkImportModal();
      if (!res.started) {
        showToast(res.message || "Nothing new to import for the selected chats.");
      } else {
        showToast(`Importing ${Number(res.total_files || 0).toLocaleString()} file(s) (${fmtBytes(res.total_bytes || 0)})...`);
        startImportPolling();
      }
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Start Import";
    }
  });

  // Backups & Sources View
  function fmtPct(part, whole) {
    if (!whole || whole <= 0) return "0%";
    const val = (Number(part || 0) / Number(whole)) * 100;
    if (val > 0 && val < 0.1) return "<0.1%";
    if (val < 100 && val > 99.9) return ">99.9%";
    return `${val.toFixed(1)}%`;
  }

  function renderSourceBreakdown(breakdown) {
    const totalEl = $("#source-breakdown-total");
    const bodyEl = $("#source-breakdown-body");
    if (!totalEl || !bodyEl) return;

    const b = (breakdown && breakdown.backup) || {};
    const d = (breakdown && breakdown.desktop) || {};
    const t = (breakdown && breakdown.total) || {};
    const totalMsgs = Number(t.messages || 0);
    const totalMediaFiles = Number(t.media_files || 0);
    const totalMediaBytes = Number(t.media_bytes || 0);
    const totalChats = Number(t.chats || 0);

    if (totalMsgs === 0 && totalMediaFiles === 0) {
      totalEl.textContent = "";
      bodyEl.innerHTML = `<div class="muted small">No messages or media vaulted yet.</div>`;
      return;
    }

    totalEl.textContent = `${totalMsgs.toLocaleString()} msgs · ${totalMediaFiles.toLocaleString()} media (${fmtBytes(totalMediaBytes)}) · ${totalChats.toLocaleString()} chats`;

    const backupMsgs = Number(b.messages || 0);
    const backupMediaFiles = Number(b.media_files || 0);
    const backupMediaBytes = Number(b.media_bytes || 0);
    const backupChats = Number(b.chats || 0);
    const backupCount = Number(b.backup_count || 0);
    const backupLatest = fmtSnapshotDateTime(b.latest_snapshot_date) || "None yet";

    const desktopMsgs = Number(d.messages || 0);
    const desktopMediaFiles = Number(d.media_files || 0);
    const desktopMediaBytes = Number(d.media_bytes || 0);
    const desktopNewChats = Number(d.chats || 0);
    const desktopSyncedChats = Number(d.chats_synced || 0);
    const enrichedMsgs = Number(d.enriched_backup_messages || 0);
    const desktopLastSync = fmtSnapshotDateTime(d.last_sync_at) || "Not synced yet";

    const desktopChatLabel = desktopNewChats > 0
      ? `${desktopNewChats.toLocaleString()} new · ${desktopSyncedChats.toLocaleString()} synced`
      : (desktopSyncedChats > 0
          ? `0 new · ${desktopSyncedChats.toLocaleString()} synced`
          : "0");

    const msgBackupW = totalMsgs > 0 ? (backupMsgs / totalMsgs) * 100 : 0;
    const msgDesktopW = totalMsgs > 0 ? (desktopMsgs / totalMsgs) * 100 : 0;
    const mediaBackupW = totalMediaBytes > 0 ? (backupMediaBytes / totalMediaBytes) * 100 : 0;
    const mediaDesktopW = totalMediaBytes > 0 ? (desktopMediaBytes / totalMediaBytes) * 100 : 0;

    const backupBadge = backupCount === 1 ? "1 backup" : `${backupCount.toLocaleString()} backups`;
    const desktopBadge = breakdown && breakdown.has_live ? "Live overlay" : "Not synced";
    const desktopBadgeCls = breakdown && breakdown.has_live ? "badge-loc-online" : "badge-text_only";

    const renderBar = (label, bVal, bW, dVal, dW, detail) => `
      <div class="breakdown-bar-row">
        <div class="row-between small">
          <span>${escapeHtml(label)}</span>
          <span class="muted">${escapeHtml(detail)}</span>
        </div>
        <div class="breakdown-bar-track">
          ${bVal > 0 ? `<div class="breakdown-bar-seg breakdown-bar-backup" style="width:${bW.toFixed(4)}%" title="iPhone Backups: ${escapeHtml(fmtPct(bVal, bVal + dVal))}"></div>` : ""}
          ${dVal > 0 ? `<div class="breakdown-bar-seg breakdown-bar-desktop" style="width:${dW.toFixed(4)}%" title="Desktop Sync: ${escapeHtml(fmtPct(dVal, bVal + dVal))}"></div>` : ""}
        </div>
      </div>
    `;

    const footnote = enrichedMsgs > 0
      ? `<div class="muted small breakdown-footnote">Desktop Sync also supplies media for ${enrichedMsgs.toLocaleString()} older backup message${enrichedMsgs === 1 ? "" : "s"} not yet vaulted from a backup.</div>`
      : "";

    bodyEl.innerHTML = `
      <div class="breakdown-grid">
        <div class="breakdown-col">
          <div class="breakdown-col-head">
            <span class="row-gap"><span class="breakdown-dot breakdown-dot-backup"></span><strong>iPhone Backups</strong></span>
            <span class="badge badge-safe_to_clear">${escapeHtml(backupBadge)}</span>
          </div>
          <div class="breakdown-metrics">
            <div class="breakdown-row"><span class="muted">Messages</span><span><strong>${backupMsgs.toLocaleString()}</strong> <span class="muted">(${escapeHtml(fmtPct(backupMsgs, totalMsgs))})</span></span></div>
            <div class="breakdown-row"><span class="muted">Vaulted media</span><span><strong>${escapeHtml(fmtFilesBytes(backupMediaFiles, backupMediaBytes))}</strong> <span class="muted">(${escapeHtml(fmtPct(backupMediaBytes, totalMediaBytes))})</span></span></div>
            <div class="breakdown-row"><span class="muted">Chats</span><span><strong>${backupChats.toLocaleString()}</strong></span></div>
            <div class="breakdown-row"><span class="muted">Latest backup</span><span>${escapeHtml(backupLatest)}</span></div>
          </div>
        </div>
        <div class="breakdown-col">
          <div class="breakdown-col-head">
            <span class="row-gap"><span class="breakdown-dot breakdown-dot-desktop"></span><strong>Desktop Sync (overlay)</strong></span>
            <span class="badge ${desktopBadgeCls}">${escapeHtml(desktopBadge)}</span>
          </div>
          <div class="breakdown-metrics">
            <div class="breakdown-row"><span class="muted">New messages (not in backup)</span><span><strong>${desktopMsgs.toLocaleString()}</strong> <span class="muted">(${escapeHtml(fmtPct(desktopMsgs, totalMsgs))})</span></span></div>
            <div class="breakdown-row"><span class="muted">Unique media</span><span><strong>${escapeHtml(fmtFilesBytes(desktopMediaFiles, desktopMediaBytes))}</strong> <span class="muted">(${escapeHtml(fmtPct(desktopMediaBytes, totalMediaBytes))})</span></span></div>
            <div class="breakdown-row"><span class="muted">Chats</span><span><strong>${escapeHtml(desktopChatLabel)}</strong></span></div>
            <div class="breakdown-row"><span class="muted">Last sync</span><span>${escapeHtml(desktopLastSync)}</span></div>
          </div>
        </div>
      </div>
      <div class="breakdown-bars">
        ${renderBar("Messages share", backupMsgs, msgBackupW, desktopMsgs, msgDesktopW, `${fmtPct(backupMsgs, totalMsgs)} backup · ${fmtPct(desktopMsgs, totalMsgs)} desktop`)}
        ${renderBar("Media size share", backupMediaBytes, mediaBackupW, desktopMediaBytes, mediaDesktopW, `${fmtPct(backupMediaBytes, totalMediaBytes)} backup · ${fmtPct(desktopMediaBytes, totalMediaBytes)} desktop`)}
      </div>
      ${footnote}
    `;
  }

  async function loadSources() {
    const [data, chatsData] = await Promise.all([
      api("/api/sources"),
      api("/api/chats?sort=name_asc"),
    ]);
    const sources = data.sources || [];
    state.sourcesCache = sources;
    const allChats = chatsData.chats || [];

    renderSourceBreakdown(data.breakdown);

    const iosSources = sources.filter((s) => s.source_type !== "live_desktop");
    const srcSelect = $("#import-source");
    srcSelect.innerHTML = iosSources.length
      ? iosSources.map((s) => {
          const pending = Number(s.pending_media_files || 0);
          const pendingBytes = Number(s.pending_media_bytes || 0);
          const label = `${s.device_name || s.label} — ${pending.toLocaleString()} files (${fmtBytes(pendingBytes)}) pending`;
          return `<option value="${escapeHtml(s.source_id)}" data-encrypted="${s.is_encrypted ? "1" : "0"}">${escapeHtml(label)}</option>`;
        }).join("")
      : `<option value="">No scanned backups yet</option>`;

    const chatSelect = $("#import-chat");
    const prevChat = chatSelect.value;
    chatSelect.innerHTML = allChats.map((c) => {
      const pending = Number(c.new_on_iphone_count || 0);
      const onComp = Number(c.on_computer_count || 0);
      const tag = c.chat_type === "group" ? "[Group]" : "[DM]";
      return `<option value="${escapeHtml(c.chat_jid)}">${escapeHtml(`${tag} ${c.display_name} (${onComp.toLocaleString()} on computer · ${pending.toLocaleString()} new on backup)`)}</option>`;
    }).join("");
    if (prevChat) chatSelect.value = prevChat;
    $("#import-chat-wrap").classList.toggle("hidden", $("#import-scope").value !== "chat");

    const countEl = $("#backup-history-count");
    if (countEl) {
      countEl.textContent = iosSources.length ? `(${iosSources.length})` : "";
    }
    const snapSummaryEl = $("#backup-history-snapshots-summary");
    if (snapSummaryEl) {
      const ss = data.snapshots_summary || {};
      const snapCnt = Number(ss.snapshot_count || 0);
      snapSummaryEl.textContent = snapCnt > 0
        ? `${snapCnt.toLocaleString()} reparse snapshot${snapCnt === 1 ? "" : "s"} · ${fmtBytes(ss.total_disk_bytes)} (${ss.dedup_pct}% saved)`
        : "";
    }

    const emptyEl = $("#backup-history-empty");
    const controlsEl = $("#backup-history-controls");
    const historySelect = $("#backup-history-select");
    const detailEl = $("#backup-history-detail");

    if (!iosSources.length) {
      if (emptyEl) {
        emptyEl.textContent = "No iPhone backups imported yet.";
        emptyEl.classList.remove("hidden");
      }
      if (controlsEl) controlsEl.classList.add("hidden");
      if (detailEl) {
        detailEl.innerHTML = "";
        detailEl.classList.add("hidden");
      }
    } else if (historySelect && detailEl) {
      const prevSelected = historySelect.value;
      historySelect.innerHTML = iosSources.map((s) => {
        const snapDate = fmtSnapshotDateTime(s.snapshot_date) || "Unknown date";
        const deviceLabel = s.device_name || s.label || "iPhone Backup";
        const msgCnt = Number(s.message_count || 0).toLocaleString();
        const snap = s.snapshot;
        const snapTag = snap
          ? `Snapshot ${snap.parent_id ? "Delta" : "Base"} ${fmtBytes(snap.pack_bytes)}`
          : "No snapshot";
        return `<option value="${escapeHtml(s.source_id)}">${escapeHtml(`${snapDate} · ${deviceLabel} (+${msgCnt} msgs · ${snapTag})`)}</option>`;
      }).join("");
      const hasPrev = prevSelected && iosSources.some((s) => s.source_id === prevSelected);
      historySelect.value = hasPrev ? prevSelected : iosSources[0].source_id;

      const renderSelectedDetail = () => {
        const selected = iosSources.find((s) => s.source_id === historySelect.value) || iosSources[0];
        detailEl.innerHTML = renderBackupHistoryDetail(selected);
      };
      historySelect.onchange = renderSelectedDetail;
      renderSelectedDetail();

      if (emptyEl) emptyEl.classList.add("hidden");
      if (controlsEl) controlsEl.classList.remove("hidden");
      detailEl.classList.remove("hidden");
    }
  }

  function renderBackupHistoryDetail(s) {
    const pending = Number(s.pending_media_files || 0);
    const stateBadge = pending === 0
      ? `<span class="badge badge-safe_to_clear">Fully imported</span>`
      : `<span class="badge badge-needs_import">${pending.toLocaleString()} pending (${fmtBytes(s.pending_media_bytes)})</span>`;
    const typeBadge = s.source_type === "ssh_ios_backup"
      ? `<span class="badge badge-text_only">SSH</span>`
      : `<span class="badge badge-text_only">Local</span>`;
    const encBadge = s.is_encrypted
      ? `<span class="badge badge-text_only">Encrypted</span>`
      : "";
    const snap = s.snapshot;
    const snapBadge = snap
      ? `<span class="badge badge-snapshot">Snapshot (${snap.parent_id ? "Delta" : "Base"} · ${fmtBytes(snap.pack_bytes)}, ${snap.dedup_pct}% saved)</span>`
      : `<span class="badge badge-snapshot-none">No snapshot</span>`;

    const snapDate = fmtSnapshotDateTime(s.snapshot_date) || "Unknown date";
    const deviceLabel = s.device_name || s.label || "iPhone Backup";
    const acctMeta = s.account_phone ? `Account: ${escapeHtml(s.account_phone)} · ` : "";
    const importedMeta = s.ingested_at ? `Imported ${escapeHtml(fmtSnapshotDateTime(s.ingested_at))}` : "";
    const blobCnt = Number(s.media_blobs_count || 0);
    const blobBytes = Number(s.media_blobs_bytes || 0);
    const pendingDetail = pending > 0
      ? ` · <span class="accent-warn">${escapeHtml(fmtFilesBytes(pending, s.pending_media_bytes || 0))} pending</span>`
      : "";

    return `
      <div class="row-between" style="gap:10px;align-items:flex-start;flex-wrap:wrap">
        <div>
          <strong>${escapeHtml(snapDate)} · ${escapeHtml(deviceLabel)}</strong>
          <div class="muted small history-card-meta">${escapeHtml(s.uri)}</div>
        </div>
        <div class="row-gap">
          ${stateBadge}
          ${typeBadge}
          ${encBadge}
          ${snapBadge}
        </div>
      </div>
      <div class="muted small history-metrics">
        +${Number(s.message_count || 0).toLocaleString()} msgs · +${escapeHtml(fmtFilesBytes(blobCnt, blobBytes))} vaulted · ${Number(s.indexed_files || 0).toLocaleString()} indexed files${pendingDetail}
      </div>
      <div class="muted small history-card-meta">
        ${acctMeta}${importedMeta}
      </div>
    `;
  }

  // Live Mac WhatsApp Desktop Sync
  function renderDesktopSyncStatus(data) {
    const badge = $("#desktop-sync-badge");
    const meta = $("#desktop-sync-meta");
    const errBox = $("#desktop-sync-error");
    const toggle = $("#desktop-auto-sync-toggle");
    const syncBtn = $("#desktop-sync-now-btn");
    if (!badge || !meta || !errBox || !toggle || !syncBtn) return;

    toggle.checked = !!data.enabled;
    syncBtn.disabled = !data.available || !!data.syncing;

    if (data.syncing) {
      badge.textContent = "Syncing…";
      badge.className = "badge badge-needs_import";
    } else if (data.last_error_code === "account_mismatch") {
      badge.textContent = "Account Mismatch";
      badge.className = "badge badge-needs_import";
    } else if (data.permission_denied) {
      badge.textContent = "Full Disk Access Needed";
      badge.className = "badge badge-needs_import";
    } else if (!data.available) {
      badge.textContent = "Not Detected";
      badge.className = "badge badge-text_only";
    } else {
      badge.textContent = data.enabled ? "Auto-Sync On" : "Ready";
      badge.className = "badge badge-loc-online";
    }

    const parts = [];
    if (data.consumer_version) parts.push(`Desktop v${data.consumer_version}`);
    if (data.account_phone) parts.push(`Account: ${data.account_phone}`);
    if (data.last_sync_at) parts.push(`Last synced: ${fmtSnapshotDateTime(data.last_sync_at)}`);
    if (data.overlay_exists) {
      const liveCnt = Number(data.live_messages || 0);
      const onlyCnt = Number(data.desktop_only_messages || 0);
      parts.push(`${liveCnt.toLocaleString()} live msgs (${onlyCnt.toLocaleString()} not yet in Finder backup)`);
    }
    if (data.last_result) {
      const r = data.last_result;
      parts.push(`Last run: ${Number(r.media_vaulted || 0).toLocaleString()} new media vaulted`);
    }
    if (!parts.length) {
      parts.push(data.error || "Reads an atomic local snapshot of WhatsApp Desktop without touching WhatsApp servers.");
    }
    meta.textContent = parts.join(" · ");

    const errText = data.last_error || (data.permission_denied ? data.error : null);
    if (errText) {
      errBox.textContent = errText;
      errBox.classList.remove("hidden");
    } else {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }
  }

  async function loadDesktopSyncStatus() {
    try {
      const data = await api("/api/desktop-sync/status");
      renderDesktopSyncStatus(data);
    } catch (_err) {
      // Ignore transient polling failures
    }
  }

  $("#desktop-sync-now-btn")?.addEventListener("click", async () => {
    const btn = $("#desktop-sync-now-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Syncing…";
    }
    try {
      const res = await api("/api/desktop-sync/sync", { method: "POST" });
      if (res.ok) {
        showToast(`Desktop synced: ${Number(res.messages || 0).toLocaleString()} msgs, ${Number(res.media_vaulted || 0).toLocaleString()} new media.`);
        state.allChats = [];
        state.sourcesCache = [];
        await Promise.all([loadDesktopSyncStatus(), refreshStatus(), loadSources(), loadSidebarChats()]);
        if (state.activeChatJid) openChat(state.activeChatJid);
      } else {
        showToast(res.error || "Sync skipped.");
        await loadDesktopSyncStatus();
      }
    } catch (err) {
      showToast(err.message || "Desktop sync failed.");
      await loadDesktopSyncStatus();
    } finally {
      if (btn) {
        btn.textContent = "Sync Now";
      }
    }
  });

  $("#desktop-auto-sync-toggle")?.addEventListener("change", async (ev) => {
    const enabled = !!ev.target.checked;
    try {
      const data = await api("/api/desktop-sync/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled }),
      });
      renderDesktopSyncStatus(data);
      showToast(enabled ? "Live Desktop auto-sync enabled (30s)." : "Live Desktop auto-sync paused.");
    } catch (err) {
      ev.target.checked = !enabled;
      showToast(err.message || "Could not update auto-sync setting.");
    }
  });

  // Folder Browser Modal
  function openFolderModal(opts = {}) {
    const mode = opts.mode || "backup";
    const currentUri = $("#add-source-uri").value.trim();
    const defaultStart = currentUri && !currentUri.startsWith("ssh://") ? currentUri : "";
    const startPath = opts.startPath !== undefined ? opts.startPath : (mode === "backup" ? defaultStart : "");

    state.folderModalConfig = {
      mode,
      title: opts.title || "Select iPhone Backup Folder",
      useBtnLabel: opts.useBtnLabel || "Use This Folder",
      onSelect: opts.onSelect || selectBackupPath,
    };

    $("#folder-modal-title").textContent = state.folderModalConfig.title;
    $("#folder-use-current").textContent = state.folderModalConfig.useBtnLabel;
    $("#folder-new-row").classList.add("hidden");
    $("#folder-new-name").value = "";
    $("#folder-modal").classList.remove("hidden");
    loadFolderBrowser(startPath);
  }

  function closeFolderModal() {
    $("#folder-new-row").classList.add("hidden");
    $("#folder-new-name").value = "";
    $("#folder-modal").classList.add("hidden");
  }

  function selectBackupPath(path) {
    if (!path) return;
    $("#add-source-uri").value = path;
    $("#add-source-password").focus();
  }

  async function confirmFolderSelection(path) {
    if (!path) return;
    const cfg = state.folderModalConfig;
    closeFolderModal();
    if (cfg && typeof cfg.onSelect === "function") {
      await cfg.onSelect(path);
    } else {
      selectBackupPath(path);
    }
  }

  async function loadFolderBrowser(path = "") {
    const listEl = $("#folder-list");
    const rootsEl = $("#folder-quick-roots");
    listEl.innerHTML = `<div class="muted small" style="padding:14px">Loading folders…</div>`;

    const qs = path ? `?path=${encodeURIComponent(path)}` : "";
    let data;
    try {
      data = await api(`/api/fs/list${qs}`);
    } catch (err) {
      listEl.innerHTML = `<div class="error-box">${escapeHtml(err.message)}</div>`;
      return;
    }

    const currentPath = data.path || data.current_path || "";
    state.folderCurrentPath = currentPath;
    state.folderParentPath = data.parent || null;

    $("#folder-current-path").textContent = currentPath || "/";
    $("#folder-up-btn").disabled = !state.folderParentPath;
    $("#folder-use-current").disabled = !currentPath;
    $("#folder-new-toggle").disabled = !currentPath;

    let roots = [];
    if (Array.isArray(data.roots)) {
      roots = data.roots;
    } else if (Array.isArray(data.quick_roots)) {
      roots = data.quick_roots;
    } else if (data.roots && typeof data.roots === "object") {
      roots = Object.entries(data.roots).map(([label, p]) => ({ label, path: p }));
    }
    rootsEl.innerHTML = roots
      .filter((r) => r && r.path)
      .map((r) => {
        const label = r.label || r.name || r.path;
        const active = r.path === currentPath ? " active" : "";
        return `<button type="button" class="pill${active}" data-root-path="${escapeHtml(r.path)}">${escapeHtml(label)}</button>`;
      })
      .join("");
    rootsEl.querySelectorAll("[data-root-path]").forEach((btn) => {
      btn.addEventListener("click", () => loadFolderBrowser(btn.dataset.rootPath));
    });

    const entries = data.entries || data.dirs || data.items || [];
    if (!entries.length) {
      listEl.innerHTML = `<div class="muted small" style="padding:14px;text-align:center">No subfolders found in this directory.</div>`;
      return;
    }

    const isBackupMode = !state.folderModalConfig || state.folderModalConfig.mode === "backup";
    listEl.innerHTML = entries.map((e) => {
      const isBackup = isBackupMode && e.is_backup === true;
      const isDir = e.is_dir !== false;
      const name = e.name || e.path || "";
      if (isBackup) {
        const meta = [e.device_name, e.snapshot_date].filter(Boolean).join(" · ");
        return `
          <div class="folder-row folder-row-backup">
            <div class="folder-row-main">
              <span>📱</span>
              <div class="folder-row-text">
                <div class="folder-row-name">${escapeHtml(name)}</div>
                ${meta ? `<div class="folder-row-sub">${escapeHtml(meta)}</div>` : ""}
              </div>
            </div>
            <div class="folder-row-actions">
              <span class="badge folder-backup-badge">iPhone Backup</span>
              <button type="button" class="btn btn-sm btn-primary folder-select-btn" data-select-path="${escapeHtml(e.path)}">Select Backup</button>
            </div>
          </div>
        `;
      }
      return `
        <div class="folder-row" ${isDir && e.path ? `data-nav-path="${escapeHtml(e.path)}"` : ""}>
          <div class="folder-row-main">
            <span>📁</span>
            <div class="folder-row-text">
              <div class="folder-row-name">${escapeHtml(name)}</div>
            </div>
          </div>
          <div class="folder-row-actions">
            <span class="muted small">›</span>
          </div>
        </div>
      `;
    }).join("");

    listEl.querySelectorAll("[data-nav-path]").forEach((row) => {
      row.addEventListener("click", () => loadFolderBrowser(row.dataset.navPath));
    });
    listEl.querySelectorAll(".folder-select-btn").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        confirmFolderSelection(btn.dataset.selectPath);
      });
    });
  }

  async function createNewFolderInBrowser() {
    const name = $("#folder-new-name").value.trim();
    if (!state.folderCurrentPath) return showToast("Navigate to a parent folder first.");
    if (!name) return showToast("Enter a folder name.");
    const btn = $("#folder-new-create");
    btn.disabled = true;
    try {
      const res = await api("/api/fs/mkdir", {
        method: "POST",
        body: JSON.stringify({ parent: state.folderCurrentPath, name }),
      });
      $("#folder-new-name").value = "";
      $("#folder-new-row").classList.add("hidden");
      await loadFolderBrowser(res.path);
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  }

  $("#browse-folder-btn").addEventListener("click", () => openFolderModal());
  $("#folder-modal-close").addEventListener("click", closeFolderModal);
  $("#folder-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "folder-modal") closeFolderModal();
  });
  $("#folder-up-btn").addEventListener("click", () => {
    if (state.folderParentPath) loadFolderBrowser(state.folderParentPath);
  });
  $("#folder-use-current").addEventListener("click", () => {
    if (state.folderCurrentPath) confirmFolderSelection(state.folderCurrentPath);
  });
  $("#folder-new-toggle").addEventListener("click", () => {
    const row = $("#folder-new-row");
    row.classList.toggle("hidden");
    if (!row.classList.contains("hidden")) {
      $("#folder-new-name").focus();
    }
  });
  $("#folder-new-create").addEventListener("click", createNewFolderInBrowser);
  $("#folder-new-name").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      createNewFolderInBrowser();
    }
  });

  $("#add-source-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const uri = $("#add-source-uri").value.trim();
    const pwInput = $("#add-source-password");
    const password = pwInput.value;
    pwInput.value = "";
    const autoImportMedia = $("#add-source-auto-media").checked;

    if (!uri) return showToast("Enter a backup folder path or ssh:// URI.");

    const btn = $("#add-source-submit");
    const prevLabel = btn.textContent;
    btn.disabled = true;
    btn.textContent = autoImportMedia ? "Scanning backup & starting import..." : "Scanning backup DBs...";
    try {
      const res = await api("/api/sources/add", {
        method: "POST",
        body: JSON.stringify({
          uri,
          password: password || null,
          auto_import_media: autoImportMedia,
        }),
      });
      const stats = res.stats || res.summary || res;
      const chatsCount = Number(stats.chats ?? stats.chats_added ?? 0);
      const msgsCount = Number(stats.messages ?? stats.messages_added ?? 0);
      const acctPhone = stats.account_phone || res.account_phone || "";
      const acctPart = acctPhone ? ` (${acctPhone})` : "";
      showToast(`Added backup${acctPart}: ${chatsCount.toLocaleString()} chats, ${msgsCount.toLocaleString()} messages.`);
      $("#add-source-uri").value = "";
      state.allChats = [];
      state.sourcesCache = [];
      state.bannerDismissed = false;
      if (res.import_job) {
        renderImportStatus(res.import_job);
        if (res.import_job.started || res.import_job.running) {
          startImportPolling();
        }
      }
      await Promise.all([refreshLocations(), loadSources(), refreshStatus(), loadSidebarChats(), checkBackups()]);
    } catch (err) {
      if (err.status === 409 && err.data && err.data.code === "account_mismatch") {
        openAccountMismatchModal(err.data, uri);
      } else {
        showToast(err.message);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = prevLabel;
    }
  });

  $("#import-scope").addEventListener("change", () => {
    $("#import-chat-wrap").classList.toggle("hidden", $("#import-scope").value !== "chat");
  });

  $("#import-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const sourceId = $("#import-source").value;
    const scope = $("#import-scope").value;
    const chatJid = scope === "chat" ? $("#import-chat").value : null;
    const pwInput = $("#import-password");
    const password = pwInput.value;
    pwInput.value = "";

    if (!sourceId) return showToast("No backup source available.");
    if (scope === "chat" && !chatJid) return showToast("Select a chat or group to import.");
    const selectedOpt = $("#import-source").selectedOptions[0];
    const isEncrypted = selectedOpt && selectedOpt.dataset.encrypted === "1";
    if (isEncrypted && !password) return showToast("Enter the iPhone backup encryption password.");

    const btn = $("#import-submit-btn");
    btn.disabled = true;
    btn.textContent = "Decrypting KeyBag (~2s)...";
    try {
      const payload = { source_id: sourceId, scope };
      if (password) payload.password = password;
      if (chatJid) payload.chat_jid = chatJid;
      const res = await api("/api/import", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (!res.started) {
        showToast(res.message || "Nothing new to import.");
      } else {
        showToast(`Importing ${Number(res.total_files || 0).toLocaleString()} file(s) (${fmtBytes(res.total_bytes || 0)})...`);
        startImportPolling();
      }
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Decrypt & Import Media";
    }
  });

  function renderImportStatus(st) {
    const card = $("#import-status-card");
    if (!st || (!st.running && Number(st.total_files || 0) === 0)) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    $("#import-msg").textContent = st.message || "Idle";
    const totalBytes = Number(st.total_bytes || 0);
    const doneBytes = Number(st.done_bytes || 0);
    const totalFiles = Number(st.total_files || 0);
    const doneFiles = Number(st.done_files || 0);
    const pct = totalBytes > 0 ? Math.min(100, (doneBytes / totalBytes) * 100) : (totalFiles > 0 ? (doneFiles / totalFiles) * 100 : 0);
    $("#import-progress-bar").style.width = `${pct.toFixed(1)}%`;

    const fps = Number(st.files_per_sec || 0);
    const bps = Number(st.bytes_per_sec || 0);
    let detail = `${doneFiles.toLocaleString()}/${totalFiles.toLocaleString()} files (${fmtBytes(doneBytes)} / ${fmtBytes(totalBytes)})`;
    if (st.running && (fps > 0 || bps > 0)) {
      detail += ` · ${fps.toFixed(1)} files/s (${fmtBytes(bps)}/s)`;
    }
    $("#import-detail").textContent = detail;
    $("#import-current").textContent = st.current_file || "";
    $("#import-cancel-btn").classList.toggle("hidden", !st.running);

    const errBox = $("#import-errors");
    if (st.errors && st.errors.length) {
      errBox.classList.remove("hidden");
      errBox.textContent = st.errors.slice(-5).join("\n");
    } else {
      errBox.classList.add("hidden");
    }
  }

  function startImportPolling() {
    clearInterval(state.importTimer);
    state.importTimer = setInterval(async () => {
      try {
        const st = await api("/api/import/status");
        renderImportStatus(st);
        if (!st.running) {
          clearInterval(state.importTimer);
          state.importTimer = null;
          state.allChats = [];
          state.sourcesCache = [];
          await Promise.all([refreshStatus(), loadSources(), loadSidebarChats(), checkBackups()]);
          if (state.activeChatJid) openChat(state.activeChatJid);
          if (state.view === "storage") loadStorageTable();
          showToast(st.message || "Import finished.");
        }
      } catch (e) {
        console.error(e);
      }
    }, 600);
  }

  $("#import-cancel-btn").addEventListener("click", async () => {
    await api("/api/import/cancel", { method: "POST" });
  });

  // Storage Locations, Multi-Account Switcher, Move/Merge & Account-Mismatch
  function closeAccountSwitcher() {
    $("#account-switcher-popover").classList.add("hidden");
  }

  function toggleAccountSwitcher() {
    $("#account-switcher-popover").classList.toggle("hidden");
  }

  let enrichStatusPollTimer = null;

  function clearEnrichStatusPoll() {
    if (enrichStatusPollTimer !== null) {
      clearTimeout(enrichStatusPollTimer);
      enrichStatusPollTimer = null;
    }
  }

  function applyEnrichStatusBadge(st) {
    const badge = $("#enrich-pending-badge");
    const btn = $("#ai-settings-btn");
    const cardBadge = $("#enrich-card-badge");
    const cardMeta = $("#enrich-card-meta");
    const cardBreakdown = $("#enrich-card-breakdown");
    const cardGates = $("#enrich-card-gates");
    const runFastBtn = $("#enrich-run-fast-btn");
    const runDeepBtn = $("#enrich-run-deep-btn");
    const cancelBtn = $("#enrich-cancel-btn");
    const autoToggle = $("#enrich-auto-toggle");

    const hasValid = Boolean(st && typeof st === "object");
    const deepTotal = hasValid
      ? (Number(st?.pending?.deep_total ?? st?.pending?.deep?.total ?? 0) || 0)
      : 0;
    const fastTotal = hasValid
      ? (Number(st?.pending?.fast_total ?? st?.pending?.fast?.total ?? 0) || 0)
      : 0;
    const isRunning = hasValid && Boolean(st.running);
    const activeTier = hasValid ? String(st.running_tier || st.active_tier || "").toLowerCase() : "";

    if (badge && btn) {
      if (!hasValid) {
        badge.classList.add("hidden");
        badge.classList.remove("is-running");
        btn.title = "AI & Enrichment";
      } else if (isRunning) {
        const label = activeTier === "deep" ? "Deep" : (activeTier === "fast" ? "Fast" : "");
        badge.textContent = "…";
        badge.classList.remove("hidden");
        badge.classList.add("is-running");
        btn.title = label
          ? `AI & Enrichment · Running ${label} enrichment…`
          : "AI & Enrichment · Enrichment running…";
      } else if (deepTotal > 0) {
        badge.textContent = deepTotal > 99 ? "99+" : String(deepTotal);
        badge.classList.remove("hidden", "is-running");
        btn.title = `AI & Enrichment · ${deepTotal} Deep pending`;
      } else {
        badge.classList.add("hidden");
        badge.classList.remove("is-running");
        btn.title = "AI & Enrichment · Enrichment up to date";
      }
    }

    if (!cardBadge || !cardMeta || !cardBreakdown || !cardGates || !runFastBtn || !runDeepBtn || !cancelBtn || !autoToggle) {
      return;
    }

    if (!hasValid) {
      cardBadge.textContent = "Inactive";
      cardBadge.className = "badge badge-text_only";
      cardMeta.textContent = "Local enrichment unavailable for the current vault.";
      cardBreakdown.textContent = "";
      cardGates.textContent = "";
      runFastBtn.disabled = true;
      runDeepBtn.disabled = true;
      cancelBtn.classList.add("hidden");
      cancelBtn.disabled = true;
      autoToggle.checked = false;
      autoToggle.disabled = true;
      return;
    }

    const pending = st.pending || {};
    const fast = pending.fast || {};
    const deep = pending.deep || {};
    const activeDays = Number(st.active_days ?? pending.active_days ?? 60) || 0;
    const scopeLabel = activeDays > 0 ? `Last ${activeDays} days` : "Full archive";
    const autoFast = Boolean(st.auto_fast);
    const autoDeep = String(st.auto_deep || "idle_ac");
    const autoOn = autoFast || autoDeep === "idle_ac";

    if (isRunning) {
      cardBadge.textContent = activeTier === "deep"
        ? "Running Deep…"
        : (activeTier === "fast" ? "Running Fast…" : "Running…");
      cardBadge.className = "badge badge-needs_import";
    } else if (deepTotal > 0 || fastTotal > 0) {
      cardBadge.textContent = deepTotal > 0
        ? `${deepTotal.toLocaleString()} Deep pending`
        : `${fastTotal.toLocaleString()} Fast pending`;
      cardBadge.className = "badge badge-fast-pending";
    } else {
      cardBadge.textContent = autoOn ? "Up to date" : "Paused";
      cardBadge.className = autoOn ? "badge badge-loc-online" : "badge badge-text_only";
    }

    const autoDeepLabel = autoDeep === "idle_ac"
      ? "Idle + AC"
      : (autoDeep === "manual" ? "Manual" : "Off");
    const metaParts = [
      `Scope: ${scopeLabel}`,
      `Auto: Fast ${autoFast ? "on" : "off"} · Deep ${autoDeepLabel}`,
    ];
    if (st.last_run && typeof st.last_run === "object") {
      const lr = st.last_run;
      const outcome = lr.ok
        ? "ok"
        : (lr.reason || (lr.yielded ? "yielded" : (lr.cancelled ? "cancelled" : "skipped")));
      metaParts.push(`Last run: ${lr.tier || "—"} (${outcome}, ${Number(lr.elapsed_s || 0).toFixed(1)}s)`);
    } else if (st.last_wake_reason) {
      metaParts.push(`Wake: ${st.last_wake_reason}`);
    }
    cardMeta.textContent = metaParts.join(" · ");

    const fastMedia = (Number(fast.vision || 0) || 0)
      + (Number(fast.dictation || 0) || 0)
      + (Number(fast.whisper || 0) || 0)
      + (Number(fast.vlm || 0) || 0);
    const deepFixed = (Number(deep.profiles || 0) || 0)
      + (Number(deep.assign_topics || 0) || 0)
      + (Number(deep.cluster_pending || 0) || 0)
      + (Number(deep.threads || 0) || 0)
      + (Number(deep.briefings || 0) || 0);
    const deepMedia = Math.max(0, deepTotal - deepFixed);
    cardBreakdown.textContent =
      `Fast (${fastTotal}): ${Number(fast.profiles || 0)} profiles, ${Number(fast.assign_topics || 0)} assign_topics, ` +
      `${Number(fast.threads || 0)} threads, ${fastMedia} media · ` +
      `Deep (${deepTotal}): ${Number(deep.profiles || 0)} profiles, ${Number(deep.assign_topics || 0)} assign_topics, ` +
      `${Number(deep.cluster_pending || 0)} cluster_pending, ${Number(deep.threads || 0)} threads, ` +
      `${Number(deep.briefings || 0)} briefings, ${deepMedia} media`;

    const dg = st.deep_gates || {};
    const gates = dg.gates || {};
    const gateLabel = (val, okText, waitText) => (
      val === true ? okText : (val === false ? waitText : "deferred")
    );
    const gateSummary = dg.allowed
      ? "ready"
      : (Array.isArray(dg.blocking) && dg.blocking.length ? `blocked by ${dg.blocking.join(", ")}` : "checking");
    cardGates.textContent =
      `Mode 1 gates (${gateSummary}): ` +
      `AC power: ${gateLabel(gates.ac_power, "ok", "battery")} · ` +
      `Idle & health: ${gateLabel(gates.user_idle_and_health, "ok", "active/warm")} · ` +
      `App idle: ${gateLabel(gates.app_idle, "ok", "busy")} · ` +
      `Coalesce/burst: ${gateLabel(gates.coalesce_or_burst, "ready", "waiting")}`;

    runFastBtn.disabled = isRunning;
    runDeepBtn.disabled = isRunning;
    cancelBtn.classList.toggle("hidden", !isRunning);
    cancelBtn.disabled = !isRunning;
    autoToggle.disabled = false;
    autoToggle.checked = autoOn;
  }

  async function triggerEnrichTierRun(tier, opts = {}) {
    const body = { tier, ...(opts.bypassGates ? { bypass_gates: true } : {}) };
    try {
      await api("/api/enrich/run" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify(body),
      });
      showToast(tier === "deep" ? "Deep enrichment started" : "Fast enrichment started");
    } catch (err) {
      if (err && err.status === 409) {
        showToast(err.data?.reason === "already_running" ? "Enrichment already running" : (err.message || "Enrichment busy"));
      } else {
        showToast(err.message || `Failed to start ${tier} enrichment`);
      }
    } finally {
      await loadEnrichStatus();
    }
  }

  $("#enrich-run-fast-btn")?.addEventListener("click", () => triggerEnrichTierRun("fast"));
  $("#enrich-run-deep-btn")?.addEventListener("click", () => triggerEnrichTierRun("deep", { bypassGates: true }));
  $("#enrich-cancel-btn")?.addEventListener("click", async () => {
    const btn = $("#enrich-cancel-btn");
    if (btn) btn.disabled = true;
    try {
      await api("/api/enrich/cancel" + vaultQueryParam("?"), { method: "POST" });
      showToast("Enrichment cancellation requested");
    } catch (err) {
      showToast(err.message || "Failed to cancel enrichment");
    } finally {
      await loadEnrichStatus();
    }
  });
  $("#enrich-auto-toggle")?.addEventListener("change", async (ev) => {
    const enabled = Boolean(ev.target.checked);
    const toggle = $("#enrich-auto-toggle");
    if (toggle) toggle.disabled = true;
    try {
      await api("/api/settings", {
        method: "POST",
        body: JSON.stringify({
          enrich_auto_fast: enabled,
          enrich_auto_deep: enabled ? "idle_ac" : "manual",
        }),
      });
      showToast(enabled ? "Auto-enrich enabled" : "Auto-enrich paused");
    } catch (err) {
      showToast(err.message || "Failed to update auto-enrich setting");
    } finally {
      await loadEnrichStatus();
      if (state.view === "ai" && window.ContextualAI) {
        window.ContextualAI.loadSettings();
      }
    }
  });

  async function loadEnrichStatus() {
    clearEnrichStatusPoll();
    try {
      const st = await api("/api/enrich/status" + vaultQueryParam("?"));
      applyEnrichStatusBadge(st);
      if (st && st.running) {
        enrichStatusPollTimer = setTimeout(() => {
          loadEnrichStatus();
        }, 3000);
      }
      return st;
    } catch (_) {
      applyEnrichStatusBadge(null);
      return null;
    }
  }

  let faceSyncPollTimer = null;

  function clearFaceSyncPoll() {
    if (faceSyncPollTimer !== null) {
      clearTimeout(faceSyncPollTimer);
      faceSyncPollTimer = null;
    }
  }

  function updateFaceSourceModeUi() {
    const modeEl = $("#face-source-mode");
    const hostField = $("#face-ssh-host-field");
    const hostInput = $("#face-ssh-host");
    if (!modeEl || !hostField) return;
    const isSsh = (modeEl.value || "ssh") === "ssh";
    hostField.classList.toggle("hidden", !isSsh);
    if (hostInput) hostInput.disabled = !isSsh;
  }

  function showFaceTestMessage(kind, text, source = "manual") {
    const box = $("#face-test-result");
    if (!box) return;
    if (!text) {
      box.textContent = "";
      box.dataset.source = "";
      box.className = "face-test-result hidden";
      return;
    }
    box.textContent = text;
    box.dataset.source = source;
    box.className = `face-test-result ${kind === "ok" ? "is-ok" : (kind === "err" ? "is-err" : "")}`;
  }

  function applyFaceSyncStatus(st) {
    const badge = $("#face-card-badge");
    const meta = $("#face-card-meta");
    const breakdown = $("#face-card-breakdown");
    const testBtn = $("#face-test-btn");
    const scanBtn = $("#face-scan-btn");
    const syncBtn = $("#face-sync-btn");
    const cancelBtn = $("#face-cancel-btn");
    if (!badge || !meta || !breakdown || !testBtn || !scanBtn || !syncBtn || !cancelBtn) return;

    if (!st || typeof st !== "object") {
      badge.textContent = "Inactive";
      badge.className = "badge badge-text_only";
      meta.textContent = "Local face matching unavailable for the current vault.";
      breakdown.textContent = "";
      testBtn.disabled = false;
      scanBtn.disabled = true;
      syncBtn.disabled = true;
      cancelBtn.classList.add("hidden");
      cancelBtn.disabled = true;
      return;
    }

    const syncRunning = Boolean(st.sync_running);
    const scanRunning = Boolean(st.scan_running);
    const busy = syncRunning || scanRunning;
    const stage = String(st.sync_stage || "idle");
    const peopleCount = Number(st.people_count || 0);
    const matchedPhotos = Number(st.matched_photos || 0);
    const matchedFaces = Number(st.matched_faces || 0);
    const scannedPhotos = Number(st.scanned_photos || 0);
    const pendingPhotos = Number(st.pending_photos || 0);
    const detectedFaces = Number(st.detected_faces || 0);

    if (syncRunning) {
      let stageText = "Syncing…";
      if (stage === "connecting") stageText = "Connecting…";
      else if (stage === "extracting") stageText = `Extracting ${Number(st.sync_people_total || 0)} people…`;
      else if (stage === "embedding") stageText = `Embedding (${Number(st.sync_crops_embedded || 0)}/${Number(st.sync_crops_seen || 0)})…`;
      else if (stage === "matching") stageText = "Matching…";
      badge.textContent = stageText;
      badge.className = "badge badge-needs_import";
    } else if (scanRunning) {
      badge.textContent = "Scanning Vault…";
      badge.className = "badge badge-needs_import";
    } else if (!st.model_ready) {
      badge.textContent = "Models Missing";
      badge.className = "badge badge-fast-pending";
    } else if (peopleCount > 0) {
      badge.textContent = `${peopleCount.toLocaleString()} people`;
      badge.className = "badge badge-loc-online";
    } else {
      badge.textContent = "Not Synced";
      badge.className = "badge badge-text_only";
    }

    const metaParts = [];
    if (!st.model_ready) {
      metaParts.push("Face ONNX weights missing (run: python3 -m wa_vault.face_sync --download-models)");
    } else if (st.last_synced_at) {
      metaParts.push(`Last synced: ${st.last_synced_at}`);
    } else {
      metaParts.push("Ready for 1-click Apple Photos sync");
    }
    if (scanRunning && st.scan_progress) {
      metaParts.push(st.scan_progress);
    }
    meta.textContent = metaParts.join(" · ");

    breakdown.textContent =
      `People: ${peopleCount.toLocaleString()} · ` +
      `Vault media: ${scannedPhotos.toLocaleString()} scanned, ${pendingPhotos.toLocaleString()} pending · ` +
      `Faces: ${detectedFaces.toLocaleString()} detected, ${matchedFaces.toLocaleString()} matched across ${matchedPhotos.toLocaleString()} items`;

    const testResEl = $("#face-test-result");
    if (busy) {
      if (testResEl && testResEl.dataset.source === "status") {
        showFaceTestMessage("", "");
      }
    } else if (st.scan_error) {
      showFaceTestMessage("err", `Scan error: ${st.scan_error}`, "status");
    } else if (st.sync_error) {
      showFaceTestMessage("err", `Sync error: ${st.sync_error}`, "status");
    } else if (testResEl && testResEl.dataset.source === "status") {
      showFaceTestMessage("", "");
    }

    testBtn.disabled = busy;
    scanBtn.disabled = busy;
    syncBtn.disabled = busy;
    cancelBtn.classList.toggle("hidden", !busy);
    cancelBtn.disabled = !busy;
  }

  async function loadFaceSyncStatus() {
    clearFaceSyncPoll();
    try {
      const st = await api("/api/faces/status" + vaultQueryParam("?"));
      applyFaceSyncStatus(st);
      const isAiActive = state.view === "ai" && $("#view-ai")?.classList.contains("active");
      if (st && (st.sync_running || st.scan_running) && isAiActive) {
        faceSyncPollTimer = setTimeout(() => {
          loadFaceSyncStatus();
        }, 1500);
      }
      return st;
    } catch (_) {
      applyFaceSyncStatus(null);
      return null;
    }
  }

  function readFaceSettingsPayload() {
    const mode = ($("#face-source-mode")?.value || "ssh").trim();
    const sshHost = ($("#face-ssh-host")?.value || "").trim();
    const libPath = ($("#face-library-path")?.value || "").trim();
    const threshRaw = parseFloat($("#face-match-threshold")?.value ?? "0.42");
    const marginRaw = parseFloat($("#face-match-margin")?.value ?? "0.05");
    const scopeRaw = parseInt($("#face-scan-scope-days")?.value ?? "0", 10);
    return {
      face_photos_source_mode: mode,
      face_photos_ssh_host: sshHost,
      face_photos_library_path: libPath,
      face_match_threshold: Number.isFinite(threshRaw) ? threshRaw : 0.42,
      face_match_margin: Number.isFinite(marginRaw) ? marginRaw : 0.05,
      face_scan_scope_days: Number.isFinite(scopeRaw) ? scopeRaw : 0,
      face_enrich_enabled: Boolean($("#face-enrich-enabled")?.checked),
    };
  }

  function populateFaceSettingsInputs(s) {
    if (!s || typeof s !== "object") return;
    const modeEl = $("#face-source-mode");
    const hostEl = $("#face-ssh-host");
    const libEl = $("#face-library-path");
    const threshEl = $("#face-match-threshold");
    const marginEl = $("#face-match-margin");
    const scopeEl = $("#face-scan-scope-days");
    const enabledEl = $("#face-enrich-enabled");
    if (modeEl) modeEl.value = s.face_photos_source_mode || "ssh";
    if (hostEl) hostEl.value = s.face_photos_ssh_host || "";
    if (libEl) libEl.value = s.face_photos_library_path || "";
    if (threshEl) threshEl.value = String(s.face_match_threshold ?? 0.42);
    if (marginEl) marginEl.value = String(s.face_match_margin ?? 0.05);
    if (scopeEl) scopeEl.value = String(s.face_scan_scope_days ?? 0);
    if (enabledEl) enabledEl.checked = Boolean(s.face_enrich_enabled);
    updateFaceSourceModeUi();
  }

  async function loadFaceSettings() {
    try {
      const s = await api("/api/settings");
      populateFaceSettingsInputs(s);
    } catch (_) {
      // Ignored when settings unavailable
    }
  }

  async function saveFaceSettings({ silent = false } = {}) {
    const payload = readFaceSettingsPayload();
    const updated = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    populateFaceSettingsInputs(updated);
    if (!silent) showToast("Face matching settings saved");
    await loadFaceSyncStatus();
    return updated;
  }

  $("#face-source-mode")?.addEventListener("change", updateFaceSourceModeUi);
  $("#face-settings-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await saveFaceSettings();
    } catch (err) {
      showToast(err.message || "Failed to save face settings");
    }
  });
  $("#face-enrich-enabled")?.addEventListener("change", async () => {
    try {
      await saveFaceSettings();
    } catch (err) {
      showToast(err.message || "Failed to update face auto-scan setting");
    }
  });

  $("#face-test-btn")?.addEventListener("click", async () => {
    const btn = $("#face-test-btn");
    if (btn) btn.disabled = true;
    showFaceTestMessage("", "Testing Apple Photos connection…");
    try {
      const payload = readFaceSettingsPayload();
      const res = await api("/api/faces/test-connection" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({
          face_photos_source_mode: payload.face_photos_source_mode,
          face_photos_ssh_host: payload.face_photos_ssh_host,
          face_photos_library_path: payload.face_photos_library_path,
        }),
      });
      if (res.ok) {
        const sipsNote = res.has_sips ? "sips ready" : "sips missing";
        showFaceTestMessage(
          "ok",
          `Connected: ${Number(res.named_people_count || 0)} named people found (${sipsNote}).`
        );
      } else {
        showFaceTestMessage("err", res.error_hint || res.error_code || "Connection test failed.");
      }
    } catch (err) {
      showFaceTestMessage("err", err.message || "Connection test failed.");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("#face-sync-btn")?.addEventListener("click", async () => {
    showFaceTestMessage("", "");
    try {
      await saveFaceSettings({ silent: true });
      await api("/api/faces/sync-photos" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({}),
      });
      showToast("Apple Photos face sync started");
    } catch (err) {
      if (err && err.status === 409) {
        const msg = err.data?.reason || err.message || "Face sync busy";
        showFaceTestMessage("err", msg);
        showToast(msg);
      } else {
        showFaceTestMessage("err", err.message || "Failed to start face sync");
        showToast(err.message || "Failed to start face sync");
      }
    } finally {
      await loadFaceSyncStatus();
    }
  });

  $("#face-scan-btn")?.addEventListener("click", async () => {
    showFaceTestMessage("", "");
    try {
      await saveFaceSettings({ silent: true });
      await api("/api/faces/scan" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({}),
      });
      showToast("Vault face scan started");
    } catch (err) {
      if (err && err.status === 409) {
        const msg = err.data?.reason || err.message || "Face scan busy";
        showFaceTestMessage("err", msg);
        showToast(msg);
      } else {
        showFaceTestMessage("err", err.message || "Failed to start face scan");
        showToast(err.message || "Failed to start face scan");
      }
    } finally {
      await loadFaceSyncStatus();
    }
  });

  $("#face-cancel-btn")?.addEventListener("click", async () => {
    const btn = $("#face-cancel-btn");
    if (btn) btn.disabled = true;
    try {
      await api("/api/faces/cancel" + vaultQueryParam("?"), { method: "POST" });
      showToast("Face job cancellation requested");
    } catch (err) {
      showToast(err.message || "Failed to cancel face job");
    } finally {
      await loadFaceSyncStatus();
    }
  });

  function resetPerVaultUiState() {
    clearEnrichStatusPoll();
    applyEnrichStatusBadge(null);
    clearFaceSyncPoll();
    applyFaceSyncStatus(null);
    showFaceTestMessage("", "");
    clearJumpReturnStack();
    state.activeChatJid = null;
    state.activeChat = null;
    state.messages = [];
    state.hasMoreBefore = false;
    state.hasMoreAfter = false;
    state.allChats = [];
    state.chats = [];
    state.storageChats = [];
    state.storageByJid = new Map();
    state.selectedStorageJids.clear();
    state.receiptsItems = [];
    state.receiptsCategory = "";
    state.receiptsTopic = "";
    state.receiptsSort = "date_desc";
    state.actionsItems = [];
    state.actionsKind = "";
    state.actionsTopic = "";
    state.actionsSort = "date_asc";
    state.actionsCounts = { event: 0, task: 0, reminder: 0 };
    topicsLoadSeq += 1;
    topicDetailLoadSeq += 1;
    profilesLoadSeq += 1;
    state.topicsMode = "topics";
    state.topicsKind = "";
    state.topicsSort = "default";
    state.topicsItems = [];
    state.topicsCounts = null;
    state.activeTopicId = null;
    state.activeTopicDetail = null;
    state.activeTopicBriefingWindow = null;
    state.profilesRelevance = "";
    state.profilesSort = "default";
    state.profilesItems = [];
    state.profilesCounts = null;
    state.infoThreadData = null;
    state.infoThreadWindow = null;
    state.infoThreadEngineByTask = {};
    state.sourcesCache = [];
    state.lastBackupCheck = null;
    state.latestSnapshotDate = null;
    state.snapshotCount = 0;
    state.bannerDismissed = false;
    state.globalSearchMode = false;
    state.infoOpen = false;
    setMobileChatOpen(false);
    $("#global-search-banner").classList.add("hidden");
    $("#global-search-clear").classList.add("hidden");
    $("#sidebar-search-input").value = "";
    $("#receipts-search").value = "";
    $("#receipts-chat-filter").value = "";
    $("#receipts-topic-filter").innerHTML = '<option value="">All topics</option>';
    $("#receipts-topic-filter").value = "";
    $("#receipts-currency-filter").value = "";
    $("#receipts-sort").value = "date_desc";
    $("#receipts-list").innerHTML = "";
    $("#actions-search").value = "";
    $("#actions-chat-filter").value = "";
    $("#actions-topic-filter").innerHTML = '<option value="">All topics</option>';
    $("#actions-topic-filter").value = "";
    $("#actions-sort").value = "date_asc";
    $("#actions-list").innerHTML = "";
    $("#topics-search").value = "";
    $("#topics-sort").value = "default";
    $("#topics-list").innerHTML = "";
    $("#topic-detail-body").innerHTML = "";
    $("#topic-detail-pane").classList.add("hidden");
    $("#topics-mode-pills").classList.remove("hidden");
    $("#profiles-search").value = "";
    $("#profiles-category-filter").value = "";
    $("#profiles-sort").value = "default";
    $("#profiles-list").innerHTML = "";
    $("#topics-pane").classList.remove("hidden");
    $("#profiles-pane").classList.add("hidden");
    $$("#topics-mode-pills .pill").forEach((p) => p.classList.toggle("active", (p.dataset.mode || "topics") === "topics"));
    $$("#topics-kind-pills .pill").forEach((p) => p.classList.toggle("active", (p.dataset.kind || "") === ""));
    $$("#profiles-relevance-pills .pill").forEach((p) => p.classList.toggle("active", (p.dataset.relevance || "") === ""));
    renderFilterPillCounts("#topics-kind-pills", "kind", TOPIC_KIND_LABELS, null);
    renderFilterPillCounts("#profiles-relevance-pills", "relevance", PROFILE_RELEVANCE_LABELS, null);
    renderTopicsKpis([], null);
    renderProfilesKpis([], null);
    $$("#receipts-category-pills .pill").forEach((p) => p.classList.toggle("active", (p.dataset.category || "") === ""));
    $$("#actions-kind-pills .pill").forEach((p) => p.classList.toggle("active", (p.dataset.kind || "") === ""));
    $("#conversation-active").classList.add("hidden");
    $("#conversation-empty").classList.remove("hidden");
    $("#info-drawer").classList.add("hidden");
    $("#new-backup-banner").classList.add("hidden");
    closeAccountSwitcher();
  }

  function renderAccountSwitcher() {
    const active = state.activeLocation;
    const av = $("#account-switcher-avatar");
    const btn = $("#account-switcher-btn");
    if (active) {
      av.textContent = initials(active.name);
      av.style.background = colorFor(active.account_jid || active.id);
      const acctPart = active.account_phone ? ` (${active.account_phone})` : "";
      btn.title = `${active.name}${acctPart} — ${active.path}`;
    } else {
      av.textContent = "?";
      av.style.background = "var(--text-muted)";
      btn.title = "Choose Storage Location";
    }

    const badge = $("#accounts-count-badge");
    const switchCount = Math.max(state.accounts.length, state.locations.length);
    if (switchCount > 1) {
      badge.textContent = switchCount > 99 ? "99+" : String(switchCount);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    const listEl = $("#account-switcher-list");
    if (!state.locations.length) {
      listEl.innerHTML = `<div class="muted small" style="padding:12px;text-align:center">No storage locations saved yet.</div>`;
      return;
    }

    listEl.innerHTML = state.locations.map((loc) => {
      const bg = colorFor(loc.account_jid || loc.id);
      const activeCls = loc.is_active ? " active" : "";
      const acctText = loc.account_phone || (loc.has_data ? "Account unknown" : "Empty vault");
      const statusBadge = !loc.online
        ? `<span class="badge badge-loc-offline">Offline</span>`
        : (loc.is_active ? `<span class="badge badge-loc-active">Active</span>` : "");
      const statsText = loc.has_data
        ? `${Number(loc.chats || 0).toLocaleString()} chats · ${fmtFilesBytes(loc.media_files, loc.media_bytes)}`
        : loc.path;
      return `
        <button type="button" class="switcher-item${activeCls}" data-switch-loc-id="${escapeHtml(loc.id)}">
          <span class="switcher-item-avatar" style="background:${bg}">${escapeHtml(initials(loc.name))}</span>
          <span class="switcher-item-body">
            <span class="switcher-item-top">
              <span class="switcher-item-name">${escapeHtml(loc.name)}</span>
              ${statusBadge}
            </span>
            <div class="switcher-item-sub">${escapeHtml(acctText)} · ${escapeHtml(statsText)}</div>
          </span>
        </button>
      `;
    }).join("");

    listEl.querySelectorAll("[data-switch-loc-id]").forEach((item) => {
      item.addEventListener("click", () => switchLocation(item.dataset.switchLocId));
    });
  }

  function renderLocationsView() {
    const acctSection = $("#locations-accounts-section");
    const acctGrid = $("#locations-accounts-grid");
    if (state.accounts.length > 0) {
      acctSection.classList.remove("hidden");
      acctGrid.innerHTML = state.accounts.map((a) => {
        const bg = colorFor(a.account_jid);
        const label = a.account_phone || a.account_jid;
        const locCount = (a.location_ids || []).length;
        return `
          <div class="account-card">
            <div class="account-card-head">
              <span class="account-card-avatar" style="background:${bg}">${escapeHtml(initials(label))}</span>
              <div>
                <div class="account-card-title">${escapeHtml(label)}</div>
                <div class="muted small">${locCount} location${locCount === 1 ? "" : "s"} · ${Number(a.online_count || 0)} online</div>
              </div>
            </div>
            <div class="account-card-stats">
              ${Number(a.total_chats || 0).toLocaleString()} chats · ${Number(a.total_messages || 0).toLocaleString()} msgs · ${escapeHtml(fmtBytes(a.total_media_bytes || 0))}
            </div>
            ${a.primary_location_id ? `<div><button type="button" class="btn btn-sm btn-ghost acct-open-btn" data-loc-id="${escapeHtml(a.primary_location_id)}">Open Primary Vault</button></div>` : ""}
          </div>
        `;
      }).join("");
      acctGrid.querySelectorAll(".acct-open-btn").forEach((btn) => {
        btn.addEventListener("click", () => switchLocation(btn.dataset.locId));
      });
    } else {
      acctSection.classList.add("hidden");
      acctGrid.innerHTML = "";
    }

    const listEl = $("#locations-list");
    if (!state.locations.length) {
      listEl.innerHTML = `<div class="card muted small">No storage locations saved yet. Click <strong>Change / Choose Location…</strong> above to select a folder.</div>`;
      return;
    }

    listEl.innerHTML = state.locations.map((loc) => {
      const badges = [];
      if (loc.is_active) badges.push(`<span class="badge badge-loc-active">Active</span>`);
      badges.push(
        loc.online
          ? `<span class="badge badge-loc-online">Online</span>`
          : `<span class="badge badge-loc-offline">Offline</span>`
      );
      if (loc.online && !loc.has_data) {
        badges.push(`<span class="badge badge-loc-empty">Empty</span>`);
      }

      const acctText = loc.account_phone || (loc.has_data ? "Unknown account" : "No account yet");
      const freeText = loc.disk_free_bytes != null ? `${fmtBytes(loc.disk_free_bytes)} free` : "Free space unavailable";
      const statsParts = [
        `Account: ${acctText}`,
        `${Number(loc.chats || 0).toLocaleString()} chats`,
        `${Number(loc.messages || 0).toLocaleString()} msgs`,
        `Media: ${fmtFilesBytes(loc.media_files, loc.media_bytes)}`,
        freeText,
      ];
      if (loc.latest_snapshot) statsParts.push(`Latest backup: ${fmtSnapshotDateTime(loc.latest_snapshot)}`);

      const switchBtn = loc.is_active
        ? `<button type="button" class="btn btn-sm btn-ghost" disabled>Active</button>`
        : `<button type="button" class="btn btn-sm btn-primary loc-switch-btn" data-loc-id="${escapeHtml(loc.id)}">Switch</button>`;
      const moveDisabled = !loc.online || !loc.has_data ? "disabled" : "";
      const moveBtn = `<button type="button" class="btn btn-sm btn-ghost loc-move-btn" data-loc-id="${escapeHtml(loc.id)}" ${moveDisabled}>Move Data…</button>`;
      const removeBtn = `<button type="button" class="btn btn-sm btn-danger-ghost loc-remove-btn" data-loc-id="${escapeHtml(loc.id)}">Remove from List</button>`;

      return `
        <div class="location-card${loc.is_active ? " is-active" : ""}">
          <div class="location-card-head">
            <div>
              <div class="location-card-title-row">
                <strong>${escapeHtml(loc.name)}</strong>
                <div class="location-badges">${badges.join("")}</div>
              </div>
              <code class="location-card-path">${escapeHtml(loc.path)}</code>
              ${loc.error ? `<div class="error-box">${escapeHtml(loc.error)}</div>` : ""}
            </div>
            <div class="location-card-actions">
              ${switchBtn}
              ${moveBtn}
              ${removeBtn}
            </div>
          </div>
          <div class="location-card-meta">${escapeHtml(statsParts.join(" · "))}</div>
        </div>
      `;
    }).join("");

    listEl.querySelectorAll(".loc-switch-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchLocation(btn.dataset.locId));
    });
    listEl.querySelectorAll(".loc-move-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const loc = state.locations.find((l) => l.id === btn.dataset.locId);
        if (loc) startMoveFromLocation(loc);
      });
    });
    listEl.querySelectorAll(".loc-remove-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const loc = state.locations.find((l) => l.id === btn.dataset.locId);
        if (loc) removeLocationFromList(loc);
      });
    });
  }

  function copyTextToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(
        () => true,
        () => false
      );
    }
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return Promise.resolve(!!ok);
    } catch (_) {
      return Promise.resolve(false);
    }
  }

  function renderNetworkAccessCard(net) {
    const modeBadge = $("#network-mode-badge");
    const ffmpegBadge = $("#network-ffmpeg-badge");
    const urlsEl = $("#network-urls-list");
    if (!modeBadge || !ffmpegBadge || !urlsEl || !net) return;

    const netEnabled = !!net.network_enabled;
    modeBadge.textContent = netEnabled ? "LAN / VPN Enabled" : "This Mac Only";
    modeBadge.className = `badge ${netEnabled ? "badge-loc-online" : "badge-text_only"}`;

    const hasFfmpeg = !!net.ffmpeg_available;
    ffmpegBadge.textContent = hasFfmpeg ? "iPhone Voice Notes Ready" : "ffmpeg not found";
    ffmpegBadge.className = `badge ${hasFfmpeg ? "badge-loc-online" : "badge-needs_import"}`;

    const rows = [];
    if (net.local_url) {
      rows.push({ label: "This Mac", url: net.local_url, active: true });
    }
    const lanUrls = Array.isArray(net.lan_urls) ? net.lan_urls : [];
    for (const url of lanUrls) {
      rows.push({
        label: netEnabled ? "iPhone / LAN / VPN" : "LAN / VPN (enable in menu bar)",
        url,
        active: netEnabled,
      });
    }

    if (!rows.length) {
      urlsEl.innerHTML = `<div class="muted small">No network URLs detected.</div>`;
      return;
    }

    urlsEl.innerHTML = rows
      .map((r) => {
        const linkHtml = r.active
          ? `<a class="network-url-link" href="${escapeHtml(r.url)}" target="_blank" rel="noopener">${escapeHtml(r.url)}</a>`
          : `<span class="network-url-link" style="opacity:0.65">${escapeHtml(r.url)}</span>`;
        return `
          <div class="network-url-row">
            <div class="network-url-main">
              <span class="network-url-label">${escapeHtml(r.label)}</span>
              ${linkHtml}
            </div>
            <button type="button" class="btn btn-sm btn-ghost network-copy-btn" data-url="${escapeHtml(r.url)}">Copy URL</button>
          </div>
        `;
      })
      .join("");

    urlsEl.querySelectorAll(".network-copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ok = await copyTextToClipboard(btn.dataset.url || "");
        showToast(ok ? "Copied URL to clipboard" : "Could not copy URL");
      });
    });
  }

  async function refreshNetworkInfo() {
    try {
      const net = await api("/api/network");
      renderNetworkAccessCard(net);
      return net;
    } catch (e) {
      console.error(e);
      return null;
    }
  }

  async function refreshLocations() {
    try {
      const [data] = await Promise.all([api("/api/locations"), refreshNetworkInfo()]);
      state.locations = data.locations || [];
      state.accounts = data.accounts || [];
      state.activeLocationId = data.active_location_id || null;
      state.activeLocation = state.locations.find((l) => l.id === state.activeLocationId) || null;
      renderAccountSwitcher();
      if (state.view === "locations") {
        renderLocationsView();
      }
      if (data.move && data.move.running) {
        renderMoveProgress(data.move);
        if (!state.moveTimer) startMovePolling();
      }
      return data;
    } catch (e) {
      console.error(e);
      return null;
    }
  }

  async function switchLocation(locId) {
    if (!locId) return;
    setMobileChatOpen(false);
    try {
      await api("/api/locations/select", {
        method: "POST",
        body: JSON.stringify({ id: locId }),
      });
      resetPerVaultUiState();
      await refreshLocations();
      const st = await refreshStatus();
      if (!st || !st.needs_location) {
        await Promise.all([loadSidebarChats(), checkBackups(), loadEnrichStatus()]);
      }
      reloadActivePanelView();
      showToast(`Switched to ${state.activeLocation?.name || "storage location"}`);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function addAndActivateLocation(chosenPath) {
    const res = await api("/api/locations/add", {
      method: "POST",
      body: JSON.stringify({
        path: chosenPath,
        create_if_missing: true,
        set_active: true,
      }),
    });
    closeSetupLocationModal();
    resetPerVaultUiState();
    await refreshLocations();
    const st = await refreshStatus();
    if (!st || !st.needs_location) {
      await Promise.all([loadSidebarChats(), checkBackups(), loadEnrichStatus()]);
    }
    reloadActivePanelView();
    return res;
  }

  async function removeLocationFromList(loc) {
    const ok = window.confirm(
      `Remove "${loc.name}" from the saved locations list?\n\nFiles on disk (${loc.path}) will NOT be deleted.`
    );
    if (!ok) return;
    try {
      await api("/api/locations/remove", {
        method: "POST",
        body: JSON.stringify({ id: loc.id }),
      });
      resetPerVaultUiState();
      await refreshLocations();
      const st = await refreshStatus();
      if (st && st.needs_location) {
        openSetupLocationModal();
      } else {
        await Promise.all([loadSidebarChats(), checkBackups(), loadEnrichStatus()]);
        reloadActivePanelView();
      }
      showToast(`Removed "${loc.name}" from list (files kept on disk).`);
    } catch (err) {
      showToast(err.message);
    }
  }

  // Location Choice Modal (Move vs Keep)
  function openLocationChoiceModal(sourceLoc, destPath) {
    state.pendingLocationChoice = { sourceLoc, destPath };
    $("#loc-choice-summary").textContent =
      `Current location "${sourceLoc.name}" contains ${Number(sourceLoc.chats || 0).toLocaleString()} chats and ${Number(sourceLoc.messages || 0).toLocaleString()} messages. What would you like to do?`;
    $("#loc-choice-dest").textContent = destPath;
    $("#location-choice-modal").classList.remove("hidden");
  }

  function closeLocationChoiceModal() {
    state.pendingLocationChoice = null;
    $("#location-choice-modal").classList.add("hidden");
  }

  function startChooseLocationFlow() {
    closeAccountSwitcher();
    openFolderModal({
      mode: "location",
      title: "Choose Vault Storage Location",
      useBtnLabel: "Use This Folder",
      startPath: state.activeLocation?.path || "",
      onSelect: async (chosenPath) => {
        try {
          if (
            state.activeLocation &&
            state.activeLocation.has_data &&
            chosenPath !== state.activeLocation.path
          ) {
            openLocationChoiceModal(state.activeLocation, chosenPath);
          } else {
            await addAndActivateLocation(chosenPath);
            showToast("Storage location set.");
          }
        } catch (err) {
          showToast(err.message);
        }
      },
    });
  }

  $("#loc-choice-move-btn").addEventListener("click", async () => {
    const pending = state.pendingLocationChoice;
    closeLocationChoiceModal();
    if (!pending) return;
    await executeMove({
      source_path: pending.sourceLoc.path,
      dest_path: pending.destPath,
      remove_source: true,
    });
  });

  $("#loc-choice-keep-btn").addEventListener("click", async () => {
    const pending = state.pendingLocationChoice;
    closeLocationChoiceModal();
    if (!pending) return;
    try {
      await addAndActivateLocation(pending.destPath);
      showToast("Added and switched to new storage location.");
    } catch (err) {
      showToast(err.message);
    }
  });

  $("#loc-choice-cancel-btn").addEventListener("click", closeLocationChoiceModal);
  $("#location-choice-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "location-choice-modal") closeLocationChoiceModal();
  });

  // Move Data & Conflict Resolution
  function startMoveFromLocation(loc) {
    openFolderModal({
      mode: "location",
      title: `Select Destination Folder for ${loc.name}`,
      useBtnLabel: "Move Here",
      startPath: loc.path,
      onSelect: async (chosenPath) => {
        await executeMove({
          source_path: loc.path,
          dest_path: chosenPath,
          remove_source: true,
        });
      },
    });
  }

  function openMoveConflictModal(payload, conflictData) {
    state.pendingMoveConflict = { payload, conflict: conflictData };
    const sameAcct = !!conflictData.same_account;
    const acctLabel = conflictData.dest_account_phone || "this WhatsApp account";
    $("#move-conflict-msg").textContent = sameAcct
      ? `Destination already contains vault data for ${acctLabel}. You can merge both vaults without losing history, or move into a subfolder.`
      : `Destination already contains vault data for a different WhatsApp account (${acctLabel}). Move into a dedicated subfolder instead to keep accounts separate.`;
    $("#move-conflict-merge-btn").classList.toggle("hidden", !sameAcct);
    $("#move-conflict-subfolder-btn").classList.remove("hidden");
    $("#move-conflict-modal").classList.remove("hidden");
  }

  function closeMoveConflictModal() {
    state.pendingMoveConflict = null;
    $("#move-conflict-modal").classList.add("hidden");
  }

  async function executeMove(payload) {
    try {
      const res = await api("/api/locations/move", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (state.view !== "locations") {
        switchView("locations");
      }
      renderMoveProgress(res.move);
      startMovePolling();
    } catch (err) {
      if (err.status === 409 && err.data && err.data.code === "dest_has_data") {
        openMoveConflictModal(payload, err.data);
      } else {
        showToast(err.message);
      }
    }
  }

  $("#move-conflict-merge-btn").addEventListener("click", async () => {
    const pending = state.pendingMoveConflict;
    closeMoveConflictModal();
    if (!pending) return;
    await executeMove({ ...pending.payload, merge: true });
  });

  $("#move-conflict-subfolder-btn").addEventListener("click", async () => {
    const pending = state.pendingMoveConflict;
    closeMoveConflictModal();
    if (!pending) return;
    const srcLoc = state.locations.find((l) => l.path === pending.payload.source_path);
    const rawName = (srcLoc?.account_phone || srcLoc?.name || "WhatsAppVault").trim();
    const cleanName = rawName.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "") || "WhatsAppVault";
    try {
      const mk = await api("/api/fs/mkdir", {
        method: "POST",
        body: JSON.stringify({
          parent: pending.payload.dest_path,
          name: cleanName,
        }),
      });
      await executeMove({ ...pending.payload, dest_path: mk.path });
    } catch (err) {
      showToast(err.message);
    }
  });

  $("#move-conflict-cancel-btn").addEventListener("click", closeMoveConflictModal);
  $("#move-conflict-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "move-conflict-modal") closeMoveConflictModal();
  });

  function renderMoveProgress(st) {
    const card = $("#move-progress-card");
    if (!st || (!st.running && st.phase === "idle")) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    $("#move-progress-title").textContent = st.merge ? "Merging Vault Data" : "Moving Vault Data";
    $("#move-progress-phase").textContent = st.phase || (st.running ? "running" : "done");

    const totalBytes = Number(st.total_bytes || 0);
    const doneBytes = Number(st.done_bytes || 0);
    const totalFiles = Number(st.total_files || 0);
    const doneFiles = Number(st.done_files || 0);
    const pct = totalBytes > 0
      ? Math.min(100, (doneBytes / totalBytes) * 100)
      : (totalFiles > 0 ? (doneFiles / totalFiles) * 100 : (st.running ? 15 : 100));
    $("#move-progress-bar").style.width = `${pct.toFixed(1)}%`;

    const bps = Number(st.bytes_per_sec || 0);
    const statsParts = [];
    if (totalFiles > 0 || doneFiles > 0) {
      statsParts.push(`${doneFiles.toLocaleString()}/${totalFiles.toLocaleString()} files (${fmtBytes(doneBytes)} / ${fmtBytes(totalBytes)})`);
    } else if (st.message) {
      statsParts.push(st.message);
    }
    if (st.running && bps > 0) {
      statsParts.push(`${fmtBytes(bps)}/s`);
    }
    $("#move-progress-stats").textContent = statsParts.join(" · ");
    $("#move-progress-detail").textContent = st.current_file || (st.dest_path ? `→ ${st.dest_path}` : "");
    $("#move-cancel-btn").classList.toggle("hidden", !st.running);
  }

  function startMovePolling() {
    clearInterval(state.moveTimer);
    state.moveTimer = setInterval(async () => {
      try {
        const st = await api("/api/locations/move/status");
        renderMoveProgress(st);
        if (!st.running) {
          clearInterval(state.moveTimer);
          state.moveTimer = null;
          if (st.phase === "error") {
            showToast(`Move failed: ${st.message || "Unknown error"}`);
          } else {
            showToast(st.message || "Move complete");
          }
          $("#move-progress-card").classList.add("hidden");
          resetPerVaultUiState();
          await refreshLocations();
          const status = await refreshStatus();
          if (!status || !status.needs_location) {
            await Promise.all([loadSidebarChats(), checkBackups()]);
          }
          reloadActivePanelView();
        }
      } catch (e) {
        console.error(e);
      }
    }, 500);
  }

  $("#move-cancel-btn").addEventListener("click", async () => {
    try {
      await api("/api/locations/move/cancel", { method: "POST" });
    } catch (err) {
      showToast(err.message);
    }
  });

  // First-Run Setup Location Modal
  function openSetupLocationModal() {
    $("#setup-location-modal").classList.remove("hidden");
  }

  function closeSetupLocationModal() {
    $("#setup-location-modal").classList.add("hidden");
  }

  $("#setup-choose-folder-btn").addEventListener("click", () => {
    openFolderModal({
      mode: "location",
      title: "Choose Vault Storage Location",
      useBtnLabel: "Use This Folder",
      startPath: "",
      onSelect: async (chosenPath) => {
        try {
          await addAndActivateLocation(chosenPath);
          showToast("Storage location set.");
        } catch (err) {
          showToast(err.message);
        }
      },
    });
  });

  // Account Mismatch Modal (on /api/sources/add 409)
  function openAccountMismatchModal(errData, uri) {
    state.pendingAccountMismatch = { errData, uri };
    const backupAcct = errData.backup_account_phone || errData.backup_account_jid || "another account";
    const vaultAcct = errData.vault_account_phone || errData.vault_account_jid || "a different account";
    $("#mismatch-msg").textContent =
      `This backup belongs to WhatsApp account ${backupAcct}, while the active vault stores ${vaultAcct}. Switch to a vault for ${backupAcct} or create a new storage location to keep accounts separate.`;

    const match = errData.matching_location;
    const switchBtn = $("#mismatch-switch-btn");
    if (match && match.id) {
      const labelPhone = match.account_phone ? ` (${match.account_phone})` : "";
      switchBtn.textContent = `Switch to "${match.name}"${labelPhone}`;
      switchBtn.classList.remove("hidden");
    } else {
      switchBtn.classList.add("hidden");
    }
    $("#account-mismatch-modal").classList.remove("hidden");
  }

  function closeAccountMismatchModal() {
    state.pendingAccountMismatch = null;
    $("#account-mismatch-modal").classList.add("hidden");
  }

  $("#mismatch-switch-btn").addEventListener("click", async () => {
    const pending = state.pendingAccountMismatch;
    closeAccountMismatchModal();
    if (!pending || !pending.errData.matching_location) return;
    await switchLocation(pending.errData.matching_location.id);
    $("#add-source-uri").value = pending.uri || "";
    $("#add-source-password").focus();
    showToast("Switched to matching location. Re-enter password if encrypted and click Add & Import Backup.");
  });

  $("#mismatch-new-loc-btn").addEventListener("click", () => {
    const pending = state.pendingAccountMismatch;
    closeAccountMismatchModal();
    const acct = pending?.errData?.backup_account_phone || "This Account";
    openFolderModal({
      mode: "location",
      title: `Create New Location for ${acct}`,
      useBtnLabel: "Use This Folder",
      startPath: "",
      onSelect: async (chosenPath) => {
        try {
          await addAndActivateLocation(chosenPath);
          $("#add-source-uri").value = pending?.uri || "";
          $("#add-source-password").focus();
          showToast("Created & activated new location. Click Add & Import Backup to import.");
        } catch (err) {
          showToast(err.message);
        }
      },
    });
  });

  $("#mismatch-cancel-btn").addEventListener("click", closeAccountMismatchModal);
  $("#account-mismatch-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "account-mismatch-modal") closeAccountMismatchModal();
  });

  // Switcher & Locations View Controls
  $("#account-switcher-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    toggleAccountSwitcher();
  });
  document.addEventListener("click", (ev) => {
    const pop = $("#account-switcher-popover");
    if (!pop.classList.contains("hidden")) {
      if (!pop.contains(ev.target) && !$("#account-switcher-btn").contains(ev.target)) {
        closeAccountSwitcher();
      }
    }
  });
  $("#switcher-add-loc-btn").addEventListener("click", startChooseLocationFlow);
  $("#switcher-manage-loc-btn").addEventListener("click", () => {
    closeAccountSwitcher();
    switchView("locations");
  });
  $("#choose-location-btn").addEventListener("click", startChooseLocationFlow);
  $("#add-location-btn").addEventListener("click", () => {
    openFolderModal({
      mode: "location",
      title: "Add Storage Location",
      useBtnLabel: "Add This Folder",
      startPath: "",
      onSelect: async (chosenPath) => {
        try {
          await addAndActivateLocation(chosenPath);
          showToast("Added and activated storage location.");
        } catch (err) {
          showToast(err.message);
        }
      },
    });
  });

  // =========================================================================
  // Part B Slice 3: Receipts & Calendar/Actions Domain Views
  // =========================================================================
  let receiptsLoadSeq = 0;
  let actionsLoadSeq = 0;
  let topicsLoadSeq = 0;
  let topicDetailLoadSeq = 0;
  let profilesLoadSeq = 0;

  const TOPIC_KIND_LABELS = {
    "": "All",
    project: "Project",
    family: "Family",
    finance: "Finance",
    vendor: "Vendor",
    social: "Social",
    other: "Other",
  };

  const PROFILE_RELEVANCE_LABELS = {
    "": "All",
    high: "High",
    medium: "Medium",
    low: "Low",
    noise: "Noise",
  };

  const PROFILE_CATEGORY_LABELS = {
    work_project: "Work Project",
    family_household: "Family & Household",
    personal: "Personal",
    vendor_service: "Vendor & Service",
    finance_admin: "Finance & Admin",
    community_banter: "Community Banter",
    broadcast_info: "Broadcast & Info",
  };

  function relevanceBadgeMeta(relevance) {
    const key = String(relevance || "").trim().toLowerCase();
    if (key === "high") return { key: "high", label: "High", cls: "badge-rel-high" };
    if (key === "medium") return { key: "medium", label: "Medium", cls: "badge-rel-medium" };
    if (key === "low") return { key: "low", label: "Low", cls: "badge-rel-low" };
    if (key === "noise") return { key: "noise", label: "Noise", cls: "badge-rel-noise" };
    return null;
  }

  function formatTopicKindLabel(kind) {
    const key = String(kind || "").trim().toLowerCase();
    return TOPIC_KIND_LABELS[key] || (key ? key.charAt(0).toUpperCase() + key.slice(1) : "Other");
  }

  function formatProfileCategoryLabel(category) {
    const key = String(category || "").trim().toLowerCase();
    if (PROFILE_CATEGORY_LABELS[key]) return PROFILE_CATEGORY_LABELS[key];
    return key ? key.replace(/_/g, " ") : "";
  }

  function renderFilterPillCounts(containerSel, attrName, labelsMap, countsObj) {
    const pills = $$(`${containerSel} .pill`);
    let total = 0;
    const hasCounts = countsObj && typeof countsObj === "object";
    if (hasCounts) {
      if (countsObj.total !== undefined) {
        total = Number(countsObj.total || 0);
      } else {
        for (const [k, v] of Object.entries(countsObj)) {
          if (k !== "total") total += Number(v || 0);
        }
      }
    }
    pills.forEach((pill) => {
      const key = pill.dataset[attrName] || "";
      const label = labelsMap[key] || key;
      if (hasCounts) {
        const count = key === "" ? total : Number(countsObj[key] || 0);
        pill.innerHTML = `${escapeHtml(label)} <span class="pill-count">${count.toLocaleString()}</span>`;
      } else {
        pill.textContent = label;
      }
    });
  }

  function renderEntityChips(entities) {
    const list = Array.isArray(entities)
      ? entities.map((e) => String(e || "").trim()).filter(Boolean)
      : [];
    if (!list.length) return "";
    return `<div class="entity-chips">${list.map((e) => `<span class="entity-chip">${escapeHtml(e)}</span>`).join("")}</div>`;
  }

  function wireOpenChatButtons(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll("[data-open-chat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const jid = btn.dataset.openChat;
        if (!jid) return;
        const sid = btn.dataset.stanza;
        captureAndPushJumpReturn();
        openChat(jid, sid ? { aroundStanzaId: sid, preserveReturnStack: true } : { preserveReturnStack: true });
      });
    });
  }

  function wireOpenTopicButtons(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll("[data-open-topic]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tid = (btn.dataset.openTopic || "").trim();
        if (!tid) return;
        openTopicDetail(tid);
      });
    });
  }

  function wireReceiptLightbox(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll("[data-receipt-lightbox]").forEach((img) => {
      img.addEventListener("click", () => {
        openLightbox(img.dataset.receiptLightbox, img.dataset.caption || "", img.dataset.stanza || null, null, -1, {
          sha256: img.dataset.sha || null,
          chatJid: img.dataset.chatJid || null,
        });
      });
    });
  }

  function wireCopyCommandButtons(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll("[data-copy-cmd]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ok = await copyTextToClipboard(btn.dataset.copyCmd || "");
        showToast(ok ? "Copied CLI command" : "Copy failed");
      });
    });
  }

  function extractItemTopics(item) {
    const out = [];
    const seen = new Set();
    const pushTopic = (tidRaw, nameRaw) => {
      const tid = String(tidRaw || "").trim();
      if (!tid || seen.has(tid)) return;
      seen.add(tid);
      const name = String(nameRaw || tid).trim() || tid;
      out.push({ topic_id: tid, name });
    };
    if (Array.isArray(item?.topics)) {
      for (const tp of item.topics) {
        if (!tp) continue;
        if (typeof tp === "string") {
          pushTopic(tp, tp);
        } else if (typeof tp === "object") {
          pushTopic(tp.topic_id || tp.id, tp.name || tp.topic_name || tp.title || tp.topic_id || tp.id);
        }
      }
    }
    if (item?.topic_id) {
      pushTopic(item.topic_id, item.topic_name || item.topic_title || item.topic_id);
    }
    return out;
  }

  function renderItemTopicChipsHtml(item) {
    const topics = extractItemTopics(item);
    if (!topics.length) return "";
    return `<div class="card-topics-row">${topics.map((tp) =>
      `<button type="button" class="topic-link-chip topic-link-chip-sm" data-open-topic="${escapeHtml(tp.topic_id)}" title="${escapeHtml(tp.name)}" ${aiTargetAttr({ target_type: "topic", target_key: tp.topic_id, label: `Topic: ${tp.name}` })}>${escapeHtml(tp.name)}</button>`
    ).join("")}</div>`;
  }

  function syncTopicFilterOptions(selectEl, topicsList) {
    if (!selectEl) return;
    const prev = selectEl.value;
    const byId = new Map();
    for (const tp of Array.isArray(topicsList) ? topicsList : []) {
      if (!tp) continue;
      const tid = typeof tp === "string" ? tp.trim() : String(tp.topic_id || tp.id || "").trim();
      if (!tid) continue;
      const name = typeof tp === "string" ? tid : String(tp.name || tp.title || tid).trim();
      if (!byId.has(tid)) byId.set(tid, name || tid);
    }
    const sorted = Array.from(byId.entries()).sort((a, b) => a[1].localeCompare(b[1]));
    selectEl.innerHTML = `<option value="">All topics</option>` + sorted
      .map(([tid, name]) => `<option value="${escapeHtml(tid)}">${escapeHtml(name)}</option>`)
      .join("");
    selectEl.value = prev && byId.has(prev) ? prev : "";
  }

  function compactAiTarget(target) {
    if (!target || !target.target_type || !target.target_key) return null;
    const out = {
      target_type: String(target.target_type).trim(),
      target_key: String(target.target_key).trim(),
    };
    if (target.label) out.label = String(target.label);
    if (target.chat_jid) out.chat_jid = String(target.chat_jid);
    if (target.stanza_id) out.stanza_id = String(target.stanza_id);
    if (target.window_key) out.window_key = String(target.window_key);
    if (target.sha256) out.sha256 = String(target.sha256);
    if (target.engine) out.engine = String(target.engine);
    if (out.target_type === "action" && target.structured_item && typeof target.structured_item === "object") {
      const si = target.structured_item;
      out.structured_item = {
        kind: si.kind || null,
        title: si.title || si.summary || null,
        due_or_start: si.due_or_start || si.start || null,
        end: si.end || null,
        all_day: Boolean(si.all_day),
        location: si.location || null,
        notes: si.notes || si.summary || null,
      };
    }
    return out;
  }

  function aiTargetAttr(target) {
    const compact = compactAiTarget(target);
    if (!compact) return "";
    return `data-ai-target="${escapeHtml(JSON.stringify(compact))}"`;
  }

  function buildMediaAiTarget(sha256, opts = {}) {
    const sha = String(sha256 || "").trim();
    if (!sha) return null;
    return {
      target_type: "media",
      target_key: sha,
      label: opts.label || "Media",
      chat_jid: opts.chat_jid || null,
      stanza_id: opts.stanza_id || null,
      sha256: sha,
    };
  }

  function buildBriefingAiTarget(topicId, title, wk) {
    const tid = String(topicId || "").trim();
    if (!tid) return null;
    const win = String(wk || "").trim();
    return {
      target_type: "briefing",
      target_key: `${tid}|${win}`,
      label: `Briefing: ${title || tid}${win ? ` (${win})` : ""}`,
      window_key: win || null,
    };
  }

  function buildMessageAiTarget(m) {
    if (!m || !state.activeChatJid || !m.stanza_id) return null;
    return {
      target_type: "message",
      target_key: `${state.activeChatJid}:${m.stanza_id}`,
      label: `Message in ${state.activeChat?.display_name || state.activeChatJid}`,
      chat_jid: state.activeChatJid,
      stanza_id: m.stanza_id,
      sha256: m.media_sha256 || null,
    };
  }

  function buildChatAiTarget(jid, nameHint) {
    if (!jid) return null;
    const chatObj = state.allChats.find((c) => c.chat_jid === jid)
      || state.chats.find((c) => c.chat_jid === jid)
      || (state.activeChatJid === jid ? state.activeChat : null);
    const label = (chatObj && chatObj.display_name) || nameHint || jid;
    return {
      target_type: "chat",
      target_key: `${jid}`,
      label: `Chat: ${label}`,
      chat_jid: jid,
    };
  }

  function buildReceiptAiTarget(it) {
    if (!it) return null;
    return {
      target_type: "receipt",
      target_key: `${it.chat_jid || ""}|${it.window_key || ""}|${it.stanza_id || ""}|${it.merchant || ""}`,
      label: `Receipt: ${it.merchant || it.title || "Receipt"}`,
      chat_jid: it.chat_jid || null,
      stanza_id: it.stanza_id || null,
      window_key: it.window_key || null,
      sha256: it.media_sha256 || null,
    };
  }

  function buildActionAiTarget(it) {
    if (!it) return null;
    return {
      target_type: "action",
      target_key: `${it.chat_jid || ""}|${it.window_key || ""}|${it.stanza_id || ""}|${it.title || ""}`,
      label: `Action: ${it.title || it.summary || "Action"}`,
      chat_jid: it.chat_jid || null,
      stanza_id: it.stanza_id || null,
      window_key: it.window_key || null,
      structured_item: it,
    };
  }

  function buildTopicAiTarget(t) {
    if (!t || !t.topic_id) return null;
    return {
      target_type: "topic",
      target_key: `${t.topic_id}`,
      label: `Topic: ${t.name || t.topic_id}`,
    };
  }

  function buildProfileAiTarget(item) {
    if (!item || !item.chat_jid) return null;
    return {
      target_type: "profile",
      target_key: `${item.chat_jid}`,
      label: `Profile: ${item.chat_name || item.display_name || item.chat_jid}`,
      chat_jid: item.chat_jid,
    };
  }

  function renderReceiptCardHtml(it, opts = {}) {
    const showTopicChips = opts.showTopicChips !== false;
    const chatNameByJid = opts.chatNameByJid instanceof Map ? opts.chatNameByJid : null;
    const merchant = it.merchant || it.title || "Unknown Merchant";
    const dateStr = it.date || (it.sent_ts ? fmtDate(it.sent_ts) : "") || it.window_key || "";
    const hasThumb = it.media_sha256 && String(it.media_mime || "").toLowerCase().startsWith("image/");
    const thumbUrl = hasThumb ? mediaUrlFor(it.media_sha256) : "";
    const thumbHtml = hasThumb
      ? `<img class="receipt-thumb" loading="lazy" src="${escapeHtml(thumbUrl)}" data-receipt-lightbox="${escapeHtml(thumbUrl)}" data-caption="${escapeHtml(merchant)}" data-stanza="${escapeHtml(it.stanza_id || "")}" data-sha="${escapeHtml(it.media_sha256 || "")}" data-chat-jid="${escapeHtml(it.chat_jid || "")}" alt="Receipt">`
      : "";
    const chatLabel = it.chat_name || (chatNameByJid && it.chat_jid ? chatNameByJid.get(it.chat_jid) : "") || it.chat_jid || "Chat";
    const summary = it.summary || it.notes || it.text || "";
    const payer = String(it.payer || "").trim();
    const topicChipsHtml = showTopicChips ? renderItemTopicChipsHtml(it) : "";
    const aiAttr = aiTargetAttr(buildReceiptAiTarget(it));
    const aiBtnHtml = aiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : "";
    return `
      <article class="receipt-card" ${aiAttr}>
        <div class="receipt-card-body">
          ${thumbHtml}
          <div class="receipt-main">
            <div class="receipt-card-top">
              <span class="receipt-merchant">${escapeHtml(merchant)}</span>
              <span class="receipt-amount">${formatReceiptAmount(it.amount ?? it.total, it.currency)}</span>
            </div>
            <div class="receipt-meta-row">
              ${dateStr ? `<span class="muted small">${escapeHtml(dateStr)}</span>` : ""}
              ${it.category ? `<span class="badge-category">${escapeHtml(it.category)}</span>` : ""}
              ${payer ? `<span class="badge badge-payer" title="Payer: ${escapeHtml(payer)}">Payer: ${escapeHtml(payer)}</span>` : ""}
              ${renderTierPillHtml(it)}
            </div>
            ${summary ? `<div class="receipt-summary">${escapeHtml(summary)}</div>` : ""}
            ${topicChipsHtml}
          </div>
        </div>
        <div class="receipt-card-foot">
          <span class="badge-chat" title="${escapeHtml(chatLabel)}">${escapeHtml(chatLabel)}</span>
          <div class="card-foot-actions">
            ${it.chat_jid ? `<button type="button" class="link-btn" data-open-chat="${escapeHtml(it.chat_jid)}" data-stanza="${escapeHtml(it.stanza_id || "")}">Jump to message ↗</button>` : ""}
            ${aiBtnHtml}
          </div>
        </div>
      </article>
    `;
  }

  function renderActionCardHtml(it, opts = {}) {
    const showTopicChips = opts.showTopicChips !== false;
    const chatNameByJid = opts.chatNameByJid instanceof Map ? opts.chatNameByJid : null;
    const km = formatActionKindMeta(it.kind);
    const chatLabel = it.chat_name || (chatNameByJid && it.chat_jid ? chatNameByJid.get(it.chat_jid) : "") || it.chat_jid || "Chat";
    const notes = it.notes || it.summary || "";
    const topicChipsHtml = showTopicChips ? renderItemTopicChipsHtml(it) : "";
    const icsUrl = km.key === "event" && window.ContextualAI
      ? window.ContextualAI.buildIcsUrl({
          title: it.title || it.summary,
          start: it.due_or_start,
          end: it.end,
          all_day: it.all_day,
          location: it.location,
          notes,
          uid_seed: `action:${it.chat_jid || ""}|${it.window_key || ""}|${it.stanza_id || ""}|${it.title || ""}`,
        })
      : "";
    const calLinkHtml = icsUrl
      ? `<a class="link-btn" href="${escapeHtml(icsUrl)}">Add to Calendar</a>`
      : "";
    const aiAttr = aiTargetAttr(buildActionAiTarget(it));
    const aiBtnHtml = aiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : "";
    return `
      <article class="action-card" ${aiAttr}>
        <div class="action-card-top">
          <div style="display:flex;align-items:center;gap:8px;min-width:0;flex-wrap:wrap">
            <span class="badge ${km.cls}">${escapeHtml(km.label)}</span>
            <span class="action-title">${escapeHtml(it.title || it.summary || "Untitled action")}</span>
            ${renderTierPillHtml(it)}
          </div>
          ${it.due_or_start ? `<span class="muted small" style="white-space:nowrap">${escapeHtml(it.due_or_start)}</span>` : ""}
        </div>
        ${(it.owner || it.location) ? `
          <div class="action-meta-chips">
            ${it.owner ? `<span class="meta-chip">Owner: ${escapeHtml(it.owner)}</span>` : ""}
            ${it.location ? `<span class="meta-chip">Loc: ${escapeHtml(it.location)}</span>` : ""}
          </div>
        ` : ""}
        ${notes ? `<div class="action-notes">${escapeHtml(notes)}</div>` : ""}
        ${topicChipsHtml}
        <div class="action-card-foot">
          <span class="badge-chat" title="${escapeHtml(chatLabel)}">${escapeHtml(chatLabel)}</span>
          <div class="card-foot-actions">
            ${calLinkHtml}
            ${it.chat_jid ? `<button type="button" class="link-btn" data-open-chat="${escapeHtml(it.chat_jid)}" data-stanza="${escapeHtml(it.stanza_id || "")}">Jump to message ↗</button>` : ""}
            ${aiBtnHtml}
          </div>
        </div>
      </article>
    `;
  }

  function syncChatFilterOptions(selectEl, items, extraChats = []) {
    if (!selectEl) return;
    const prev = selectEl.value;
    const byJid = new Map();
    for (const c of state.allChats) {
      if (c?.chat_jid) byJid.set(c.chat_jid, c.display_name || c.chat_jid);
    }
    for (const it of [...(extraChats || []), ...(items || [])]) {
      if (it?.chat_jid && !byJid.has(it.chat_jid)) {
        byJid.set(it.chat_jid, it.chat_name || it.chat_jid);
      }
    }
    const sorted = Array.from(byJid.entries()).sort((a, b) => a[1].localeCompare(b[1]));
    selectEl.innerHTML = `<option value="">All chats</option>` + sorted
      .map(([jid, name]) => `<option value="${escapeHtml(jid)}">${escapeHtml(name)}</option>`)
      .join("");
    if (prev && byJid.has(prev)) selectEl.value = prev;
  }

  function syncCurrencyFilterOptions(selectEl, items, extraCurrencies = []) {
    if (!selectEl) return;
    const prev = selectEl.value;
    const set = new Set();
    for (const c of extraCurrencies || []) {
      if (c) set.add(String(c).trim().toUpperCase());
    }
    for (const it of items || []) {
      if (it?.currency) set.add(String(it.currency).trim().toUpperCase());
    }
    if (prev) set.add(prev);
    const sorted = Array.from(set).sort();
    selectEl.innerHTML = `<option value="">All currencies</option>` + sorted
      .map((cur) => `<option value="${escapeHtml(cur)}">${escapeHtml(cur)}</option>`)
      .join("");
    if (prev) selectEl.value = prev;
  }

  function renderReceiptsKpis(items) {
    $("#kpi-receipts-count").textContent = items.length.toLocaleString();
    const byCur = new Map();
    let pricedCount = 0;
    for (const it of items) {
      const rawAmt = it.amount ?? it.total;
      const amt = rawAmt !== null && rawAmt !== undefined && rawAmt !== "" ? Number(rawAmt) : NaN;
      if (!Number.isFinite(amt)) continue;
      pricedCount += 1;
      const cur = it.currency ? String(it.currency).trim().toUpperCase() : "—";
      byCur.set(cur, (byCur.get(cur) || 0) + amt);
    }
    const curEntries = Array.from(byCur.entries()).sort((a, b) => a[0].localeCompare(b[0]));
    $("#kpi-receipts-count-sub").textContent = `${curEntries.length} currenc${curEntries.length === 1 ? "y" : "ies"}`;
    if (!curEntries.length) {
      $("#kpi-receipts-totals").textContent = "—";
      $("#kpi-receipts-totals-sub").textContent = items.length ? "No numeric amounts extracted" : "Computed from displayed receipts";
      return;
    }
    $("#kpi-receipts-totals").textContent = curEntries
      .map(([cur, sum]) => `${cur === "—" ? "" : cur + " "}${sum.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`)
      .join(" · ");
    $("#kpi-receipts-totals-sub").textContent = `From ${pricedCount.toLocaleString()} of ${items.length.toLocaleString()} displayed`;
  }

  function renderReceiptsList(items, hasFilters) {
    const listEl = $("#receipts-list");
    if (!items.length) {
      const cmd = "wa-vault enrich --vault <dir> --scope thread --task receipt";
      listEl.innerHTML = `
        <div class="domain-empty-state">
          <h3>${hasFilters ? "No receipts match these filters" : "No Extracted Receipts Yet"}</h3>
          <p>${hasFilters ? "Try clearing your search, chat, topic, currency, or category filters." : "Run local receipt extraction on your vault to populate merchant totals and deep links."}</p>
          <div class="cmd-snippet"><code>${escapeHtml(cmd)}</code></div>
        </div>
      `;
      return;
    }

    listEl.innerHTML = `<div class="domain-card-grid">${items.map((it) => renderReceiptCardHtml(it)).join("")}</div>`;

    wireOpenChatButtons(listEl);
    wireOpenTopicButtons(listEl);
    wireReceiptLightbox(listEl);
  }

  async function loadReceiptsView() {
    const seq = ++receiptsLoadSeq;
    const listEl = $("#receipts-list");
    listEl.innerHTML = loadingMarkup("Loading receipts…");

    const q = $("#receipts-search").value.trim();
    const chatJid = $("#receipts-chat-filter").value;
    const topicId = $("#receipts-topic-filter").value;
    const currency = $("#receipts-currency-filter").value;
    const category = state.receiptsCategory;
    state.receiptsTopic = topicId;

    const params = new URLSearchParams({ limit: "200" });
    if (q) params.set("q", q);
    if (chatJid) params.set("chat_jid", chatJid);
    if (topicId) params.set("topic_id", topicId);
    if (currency) params.set("currency", currency);
    if (category) params.set("category", category);
    params.set("sort", state.receiptsSort);

    let data;
    try {
      data = await api(`/api/enrichments/receipts?${params}`);
    } catch (err) {
      if (seq !== receiptsLoadSeq) return;
      state.receiptsItems = [];
      renderReceiptsKpis([]);
      listEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load receipts: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== receiptsLoadSeq) return;

    const items = Array.isArray(data?.items) ? data.items : (Array.isArray(data?.receipts) ? data.receipts : []);
    state.receiptsItems = items;
    syncChatFilterOptions($("#receipts-chat-filter"), items, data?.chats || []);
    syncTopicFilterOptions($("#receipts-topic-filter"), data?.topics || []);
    state.receiptsTopic = $("#receipts-topic-filter").value;
    syncCurrencyFilterOptions($("#receipts-currency-filter"), items, data?.currencies || []);
    renderReceiptsKpis(items);
    const hasFilters = Boolean(q || chatJid || state.receiptsTopic || currency || category);
    renderReceiptsList(items, hasFilters);
  }

  function formatAgendaDateHeading(dayKey) {
    if (!dayKey || dayKey === "Undated") return "Undated";
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dayKey);
    if (!m) return dayKey;
    const dt = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
    if (Number.isNaN(dt.getTime())) return dayKey;
    return `${dayKey} · ${dt.toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })}`;
  }

  function renderActionsKpis(items, countsByKind) {
    const counts = { event: 0, task: 0, reminder: 0 };
    if (countsByKind && typeof countsByKind === "object") {
      counts.event = Number(countsByKind.event || 0);
      counts.task = Number(countsByKind.task || 0);
      counts.reminder = Number(countsByKind.reminder || 0);
    } else {
      for (const it of items) {
        const k = formatActionKindMeta(it.kind).key;
        counts[k] = (counts[k] || 0) + 1;
      }
    }
    const total = countsByKind && countsByKind.total !== undefined
      ? Number(countsByKind.total)
      : (counts.event + counts.task + counts.reminder || items.length);
    $("#kpi-actions-total").textContent = total.toLocaleString();
    $("#kpi-actions-events").textContent = counts.event.toLocaleString();
    $("#kpi-actions-tasks").textContent = counts.task.toLocaleString();
    $("#kpi-actions-reminders").textContent = counts.reminder.toLocaleString();
  }

  function renderActionsAgenda(items, hasFilters) {
    const listEl = $("#actions-list");
    if (!items.length) {
      const cmd = "wa-vault enrich --vault <dir> --scope thread --task actions";
      listEl.innerHTML = `
        <div class="domain-empty-state">
          <h3>${hasFilters ? "No actions match these filters" : "No Extracted Events or Tasks Yet"}</h3>
          <p>${hasFilters ? "Try clearing your search, chat, topic, or kind filters." : "Run local action extraction on your vault to view chronological events, tasks, and reminders."}</p>
          <div class="cmd-snippet"><code>${escapeHtml(cmd)}</code></div>
        </div>
      `;
      return;
    }

    const groups = new Map();
    for (const it of items) {
      const rawDate = String(it.due_or_start || "").trim();
      const match = /^(\d{4}-\d{2}-\d{2})/.exec(rawDate);
      const dayKey = match ? match[1] : "Undated";
      if (!groups.has(dayKey)) groups.set(dayKey, []);
      groups.get(dayKey).push(it);
    }
    const sortedKeys = Array.from(groups.keys()).sort((a, b) => {
      if (a === "Undated") return 1;
      if (b === "Undated") return -1;
      return state.actionsSort === "date_desc" ? b.localeCompare(a) : a.localeCompare(b);
    });

    listEl.innerHTML = `<div class="agenda-list">${sortedKeys.map((dayKey) => {
      const groupItems = groups.get(dayKey);
      const cardsHtml = groupItems.map((it) => renderActionCardHtml(it)).join("");
      return `
        <section class="agenda-group">
          <div class="agenda-date-header">
            <span>${escapeHtml(formatAgendaDateHeading(dayKey))}</span>
            <span class="muted small">${groupItems.length} item${groupItems.length === 1 ? "" : "s"}</span>
          </div>
          <div class="agenda-items">${cardsHtml}</div>
        </section>
      `;
    }).join("")}</div>`;

    wireOpenChatButtons(listEl);
    wireOpenTopicButtons(listEl);
  }

  async function loadActionsView() {
    const seq = ++actionsLoadSeq;
    const listEl = $("#actions-list");
    listEl.innerHTML = loadingMarkup("Loading actions…");

    const q = $("#actions-search").value.trim();
    const chatJid = $("#actions-chat-filter").value;
    const topicId = $("#actions-topic-filter").value;
    const kind = state.actionsKind;
    state.actionsTopic = topicId;

    const params = new URLSearchParams({ limit: "200" });
    if (kind) params.set("kind", kind);
    if (chatJid) params.set("chat_jid", chatJid);
    if (topicId) params.set("topic_id", topicId);
    if (q) params.set("q", q);
    params.set("sort", state.actionsSort);

    let data;
    try {
      data = await api(`/api/enrichments/actions?${params}`);
    } catch (err) {
      if (seq !== actionsLoadSeq) return;
      state.actionsItems = [];
      renderActionsKpis([], null);
      listEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load actions: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== actionsLoadSeq) return;

    const items = Array.isArray(data?.items) ? data.items : (Array.isArray(data?.actions) ? data.actions : []);
    state.actionsItems = items;
    state.actionsCounts = data?.counts_by_kind || null;
    syncChatFilterOptions($("#actions-chat-filter"), items, data?.chats || []);
    syncTopicFilterOptions($("#actions-topic-filter"), data?.topics || []);
    state.actionsTopic = $("#actions-topic-filter").value;
    renderActionsKpis(items, state.actionsCounts);
    const hasFilters = Boolean(kind || chatJid || state.actionsTopic || q);
    renderActionsAgenda(items, hasFilters);
  }

  let receiptsSearchDebounce = null;
  $("#receipts-search").addEventListener("input", () => {
    clearTimeout(receiptsSearchDebounce);
    receiptsSearchDebounce = setTimeout(loadReceiptsView, 180);
  });
  $("#receipts-chat-filter").addEventListener("change", loadReceiptsView);
  $("#receipts-topic-filter").addEventListener("change", () => {
    state.receiptsTopic = $("#receipts-topic-filter").value;
    loadReceiptsView();
  });
  $("#receipts-currency-filter").addEventListener("change", loadReceiptsView);
  $("#receipts-sort").addEventListener("change", () => {
    state.receiptsSort = $("#receipts-sort").value || "date_desc";
    loadReceiptsView();
  });
  $("#receipts-refresh-btn").addEventListener("click", loadReceiptsView);
  $$("#receipts-category-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.receiptsCategory = pill.dataset.category || "";
      $$("#receipts-category-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadReceiptsView();
    });
  });

  let actionsSearchDebounce = null;
  $("#actions-search").addEventListener("input", () => {
    clearTimeout(actionsSearchDebounce);
    actionsSearchDebounce = setTimeout(loadActionsView, 180);
  });
  $("#actions-chat-filter").addEventListener("change", loadActionsView);
  $("#actions-topic-filter").addEventListener("change", () => {
    state.actionsTopic = $("#actions-topic-filter").value;
    loadActionsView();
  });
  $("#actions-sort").addEventListener("change", () => {
    state.actionsSort = $("#actions-sort").value || "date_asc";
    loadActionsView();
  });
  $("#actions-refresh-btn").addEventListener("click", loadActionsView);
  $$("#actions-kind-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.actionsKind = pill.dataset.kind || "";
      $$("#actions-kind-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadActionsView();
    });
  });

  // =========================================================================
  // Part B Slice 3 Step 5: Topics & Chat Profiles Inspection View
  // =========================================================================
  function setTopicsMode(mode, opts = {}) {
    const nextMode = mode === "profiles" ? "profiles" : "topics";
    state.topicsMode = nextMode;
    state.activeTopicId = null;
    state.activeTopicDetail = null;
    state.activeTopicBriefingWindow = null;
    $("#topic-detail-pane").classList.add("hidden");
    $("#topic-detail-body").innerHTML = "";
    $("#topics-mode-pills").classList.remove("hidden");
    $$("#topics-mode-pills .pill").forEach((p) => {
      p.classList.toggle("active", (p.dataset.mode || "topics") === nextMode);
    });
    $("#topics-pane").classList.toggle("hidden", nextMode !== "topics");
    $("#profiles-pane").classList.toggle("hidden", nextMode !== "profiles");
    if (!opts.skipLoad) {
      loadTopicsSection();
    }
  }

  function closeTopicDetail(opts = {}) {
    topicDetailLoadSeq += 1;
    state.activeTopicId = null;
    state.activeTopicDetail = null;
    state.activeTopicBriefingWindow = null;
    $("#topic-detail-pane").classList.add("hidden");
    $("#topic-detail-body").innerHTML = "";
    $("#topics-mode-pills").classList.remove("hidden");
    if (!opts.skipReturn) {
      setTopicsMode(state.topicsMode || "topics", { skipLoad: Boolean(opts.skipLoad) });
    }
  }

  function loadTopicsSection() {
    if (state.activeTopicId && !$("#topic-detail-pane").classList.contains("hidden")) {
      return openTopicDetail(state.activeTopicId);
    }
    if (state.topicsMode === "profiles") {
      return loadProfilesView();
    }
    return loadTopicsView();
  }

  function renderTopicsKpis(items, data) {
    const countsByKind = data?.counts_by_kind;
    let totalTopics = items.length;
    if (data?.total_topics !== undefined && data?.total_topics !== null) {
      totalTopics = Number(data.total_topics || 0);
    } else if (data?.total !== undefined && data?.total !== null && !state.topicsKind && !$("#topics-search").value.trim()) {
      totalTopics = Number(data.total || 0);
    } else if (countsByKind && typeof countsByKind === "object") {
      totalTopics = countsByKind.total !== undefined
        ? Number(countsByKind.total || 0)
        : Object.entries(countsByKind).filter(([k]) => k !== "total").reduce((acc, [, v]) => acc + Number(v || 0), 0);
    }

    const multiCount = data?.multi_chat_count !== undefined && data?.multi_chat_count !== null
      ? Number(data.multi_chat_count || 0)
      : items.filter((t) => Array.isArray(t.chats) && t.chats.length > 1).length;

    let linkedCount = 0;
    if (data?.linked_chats_count !== undefined && data?.linked_chats_count !== null) {
      linkedCount = Number(data.linked_chats_count || 0);
    } else {
      const linkedSet = new Set();
      for (const t of items) {
        for (const ch of Array.isArray(t.chats) ? t.chats : []) {
          if (ch?.chat_jid) linkedSet.add(ch.chat_jid);
        }
      }
      linkedCount = linkedSet.size;
    }

    const profiledRaw = data?.profiled_chats ?? data?.profiled_count ?? data?.total_profiled ?? 0;
    $("#kpi-topics-total").textContent = totalTopics.toLocaleString();
    $("#kpi-topics-multi").textContent = multiCount.toLocaleString();
    $("#kpi-topics-linked").textContent = linkedCount.toLocaleString();
    $("#kpi-topics-profiled").textContent = Number(profiledRaw || 0).toLocaleString();
  }

  function renderTopicsList(items, hasFilters) {
    const listEl = $("#topics-list");
    if (!items.length) {
      const cmdProfile = "wa-vault enrich --vault <dir> --scope profile --active-days 60";
      const cmdTopics = "wa-vault enrich --vault <dir> --scope topics";
      listEl.innerHTML = `
        <div class="domain-empty-state">
          <h3>${hasFilters ? "No topics match these filters" : "No Topics Grouped Yet"}</h3>
          <p>${hasFilters ? "Try clearing your search or kind filter." : "Profile your active chats first, then run cross-chat topic clustering locally."}</p>
          <div class="cmd-snippet-stack">
            <div class="cmd-snippet"><code>${escapeHtml(cmdProfile)}</code></div>
            <div class="cmd-snippet"><code>${escapeHtml(cmdTopics)}</code></div>
          </div>
        </div>
      `;
      return;
    }

    listEl.innerHTML = `<div class="topics-card-grid">${items.map((t) => {
      const tid = String(t.topic_id || "").trim();
      const kindKey = String(t.kind || "other").trim().toLowerCase();
      const kindLabel = formatTopicKindLabel(kindKey);
      const titleText = t.name || tid || "Untitled Topic";
      const hasBriefing = Number(t.briefing_count || 0) > 0;
      const chats = Array.isArray(t.chats) ? t.chats : [];
      const chatsHtml = chats.length
        ? `<div class="topic-chats-list">${chats.map((ch) => {
            const chatName = ch.chat_name || ch.display_name || ch.chat_jid || "Chat";
            const relMeta = relevanceBadgeMeta(ch.relevance);
            const chAiAttr = aiTargetAttr(buildChatAiTarget(ch.chat_jid, chatName));
            return `
              <div class="topic-chat-row" ${chAiAttr}>
                <div class="topic-chat-info">
                  <span class="topic-chat-name" title="${escapeHtml(chatName)}">${escapeHtml(chatName)}</span>
                  ${ch.role ? `<span class="badge badge-topic-role">${escapeHtml(ch.role)}</span>` : ""}
                  ${relMeta ? `<span class="badge ${relMeta.cls}">${escapeHtml(relMeta.label)}</span>` : ""}
                </div>
                <div class="card-foot-actions">
                  ${ch.chat_jid ? `<button type="button" class="link-btn" data-open-chat="${escapeHtml(ch.chat_jid)}">Open chat ↗</button>` : ""}
                  ${chAiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
                </div>
              </div>
            `;
          }).join("")}</div>`
        : "";

      const topicAiAttr = aiTargetAttr(buildTopicAiTarget(t));
      return `
        <article class="topic-card" ${topicAiAttr}>
          <div class="topic-card-top">
            <h3 class="topic-name">${tid
              ? `<button type="button" class="topic-name-btn" data-open-topic="${escapeHtml(tid)}">${escapeHtml(titleText)}</button>`
              : escapeHtml(titleText)}</h3>
            <div class="topic-card-badges">
              ${hasBriefing ? `<span class="badge badge-briefing-ready">Briefing ready</span>` : ""}
              <span class="badge badge-topic-kind badge-topic-kind-${escapeHtml(kindKey)}">${escapeHtml(kindLabel)}</span>
            </div>
          </div>
          ${t.summary ? `<div class="topic-summary">${escapeHtml(t.summary)}</div>` : ""}
          ${renderEntityChips(t.entities)}
          ${t.rationale ? `<div class="topic-rationale muted small">${escapeHtml(t.rationale)}</div>` : ""}
          ${chatsHtml}
          ${tid ? `
            <div class="topic-card-foot">
              <button type="button" class="btn btn-sm btn-ghost" data-open-topic="${escapeHtml(tid)}">Open Workspace</button>
              <button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>
            </div>
          ` : ""}
        </article>
      `;
    }).join("")}</div>`;

    wireOpenChatButtons(listEl);
    wireOpenTopicButtons(listEl);
  }

  function extractBriefingSourceRefs(entry, chatNameByJid) {
    const rawRefs = Array.isArray(entry?.source_refs)
      ? entry.source_refs
      : (Array.isArray(entry?.refs) ? entry.refs : (Array.isArray(entry?.sources) ? entry.sources : []));
    const refs = [];
    for (const r of rawRefs) {
      if (!r || typeof r !== "object") continue;
      const cjid = String(r.chat_jid || "").trim();
      const sid = String(r.stanza_id || "").trim();
      if (!cjid && !sid) continue;
      const cname = String(r.chat_name || (cjid && chatNameByJid.get(cjid)) || cjid || "Chat").trim();
      refs.push({ chat_jid: cjid, chat_name: cname, stanza_id: sid });
    }
    if (!refs.length && entry?.chat_jid) {
      const cjid = String(entry.chat_jid).trim();
      const sid = String(entry.stanza_id || "").trim();
      const cname = String(entry.chat_name || chatNameByJid.get(cjid) || cjid || "Chat").trim();
      refs.push({ chat_jid: cjid, chat_name: cname, stanza_id: sid });
    }
    return refs;
  }

  function renderBriefingRefChipsHtml(refs) {
    if (!refs.length) return "";
    return `<span class="briefing-ref-chips">${refs.map((ref) => {
      if (!ref.chat_jid) return `<span class="meta-chip">${escapeHtml(ref.chat_name)}</span>`;
      const refTarget = ref.stanza_id
        ? {
            target_type: "message",
            target_key: `${ref.chat_jid}:${ref.stanza_id}`,
            label: `Message in ${ref.chat_name || ref.chat_jid}`,
            chat_jid: ref.chat_jid,
            stanza_id: ref.stanza_id,
          }
        : buildChatAiTarget(ref.chat_jid, ref.chat_name);
      return `<button type="button" class="source-chip-btn" data-open-chat="${escapeHtml(ref.chat_jid)}" data-stanza="${escapeHtml(ref.stanza_id || "")}" ${aiTargetAttr(refTarget)}>${escapeHtml(ref.chat_name)} · Jump</button>`;
    }).join("")}</span>`;
  }

  function renderBriefingTextListHtml(title, items, chatNameByJid, opts = {}) {
    if (!Array.isArray(items) || !items.length) return "";
    const buildItemTarget = typeof opts.buildItemTarget === "function" ? opts.buildItemTarget : null;
    const rowsHtml = items.map((it, idx) => {
      let txt = "";
      let refs = [];
      if (typeof it === "string") {
        txt = it.trim();
      } else if (it && typeof it === "object") {
        txt = String(it.text || it.summary || it.decision || it.question || it.title || "").trim();
        refs = extractBriefingSourceRefs(it, chatNameByJid);
      }
      if (!txt) return "";
      const itemAiAttr = aiTargetAttr(buildItemTarget ? buildItemTarget(txt, refs, idx) : null);
      const aiBtn = itemAiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : "";
      return `<li class="minutes-bullet-item minutes-selectable-item" ${itemAiAttr}><span class="minutes-item-text">${escapeHtml(txt)}${renderBriefingRefChipsHtml(refs)}</span>${aiBtn}</li>`;
    }).filter(Boolean).join("");
    if (!rowsHtml) return "";
    return `<div class="minutes-subhead">${escapeHtml(title)}</div><ul class="minutes-bullets">${rowsHtml}</ul>`;
  }

  function renderTopicBriefingSectionHtml(briefings, chatNameByJid, topicId = "", title = "") {
    if (!briefings.length) {
      const cmd = "wa-vault enrich --scope briefings";
      return `
        <section class="topic-detail-section card">
          <div class="topic-section-head">
            <h2>Cross-Chat Briefing</h2>
          </div>
          <div class="domain-empty-state">
            <h3>No Cross-Chat Briefing Yet</h3>
            <p>Generate a cross-chat briefing to unify chronological updates, decisions, and open questions across linked chats.</p>
            <div class="cmd-snippet">
              <code>${escapeHtml(cmd)}</code>
              <button type="button" class="btn btn-sm btn-ghost" data-copy-cmd="${escapeHtml(cmd)}">Copy</button>
            </div>
          </div>
        </section>
      `;
    }

    const normalized = briefings.map((b, idx) => {
      const parsed = parseEnrichEntryData(b);
      const wkey = String(parsed.window_key || parsed.window || parsed.key || `window-${idx + 1}`);
      return { ...parsed, _windowKey: wkey };
    });

    const activeWinKey = normalized.some((b) => b._windowKey === state.activeTopicBriefingWindow)
      ? state.activeTopicBriefingWindow
      : normalized[0]._windowKey;
    state.activeTopicBriefingWindow = activeWinKey;
    const active = normalized.find((b) => b._windowKey === activeWinKey) || normalized[0];

    const selectorHtml = normalized.length > 1
      ? `<select id="topic-briefing-window-select" class="compact-select">${normalized.map((b) =>
          `<option value="${escapeHtml(b._windowKey)}"${b._windowKey === activeWinKey ? " selected" : ""}>${escapeHtml(b._windowKey)}</option>`
        ).join("")}</select>`
      : (active._windowKey ? `<span class="badge-chat">Window: ${escapeHtml(active._windowKey)}</span>` : "");

    const briefingLabelByKey = {
      summary: "Summary",
      key_updates: "Key Update",
      decisions: "Decision",
      open_questions: "Open Question",
    };
    const buildBriefingSubTarget = (sectionKey, idx, snippet) => {
      const tid = String(topicId || "").trim();
      if (!tid) return null;
      return {
        target_type: "briefing",
        target_key: `${tid}|${active._windowKey}|${sectionKey}|${idx}`,
        label: `${briefingLabelByKey[sectionKey] || sectionKey}: ${String(snippet || "").slice(0, 60)}`,
        window_key: active._windowKey || null,
      };
    };

    const summaryText = String(active.summary || active.executive_summary || active.text || "").trim();
    const summaryLines = summaryText ? summaryText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : [];
    const summaryHtml = summaryLines.length
      ? `<div class="topic-briefing-summary">${summaryLines.map((line, idx) => {
          const sAttr = aiTargetAttr(buildBriefingSubTarget("summary", idx, line));
          return `<div class="minutes-summary-item minutes-selectable-item" ${sAttr}><span class="minutes-item-text">${escapeHtml(line)}</span>${sAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}</div>`;
        }).join("")}</div>`
      : "";
    const rawUpdates = Array.isArray(active.key_updates) ? active.key_updates : [];
    const sortedUpdates = rawUpdates
      .map((u, idx) => ({ u, idx, date: String((typeof u === "object" && u ? (u.date || u.when || u.day) : "") || "").trim() }))
      .sort((a, b) => {
        if (a.date && b.date) {
          const cmp = a.date.localeCompare(b.date);
          if (cmp !== 0) return cmp;
        } else if (a.date && !b.date) {
          return -1;
        } else if (!a.date && b.date) {
          return 1;
        }
        return a.idx - b.idx;
      });

    const updatesHtml = sortedUpdates.length
      ? `
        <div class="minutes-subhead">Key Updates</div>
        <div class="briefing-updates-list">
          ${sortedUpdates.map(({ u, idx: origIdx, date }) => {
            const text = typeof u === "string"
              ? u.trim()
              : String(u?.text || u?.summary || u?.update || "").trim();
            if (!text && !date) return "";
            const refs = typeof u === "object" && u ? extractBriefingSourceRefs(u, chatNameByJid) : [];
            const uAttr = aiTargetAttr(buildBriefingSubTarget("key_updates", origIdx, text || date));
            return `
              <div class="briefing-update-item minutes-selectable-item" ${uAttr}>
                ${date ? `<span class="briefing-update-date">${escapeHtml(date)}</span>` : ""}
                <div class="briefing-update-body minutes-item-text">
                  <span>${escapeHtml(text)}</span>
                  ${renderBriefingRefChipsHtml(refs)}
                </div>
                ${uAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
              </div>
            `;
          }).filter(Boolean).join("")}
        </div>
      `
      : "";

    const decisionsHtml = renderBriefingTextListHtml("Decisions", active.decisions, chatNameByJid, {
      buildItemTarget: (txt, _refs, idx) => buildBriefingSubTarget("decisions", idx, txt),
    });
    const questionsHtml = renderBriefingTextListHtml("Open Questions", active.open_questions, chatNameByJid, {
      buildItemTarget: (txt, _refs, idx) => buildBriefingSubTarget("open_questions", idx, txt),
    });
    const hasContent = Boolean(active.title || summaryHtml || updatesHtml || decisionsHtml || questionsHtml);

    const briefingAiAttr = aiTargetAttr(buildBriefingAiTarget(topicId, title, active._windowKey));
    return `
      <section class="topic-detail-section card" ${briefingAiAttr}>
        <div class="topic-section-head">
          <h2>Cross-Chat Briefing</h2>
          <div class="topic-section-tools">
            ${renderTierPillHtml(active)}
            ${selectorHtml}
            ${briefingAiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
          </div>
        </div>
        ${active.title ? `<div class="minutes-title">${escapeHtml(active.title)}</div>` : ""}
        ${summaryHtml}
        ${updatesHtml}
        ${decisionsHtml}
        ${questionsHtml}
        ${!hasContent ? `<div class="muted small">Briefing entry contains no structured details for this window.</div>` : ""}
      </section>
    `;
  }

  function renderTopicDetailBody(data, fallbackTopicId) {
    const bodyEl = $("#topic-detail-body");
    const topic = data?.topic && typeof data.topic === "object" ? data.topic : (data || {});
    const topicId = String(topic.topic_id || fallbackTopicId || "").trim();
    const title = String(topic.name || topicId || "Topic Workspace");
    const kindKey = String(topic.kind || "other").trim().toLowerCase();
    const kindLabel = formatTopicKindLabel(kindKey);
    const chats = Array.isArray(topic.chats)
      ? topic.chats
      : (Array.isArray(data?.chats) ? data.chats : []);
    const chatNameByJid = new Map();
    for (const c of state.allChats) {
      if (c?.chat_jid) chatNameByJid.set(c.chat_jid, c.display_name || c.chat_jid);
    }
    for (const ch of chats) {
      if (ch?.chat_jid) {
        chatNameByJid.set(ch.chat_jid, ch.chat_name || ch.display_name || chatNameByJid.get(ch.chat_jid) || ch.chat_jid);
      }
    }

    const linkedChatPillsHtml = chats.length
      ? `<div class="topic-detail-chats-row">${chats.map((ch) => {
          const cname = ch.chat_name || ch.display_name || ch.chat_jid || "Chat";
          const roleHtml = ch.role ? `<span class="topic-chat-pill-role">${escapeHtml(ch.role)}</span>` : "";
          if (!ch.chat_jid) {
            return `<span class="topic-chat-pill topic-chat-pill-static">${escapeHtml(cname)}${roleHtml}</span>`;
          }
          return `<button type="button" class="topic-chat-pill" data-open-chat="${escapeHtml(ch.chat_jid)}" title="Open chat ${escapeHtml(cname)}" ${aiTargetAttr(buildChatAiTarget(ch.chat_jid, cname))}>${escapeHtml(cname)}${roleHtml}</button>`;
        }).join("")}</div>`
      : "";

    const headerAiAttr = aiTargetAttr(buildTopicAiTarget({ ...topic, topic_id: topicId, name: title }));
    const headerHtml = `
      <section class="topic-detail-header card" ${headerAiAttr}>
        <div class="topic-detail-header-top">
          <h2 class="topic-detail-title">${escapeHtml(title)}</h2>
          <div class="topic-section-tools">
            <span class="badge badge-topic-kind badge-topic-kind-${escapeHtml(kindKey)}">${escapeHtml(kindLabel)}</span>
            ${headerAiAttr ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
          </div>
        </div>
        ${topic.summary ? `<div class="topic-detail-summary">${escapeHtml(topic.summary)}</div>` : ""}
        ${renderEntityChips(topic.entities)}
        ${topic.rationale ? `<div class="topic-rationale muted small">${escapeHtml(topic.rationale)}</div>` : ""}
        ${linkedChatPillsHtml}
      </section>
    `;

    const briefings = Array.isArray(data?.briefings)
      ? data.briefings
      : (Array.isArray(topic.briefings) ? topic.briefings : []);
    const briefingHtml = renderTopicBriefingSectionHtml(briefings, chatNameByJid, topicId, title);

    const actions = Array.isArray(data?.actions)
      ? data.actions
      : (Array.isArray(data?.actions?.items)
          ? data.actions.items
          : (Array.isArray(topic.actions) ? topic.actions : []));
    const actionsHtml = `
      <section class="topic-detail-section">
        <div class="topic-section-head">
          <h2>Cross-Chat Actions &amp; Events</h2>
          <span class="badge-chat">${actions.length.toLocaleString()}</span>
        </div>
        ${actions.length
          ? `<div class="topic-detail-actions-grid">${actions.map((it) => renderActionCardHtml(it, { showTopicChips: false, chatNameByJid })).join("")}</div>`
          : `<div class="topic-section-empty muted small">No extracted actions or events linked to this topic yet.</div>`}
      </section>
    `;

    const receipts = Array.isArray(data?.receipts)
      ? data.receipts
      : (Array.isArray(data?.receipts?.items)
          ? data.receipts.items
          : (Array.isArray(topic.receipts) ? topic.receipts : []));
    const receiptsHtml = `
      <section class="topic-detail-section">
        <div class="topic-section-head">
          <h2>Cross-Chat Receipts &amp; Payments</h2>
          <span class="badge-chat">${receipts.length.toLocaleString()}</span>
        </div>
        ${receipts.length
          ? `<div class="domain-card-grid">${receipts.map((it) => renderReceiptCardHtml(it, { showTopicChips: false, chatNameByJid })).join("")}</div>`
          : `<div class="topic-section-empty muted small">No extracted receipts or payments linked to this topic yet.</div>`}
      </section>
    `;

    bodyEl.innerHTML = headerHtml + briefingHtml + actionsHtml + receiptsHtml;

    const winSel = bodyEl.querySelector("#topic-briefing-window-select");
    if (winSel) {
      winSel.addEventListener("change", () => {
        state.activeTopicBriefingWindow = winSel.value;
        renderTopicDetailBody(state.activeTopicDetail, topicId);
      });
    }
    wireCopyCommandButtons(bodyEl);
    wireOpenChatButtons(bodyEl);
    wireReceiptLightbox(bodyEl);
  }

  async function openTopicDetail(topicId) {
    const tid = String(topicId || "").trim();
    if (!tid) return;
    const seq = ++topicDetailLoadSeq;
    state.activeTopicId = tid;
    state.activeTopicDetail = null;
    state.activeTopicBriefingWindow = null;

    if (state.view !== "topics") {
      switchView("topics", { skipLoad: true });
    }
    $("#topics-pane").classList.add("hidden");
    $("#profiles-pane").classList.add("hidden");
    $("#topics-mode-pills").classList.add("hidden");
    $("#topic-detail-pane").classList.remove("hidden");

    const bodyEl = $("#topic-detail-body");
    bodyEl.innerHTML = loadingMarkup("Loading topic workspace…");

    let data;
    try {
      data = await api(`/api/enrichments/topics/${encodeURIComponent(tid)}`);
    } catch (err) {
      if (seq !== topicDetailLoadSeq) return;
      bodyEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load topic workspace: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== topicDetailLoadSeq) return;

    state.activeTopicDetail = data;
    renderTopicDetailBody(data, tid);
  }

  async function loadTopicsView() {
    const seq = ++topicsLoadSeq;
    const listEl = $("#topics-list");
    listEl.innerHTML = loadingMarkup("Loading topics…");

    const q = $("#topics-search").value.trim();
    const kind = state.topicsKind;

    const params = new URLSearchParams({ limit: "200" });
    params.set("kind", kind);
    params.set("q", q);
    params.set("sort", state.topicsSort);

    let data;
    try {
      data = await api(`/api/enrichments/topics?${params}`);
    } catch (err) {
      if (seq !== topicsLoadSeq) return;
      state.topicsItems = [];
      state.topicsCounts = null;
      renderTopicsKpis([], null);
      renderFilterPillCounts("#topics-kind-pills", "kind", TOPIC_KIND_LABELS, null);
      listEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load topics: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== topicsLoadSeq) return;

    const items = Array.isArray(data?.items) ? data.items : (Array.isArray(data?.topics) ? data.topics : []);
    state.topicsItems = items;
    state.topicsCounts = data?.counts_by_kind || null;
    renderFilterPillCounts("#topics-kind-pills", "kind", TOPIC_KIND_LABELS, state.topicsCounts);
    renderTopicsKpis(items, data);
    const hasFilters = Boolean(kind || q);
    renderTopicsList(items, hasFilters);
  }

  function renderProfilesKpis(items, countsByRel) {
    const counts = { high: 0, medium: 0, low: 0, noise: 0 };
    if (countsByRel && typeof countsByRel === "object") {
      counts.high = Number(countsByRel.high || 0);
      counts.medium = Number(countsByRel.medium || 0);
      counts.low = Number(countsByRel.low || 0);
      counts.noise = Number(countsByRel.noise || 0);
    } else {
      for (const it of items) {
        const k = String(it.relevance || "").trim().toLowerCase();
        if (k in counts) counts[k] += 1;
      }
    }
    $("#kpi-profiles-high").textContent = counts.high.toLocaleString();
    $("#kpi-profiles-medium").textContent = counts.medium.toLocaleString();
    $("#kpi-profiles-low").textContent = counts.low.toLocaleString();
    $("#kpi-profiles-noise").textContent = counts.noise.toLocaleString();
  }

  function formatProfileMetaLine(item) {
    const stats = item?.stats && typeof item.stats === "object" ? item.stats : item;
    if (!stats) return "";
    const parts = [];
    const meRatio = stats.me_ratio;
    const workRatio = stats.work_hours_ratio;
    const wkndRatio = stats.weekend_ratio;
    const bursts = stats.burst_count;
    if (meRatio !== undefined && meRatio !== null && Number.isFinite(Number(meRatio))) {
      parts.push(`Me: ${Math.round(Number(meRatio) * 100)}%`);
    }
    if (workRatio !== undefined && workRatio !== null && Number.isFinite(Number(workRatio))) {
      parts.push(`Work hrs: ${Math.round(Number(workRatio) * 100)}%`);
    }
    if (wkndRatio !== undefined && wkndRatio !== null && Number.isFinite(Number(wkndRatio))) {
      parts.push(`Wknd: ${Math.round(Number(wkndRatio) * 100)}%`);
    }
    if (bursts !== undefined && bursts !== null && Number.isFinite(Number(bursts))) {
      const b = Math.round(Number(bursts));
      parts.push(`${b.toLocaleString()} burst${b === 1 ? "" : "s"}`);
    }
    return parts.join(" · ");
  }

  function renderProfilesList(items, hasFilters) {
    const listEl = $("#profiles-list");
    if (!items.length) {
      const cmd = "wa-vault enrich --vault <dir> --scope profile --active-days 60";
      listEl.innerHTML = `
        <div class="domain-empty-state">
          <h3>${hasFilters ? "No chat profiles match these filters" : "No Chat Profiles Generated Yet"}</h3>
          <p>${hasFilters ? "Try clearing your search, relevance, or category filters." : "Run local Stage 1 chat profiling on active chats to score relevance and summarize context."}</p>
          <div class="cmd-snippet"><code>${escapeHtml(cmd)}</code></div>
        </div>
      `;
      return;
    }

    listEl.innerHTML = `<div class="topics-card-grid">${items.map((item, idx) => {
      const chatName = item.chat_name || item.display_name || item.chat_jid || "Chat";
      const relMeta = relevanceBadgeMeta(item.relevance);
      const catLabel = formatProfileCategoryLabel(item.category);
      const metaLine = formatProfileMetaLine(item);
      const topics = Array.isArray(item.topics) ? item.topics : [];
      const topicChips = topics
        .map((tp) => {
          if (typeof tp === "string") {
            const name = tp.trim();
            return name ? { topicId: "", name } : null;
          }
          if (!tp || typeof tp !== "object") return null;
          const topicId = String(tp.topic_id || "").trim();
          const name = String(tp.name || tp.topic_name || topicId || "").trim();
          return name ? { topicId, name } : null;
        })
        .filter(Boolean);

      const topicChipsHtml = topicChips.length
        ? `<div class="profile-topics-row">${topicChips.map((c) => {
            const chipAiAttr = c.topicId
              ? aiTargetAttr({ target_type: "topic", target_key: c.topicId, label: `Topic: ${c.name}` })
              : "";
            return `<button type="button" class="topic-link-chip" data-jump-topic="${escapeHtml(c.name)}"${c.topicId ? ` data-topic-id="${escapeHtml(c.topicId)}"` : ""} ${chipAiAttr}>${escapeHtml(c.name)}</button>`;
          }).join("")}</div>`
        : "";

      const profAiAttr = aiTargetAttr(buildProfileAiTarget(item));
      return `
        <article class="profile-card" ${profAiAttr}>
          <div class="profile-card-top">
            <h3 class="profile-chat-name" title="${escapeHtml(chatName)}">${escapeHtml(chatName)}</h3>
            <div class="profile-badges">
              ${relMeta ? `<span class="badge ${relMeta.cls}">${escapeHtml(relMeta.label)}</span>` : ""}
              ${catLabel ? `<span class="badge badge-profile-category">${escapeHtml(catLabel)}</span>` : ""}
              ${renderTierPillHtml(item)}
            </div>
          </div>
          ${item.summary ? `<div class="profile-summary">${escapeHtml(item.summary)}</div>` : ""}
          ${renderEntityChips(item.entities)}
          ${metaLine ? `<div class="profile-meta-line muted small">${escapeHtml(metaLine)}</div>` : ""}
          ${topicChipsHtml}
          ${item.rationale ? `<div class="profile-rationale muted small">${escapeHtml(item.rationale)}</div>` : ""}
          <div class="profile-card-foot">
            <span class="muted small">${escapeHtml(item.chat_jid || "")}</span>
            <div class="card-foot-actions">
              ${item.chat_jid ? `<button type="button" class="link-btn" data-open-chat="${escapeHtml(item.chat_jid)}">Open chat ↗</button>` : ""}
              ${item.chat_jid ? `<button type="button" class="card-ai-btn" title="Ask AI &amp; Notes">AI</button>` : ""}
            </div>
          </div>
        </article>
      `;
    }).join("")}</div>`;

    wireOpenChatButtons(listEl);
    listEl.querySelectorAll("[data-jump-topic]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const topicId = (btn.dataset.topicId || "").trim();
        if (topicId) {
          openTopicDetail(topicId);
          return;
        }
        const topicName = btn.dataset.jumpTopic || "";
        state.topicsKind = "";
        $$("#topics-kind-pills .pill").forEach((p) => p.classList.toggle("active", (p.dataset.kind || "") === ""));
        $("#topics-search").value = topicName;
        setTopicsMode("topics");
      });
    });
  }

  async function loadProfilesView() {
    const seq = ++profilesLoadSeq;
    const listEl = $("#profiles-list");
    listEl.innerHTML = loadingMarkup("Loading chat profiles…");

    const q = $("#profiles-search").value.trim();
    const category = $("#profiles-category-filter").value;
    const relevance = state.profilesRelevance;

    const params = new URLSearchParams({ limit: "300" });
    params.set("relevance", relevance);
    params.set("category", category);
    params.set("q", q);
    params.set("sort", state.profilesSort);

    let data;
    try {
      data = await api(`/api/enrichments/profiles?${params}`);
    } catch (err) {
      if (seq !== profilesLoadSeq) return;
      state.profilesItems = [];
      state.profilesCounts = null;
      renderProfilesKpis([], null);
      renderFilterPillCounts("#profiles-relevance-pills", "relevance", PROFILE_RELEVANCE_LABELS, null);
      listEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load chat profiles: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== profilesLoadSeq) return;

    const items = Array.isArray(data?.items) ? data.items : (Array.isArray(data?.profiles) ? data.profiles : []);
    state.profilesItems = items;
    state.profilesCounts = data?.counts_by_relevance || null;
    renderFilterPillCounts("#profiles-relevance-pills", "relevance", PROFILE_RELEVANCE_LABELS, state.profilesCounts);
    renderProfilesKpis(items, state.profilesCounts);
    const hasFilters = Boolean(relevance || category || q);
    renderProfilesList(items, hasFilters);
  }

  $("#topics-refresh-btn").addEventListener("click", loadTopicsSection);
  $("#topic-detail-back-btn").addEventListener("click", () => closeTopicDetail());
  $$("#topics-mode-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      setTopicsMode(pill.dataset.mode || "topics");
    });
  });

  let topicsSearchDebounce = null;
  $("#topics-search").addEventListener("input", () => {
    clearTimeout(topicsSearchDebounce);
    topicsSearchDebounce = setTimeout(loadTopicsView, 180);
  });
  $("#topics-sort").addEventListener("change", () => {
    state.topicsSort = $("#topics-sort").value || "default";
    loadTopicsView();
  });
  $$("#topics-kind-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.topicsKind = pill.dataset.kind || "";
      $$("#topics-kind-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadTopicsView();
    });
  });

  let profilesSearchDebounce = null;
  $("#profiles-search").addEventListener("input", () => {
    clearTimeout(profilesSearchDebounce);
    profilesSearchDebounce = setTimeout(loadProfilesView, 180);
  });
  $("#profiles-category-filter").addEventListener("change", loadProfilesView);
  $("#profiles-sort").addEventListener("change", () => {
    state.profilesSort = $("#profiles-sort").value || "default";
    loadProfilesView();
  });
  $$("#profiles-relevance-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.profilesRelevance = pill.dataset.relevance || "";
      $$("#profiles-relevance-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      loadProfilesView();
    });
  });

  // People Gallery View (Apple Photos SSOT)
  let peopleLoadSeq = 0;
  let personMediaLoadSeq = 0;

  function _normalizePersonUuids(input) {
    const arr = Array.isArray(input) ? input : (input ? [input] : []);
    return Array.from(new Set(arr.map((u) => String(u || "").trim()).filter(Boolean)));
  }

  function personCountForMediaType(person, mediaType = state.peopleMediaType) {
    if (!person || typeof person !== "object") return 0;
    if (mediaType === "video") return Number(person.matched_video_count || 0);
    if (mediaType === "photo") return Number(person.matched_image_count || 0);
    return Number(person.matched_photo_count || 0);
  }

  function _peopleSelectionKey(
    uuids,
    matchMode = state.peopleMatchMode,
    mediaType = state.peopleMediaType,
  ) {
    return `${_normalizePersonUuids(uuids).join(",")}|${matchMode}|${mediaType}`;
  }

  function syncPeopleControlsUi() {
    const selected = new Set(state.activePersonUuids);
    const byUuid = new Map((state.syncedPeople || []).map((p) => [p.person_uuid, p]));
    $$("#people-list .people-chip").forEach((el) => {
      const puuid = el.dataset.personUuid;
      const isAct = selected.has(puuid);
      el.classList.toggle("active", isAct);
      el.setAttribute("aria-pressed", isAct ? "true" : "false");
      const person = byUuid.get(puuid);
      if (person) {
        const cnt = personCountForMediaType(person, state.peopleMediaType);
        const cntEl = el.querySelector(".people-chip-count");
        if (cntEl) cntEl.textContent = cnt.toLocaleString();
        el.classList.toggle("people-chip-zero", cnt === 0 && state.peopleMediaType !== "all");
      }
    });
    $$("[data-people-media]").forEach((btn) => {
      const isAct = (btn.dataset.peopleMedia || "all") === state.peopleMediaType;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-pressed", isAct ? "true" : "false");
    });
    const multiWrap = $("#people-multi-controls");
    if (multiWrap) multiWrap.classList.toggle("hidden", state.activePersonUuids.length < 2);
    const starBtn = $("#people-active-star-btn");
    if (starBtn) {
      if (state.activePersonUuids.length === 1) {
        const activePerson = byUuid.get(state.activePersonUuids[0]);
        const isPrio = Boolean(activePerson?.is_priority);
        starBtn.classList.remove("hidden");
        starBtn.classList.toggle("is-priority", isPrio);
        starBtn.setAttribute("aria-pressed", isPrio ? "true" : "false");
        starBtn.title = isPrio ? "Remove ★ priority" : "Mark as ★ priority person";
      } else {
        starBtn.classList.add("hidden");
      }
    }
    const allBtn = $("#people-match-all");
    const anyBtn = $("#people-match-any");
    if (allBtn) {
      const isAll = state.peopleMatchMode !== "any";
      allBtn.classList.toggle("active", isAll);
      allBtn.setAttribute("aria-pressed", isAll ? "true" : "false");
    }
    if (anyBtn) {
      const isAny = state.peopleMatchMode === "any";
      anyBtn.classList.toggle("active", isAny);
      anyBtn.setAttribute("aria-pressed", isAny ? "true" : "false");
    }
  }

  function openPersonGallery(personUuid) {
    const puuid = String(personUuid || "").trim();
    if (!puuid) return;
    if (state.view !== "people") {
      switchView("people", { personUuid: puuid });
    } else {
      state.activePersonUuids = [puuid];
      syncPeopleControlsUi();
      loadPersonMedia(state.activePersonUuids, false);
    }
  }

  function sortSyncedPeoplePriorityFirst(people) {
    return [...(people || [])].sort((a, b) => {
      const pa = a?.is_priority ? 1 : 0;
      const pb = b?.is_priority ? 1 : 0;
      if (pb !== pa) return pb - pa;
      const ca = Number(a?.matched_photo_count || 0);
      const cb = Number(b?.matched_photo_count || 0);
      if (cb !== ca) return cb - ca;
      return String(a?.display_name || "").localeCompare(String(b?.display_name || ""));
    });
  }

  async function togglePersonPriority(personUuid) {
    const puuid = String(personUuid || "").trim();
    if (!puuid) return;
    const person = state.syncedPeople.find((p) => p.person_uuid === puuid);
    const nextPriority = !Boolean(person?.is_priority);
    try {
      const res = await api(`/api/people/${encodeURIComponent(puuid)}/priority${vaultQueryParam("?")}`, {
        method: "POST",
        body: JSON.stringify({ is_priority: nextPriority }),
      });
      const confirmed = Boolean(res?.is_priority ?? nextPriority);
      state.syncedPeople = sortSyncedPeoplePriorityFirst(
        state.syncedPeople.map((p) => (p.person_uuid === puuid ? { ...p, is_priority: confirmed } : p)),
      );
      state.mediaLoaded = false;
      renderPeopleList(state.syncedPeople);
      if (!$("#priority-people-modal").classList.contains("hidden")) {
        renderPriorityPeopleModal();
      }
      if (state.view === "media") {
        loadMediaGallery({ preserveScroll: true });
      }
      showToast(confirmed ? "Marked as ★ Priority person" : "Removed ★ Priority");
    } catch (err) {
      showToast(`Failed to update priority: ${err.message}`);
    }
  }

  function renderPeopleList(people) {
    const listEl = $("#people-list");
    const galleryWrap = $("#people-gallery-wrap");
    if (!people.length) {
      state.activePersonUuids = [];
      galleryWrap.classList.add("hidden");
      listEl.innerHTML = `
        <div class="domain-empty-state">
          <h3>No People Synced Yet</h3>
          <p>Sync named people from Apple Photos in <strong>AI → Sync People from Photos</strong> to browse matched WhatsApp photos &amp; videos here.</p>
          <div style="margin-top:12px">
            <button type="button" class="btn btn-primary btn-sm" data-open-ai-sync>Open AI → Sync People from Photos</button>
          </div>
        </div>
      `;
      const goBtn = listEl.querySelector("[data-open-ai-sync]");
      if (goBtn) {
        goBtn.addEventListener("click", () => switchView("ai"));
      }
      return;
    }

    const selected = new Set(state.activePersonUuids);
    listEl.innerHTML = people.map((p) => {
      const isAct = selected.has(p.person_uuid);
      const isPrio = Boolean(p.is_priority);
      const active = isAct ? " active" : "";
      const rawCount = personCountForMediaType(p, state.peopleMediaType);
      const zeroCls = rawCount === 0 && state.peopleMediaType !== "all" ? " people-chip-zero" : "";
      const count = rawCount.toLocaleString();
      return `
        <div class="people-chip${active}${zeroCls}" role="button" tabindex="0" data-person-uuid="${escapeHtml(p.person_uuid)}" aria-pressed="${isAct ? "true" : "false"}">
          <button type="button" class="people-chip-star${isPrio ? " is-priority" : ""}" data-person-star="${escapeHtml(p.person_uuid)}" title="${isPrio ? "Remove ★ priority" : "Mark as ★ priority person"}" aria-pressed="${isPrio ? "true" : "false"}">★</button>
          <span class="people-chip-name">${escapeHtml(p.display_name)}</span>
          <span class="people-chip-count">${count}</span>
        </div>
      `;
    }).join("");

    listEl.querySelectorAll("[data-person-star]").forEach((starBtn) => {
      starBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        togglePersonPriority(starBtn.dataset.personStar);
      });
    });
    listEl.querySelectorAll("[data-person-uuid]").forEach((chip) => {
      chip.addEventListener("click", () => togglePersonSelection(chip.dataset.personUuid));
      chip.addEventListener("keydown", (ev) => {
        if (ev.target !== chip) return;
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          togglePersonSelection(chip.dataset.personUuid);
        }
      });
    });
    syncPeopleControlsUi();
  }

  function togglePersonSelection(personUuid) {
    const puuid = String(personUuid || "").trim();
    if (!puuid) return;
    const idx = state.activePersonUuids.indexOf(puuid);
    if (idx >= 0) {
      state.activePersonUuids = state.activePersonUuids.filter((u) => u !== puuid);
    } else {
      state.activePersonUuids = [...state.activePersonUuids, puuid];
    }
    syncPeopleControlsUi();
    loadPersonMedia(state.activePersonUuids, false);
  }

  function renderPersonMediaGrid(selectedPeople) {
    const galleryWrap = $("#people-gallery-wrap");
    const titleEl = $("#people-selected-title");
    const countEl = $("#people-selected-count");
    const gridEl = $("#people-media-grid");
    const moreWrap = $("#people-load-more-wrap");

    galleryWrap.classList.remove("hidden");
    const peopleArr = Array.isArray(selectedPeople) ? selectedPeople : (selectedPeople ? [selectedPeople] : []);
    const names = peopleArr.map((p) => (p && p.display_name) || "Person");
    const sep = state.peopleMatchMode === "any" ? " / " : " + ";
    const label = names.length ? names.join(sep) : "Person";
    const mediaType = state.peopleMediaType;
    const totalNum = Number(state.personMediaTotal || 0);
    const unitSing = mediaType === "video" ? "video" : (mediaType === "photo" ? "photo" : "item");
    const unitPlur = `${unitSing}s`;
    titleEl.textContent = label;
    countEl.textContent = `${totalNum.toLocaleString()} matched ${totalNum === 1 ? unitSing : unitPlur}`;

    if (!state.personMediaItems.length) {
      let emptyMsg;
      if (names.length >= 2 && state.peopleMatchMode !== "any") {
        emptyMsg = `No matched WhatsApp ${unitPlur} found containing all of ${escapeHtml(names.join(", "))} together.`;
      } else if (names.length >= 2) {
        emptyMsg = `No matched WhatsApp ${unitPlur} found for any of ${escapeHtml(names.join(", "))} yet.`;
      } else {
        emptyMsg = `No matched WhatsApp ${unitPlur} found for ${escapeHtml(label)} yet.`;
      }
      gridEl.innerHTML = `<div class="muted small" style="padding:20px 0">${emptyMsg}</div>`;
      moreWrap.classList.add("hidden");
      return;
    }

    const lbItems = state.personMediaItems.map((it) => {
      const isVid = isVideoMediaItem(it);
      return {
        src: mediaUrlFor(it.sha256),
        caption: it.caption || "",
        stanzaId: it.stanza_id || null,
        sha256: it.sha256,
        chatJid: it.chat_jid || null,
        mentions: null,
        mime: it.mime || "",
        msgType: it.msg_type ?? null,
        poster: isVid ? mediaUrlFor(it.sha256, "thumb=1") : "",
        savedLibraries: Array.isArray(it.photos_saved_libraries) ? it.photos_saved_libraries : [],
        triage: it.photos_triage ?? null,
        visualMatches: Array.isArray(it.photos_visual_matches) ? it.photos_visual_matches : [],
        visualQuality: it.visual_quality ?? null,
        width: Number(it.width || 0),
        height: Number(it.height || 0),
        size: Number(it.size || 0),
        durationS: Number(it.duration_s || 0),
        latestTs: it.sent_ts ?? it.ts ?? 0,
      };
    });

    gridEl.innerHTML = state.personMediaItems.map((it, idx) => {
      const isVid = isVideoMediaItem(it);
      const url = isVid ? mediaUrlFor(it.sha256, "thumb=1") : mediaUrlFor(it.sha256);
      const isQueued = it.photos_triage === "queued";
      const isIgnored = it.photos_triage === "ignored";
      const playBadge = isVid
        ? `<span class="info-play-badge people-video-badge">${Number(it.msg_type) === 11 ? "GIF" : escapeHtml(fmtVideoDuration(it.duration_s))}</span>`
        : "";
      const photosBadge = renderPhotosStatusBadge(
        it.photos_saved_libraries,
        it.photos_triage,
        it.photos_visual_matches,
        { visualQuality: it.visual_quality },
      );
      const actionBtn = isIgnored
        ? `<button type="button" class="media-card-ignore-btn is-restore" data-people-ignore="${idx}" title="Restore from Ignored">↺</button>`
        : `<button type="button" class="media-card-ignore-btn" data-people-ignore="${idx}" title="Ignore">✕</button>`;
      const chatName = it.chat_name || it.chat_jid || "";
      const dateStr = fmtDate(it.sent_ts ?? it.ts);
      const aiAttr = aiTargetAttr(
        buildMediaAiTarget(it.sha256, {
          chat_jid: it.chat_jid || null,
          stanza_id: it.stanza_id || null,
          label: it.caption || label,
        }),
      );
      return `
        <div class="people-media-card${isQueued ? " is-queued" : ""}${isIgnored ? " is-ignored" : ""}" data-person-lb-idx="${idx}" ${aiAttr}>
          <div class="people-media-thumb-wrap">
            <label class="media-card-check-wrap" title="Mark to save to Apple Photos">
              <input type="checkbox" class="media-card-check" data-people-check="${idx}" ${isQueued ? "checked" : ""}>
            </label>
            ${actionBtn}
            <img loading="lazy" src="${escapeHtml(url)}" alt="${escapeHtml(it.caption || label)}">
            <div class="media-card-bottom-left">${photosBadge}</div>
            ${playBadge}
          </div>
          <div class="people-media-meta">
            <span class="people-media-chat" title="${escapeHtml(chatName)}">${escapeHtml(chatName)}</span>
            <span class="muted small">${escapeHtml(dateStr)}</span>
          </div>
        </div>
      `;
    }).join("");

    gridEl.querySelectorAll(".media-card-check-wrap").forEach((lbl) => {
      lbl.addEventListener("click", (ev) => ev.stopPropagation());
    });
    gridEl.querySelectorAll("[data-people-check]").forEach((cb) => {
      cb.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const idx = Number(cb.dataset.peopleCheck);
        const it = state.personMediaItems[idx];
        if (!it?.sha256) return;
        const ok = await triageMediaItem(it.sha256, cb.checked ? "queued" : "clear");
        if (!ok) cb.checked = !cb.checked;
      });
    });
    gridEl.querySelectorAll("[data-people-ignore]").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.dataset.peopleIgnore);
        const it = state.personMediaItems[idx];
        if (!it?.sha256) return;
        const nextState = btn.classList.contains("is-restore") ? "clear" : "ignored";
        triageMediaItem(it.sha256, nextState);
      });
    });
    gridEl.querySelectorAll("[data-person-lb-idx]").forEach((card) => {
      card.addEventListener("click", () => {
        const idx = Number(card.dataset.personLbIdx);
        const item = lbItems[idx];
        if (!item) return;
        openLightbox(item.src, item.caption, item.stanzaId, lbItems, idx, item);
      });
    });

    moreWrap.classList.toggle("hidden", !state.personMediaHasMore);
  }

  async function loadPersonMedia(personUuids, append = false) {
    const uuids = _normalizePersonUuids(personUuids);
    const seq = ++personMediaLoadSeq;
    const matchMode = state.peopleMatchMode;
    const mediaType = state.peopleMediaType;
    const selKey = _peopleSelectionKey(uuids, matchMode, mediaType);
    const galleryWrap = $("#people-gallery-wrap");
    const titleEl = $("#people-selected-title");
    const countEl = $("#people-selected-count");
    const gridEl = $("#people-media-grid");
    const moreWrap = $("#people-load-more-wrap");

    if (!uuids.length) {
      state.personMediaItems = [];
      state.personMediaTotal = 0;
      state.personMediaHasMore = false;
      galleryWrap.classList.remove("hidden");
      titleEl.textContent = "No people selected";
      countEl.textContent = "";
      gridEl.innerHTML = `<div class="muted small" style="padding:20px 0">Select one or more people above to browse matched WhatsApp photos &amp; videos.</div>`;
      moreWrap.classList.add("hidden");
      return;
    }

    if (!append) {
      state.personMediaItems = [];
      state.personMediaTotal = 0;
      state.personMediaHasMore = false;
      galleryWrap.classList.remove("hidden");
      moreWrap.classList.add("hidden");
      gridEl.innerHTML = loadingMarkup("Loading media…");
    }

    const offset = append ? state.personMediaItems.length : 0;
    const params = new URLSearchParams({ offset: String(offset), limit: "60" });
    if (mediaType && mediaType !== "all") params.set("media_type", mediaType);
    if (state.activeLocationId) params.set("vault", state.activeLocationId);

    let endpoint;
    if (uuids.length === 1) {
      endpoint = `/api/people/${encodeURIComponent(uuids[0])}/media?${params}`;
    } else {
      uuids.forEach((u) => params.append("person_uuid", u));
      params.set("match", matchMode);
      endpoint = `/api/people/media?${params}`;
    }

    let data;
    try {
      data = await api(endpoint);
    } catch (err) {
      if (seq !== personMediaLoadSeq || _peopleSelectionKey(state.activePersonUuids) !== selKey) return;
      gridEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load media: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== personMediaLoadSeq || _peopleSelectionKey(state.activePersonUuids) !== selKey) return;

    const newItems = Array.isArray(data?.items) ? data.items : [];
    state.personMediaItems = append ? [...state.personMediaItems, ...newItems] : newItems;
    state.personMediaTotal = Number(data?.total || 0);
    state.personMediaHasMore = Boolean(data?.has_more);
    const respPeople = Array.isArray(data?.people)
      ? data.people
      : (data?.person ? [data.person] : uuids.map((u) => state.syncedPeople.find((p) => p.person_uuid === u)).filter(Boolean));
    renderPersonMediaGrid(respPeople);
  }

  async function loadPeopleView(preferredUuids = null) {
    const seq = ++peopleLoadSeq;
    const listEl = $("#people-list");
    listEl.innerHTML = loadingMarkup("Loading synced people…");

    let data;
    try {
      data = await api("/api/people" + vaultQueryParam("?"));
    } catch (err) {
      if (seq !== peopleLoadSeq) return;
      $("#people-gallery-wrap").classList.add("hidden");
      listEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load people: ${escapeHtml(err.message)}</div>`;
      return;
    }
    if (seq !== peopleLoadSeq) return;

    const people = Array.isArray(data?.people) ? data.people : [];
    state.syncedPeople = people;
    const available = new Set(people.map((p) => p.person_uuid));
    const hasPreferred = preferredUuids !== null && preferredUuids !== undefined;
    const wanted = _normalizePersonUuids(hasPreferred ? preferredUuids : state.activePersonUuids);
    const valid = wanted.filter((u) => available.has(u));
    state.activePersonUuids = valid.length ? valid : (people.length ? [people[0].person_uuid] : []);
    renderPeopleList(people);
    if (state.activePersonUuids.length) {
      loadPersonMedia(state.activePersonUuids, false);
    }
  }

  $$("[data-people-media]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.peopleMedia || "all";
      if (state.peopleMediaType === next) return;
      state.peopleMediaType = next;
      syncPeopleControlsUi();
      if (state.activePersonUuids.length) {
        loadPersonMedia(state.activePersonUuids, false);
      }
    });
  });
  $("#people-match-all")?.addEventListener("click", () => {
    if (state.peopleMatchMode === "all") return;
    state.peopleMatchMode = "all";
    syncPeopleControlsUi();
    loadPersonMedia(state.activePersonUuids, false);
  });
  $("#people-match-any")?.addEventListener("click", () => {
    if (state.peopleMatchMode === "any") return;
    state.peopleMatchMode = "any";
    syncPeopleControlsUi();
    loadPersonMedia(state.activePersonUuids, false);
  });
  $("#people-clear-btn")?.addEventListener("click", () => {
    state.activePersonUuids = [];
    syncPeopleControlsUi();
    loadPersonMedia([], false);
  });
  $("#people-refresh-btn").addEventListener("click", () => loadPeopleView(state.activePersonUuids));
  $("#people-active-star-btn").addEventListener("click", () => {
    if (state.activePersonUuids.length === 1) {
      togglePersonPriority(state.activePersonUuids[0]);
    }
  });
  $("#people-load-more-btn").addEventListener("click", () => {
    if (state.activePersonUuids.length) loadPersonMedia(state.activePersonUuids, true);
  });

  // =========================================================================
  // Media Gallery, Multi-Library Manager, Triage & Bulk Save to Apple Photos
  // =========================================================================
  let mediaLoadSeq = 0;
  let mediaStatusPollTimer = null;
  let mediaSearchDebounce = null;
  let prevSyncRunning = false;
  let prevSaveRunning = false;
  let prevSaveCount = 0;
  let prevVisualRunning = false;
  let prevVisualMatched = 0;

  function formatMatchSimilarityPct(distance) {
    const d = Number(distance);
    if (!Number.isFinite(d)) return null;
    return Math.max(0, Math.min(100, Math.round((1 - d) * 100)));
  }

  function formatVisualQualityMeta(vq) {
    const tier = String(vq?.tier || "same").toLowerCase();
    const ratio = Number(vq?.ratio || 0);
    const ratioStr = Number.isFinite(ratio) && ratio >= 1.2 ? ` ${ratio.toFixed(1)}×` : "";
    if (tier === "vault_better") {
      return {
        tier: "vault_better",
        label: `↑ Vault Better${ratioStr}`,
        cls: "photos-badge-likely-vault-better",
        desc: ratioStr ? `Vault copy is higher quality (${ratio.toFixed(1)}×)` : "Vault copy is higher quality",
      };
    }
    if (tier === "photos_better") {
      return {
        tier: "photos_better",
        label: "↓ Photos Better",
        cls: "photos-badge-likely-photos-better",
        desc: ratioStr ? `Apple Photos copy is higher quality (${ratio.toFixed(1)}×)` : "Apple Photos copy is higher quality",
      };
    }
    return {
      tier: "same",
      label: "≈ Similar",
      cls: "photos-badge-likely",
      desc: "Similar quality in Apple Photos",
    };
  }

  function renderPhotosStatusBadge(savedLibraries, triage, visualMatches = [], opts = {}) {
    if (!Array.isArray(visualMatches) && visualMatches && typeof visualMatches === "object") {
      opts = visualMatches;
      visualMatches = [];
    }
    const libs = Array.isArray(savedLibraries) ? savedLibraries : [];
    const vMatches = Array.isArray(visualMatches) ? visualMatches : [];
    if (libs.length > 0) {
      const names = libs.map((l) => l.label || l.id).filter(Boolean);
      const text = libs.length === 1
        ? `Saved · ${names[0] || "Photos"}`
        : `Saved · ${libs.length} libs`;
      const title = `Saved in ${names.join(", ")}`;
      return `<span class="photos-status-badge photos-badge-saved" title="${escapeHtml(title)}">${escapeHtml(text)}</span>`;
    }
    if (triage === "ignored") {
      return `<span class="photos-status-badge photos-badge-ignored" title="Ignored">Ignored</span>`;
    }
    if (triage === "queued") {
      if (vMatches.length > 0) {
        const top = vMatches[0] || {};
        const label = top.library_label || top.library_id || "Photos";
        const pct = formatMatchSimilarityPct(top.distance);
        const title = pct !== null
          ? `Marked to save · Likely already in ${label} (~${pct}% similar)`
          : `Marked to save · Likely already in ${label}`;
        return `<span class="photos-status-badge photos-badge-queued-likely" title="${escapeHtml(title)}">Queued · ≈ Likely</span>`;
      }
      return `<span class="photos-status-badge photos-badge-queued" title="Marked to save to Apple Photos">Queued</span>`;
    }
    if (vMatches.length > 0) {
      const top = vMatches[0] || {};
      const label = top.library_label || top.library_id || "Photos";
      const pct = formatMatchSimilarityPct(top.distance);
      const vq = opts?.visualQuality || top.quality || null;
      const qMeta = formatVisualQualityMeta(vq);
      const title = pct !== null
        ? `${qMeta.desc} in ${label} (~${pct}% similar)`
        : `${qMeta.desc} in ${label}`;
      return `<span class="photos-status-badge ${qMeta.cls}" title="${escapeHtml(title)}">${escapeHtml(qMeta.label)}</span>`;
    }
    if (opts && opts.showUnsaved) {
      return `<span class="photos-status-badge photos-badge-unsaved" title="Not yet saved in Apple Photos">Not Saved</span>`;
    }
    return "";
  }

  function updateLightboxVisualCompare(sha, item) {
    const lbEl = $("#lightbox");
    const panel = $("#lightbox-visual-compare");
    const titleEl = $("#lightbox-vc-title");
    const verdictEl = $("#lightbox-vc-verdict");
    const bodyEl = $("#lightbox-vc-body");
    const toggleBtn = $("#lightbox-vc-toggle-btn");
    const vaultSpecsEl = $("#lightbox-vc-vault-specs");
    const photosImg = $("#lightbox-vc-photos-img");
    const photosOffline = $("#lightbox-vc-photos-offline");
    const photosSpecsEl = $("#lightbox-vc-photos-specs");
    const openPhotosBtn = $("#lightbox-vc-open-photos-btn");
    const copyDateBtn = $("#lightbox-vc-copy-date-btn");
    const iosPhotosLink = $("#lightbox-vc-ios-photos-link");
    const openStatusEl = $("#lightbox-vc-open-status");
    const ignoreBtn = $("#lightbox-vc-ignore-btn");
    if (!panel || !lbEl) return;

    const savedLibs = item?.savedLibraries ?? item?.saved_libraries ?? item?.photos_saved_libraries ?? [];
    const visualMatches = item?.visualMatches ?? item?.visual_matches ?? item?.photos_visual_matches ?? [];
    const triage = item?.triage ?? item?.photos_triage ?? null;

    if (openStatusEl) {
      openStatusEl.textContent = "";
      openStatusEl.className = "lightbox-vc-open-status hidden";
    }

    if (!sha || (Array.isArray(savedLibs) && savedLibs.length > 0) || !Array.isArray(visualMatches) || !visualMatches.length) {
      state.lightboxVisualMatch = null;
      panel.classList.add("hidden");
      lbEl.classList.remove("has-visual-compare");
      if (verdictEl) {
        verdictEl.textContent = "";
        verdictEl.className = "photos-status-badge hidden";
      }
      if (photosImg) {
        photosImg.onload = null;
        photosImg.onerror = null;
        photosImg.removeAttribute("src");
        photosImg.classList.add("hidden");
      }
      if (photosOffline) photosOffline.classList.add("hidden");
      return;
    }

    const match = visualMatches[0] || {};
    state.lightboxVisualMatch = {
      library_id: match.library_id || "",
      asset_uuid: match.asset_uuid || "",
      created_ts: match.created_ts || 0,
    };
    const libLabel = match.library_label || match.library_id || "Photos";
    const pct = formatMatchSimilarityPct(match.distance);
    if (titleEl) {
      titleEl.textContent = pct !== null
        ? `Likely already in Photos (${libLabel}) · ~${pct}% similar`
        : `Likely already in Photos (${libLabel})`;
    }
    if (verdictEl) {
      const vq = item?.visualQuality ?? item?.visual_quality ?? match.quality ?? null;
      const qMeta = formatVisualQualityMeta(vq);
      verdictEl.textContent = qMeta.label;
      verdictEl.className = `photos-status-badge ${qMeta.cls}`;
      verdictEl.title = qMeta.desc;
    }

    if (vaultSpecsEl) {
      const vw = Number(item?.width || 0);
      const vh = Number(item?.height || 0);
      const vDur = fmtDuration(item?.durationS ?? item?.duration_s);
      const vParts = [];
      if (vw > 0 && vh > 0) vParts.push(`${vw}×${vh}`);
      if (Number(item?.size || 0) > 0) vParts.push(fmtBytes(item.size));
      if (vDur) vParts.push(vDur);
      const vTs = item?.latestTs ?? item?.latest_ts ?? item?.sent_ts ?? item?.ts;
      if (vTs) vParts.push(fmtDate(vTs));
      vaultSpecsEl.textContent = vParts.length ? vParts.join(" · ") : "Specs unavailable";
    }

    if (photosSpecsEl) {
      const pw = Number(match.width || 0);
      const ph = Number(match.height || 0);
      const pDur = fmtDuration(match.duration_s);
      const pParts = [];
      if (pw > 0 && ph > 0) pParts.push(`${pw}×${ph}`);
      if (Number(match.orig_size || 0) > 0) pParts.push(fmtBytes(match.orig_size));
      if (pDur) pParts.push(pDur);
      if (match.created_ts) pParts.push(fmtDate(match.created_ts));
      photosSpecsEl.textContent = pParts.length ? pParts.join(" · ") : "Specs unavailable";
    }

    if (photosImg && photosOffline) {
      photosImg.onload = null;
      photosImg.onerror = null;
      photosImg.classList.add("hidden");
      photosOffline.classList.add("hidden");
      if (match.library_id && match.asset_uuid) {
        const thumbUrl = `/api/photos-sync/asset-thumb/${encodeURIComponent(match.library_id)}/${encodeURIComponent(match.asset_uuid)}${vaultQueryParam("?")}`;
        photosImg.onload = () => {
          photosImg.classList.remove("hidden");
          photosOffline.classList.add("hidden");
        };
        photosImg.onerror = () => {
          photosImg.classList.add("hidden");
          photosImg.removeAttribute("src");
          photosOffline.classList.remove("hidden");
        };
        photosImg.src = thumbUrl;
      } else {
        photosImg.removeAttribute("src");
        photosOffline.classList.remove("hidden");
      }
    }

    if (openPhotosBtn) {
      openPhotosBtn.disabled = !(match.library_id && match.asset_uuid);
    }
    if (copyDateBtn) {
      copyDateBtn.textContent = "Copy Date";
      copyDateBtn.disabled = !fmtLocalDateTime(match.created_ts);
    }
    if (iosPhotosLink) {
      iosPhotosLink.classList.toggle("hidden", !isIosUserAgent());
    }

    if (ignoreBtn) {
      const isIgnored = triage === "ignored";
      ignoreBtn.disabled = isIgnored;
      ignoreBtn.textContent = isIgnored
        ? "Ignored (Photos Original Kept)"
        : "Ignore (Keep Photos Original)";
    }

    const collapsed = Boolean(state.lightboxVisualCompareCollapsed);
    if (bodyEl) bodyEl.classList.toggle("hidden", collapsed);
    if (toggleBtn) toggleBtn.textContent = collapsed ? "Show" : "Hide";

    panel.classList.remove("hidden");
    lbEl.classList.add("has-visual-compare");
  }

  function updateLightboxPhotosBar(sha, meta = null) {
    const bar = $("#lightbox-photos-bar");
    const badgeEl = $("#lightbox-photos-badge");
    const saveBtn = $("#lightbox-triage-save-btn");
    const ignoreBtn = $("#lightbox-triage-ignore-btn");
    if (!bar || !badgeEl || !saveBtn || !ignoreBtn) return;

    if (!sha) {
      bar.classList.add("hidden");
      badgeEl.innerHTML = "";
      updateLightboxVisualCompare(null, null);
      return;
    }

    const item = (state.lightboxIndex >= 0 && state.lightboxItems[state.lightboxIndex]) || meta || {};
    const savedLibs = item.savedLibraries ?? item.saved_libraries ?? item.photos_saved_libraries ?? [];
    const triage = item.triage ?? item.photos_triage ?? null;
    const visualMatches = item.visualMatches ?? item.visual_matches ?? item.photos_visual_matches ?? [];
    const visualQuality = item.visualQuality ?? item.visual_quality ?? null;

    badgeEl.innerHTML = renderPhotosStatusBadge(savedLibs, triage, visualMatches, { showUnsaved: true, visualQuality });
    if (triage === "queued") {
      saveBtn.textContent = "Unmark";
      saveBtn.dataset.triageState = "clear";
    } else {
      saveBtn.textContent = "Mark to Save";
      saveBtn.dataset.triageState = "queued";
    }
    if (triage === "ignored") {
      ignoreBtn.textContent = "Restore";
      ignoreBtn.dataset.triageState = "clear";
    } else {
      ignoreBtn.textContent = "Ignore";
      ignoreBtn.dataset.triageState = "ignored";
    }
    bar.classList.remove("hidden");
    updateLightboxVisualCompare(sha, item);
  }

  function updatePeopleCardElementInPlace(cardEl, it) {
    if (!cardEl || !it) return;
    const isQueued = it.photos_triage === "queued";
    const isIgnored = it.photos_triage === "ignored";
    cardEl.classList.toggle("is-queued", isQueued);
    cardEl.classList.toggle("is-ignored", isIgnored);
    const cb = cardEl.querySelector("[data-people-check]");
    if (cb) cb.checked = isQueued;
    const actBtn = cardEl.querySelector("[data-people-ignore]");
    if (actBtn) {
      actBtn.classList.toggle("is-restore", isIgnored);
      actBtn.title = isIgnored ? "Restore from Ignored" : "Ignore";
      actBtn.textContent = isIgnored ? "↺" : "✕";
    }
    const bottomLeft = cardEl.querySelector(".media-card-bottom-left");
    if (bottomLeft) {
      bottomLeft.querySelector(".photos-status-badge")?.remove();
      const badgeHtml = renderPhotosStatusBadge(
        it.photos_saved_libraries,
        it.photos_triage,
        it.photos_visual_matches,
        { visualQuality: it.visual_quality },
      );
      if (badgeHtml) bottomLeft.insertAdjacentHTML("afterbegin", badgeHtml);
    }
  }

  function syncTriageStateAcrossViews(sha, newTriage) {
    const normSha = String(sha || "").trim().toLowerCase();
    if (!normSha) return;

    for (const lbItem of state.lightboxItems) {
      if (String(lbItem?.sha256 || "").trim().toLowerCase() === normSha) {
        lbItem.triage = newTriage;
        lbItem.photos_triage = newTriage;
      }
    }

    state.personMediaItems.forEach((it, peopleIdx) => {
      if (String(it.sha256 || "").trim().toLowerCase() !== normSha) return;
      it.photos_triage = newTriage;
      const peopleCard = document.querySelector(
        `#people-media-grid .people-media-card[data-person-lb-idx="${peopleIdx}"]`,
      );
      updatePeopleCardElementInPlace(peopleCard, it);
    });

    let touchedMedia = false;
    state.mediaItems.forEach((it, mediaIdx) => {
      if (String(it.sha256 || "").trim().toLowerCase() !== normSha) return;
      touchedMedia = true;
      applyItemTriageLocal(it, newTriage);
      const lb = state.mediaLightboxItems?.[mediaIdx];
      if (lb) lb.triage = newTriage;
      const cardEl = document.querySelector(`#media-gallery-grid .media-card[data-media-idx="${mediaIdx}"]`);
      updateMediaCardElementInPlace(cardEl, it);
    });
    if (touchedMedia) {
      renderMediaGalleryCounts();
    } else if (state.view !== "media") {
      state.mediaLoaded = false;
    }
  }

  async function refreshQueuedSummary() {
    await loadPhotosSyncStatus({ schedulePoll: state.view === "media" });
  }

  async function triageMediaItem(sha, nextState) {
    const normSha = String(sha || "").trim();
    if (!normSha || !nextState) return false;
    try {
      await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ state: nextState, shas: [normSha] }),
      });
      const newTriage = nextState === "clear" ? null : nextState;
      syncTriageStateAcrossViews(normSha, newTriage);
      if (state.view === "media") {
        refreshMediaGalleryInPlace();
      }
      await refreshQueuedSummary();
      showToast(
        nextState === "queued"
          ? "Marked to save to Photos"
          : (nextState === "ignored" ? "Moved to Ignored" : "Mark cleared"),
      );
      return true;
    } catch (err) {
      showToast(`Action failed: ${err.message}`);
      return false;
    }
  }

  function applyLightboxTriageToViews(sha, newTriage) {
    syncTriageStateAcrossViews(sha, newTriage);
    if (state.view === "media") {
      refreshMediaGalleryInPlace();
    }
    refreshQueuedSummary();
  }

  async function handleLightboxTriageClick(nextState) {
    const item = state.lightboxItems[state.lightboxIndex];
    const sha = item && item.sha256 ? String(item.sha256).trim() : "";
    if (!sha || !nextState) return;
    try {
      await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ state: nextState, shas: [sha] }),
      });
      const newTriage = nextState === "clear" ? null : nextState;
      applyLightboxTriageToViews(sha, newTriage);
      updateLightboxPhotosBar(sha, item);
      showToast(
        nextState === "queued"
          ? "Marked to save to Photos"
          : (nextState === "ignored" ? "Moved to Ignored" : "Mark cleared"),
      );
    } catch (err) {
      showToast(`Failed: ${err.message}`);
    }
  }

  $("#lightbox-triage-save-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    handleLightboxTriageClick(ev.currentTarget.dataset.triageState || "queued");
  });
  $("#lightbox-triage-ignore-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    handleLightboxTriageClick(ev.currentTarget.dataset.triageState || "ignored");
  });
  $("#lightbox-vc-ignore-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    handleLightboxTriageClick("ignored");
  });
  let lightboxOpenStatusSeq = 0;
  function setLightboxVcOpenStatus(text, kind = "") {
    const el = $("#lightbox-vc-open-status");
    if (!el) return;
    lightboxOpenStatusSeq += 1;
    if (!text) {
      el.textContent = "";
      el.className = "lightbox-vc-open-status hidden";
      return;
    }
    el.textContent = text;
    el.className = `lightbox-vc-open-status${kind ? ` is-${kind}` : ""}`;
  }
  $("#lightbox-vc-open-photos-btn")?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const btn = ev.currentTarget;
    const active = state.lightboxVisualMatch;
    if (!active || !active.library_id || !active.asset_uuid) return;
    btn.disabled = true;
    setLightboxVcOpenStatus("Opening…");
    const seq = lightboxOpenStatusSeq;
    try {
      await api("/api/photos-sync/open-asset" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({
          library_id: active.library_id,
          asset_uuid: active.asset_uuid,
        }),
      });
      setLightboxVcOpenStatus("Opened in Photos", "ok");
      const clearSeq = lightboxOpenStatusSeq;
      setTimeout(() => {
        if (lightboxOpenStatusSeq === clearSeq) setLightboxVcOpenStatus("");
      }, 3000);
    } catch (err) {
      const isOffline = err?.status === 503 || err?.data?.error_code === "host_unreachable";
      if (lightboxOpenStatusSeq === seq || true) {
        setLightboxVcOpenStatus(isOffline ? "Mac offline" : (err?.message || "Failed to open"), "err");
      }
    } finally {
      const cur = state.lightboxVisualMatch;
      btn.disabled = !(cur && cur.library_id && cur.asset_uuid);
    }
  });
  $("#lightbox-vc-copy-date-btn")?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const btn = ev.currentTarget;
    const dateText = fmtLocalDateTime(state.lightboxVisualMatch?.created_ts);
    if (!dateText) return;
    const ok = await copyTextToClipboard(dateText);
    if (!ok) {
      showToast("Could not copy date");
      return;
    }
    btn.textContent = "Copied";
    setTimeout(() => {
      if (btn && btn.textContent === "Copied") btn.textContent = "Copy Date";
    }, 2000);
  });
  $("#lightbox-vc-ios-photos-link")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
  });
  $("#lightbox-vc-toggle-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    state.lightboxVisualCompareCollapsed = !state.lightboxVisualCompareCollapsed;
    const bodyEl = $("#lightbox-vc-body");
    if (bodyEl) bodyEl.classList.toggle("hidden", state.lightboxVisualCompareCollapsed);
    ev.currentTarget.textContent = state.lightboxVisualCompareCollapsed ? "Show" : "Hide";
  });

  function fmtRelativeTime(rawTs) {
    const n = Number(rawTs || 0);
    if (!n) return "never";
    const sec = n > 1e12 ? Math.floor(n / 1000) : Math.floor(n);
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - sec);
    if (diff < 60) return "just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function fmtDuration(durationS) {
    const sec = Math.max(0, Math.round(Number(durationS || 0)));
    if (!sec) return "";
    const hrs = Math.floor(sec / 3600);
    const mins = Math.floor((sec % 3600) / 60);
    const rem = sec % 60;
    if (hrs > 0) {
      return `${hrs}:${String(mins).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
    }
    return `${mins}:${String(rem).padStart(2, "0")}`;
  }

  function fmtVideoDuration(durationS) {
    const d = fmtDuration(durationS);
    return d ? `▶ ${d}` : "▶ Video";
  }

  function fmtMediaBulkBytes(bytes) {
    const val = Number(bytes || 0);
    if (val >= 1024 * 1024 * 1024) {
      return `${(val / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
    }
    return fmtBytes(val);
  }

  function clearMediaStatusPoll() {
    if (mediaStatusPollTimer !== null) {
      clearTimeout(mediaStatusPollTimer);
      mediaStatusPollTimer = null;
    }
  }

  function updateMediaAddLibModeUi() {
    const mode = ($("#media-lib-mode")?.value || "ssh").trim();
    const hostField = $("#media-lib-ssh-host-field");
    const hostInput = $("#media-lib-ssh-host");
    const isSsh = mode === "ssh";
    if (hostField) hostField.classList.toggle("hidden", !isSsh);
    if (hostInput) hostInput.disabled = !isSsh;
  }

  function showMediaLibTestResult(kind, text) {
    const box = $("#media-lib-test-result");
    if (!box) return;
    if (!text) {
      box.textContent = "";
      box.className = "face-test-result hidden";
      return;
    }
    box.textContent = text;
    box.className = `face-test-result ${kind === "ok" ? "is-ok" : (kind === "err" ? "is-err" : "")}`;
  }

  function setMediaBulkAlert(kind, text) {
    state.mediaBulkAlert = text ? { kind, text } : null;
    const el = $("#media-bulk-alert");
    if (!el) return;
    if (!text) {
      el.textContent = "";
      el.className = "media-bulk-alert hidden";
      return;
    }
    el.textContent = text;
    const cls = kind === "ok" ? "is-ok" : (kind === "warn" ? "is-warn" : (kind === "err" ? "is-err" : ""));
    el.className = `media-bulk-alert ${cls}`;
  }

  function populateMediaLibrarySelects(libraries) {
    const libs = Array.isArray(libraries) ? libraries : [];
    const filterSel = $("#media-library-filter");
    if (filterSel) {
      const prev = state.mediaLibraryId || "";
      const prefix = state.mediaStatus === "unsaved" ? "Not saved in " : "Library: ";
      filterSel.innerHTML = `<option value="">Any Library</option>` + libs.map((l) => (
        `<option value="${escapeHtml(l.id)}">${escapeHtml(prefix + (l.label || l.id))}</option>`
      )).join("");
      filterSel.value = libs.some((l) => l.id === prev) ? prev : "";
      state.mediaLibraryId = filterSel.value;
    }

    const bulkSel = $("#media-bulk-library");
    if (bulkSel) {
      const prevBulk = bulkSel.value;
      if (!libs.length) {
        bulkSel.innerHTML = `<option value="">No libraries configured</option>`;
      } else {
        bulkSel.innerHTML = libs.map((l) => (
          `<option value="${escapeHtml(l.id)}">${escapeHtml(l.label || l.id)}</option>`
        )).join("");
        bulkSel.value = libs.some((l) => l.id === prevBulk) ? prevBulk : libs[0].id;
      }
    }
  }

  function renderMediaLibrariesManager(st) {
    const listEl = $("#media-libraries-list");
    if (!listEl) return;
    const libs = Array.isArray(st?.libraries) ? st.libraries : [];
    if (!libs.length) {
      listEl.innerHTML = `<div class="muted small" style="padding:6px 0">No Apple Photos libraries configured yet. Add one below to check which WhatsApp media is already saved.</div>`;
    } else {
      listEl.innerHTML = libs.map((lib) => {
        const libState = String(lib.state || "idle");
        const pillCls = libState === "done" ? "is-done" : (libState === "syncing" ? "is-syncing" : (libState === "offline" ? "is-offline" : (libState === "error" ? "is-error" : "")));
        const syncTs = lib.last_synced_at ?? lib.last_sync_ts;
        const errMsg = lib.error ?? lib.error_hint ?? "";
        const statusText = libState === "syncing"
          ? "Syncing…"
          : (libState === "done"
            ? `Synced ${fmtRelativeTime(syncTs)}`
            : (libState === "offline" ? "Offline" : (libState === "error" ? "Error" : "Idle")));
        const locDesc = lib.mode === "ssh"
          ? `SSH · ${lib.ssh_host || "—"} : ${lib.library_path}`
          : `Local · ${lib.library_path}`;
        const visMatched = Number(lib.visual_matched_count || 0);
        const visIndexed = Number(lib.visual_indexed_count || 0);
        const visNote = (visMatched > 0 || visIndexed > 0)
          ? ` · ${visMatched.toLocaleString()} similar`
          : "";
        const countsText = `${Number(lib.matched_count || 0).toLocaleString()} matched · ${Number(lib.asset_count || 0).toLocaleString()} assets${visNote}`;
        return `
          <div class="media-library-row" data-lib-id="${escapeHtml(lib.id)}">
            <div class="media-library-row-main">
              <div class="media-library-row-title">
                <span>${escapeHtml(lib.label || lib.id)}</span>
                <span class="media-lib-pill ${pillCls}" title="${escapeHtml(errMsg || countsText)}">
                  <span class="media-lib-dot"></span>${escapeHtml(statusText)}
                </span>
                <span class="muted small">${escapeHtml(countsText)}</span>
              </div>
              <div class="media-library-row-path">${escapeHtml(locDesc)}${errMsg ? ` — <span class="accent-warn">${escapeHtml(errMsg)}</span>` : ""}</div>
            </div>
            <div class="media-library-row-actions">
              <button type="button" class="btn btn-xs btn-ghost" data-sync-lib-id="${escapeHtml(lib.id)}">Sync</button>
              <button type="button" class="btn btn-xs btn-danger-ghost" data-remove-lib-id="${escapeHtml(lib.id)}">Remove</button>
            </div>
          </div>
        `;
      }).join("");

      listEl.querySelectorAll("[data-sync-lib-id]").forEach((btn) => {
        btn.addEventListener("click", () => startPhotosSync(btn.dataset.syncLibId));
      });
      listEl.querySelectorAll("[data-remove-lib-id]").forEach((btn) => {
        btn.addEventListener("click", () => removePhotosLibrary(btn.dataset.removeLibId));
      });
    }

    const syncEnabledEl = $("#media-sync-enabled");
    if (syncEnabledEl) {
      syncEnabledEl.checked = Boolean(st?.photos_sync_enabled ?? st?.enabled ?? true);
    }
    const importAlbumEl = $("#media-import-album");
    if (importAlbumEl && document.activeElement !== importAlbumEl) {
      importAlbumEl.value = st?.photos_import_album ?? st?.import_album ?? "WhatsApp Vault";
    }
  }

  function applyPhotosSyncStatus(st) {
    state.photosSyncStatus = st;
    if (st && st.queued_summary && typeof st.queued_summary === "object") {
      state.queuedSummary = {
        queued_count: Number(st.queued_summary.queued_count || 0),
        queued_bytes: Number(st.queued_summary.queued_bytes || 0),
        queued_likely: Number(st.queued_summary.queued_likely || 0),
      };
    }
    const pillsEl = $("#media-lib-pills");
    const summaryEl = $("#media-sync-summary");
    const syncBtn = $("#media-sync-btn");
    const libs = Array.isArray(st?.libraries) ? st.libraries : [];
    const syncRunning = Boolean(st && (st.sync_running ?? st.running));

    if (pillsEl) {
      if (!libs.length) {
        pillsEl.innerHTML = `<span class="media-lib-pill"><span class="media-lib-dot"></span>No Apple Photos libraries configured</span>`;
      } else {
        pillsEl.innerHTML = libs.map((lib) => {
          const libState = String(lib.state || "idle");
          const pillCls = libState === "done" ? "is-done" : (libState === "syncing" ? "is-syncing" : (libState === "offline" ? "is-offline" : (libState === "error" ? "is-error" : "")));
          const syncTs = lib.last_synced_at ?? lib.last_sync_ts;
          const errMsg = lib.error ?? lib.error_hint ?? "";
          let suffix = "Idle";
          if (libState === "syncing") suffix = "Syncing…";
          else if (libState === "done") suffix = `Synced ${fmtRelativeTime(syncTs)}`;
          else if (libState === "offline") suffix = "Offline";
          else if (libState === "error") suffix = "Error";
          const tip = errMsg || `${Number(lib.matched_count || 0).toLocaleString()} matched / ${Number(lib.asset_count || 0).toLocaleString()} assets`;
          return `<span class="media-lib-pill ${pillCls}" title="${escapeHtml(tip)}"><span class="media-lib-dot"></span>${escapeHtml(lib.label || lib.id)} · ${escapeHtml(suffix)}</span>`;
        }).join("");
      }
    }

    if (summaryEl) {
      const matched = Number(st?.total_matched || 0);
      const assets = Number(st?.total_assets || 0);
      summaryEl.textContent = libs.length
        ? `${matched.toLocaleString()} matched · ${assets.toLocaleString()} library assets`
        : "Click Libraries to add an Apple Photos library";
    }

    if (syncBtn) {
      syncBtn.disabled = syncRunning || !libs.length;
      syncBtn.textContent = syncRunning ? "Syncing…" : "Sync";
    }

    const visualJob = (st && st.visual_job) || {};
    const visualRunning = Boolean(visualJob.running);
    const vs = (st && st.visual_summary) || {};
    const vsTotal = Number(vs.assets_total || 0);
    const vsChecked = Number(vs.assets_checked || 0);
    const vsMatched = Number(vs.visual_matched || 0);
    const hasResumableVisual = vsTotal > 0 && vsChecked > 0 && vsChecked < vsTotal;
    const visualScanBtn = $("#media-visual-scan-btn");
    const visualCancelBtn = $("#media-visual-cancel-btn");
    const visualStatusEl = $("#media-visual-status");

    if (visualScanBtn) {
      visualScanBtn.disabled = visualRunning || !libs.length;
      visualScanBtn.textContent = visualRunning
        ? "Scanning…"
        : (hasResumableVisual ? "Resume Similar" : "Find Similar");
    }
    if (visualCancelBtn) {
      visualCancelBtn.classList.toggle("hidden", !visualRunning);
    }
    if (visualStatusEl) {
      let vText = "";
      let vCls = "media-visual-status muted small";
      if (visualRunning) {
        const rawPass = visualJob.pass_name || "";
        const passLabel = rawPass === "people"
          ? "People pass"
          : (rawPass === "full" ? "Full scan" : (rawPass || "Scanning"));
        const assetsDone = Number(visualJob.assets_done || 0);
        const assetsTotal = Number(visualJob.assets_total || 0);
        const vaultDone = Number(visualJob.vault_done || 0);
        const vaultTotal = Number(visualJob.vault_total || 0);
        const visMatched = Number(visualJob.matched || 0);
        if (assetsTotal > 0) {
          vText = `${passLabel} · ${assetsDone.toLocaleString()} / ${assetsTotal.toLocaleString()} · ${visMatched.toLocaleString()} similar`;
        } else if (vaultTotal > 0) {
          vText = `Fingerprinting vault · ${vaultDone.toLocaleString()} / ${vaultTotal.toLocaleString()} · ${visMatched.toLocaleString()} similar`;
        } else {
          vText = `${passLabel}… · ${visMatched.toLocaleString()} similar`;
        }
        vCls += " is-running";
      } else if (visualJob.error_code === "host_unreachable") {
        if (vsTotal > 0 && vsChecked > 0) {
          vText = `Photos offline · ${vsChecked.toLocaleString()} / ${vsTotal.toLocaleString()} indexed · ${vsMatched.toLocaleString()} similar saved — click Resume Similar when online`;
        } else if (vsMatched > 0) {
          vText = `Photos offline · ${vsMatched.toLocaleString()} similar saved — click Find Similar when online`;
        } else {
          vText = "Photos offline — click Find Similar when online";
        }
        vCls += " is-warn";
      } else if (visualJob.error_code === "cancelled") {
        if (hasResumableVisual) {
          vText = `Paused · ${vsChecked.toLocaleString()} / ${vsTotal.toLocaleString()} indexed · ${vsMatched.toLocaleString()} similar saved`;
        } else if (vsTotal > 0 && vsChecked >= vsTotal) {
          vText = `All ${vsTotal.toLocaleString()} indexed · ${vsMatched.toLocaleString()} similar`;
        } else {
          const simFound = vsMatched || Number(visualJob.matched || 0);
          vText = simFound > 0
            ? `Similar scan paused · ${simFound.toLocaleString()} similar saved`
            : "Similar scan paused";
        }
        vCls += " is-warn";
      } else if (visualJob.error) {
        vText = vsTotal > 0 && vsChecked > 0
          ? `Similar scan error (${visualJob.error}) · ${vsChecked.toLocaleString()} / ${vsTotal.toLocaleString()} indexed · ${vsMatched.toLocaleString()} similar saved`
          : `Similar scan error: ${visualJob.error}`;
        vCls += " is-err";
      } else if (hasResumableVisual) {
        vText = `${vsChecked.toLocaleString()} / ${vsTotal.toLocaleString()} visually indexed · ${vsMatched.toLocaleString()} similar saved`;
      } else if (vsTotal > 0 && vsChecked >= vsTotal) {
        vText = `All ${vsTotal.toLocaleString()} indexed · ${vsMatched.toLocaleString()} similar`;
      } else if (vsChecked > 0) {
        vText = `${vsChecked.toLocaleString()} visually indexed · ${vsMatched.toLocaleString()} similar saved`;
      }
      if (vText) {
        visualStatusEl.textContent = vText;
        visualStatusEl.className = vCls;
      } else {
        visualStatusEl.textContent = "";
        visualStatusEl.className = "media-visual-status muted small hidden";
      }
    }

    populateMediaLibrarySelects(libs);
    renderMediaLibrariesManager(st);
    renderMediaActiveFilterChips();

    const bulkAlbum = $("#media-bulk-album");
    if (bulkAlbum && !bulkAlbum.dataset.dirty && document.activeElement !== bulkAlbum) {
      bulkAlbum.value = st?.photos_import_album ?? st?.import_album ?? "WhatsApp Vault";
    }

    renderMediaBulkBar();
  }

  async function loadPhotosSyncStatus({ schedulePoll = true } = {}) {
    clearMediaStatusPoll();
    let st = null;
    try {
      st = await api("/api/photos-sync/status" + vaultQueryParam("?"));
    } catch (_) {
      return null;
    }

    const syncRunning = Boolean(st && (st.sync_running ?? st.running));
    const saveJob = (st && st.save_job) || {};
    const saveRunning = Boolean(saveJob.running);
    const savedCount = Number(saveJob.saved || 0);
    const visualJob = (st && st.visual_job) || {};
    const visualRunning = Boolean(visualJob.running);
    const visualMatched = Number(visualJob.matched || 0);

    const syncFinished = prevSyncRunning && !syncRunning;
    const saveFinished = prevSaveRunning && !saveRunning;
    const saveProgressed = saveRunning && savedCount !== prevSaveCount;
    const visualFinished = prevVisualRunning && !visualRunning;
    const visualProgressed = visualRunning && visualMatched !== prevVisualMatched;

    prevSyncRunning = syncRunning;
    prevSaveRunning = saveRunning;
    prevSaveCount = savedCount;
    prevVisualRunning = visualRunning;
    prevVisualMatched = visualMatched;

    applyPhotosSyncStatus(st);

    if ((syncFinished || saveFinished || saveProgressed || visualFinished || visualProgressed) && state.view === "media") {
      refreshMediaGalleryInPlace();
    }
    if ((syncFinished || saveFinished || saveProgressed) && state.view === "people" && state.activePersonUuids.length) {
      loadPersonMedia(state.activePersonUuids, false);
    }
    if (saveFinished && saveJob.error && Number(saveJob.failed || 0) === 0) {
      setMediaBulkAlert("err", saveJob.error);
    }

    if (schedulePoll) {
      const activeJob = syncRunning || saveRunning || visualRunning;
      const isMediaView = state.view === "media" && $("#view-media")?.classList.contains("active");
      if (activeJob || isMediaView) {
        const delay = activeJob ? 1500 : 30000;
        mediaStatusPollTimer = setTimeout(() => loadPhotosSyncStatus({ schedulePoll: true }), delay);
      }
    }
    return st;
  }

  async function loadMediaFilterOptions() {
    const personSel = $("#media-person-filter");
    const chatSel = $("#media-chat-filter");

    if (personSel && (!state.syncedPeople || !state.syncedPeople.length)) {
      try {
        const data = await api("/api/people" + vaultQueryParam("?"));
        if (Array.isArray(data?.people)) state.syncedPeople = data.people;
      } catch (_) {}
    }
    if (personSel) {
      const prev = state.mediaPersonUuid || "";
      const opts = (state.syncedPeople || []).map((p) => (
        `<option value="${escapeHtml(p.person_uuid)}">${escapeHtml(p.display_name)} (${Number(p.matched_photo_count || 0).toLocaleString()})</option>`
      ));
      personSel.innerHTML = `<option value="">All People</option>` + opts.join("");
      personSel.value = (state.syncedPeople || []).some((p) => p.person_uuid === prev) ? prev : "";
      state.mediaPersonUuid = personSel.value;
    }

    if (chatSel && (!state.allChats || !state.allChats.length)) {
      try {
        const data = await api("/api/chats?sort=last_post_desc");
        if (Array.isArray(data?.chats)) state.allChats = data.chats;
      } catch (_) {}
    }
    if (chatSel) {
      const prev = state.mediaChatJid || "";
      const opts = (state.allChats || []).map((c) => (
        `<option value="${escapeHtml(c.chat_jid)}">${escapeHtml(c.display_name || c.chat_jid)}</option>`
      ));
      chatSel.innerHTML = `<option value="">All Chats</option>` + opts.join("");
      chatSel.value = (state.allChats || []).some((c) => c.chat_jid === prev) ? prev : "";
      state.mediaChatJid = chatSel.value;
      updateChatFilterIgnoreBtn();
    }
    renderMediaActiveFilterChips();
  }

  function applyIgnoredChatsResponse(data) {
    const ignored = Array.isArray(data?.ignored_chats) ? data.ignored_chats : [];
    const suggestions = Array.isArray(data?.noise_suggestions) ? data.noise_suggestions : [];
    state.ignoredChatsData = { ignored_chats: ignored, noise_suggestions: suggestions };
    state.ignoredChatJids = new Set(ignored.map((c) => c.chat_jid).filter(Boolean));
    if (state.mediaCounts) {
      state.mediaCounts.ignored_chats_count = ignored.length;
    }
    updateChatFilterIgnoreBtn();
    renderMediaGalleryCounts();
  }

  async function loadIgnoredChatsState() {
    try {
      const data = await api("/api/media/ignored-chats" + vaultQueryParam("?"));
      applyIgnoredChatsResponse(data);
      return data;
    } catch (_) {
      return null;
    }
  }

  function updateChatFilterIgnoreBtn() {
    const btn = $("#media-chat-ignore-btn");
    if (!btn) return;
    const jid = state.mediaChatJid || "";
    if (!jid) {
      btn.classList.add("hidden");
      return;
    }
    const isIgnored = state.ignoredChatJids.has(jid);
    btn.classList.remove("hidden");
    btn.textContent = isIgnored ? "Un-ignore Chat" : "Ignore Chat";
  }

  function dateInputToUnixTs(val, endOfDay = false) {
    const s = String(val || "").trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
    const [y, m, d] = s.split("-").map(Number);
    const dt = endOfDay
      ? new Date(y, m - 1, d, 23, 59, 59, 999)
      : new Date(y, m - 1, d, 0, 0, 0, 0);
    const ts = dt.getTime() / 1000;
    return Number.isFinite(ts) ? ts : null;
  }

  function buildMediaFilterPayload() {
    const payload = {
      bucket: state.mediaBucket,
      status: state.mediaStatus,
      media_type: state.mediaType,
      has_named_person: state.mediaHasNamedPerson,
      has_priority_person: state.mediaHasPriorityPerson,
      sort: state.mediaSort || "priority",
    };
    if (state.mediaStatus === "likely" && state.mediaLikelyQuality && state.mediaLikelyQuality !== "all") {
      payload.quality = state.mediaLikelyQuality;
    }
    if (state.mediaLibraryId) payload.library_id = state.mediaLibraryId;
    if (state.mediaPersonUuid) payload.person_uuid = state.mediaPersonUuid;
    if (state.mediaChatJid) payload.chat_jid = state.mediaChatJid;
    if (state.mediaQ) payload.q = state.mediaQ;
    const fromTs = dateInputToUnixTs(state.mediaFromDate, false);
    const toTs = dateInputToUnixTs(state.mediaToDate, true);
    if (fromTs !== null) payload.from_ts = fromTs;
    if (toTs !== null) payload.to_ts = toTs;
    return payload;
  }

  function buildMediaQueryString({ offset = 0, limit = 60, idsOnly = false } = {}) {
    const params = new URLSearchParams({
      bucket: state.mediaBucket,
      status: state.mediaStatus,
      media_type: state.mediaType,
      has_named_person: state.mediaHasNamedPerson ? "1" : "0",
      sort: state.mediaSort || "priority",
      offset: String(offset),
      limit: String(limit),
    });
    if (state.mediaStatus === "likely" && state.mediaLikelyQuality && state.mediaLikelyQuality !== "all") {
      params.set("quality", state.mediaLikelyQuality);
    }
    if (state.mediaHasPriorityPerson) params.set("has_priority_person", "1");
    if (state.mediaLibraryId) params.set("library_id", state.mediaLibraryId);
    if (state.mediaPersonUuid) params.set("person_uuid", state.mediaPersonUuid);
    if (state.mediaChatJid) params.set("chat_jid", state.mediaChatJid);
    if (state.mediaQ) params.set("q", state.mediaQ);
    const fromTs = dateInputToUnixTs(state.mediaFromDate, false);
    const toTs = dateInputToUnixTs(state.mediaToDate, true);
    if (fromTs !== null) params.set("from_ts", String(fromTs));
    if (toTs !== null) params.set("to_ts", String(toTs));
    if (idsOnly) params.set("ids_only", "1");
    if (state.activeLocationId) params.set("vault", state.activeLocationId);
    return params.toString();
  }

  function countActiveMediaDrawerFilters() {
    let n = 0;
    if (state.mediaPersonUuid) n += 1;
    if (state.mediaChatJid) n += 1;
    if (state.mediaLibraryId) n += 1;
    if (state.mediaHasNamedPerson) n += 1;
    if (state.mediaFromDate) n += 1;
    if (state.mediaToDate) n += 1;
    return n;
  }

  function syncMediaFilterInputsFromState() {
    const searchEl = $("#media-search");
    if (searchEl && searchEl.value !== (state.mediaQ || "")) searchEl.value = state.mediaQ || "";
    const sortEl = $("#media-sort");
    if (sortEl) sortEl.value = state.mediaSort || "priority";
    const prioEl = $("#media-has-priority-person");
    if (prioEl) prioEl.checked = Boolean(state.mediaHasPriorityPerson);
    const namedEl = $("#media-has-named-person");
    if (namedEl) namedEl.checked = Boolean(state.mediaHasNamedPerson);
    const personEl = $("#media-person-filter");
    if (personEl) personEl.value = state.mediaPersonUuid || "";
    const chatEl = $("#media-chat-filter");
    if (chatEl) chatEl.value = state.mediaChatJid || "";
    const libEl = $("#media-library-filter");
    if (libEl) libEl.value = state.mediaLibraryId || "";
    const fromEl = $("#media-from-date");
    if (fromEl) fromEl.value = state.mediaFromDate || "";
    const toEl = $("#media-to-date");
    if (toEl) toEl.value = state.mediaToDate || "";
    updateChatFilterIgnoreBtn();
  }

  function getMediaFilterChips() {
    const chips = [];
    if (state.mediaQ) {
      chips.push({ key: "q", label: `Search: "${state.mediaQ}"` });
    }
    if (state.mediaType && state.mediaType !== "all") {
      chips.push({ key: "type", label: `Type: ${state.mediaType === "photo" ? "Photo" : "Video"}` });
    }
    if (state.mediaHasPriorityPerson) {
      chips.push({ key: "priorityOnly", label: "★ Priority Only" });
    }
    if (state.mediaHasNamedPerson) {
      chips.push({ key: "hasNamedPerson", label: "Has Named Person" });
    }
    if (state.mediaPersonUuid) {
      const p = (state.syncedPeople || []).find((x) => x.person_uuid === state.mediaPersonUuid);
      const name = p?.display_name || $("#media-person-filter")?.selectedOptions?.[0]?.textContent || state.mediaPersonUuid;
      chips.push({ key: "person", label: `Person: ${name}` });
    }
    if (state.mediaChatJid) {
      const c = (state.allChats || []).find((x) => x.chat_jid === state.mediaChatJid);
      const name = c?.display_name || $("#media-chat-filter")?.selectedOptions?.[0]?.textContent || state.mediaChatJid;
      chips.push({ key: "chat", label: `Chat: ${name}` });
    }
    if (state.mediaLibraryId) {
      const libs = state.photosSyncStatus?.libraries || [];
      const lib = libs.find((x) => x.id === state.mediaLibraryId);
      const name = lib?.label || state.mediaLibraryId;
      chips.push({ key: "library", label: `Library: ${name}` });
    }
    if (state.mediaFromDate) {
      chips.push({ key: "fromDate", label: `From: ${state.mediaFromDate}` });
    }
    if (state.mediaToDate) {
      chips.push({ key: "toDate", label: `To: ${state.mediaToDate}` });
    }
    return chips;
  }

  function renderMediaActiveFilterChips() {
    const chipsEl = $("#media-active-filter-chips");
    const chips = getMediaFilterChips();
    const resetBtn = $("#media-reset-filters-btn");
    if (resetBtn) {
      resetBtn.disabled = chips.length === 0 && (state.mediaSort || "priority") === "priority";
    }
    if (!chipsEl) return;
    if (!chips.length) {
      chipsEl.innerHTML = "";
      chipsEl.classList.add("hidden");
      return;
    }
    const itemsHtml = chips.map((ch) => (
      `<span class="media-filter-chip"><span class="media-filter-chip-label" title="${escapeHtml(ch.label)}">${escapeHtml(ch.label)}</span><button type="button" class="media-filter-chip-x" data-clear-filter="${escapeHtml(ch.key)}" aria-label="Remove ${escapeHtml(ch.label)}">×</button></span>`
    )).join("");
    const clearAllHtml = chips.length >= 2
      ? `<button type="button" class="media-chip-clear-all" data-clear-all-filters="1">Clear all</button>`
      : "";
    chipsEl.innerHTML = itemsHtml + clearAllHtml;
    chipsEl.classList.remove("hidden");
  }

  function clearMediaFilter(key) {
    if (key === "q") state.mediaQ = "";
    else if (key === "type") state.mediaType = "all";
    else if (key === "priorityOnly") state.mediaHasPriorityPerson = false;
    else if (key === "hasNamedPerson") state.mediaHasNamedPerson = false;
    else if (key === "person") state.mediaPersonUuid = "";
    else if (key === "chat") state.mediaChatJid = "";
    else if (key === "library") state.mediaLibraryId = "";
    else if (key === "fromDate") state.mediaFromDate = "";
    else if (key === "toDate") state.mediaToDate = "";
    state.mediaLastToggledSha = null;
    syncMediaFilterInputsFromState();
    loadMediaGallery();
  }

  function resetAllMediaFilters() {
    state.mediaQ = "";
    state.mediaSort = "priority";
    state.mediaType = "all";
    state.mediaHasPriorityPerson = false;
    state.mediaHasNamedPerson = false;
    state.mediaPersonUuid = "";
    state.mediaChatJid = "";
    state.mediaLibraryId = "";
    state.mediaFromDate = "";
    state.mediaToDate = "";
    state.mediaLastToggledSha = null;
    syncMediaFilterInputsFromState();
    loadMediaGallery();
  }

  function renderMediaGalleryCounts() {
    const c = state.mediaCounts || {};
    const inEl = $("#media-bucket-in-count");
    const outEl = $("#media-bucket-out-count");
    if (inEl) inEl.textContent = Number(c.in_total || 0).toLocaleString();
    if (outEl) outEl.textContent = Number(c.out_total || 0).toLocaleString();

    $$("#media-bucket-tabs .media-bucket-tab").forEach((tab) => {
      const isAct = (tab.dataset.mediaBucket || "in") === state.mediaBucket;
      tab.classList.toggle("active", isAct);
      tab.setAttribute("aria-selected", isAct ? "true" : "false");
    });

    const cntMap = {
      unsaved: "#media-count-unsaved",
      likely: "#media-count-likely",
      queued: "#media-count-queued",
      saved: "#media-count-saved",
      ignored: "#media-count-ignored",
      all: "#media-count-all",
    };
    Object.entries(cntMap).forEach(([k, sel]) => {
      const el = $(sel);
      if (!el) return;
      const val = k === "all" ? Number(c.total || 0) : Number(c[k] || 0);
      el.textContent = val.toLocaleString();
    });

    $$("#media-status-pills .pill").forEach((pill) => {
      pill.classList.toggle("active", (pill.dataset.mediaStatus || "unsaved") === state.mediaStatus);
    });

    // Likely quality sub-tabs bar
    const qualityBar = $("#media-likely-quality-bar");
    const isLikely = state.mediaStatus === "likely";
    if (!isLikely && state.mediaLikelyQuality !== "all") {
      state.mediaLikelyQuality = "all";
    }
    if (qualityBar) {
      qualityBar.classList.toggle("hidden", !isLikely);
      const vbEl = $("#media-quality-count-vault-better");
      const sameEl = $("#media-quality-count-same");
      const pbEl = $("#media-quality-count-photos-better");
      const vbCnt = Number(c.likely_vault_better || 0);
      const sameCnt = Number(c.likely_same || 0);
      const pbCnt = Number(c.likely_photos_better || 0);
      if (vbEl) vbEl.textContent = vbCnt.toLocaleString();
      if (sameEl) sameEl.textContent = sameCnt.toLocaleString();
      if (pbEl) pbEl.textContent = pbCnt.toLocaleString();
      $$("#media-likely-quality-bar [data-media-quality]").forEach((btn) => {
        btn.classList.toggle("active", (btn.dataset.mediaQuality || "all") === state.mediaLikelyQuality);
      });
      const ignPbBtn = $("#media-ignore-photos-better-btn");
      if (ignPbBtn) {
        ignPbBtn.classList.toggle("hidden", !isLikely || pbCnt <= 0);
        ignPbBtn.textContent = `Ignore Photos Better (${pbCnt.toLocaleString()})`;
      }
    }

    $$("#media-type-pills [data-media-type]").forEach((btn) => {
      const isAct = (btn.dataset.mediaType || "all") === state.mediaType;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-pressed", isAct ? "true" : "false");
    });

    const prioCntEl = $("#media-priority-people-count");
    if (prioCntEl) {
      const prioCnt = c.priority_people_count != null
        ? Number(c.priority_people_count || 0)
        : (state.syncedPeople || []).filter((p) => p.is_priority).length;
      prioCntEl.textContent = prioCnt.toLocaleString();
    }
    const ignChatsCntEl = $("#media-ignored-chats-count");
    if (ignChatsCntEl) {
      const ignCnt = c.ignored_chats_count != null
        ? Number(c.ignored_chats_count || 0)
        : state.ignoredChatJids.size;
      ignChatsCntEl.textContent = ignCnt.toLocaleString();
    }

    const activeFilters = countActiveMediaDrawerFilters();
    const toggleBtn = $("#media-filters-toggle-btn");
    const badgeEl = $("#media-filters-badge");
    if (toggleBtn) toggleBtn.classList.toggle("has-active-filters", activeFilters > 0);
    if (badgeEl) {
      badgeEl.classList.toggle("hidden", activeFilters === 0);
      badgeEl.textContent = String(activeFilters);
    }

    const total = Number(state.mediaTotal || 0);
    const markBtn = $("#media-mark-filtered-btn");
    const ignBtn = $("#media-ignore-filtered-btn");
    if (markBtn) {
      markBtn.textContent = total > 0 ? `Mark Filtered (${total.toLocaleString()})` : "Mark Filtered";
      markBtn.disabled = total === 0;
    }
    if (ignBtn) {
      ignBtn.textContent = total > 0 ? `Ignore Filtered (${total.toLocaleString()})` : "Ignore Filtered";
      ignBtn.disabled = total === 0;
    }

    const metaEl = $("#media-results-meta");
    if (metaEl) {
      const hiddenIgn = Number(c.hidden_by_ignored_chats || 0);
      const hiddenNote = hiddenIgn > 0 ? ` · ${hiddenIgn.toLocaleString()} hidden from ignored chats` : "";
      if (!total) {
        metaEl.textContent = `0 items${hiddenNote}`;
      } else if (state.mediaItems.length < total) {
        metaEl.textContent = `${state.mediaItems.length.toLocaleString()} of ${total.toLocaleString()} items${hiddenNote}`;
      } else {
        metaEl.textContent = `${total.toLocaleString()} item${total === 1 ? "" : "s"}${hiddenNote}`;
      }
    }
    renderMediaActiveFilterChips();
  }

  function renderMediaBulkBar() {
    const bar = $("#media-bulk-bar");
    if (!bar) return;
    const showView = state.view === "media" || state.view === "people";
    const qs = state.queuedSummary || {};
    const queued = Number(qs.queued_count || 0);
    const queuedBytes = Number(qs.queued_bytes || 0);
    const queuedLikely = Number(qs.queued_likely || 0);
    const saveJob = state.photosSyncStatus?.save_job || {};
    const running = Boolean(saveJob.running);
    const failed = Number(saveJob.failed || 0);
    const hasAlert = Boolean(state.mediaBulkAlert);

    if (queued === 0 || queuedLikely === 0 || running) {
      state.mediaBulkLikelyWarnOpen = false;
    }
    const showWarn = Boolean(state.mediaBulkLikelyWarnOpen) && queued > 0 && queuedLikely > 0 && !running;
    const showProgress = running || failed > 0;
    const visible = showView && (queued > 0 || running || showWarn || hasAlert || showProgress);

    if (!visible) {
      state.mediaBulkSheetOpen = false;
    }
    bar.classList.toggle("hidden", !visible);
    $("#view-media")?.classList.toggle("has-save-dock", visible && state.view === "media");
    $("#view-people")?.classList.toggle("has-save-dock", visible && state.view === "people");

    const expandBtn = $("#media-bulk-expand-btn");
    const moreBtn = $("#media-bulk-more-btn");
    const sheetEl = $("#media-bulk-sheet");
    if (expandBtn) {
      const arrow = state.mediaBulkSheetOpen ? "▾" : "▴";
      expandBtn.textContent = `✓ ${queued.toLocaleString()} · ${fmtMediaBulkBytes(queuedBytes)} ${arrow}`;
      expandBtn.setAttribute("aria-expanded", state.mediaBulkSheetOpen ? "true" : "false");
    }
    if (moreBtn) {
      moreBtn.setAttribute("aria-expanded", state.mediaBulkSheetOpen ? "true" : "false");
    }
    if (sheetEl) {
      sheetEl.classList.toggle("hidden", !state.mediaBulkSheetOpen || !visible);
    }

    const libSel = $("#media-bulk-library");
    const hasLib = Boolean(libSel && libSel.value);
    const saveBtn = $("#media-bulk-save-btn");
    const exportBtn = $("#media-bulk-export-btn");
    const clearBtn = $("#media-bulk-clear-btn");
    const viewQueuedBtn = $("#media-bulk-view-queued-btn");

    if (saveBtn) {
      const fullSpan = saveBtn.querySelector(".dock-save-label-full");
      const compactSpan = saveBtn.querySelector(".dock-save-label-compact");
      if (fullSpan) fullSpan.textContent = "Save to Photos";
      if (compactSpan) compactSpan.textContent = `Save (${queued.toLocaleString()})`;
      saveBtn.disabled = queued === 0 || running || !hasLib;
    }
    if (exportBtn) {
      exportBtn.textContent = `Export to Folder (${queued.toLocaleString()})`;
      exportBtn.disabled = queued === 0;
    }
    if (clearBtn) {
      clearBtn.disabled = queued === 0 || running;
    }
    if (viewQueuedBtn) {
      viewQueuedBtn.disabled = queued === 0;
    }

    const warnEl = $("#media-bulk-likely-warn");
    const warnTextEl = $("#media-bulk-likely-warn-text");
    if (warnEl) {
      warnEl.classList.toggle("hidden", !showWarn);
      if (showWarn && warnTextEl) {
        warnTextEl.textContent = `${queuedLikely.toLocaleString()} of ${queued.toLocaleString()} queued items look similar to existing Photos originals (e.g. AirDrop/camera full-res).`;
      }
    }

    const progWrap = $("#media-save-progress-wrap");
    const progText = $("#media-save-progress-text");
    const progBar = $("#media-save-progress-bar");
    const cancelBtn = $("#media-save-cancel-btn");
    const retryBtn = $("#media-save-retry-btn");
    const errToggle = $("#media-save-errors-toggle");
    const errList = $("#media-save-errors-list");

    if (progWrap) progWrap.classList.toggle("hidden", !showProgress);

    if (showProgress) {
      const total = Math.max(0, Number(saveJob.total || 0));
      const done = Math.max(0, Number(saveJob.done || 0));
      const saved = Math.max(0, Number(saveJob.saved || 0));
      const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
      if (progBar) progBar.style.width = `${pct}%`;

      if (progText) {
        if (running) {
          progText.textContent = `Saving ${done.toLocaleString()} / ${total.toLocaleString()} to ${saveJob.library_label || "Photos"}… (${saved.toLocaleString()} saved)`;
        } else {
          progText.textContent = `Finished: ${saved.toLocaleString()} saved, ${failed.toLocaleString()} failed`;
        }
      }
      if (cancelBtn) cancelBtn.classList.toggle("hidden", !running);
      const failedShas = Array.isArray(saveJob.failed_shas) ? saveJob.failed_shas : [];
      if (retryBtn) {
        retryBtn.classList.toggle("hidden", running || failed === 0 || !failedShas.length);
        retryBtn.textContent = `Retry Failed (${failed.toLocaleString()})`;
      }
      const errs = Array.isArray(saveJob.errors) ? saveJob.errors : [];
      if (errToggle) {
        errToggle.classList.toggle("hidden", !errs.length);
        errToggle.textContent = state.mediaBulkErrorsExpanded ? "Hide Details" : `Details (${errs.length})`;
      }
      if (errList) {
        errList.classList.toggle("hidden", !state.mediaBulkErrorsExpanded || !errs.length);
        errList.innerHTML = errs.map((e) => `<div>${escapeHtml(typeof e === "string" ? e : JSON.stringify(e))}</div>`).join("");
      }
    }
  }

  function itemHasVisualMatch(it) {
    const vMatches = Array.isArray(it?.visual_matches) ? it.visual_matches : [];
    if (!vMatches.length) return false;
    if (state.mediaLibraryId) {
      return vMatches.some((m) => m.library_id === state.mediaLibraryId);
    }
    return true;
  }

  function applyItemTriageLocal(it, newTriage) {
    const oldStatus = it.status;
    it.triage = newTriage;
    const savedLibs = Array.isArray(it.saved_libraries) ? it.saved_libraries : [];
    const isSaved = state.mediaLibraryId
      ? savedLibs.some((l) => l.id === state.mediaLibraryId)
      : savedLibs.length > 0;
    const hasVisual = !isSaved && itemHasVisualMatch(it);
    const newStatus = isSaved
      ? "saved"
      : (newTriage === "queued"
        ? "queued"
        : (newTriage === "ignored" ? "ignored" : (hasVisual ? "likely" : "unsaved")));
    it.status = newStatus;

    if (oldStatus !== newStatus && state.mediaCounts) {
      if (typeof state.mediaCounts[oldStatus] === "number") {
        state.mediaCounts[oldStatus] = Math.max(0, state.mediaCounts[oldStatus] - 1);
      }
      if (typeof state.mediaCounts[newStatus] === "number") {
        state.mediaCounts[newStatus] += 1;
      }
      const sz = Number(it.size || 0);
      if (oldStatus === "queued") {
        state.mediaCounts.queued_bytes = Math.max(0, Number(state.mediaCounts.queued_bytes || 0) - sz);
        if (hasVisual && typeof state.mediaCounts.queued_likely === "number") {
          state.mediaCounts.queued_likely = Math.max(0, state.mediaCounts.queued_likely - 1);
        }
      }
      if (newStatus === "queued") {
        state.mediaCounts.queued_bytes = Number(state.mediaCounts.queued_bytes || 0) + sz;
        if (hasVisual) {
          state.mediaCounts.queued_likely = Number(state.mediaCounts.queued_likely || 0) + 1;
        }
      }
    }
  }

  function updateMediaCardElementInPlace(cardEl, it) {
    if (!cardEl || !it) return;
    cardEl.classList.toggle("is-queued", it.triage === "queued");
    const cb = cardEl.querySelector("[data-media-check]");
    if (cb) cb.checked = it.triage === "queued";
    const actBtn = cardEl.querySelector(".media-card-ignore-btn");
    if (actBtn) {
      const isIgnored = it.status === "ignored" || it.triage === "ignored";
      actBtn.classList.toggle("is-restore", isIgnored);
      actBtn.title = isIgnored ? "Restore from Ignored" : "Ignore";
      actBtn.textContent = isIgnored ? "↺" : "✕";
    }
    const bottomLeft = cardEl.querySelector(".media-card-bottom-left");
    if (bottomLeft) {
      bottomLeft.querySelector(".photos-status-badge")?.remove();
      const badgeHtml = renderPhotosStatusBadge(it.saved_libraries, it.triage, it.visual_matches, { visualQuality: it.visual_quality });
      if (badgeHtml) bottomLeft.insertAdjacentHTML("afterbegin", badgeHtml);
    }
  }

  async function handleMediaCheckboxClick(idx, wantQueued, shiftKey) {
    const clicked = state.mediaItems[idx];
    if (!clicked) return;
    const targetState = wantQueued ? "queued" : "clear";
    let indices = [idx];

    if (shiftKey && state.mediaLastToggledSha) {
      const lastIdx = state.mediaItems.findIndex((it) => it.sha256 === state.mediaLastToggledSha);
      if (lastIdx >= 0) {
        const lo = Math.min(lastIdx, idx);
        const hi = Math.max(lastIdx, idx);
        indices = [];
        for (let i = lo; i <= hi; i++) indices.push(i);
      }
    }
    state.mediaLastToggledSha = clicked.sha256;

    const shas = indices.map((i) => state.mediaItems[i]?.sha256).filter(Boolean);
    if (!shas.length) return;

    try {
      await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ state: targetState, shas }),
      });
    } catch (err) {
      showToast(`Failed to update mark: ${err.message}`);
      const cb = document.querySelector(`#media-gallery-grid [data-media-check="${idx}"]`);
      if (cb) cb.checked = !wantQueued;
      return;
    }

    const newTriage = targetState === "queued" ? "queued" : null;
    for (const i of indices) {
      const item = state.mediaItems[i];
      if (!item) continue;
      applyItemTriageLocal(item, newTriage);
      const lb = state.mediaLightboxItems?.[i];
      if (lb) lb.triage = newTriage;
      const cardEl = document.querySelector(`#media-gallery-grid .media-card[data-media-idx="${i}"]`);
      updateMediaCardElementInPlace(cardEl, item);
    }
    renderMediaGalleryCounts();
    refreshQueuedSummary();
  }

  async function triageSingleMediaCard(idx, nextState) {
    const item = state.mediaItems[idx];
    if (!item) return;
    const cardEl = document.querySelector(`#media-gallery-grid .media-card[data-media-idx="${idx}"]`);

    try {
      await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ state: nextState, shas: [item.sha256] }),
      });
    } catch (err) {
      showToast(`Action failed: ${err.message}`);
      return;
    }

    const newTriage = nextState === "clear" ? null : nextState;
    applyItemTriageLocal(item, newTriage);
    const lb = state.mediaLightboxItems?.[idx];
    if (lb) lb.triage = newTriage;

    const shouldRemove =
      (nextState === "ignored" && state.mediaStatus !== "all" && state.mediaStatus !== "ignored") ||
      (nextState === "clear" && state.mediaStatus === "ignored");

    if (shouldRemove && cardEl) {
      cardEl.classList.add("is-removing");
      state.mediaTotal = Math.max(0, Number(state.mediaTotal || 0) - 1);
      setTimeout(() => {
        const rmIdx = state.mediaItems.findIndex((x) => x.sha256 === item.sha256);
        if (rmIdx >= 0) state.mediaItems.splice(rmIdx, 1);
        const scrollEl = $("#media-panel-scroll");
        const prevScroll = scrollEl ? scrollEl.scrollTop : 0;
        renderMediaGalleryGrid();
        renderMediaGalleryCounts();
        refreshQueuedSummary();
        if (scrollEl) scrollEl.scrollTop = prevScroll;
      }, 150);
    } else {
      updateMediaCardElementInPlace(cardEl, item);
      renderMediaGalleryCounts();
      refreshQueuedSummary();
    }
  }

  function renderMediaGalleryGrid() {
    const gridEl = $("#media-gallery-grid");
    const moreWrap = $("#media-load-more-wrap");
    if (!gridEl || !moreWrap) return;

    if (!state.mediaItems.length) {
      const msg = state.mediaStatus === "unsaved"
        ? "No unsaved media matches your filters."
        : (state.mediaStatus === "likely"
          ? "No likely duplicate media matches your filters."
          : "No media items match your current filters.");
      gridEl.innerHTML = `<div class="muted small" style="padding:24px 0">${msg}</div>`;
      moreWrap.classList.add("hidden");
      state.mediaLightboxItems = [];
      return;
    }

    const lbItems = state.mediaItems.map((it) => {
      const isVid = it.media_type === "video" || isVideoMediaItem(it);
      return {
        src: mediaUrlFor(it.sha256),
        caption: it.caption || it.filename || "",
        stanzaId: it.stanza_id || null,
        sha256: it.sha256,
        chatJid: it.chat_jid || null,
        mentions: null,
        mime: it.mime || "",
        msgType: isVid ? 2 : 1,
        poster: isVid ? mediaUrlFor(it.sha256, "thumb=1") : "",
        savedLibraries: Array.isArray(it.saved_libraries) ? it.saved_libraries : [],
        triage: it.triage ?? null,
        visualMatches: Array.isArray(it.visual_matches) ? it.visual_matches : [],
        visualQuality: it.visual_quality ?? null,
        width: Number(it.width || 0),
        height: Number(it.height || 0),
        size: Number(it.size || 0),
        durationS: Number(it.duration_s || 0),
        latestTs: it.latest_ts ?? 0,
      };
    });
    state.mediaLightboxItems = lbItems;

    gridEl.innerHTML = state.mediaItems.map((it, idx) => {
      const isVid = it.media_type === "video" || isVideoMediaItem(it);
      const thumbUrl = mediaUrlFor(it.sha256, "thumb=1");
      const isQueued = it.triage === "queued";
      const isIgnored = it.status === "ignored" || it.triage === "ignored";
      const photosBadge = renderPhotosStatusBadge(
        it.saved_libraries,
        it.triage,
        it.visual_matches,
        { visualQuality: it.visual_quality },
      );
      const named = Array.isArray(it.named_people) ? it.named_people : [];
      const faceCount = Number(it.face_count || 0);
      let facePill = "";
      if (faceCount > 0) {
        const hint = named.length
          ? `${faceCount} · ${named.slice(0, 2).map((p) => p.display_name).join(", ")}${named.length > 2 ? "…" : ""}`
          : String(faceCount);
        facePill = `<span class="media-face-pill" title="${escapeHtml(named.map((p) => p.display_name).join(", ") || `${faceCount} face(s)`)}">👤 ${escapeHtml(hint)}</span>`;
      }
      const videoBadge = isVid
        ? `<span class="info-play-badge people-video-badge">${escapeHtml(fmtVideoDuration(it.duration_s))}</span>`
        : "";
      const actionBtn = isIgnored
        ? `<button type="button" class="media-card-ignore-btn is-restore" data-media-action-idx="${idx}" title="Restore from Ignored">↺</button>`
        : `<button type="button" class="media-card-ignore-btn" data-media-action-idx="${idx}" title="Ignore">✕</button>`;
      const chatName = it.chat_name || it.chat_jid || "";
      const dateStr = fmtDate(it.latest_ts);
      const subParts = [fmtBytes(it.size)];
      if (it.caption) subParts.push(it.caption);
      else if (it.filename) subParts.push(it.filename);

      return `
        <div class="people-media-card media-card${isQueued ? " is-queued" : ""}" data-media-idx="${idx}">
          <div class="people-media-thumb-wrap">
            <label class="media-card-check-wrap" title="Mark to save (Shift+click for range)">
              <input type="checkbox" data-media-check="${idx}" ${isQueued ? "checked" : ""}>
            </label>
            ${actionBtn}
            <img loading="lazy" src="${escapeHtml(thumbUrl)}" alt="${escapeHtml(it.caption || chatName)}">
            <div class="media-card-bottom-left">${photosBadge}${facePill}</div>
            ${videoBadge}
          </div>
          <div class="media-card-meta-stack">
            <div class="media-card-meta-top">
              <span class="people-media-chat" title="${escapeHtml(chatName)}">${escapeHtml(chatName)}</span>
              <span class="muted small">${escapeHtml(dateStr)}</span>
            </div>
            <div class="media-card-sub" title="${escapeHtml(subParts.join(" · "))}">${escapeHtml(subParts.join(" · "))}</div>
          </div>
        </div>
      `;
    }).join("");

    gridEl.querySelectorAll(".media-card-check-wrap").forEach((lbl) => {
      lbl.addEventListener("click", (ev) => ev.stopPropagation());
    });
    gridEl.querySelectorAll("[data-media-check]").forEach((cb) => {
      cb.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const idx = Number(cb.dataset.mediaCheck);
        handleMediaCheckboxClick(idx, cb.checked, ev.shiftKey);
      });
    });
    gridEl.querySelectorAll("[data-media-action-idx]").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const nextState = btn.classList.contains("is-restore") ? "clear" : "ignored";
        triageSingleMediaCard(Number(btn.dataset.mediaActionIdx), nextState);
      });
    });
    gridEl.querySelectorAll("[data-media-idx]").forEach((card) => {
      card.addEventListener("click", () => {
        const idx = Number(card.dataset.mediaIdx);
        const item = lbItems[idx];
        if (!item) return;
        openLightbox(item.src, item.caption, item.stanzaId, lbItems, idx, item);
      });
    });

    moreWrap.classList.toggle("hidden", state.mediaItems.length >= Number(state.mediaTotal || 0));
  }

  async function loadMediaGallery({ append = false, preserveScroll = false, silent = false, limitOverride = null } = {}) {
    const seq = ++mediaLoadSeq;
    const gridEl = $("#media-gallery-grid");
    const moreWrap = $("#media-load-more-wrap");
    const scrollEl = $("#media-panel-scroll");
    const prevScroll = preserveScroll && scrollEl ? scrollEl.scrollTop : 0;

    if (!append && !silent && gridEl) {
      gridEl.innerHTML = loadingMarkup("Loading media…");
      if (moreWrap) moreWrap.classList.add("hidden");
    }

    const offset = append ? state.mediaItems.length : 0;
    const limit = limitOverride || 60;
    const qs = buildMediaQueryString({ offset, limit });

    let data;
    try {
      data = await api(`/api/media?${qs}`);
    } catch (err) {
      if (seq !== mediaLoadSeq) return;
      if (gridEl && !silent) {
        gridEl.innerHTML = `<div class="chat-loading-state chat-loading-error" role="alert">Failed to load media: ${escapeHtml(err.message)}</div>`;
      }
      return;
    }
    if (seq !== mediaLoadSeq) return;

    const newItems = Array.isArray(data?.items) ? data.items : [];
    state.mediaItems = append ? [...state.mediaItems, ...newItems] : newItems;
    state.mediaTotal = Number(data?.total || 0);
    if (data?.counts && typeof data.counts === "object") {
      state.mediaCounts = data.counts;
    }
    state.mediaLoaded = true;

    renderMediaGalleryCounts();
    renderMediaGalleryGrid();
    renderMediaBulkBar();
    if (preserveScroll && scrollEl) {
      scrollEl.scrollTop = prevScroll;
    }
  }

  function refreshMediaGalleryInPlace() {
    const limit = Math.min(500, Math.max(60, state.mediaItems.length || 60));
    return loadMediaGallery({ append: false, preserveScroll: true, silent: true, limitOverride: limit });
  }

  async function loadMediaView() {
    updateMediaAddLibModeUi();
    await Promise.all([
      loadPhotosSyncStatus({ schedulePoll: true }),
      loadMediaFilterOptions(),
      loadIgnoredChatsState(),
    ]);
    await loadMediaGallery({ append: false });
  }

  async function startPhotosSync(libraryId = null) {
    const syncBtn = $("#media-sync-btn");
    if (syncBtn) syncBtn.disabled = true;
    try {
      const body = libraryId ? { library_id: libraryId } : {};
      await api("/api/photos-sync/sync" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify(body),
      });
      await loadPhotosSyncStatus({ schedulePoll: true });
      showToast("Apple Photos library sync started");
    } catch (err) {
      showToast(`Sync failed: ${err.message}`);
      await loadPhotosSyncStatus({ schedulePoll: true });
    }
  }

  async function removePhotosLibrary(libId) {
    const libs = Array.isArray(state.photosSyncStatus?.libraries) ? state.photosSyncStatus.libraries : [];
    const remaining = libs
      .filter((l) => l.id !== libId)
      .map((l) => ({
        label: l.label || "",
        mode: l.mode || "ssh",
        ssh_host: l.ssh_host || "",
        library_path: l.library_path || "",
      }));
    try {
      const st = await api("/api/photos-sync/libraries" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ libraries: remaining }),
      });
      applyPhotosSyncStatus(st);
      loadMediaGallery({ preserveScroll: true });
      showToast("Library removed");
    } catch (err) {
      showToast(`Failed to remove library: ${err.message}`);
    }
  }

  $("#media-sync-btn").addEventListener("click", () => startPhotosSync(null));
  $("#media-visual-scan-btn").addEventListener("click", async () => {
    const btn = $("#media-visual-scan-btn");
    if (btn) btn.disabled = true;
    try {
      await api("/api/photos-sync/visual-scan" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ scope: "full" }),
      });
      await loadPhotosSyncStatus({ schedulePoll: true });
      showToast("Visual similarity scan started");
    } catch (err) {
      showToast(`Visual scan failed: ${err.message}`);
      await loadPhotosSyncStatus({ schedulePoll: true });
    }
  });
  $("#media-visual-cancel-btn").addEventListener("click", async () => {
    try {
      await api("/api/photos-sync/visual-scan/cancel" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({}),
      });
      await loadPhotosSyncStatus({ schedulePoll: true });
      showToast("Pausing visual similarity scan…");
    } catch (err) {
      showToast(`Pause failed: ${err.message}`);
    }
  });
  $("#media-libraries-toggle-btn").addEventListener("click", () => {
    state.mediaLibrariesOpen = !state.mediaLibrariesOpen;
    $("#media-libraries-panel").classList.toggle("hidden", !state.mediaLibrariesOpen);
  });
  $("#media-libraries-close-btn").addEventListener("click", () => {
    state.mediaLibrariesOpen = false;
    $("#media-libraries-panel").classList.add("hidden");
  });
  $("#media-lib-mode").addEventListener("change", updateMediaAddLibModeUi);

  $("#media-lib-test-btn").addEventListener("click", async () => {
    const mode = ($("#media-lib-mode").value || "ssh").trim();
    const ssh_host = ($("#media-lib-ssh-host").value || "").trim();
    const library_path = ($("#media-lib-path").value || "").trim();
    const btn = $("#media-lib-test-btn");
    btn.disabled = true;
    showMediaLibTestResult("", "Testing library connection…");
    try {
      const res = await api("/api/photos-sync/test-library" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ mode, ssh_host, library_path }),
      });
      if (res.ok) {
        let activeNote = "";
        if (res.active_in_photos === "active" || res.active_in_photos === true) {
          activeNote = " · Active in Photos.app";
        } else if (res.active_in_photos === "not_running") {
          activeNote = " · Photos.app not running";
        } else if (res.active_in_photos === "different_library" || res.active_in_photos === false) {
          activeNote = " · Different library open in Photos.app";
        }
        showMediaLibTestResult("ok", `Connected: ${Number(res.asset_count || 0).toLocaleString()} assets${activeNote}`);
      } else {
        showMediaLibTestResult("err", res.error || res.error_hint || res.error_code || "Connection failed");
      }
    } catch (err) {
      showMediaLibTestResult("err", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  $("#media-library-add-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const label = ($("#media-lib-label").value || "").trim();
    const mode = ($("#media-lib-mode").value || "ssh").trim();
    const ssh_host = ($("#media-lib-ssh-host").value || "").trim();
    const library_path = ($("#media-lib-path").value || "").trim();
    if (!library_path) {
      showMediaLibTestResult("err", "Library path is required.");
      return;
    }
    if (mode === "ssh" && !ssh_host) {
      showMediaLibTestResult("err", "SSH host is required for Remote Mac mode.");
      return;
    }
    const existing = (state.photosSyncStatus?.libraries || []).map((l) => ({
      label: l.label || "",
      mode: l.mode || "ssh",
      ssh_host: l.ssh_host || "",
      library_path: l.library_path || "",
    }));
    existing.push({ label, mode, ssh_host, library_path });
    const addBtn = $("#media-lib-add-btn");
    addBtn.disabled = true;
    try {
      const st = await api("/api/photos-sync/libraries" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({
          libraries: existing,
          photos_sync_enabled: Boolean($("#media-sync-enabled").checked),
          photos_import_album: ($("#media-import-album").value || "").trim(),
        }),
      });
      $("#media-lib-label").value = "";
      $("#media-lib-path").value = "";
      showMediaLibTestResult("ok", "Library saved.");
      applyPhotosSyncStatus(st);
      loadMediaGallery({ preserveScroll: true });
      showToast("Apple Photos library added");
    } catch (err) {
      showMediaLibTestResult("err", err.message);
    } finally {
      addBtn.disabled = false;
    }
  });

  $("#media-settings-save-btn").addEventListener("click", async () => {
    const btn = $("#media-settings-save-btn");
    btn.disabled = true;
    try {
      const st = await api("/api/photos-sync/libraries" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({
          photos_sync_enabled: Boolean($("#media-sync-enabled").checked),
          photos_import_album: ($("#media-import-album").value || "").trim(),
        }),
      });
      applyPhotosSyncStatus(st);
      showToast("Photos sync settings saved");
    } catch (err) {
      showToast(`Failed to save settings: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  // Bucket, Status, Type, and Filter Bar Listeners
  $$("#media-bucket-tabs .media-bucket-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const next = tab.dataset.mediaBucket || "in";
      if (state.mediaBucket === next) return;
      state.mediaBucket = next;
      state.mediaLastToggledSha = null;
      loadMediaGallery();
    });
  });

  $$("#media-status-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const next = pill.dataset.mediaStatus || "unsaved";
      if (state.mediaStatus === next) return;
      state.mediaStatus = next;
      if (next !== "likely") {
        state.mediaLikelyQuality = "all";
      }
      state.mediaLastToggledSha = null;
      populateMediaLibrarySelects(state.photosSyncStatus?.libraries || []);
      loadMediaGallery();
    });
  });

  $$("#media-likely-quality-bar [data-media-quality]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.mediaQuality || "all";
      if (state.mediaLikelyQuality === next) return;
      state.mediaLikelyQuality = next;
      state.mediaLastToggledSha = null;
      loadMediaGallery();
    });
  });

  $("#media-ignore-photos-better-btn").addEventListener("click", async () => {
    const count = Number(state.mediaCounts?.likely_photos_better || 0);
    if (!count) return;
    if (!window.confirm(`Ignore all ${count.toLocaleString()} item(s) where Apple Photos already has a higher-quality copy?`)) {
      return;
    }
    try {
      const res = await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({
          state: "ignored",
          filter: {
            ...buildMediaFilterPayload(),
            status: "likely",
            quality: "photos_better",
          },
        }),
      });
      await loadMediaGallery({ preserveScroll: true });
      await refreshQueuedSummary();
      showToast(`Ignored ${Number(res.updated ?? count).toLocaleString()} item(s)`);
    } catch (err) {
      showToast(`Failed to ignore: ${err.message}`);
    }
  });

  $("#media-filters-toggle-btn").addEventListener("click", () => {
    state.mediaFiltersDrawerOpen = !state.mediaFiltersDrawerOpen;
    const drawer = $("#media-filters-drawer");
    const btn = $("#media-filters-toggle-btn");
    if (drawer) drawer.classList.toggle("is-open", state.mediaFiltersDrawerOpen);
    if (btn) btn.setAttribute("aria-expanded", state.mediaFiltersDrawerOpen ? "true" : "false");
  });

  $$("#media-type-pills [data-media-type]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.mediaType || "all";
      if (state.mediaType === next) return;
      state.mediaType = next;
      state.mediaLastToggledSha = null;
      loadMediaGallery();
    });
  });

  $("#media-has-named-person").addEventListener("change", (ev) => {
    state.mediaHasNamedPerson = Boolean(ev.target.checked);
    loadMediaGallery();
  });
  $("#media-has-priority-person")?.addEventListener("change", (ev) => {
    state.mediaHasPriorityPerson = Boolean(ev.target.checked);
    loadMediaGallery();
  });
  $("#media-library-filter").addEventListener("change", (ev) => {
    state.mediaLibraryId = ev.target.value || "";
    loadMediaGallery();
  });
  $("#media-person-filter").addEventListener("change", (ev) => {
    state.mediaPersonUuid = ev.target.value || "";
    loadMediaGallery();
  });
  $("#media-chat-filter").addEventListener("change", (ev) => {
    state.mediaChatJid = ev.target.value || "";
    updateChatFilterIgnoreBtn();
    loadMediaGallery();
  });
  $("#media-chat-ignore-btn").addEventListener("click", async () => {
    const jid = state.mediaChatJid || "";
    if (!jid) return;
    const wantIgnored = !state.ignoredChatJids.has(jid);
    try {
      const res = await api("/api/media/ignored-chats" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ chat_jids: [jid], ignored: wantIgnored }),
      });
      applyIgnoredChatsResponse(res);
      await loadMediaGallery({ preserveScroll: true });
      showToast(wantIgnored ? "Chat ignored in Media Gallery" : "Chat un-ignored");
    } catch (err) {
      showToast(`Failed: ${err.message}`);
    }
  });
  $("#media-sort").addEventListener("change", (ev) => {
    state.mediaSort = ev.target.value || "priority";
    loadMediaGallery();
  });
  $("#media-search").addEventListener("input", (ev) => {
    state.mediaQ = (ev.target.value || "").trim();
    clearTimeout(mediaSearchDebounce);
    mediaSearchDebounce = setTimeout(() => loadMediaGallery(), 200);
  });
  $("#media-from-date").addEventListener("change", (ev) => {
    state.mediaFromDate = ev.target.value || "";
    loadMediaGallery();
  });
  $("#media-to-date").addEventListener("change", (ev) => {
    state.mediaToDate = ev.target.value || "";
    loadMediaGallery();
  });
  $("#media-reset-filters-btn")?.addEventListener("click", resetAllMediaFilters);
  $("#media-active-filter-chips")?.addEventListener("click", (ev) => {
    const clearBtn = ev.target.closest("[data-clear-filter]");
    if (clearBtn) {
      clearMediaFilter(clearBtn.dataset.clearFilter);
      return;
    }
    if (ev.target.closest("[data-clear-all-filters]")) {
      resetAllMediaFilters();
    }
  });
  $("#media-load-more-btn").addEventListener("click", () => loadMediaGallery({ append: true }));

  // Priority People Modal
  function renderPriorityPeopleModal() {
    const listEl = $("#priority-people-list");
    if (!listEl) return;
    const people = state.syncedPeople || [];
    if (!people.length) {
      listEl.innerHTML = `<div class="muted small">No synced people yet. Sync people in AI → People — Apple Photos Sync.</div>`;
      return;
    }
    listEl.innerHTML = people.map((p) => {
      const isPrio = Boolean(p.is_priority);
      const cnt = Number(p.matched_photo_count || 0);
      return `
        <div class="media-modal-row">
          <div class="media-modal-row-info">
            <span class="media-modal-row-title">${escapeHtml(p.display_name)}</span>
            <span class="muted small">${cnt.toLocaleString()} matched item${cnt === 1 ? "" : "s"}</span>
          </div>
          <button type="button" class="people-star-btn${isPrio ? " is-priority" : ""}" data-modal-person-star="${escapeHtml(p.person_uuid)}" aria-pressed="${isPrio ? "true" : "false"}" title="${isPrio ? "Remove ★ priority" : "Mark as ★ priority person"}">★</button>
        </div>
      `;
    }).join("");
    listEl.querySelectorAll("[data-modal-person-star]").forEach((btn) => {
      btn.addEventListener("click", () => togglePersonPriority(btn.dataset.modalPersonStar));
    });
  }

  async function openPriorityPeopleModal() {
    const modal = $("#priority-people-modal");
    if (!modal) return;
    modal.classList.remove("hidden");
    const listEl = $("#priority-people-list");
    if (listEl) listEl.innerHTML = loadingMarkup("Loading people…");
    try {
      const data = await api("/api/people" + vaultQueryParam("?"));
      if (Array.isArray(data?.people)) {
        state.syncedPeople = sortSyncedPeoplePriorityFirst(data.people);
      }
    } catch (_) {}
    renderPriorityPeopleModal();
  }

  $("#media-priority-people-btn").addEventListener("click", openPriorityPeopleModal);
  $("#priority-people-close").addEventListener("click", () => $("#priority-people-modal").classList.add("hidden"));
  $("#priority-people-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "priority-people-modal") $("#priority-people-modal").classList.add("hidden");
  });

  // Ignored Chats Modal
  async function updateIgnoredChats(chatJids, ignored) {
    const res = await api("/api/media/ignored-chats" + vaultQueryParam("?"), {
      method: "POST",
      body: JSON.stringify({ chat_jids: chatJids, ignored: Boolean(ignored) }),
    });
    applyIgnoredChatsResponse(res);
    renderIgnoredChatsModal();
    if (state.view === "media") {
      await loadMediaGallery({ preserveScroll: true });
    } else {
      state.mediaLoaded = false;
    }
  }

  function renderIgnoredChatsModal() {
    const ignored = state.ignoredChatsData?.ignored_chats || [];
    const suggestions = state.ignoredChatsData?.noise_suggestions || [];
    const addSel = $("#ignored-chat-add-select");
    if (addSel) {
      const prev = addSel.value;
      const available = (state.allChats || []).filter((c) => !state.ignoredChatJids.has(c.chat_jid));
      addSel.innerHTML = `<option value="">Choose a chat to ignore…</option>` +
        available.map((c) => `<option value="${escapeHtml(c.chat_jid)}">${escapeHtml(c.display_name || c.chat_jid)}</option>`).join("");
      if (available.some((c) => c.chat_jid === prev)) addSel.value = prev;
    }

    const sugWrap = $("#ignored-chats-suggestions-wrap");
    const sugList = $("#ignored-chats-suggestions-list");
    if (sugWrap && sugList) {
      sugWrap.classList.toggle("hidden", !suggestions.length);
      sugList.innerHTML = suggestions.map((s) => {
        const metaParts = [];
        if (s.category) metaParts.push(s.category);
        if (s.media_count != null) metaParts.push(`${Number(s.media_count).toLocaleString()} media`);
        if (s.summary) metaParts.push(s.summary);
        return `
          <div class="media-modal-row">
            <div class="media-modal-row-info">
              <span class="media-modal-row-title">${escapeHtml(s.display_name || s.chat_jid)}</span>
              <span class="muted small">${escapeHtml(metaParts.join(" · "))}</span>
            </div>
            <button type="button" class="btn btn-xs btn-ghost" data-ignore-chat-jid="${escapeHtml(s.chat_jid)}">Ignore</button>
          </div>
        `;
      }).join("");
      sugList.querySelectorAll("[data-ignore-chat-jid]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            await updateIgnoredChats([btn.dataset.ignoreChatJid], true);
          } catch (err) {
            showToast(`Failed: ${err.message}`);
            btn.disabled = false;
          }
        });
      });
    }

    const listEl = $("#ignored-chats-list");
    if (listEl) {
      if (!ignored.length) {
        listEl.innerHTML = `<div class="muted small">No ignored chats yet.</div>`;
      } else {
        listEl.innerHTML = ignored.map((c) => {
          const cntText = `${Number(c.media_count || 0).toLocaleString()} media`;
          return `
            <div class="media-modal-row">
              <div class="media-modal-row-info">
                <span class="media-modal-row-title">${escapeHtml(c.display_name || c.chat_jid)}</span>
                <span class="muted small">${escapeHtml(cntText)}</span>
              </div>
              <button type="button" class="btn btn-xs btn-ghost" data-unignore-chat-jid="${escapeHtml(c.chat_jid)}">Un-ignore</button>
            </div>
          `;
        }).join("");
        listEl.querySelectorAll("[data-unignore-chat-jid]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            btn.disabled = true;
            try {
              await updateIgnoredChats([btn.dataset.unignoreChatJid], false);
            } catch (err) {
              showToast(`Failed: ${err.message}`);
              btn.disabled = false;
            }
          });
        });
      }
    }
  }

  async function openIgnoredChatsModal() {
    const modal = $("#ignored-chats-modal");
    if (!modal) return;
    modal.classList.remove("hidden");
    const listEl = $("#ignored-chats-list");
    if (listEl) listEl.innerHTML = loadingMarkup("Loading ignored chats…");
    await Promise.all([loadIgnoredChatsState(), loadMediaFilterOptions()]);
    renderIgnoredChatsModal();
  }

  $("#media-ignored-chats-btn").addEventListener("click", openIgnoredChatsModal);
  $("#ignored-chats-close").addEventListener("click", () => $("#ignored-chats-modal").classList.add("hidden"));
  $("#ignored-chats-modal").addEventListener("click", (ev) => {
    if (ev.target.id === "ignored-chats-modal") $("#ignored-chats-modal").classList.add("hidden");
  });
  $("#ignored-chat-add-btn").addEventListener("click", async () => {
    const jid = ($("#ignored-chat-add-select")?.value || "").trim();
    if (!jid) return;
    try {
      await updateIgnoredChats([jid], true);
      showToast("Chat added to Ignored Chats");
    } catch (err) {
      showToast(`Failed: ${err.message}`);
    }
  });
  $("#ignored-chats-ignore-all-btn").addEventListener("click", async () => {
    const jids = (state.ignoredChatsData?.noise_suggestions || []).map((s) => s.chat_jid).filter(Boolean);
    if (!jids.length) return;
    try {
      await updateIgnoredChats(jids, true);
      showToast(`Ignored ${jids.length} suggested chat(s)`);
    } catch (err) {
      showToast(`Failed: ${err.message}`);
    }
  });

  async function triageFilteredMedia(targetState) {
    const total = Number(state.mediaTotal || 0);
    if (!total) return;
    if (total > 20) {
      const verb = targetState === "queued" ? "Mark" : "Ignore";
      const suffix = targetState === "queued" ? " to save to Photos" : "";
      if (!window.confirm(`${verb} all ${total.toLocaleString()} filtered media items${suffix}?`)) return;
    }
    try {
      const res = await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({ state: targetState, filter: buildMediaFilterPayload() }),
      });
      await loadMediaGallery({ preserveScroll: true });
      await refreshQueuedSummary();
      showToast(
        targetState === "queued"
          ? `Marked ${Number(res.updated ?? total).toLocaleString()} items to save`
          : `Ignored ${Number(res.updated ?? total).toLocaleString()} items`,
      );
    } catch (err) {
      showToast(`Bulk triage failed: ${err.message}`);
    }
  }

  $("#media-mark-filtered-btn").addEventListener("click", () => triageFilteredMedia("queued"));
  $("#media-ignore-filtered-btn").addEventListener("click", () => triageFilteredMedia("ignored"));

  // Bulk Save Dock Actions
  function toggleBulkSheet(forceOpen = null) {
    const next = forceOpen === null ? !state.mediaBulkSheetOpen : Boolean(forceOpen);
    if (state.mediaBulkSheetOpen === next) return;
    state.mediaBulkSheetOpen = next;
    renderMediaBulkBar();
  }

  $("#media-bulk-expand-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    toggleBulkSheet();
  });
  $("#media-bulk-more-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    toggleBulkSheet();
  });
  $("#media-bulk-alert").addEventListener("click", () => {
    setMediaBulkAlert("", "");
    renderMediaBulkBar();
  });
  document.addEventListener("click", (ev) => {
    if (!state.mediaBulkSheetOpen) return;
    if (!ev.target.closest("#media-bulk-bar")) {
      toggleBulkSheet(false);
    }
  });
  $("#media-bulk-view-queued-btn").addEventListener("click", () => {
    toggleBulkSheet(false);
    state.mediaStatus = "queued";
    state.mediaLikelyQuality = "all";
    state.mediaLastToggledSha = null;
    if (state.view === "media") {
      loadMediaGallery();
    } else {
      switchView("media");
    }
  });

  $("#media-bulk-album").addEventListener("input", (ev) => {
    ev.target.dataset.dirty = "1";
  });
  $("#media-bulk-library").addEventListener("change", () => renderMediaBulkBar());

  async function startBulkSaveToPhotos(overrideShas = null, overrideLibId = null, overrideAlbum = null, { skipLikely = null } = {}) {
    const library_id = overrideLibId || ($("#media-bulk-library")?.value || "").trim();
    const bulkAlbumEl = $("#media-bulk-album");
    const album = overrideAlbum !== null
      ? overrideAlbum
      : (bulkAlbumEl ? bulkAlbumEl.value.trim() : null);
    if (!library_id) {
      setMediaBulkAlert("warn", "Select a target Apple Photos library first.");
      toggleBulkSheet(true);
      return;
    }
    if (!overrideShas && skipLikely === null) {
      const queued = Number(state.queuedSummary?.queued_count || 0);
      const queuedLikely = Number(state.queuedSummary?.queued_likely || 0);
      if (queued > 0 && queuedLikely > 0) {
        state.mediaBulkLikelyWarnOpen = true;
        renderMediaBulkBar();
        return;
      }
    }
    state.mediaBulkLikelyWarnOpen = false;
    state.mediaBulkSheetOpen = false;
    setMediaBulkAlert("", "");
    const payload = { library_id, skip_likely: Boolean(skipLikely) };
    if (album !== null && album !== undefined) payload.album = album;
    if (Array.isArray(overrideShas) && overrideShas.length) payload.shas = overrideShas;

    try {
      await api("/api/media/save-to-photos" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify(payload),
      });
      await loadPhotosSyncStatus({ schedulePoll: true });
      showToast("Saving queued media to Apple Photos…");
    } catch (err) {
      const code = err?.data?.error_code || "";
      if (err.status === 409 && (code === "different_library_open" || code === "photos_not_running")) {
        const msg = err.data?.error || (code === "photos_not_running"
          ? "Photos.app is not running with the target library."
          : "A different Apple Photos library is currently open in Photos.app.");
        setMediaBulkAlert("warn", `${msg} Switch library in Photos.app (Hold Option while opening Photos), or click "Export to Folder".`);
      } else if (err.status === 409 && code === "save_in_progress") {
        setMediaBulkAlert("warn", err.data?.error || "A save job is already in progress.");
        loadPhotosSyncStatus({ schedulePoll: true });
      } else if (err.status === 400 && code === "empty_queue" && skipLikely) {
        setMediaBulkAlert("warn", err.data?.error || "All queued items were skipped because they look similar to existing Photos originals.");
      } else {
        setMediaBulkAlert("err", err.message || "Failed to start bulk save.");
      }
      renderMediaBulkBar();
    }
  }

  $("#media-bulk-save-btn").addEventListener("click", () => startBulkSaveToPhotos());
  $("#media-bulk-skip-likely-btn").addEventListener("click", () => {
    startBulkSaveToPhotos(null, null, null, { skipLikely: true });
  });
  $("#media-bulk-save-anyway-btn").addEventListener("click", () => {
    startBulkSaveToPhotos(null, null, null, { skipLikely: false });
  });
  $("#media-bulk-likely-cancel-btn").addEventListener("click", () => {
    state.mediaBulkLikelyWarnOpen = false;
    renderMediaBulkBar();
  });

  $("#media-bulk-export-btn").addEventListener("click", async () => {
    const btn = $("#media-bulk-export-btn");
    btn.disabled = true;
    setMediaBulkAlert("", "");
    try {
      const res = await api("/api/media/export-folder" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({}),
      });
      const exported = Number(res.exported || 0);
      const failed = Number(res.failed || 0);
      const dest = res.dest_dir || "folder";
      const msg = failed > 0
        ? `Exported ${exported.toLocaleString()} item(s) to ${dest} (${failed.toLocaleString()} failed).`
        : `Exported ${exported.toLocaleString()} item(s) to ${dest}.`;
      setMediaBulkAlert("ok", msg);
      showToast(`Exported ${exported.toLocaleString()} item(s)`);
    } catch (err) {
      setMediaBulkAlert("err", `Export failed: ${err.message}`);
    } finally {
      renderMediaBulkBar();
    }
  });

  $("#media-bulk-clear-btn").addEventListener("click", async () => {
    try {
      await api("/api/media/triage" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({
          state: "clear",
          filter: {
            bucket: "all",
            status: "queued",
          },
        }),
      });
      setMediaBulkAlert("", "");
      state.mediaBulkSheetOpen = false;
      state.personMediaItems.forEach((it, idx) => {
        if (it.photos_triage === "queued") {
          it.photos_triage = null;
          updatePeopleCardElementInPlace(
            document.querySelector(`#people-media-grid .people-media-card[data-person-lb-idx="${idx}"]`),
            it,
          );
        }
      });
      if (state.view === "media") {
        await loadMediaGallery({ preserveScroll: true });
      } else {
        state.mediaLoaded = false;
      }
      await refreshQueuedSummary();
      showToast("Cleared queued marks");
    } catch (err) {
      showToast(`Clear failed: ${err.message}`);
    }
  });

  $("#media-save-cancel-btn").addEventListener("click", async () => {
    try {
      await api("/api/media/save-to-photos/cancel" + vaultQueryParam("?"), {
        method: "POST",
        body: JSON.stringify({}),
      });
      await loadPhotosSyncStatus({ schedulePoll: true });
      showToast("Cancelling save job…");
    } catch (err) {
      showToast(`Cancel failed: ${err.message}`);
    }
  });

  $("#media-save-retry-btn").addEventListener("click", () => {
    const saveJob = state.photosSyncStatus?.save_job || {};
    const failedShas = Array.isArray(saveJob.failed_shas) ? saveJob.failed_shas : [];
    if (!failedShas.length) return;
    startBulkSaveToPhotos(failedShas, saveJob.library_id || null, saveJob.album ?? null);
  });

  $("#media-save-errors-toggle").addEventListener("click", () => {
    state.mediaBulkErrorsExpanded = !state.mediaBulkErrorsExpanded;
    renderMediaBulkBar();
  });

  // Contextual AI wiring (unified sheet + AI settings panel)
  if (window.ContextualAI) {
    window.ContextualAI.configure({
      getVaultParam: () => vaultQueryParam("&"),
      getMediaUrl: mediaUrlFor,
      onJumpToMessage: (chatJid, stanzaId) => {
        if (!chatJid) return;
        if (state.view !== "chats" || (chatJid && state.activeChatJid !== chatJid) || state.infoOpen || Boolean(stanzaId)) {
          captureAndPushJumpReturn();
        }
        if (state.view !== "chats") switchView("chats");
        if (chatJid === state.activeChatJid && stanzaId) {
          jumpToStanza(stanzaId);
        } else {
          openChat(chatJid, stanzaId ? { aroundStanzaId: stanzaId, preserveReturnStack: true } : { preserveReturnStack: true });
        }
      },
      onOpenSettings: () => switchView("ai"),
      onSettingsSaved: () => loadEnrichStatus(),
      showToast,
    });
    window.ContextualAI.mountSettings($("#ai-settings-mount"));

    $("#conv-ai-btn").addEventListener("click", () => {
      const target = buildChatAiTarget(state.activeChatJid);
      if (target) window.ContextualAI.open(target);
    });
  }

  // Initial boot
  (async () => {
    await refreshLocations();
    const status = await refreshStatus();
    if (status && status.needs_location) {
      openSetupLocationModal();
    } else {
      await Promise.all([loadSidebarChats(), checkBackups(), loadEnrichStatus()]);
    }
  })();
})();
