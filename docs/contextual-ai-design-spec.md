# Contextual AI, User Annotations & iPhone Action Export Spec

**Scope:** On-demand contextual AI Q&A/extraction, persistent `user_annotations` (context, corrections, comments), pluggable local/opt-in cloud providers, and iPhone Calendar (`.ics`) / Reminders (Apple Shortcuts) export across all WhatsApp Vault surfaces.
**Companion spec:** [part-b-design-spec.md](./part-b-design-spec.md)

---

## 1. Two-Axis Backend & Surface Model

Instead of building per-tab AI widgets, Contextual AI is organized along two orthogonal axes:

1. **Target (`target_type` + `target_key`)** — 9 canonical target types validated by `canonical_target_key()` in `wa_vault/enrich.py`:
   - `message`: `<chat_jid>:<stanza_id>` (plus optional `sha256`)
   - `media`: `<sha256>`
   - `chat`: `<chat_jid>`
   - `receipt`: `<chat_jid>|<window_key>|<stanza_id>|<merchant>`
   - `action`: `<chat_jid>|<window_key>|<stanza_id>|<title>`
   - `minutes`: `<chat_jid>|<window_key>`
   - `topic`: `<topic_id>`
   - `briefing`: `<topic_id>|<window_key>`
   - `profile`: `<chat_jid>`
2. **Action (`CONTEXTUAL_ACTIONS`)** — 5 stateless operations in `wa_vault/contextual_ai.py`:
   - `ask`: Grounded Q&A returning `{answer, citations, source_refs}`
   - `summarize`: Concise summary returning `{answer, key_points, citations, source_refs}`
   - `extract_event`: Structured calendar event (`{title, start, end, all_day, location, notes, ics_url}`)
   - `extract_task`: Structured task/reminder (`{title, due, notes, reminder_payload}`)
   - `extract_receipt`: Structured receipt (`{merchant, date, currency, total, payer, category, summary}`)

`resolve_target_context()` assembles read-only context via `LayeredVaultReader` (surrounding messages, Stage 0 media OCR/transcripts, Stage 1–3 enrichments) plus merged `user_annotations`.

---

## 2. Unified Contextual AI Sheet (`wa_vault/web/contextual_ai.js`)

One reusable component (`window.ContextualAI`) serves every tab and card:

- **Responsive surface:** Centered modal on desktop (`>= 640px`), bottom sheet with drag grabber and `env(safe-area-inset-bottom)` on mobile (`< 640px`).
- **Zero-latency open:** `GET /api/contextual-ai/context?...` loads existing `annotations`, `structured_item`, and `provider` badge (`Apple FM (local)`, `MLX local`, `Local OpenAI-compatible`, or `Cloud opt-in` warning) immediately without invoking an LLM.
- **Entry points (`app.js`):**
  - Conversation header `#conv-ai-btn` (`chat`) & rail `#ai-settings-btn` (`openSettings()`)
  - Message bubbles: hover/focus `.msg-ai-btn`, right-click `contextmenu`, and `500ms` touch long-press (`attachLongPress`)
  - Chat list rows: right-click `contextmenu` and `500ms` touch long-press
  - Receipts cards, Actions/Events cards, Topics cards, Topic Workspace briefing card, Chat Profiles cards, and Chat Minutes drawer sections (`.card-ai-btn`)
- **Clickable citations:** `source_refs` render jump chips wired to `onJumpToMessage(chat_jid, stanza_id)`.

---

## 3. `user_annotations` Schema & Top-Priority Grounding

Stored in `<vault_dir>/enrich.sqlite` (`0600` private permissions via `chmod_private`) alongside `media_enrichments`:

```sql
CREATE TABLE IF NOT EXISTS user_annotations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_key  TEXT NOT NULL,
    chat_jid    TEXT,
    kind        TEXT NOT NULL DEFAULT 'context', -- 'context' | 'correction' | 'comment'
    note_text   TEXT NOT NULL,
    tags_json   TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
```

- **FTS5 search:** Indexed via `user_annotations_fts(note_text, tags_json)` with `AFTER INSERT / DELETE / UPDATE` triggers.
- **Chat inheritance:** `_merge_annotations()` fetches target-specific notes first, followed by owning `chat` notes (`target_type = 'chat'`, `target_key = chat_jid`), badged **Inherited from chat** in the UI.
- **Top-priority grounding rule:** `build_contextual_prompts()` places all merged notes into the `=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===` block ahead of raw messages, OCR, and automated summaries, instructing the model to obey user corrections above automated extractions.
- **HTTP CRUD:** `GET /api/annotations`, `POST /api/annotations`, `PUT /api/annotations/<id>`, `DELETE /api/annotations/<id>` (all vault-scoped via `_resolve_vdir` / `?vault=`).

---

## 4. Pluggable Providers & Cloud Opt-In Guard

Configured in `AppSettings` (`wa_vault/settings.py`) via `GET /api/settings` and `POST /api/settings`:

- **`apple-fm-26`** *(default)*: On-device Apple FoundationModels via `wa-enrich-apple`.
- **`mlx-local`**: Offline local MLX adapter (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`).
- **`openai-compatible`**: Any OpenAI-compatible `/v1/chat/completions` server (local Ollama/LM Studio/vLLM or remote endpoint).
- **Cloud guard:** `is_loopback_url(ai_base_url)` distinguishes loopback (`127.0.0.1`, `localhost`, `::1`) from external hosts. Non-loopback endpoints require `ai_allow_cloud = true`; otherwise `POST /api/contextual-ai/run` returns HTTP `403` with a direct link to AI Settings.
- **Write-only API key:** `ai_api_key` is never returned in `GET /api/settings` or `/api/contextual-ai/context` (`to_public_dict()` masks it as `ai_api_key_set: bool`), blank submissions leave the stored key intact, `"Clear saved key"` sends `""`, and upstream error strings redact the key as `[REDACTED]`.

---

## 5. iPhone Calendar (`.ics`) & Shortcuts Reminders Flow

- **Calendar Events (`wa_vault/calendar_export.py`):**
  - `GET /api/calendar/event.ics?title=...&start=...&end=...&all_day=...&location=...&description=...&uid_seed=...` returns an RFC 5545 `VCALENDAR/VEVENT` payload (`text/calendar; charset=utf-8`, 75-octet UTF-8 line folding, `Cache-Control: no-store`).
  - Rendered as a direct `<a href="/api/calendar/event.ics?...">` navigation link (both inside the Contextual AI sheet's editable Event preview and directly as **Add to Calendar** on `event` cards in Actions/Topic views) so iPhone Safari opens the native **Add to Calendar** sheet without Blob-URL workarounds.
- **Apple Reminders (`extract_task` / `task` & `reminder` cards):**
  - Editable `Title`, `Due`, and `Notes` preview builds a `shortcuts://run-shortcut?name=<reminders_shortcut_name>&input=text&text=...` link (**Open Shortcut**), alongside native **Share** (`navigator.share` when available) and **Copy** fallback.
