# Part B Design Spec — Local-Only Enrichment, Minutes & Action Views

**Status:** Draft for owner approval
**Owner card:** `.claude/board/cards/part-b-enrichment-and-actions.md`
**Scope:** Local-only, multi-engine enrichment pipeline over WhatsApp Vault media (`media_blobs`), plus downstream minutes/actions, domain views, and optional read-only MCP wrapper.

---

## 1. Principles & Non-Goals

- **100% local-only & private:** Zero cloud APIs, zero telemetry, zero automatic model downloads. MLX adapters run with `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`.
- **Structural SSOT (no queues, no sync flags):** Every derived fact has one owner, keyed by content hash (`sha256`). Pending work is computed by `LEFT JOIN`, never tracked in a separate queue table or boolean column.
- **Multi-engine & multi-task by structure:** Different models excel at different tasks (e.g., verbatim HK Cantonese vs. English tech nouns; OCR vs. scene/action description). Results coexist side-by-side without overwriting each other.
- **Travels with the vault:** All enrichment lives inside the vault directory (`0600` private permissions via `chmod_private`), with no sidecar clutter under `media/`.
- **Not doing (dropped):** Chat analytics / "Wrapped", "On This Day" / call history / bookmarks, preset HTML/PDF per-chat exports.

---

## 2. Storage Architecture (`enrich.sqlite`)

### Why a companion `enrich.sqlite` (not inside `vault.sqlite`)
`wa_vault/layered.py` already manages **two** raw databases per vault: main backup (`vault.sqlite`) and live Desktop overlay (`live_desktop/vault.sqlite`, `ATTACH`ed read-only as `live`). Keeping derived AI results in a single vault-level `<vault_dir>/enrich.sqlite` guarantees:
1. **One single owner** across both backup and `live_desktop` media blobs — zero duplicate rows when a blob graduates from `live_desktop` into the main backup.
2. **Atomic portability** — backing up or moving `<vault_dir>` carries all transcripts, OCR, and descriptions with it.
3. **Zero churn** to `wa_vault/ingest.py`, `wa_vault/desktop_sync.py`, and `wa_vault/snapshots.py` (raw WhatsApp tables stay owned strictly by ingest/sync).
4. Matches existing repo read-only isolation: `layered.py` opens `<vault_dir>/enrich.sqlite` read-only (`self.enrich_conn`) when present, alongside `vault.sqlite` and `live_desktop/vault.sqlite`.

### Schema (Slice 1)
```sql
CREATE TABLE IF NOT EXISTS media_enrichments (
    sha256     TEXT NOT NULL,          -- matches media_blobs.sha256 (deduped across chats)
    task       TEXT NOT NULL,          -- 'ocr' | 'labels' | 'describe' | 'action' | 'transcript' | 'summary'
    engine     TEXT NOT NULL,          -- e.g. 'apple-vision-26', 'apple-dictation:zh_HK', 'whisper-v3-turbo:auto'
    lang       TEXT,                   -- optional ISO/BCP-47 tag (e.g. 'en', 'zh-Hant', 'yue')
    text       TEXT,                   -- searchable plain text for FTS5
    data_json  TEXT,                   -- structured payload (label scores, tables, barcodes, segments)
    elapsed_ms INTEGER,
    created_at TEXT NOT NULL,          -- ISO-8601 UTC
    PRIMARY KEY (sha256, task, engine)
);

CREATE INDEX IF NOT EXISTS idx_enrich_sha256
    ON media_enrichments (sha256);

CREATE VIRTUAL TABLE IF NOT EXISTS media_enrichments_fts USING fts5(
    text,
    content='media_enrichments',
    content_rowid='rowid'
);
-- Standard AFTER INSERT / DELETE / UPDATE triggers mirroring messages_fts in wa_vault/schema.py
```

- **No `status`, `is_primary`, or job-queue table:**
  - Pending blobs for any `(task, engine)`:
    `SELECT sha256, rel_disk_path, mime FROM <main+live media_blobs> LEFT JOIN media_enrichments e ON e.sha256 = b.sha256 AND e.task = ? AND e.engine = ? WHERE e.sha256 IS NULL ORDER BY latest_sent_ts DESC`.
  - Interrupt/kill at any point; the next run resumes naturally.
  - Which engine is shown first in UI is resolved at read time from one config owner (`AppSettings.enrichment_preferred`), never stored per row.
- **No duplicate `media_enrichment` entries for forwarded media:** Because `media_blobs` is content-addressed by `sha256`, a voice note or receipt forwarded to 20 chats is processed once.

### Why not rely solely on macOS Spotlight / `mediaanalysisd`?
Verified live on `full_vault/media`: Spotlight auto-indexes `.jpg` (21k text / 29k scene), `.mp4` (494 / 1,972), `.pdf` (2,163), `.docx` (216), but skips `.webp` (0) and `.opus`/`.m4a` audio (0). Critically, macOS blocks reading raw `kMDItemTextContent` and `kMDItemPhotosSceneClassificationLabels` back via `mdls` (`(null)`), and the index lives in `.Spotlight-V100` (non-portable). Spotlight is therefore **not** used as the vault's enrichment store.

---

## 3. Stateless Engine Adapter Contract

Every engine (Apple Swift, Python MLX, PaddleOCR, Ollama, etc.) is a standalone subprocess speaking **JSONL over stdin/stdout**. The core app links zero ML libraries.

**Input (one JSON line per media blob):**
```json
{"sha256": "<hex>", "path": "/abs/path/to/blob", "mime": "image/jpeg", "tasks": ["ocr", "labels"], "lang_hint": "auto"}
```

**Output (one JSON line per completed `(sha256, task)`):**
```json
{"sha256": "<hex>", "task": "ocr", "engine": "apple-vision-26", "lang": "zh-Hant", "text": "...", "data_json": {"tables": 0, "barcodes": []}, "elapsed_ms": 324}
```

- On per-file failure, adapter emits `{"sha256": "...", "task": "...", "engine": "...", "error": "..."}` to stdout (or stderr) and continues; orchestrator logs and skips writing a row so failures can be retried cleanly without poison rows.
- Switching or adding an engine = registering a command + engine ID in one registry dict (no schema migration).

---

## 4. Verified Local Engine Matrix & Defaults

Benchmarked locally on macOS 27.3.1 / SDK 26.5 (`6` recent voice notes + `6` diverse JPEGs from `full_vault/`):

| Task | Tier | Engine ID | Measured Speed | Notes / Verified Findings |
|---|---|---|---|---|
| `labels` | All images | `apple-vision-26` | 28–68 ms/img | `ClassifyImageRequest`; coarse tags only (good for gating Tier 1). |
| `ocr` | All images | `apple-vision-26` | 97–414 ms/img | `RecognizeTextRequest` + `RecognizeDocumentsRequest`; strong bilingual `zh-Hant`/`en` OCR, tables, barcodes. |
| `transcript` | All audio | `apple-dictation:zh_HK` | 0.045–0.178× RT | Native `.opus` (no `ffmpeg`); works with Siri/Dictation disabled; best verbatim HK Cantonese + Traditional Chinese + clean EN. |
| `transcript` | Optional fast | `apple-speech:zh_HK` | 0.019–0.041× RT | ~3× faster, native `.opus`, good Cantonese/EN mix; weaker on pure EN. |
| `transcript` | All audio (2nd pass) | `whisper-v3-turbo:auto` | 0.030–0.172× RT | Offline `mlx_whisper`; auto-detects EN/ZH; stronger on tech/product proper nouns (e.g., `Archicad Collaborate`, `MEP`); pair with `apple-dictation:zh_HK` so FTS5 hits if either nails a term. |
| `describe` | Selective (Tier 1) | `qwen2.5-vl-3b-1024` | 1.97–3.20 s/img | Load 0.93s; **must resize ≤1024px** (unresized high-res photos degenerate to `!!!!` in 4-bit MLX). |
| `action` | Selective (Tier 1) | `qwen2.5-vl-3b-1024` | 1.23–2.29 s/img | Action/event prompt on `people`/activity photos or 3–5 `ffmpeg` keyframes from `.mp4`. |
| `describe`/`action` | Alt (on demand) | `internvl3-9b-1024` | 2.63–10.87 s/img | Load 1.20s; richer visual/setting detail, 2–4× slower than Qwen2.5-VL-3B. |
| `summary` | On demand / filtered | `apple-fm-26` | 1.4–6.0 s/item | `FoundationModels` is `available` locally, **text-only in SDK 26.5** (consumes `ocr` + `labels` + `describe` + `transcript`). |

**Verified Apple SDK gotchas (must bake into `wa-enrich-apple`):**
- Gate asset readiness on `SpeechTranscriber.installedLocales` / `DictationTranscriber.installedLocales` — `AssetInventory.status(forModules:)` returns `.supported` even for installed locales.
- Use `zh_HK` (Traditional Chinese, `$`), not `yue_CN` (same underlying model, emits Simplified Chinese + `￥`).
- Do **not** use legacy `SFSpeechRecognizer` — fails with `kLSRErrorDomain Code=201` when Siri & Dictation are disabled.
- `SpeechAnalyzer` decodes WhatsApp `.opus` natively via `AVAudioFile` — no `ffmpeg` conversion required for audio.
- `FoundationModels` has no image attachment API in SDK 26.5 `Transcript.Segment`.

### Rough First-Time Backfill Estimate (single-threaded on `full_vault/`)
- Audio (`1,979` `.opus`): ~15–25 min per STT engine.
- Images (`30,873` `.jpg`): ~2–3.5 hrs for `apple-vision-26` (`ocr` + `labels`); <1 hr with modest concurrency. Processing **newest-first** makes recent chats searchable in minutes.
- Tier 1 VLM (`describe`/`action`): only on non-screenshot/low-text photos (or on demand), never blindly on all 30k+ images.

---

## 5. Repo Integration Points

- `wa_vault/enrich.py` *(new)*: `init_enrich_db(vault_dir)`, `pending_blobs(...)`, adapter runner (spawns configured JSONL subprocess, writes rows in batches), and registry of built-in adapters.
- `wa_vault/adapters/apple_enrich.swift` *(new, compiled to local helper binary)*: single stateless Swift CLI handling `apple-vision-26` (`ocr`, `labels`), `apple-dictation:zh_HK`, `apple-speech:zh_HK`, and `apple-fm-26` (`summary`).
- `wa_vault/adapters/mlx_whisper_adapter.py` *(new)*: offline JSONL wrapper using `mlx_whisper` + cached `whisper-large-v3-turbo` snapshot (`HF_HUB_OFFLINE=1`).
- `wa_vault/adapters/mlx_vlm_adapter.py` *(new, Slice 2)*: offline JSONL wrapper resizing to `≤1024px` before running `Qwen2.5-VL-3B-4bit` / `InternVL3-9B-4bit`.
- `wa_vault/layered.py`: open `<vault_dir>/enrich.sqlite` read-only (`self.enrich_conn`) when present; expose `get_enrichments_for_shas(...)` and extend `search(...)` with `media_enrichments_fts` hits joined via `media_sha256`.
- `wa_vault/settings.py`: add optional `enrichment_preferred` dict (per-task ordered list of preferred engine IDs) and adapter executable overrides.
- `wa_vault/cli.py`: add `wa-vault enrich` subcommand (`--engine`, `--task`, `--limit`, `--newest-first`, `--chat`, `--status`).
- `wa_vault/server.py` + `wa_vault/web/`:
  - `/api/search`: union `messages_fts` hits with `enrich.media_enrichments_fts` hits (showing match source tag, e.g., `OCR` / `Transcript`).
  - Message media card: collapsible OCR / transcript / scene readout with engine switcher when multiple engines exist for that `sha256`.

---

## 6. Phased Slices

| Slice | Deliverables | Done When |
|---|---|---|
| **Slice 1 — Core Pipeline & Search** | `enrich.sqlite` schema + `wa_vault/enrich.py` + `apple_enrich.swift` (`ocr`, `labels`, `transcript`) + `mlx_whisper_adapter.py` + `wa-vault enrich` CLI + `layered.py` `ATTACH` + `/api/search` & minimal UI display | End-to-end verified on sample chats (both `.jpg` OCR and `.opus` Cantonese/EN transcripts), FTS5 search jumps straight to the message, `0` cloud calls, `0` PII in tests/repo. |
| **Slice 2 — Rich Vision (`describe` & `action`)** | `mlx_vlm_adapter.py` (`qwen2.5-vl-3b-1024` + optional `internvl3-9b-1024`), selective gating using Tier 0 `labels`/`ocr`, optional `ffmpeg` keyframes for `.mp4` | Low-text photos & sample videos searchable by scene/action description without running VLM on pure text screenshots. |
| **Slice 3 — Staged Context, Topics & Action Views** | **Stage 1:** `chat_profiles` (`PK (chat_jid, engine)` + trigram FTS5) combining deterministic temporal/structural stats + `qwen3.6-35b-a3b-4bit` over time-annotated contiguous transcripts. **Stage 2:** `topic_clusters` + `topic_chats` (+ trigram FTS5) deterministic member/entity graph + LLM consolidation (auto-grouping multi-chat projects like `SMCC`, zero manual opt-in). **Stage 3 (next):** rewrite `thread_enrichments` (events/actions, attachment-first receipts ±2 neighbors, topic briefings) consuming Stage 1 + Stage 2 + time-annotated transcripts. | Stage 1 & 2 inspected on real sample chats (`:8793`) confirming noise/broadcast filtering & multi-chat topic grouping; then Stage 3 verified with source-message deep links. |
| **Slice 4 — Read-Only MCP Wrapper** | Evaluate MCP vs direct `vault.sqlite`/`enrich.sqlite` CLI access; only build thin read-only MCP server over `layered.py` if direct DB/CLI falls short | Decision recorded; if built, verified strictly read-only on `127.0.0.1` / stdio. |

### Staged Slice 3 Architecture (Zero Manual Opt-In, Structural SSOT)

One-shot extraction over raw chat slices loses context (noise/broadcast chats pollute action/receipt tabs, and multi-chat projects split across overlapping groups). Slice 3 runs in explicit stages inside `<vault_dir>/enrich.sqlite` (`0600`), deriving pending work via `LEFT JOIN` with zero queue tables or opt-in flags:

- **Stage 0 — Media Grounding (built):** `media_enrichments` (`ocr`, `labels`, `transcript`, `describe`, `action`) keyed by `sha256`.
- **Stage 1 — Chat Profiling & Relevance (`chat_profiles`):** keyed by `(chat_jid, engine)` + trigram FTS5 (`chat_profiles_fts` over `summary, entities_json`). Combines deterministic temporal/structural stats (`me_ratio`, `work_hours_ratio`, `weekend_ratio`, `burst_count`, member count, media ratios) with offline `mlx_llm_adapter.py` (`qwen3.6-35b-a3b-4bit`) over time-annotated contiguous transcripts (local weekday + `HH:MM:SS`, rapid-fire `(+Ns)`/`(+Nm)` deltas, `>=2h` episode gap dividers, inline `quoted_preview` replies, and Stage 0 media text / attachment placeholders). Auto-classifies `category` (`work_project` | `family_household` | `personal` | `vendor_service` | `finance_admin` | `community_banter` | `broadcast_info`) and `relevance` (`high` | `medium` | `low` | `noise`).
- **Stage 2 — Cross-Chat Topic & Project Graph (`topic_clusters` + `topic_chats`):** keyed by `(topic_id, engine)` / `(topic_id, engine, chat_jid)` + trigram FTS5 (`topic_clusters_fts` over `name, summary, entities_json`). Combines a deterministic candidate graph (shared canonical members from `group_members` + `messages.sender_jid` excluding self & mega-groups `>40` members, shared Stage 1 entities/project tags, shared distinctive chat-name tokens) with an offline LLM consolidation pass (`cluster_topics`) naming topics, summarizing cross-chat context, and assigning per-chat `role`.
- **Stage 3 — Context-Aware Extraction (`thread_enrichments` & `topic_briefings`):** rewrites Events/Actions, attachment-first Receipts (`±3` neighboring messages), and cross-chat Topic briefings consuming Stage 1 `chat_profiles` + Stage 2 `topics` + time-annotated transcripts on `qwen3.6-35b-a3b-4bit`.
- **Multi-topic hub chats:** a single broad chat (e.g., a family or multi-purpose group) can host several unrelated sub-topics connecting to different external groups and people. Stage 1 captures all distinct recurring topics/entities (up to 12), Stage 2 links hub chats into every matching topic with sub-topic-specific `role`s, Stage 3 minutes/actions separate interleaved topics and participants clearly, and `topic_briefing` filters shared hub-chat digests strictly to the target topic.

---

## 7. Verification & Privacy Checklist (Every Slice)

- Unit + integration tests use synthetic fixture media (no personal vault data in repo or git history).
- Privacy check: verify adapters run with network disabled / `HF_HUB_OFFLINE=1` (`0` external requests) and `enrich.sqlite` is `0600` (`chmod_private`).
- Branch hygiene: implement on a feature branch (never directly on `main`); serve UI previews on a separate LAN port with read-only vault data before merging.
- `python3 /Users/botman/WhatsappApp/.claude/board/render.py --check` passes.

---

## 8. Locked Decisions (Approved for Slice 1)

1. **Default STT:** **Both** `apple-dictation:zh_HK` and `whisper-v3-turbo:auto` run by default.
2. **Swift helper binary:** Built on-demand from `wa_vault/adapters/apple_enrich.swift` into `~/Library/Application Support/WhatsAppVault/bin/wa-enrich-apple` on first run (no packaging changes yet).
3. **Trigger policy:** Manual CLI only (`wa-vault enrich`) for Slice 1 (`sync` stays untouched).
