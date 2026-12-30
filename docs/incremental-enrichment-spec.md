# Incremental Fast/Deep Enrichment Pipeline Spec

**Scope:** Automatic staged enrichment for incoming chats, media, and user annotation edits — combining an immediate low-overhead **Fast Tier** (Stage 0 + `apple-fm-26`) with a **Mode 1 Deep Tier** (coalesced idle + AC power + manual trigger, `qwen3.6-35b-a3b-4bit`), structural watermarks, freshness-aware engine selection, and a shared MLX GPU/RAM lock.
**Companion specs:** [part-b-design-spec.md](./part-b-design-spec.md), [contextual-ai-design-spec.md](./contextual-ai-design-spec.md)

---

## 1. Architecture & Structural Invariants

- **Two execution tiers over one storage owner (`enrich.sqlite`):**
  - **Fast Tier** *(on Desktop sync, backup import, `user_annotations` edit, or startup; Neural Engine & low RAM)*:
    - Stage 0 cheap media: `apple-vision-26` (`ocr`, `labels`), `apple-dictation:zh_HK`, and `whisper-v3-turbo:auto` only when the shared MLX lock is immediately free (otherwise deferred to Deep Tier).
    - Recent gated VLM (`qwen2.5-vl-3b-1024`, `describe`/`action`, `0.93s` load, ~2–2.5 GB RAM) under three structural guardrails:
      1. Recency floor: `latest_ts >= now - enrich_fast_vlm_lookback_days` (default `3` days) so deferred historical photos (30k+) are untouched.
      2. Per-tick cap: `enrich_fast_vlm_max_blobs = 10` (newest-first), gated by `should_run_vlm_on_blob` (skips screenshots & dense text).
      3. Non-blocking `MlxResourceLock` (`try_acquire("background")`) + `kern.memorystatus_vm_pressure_level == 1`, executed **before** `apple-fm-26` so text-only Apple FM summaries and search immediately see incoming photo/video descriptions.
    - Deterministic receipt proof-anchor scan (`find_receipt_anchor_indices`) and watermark diffing.
    - `apple-fm-26` provisional text passes: `profile_chat` (new chats, `>= 10` new messages, or `> 7d` silence), `assign_topics` (provisional attachment into existing canonical Deep `topic_clusters`), and stale-window `minutes` / `actions` / `receipt` (respecting Stage 1 relevance gating and zero-anchor receipt skip).
    - **Never runs** global `cluster_topics`, `topic_briefing`, or historical bulk VLM backfill.
  - **Deep Tier** *(Mode 1: coalesced idle + AC power, or manual **Run Deep Now**)*:
    - Runs **only** on entities whose input watermark advanced past the Deep row or that hold only provisional Fast rows.
    - Uses `qwen3.6-35b-a3b-4bit` for Stage 1 `chat_profiles`, Stage 2 incremental `assign_topics` (or thresholded global `cluster_topics`), Stage 3 `thread_enrichments` (`minutes` / `actions` / `receipt`), and Stage 3b `topic_briefings`, plus deferred `whisper-v3-turbo:auto` and any recent VLM blobs skipped when MLX was busy. Full historical VLM backfill (`qwen2.5-vl-3b-1024`) remains independently opt-in (`enrich_vlm_backfill_enabled: bool = False`).
- **No queue or dirty-flag tables (Structural SSOT):** Pending and stale work is derived directly by comparing merged vault state (`vault.sqlite` + `live_desktop/vault.sqlite`) against watermark columns stored on derived rows in `enrich.sqlite`. Killed, yielded, or cancelled runs resume cleanly without reconciliation code.
- **Local-only bulk invariant:** Bulk Fast and Deep enrichment never call cloud APIs. Local MLX adapters always run with `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`.
- **Pure Prompt & Fresh-Run Invariant:**
  - Every inference item executes in a brand-new stateless context (`[system, user]`, `temp=0.0`, `enable_thinking=False` on MLX; a new `LanguageModelSession(instructions:)` instance per request on `apple-fm-26`) with zero cross-item or cross-run history.
  - **No summary-of-summary patching:** Stale chats and windows are re-synthesized cleanly from raw messages, Stage 0 OCR/transcripts, and pinned `user_annotations` (`=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===`), never feeding a prior LLM summary back in to "update" or "append". (`topic_briefings` reads freshly regenerated Stage 3 digests or raw messages.)
  - **Subprocess weight lifecycle:** Adapter subprocesses load weights once per batch and exit immediately on batch drain, yield, or cancel so ~20 GB unified RAM is returned to macOS.
  - **Task-isolated pure prompts:** Each task owns one dedicated prompt, strict JSON schema, and post-parse citation validation (`M#` / `C#M#`, dropping hallucinated refs).

---

## 2. Structural Watermarks & Idempotent Schema Migration (`wa_vault/enrich.py`)

Add `_migrate_enrich_db(conn)` inside `init_enrich_db()` checking `PRAGMA table_info(<table>)` before running `ALTER TABLE`, preserving existing `enrich.sqlite` data and `0600` private permissions:

| Table | Added Columns |
|---|---|
| `chat_profiles` | `source_max_ts REAL NOT NULL DEFAULT 0`, `source_sig TEXT NOT NULL DEFAULT ''` |
| `thread_enrichments` | `source_max_ts REAL NOT NULL DEFAULT 0`, `source_sig TEXT NOT NULL DEFAULT ''` |
| `topic_chats` | `assigned_by TEXT NOT NULL DEFAULT ''`, `source_sig TEXT NOT NULL DEFAULT ''`, `updated_at TEXT NOT NULL DEFAULT ''` |
| `topic_briefings` | `source_max_ts REAL NOT NULL DEFAULT 0`, `source_sig TEXT NOT NULL DEFAULT ''` |

- **Zero-thundering-herd legacy backfill:** During migration, populate `source_max_ts` on existing `source_max_ts = 0` rows in Python (portable across SQLite builds) from `data_json.latest_msg_ts`, falling back to `created_at` UTC epoch, and set legacy `topic_chats.assigned_by = engine`. For legacy rows (`source_sig == ''`), treat the row as stale **only** when `current_max_ts > row.source_max_ts`. Once a row is written with a non-empty `source_sig`, treat it as stale when `current_max_ts > row.source_max_ts` **or** `current_sig != row.source_sig`.
- **Canonical `source_sig` (16-hex SHA-256 prefix over canonical JSON):**
  - `media_enrichments`: content-addressed by `sha256` (immutable; no watermark needed).
  - `chat_profiles(chat_jid)`: `(msg_count, round(max_ts, 3), media_text_count, max_chat_annot_updated_at)`.
  - `thread_enrichments(chat_jid, window_key, task)`: `(window_msg_count, round(window_max_ts, 3), window_media_text_count, max_window_annot_updated_at)`, plus `anchor_stanza_ids_hash` for `receipt`.
  - `topic_briefings(topic_id, window_key)`: sorted list of `(chat_jid, role, chat_window_minutes_sig, chat_window_actions_sig, chat_window_max_ts)` across `topic_chats`, plus `max_topic_annot_updated_at`.
- **Orphaned `topic_briefings` fix:** Inside `replace_topics_for_engine()`'s `SAVEPOINT`, execute:

  ```sql
  DELETE FROM topic_briefings
  WHERE engine = ?
    AND topic_id NOT IN (SELECT topic_id FROM topic_clusters WHERE engine = ?);
  ```

---

## 3. Freshness-Aware Engine Selection (`wa_vault/enrich.py` + `wa_vault/layered.py`)

Pure `preferred_engine_rank()` breaks incremental Fast+Deep because it orders solely by engine priority: a stale `qwen3.6-35b-a3b-4bit` row (`idx=0`) would mask a newer `apple-fm-26` row (`idx=1`) written after incoming messages or annotations arrived.

Define one shared SSOT selector, `pick_best_enrichment_row(rows, task, preferred)`, reused by `list_chat_profiles`, `list_thread_enrichments`, `get_thread_enrichments`, and `get_topic_detail`:

1. Keep rows achieving `max(source_max_ts)`.
2. If multiple distinct non-empty `source_sig` values exist among those `max_ts` rows (e.g., new OCR or `user_annotations` without a newer message), keep only rows matching the `source_sig` of the row with the latest `created_at`.
3. Tie-break remaining candidates by `preferred_engine_rank(task, engine, preferred)` so Deep (`qwen3.6-35b-a3b-4bit`) transparently supersedes Fast (`apple-fm-26`) the instant Deep catches up.

- **Derived read-model metadata:** API items expose `enrichment_tier` (`"deep"` | `"fast"`) and `deep_pending` (`bool`, true when the winning row is Fast or lags behind the current watermark).
- **Single-engine topic graph:** `topic_clusters` remains keyed to the canonical Deep engine so the topic graph never splits across engines. `topic_chats.assigned_by = 'apple-fm-26'` marks provisional Fast attachments until Deep confirms or re-clusters.

---

## 4. Incremental Staged Pipeline (`Fast` vs `Deep` Adapters & Gating)

### Fast Pass (`apple-fm-26` in `wa_vault/adapters/apple_enrich.swift`)

- **Execution order:** `apple-vision-26` (`ocr`, `labels`) → `apple-dictation:zh_HK` → (if MLX lock immediately free & normal memory pressure) `whisper-v3-turbo:auto` + recent gated `qwen2.5-vl-3b-1024` (`<= 3d`, cap `10`) → `apple-fm-26` (`profile_chat`, `assign_topics`, `minutes` / `actions` / `receipt`).
- Add `profile_chat`: `<= 4500`-char input cap to fit Apple FM's ~4096-token context window (instructions + schema + prompt + response). Runs for new chats, `>= 10` new messages, or `> 7d` silence.
- Add `assign_topics`: single chat profile plus a compact directory of existing Deep `topic_clusters` (`<= 1500` chars) returning `0..3` matching `topic_id`s with `role` and `confidence`. Skips gracefully when no Deep `topic_clusters` exist yet.
- Reuse existing `minutes`, `actions`, and `receipt` (`5500`-char / `2000`-token cap), respecting Stage 1 relevance gating and zero-anchor receipt skip.
- Treat `.exceededContextWindowSize`, `.guardrailViolation`, and `.rateLimited` non-fatally: write no corrupt row and leave the stale watermark intact for Deep Tier.

### Deep Pass (`qwen3.6-35b-a3b-4bit` in `wa_vault/adapters/mlx_llm_adapter.py`)

- **Stage 1 (`profile_chat`):** runs on missing or stale Deep profiles (`>= 5` new messages, annotation edit, or `> 7d` gap unless `--refresh`).
- **Stage 2 (`assign_topics` / `cluster_topics`):** runs incremental `assign_topics` on chats with updated Deep profiles or `assigned_by = 'apple-fm-26'`, recording `new_topic_candidate` in `chat_profiles.data_json`. Runs full `cluster_topics` (`replace_topics_for_engine`) only on bootstrap (`0` clusters), `>= 5` unassigned/`new_topic_candidate` chats, or explicit manual re-cluster.
- **Stage 3 (`thread_enrichments`):** runs only on stale `(chat_jid, window_key)` windows; closed past months never re-run unless their `source_sig` changes (e.g., late OCR/transcript or annotation edit).
- **Stage 3b (`topic_briefings`):** runs only on stale `(topic_id, window_key)` topics whose membership or linked chats' Stage 3/message watermarks changed.

---

## 5. Mode 1 Trigger Gates, Coalescing & Shared MLX Lock

- **Wake hooks:** `DesktopSyncManager.sync_now()` (after ingest succeeds on a changed fingerprint), `ImportManager._run()` (on non-fatal completion), `POST` / `PUT` / `DELETE /api/annotations`, and app startup call `EnrichmentManager.notify_vault_changed(reason)`. This is a pure `Event` wake signal; SQLite watermarks remain the sole source of truth for whether work is pending (no dependency on `ingest.py` returning a new-message delta count).
- **`EnrichmentManager` (`wa_vault/enrich_manager.py`, owned per-vault by `VaultApp`):**
  - Fast pass debounces `5s` after wake and skips while `ImportManager` or `VaultMoveManager` is running.
  - Deep pass checks all 5 Mode 1 gates via an injectable `SystemHealthProbe` using macOS built-ins only (zero third-party dependencies):
    1. **Pending work:** stale Deep work exists in SQLite.
    2. **Coalesce / burst gate:** `>= enrich_coalesce_seconds` (`900s`) since last incoming wake **or** `>= enrich_burst_threshold` (`25` stale messages / post-backup-import).
    3. **AC power:** `pmset -g ps` reports `'AC Power'` or no battery (desktop Macs).
    4. **User idle & system health:** `ioreg -c IOHIDSystem -d 4` `HIDIdleTime >= enrich_idle_seconds` (`300s`), `sysctl -n kern.memorystatus_vm_pressure_level == 1` (normal), and thermal state `< serious` when available.
    5. **App idle:** no `ImportManager`, `VaultMoveManager`, or active/waiting interactive MLX Contextual AI request.
  - Manual `POST /api/enrich/run` (`bypass_gates: true`) skips gates 2–4 while still enforcing gate 5 and the shared MLX lock.
  - `VaultApp.cancel_all()` cleanly stops `EnrichmentManager` and terminates child adapter subprocesses on shutdown.
- **Shared `MlxResourceLock` (`wa_vault/mlx_lock.py`):**
  - Combines an in-process priority coordinator (`interactive` > `background`) with a cross-process advisory `fcntl.flock` on `~/Library/Application Support/WhatsAppVault/mlx.lock` (guarding app vs CLI `wa-vault enrich`, and Contextual AI vs background Deep/VLM/Whisper).
  - `contextual_ai.py` (`mlx-local`) acquires `"interactive"`, setting `interactive_waiting = True`. Deep Enrich checks `should_yield()` between items/mini-batches, exits its `mlx_llm_adapter.py` subprocess immediately to free ~20 GB unified RAM before Contextual AI loads, and resumes from SQLite watermarks afterward.

---

## 6. Settings, HTTP API, Menubar, UI & CLI Contract

- **`AppSettings` (`wa_vault/settings.py`, served via existing `GET`/`POST /api/settings`):**
  - `enrich_auto_fast`: `bool`, default `True`.
  - `enrich_auto_deep`: `"idle_ac"` | `"manual"` | `"off"`, default `"idle_ac"`.
  - `enrich_idle_seconds`: `int`, default `300`, clamped `60..3600`.
  - `enrich_coalesce_seconds`: `int`, default `900`, clamped `60..7200`.
  - `enrich_fast_vlm_enabled`: `bool`, default `True`.
  - `enrich_fast_vlm_lookback_days`: `int`, default `3`, clamped `1..30`.
  - `enrich_fast_vlm_max_blobs`: `int`, default `10`, clamped `1..50`.
  - `enrich_vlm_backfill_enabled`: `bool`, default `False` (independent opt-in for historical bulk VLM backfill).
- **HTTP routes (`wa_vault/server.py`, vault-scoped via `_resolve_vdir` / `?vault=`):**
  - `GET /api/enrich/status` — tier running state, pending Fast/Deep counts, gate snapshot, last run summary.
  - `POST /api/enrich/run` — trigger `fast`, `deep`, or `all` (`bypass_gates` supported for manual Deep runs).
  - `POST /api/enrich/cancel` — cooperative cancellation terminating active adapter subprocesses.
- **Menubar (`wa_vault/menubar.py`):** live status item plus **Run Deep Enrich Now** and **Pause/Resume Auto-Enrich**.
- **Web UI (`wa_vault/web/`):** pending-deep badge, **Run Deep Now** / **Cancel** controls, enrichment controls inside the AI Settings modal, and a subtle `Fast · Deep pending` pill on items where `deep_pending == true`.
- **CLI (`wa_vault/cli.py`):** `wa-vault enrich --tier {fast,deep,all}` (incremental by default; `--refresh` forces recompute; acquires `mlx.lock`).

---

## 7. Phased Slices & Verification Checklist

| Slice | Deliverables |
|---|---|
| **Slice 5A** | `_migrate_enrich_db()` watermark migration + zero-thundering-herd legacy backfill, `pick_best_enrichment_row()` across `enrich.py` and `layered.py`, orphan `topic_briefings` pruning inside `replace_topics_for_engine()`, unit tests. |
| **Slice 5B** | `profile_chat` + `assign_topics` in `apple_enrich.swift` (`apple-fm-26`) and `assign_topics` in `mlx_llm_adapter.py`, watermark-driven pending queries, thresholded full re-cluster logic. |
| **Slice 5C** | `mlx_lock.py`, `enrich_manager.py`, `SystemHealthProbe`, wake hooks in `DesktopSyncManager` / `ImportManager` / `contextual_ai.py` / `VaultApp`, `AppSettings`, `/api/enrich/*`, CLI `--tier`, unit tests with mocked probes and preemption. |
| **Slice 5D** | Web UI + menubar status/controls + `Fast · Deep pending` pills; verify on an isolated LAN preview port (separate from `:8765`, live vault read-only + isolated overlay) before merge or rebuild. |

**Checklist (every slice):**
- Synthetic fixtures only in tests (zero real chat content or media).
- `HF_HUB_OFFLINE=1` for all local MLX tests/runs; bulk enrichment stays strictly local-only.
- `enrich.sqlite` maintains `0600` private permissions after migration and writes.
- Zero PII, home paths, real JIDs, or cert identities in diffs or docs.
- `python3 .claude/board/render.py --check` exits `0`.
