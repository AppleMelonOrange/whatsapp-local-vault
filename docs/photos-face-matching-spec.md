# Apple Photos–Seeded Local Face Matching Spec

**Scope:** Strictly local, offline face recognition across WhatsApp Vault photos using an Apple Photos library (local or over LAN SSH on another Mac) as the **single source of truth (SSOT)** for person identities and labels, triggered on demand via a 1-click button inside the WhatsApp Vault UI.
**Companion specs:** [part-b-design-spec.md](./part-b-design-spec.md), [incremental-enrichment-spec.md](./incremental-enrichment-spec.md), [contextual-ai-design-spec.md](./contextual-ai-design-spec.md)

---

## 1. Architecture & Structural SSOT Invariants

- **Apple Photos is the sole owner of person names and identities:**
  - **Zero in-app face naming or override UI:** No local cluster-naming flow, no duplicate person-name table, and no per-photo manual name overrides that can drift from Apple Photos.
  - Every person identity is keyed by Apple Photos' `ZPERSON.ZPERSONUUID`. Renames, merges, deletions, and newly labeled people in Apple Photos propagate automatically on the next 1-click sync.
- **Two cleanly separated, idempotent halves:**
  1. **Vault photo face indexing (on host Mac, once per photo):** Local ONNX face detector + embedder (`SCRFD` + `ArcFace`) scans WhatsApp Vault photos once, storing each face's bounding box and L2-normalized `512`-dim `float16` embedding in `enrich.sqlite` (`media_faces`). Re-syncing Apple Photos **never** re-scans Vault photos.
  2. **On-demand 1-click Photos seed sync (inside `#view-ai`):** Connects read-only to the configured Apple Photos library (`ssh` to another Mac on LAN, or `local` path on the same Mac), extracts up to `K = 20` sharp face crops per named person, streams them over encrypted SSH directly into host RAM (zero raw Photos images written to disk on the host Mac), embeds them with the **exact same local ONNX model**, atomically replaces `photos_people` + `photos_person_seeds`, and re-matches all stored Vault face embeddings via vectorized cosine similarity (`< 1s` for ~50k faces).
- **Zero-ML-install remote Mac requirement:** The remote Mac holding the Apple Photos library needs **no** Python ML packages, **no** ONNX runtime, and **no** model downloads. The extractor uses only built-in macOS tools (`sqlite3` read-only + `sips` for native HEIC/JPEG crop & resize), guaranteeing 100% identical model/preprocessing versions because both Photos seeds and Vault faces are embedded by the host Mac's single ONNX runtime.
- **Strict privacy & offline guarantees:**
  - Zero photos, face crops, or person names ever leave the user's LAN or touch any cloud API.
  - `Photos.sqlite` is opened strictly **read-only** (`?mode=ro`, fallback to read-only temp backup on lock; never writes to the Photos library).
  - Face crops streamed from Apple Photos live strictly in host process RAM during embedding and are discarded immediately; only numeric embeddings and `ZPERSON` metadata are persisted in `enrich.sqlite` (`0600` permissions).
  - No personal hostnames, usernames, volume names, or real person names appear in source code, defaults, or tests; connection settings live exclusively in the user's local `settings.json`.
- **Single derived match index (no name duplication):** `media_face_matches` stores only `(sha256, engine, face_idx) -> (person_uuid, score, margin)` with `FOREIGN KEY (person_uuid) REFERENCES photos_people(person_uuid) ON DELETE CASCADE`. Person `display_name` is **never** duplicated into `media_enrichments` or `media_face_matches`; Search, Gallery, Photo Badges, and Contextual AI read `display_name` directly via `JOIN photos_people`.

---

## 2. Schema & Idempotent Migration (`wa_vault/enrich.py`)

Add five tables to `ENRICH_SCHEMA_SQL` and wire idempotent `CREATE TABLE IF NOT EXISTS` creation inside `ensure_enrich_migrated()` (preserving `0600` permissions and existing `enrich.sqlite` data):

```sql
-- Marks which vault media blobs have been scanned (including 0-face photos).
CREATE TABLE IF NOT EXISTS media_face_scans (
    sha256      TEXT NOT NULL,
    engine      TEXT NOT NULL,          -- e.g. 'arcface-r50-v1'
    face_count  INTEGER NOT NULL DEFAULT 0,
    elapsed_ms  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (sha256, engine)
);

-- Raw detected faces + L2-normalized 512-dim float16 embeddings (1024 B/face).
CREATE TABLE IF NOT EXISTS media_faces (
    sha256        TEXT NOT NULL,
    engine        TEXT NOT NULL,
    face_idx      INTEGER NOT NULL,     -- 0..N-1 within photo
    x             REAL NOT NULL,        -- normalized 0..1 box left
    y             REAL NOT NULL,        -- normalized 0..1 box top
    w             REAL NOT NULL,        -- normalized 0..1 box width
    h             REAL NOT NULL,        -- normalized 0..1 box height
    det_score     REAL NOT NULL,
    embedding_f16 BLOB NOT NULL,        -- 512 * float16 little-endian (1024 B)
    created_at    TEXT NOT NULL,
    PRIMARY KEY (sha256, engine, face_idx),
    FOREIGN KEY (sha256, engine) REFERENCES media_face_scans(sha256, engine) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_media_faces_engine ON media_faces(engine, sha256);

-- Apple Photos named people (replaced atomically on each 1-click sync).
CREATE TABLE IF NOT EXISTS photos_people (
    person_uuid  TEXT PRIMARY KEY,      -- Apple Photos ZPERSON.ZPERSONUUID
    display_name TEXT NOT NULL,         -- COALESCE(NULLIF(ZDISPLAYNAME,''), ZFULLNAME)
    full_name    TEXT NOT NULL DEFAULT '',
    person_uri   TEXT NOT NULL DEFAULT '', -- ZPERSON.ZPERSONURI (Contacts link, if any)
    sample_count INTEGER NOT NULL DEFAULT 0,
    centroid_f16 BLOB NOT NULL,         -- L2-normalized mean of kept seeds (1024 B)
    engine       TEXT NOT NULL,
    synced_at    TEXT NOT NULL
);

-- Per-person reference embeddings (up to K=20 outlier-filtered crops per person).
CREATE TABLE IF NOT EXISTS photos_person_seeds (
    person_uuid   TEXT NOT NULL,
    seed_idx      INTEGER NOT NULL,
    embedding_f16 BLOB NOT NULL,        -- 1024 B
    quality       REAL NOT NULL DEFAULT 0,
    source_kind   TEXT NOT NULL,        -- 'asset_crop' | 'facecrop_blob'
    PRIMARY KEY (person_uuid, seed_idx),
    FOREIGN KEY (person_uuid) REFERENCES photos_people(person_uuid) ON DELETE CASCADE
);

-- Pure derived match table rebuilt from (media_faces, photos_people, photos_person_seeds).
-- Stores person_uuid only (never duplicates display_name).
CREATE TABLE IF NOT EXISTS media_face_matches (
    sha256      TEXT NOT NULL,
    engine      TEXT NOT NULL,
    face_idx    INTEGER NOT NULL,
    person_uuid TEXT NOT NULL,
    score       REAL NOT NULL,          -- blended cosine similarity
    margin      REAL NOT NULL,          -- best_score - second_best_person_score
    matched_at  TEXT NOT NULL,
    PRIMARY KEY (sha256, engine, face_idx),
    FOREIGN KEY (sha256, engine, face_idx) REFERENCES media_faces(sha256, engine, face_idx) ON DELETE CASCADE,
    FOREIGN KEY (person_uuid) REFERENCES photos_people(person_uuid) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_face_matches_person ON media_face_matches(person_uuid, sha256);
CREATE INDEX IF NOT EXISTS idx_face_matches_sha ON media_face_matches(sha256);
```

- **Pending Vault scan derivation (no job queue):** Pending image blobs are computed directly by `LEFT JOIN` of distinct image `messages.media_sha256` (`mime LIKE 'image/%'`, excluding stickers/animated WebP/tiny icons `< 128px`) against `media_face_scans(sha256, engine)`, ordered newest-first (`MAX(messages.ts) DESC`), optionally bounded by `face_scan_scope_days`.

---

## 3. Local ONNX Face Engine & Packaging (Zero `.app` Bloat)

- **Model pair (`engine = "arcface-r50-v1"`):**
  - **Detector + 5-point landmarks:** `det_10g.onnx` (SCRFD-10GF, ~16 MB) — robust on small/group WhatsApp photos; outputs bounding box, confidence `det_score`, and 5 facial landmarks (eyes, nose, mouth corners) for standard 112×112 ArcFace similarity alignment.
  - **Embedder:** `w600k_r50.onnx` (ArcFace ResNet50 trained on WebFace600K, ~166 MB) — outputs `512`-dim embedding, L2-normalized and stored as `float16` (`< 0.0005` cosine error vs `float32`, half the storage).
- **Zero-bloat runtime (`wa_vault/adapters/face_onnx_adapter.py`):**
  - Runs strictly in an external Python subprocess via existing `run_jsonl_adapter` protocol (zero ML packages bundled into `WhatsApp Vault.app` / PyInstaller `.spec`).
  - Uses pure **`onnxruntime` + `numpy` + `PIL`** (with pure-NumPy 5-point Umeyama similarity alignment so neither `insightface` Cython builds nor `cv2` are required; uses `cv2` only if available or pure NumPy/PIL affine warp).
  - Discovers Python via `_face_python_candidates()` (same pattern as `_mlx_python_candidates()` in `wa_vault/enrich.py`, checking `WA_VAULT_FACE_PYTHON` -> Homebrew/system `python3` -> descending `python3.<minor>`, probing `import onnxruntime, numpy, PIL`).
  - **Weights directory:** `~/Library/Application Support/WhatsAppVault/models/face/` (overrideable via `WA_VAULT_FACE_MODEL_DIR`). Background scans run **100% offline** and never auto-download models; an explicit CLI helper (`python3 -m wa_vault.face_sync --download-models`) or UI setup check fetches & SHA-256-verifies the two ONNX files once.
  - **Memory lifecycle:** Subprocess loads ~350–500 MB RAM, runs on CPU/NEON (`CPUExecutionProvider`, with optional CoreML benchmark), does **not** hold `MlxResourceLock` (independent of 20 GB LLM), still respects `kern.memorystatus_vm_pressure_level` and cooperative `should_stop`, and exits immediately on batch drain or cancel.
- **JSONL protocol (`face_onnx_adapter.py`):**
  - Request `{"op": "scan_image", "id": "<sha256>", "path": "<abs_path>", "min_det_score": 0.5, "min_face_px": 28}` -> Response `{"id": "<sha256>", "faces": [{"x":..., "y":..., "w":..., "h":..., "det_score":..., "emb_f16_b64": "..."}], "elapsed_ms": 42}`.
  - Request `{"op": "embed_crop_b64", "id": "<person_uuid>#<i>", "jpeg_b64": "..."}` -> Runs SCRFD on the generously cropped face image, selects the largest/most-centered face (avoiding background bystanders in the crop), aligns 5 landmarks, returns `emb_f16_b64` (or `null` if no clear face detected).

---

## 4. 1-Click Apple Photos Extractor (`local` & `ssh` Transports)

One read-only extractor script (`wa_vault/adapters/photos_seed_extract.sh` or `.py`, bundled in `wa_vault/adapters` via `WhatsAppVault.spec`) supports both transports:
- **`ssh` mode (remote Mac + external drive):** Host invokes `ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new <ssh_host> -- /bin/sh -s <library_path> <max_per_person>` and feeds the tiny self-contained script over stdin.
- **`local` mode (same Mac):** Host invokes the exact same script directly with `<library_path>`.

### Read-Only Extraction Logic (Built-in macOS Tools Only)
1. **Safe read-only SQLite open:** Opens `<library_path>/database/Photos.sqlite` using `sqlite3` read-only (`file:<path>?mode=ro`). If `Photos.app` holds a conflicting lock, safely copies `Photos.sqlite` (+ `-wal`/`-shm` if present) into a private `0700` temp directory via `sqlite3 .backup` and cleans it up in a `trap ... EXIT` handler.
2. **Named people query:** Reads `ZPERSON` where `COALESCE(NULLIF(TRIM(ZDISPLAYNAME),''), NULLIF(TRIM(ZFULLNAME),'')) IS NOT NULL` and `ZMERGETARGETPERSON IS NULL` (excludes merged-away duplicates and hidden/unnamed clusters).
3. **Face crop selection (up to `K = 20` diverse crops per person):**
   - **Primary source (local asset/derivative crop via `sips`):** Query `ZDETECTEDFACE` joined to `ZASSET` (`ZTRASHEDSTATE = 0`, `ZHIDDEN = 0`, `ZPERSONFORFACE = ZPERSON.Z_PK`), preferring verified/manual faces (`ZNAMESOURCE` / `ZQUALITY DESC`), minimum face size `ZSIZE >= 0.04`, spaced across distinct assets/dates for pose & lighting diversity. Locate the image under `<library>/resources/derivatives/` (fast, smaller, locally cached even under Optimize Storage) or `<library>/originals/<ZDIRECTORY>/<ZFILENAME>`. Crop a `2.2×` padded square around `(ZCENTERX, 1 - ZCENTERY)` (accounting for Apple's bottom-left origin in `ZDETECTEDFACE`) and resize to max `320px` JPEG via built-in `/usr/bin/sips`.
   - **Fallback source (`ZFACECROP.ZRESOURCEDATA`):** When local asset/derivative files are unavailable (e.g. cloud-only under Optimize Storage), extract `ZFACECROP.ZRESOURCEDATA` blobs for `ZFACECROP.ZPERSON = ZPERSON.Z_PK` (converting HEIC to JPEG via `sips` if needed).
4. **Framed JSONL output to stdout:**
   - `{"type": "meta", "named_people": 18, "photos_db_mtime": 1798500000}`
   - `{"type": "person", "person_uuid": "...", "display_name": "...", "full_name": "...", "person_uri": "..."}`
   - `{"type": "crop", "person_uuid": "...", "quality": 0.87, "source_kind": "asset_crop", "jpeg_b64": "..."}`
   - Transfer size for 25 people × 20 crops × ~15 KB ≈ 7.5 MB (~1–2s over LAN SSH), streamed directly into host RAM and never saved to disk.

### One-Time Remote Mac Setup (Documented in UI Setup Drawer)
1. Enable **System Settings → General → Sharing → Remote Login (SSH)** on the remote Mac.
2. Copy SSH key from host Mac (`ssh-copy-id <user>@<remote-mac>.local`) so `BatchMode=yes` succeeds with zero password prompts.
3. Grant **Full Disk Access** (and Removable Volumes access if library is on an external drive) to `/usr/libexec/sshd-keygen-wrapper` on the remote Mac if `Test Connection` reports `EPERM`.

---

## 5. Seed Outlier Filtering & Vectorized Matching (`wa_vault/face_sync.py`)

### Seed Embedding & Outlier Rejection (During Sync)
- For each person's streamed crops (`1..K`), `face_onnx_adapter.py` produces L2-normalized embeddings `e_1..e_N`.
- If `N >= 3`: compute pairwise cosine similarity matrix `S = E @ E.T`; drop any seed whose median similarity to the other seeds is `< 0.35` (filters out accidental bystander faces or blurry mis-crops).
- Compute `centroid = normalize(mean(kept_embeddings))` and store `photos_people` + `photos_person_seeds` in a single atomic SQLite transaction (replacing all previous rows).

### Vectorized Matching (`rematch_all_faces`)
- Runs automatically at the end of every Photos sync (full rematch over all `media_faces`) and incrementally after each Vault photo scan batch (only for newly inserted `sha256` rows):
  1. Load `photos_people` centroids `C (P × 512)` and `photos_person_seeds` `E_s (S × 512)` (float32 in RAM).
  2. Stream `media_faces` in chunks (e.g. `10,000` faces per chunk, ~20 MB RAM).
  3. For each face `f` and person `p`:
     - `centroid_sim = dot(f, C[p])`
     - `top3_sim = mean(top_3(dot(f, seeds[p])))` (or `max` if `< 3` seeds)
     - `score(f, p) = 0.5 * centroid_sim + 0.5 * top3_sim`
  4. Select `best_p` (`score_1`) and second-best person `second_p` (`score_2`, `0.0` if `P == 1`), `margin = score_1 - score_2`.
  5. Accept iff `score_1 >= face_match_threshold` (default `0.42`) AND (`P == 1` or `margin >= face_match_margin`, default `0.05`).
  6. **Same-photo uniqueness constraint:** If multiple faces in the same `sha256` match the same `person_uuid`, keep only the highest-scoring face for that person (assigning the runner-up face to its next valid person if it passes threshold + margin, else unmatched).
  7. Commit `media_face_matches` atomically (`DELETE FROM media_face_matches WHERE engine = ?` + bulk `executemany` on full sync; scoped `sha256 IN (...)` on incremental scan).

---

## 6. Settings, HTTP API, UI & Contextual AI Integration

### Local Settings (`wa_vault/settings.py`)
| Key | Type | Default | Range / Values |
|---|---|---|---|
| `face_enrich_enabled` | `bool` | `False` | Opt-in toggle for auto-scanning new Vault photos |
| `face_photos_source_mode` | `str` | `"ssh"` | `"ssh"` \| `"local"` |
| `face_photos_ssh_host` | `str` | `""` | User-configured SSH target (never in repo) |
| `face_photos_library_path` | `str` | `""` | Remote or local `.photoslibrary` path |
| `face_match_threshold` | `float` | `0.42` | `0.30..0.70` (changing triggers instant `<1s` rematch) |
| `face_match_margin` | `float` | `0.05` | `0.00..0.25` (changing triggers instant `<1s` rematch) |
| `face_scan_scope_days` | `int` | `0` | `0` (all Vault photos) or `1..3650` |

### HTTP API (`wa_vault/server.py`)
- `GET /api/faces/status` — `{model_ready, sync_running, sync_stage, sync_error, last_synced_at, people_count, scan_running, scanned_photos, pending_photos, detected_faces, matched_faces, matched_photos}`.
- `POST /api/faces/test-connection` — non-blocking preflight (`ssh` or `local`): returns `{ok, reachable, readable, named_people_count, has_sips, error_code, error_hint}` (actionable hints for asleep host vs SSH auth vs Full Disk Access).
- `POST /api/faces/sync-photos` — starts 1-click sync (`202` or `409` if already running); streams crops -> embeds -> replaces `photos_people` -> runs `rematch_all_faces()`.
- `POST /api/faces/scan` / `POST /api/faces/cancel` — start/cancel background Vault photo face scan.
- `GET /api/people` — lists synced people `{person_uuid, display_name, sample_count, matched_photo_count, synced_at}` ordered by `matched_photo_count DESC, display_name ASC`.
- `GET /api/people/<person_uuid>/media?offset=0&limit=60&chat_jid=` — paginated WhatsApp photos matched to `<person_uuid>` (returns `sha256`, `chat_jid`, `chat_name`, `stanza_id`, `ts`, `score`, `box`).
- `GET /api/media/<sha256>/faces` — list of detected faces and matched `{person_uuid, display_name, score, box}` for lightbox rendering.
- **Existing endpoints wired via SSOT `JOIN`:**
  - `GET /api/search?q=...` — unions hits from `photos_people` (`display_name` substring match) → `media_face_matches` → `messages.media_sha256` alongside `messages_fts` and `media_enrichments_fts`.
  - `GET /api/chats/<jid>/media?tab=media&person_uuid=...` — optional person filter in the chat media drawer.
  - `wa_vault/contextual_ai.py` (`resolve_target_context`) — injects `PEOPLE: <name1>, <name2>` for media targets and surrounding messages directly from `media_face_matches JOIN photos_people`.

### UI Surfaces (`wa_vault/web/`)
1. **`#view-ai` — "People (Apple Photos Sync)" Card:**
   - Single prominent **Sync People from Photos** button (disabled while syncing, live stage text: `Connecting… → Extracting N people… → Embedding… → Matching… → Done`).
   - **Test Connection** button + collapsible 3-step setup guide for Remote Login / SSH key / FDA.
   - **Scan Vault Photos** / **Cancel** controls + progress count (`scanned / total` photos, `matched` photos).
   - Settings inputs bound to `GET`/`POST /api/settings`; updating `face_match_threshold` or `face_match_margin` immediately re-runs `<1s` rematch without re-scanning or re-syncing.
2. **People Gallery & Filters:**
   - **People** section/chip bar listing synced Apple Photos people with matched photo counts → clicking opens a paginated photo grid with click-to-lightbox and "Jump to message".
   - Person filter pill inside Chat Info Media drawer (`openInfoMedia`).
   - Read-only person name chips on the photo lightbox (clickable to filter all photos of that person; no local rename/edit controls).

---

## 7. Phased Implementation Slices & Verification

- **Slice 1 — Schema, ONNX Adapter & Vault Face Scanner:**
  - `enrich.sqlite` 5-table migration in `wa_vault/enrich.py` (`0600` perms, idempotent).
  - `wa_vault/adapters/face_onnx_adapter.py` (SCRFD + ArcFace via `onnxruntime` + `numpy` + `PIL`, pure-NumPy 5-point alignment) + `wa_vault/face_sync.py` (scanner, outlier filter, vectorized `rematch_all_faces`, `--download-models` CLI helper).
  - Unit tests with synthetic embeddings, synthetic images, threshold/margin & same-photo uniqueness assertions.
- **Slice 2 — 1-Click Apple Photos Extractor (`ssh` + `local`) & `#view-ai` Sync Controls:**
  - `wa_vault/adapters/photos_seed_extract.sh` (read-only `Photos.sqlite` + `sips` crop + `ZFACECROP` fallback) + SSH/local runner & preflight checker in `wa_vault/face_sync.py`.
  - `/api/faces/{status,test-connection,sync-photos,scan,cancel}` endpoints + `#view-ai` 1-click **Sync People from Photos** card & settings.
  - Unit tests against a synthetic `Photos.sqlite` fixture (exact macOS Photos `ZPERSON`/`ZDETECTEDFACE`/`ZASSET`/`ZFACECROP` schema) + mocked SSH transport verifying rename/merge/delete propagation and zero disk crop persistence.
- **Slice 3 — People Gallery, Search, Photo Badges & Contextual AI:**
  - `/api/people`, `/api/people/<uuid>/media`, `/api/media/<sha256>/faces`, `GET /api/search` person union, `GET /api/chats/<jid>/media?person_uuid=...`, and `ContextualAI` `PEOPLE:` context injection.
  - UI People view, lightbox person badges, and chat media person filter.
  - LAN preview (`0.0.0.0:<preview_port>`, read-only vault + isolated overlay) verified by owner before merge/release.
