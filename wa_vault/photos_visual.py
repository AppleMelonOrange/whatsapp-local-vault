# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Pure-stdlib visual near-duplicate fingerprinting (dHash + 8x8 color signature) and matching."""

from __future__ import annotations

import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from wa_vault.adapters.video_frames import find_ffmpeg_binary

SIPS_BIN = "/usr/bin/sips"
_PIXEL_WIDTH_RE = re.compile(r"pixelWidth:\s*(\d+)")
_PIXEL_HEIGHT_RE = re.compile(r"pixelHeight:\s*(\d+)")

VISUAL_QUALITY_TIERS: tuple[str, ...] = ("vault_better", "same", "photos_better")
GALLERY_LIKELY_QUALITIES: tuple[str, ...] = ("all", *VISUAL_QUALITY_TIERS)


def _mask_shift_and_bits(mask: int) -> tuple[int, int]:
    if mask <= 0:
        return 0, 0
    shift = (mask & -mask).bit_length() - 1
    bits = (mask >> shift).bit_length()
    return shift, bits


def parse_bmp_rgb(bmp_bytes: bytes) -> tuple[int, int, bytes]:
    """Parse uncompressed 24-bit/32-bit BMP (BI_RGB=0 or BI_BITFIELDS=3) to top-to-bottom RGB."""
    if len(bmp_bytes) < 54 or bmp_bytes[:2] != b"BM":
        raise ValueError("Not a valid BMP header.")

    pixel_offset = struct.unpack_from("<I", bmp_bytes, 10)[0]
    dib_size = struct.unpack_from("<I", bmp_bytes, 14)[0]
    if dib_size < 40 or len(bmp_bytes) < 14 + dib_size:
        raise ValueError("Unsupported BMP DIB header.")

    width, raw_height, planes, bpp, compression = struct.unpack_from("<iiHHI", bmp_bytes, 18)
    if width <= 0 or raw_height == 0:
        raise ValueError("Invalid BMP dimensions.")
    if planes != 1 or bpp not in (24, 32) or compression not in (0, 3):
        raise ValueError(f"Unsupported BMP format (planes={planes}, bpp={bpp}, compression={compression}).")

    height = abs(raw_height)
    top_down = raw_height < 0
    row_stride = ((width * (bpp // 8) + 3) // 4) * 4
    needed = pixel_offset + row_stride * height
    if pixel_offset < 54 or needed > len(bmp_bytes):
        raise ValueError("Truncated BMP pixel payload.")

    r_shift = g_shift = b_shift = 0
    r_bits = g_bits = b_bits = 8
    use_masks = False
    if compression == 3 and bpp == 32 and len(bmp_bytes) >= 66:
        r_mask, g_mask, b_mask = struct.unpack_from("<III", bmp_bytes, 54)
        if r_mask or g_mask or b_mask:
            r_shift, r_bits = _mask_shift_and_bits(r_mask)
            g_shift, g_bits = _mask_shift_and_bits(g_mask)
            b_shift, b_bits = _mask_shift_and_bits(b_mask)
            use_masks = True

    out = bytearray(width * height * 3)
    row_indices = range(height) if top_down else range(height - 1, -1, -1)
    dst_pos = 0
    for src_row in row_indices:
        row_start = pixel_offset + src_row * row_stride
        if bpp == 24:
            for col in range(width):
                p = row_start + col * 3
                out[dst_pos] = bmp_bytes[p + 2]
                out[dst_pos + 1] = bmp_bytes[p + 1]
                out[dst_pos + 2] = bmp_bytes[p]
                dst_pos += 3
        elif not use_masks:
            for col in range(width):
                p = row_start + col * 4
                out[dst_pos] = bmp_bytes[p + 2]
                out[dst_pos + 1] = bmp_bytes[p + 1]
                out[dst_pos + 2] = bmp_bytes[p]
                dst_pos += 3
        else:
            r_max = (1 << r_bits) - 1 if r_bits else 1
            g_max = (1 << g_bits) - 1 if g_bits else 1
            b_max = (1 << b_bits) - 1 if b_bits else 1
            for col in range(width):
                val = struct.unpack_from("<I", bmp_bytes, row_start + col * 4)[0]
                rv = (val >> r_shift) & r_max if r_bits else 0
                gv = (val >> g_shift) & g_max if g_bits else 0
                bv = (val >> b_shift) & b_max if b_bits else 0
                out[dst_pos] = rv if r_bits == 8 else (rv * 255 // r_max)
                out[dst_pos + 1] = gv if g_bits == 8 else (gv * 255 // g_max)
                out[dst_pos + 2] = bv if b_bits == 8 else (bv * 255 // b_max)
                dst_pos += 3

    return width, height, bytes(out)


def _area_downsample_rgb(
    width: int,
    height: int,
    rgb: bytes,
    out_w: int,
    out_h: int,
) -> list[tuple[float, float, float]]:
    """Area-box downsample RGB buffer to out_w x out_h floating RGB tuples."""
    cells: list[tuple[float, float, float]] = []
    for ty in range(out_h):
        y0 = (ty * height) / out_h
        y1 = ((ty + 1) * height) / out_h
        iy0 = int(math.floor(y0))
        iy1 = min(height, int(math.ceil(y1)))
        for tx in range(out_w):
            x0 = (tx * width) / out_w
            x1 = ((tx + 1) * width) / out_w
            ix0 = int(math.floor(x0))
            ix1 = min(width, int(math.ceil(x1)))
            r_acc = g_acc = b_acc = w_acc = 0.0
            for sy in range(iy0, iy1):
                wy = min(y1, sy + 1.0) - max(y0, float(sy))
                if wy <= 0.0:
                    continue
                row_off = sy * width
                for sx in range(ix0, ix1):
                    wx = min(x1, sx + 1.0) - max(x0, float(sx))
                    if wx <= 0.0:
                        continue
                    wt = wx * wy
                    idx = (row_off + sx) * 3
                    r_acc += rgb[idx] * wt
                    g_acc += rgb[idx + 1] * wt
                    b_acc += rgb[idx + 2] * wt
                    w_acc += wt
            if w_acc > 0.0:
                cells.append((r_acc / w_acc, g_acc / w_acc, b_acc / w_acc))
            else:
                cells.append((0.0, 0.0, 0.0))
    return cells


def fingerprint_from_bmp(bmp_bytes: bytes) -> tuple[str, bytes]:
    """Compute 64-bit horizontal dHash (16-char hex) and 8x8 RGB color signature (192 bytes)."""
    width, height, rgb = parse_bmp_rgb(bmp_bytes)

    # 9x8 luma grid for 64-bit horizontal difference hash.
    grid_9x8 = _area_downsample_rgb(width, height, rgb, 9, 8)
    luma = [0.299 * r + 0.587 * g + 0.114 * b for r, g, b in grid_9x8]
    bits = 0
    for y in range(8):
        row_off = y * 9
        for x in range(8):
            if luma[row_off + x] > luma[row_off + x + 1]:
                bits |= 1 << (y * 8 + x)
    dhash_hex = f"{bits:016x}"

    # 8x8 RGB color signature (192 raw bytes).
    grid_8x8 = _area_downsample_rgb(width, height, rgb, 8, 8)
    sig = bytearray(192)
    for idx, (r, g, b) in enumerate(grid_8x8):
        off = idx * 3
        sig[off] = max(0, min(255, int(round(r))))
        sig[off + 1] = max(0, min(255, int(round(g))))
        sig[off + 2] = max(0, min(255, int(round(b))))

    return dhash_hex, bytes(sig)


def _sips_dimensions_and_bmp(src_path: Path, out_bmp: Path) -> tuple[int, int, bytes] | None:
    if not Path(SIPS_BIN).is_file():
        return None
    try:
        dim_proc = subprocess.run(
            [SIPS_BIN, "-g", "pixelWidth", "-g", "pixelHeight", str(src_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if dim_proc.returncode != 0:
        return None
    wm = _PIXEL_WIDTH_RE.search(dim_proc.stdout)
    hm = _PIXEL_HEIGHT_RE.search(dim_proc.stdout)
    if not wm or not hm:
        return None
    width = int(wm.group(1))
    height = int(hm.group(1))
    if width <= 0 or height <= 0:
        return None

    try:
        bmp_proc = subprocess.run(
            [SIPS_BIN, "-z", "16", "16", "-s", "format", "bmp", str(src_path), "--out", str(out_bmp)],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if bmp_proc.returncode != 0 or not out_bmp.is_file() or out_bmp.stat().st_size == 0:
        return None
    return width, height, out_bmp.read_bytes()


def fingerprint_local_media(
    file_path: Path,
    mime: str,
    *,
    duration_s: float = 0.0,
) -> dict[str, Any] | None:
    """Compute width, height, dhash_hex, and color_sig for a local image or video file."""
    src = Path(file_path)
    if not src.is_file():
        return None

    mime_l = str(mime or "").strip().lower()
    tmp_dir = Path(tempfile.mkdtemp(prefix="wa_visual_fp_"))
    os.chmod(tmp_dir, 0o700)
    try:
        out_bmp = tmp_dir / "thumb.bmp"
        if mime_l.startswith("video/"):
            ffmpeg_bin = find_ffmpeg_binary("ffmpeg")
            if not ffmpeg_bin:
                return None
            frame_jpg = tmp_dir / "frame.jpg"
            seek_ts = min(1.0, float(duration_s) / 2.0) if duration_s and duration_s > 0.0 else 0.5
            extracted = False
            for ts in (seek_ts, 0.0):
                try:
                    proc = subprocess.run(
                        [
                            ffmpeg_bin,
                            "-y",
                            "-ss",
                            f"{ts:.3f}",
                            "-i",
                            str(src),
                            "-frames:v",
                            "1",
                            "-q:v",
                            "2",
                            str(frame_jpg),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if proc.returncode == 0 and frame_jpg.is_file() and frame_jpg.stat().st_size > 0:
                    extracted = True
                    break
            if not extracted:
                return None
            res = _sips_dimensions_and_bmp(frame_jpg, out_bmp)
        else:
            res = _sips_dimensions_and_bmp(src, out_bmp)

        if res is None:
            return None
        width, height, bmp_bytes = res
        try:
            dhash_hex, color_sig = fingerprint_from_bmp(bmp_bytes)
        except ValueError:
            return None
        return {
            "width": width,
            "height": height,
            "dhash_hex": dhash_hex,
            "color_sig": color_sig,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def hamming_distance(hex_a: str, hex_b: str) -> int:
    """Bit-level Hamming distance between two hex dHash strings."""
    return (int(hex_a, 16) ^ int(hex_b, 16)).bit_count()


def color_sig_mae(sig_a: bytes, sig_b: bytes) -> float:
    """Mean absolute error across 192-byte RGB color signatures (0.0..255.0)."""
    if not sig_a or len(sig_a) != len(sig_b):
        return 255.0
    return sum(abs(a - b) for a, b in zip(sig_a, sig_b)) / len(sig_a)


def color_sig_std(sig: bytes) -> float:
    """Standard deviation across 192-byte RGB color signature."""
    n = len(sig)
    if n == 0:
        return 0.0
    mean = sum(sig) / n
    var = sum((b - mean) ** 2 for b in sig) / n
    return math.sqrt(var)


def aspect_ratio_ok(w1: int, h1: int, w2: int, h2: int, max_ratio: float = 1.18) -> bool:
    """Check aspect ratio compatibility; passes if either dimension pair is missing/zero."""
    if w1 <= 0 or h1 <= 0 or w2 <= 0 or h2 <= 0:
        return True
    ar1 = w1 / h1
    ar2 = w2 / h2
    return max(ar1 / ar2, ar2 / ar1) <= max_ratio


def duration_ok(d1: float, d2: float, media_kind: int, max_diff_s: float = 2.0) -> bool:
    """Check video duration compatibility when media_kind == 1 and both durations are positive."""
    if int(media_kind) != 1 or d1 <= 0.0 or d2 <= 0.0:
        return True
    return abs(float(d1) - float(d2)) <= max_diff_s


def score_visual_pair(vault_fp: Mapping[str, Any], photo_asset: Mapping[str, Any]) -> float | None:
    """Score a Vault fingerprint against an Apple Photos asset; returns normalized distance or None."""
    v_kind = vault_fp.get("media_kind")
    p_kind = photo_asset.get("media_kind", 0)
    if v_kind is not None and int(v_kind) != int(p_kind):
        return None
    eff_kind = int(p_kind if v_kind is None else v_kind)

    v_dhash = str(vault_fp.get("dhash_hex") or "").strip().lower()
    p_dhash = str(photo_asset.get("dhash_hex") or "").strip().lower()
    v_sig = vault_fp.get("color_sig")
    p_sig = photo_asset.get("color_sig")
    if len(v_dhash) != 16 or len(p_dhash) != 16 or not v_sig or not p_sig:
        return None
    v_sig_b = bytes(v_sig)
    p_sig_b = bytes(p_sig)

    if not aspect_ratio_ok(
        int(vault_fp.get("width") or 0),
        int(vault_fp.get("height") or 0),
        int(photo_asset.get("width") or 0),
        int(photo_asset.get("height") or 0),
    ):
        return None
    if not duration_ok(
        float(vault_fp.get("duration_s") or 0.0),
        float(photo_asset.get("duration_s") or 0.0),
        eff_kind,
    ):
        return None

    hamming = hamming_distance(v_dhash, p_dhash)
    mae = color_sig_mae(v_sig_b, p_sig_b)
    min_std = min(color_sig_std(v_sig_b), color_sig_std(p_sig_b))

    if min_std < 8.0:
        if hamming > 2 or mae > 6.0:
            return None
    elif hamming > 8 or mae > 22.0:
        return None

    return round((hamming / 64.0) * 0.6 + (mae / 255.0) * 0.4, 4)


def match_visual_candidates(
    vault_fps: Sequence[Mapping[str, Any]],
    photo_assets: Sequence[Mapping[str, Any]],
    *,
    vault_people_map: Mapping[str, Iterable[str]] | None = None,
    photo_people_map: Mapping[str, Iterable[str]] | None = None,
) -> list[tuple[str, str, float]]:
    """Find best visual match (sha256, asset_uuid, distance) per Vault sha256 using 4x16-bit bands + people."""
    if not vault_fps or not photo_assets:
        return []

    band_index: dict[tuple[int, str], list[int]] = defaultdict(list)
    person_index: dict[str, list[int]] = defaultdict(list)

    for idx, asset in enumerate(photo_assets):
        dhash = str(asset.get("dhash_hex") or "").strip().lower()
        if len(dhash) == 16:
            for b in range(4):
                band_index[(b, dhash[b * 4 : (b + 1) * 4])].append(idx)
        auuid = str(asset.get("asset_uuid") or "")
        if photo_people_map and auuid:
            for puuid in photo_people_map.get(auuid, ()):
                if puuid:
                    person_index[str(puuid)].append(idx)

    results: list[tuple[str, str, float]] = []
    for vfp in vault_fps:
        sha = str(vfp.get("sha256") or "").strip().lower()
        dhash = str(vfp.get("dhash_hex") or "").strip().lower()
        if not sha or len(dhash) != 16:
            continue

        cand_indices: set[int] = set()
        for b in range(4):
            cand_indices.update(band_index.get((b, dhash[b * 4 : (b + 1) * 4]), ()))
        if vault_people_map:
            for puuid in vault_people_map.get(sha, ()):
                cand_indices.update(person_index.get(str(puuid), ()))

        best_uuid: str | None = None
        best_dist: float | None = None
        for idx in cand_indices:
            asset = photo_assets[idx]
            dist = score_visual_pair(vfp, asset)
            if dist is None:
                continue
            auuid = str(asset.get("asset_uuid") or "")
            if best_dist is None or dist < best_dist or (dist == best_dist and auuid < (best_uuid or "")):
                best_dist = dist
                best_uuid = auuid

        if best_uuid is not None and best_dist is not None:
            results.append((sha, best_uuid, best_dist))

    return results


def _compare_size_quality(v_sz: int, p_sz: int) -> dict[str, Any]:
    sz_ratio = v_sz / p_sz
    if sz_ratio >= 1.20:
        return {"tier": "vault_better", "metric": "size", "ratio": round(sz_ratio, 2)}
    if sz_ratio <= 1.0 / 1.20:
        return {"tier": "photos_better", "metric": "size", "ratio": round(p_sz / v_sz, 2)}
    return {"tier": "same", "metric": "size", "ratio": round(max(sz_ratio, 1.0 / sz_ratio), 2)}


def compare_visual_quality(
    vault_width: int,
    vault_height: int,
    vault_size: int,
    photos_width: int,
    photos_height: int,
    photos_size: int,
) -> dict[str, Any]:
    """Compare Vault vs Apple Photos copy quality (SSOT: pixel area >=1.15x, else file size >=1.20x)."""
    v_px = max(0, int(vault_width or 0)) * max(0, int(vault_height or 0))
    p_px = max(0, int(photos_width or 0)) * max(0, int(photos_height or 0))
    v_sz = max(0, int(vault_size or 0))
    p_sz = max(0, int(photos_size or 0))

    if v_px > 0 and p_px > 0:
        px_ratio = v_px / p_px
        if px_ratio >= 1.15:
            return {"tier": "vault_better", "metric": "pixels", "ratio": round(px_ratio, 2)}
        if px_ratio <= 1.0 / 1.15:
            return {"tier": "photos_better", "metric": "pixels", "ratio": round(p_px / v_px, 2)}
        if v_sz > 0 and p_sz > 0:
            size_cmp = _compare_size_quality(v_sz, p_sz)
            if size_cmp["tier"] != "same":
                return size_cmp
        return {"tier": "same", "metric": "pixels", "ratio": round(max(px_ratio, 1.0 / px_ratio), 2)}

    if v_sz > 0 and p_sz > 0:
        return _compare_size_quality(v_sz, p_sz)

    return {"tier": "same", "metric": "unknown", "ratio": None}


def summarize_item_visual_quality(
    vault_width: int,
    vault_height: int,
    vault_size: int,
    visual_matches: Sequence[Mapping[str, Any]],
) -> dict[str, Any] | None:
    """Summarize item quality against the highest-resolution/largest Apple Photos visual match."""
    if not visual_matches:
        return None
    best = max(
        visual_matches,
        key=lambda m: (
            max(0, int(m.get("width") or 0)) * max(0, int(m.get("height") or 0)),
            max(0, int(m.get("orig_size") or 0)),
            -float(m.get("distance") if m.get("distance") is not None else 999.0),
        ),
    )
    return compare_visual_quality(
        vault_width,
        vault_height,
        vault_size,
        int(best.get("width") or 0),
        int(best.get("height") or 0),
        int(best.get("orig_size") or 0),
    )
