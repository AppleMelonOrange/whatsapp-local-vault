#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Standalone JSONL subprocess adapter for SCRFD face detection + ArcFace embedding via ONNX Runtime."""

from __future__ import annotations

import argparse
import base64
import io
import json
import math
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

import numpy as np
from PIL import Image, ImageFile, ImageOps

_ADAPTER_DIR = str(Path(__file__).resolve().parent)
if _ADAPTER_DIR not in sys.path:
    sys.path.insert(0, _ADAPTER_DIR)

try:
    from wa_vault.adapters.video_frames import (
        DEFAULT_VIDEO_KEYFRAMES,
        extract_raw_video_keyframes,
        find_ffmpeg_binary,
    )
except ImportError:
    from video_frames import (
        DEFAULT_VIDEO_KEYFRAMES,
        extract_raw_video_keyframes,
        find_ffmpeg_binary,
    )

# WhatsApp archives contain truncated JPEGs missing trailing EOI bytes that still decode cleanly.
ImageFile.LOAD_TRUNCATED_IMAGES = True

ARCFACE_DST_112 = np.array(
    [
        [38.2946, 51.6963],
        [73.5318, 51.5014],
        [56.0252, 71.7366],
        [41.5493, 92.3655],
        [70.7299, 92.2041],
    ],
    dtype=np.float64,
)

SCRFD_INPUT_SIZE: tuple[int, int] = (640, 640)
SCRFD_STRIDES: tuple[int, ...] = (8, 16, 32)
SCRFD_NUM_ANCHORS: int = 2
EMBEDDING_DIM: int = 512


def emit(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def encode_emb_f16_b64(emb: np.ndarray) -> str:
    """L2-normalize and encode a 512-dim embedding as little-endian float16 base64 (1024 B)."""
    vec = np.asarray(emb, dtype=np.float32).reshape(-1)
    if vec.size != EMBEDDING_DIM:
        raise ValueError(f"Expected {EMBEDDING_DIM}-dim embedding, got {vec.size}")
    norm = float(np.linalg.norm(vec))
    if norm > 0.0:
        vec = vec / norm
    f16 = vec.astype("<f2")
    return base64.b64encode(f16.tobytes()).decode("ascii")


def decode_emb_f16_b64(b64_str: str) -> np.ndarray:
    """Decode a little-endian float16 base64 embedding into float32 (512,)."""
    raw = base64.b64decode(b64_str)
    arr = np.frombuffer(raw, dtype="<f2").astype(np.float32)
    if arr.size != EMBEDDING_DIM:
        raise ValueError(f"Expected {EMBEDDING_DIM} float16 values, got {arr.size}")
    return arr


def estimate_similarity_transform(src: np.ndarray, dst: np.ndarray) -> np.ndarray:
    """Pure-NumPy Umeyama 2D similarity transform M (2x3) mapping src -> dst."""
    src_pts = np.asarray(src, dtype=np.float64)
    dst_pts = np.asarray(dst, dtype=np.float64)
    if src_pts.shape != dst_pts.shape or src_pts.ndim != 2 or src_pts.shape[1] != 2:
        raise ValueError(f"Expected matching (N, 2) point arrays; got {src_pts.shape} and {dst_pts.shape}")
    num, dim = src_pts.shape
    if num < 2:
        raise ValueError("At least 2 points are required to estimate similarity transform")

    src_mean = src_pts.mean(axis=0)
    dst_mean = dst_pts.mean(axis=0)
    src_demean = src_pts - src_mean
    dst_demean = dst_pts - dst_mean

    cov = (dst_demean.T @ src_demean) / float(num)
    d = np.ones((dim,), dtype=np.float64)
    if np.linalg.det(cov) < 0.0:
        d[dim - 1] = -1.0

    mat = np.eye(dim + 1, dtype=np.float64)
    u, s, vt = np.linalg.svd(cov)
    rank = int(np.linalg.matrix_rank(cov))
    if rank == 0:
        raise ValueError("Degenerate landmark configuration for similarity transform")
    if rank == dim - 1:
        if np.linalg.det(u) * np.linalg.det(vt) > 0.0:
            mat[:dim, :dim] = u @ vt
        else:
            d_last = d[dim - 1]
            d[dim - 1] = -1.0
            mat[:dim, :dim] = u @ np.diag(d) @ vt
            d[dim - 1] = d_last
    else:
        mat[:dim, :dim] = u @ np.diag(d) @ vt

    var_src = float(np.sum(src_demean ** 2) / float(num))
    if var_src <= 1e-12:
        raise ValueError("Zero-variance source landmarks")
    scale = float(np.dot(s, d) / var_src)
    mat[:dim, dim] = dst_mean - scale * (mat[:dim, :dim] @ src_mean)
    mat[:dim, :dim] *= scale
    return mat[:dim, :]


def align_face_112(pil_img: Image.Image, kps: np.ndarray | Sequence[Sequence[float]]) -> Image.Image:
    """Warp an RGB PIL image to 112x112 aligned to canonical ArcFace 5-point landmarks."""
    rgb_img = pil_img if pil_img.mode == "RGB" else pil_img.convert("RGB")
    src = np.asarray(kps, dtype=np.float64).reshape(5, 2)
    m_fwd = estimate_similarity_transform(src, ARCFACE_DST_112)
    t_fwd = np.vstack([m_fwd, np.array([0.0, 0.0, 1.0], dtype=np.float64)])
    t_inv = np.linalg.inv(t_fwd)
    coeffs = tuple(float(v) for v in t_inv[:2, :].ravel())
    return rgb_img.transform(
        (112, 112),
        Image.Transform.AFFINE,
        coeffs,
        resample=Image.Resampling.BILINEAR,
    )


def nms_boxes(boxes: np.ndarray, scores: np.ndarray, iou_thresh: float = 0.4) -> list[int]:
    """Pure-NumPy greedy Non-Maximum Suppression on (N, 4) xyxy boxes."""
    boxes_arr = np.asarray(boxes, dtype=np.float32)
    scores_arr = np.asarray(scores, dtype=np.float32).reshape(-1)
    if boxes_arr.size == 0 or scores_arr.size == 0:
        return []

    x1 = boxes_arr[:, 0]
    y1 = boxes_arr[:, 1]
    x2 = boxes_arr[:, 2]
    y2 = boxes_arr[:, 3]
    areas = np.maximum(0.0, x2 - x1) * np.maximum(0.0, y2 - y1)

    order = scores_arr.argsort()[::-1]
    keep: list[int] = []
    while order.size > 0:
        i = int(order[0])
        keep.append(i)
        if order.size == 1:
            break
        rest = order[1:]
        xx1 = np.maximum(x1[i], x1[rest])
        yy1 = np.maximum(y1[i], y1[rest])
        xx2 = np.minimum(x2[i], x2[rest])
        yy2 = np.minimum(y2[i], y2[rest])
        inter = np.maximum(0.0, xx2 - xx1) * np.maximum(0.0, yy2 - yy1)
        union = areas[i] + areas[rest] - inter
        iou = np.where(union > 0.0, inter / union, 0.0)
        order = rest[iou <= iou_thresh]
    return keep


def _distance2bbox(points: np.ndarray, distance: np.ndarray) -> np.ndarray:
    x1 = points[:, 0] - distance[:, 0]
    y1 = points[:, 1] - distance[:, 1]
    x2 = points[:, 0] + distance[:, 2]
    y2 = points[:, 1] + distance[:, 3]
    return np.stack([x1, y1, x2, y2], axis=-1)


def _distance2kps(points: np.ndarray, distance: np.ndarray) -> np.ndarray:
    preds: list[np.ndarray] = []
    for k in range(0, distance.shape[1], 2):
        px = points[:, 0] + distance[:, k]
        py = points[:, 1] + distance[:, k + 1]
        preds.append(px)
        preds.append(py)
    return np.stack(preds, axis=-1).reshape((-1, 5, 2))


def decode_scrfd_outputs(
    outputs: Sequence[np.ndarray],
    *,
    input_size: tuple[int, int] = SCRFD_INPUT_SIZE,
    strides: tuple[int, ...] = SCRFD_STRIDES,
    num_anchors: int = SCRFD_NUM_ANCHORS,
    score_thresh: float = 0.50,
    iou_thresh: float = 0.40,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Decode SCRFD 9-output FPN tensors into (boxes_xyxy, scores, kps_5x2) after NMS."""
    fmc = len(strides)
    if len(outputs) != fmc * 3:
        raise ValueError(f"Expected {fmc * 3} SCRFD output tensors, got {len(outputs)}")

    in_w, in_h = input_size
    all_scores: list[np.ndarray] = []
    all_boxes: list[np.ndarray] = []
    all_kps: list[np.ndarray] = []

    for idx, stride in enumerate(strides):
        raw_scores = np.asarray(outputs[idx], dtype=np.float32)
        raw_bboxes = np.asarray(outputs[idx + fmc], dtype=np.float32)
        raw_kps = np.asarray(outputs[idx + fmc * 2], dtype=np.float32)

        if raw_scores.ndim == 3 and raw_scores.shape[0] == 1:
            raw_scores = raw_scores[0]
        if raw_bboxes.ndim == 3 and raw_bboxes.shape[0] == 1:
            raw_bboxes = raw_bboxes[0]
        if raw_kps.ndim == 3 and raw_kps.shape[0] == 1:
            raw_kps = raw_kps[0]

        scores = raw_scores.reshape(-1)
        pos_inds = np.where(scores >= score_thresh)[0]
        if pos_inds.size == 0:
            continue

        grid_h = in_h // stride
        grid_w = in_w // stride
        anchor_centers = np.stack(np.mgrid[:grid_h, :grid_w][::-1], axis=-1).astype(np.float32)
        anchor_centers = (anchor_centers * float(stride)).reshape((-1, 2))
        if num_anchors > 1:
            anchor_centers = np.stack([anchor_centers] * num_anchors, axis=1).reshape((-1, 2))

        centers_pos = anchor_centers[pos_inds]
        boxes_pos = _distance2bbox(centers_pos, raw_bboxes[pos_inds] * float(stride))
        kps_pos = _distance2kps(centers_pos, raw_kps[pos_inds] * float(stride))

        all_scores.append(scores[pos_inds])
        all_boxes.append(boxes_pos)
        all_kps.append(kps_pos)

    if not all_scores:
        return (
            np.zeros((0, 4), dtype=np.float32),
            np.zeros((0,), dtype=np.float32),
            np.zeros((0, 5, 2), dtype=np.float32),
        )

    scores_cat = np.concatenate(all_scores, axis=0)
    boxes_cat = np.concatenate(all_boxes, axis=0)
    kps_cat = np.concatenate(all_kps, axis=0)

    keep = nms_boxes(boxes_cat, scores_cat, iou_thresh=iou_thresh)
    return boxes_cat[keep], scores_cat[keep], kps_cat[keep]


def prepare_rgb_image(pil_img: Image.Image) -> Image.Image:
    """Apply EXIF orientation and ensure RGB mode."""
    transposed = ImageOps.exif_transpose(pil_img)
    return transposed if transposed.mode == "RGB" else transposed.convert("RGB")


def _letterbox_640(rgb_img: Image.Image, input_size: tuple[int, int] = SCRFD_INPUT_SIZE) -> tuple[np.ndarray, float]:
    """Top-left letterbox an RGB PIL image into (1, 3, H, W) float32 normalized tensor."""
    in_w, in_h = input_size
    orig_w, orig_h = rgb_img.size
    if orig_w <= 0 or orig_h <= 0:
        raise ValueError(f"Invalid image dimensions: {orig_w}x{orig_h}")

    im_ratio = float(orig_h) / float(orig_w)
    model_ratio = float(in_h) / float(in_w)
    if im_ratio > model_ratio:
        new_h = in_h
        new_w = max(1, int(round(float(new_h) / im_ratio)))
    else:
        new_w = in_w
        new_h = max(1, int(round(float(new_w) * im_ratio)))

    det_scale = float(new_h) / float(orig_h)
    resized = rgb_img.resize((new_w, new_h), resample=Image.Resampling.BILINEAR)
    canvas = Image.new("RGB", (in_w, in_h), (0, 0, 0))
    canvas.paste(resized, (0, 0))

    arr = np.asarray(canvas, dtype=np.float32)
    arr = (arr - 127.5) / 128.0
    blob = np.transpose(arr, (2, 0, 1))[np.newaxis, ...]
    return np.ascontiguousarray(blob, dtype=np.float32), det_scale


class SCRFDDetector:
    """ONNX Runtime SCRFD-10GF face detector + 5-point landmark extractor."""

    def __init__(self, model_path: Path | str, *, iou_thresh: float = 0.40) -> None:
        import onnxruntime as ort

        self.model_path = Path(model_path)
        self.iou_thresh = float(iou_thresh)
        self.session = ort.InferenceSession(
            str(self.model_path),
            providers=["CPUExecutionProvider"],
        )
        self.input_name = self.session.get_inputs()[0].name
        self.output_names = [out.name for out in self.session.get_outputs()]

    def detect_rgb(
        self,
        rgb_img: Image.Image,
        *,
        min_det_score: float = 0.50,
        min_face_px: int = 28,
    ) -> list[tuple[np.ndarray, float, np.ndarray]]:
        """Detect faces on an already EXIF-transposed RGB PIL image."""
        orig_w, orig_h = rgb_img.size
        blob, det_scale = _letterbox_640(rgb_img, SCRFD_INPUT_SIZE)
        outputs = self.session.run(self.output_names, {self.input_name: blob})
        boxes, scores, kps = decode_scrfd_outputs(
            outputs,
            input_size=SCRFD_INPUT_SIZE,
            strides=SCRFD_STRIDES,
            num_anchors=SCRFD_NUM_ANCHORS,
            score_thresh=float(min_det_score),
            iou_thresh=self.iou_thresh,
        )
        if boxes.shape[0] == 0:
            return []

        boxes = boxes / det_scale
        kps = kps / det_scale

        results: list[tuple[np.ndarray, float, np.ndarray]] = []
        for idx in range(boxes.shape[0]):
            x1, y1, x2, y2 = boxes[idx]
            x1 = max(0.0, min(float(orig_w), float(x1)))
            y1 = max(0.0, min(float(orig_h), float(y1)))
            x2 = max(0.0, min(float(orig_w), float(x2)))
            y2 = max(0.0, min(float(orig_h), float(y2)))
            bw = x2 - x1
            bh = y2 - y1
            if bw <= 0.0 or bh <= 0.0:
                continue
            if min_face_px > 0 and min(bw, bh) < float(min_face_px):
                continue
            results.append(
                (
                    np.array([x1, y1, x2, y2], dtype=np.float32),
                    float(scores[idx]),
                    np.asarray(kps[idx], dtype=np.float32),
                )
            )
        return results

    def detect(
        self,
        pil_img: Image.Image,
        *,
        min_det_score: float = 0.50,
        min_face_px: int = 28,
    ) -> list[tuple[np.ndarray, float, np.ndarray]]:
        """EXIF-transpose and detect faces on a PIL image."""
        return self.detect_rgb(
            prepare_rgb_image(pil_img),
            min_det_score=min_det_score,
            min_face_px=min_face_px,
        )


class ArcFaceEmbedder:
    """ONNX Runtime ArcFace ResNet50 (w600k_r50.onnx) 512-dim face embedder."""

    def __init__(self, model_path: Path | str) -> None:
        import onnxruntime as ort

        self.model_path = Path(model_path)
        self.session = ort.InferenceSession(
            str(self.model_path),
            providers=["CPUExecutionProvider"],
        )
        self.input_name = self.session.get_inputs()[0].name
        self.output_names = [out.name for out in self.session.get_outputs()]

    def embed_aligned(self, aligned_img: Image.Image) -> np.ndarray:
        """Compute L2-normalized float32 (512,) embedding for a 112x112 aligned RGB face."""
        rgb = aligned_img if aligned_img.mode == "RGB" else aligned_img.convert("RGB")
        if rgb.size != (112, 112):
            rgb = rgb.resize((112, 112), resample=Image.Resampling.BILINEAR)
        arr = np.asarray(rgb, dtype=np.float32)
        arr = (arr - 127.5) / 127.5
        blob = np.ascontiguousarray(np.transpose(arr, (2, 0, 1))[np.newaxis, ...], dtype=np.float32)
        raw_out = self.session.run(self.output_names, {self.input_name: blob})[0]
        vec = np.asarray(raw_out, dtype=np.float32).reshape(-1)
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec = vec / norm
        return vec

    def embed_aligned_b64(self, aligned_img: Image.Image) -> str:
        """Embed a 112x112 aligned face crop and return little-endian float16 base64."""
        return encode_emb_f16_b64(self.embed_aligned(aligned_img))


def _pick_primary_crop_face(
    detections: list[tuple[np.ndarray, float, np.ndarray]],
    img_w: int,
    img_h: int,
) -> tuple[np.ndarray, float, np.ndarray]:
    """Select the largest, most-centered face in an Apple Photos crop."""
    cx_img = float(img_w) * 0.5
    cy_img = float(img_h) * 0.5
    w_safe = max(1.0, float(img_w))
    h_safe = max(1.0, float(img_h))

    def _rank(det: tuple[np.ndarray, float, np.ndarray]) -> float:
        box, _, _ = det
        x1, y1, x2, y2 = float(box[0]), float(box[1]), float(box[2]), float(box[3])
        area = max(0.0, x2 - x1) * max(0.0, y2 - y1)
        cx = 0.5 * (x1 + x2)
        cy = 0.5 * (y1 + y2)
        dist_norm = math.hypot((cx - cx_img) / w_safe, (cy - cy_img) / h_safe)
        return area / (1.0 + 4.0 * dist_norm * dist_norm)

    return max(detections, key=_rank)


def _detect_and_embed_rgb(
    rgb_img: Image.Image,
    detector: SCRFDDetector,
    embedder: ArcFaceEmbedder,
    *,
    min_det_score: float,
    min_face_px: int,
    frame_idx: int | None = None,
) -> list[dict[str, Any]]:
    """Detect faces on an EXIF-transposed RGB image and return normalized boxes + embeddings."""
    w, h = rgb_img.size
    detections = detector.detect_rgb(
        rgb_img,
        min_det_score=min_det_score,
        min_face_px=min_face_px,
    )
    faces_out: list[dict[str, Any]] = []
    for box, det_score, kps in detections:
        aligned = align_face_112(rgb_img, kps)
        emb_b64 = embedder.embed_aligned_b64(aligned)
        x1, y1, x2, y2 = float(box[0]), float(box[1]), float(box[2]), float(box[3])
        entry: dict[str, Any] = {
            "x": x1 / float(w),
            "y": y1 / float(h),
            "w": (x2 - x1) / float(w),
            "h": (y2 - y1) / float(h),
            "det_score": float(det_score),
            "emb_f16_b64": emb_b64,
        }
        if frame_idx is not None:
            entry["frame_idx"] = frame_idx
        faces_out.append(entry)
    return faces_out


def _handle_request(
    req: dict[str, Any],
    detector: SCRFDDetector,
    embedder: ArcFaceEmbedder,
) -> dict[str, Any]:
    op = str(req.get("op") or "").strip()
    req_id = req.get("id")

    if op == "ping":
        return {"id": req_id, "ok": True}

    if op == "scan_image":
        t0 = time.monotonic()
        path = Path(str(req["path"]))
        min_det_score = float(req.get("min_det_score", 0.50))
        min_face_px = int(req.get("min_face_px", 28))
        try:
            with Image.open(path) as raw_img:
                rgb_img = prepare_rgb_image(raw_img)
        except (FileNotFoundError, PermissionError):
            raise
        except (Image.UnidentifiedImageError, OSError):
            # Permanently unreadable/corrupt bytes: return 0 faces so media_face_scans watermarks it once.
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return {
                "id": req_id,
                "faces": [],
                "elapsed_ms": elapsed_ms,
                "skipped_unreadable": True,
            }
        faces_out = _detect_and_embed_rgb(
            rgb_img,
            detector,
            embedder,
            min_det_score=min_det_score,
            min_face_px=min_face_px,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {"id": req_id, "faces": faces_out, "elapsed_ms": elapsed_ms}

    if op == "scan_video":
        t0 = time.monotonic()
        path = str(req["path"])
        num_frames = int(req.get("num_frames") or DEFAULT_VIDEO_KEYFRAMES)
        min_det_score = float(req.get("min_det_score", 0.50))
        min_face_px = int(req.get("min_face_px", 28))
        if find_ffmpeg_binary("ffmpeg") is None:
            return {"id": req_id, "error": "ffmpeg not found"}
        faces_out = []
        frame_count = 0
        with tempfile.TemporaryDirectory(prefix="wa_face_vid_") as tmp_dir:
            try:
                frame_paths, _ = extract_raw_video_keyframes(
                    path,
                    tmp_dir,
                    num_frames=num_frames,
                )
            except Exception:
                frame_paths = []
            if not frame_paths:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                return {
                    "id": req_id,
                    "faces": [],
                    "elapsed_ms": elapsed_ms,
                    "skipped_unreadable": True,
                }
            frame_count = len(frame_paths)
            for frame_idx, frame_path in enumerate(frame_paths):
                try:
                    with Image.open(frame_path) as raw_img:
                        rgb_img = prepare_rgb_image(raw_img)
                except (Image.UnidentifiedImageError, OSError):
                    continue
                faces_out.extend(
                    _detect_and_embed_rgb(
                        rgb_img,
                        detector,
                        embedder,
                        min_det_score=min_det_score,
                        min_face_px=min_face_px,
                        frame_idx=frame_idx,
                    )
                )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "id": req_id,
            "faces": faces_out,
            "elapsed_ms": elapsed_ms,
            "frame_count": frame_count,
        }

    if op == "embed_crop_b64":
        t0 = time.monotonic()
        raw_bytes = base64.b64decode(str(req["jpeg_b64"]))
        min_det_score = float(req.get("min_det_score", 0.35))
        min_face_px = int(req.get("min_face_px", 20))
        with Image.open(io.BytesIO(raw_bytes)) as raw_img:
            rgb_img = prepare_rgb_image(raw_img)
        w, h = rgb_img.size
        detections = detector.detect_rgb(
            rgb_img,
            min_det_score=min_det_score,
            min_face_px=min_face_px,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if not detections:
            return {"id": req_id, "emb_f16_b64": None, "elapsed_ms": elapsed_ms}
        _, det_score, kps = _pick_primary_crop_face(detections, w, h)
        aligned = align_face_112(rgb_img, kps)
        emb_b64 = embedder.embed_aligned_b64(aligned)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "id": req_id,
            "emb_f16_b64": emb_b64,
            "det_score": float(det_score),
            "elapsed_ms": elapsed_ms,
        }

    return {"id": req_id, "error": f"Unknown op: {op!r}"}


def _read_exact(stream: Any, n: int) -> bytes:
    """Read exactly n bytes from a binary stream, raising EOFError on short read."""
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError(f"Unexpected EOF after reading {n - remaining}/{n} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _normalize_rows_f32(arr: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    return np.where(norms > 0.0, arr / np.maximum(norms, 1e-12), arr)


def _run_score_f16_stream() -> None:
    """Stream vectorized cosine + top-3 seed scoring for float16 embeddings over stdio."""
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    num_people, num_seeds, dim = struct.unpack("<III", _read_exact(stdin, 12))

    centroids_raw = _read_exact(stdin, num_people * dim * 2)
    if num_people > 0:
        centroids = _normalize_rows_f32(
            np.frombuffer(centroids_raw, dtype="<f2").reshape((num_people, dim)).astype(np.float32)
        )
    else:
        centroids = np.zeros((0, dim), dtype=np.float32)

    seeds_raw = _read_exact(stdin, num_seeds * dim * 2)
    if num_seeds > 0:
        seed_vecs = _normalize_rows_f32(
            np.frombuffer(seeds_raw, dtype="<f2").reshape((num_seeds, dim)).astype(np.float32)
        )
    else:
        seed_vecs = np.zeros((0, dim), dtype=np.float32)

    slices_raw = _read_exact(stdin, num_people * 8)
    person_seed_slices = list(struct.iter_unpack("<II", slices_raw))

    while True:
        hdr = stdin.read(4)
        if not hdr:
            break
        if len(hdr) < 4:
            hdr += _read_exact(stdin, 4 - len(hdr))
        (m,) = struct.unpack("<I", hdr)
        if m == 0:
            break
        chunk_raw = _read_exact(stdin, m * dim * 2)
        face_vecs = _normalize_rows_f32(
            np.frombuffer(chunk_raw, dtype="<f2").reshape((m, dim)).astype(np.float32)
        )
        centroid_sims = face_vecs @ centroids.T
        seed_sims = (face_vecs @ seed_vecs.T) if num_seeds > 0 else None

        scores = np.empty((m, num_people), dtype=np.float32)
        for p_idx, (s_start, s_end) in enumerate(person_seed_slices):
            n_seeds = s_end - s_start
            if n_seeds == 0 or seed_sims is None:
                top3 = centroid_sims[:, p_idx]
            elif n_seeds < 3:
                top3 = seed_sims[:, s_start:s_end].max(axis=1)
            else:
                top3 = np.partition(seed_sims[:, s_start:s_end], -3, axis=1)[:, -3:].mean(axis=1)
            scores[:, p_idx] = 0.5 * centroid_sims[:, p_idx] + 0.5 * top3

        stdout.write(scores.astype("<f4").tobytes())
        stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline SCRFD + ArcFace ONNX JSONL adapter.")
    parser.add_argument("--model-dir", default="", help="Directory containing det_10g.onnx and w600k_r50.onnx")
    parser.add_argument("--det-model", default="", help="Path to det_10g.onnx")
    parser.add_argument("--rec-model", default="", help="Path to w600k_r50.onnx")
    parser.add_argument(
        "--score-f16",
        action="store_true",
        help="Run binary stdio vectorized scoring on float16 embeddings (no ONNX models loaded).",
    )
    args = parser.parse_args()

    if args.score_f16:
        _run_score_f16_stream()
        return

    model_dir = Path(args.model_dir).expanduser() if args.model_dir else None
    det_path = Path(args.det_model).expanduser() if args.det_model else (
        model_dir / "det_10g.onnx" if model_dir else None
    )
    rec_path = Path(args.rec_model).expanduser() if args.rec_model else (
        model_dir / "w600k_r50.onnx" if model_dir else None
    )
    if det_path is None or rec_path is None or not det_path.is_file() or not rec_path.is_file():
        emit({"error": f"Missing ONNX model files: det={det_path}, rec={rec_path}"})
        sys.exit(1)

    detector = SCRFDDetector(det_path)
    embedder = ArcFaceEmbedder(rec_path)

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        req_id: Any = None
        try:
            req = json.loads(line)
            if isinstance(req, dict):
                req_id = req.get("id")
            else:
                raise ValueError("Request line must be a JSON object")
            resp = _handle_request(req, detector, embedder)
            emit(resp)
        except Exception as exc:
            emit({"id": req_id, "error": str(exc)})


if __name__ == "__main__":
    main()
