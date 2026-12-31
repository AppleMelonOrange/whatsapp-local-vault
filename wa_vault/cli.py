#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Command-line interface for WhatsApp Vault."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from wa_vault.crypto import discover_local_backups
from wa_vault.desktop_sync import ingest_from_desktop
from wa_vault.enrich import (
    DEFAULT_BRIEFING_MAX_CHARS,
    DEFAULT_LLM_ENGINE,
    DEFAULT_LLM_THREAD_MAX_CHARS,
    DEFAULT_PROFILE_MAX_CHARS,
    DEFAULT_THREAD_MAX_CHARS,
    enrich_status,
    run_enrich,
    run_profile_chats,
    run_thread_enrich,
    run_topic_briefings,
    run_topic_clustering,
)
from wa_vault.enrich_manager import ENRICH_TIERS, EnrichmentManager
from wa_vault.ingest import (
    check_watched_backups,
    ingest_from_decrypted_files,
    reparse_from_snapshot,
    seed_from_existing_vault,
)
from wa_vault.locations import default_registry_path
from wa_vault.menubar import DesktopServerController, run_macos_menubar
from wa_vault.mlx_lock import get_mlx_lock
from wa_vault.server import serve
from wa_vault.settings import AppSettings, default_settings_path
from wa_vault.snapshots import snapshot_storage_summary


def cmd_discover(_args: argparse.Namespace) -> None:
    backups = discover_local_backups()
    print(json.dumps(backups, indent=2))


def cmd_init(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve()
    stats = ingest_from_decrypted_files(
        vault_dir=vault_dir,
        source_id=args.source_id,
        label=args.label,
        source_uri=args.source_uri,
        chat_db_path=Path(args.chat_db).expanduser().resolve(),
        contacts_db_path=Path(args.contacts_db).expanduser().resolve() if args.contacts_db else None,
        addressbook_db_path=Path(args.addressbook_db).expanduser().resolve() if args.addressbook_db else None,
        lid_db_path=Path(args.lid_db).expanduser().resolve() if args.lid_db else None,
        manifest_db_path=Path(args.manifest_db).expanduser().resolve(),
        manifest_plist_path=Path(args.manifest_plist).expanduser().resolve(),
        device_name=args.device_name,
        device_udid=args.device_udid,
        snapshot_date=args.snapshot_date,
        account_phone=args.account_phone,
        earliest_n=args.earliest_n,
    )
    if args.seed_vault:
        seed_stats = seed_from_existing_vault(
            source_vault_dir=Path(args.seed_vault).expanduser().resolve(),
            target_vault_dir=vault_dir,
        )
        stats["seed"] = seed_stats
    print(json.dumps(stats, indent=2))


def cmd_serve(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve() if args.vault else None
    if args.no_register:
        registry_path: Path | None = None
    elif args.registry:
        registry_path = Path(args.registry).expanduser().resolve()
    elif (
        vault_dir is not None
        and not args.register
        and not os.environ.get("WA_VAULT_REGISTRY", "").strip()
    ):
        # Structural default: ad-hoc --vault serves (e.g. previews) stay ephemeral
        # so they never pollute the user's persistent locations.json registry.
        registry_path = None
    else:
        registry_path = default_registry_path()
    overlay_dir = Path(args.overlay_dir).expanduser().resolve() if args.overlay_dir else None
    serve(
        vault_dir,
        host=args.host,
        port=args.port,
        registry_path=registry_path,
        overlay_dir=overlay_dir,
        start_auto_enrich=True,
    )


def cmd_desktop(args: argparse.Namespace) -> None:
    if getattr(args, "no_register", False):
        registry_path: Path | None = None
    elif args.registry:
        registry_path = Path(args.registry).expanduser().resolve()
    else:
        registry_path = default_registry_path()
    settings_path = (
        Path(args.settings).expanduser().resolve() if args.settings else default_settings_path()
    )
    vault_dir = Path(args.vault).expanduser().resolve() if args.vault else None
    settings = AppSettings(settings_path)
    if args.port is not None:
        settings.update(port=args.port)
    controller = DesktopServerController(
        settings=settings,
        registry_path=registry_path,
        vault_dir=vault_dir,
    )
    run_macos_menubar(controller, open_browser=not args.no_browser)


def cmd_check(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve()
    print(json.dumps(check_watched_backups(vault_dir), indent=2))


def cmd_sync_desktop(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve()
    desktop_dir = Path(args.desktop_dir).expanduser().resolve() if args.desktop_dir else None
    overlay_dir = Path(args.overlay_dir).expanduser().resolve() if args.overlay_dir else None
    stats = ingest_from_desktop(
        vault_dir,
        desktop_dir,
        overlay_dir=overlay_dir,
        account_phone=args.account_phone,
    )
    print(json.dumps(stats, indent=2))


def cmd_snapshots(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve()
    print(json.dumps(snapshot_storage_summary(vault_dir), indent=2))


def cmd_reparse(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve()
    res = reparse_from_snapshot(
        vault_dir,
        snapshot_id=args.snapshot_id,
        reparse_all=bool(args.reparse_all),
    )
    print(json.dumps(res, indent=2))


def cmd_enrich(args: argparse.Namespace) -> None:
    vault_dir = Path(args.vault).expanduser().resolve()
    overlay_dir = Path(args.overlay_dir).expanduser().resolve() if args.overlay_dir else None
    if args.status:
        print(json.dumps(enrich_status(vault_dir, overlay_dir=overlay_dir), indent=2, ensure_ascii=False))
        return
    if args.tier:
        mgr = EnrichmentManager(
            vault_dir,
            settings=AppSettings(default_settings_path()),
            overlay_dir=overlay_dir,
            mlx_lock=get_mlx_lock(),
            scheduler_enabled=False,
        )
        res = mgr.run_tier(
            args.tier,
            bypass_gates=True,
            refresh=bool(args.refresh),
            source="cli",
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return
    if args.scope == "profile":
        selected = args.engine or [DEFAULT_LLM_ENGINE]
        max_chars = args.max_chars if args.max_chars is not None else DEFAULT_PROFILE_MAX_CHARS
        results = [
            run_profile_chats(
                vault_dir,
                overlay_dir=overlay_dir,
                engine=eng,
                chat_jid=args.chat,
                active_days=args.active_days,
                newest_first=not args.oldest_first,
                limit=args.limit,
                max_chars=max_chars,
                refresh=bool(args.refresh),
                progress_cb=lambda msg: print(msg, flush=True),
            )
            for eng in selected
        ]
        out = results[0] if len(results) == 1 else {"scope": "profile", "engines": results}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return
    if args.scope == "topics":
        selected = args.engine or [DEFAULT_LLM_ENGINE]
        results = [
            run_topic_clustering(
                vault_dir,
                overlay_dir=overlay_dir,
                engine=eng,
                progress_cb=lambda msg: print(msg, flush=True),
            )
            for eng in selected
        ]
        out = results[0] if len(results) == 1 else {"scope": "topics", "engines": results}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return
    if args.scope == "thread":
        selected = args.engine or [DEFAULT_LLM_ENGINE]
        res = run_thread_enrich(
            vault_dir,
            overlay_dir=overlay_dir,
            engines=selected,
            tasks=args.task or None,
            window=args.window,
            window_key=args.window_key,
            chat_jid=args.chat,
            active_days=args.active_days,
            newest_first=not args.oldest_first,
            limit=args.limit,
            max_chars=args.max_chars,
            refresh=bool(args.refresh),
            include_low=bool(args.include_low),
            progress_cb=lambda msg: print(msg, flush=True),
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return
    if args.scope == "briefings":
        selected = args.engine or [DEFAULT_LLM_ENGINE]
        max_chars = args.max_chars if args.max_chars is not None else DEFAULT_BRIEFING_MAX_CHARS
        results = [
            run_topic_briefings(
                vault_dir,
                overlay_dir=overlay_dir,
                engine=eng,
                window_key=args.window_key,
                refresh=bool(args.refresh),
                limit=args.limit,
                max_chars=max_chars,
                progress_cb=lambda msg: print(msg, flush=True),
            )
            for eng in selected
        ]
        out = results[0] if len(results) == 1 else {"scope": "briefings", "engines": results}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return
    res = run_enrich(
        vault_dir,
        engines=args.engine or None,
        tasks=args.task or None,
        limit=args.limit,
        chat_jid=args.chat,
        overlay_dir=overlay_dir,
        newest_first=not args.oldest_first,
        include_screenshots=bool(args.include_screenshots),
        progress_cb=lambda msg: print(msg, flush=True),
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))


def _add_init_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vault", required=True, help="Target vault directory.")
    parser.add_argument("--source-id", default="primary-ios", help="Unique source identifier.")
    parser.add_argument("--label", default="iPhone Backup", help="Human-readable source label.")
    parser.add_argument("--source-uri", required=True, help="Local path or ssh://host/abs/path.")
    parser.add_argument("--chat-db", required=True, help="Decrypted ChatStorage.sqlite path.")
    parser.add_argument("--contacts-db", help="Optional decrypted ContactsV2.sqlite path.")
    parser.add_argument("--addressbook-db", help="Optional decrypted iOS AddressBook.sqlitedb path.")
    parser.add_argument("--lid-db", help="Optional decrypted WhatsApp LID.sqlite path.")
    parser.add_argument("--manifest-db", required=True, help="Decrypted (or filtered) Manifest.db path.")
    parser.add_argument("--manifest-plist", required=True, help="Manifest.plist path.")
    parser.add_argument("--device-name", help="Device display name.")
    parser.add_argument("--device-udid", help="Device UDID.")
    parser.add_argument("--snapshot-date", help="Backup snapshot date (YYYY-MM-DD).")
    parser.add_argument("--account-phone", help="Optional WhatsApp account phone number or JID (fallback when not auto-detected).")
    parser.add_argument("--earliest-n", type=int, default=None, help="Limit to earliest N chats by first post.")
    parser.add_argument("--seed-vault", help="Optional existing vault directory to seed extracted media blobs from.")
    parser.set_defaults(func=cmd_init)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wa-vault",
        description="WhatsApp Vault: multi-backup aggregator & Safari web viewer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_disc = sub.add_parser("discover", help="Discover local Finder/iTunes backups.")
    p_disc.set_defaults(func=cmd_discover)

    p_init = sub.add_parser(
        "init",
        help="Populate a vault read-only from already-decrypted WhatsApp & backup DBs.",
    )
    _add_init_args(p_init)

    p_alpha = sub.add_parser(
        "init-alpha",
        help="Backwards-compatible alias for init.",
    )
    _add_init_args(p_alpha)

    p_srv = sub.add_parser("serve", help="Run the local Safari web app.")
    p_srv.add_argument("--vault", required=False, default=None, help="Vault directory.")
    p_srv.add_argument("--registry", default=None, help="Path to locations registry JSON.")
    p_srv.add_argument(
        "--register",
        action="store_true",
        help="Persist --vault into the default locations registry (off by default).",
    )
    p_srv.add_argument(
        "--no-register",
        action="store_true",
        help="Force an ephemeral in-memory registry (never reads or writes locations.json).",
    )
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1).")
    p_srv.add_argument("--port", type=int, default=8765, help="Port (default 8765).")
    p_srv.add_argument("--overlay-dir", default=None, help="Optional live Desktop overlay directory override.")
    p_srv.set_defaults(func=cmd_serve)

    p_desk = sub.add_parser("desktop", help="Run the macOS menu-bar desktop app.")
    p_desk.add_argument("--vault", required=False, default=None, help="Vault directory.")
    p_desk.add_argument("--registry", default=None, help="Path to locations registry JSON.")
    p_desk.add_argument(
        "--no-register",
        action="store_true",
        help="Force an ephemeral in-memory registry (never reads or writes locations.json).",
    )
    p_desk.add_argument("--settings", default=None, help="Path to desktop settings JSON.")
    p_desk.add_argument("--port", type=int, default=None, help="Override HTTP port.")
    p_desk.add_argument("--no-browser", action="store_true", help="Do not open browser on launch.")
    p_desk.set_defaults(func=cmd_desktop)

    p_chk = sub.add_parser("check", help="Check watched and discovered backups against the vault.")
    p_chk.add_argument("--vault", required=True, help="Vault directory.")
    p_chk.set_defaults(func=cmd_check)

    p_sync = sub.add_parser(
        "sync-desktop",
        help="Snapshot macOS WhatsApp Desktop read-only and merge new messages/media into a vault.",
    )
    p_sync.add_argument("--vault", required=True, help="Target vault directory.")
    p_sync.add_argument("--desktop-dir", default=None, help="Optional override path to WhatsApp Desktop Group Container.")
    p_sync.add_argument("--overlay-dir", default=None, help="Optional live Desktop overlay directory override.")
    p_sync.add_argument("--account-phone", default=None, help="Optional account phone/JID fallback.")
    p_sync.set_defaults(func=cmd_sync_desktop)

    p_snap = sub.add_parser("snapshots", help="Inspect archived reparse snapshots and storage savings.")
    p_snap.add_argument("--vault", required=True, help="Vault directory.")
    p_snap.set_defaults(func=cmd_snapshots)

    p_rep = sub.add_parser("reparse", help="Reparse messages/metadata from archived snapshots.")
    p_rep.add_argument("--vault", required=True, help="Vault directory.")
    rep_grp = p_rep.add_mutually_exclusive_group(required=True)
    rep_grp.add_argument("--snapshot", dest="snapshot_id", help="Snapshot ID to reparse.")
    rep_grp.add_argument("--all", action="store_true", dest="reparse_all", help="Reparse all snapshots chronologically.")
    p_rep.set_defaults(func=cmd_reparse)

    p_enr = sub.add_parser(
        "enrich",
        help="Run local-only media enrichment (Vision OCR/labels, Apple/Whisper STT) into enrich.sqlite.",
    )
    p_enr.add_argument("--vault", required=True, help="Target vault directory.")
    p_enr.add_argument("--overlay-dir", default=None, help="Optional live Desktop overlay directory override.")
    p_enr.add_argument(
        "--scope",
        choices=("media", "profile", "topics", "thread", "briefings"),
        default="media",
        help="Enrichment scope: media blobs (default), profile, topics, thread windows, or cross-chat briefings.",
    )
    p_enr.add_argument(
        "--tier",
        choices=ENRICH_TIERS,
        default=None,
        help="Run incremental staged enrichment tier: fast, deep, or all (acquires mlx.lock).",
    )
    p_enr.add_argument(
        "--window",
        choices=("month", "day"),
        default="month",
        help="Thread window granularity for --scope thread (default: month).",
    )
    p_enr.add_argument(
        "--window-key",
        default=None,
        help="Optional specific window key (YYYY-MM or YYYY-MM-DD) for --scope thread or briefings.",
    )
    p_enr.add_argument(
        "--max-chars",
        type=int,
        default=None,
        help=(
            f"Max transcript/digest characters packed per unit "
            f"(default: {DEFAULT_LLM_THREAD_MAX_CHARS} for LLM thread, {DEFAULT_THREAD_MAX_CHARS} for apple-fm-26 thread, "
            f"{DEFAULT_PROFILE_MAX_CHARS} for profile, {DEFAULT_BRIEFING_MAX_CHARS} for briefings)."
        ),
    )
    p_enr.add_argument(
        "--active-days",
        type=int,
        default=None,
        help="Limit --scope profile or thread to items active within N days of the latest message in the vault.",
    )
    p_enr.add_argument(
        "--refresh",
        action="store_true",
        help="Re-run even if already present for this engine.",
    )
    p_enr.add_argument(
        "--include-low",
        action="store_true",
        help="Include low-relevance/noise chats when running --scope thread.",
    )
    p_enr.add_argument(
        "--engine",
        action="append",
        help=(
            f"Engine ID to run (repeatable), e.g. {DEFAULT_LLM_ENGINE}, apple-vision-26, "
            "apple-dictation:zh_HK, whisper-v3-turbo:auto, qwen2.5-vl-3b-1024, internvl3-9b-1024, apple-fm-26. "
            "Defaults to built-in default engines."
        ),
    )
    p_enr.add_argument(
        "--task",
        action="append",
        choices=("ocr", "labels", "transcript", "describe", "action", "minutes", "actions", "receipt", "all"),
        help="Task to run: ocr, labels, transcript, describe, action, minutes, actions, receipt, or all.",
    )
    p_enr.add_argument("--limit", type=int, default=None, help="Max pending blobs per engine.")
    p_enr.add_argument("--chat", default=None, help="Limit to media blobs referenced by this chat_jid.")
    p_enr.add_argument("--oldest-first", action="store_true", help="Process oldest blobs first instead of newest-first.")
    p_enr.add_argument("--include-screenshots", action="store_true", help="Bypass VLM text/screenshot gating and run VLM on all images.")
    p_enr.add_argument("--status", action="store_true", help="Show enrichment coverage counts without running adapters.")
    p_enr.set_defaults(func=cmd_enrich)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
