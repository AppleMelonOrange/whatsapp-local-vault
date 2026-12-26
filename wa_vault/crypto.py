# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Reusable iOS encrypted backup crypto and local/SSH transport helpers.

No personal hostnames, usernames, phone numbers, or backup UDIDs live in this module.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import os
import plistlib
import shlex
import struct
import subprocess
import tarfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator
from urllib.parse import unquote, urlparse

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap

SQLITE_MAGIC = b"SQLite format 3\x00"


class WrongPasswordError(Exception):
    """Raised when the provided iPhone backup password cannot unwrap class keys."""


def chmod_private(path: Path, is_dir: bool = False) -> None:
    """Restrict filesystem permissions to the current user only."""
    os.chmod(path, 0o700 if is_dir else 0o600)


@dataclass
class KeyBag:
    vers: int = 0
    bag_type: int = 0
    salt: bytes = b""
    iter_count: int = 0
    dpwt: int = 0
    dpic: int = 0
    dpsl: bytes = b""
    class_keys: dict[int, dict[str, bytes | int]] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: bytes) -> "KeyBag":
        """Parse an Apple binary TLV BackupKeyBag blob."""
        pos = 0
        header_tags: dict[str, bytes] = {}
        blocks: list[dict[str, bytes]] = []
        current: dict[str, bytes] | None = None

        while pos + 8 <= len(raw):
            tag = raw[pos : pos + 4].decode("ascii", errors="replace")
            length = struct.unpack(">I", raw[pos + 4 : pos + 8])[0]
            pos += 8
            if pos + length > len(raw):
                raise ValueError(f"Truncated KeyBag TLV value for tag {tag!r}")
            val = raw[pos : pos + length]
            pos += length

            if tag == "UUID":
                if current is not None:
                    blocks.append(current)
                current = {"UUID": val}
            elif current is None:
                header_tags[tag] = val
            else:
                current[tag] = val

        if current is not None:
            blocks.append(current)

        def u32(src: dict[str, bytes], key: str, default: int = 0) -> int:
            data = src.get(key)
            if data is None or len(data) != 4:
                return default
            return struct.unpack(">I", data)[0]

        bag = cls(
            vers=u32(header_tags, "VERS"),
            bag_type=u32(header_tags, "TYPE"),
        )

        # First UUID block carries the bag KDF parameters; subsequent ones carry CLAS keys.
        for block in blocks:
            if "CLAS" not in block:
                if "SALT" in block:
                    bag.salt = block["SALT"]
                if "ITER" in block:
                    bag.iter_count = u32(block, "ITER")
                if "DPWT" in block:
                    bag.dpwt = u32(block, "DPWT")
                if "DPIC" in block:
                    bag.dpic = u32(block, "DPIC")
                if "DPSL" in block:
                    bag.dpsl = block["DPSL"]
                continue

            clas = u32(block, "CLAS")
            bag.class_keys[clas] = {
                "CLAS": clas,
                "WRAP": u32(block, "WRAP"),
                "KTYP": u32(block, "KTYP"),
                "WPKY": block.get("WPKY", b""),
            }

        if not bag.salt or not bag.iter_count:
            raise ValueError("KeyBag missing SALT or ITER parameters")

        return bag

    def unlock(self, password: str) -> dict[int, bytes]:
        """Derive the passcode key and unwrap all passcode-wrapped class keys."""
        pw = password.encode("utf-8")
        if self.dpsl and self.dpic:
            pw = hashlib.pbkdf2_hmac("sha256", pw, self.dpsl, self.dpic, 32)
        passcode_key = hashlib.pbkdf2_hmac("sha1", pw, self.salt, self.iter_count, 32)

        unwrapped: dict[int, bytes] = {}
        for clas, entry in self.class_keys.items():
            wrap = int(entry["WRAP"])
            wpky = entry["WPKY"]
            if not isinstance(wpky, bytes) or not wpky or not (wrap & 2):
                continue
            try:
                unwrapped[clas] = aes_key_unwrap(passcode_key, wpky)
            except InvalidUnwrap as exc:
                raise WrongPasswordError("Incorrect iPhone backup password.") from exc

        if not unwrapped:
            raise WrongPasswordError("No class keys could be unwrapped.")
        return unwrapped


def unwrap_file_key(raw_key: bytes, class_keys: dict[int, bytes]) -> bytes:
    """Unwrap a ManifestKey or MBFile EncryptionKey (4-byte LE class + wrapped key)."""
    if len(raw_key) < 44:
        raise ValueError(f"Unexpected wrapped key length: {len(raw_key)}")
    prot_class = struct.unpack("<I", raw_key[:4])[0]
    if prot_class not in class_keys:
        raise KeyError(f"Protection class {prot_class} not present in unlocked KeyBag")
    return aes_key_unwrap(class_keys[prot_class], raw_key[4:])


def _resolve_uid(objects: list, value):
    if isinstance(value, plistlib.UID):
        return objects[value.data]
    return value


def parse_mbfile(blob: bytes) -> dict:
    """Parse an NSKeyedArchiver MBFile plist blob from Manifest.db."""
    plist = plistlib.loads(blob)
    objects = plist["$objects"]
    root = _resolve_uid(objects, plist["$top"]["root"])
    if not isinstance(root, dict):
        raise ValueError("Unexpected MBFile root object type")

    enc_key: bytes | None = None
    raw_enc = root.get("EncryptionKey")
    if raw_enc is not None:
        resolved = _resolve_uid(objects, raw_enc)
        if isinstance(resolved, dict) and "NS.data" in resolved:
            candidate = _resolve_uid(objects, resolved["NS.data"])
            if isinstance(candidate, (bytes, bytearray)):
                enc_key = bytes(candidate)
        elif isinstance(resolved, (bytes, bytearray)):
            enc_key = bytes(resolved)

    size_val = _resolve_uid(objects, root.get("Size", 0))
    prot_val = _resolve_uid(objects, root.get("ProtectionClass"))
    mtime_val = _resolve_uid(objects, root.get("LastModified"))

    return {
        "size": int(size_val) if size_val is not None else 0,
        "protection_class": int(prot_val) if prot_val is not None else None,
        "last_modified": int(mtime_val) if mtime_val is not None else None,
        "encryption_key": enc_key,
    }


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: bytes,
    expected_size: int | None = None,
    strip_pkcs7: bool = False,
    magic_prefix: bytes | None = None,
    chunk_size: int = 4 * 1024 * 1024,
    progress_cb: Callable[[int], None] | None = None,
) -> int:
    """Stream-decrypt an AES-256-CBC (zero IV) iOS backup file."""
    decryptor = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).decryptor()
    bytes_read = 0
    bytes_written = 0
    prefix_buf = bytearray()
    prefix_checked = magic_prefix is None
    tail = b""

    def emit(data: bytes) -> None:
        nonlocal bytes_written
        if not data:
            return
        if expected_size is not None:
            remaining = expected_size - bytes_written
            if remaining <= 0:
                return
            data = data[:remaining]
        dst.write(data)
        bytes_written += len(data)

    while True:
        chunk = src.read(chunk_size)
        if not chunk:
            break
        bytes_read += len(chunk)
        plain = decryptor.update(chunk)

        if not prefix_checked and plain:
            need = len(magic_prefix) - len(prefix_buf)
            prefix_buf.extend(plain[:need])
            if len(prefix_buf) >= len(magic_prefix):
                if bytes(prefix_buf) != magic_prefix:
                    raise ValueError(
                        "Decrypted header does not match expected file signature "
                        "(wrong key or corrupt backup file)."
                    )
                prefix_checked = True

        if strip_pkcs7 and expected_size is None:
            combined = tail + plain
            if len(combined) > 16:
                emit(combined[:-16])
                tail = combined[-16:]
            else:
                tail = combined
        else:
            emit(plain)

        if progress_cb is not None:
            progress_cb(bytes_read)

        if expected_size is not None and bytes_written >= expected_size:
            break

    final_plain = decryptor.finalize()
    if not prefix_checked:
        prefix_buf.extend(final_plain[: len(magic_prefix) - len(prefix_buf)])
        if bytes(prefix_buf) != magic_prefix:
            raise ValueError(
                "Decrypted header does not match expected file signature "
                "(wrong key or corrupt backup file)."
            )

    if strip_pkcs7 and expected_size is None:
        combined = tail + final_plain
        if combined:
            pad = combined[-1]
            if 1 <= pad <= 16 and combined[-pad:] == bytes([pad]) * pad:
                combined = combined[:-pad]
            else:
                raise ValueError("Invalid PKCS7 padding at end of decrypted stream.")
            emit(combined)
    else:
        emit(final_plain)

    return bytes_written


class LocalBackupTransport:
    """Read-only transport for a local Finder/iTunes backup directory."""

    def __init__(self, backup_dir: Path) -> None:
        self.backup_dir = backup_dir

    def __enter__(self) -> "LocalBackupTransport":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def _path(self, rel_path: str) -> Path:
        return self.backup_dir / rel_path.lstrip("/")

    def remote_size(self, rel_path: str) -> int:
        return self._path(rel_path).stat().st_size

    def fetch_bytes(self, rel_path: str) -> bytes:
        return self._path(rel_path).read_bytes()

    @contextlib.contextmanager
    def open_stream(self, rel_path: str) -> Iterator[BinaryIO]:
        with self._path(rel_path).open("rb") as fh:
            yield fh

    def iter_files(
        self,
        rel_paths: list[str],
        cancel_event: threading.Event | None = None,
    ) -> Iterator[tuple[str, BinaryIO | None, str | None]]:
        """Yield ``(rel_path, stream, error)`` for each requested backup path."""
        for rel in rel_paths:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                fh = self._path(rel).open("rb")
            except OSError as exc:
                yield (rel, None, str(exc))
                continue
            with fh:
                yield (rel, fh, None)


class SSHBackupTransport:
    """Read-only multiplexed SSH transport for a remote Finder/iTunes backup directory."""

    def __init__(self, host: str, remote_dir: str) -> None:
        self.host = host
        self.remote_dir = remote_dir.rstrip("/")
        # Keep socket path well under macOS 104-char AF_UNIX limit.
        self._ctl_path = f"/tmp/wa_ssh_ctl_{os.getpid()}_{id(self) & 0xFFFF:x}"

    def _base_ssh_args(self) -> list[str]:
        return [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ControlPath={self._ctl_path}",
            self.host,
        ]

    def __enter__(self) -> "SSHBackupTransport":
        cmd = [
            "ssh",
            "-M",
            "-N",
            "-f",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            f"ControlPath={self._ctl_path}",
            self.host,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to open SSH connection to {self.host}: {res.stderr.strip()}"
            )
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        subprocess.run(
            ["ssh", "-O", "exit", "-o", f"ControlPath={self._ctl_path}", self.host],
            capture_output=True,
            text=True,
        )
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._ctl_path)

    def _remote_path(self, rel_path: str) -> str:
        return f"{self.remote_dir}/{rel_path.lstrip('/')}"

    def remote_size(self, rel_path: str) -> int:
        quoted = shlex.quote(self._remote_path(rel_path))
        res = subprocess.run(
            [*self._base_ssh_args(), f"stat -f%z {quoted}"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to stat {rel_path} on {self.host}: {res.stderr.strip()}"
            )
        return int(res.stdout.strip())

    def fetch_bytes(self, rel_path: str) -> bytes:
        quoted = shlex.quote(self._remote_path(rel_path))
        res = subprocess.run(
            [*self._base_ssh_args(), f"cat -- {quoted}"],
            capture_output=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to fetch {rel_path} from {self.host}: "
                f"{res.stderr.decode('utf-8', errors='replace').strip()}"
            )
        return res.stdout

    @contextlib.contextmanager
    def open_stream(self, rel_path: str) -> Iterator[BinaryIO]:
        quoted = shlex.quote(self._remote_path(rel_path))
        proc = subprocess.Popen(
            [*self._base_ssh_args(), f"cat -- {quoted}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None
        aborted = False
        try:
            yield proc.stdout
        except BaseException:
            aborted = True
            proc.terminate()
            raise
        finally:
            if aborted:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                proc.stdout.close()
                proc.stderr.close()
            else:
                proc.stdout.close()
                stderr_data = proc.stderr.read().decode("utf-8", errors="replace").strip()
                proc.stderr.close()
                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(
                        f"SSH stream failed for {rel_path} (exit {rc}): {stderr_data}"
                    )

    def iter_files(
        self,
        rel_paths: list[str],
        cancel_event: threading.Event | None = None,
    ) -> Iterator[tuple[str, BinaryIO | None, str | None]]:
        """Stream multiple backup files over one multiplexed SSH tar invocation."""
        if not rel_paths:
            return
        remote_cmd = f"COPYFILE_DISABLE=1 tar -C {shlex.quote(self.remote_dir)} -T - -cf -"
        proc = subprocess.Popen(
            [*self._base_ssh_args(), remote_cmd],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        payload = ("\n".join(rel_paths) + "\n").encode("utf-8")

        def _feed_stdin() -> None:
            assert proc.stdin is not None
            try:
                proc.stdin.write(payload)
                proc.stdin.flush()
            except BrokenPipeError:
                pass
            finally:
                with contextlib.suppress(BrokenPipeError, OSError):
                    proc.stdin.close()

        feeder = threading.Thread(target=_feed_stdin, daemon=True)
        feeder.start()

        wanted = set(rel_paths)
        seen: set[str] = set()
        aborted = False
        try:
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                    for m in tf:
                        if cancel_event is not None and cancel_event.is_set():
                            aborted = True
                            proc.terminate()
                            break
                        if not m.isfile():
                            continue
                        name = m.name.lstrip("./")
                        if name not in wanted:
                            continue
                        ef = tf.extractfile(m)
                        if ef is None:
                            continue
                        seen.add(name)
                        try:
                            yield (name, ef, None)
                        finally:
                            ef.close()
            except tarfile.TarError:
                if not (cancel_event is not None and cancel_event.is_set()):
                    raise
                aborted = True

            if not aborted and not (cancel_event is not None and cancel_event.is_set()):
                for rel in rel_paths:
                    if rel not in seen:
                        yield (rel, None, "File missing from remote backup")
        except BaseException:
            aborted = True
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            raise
        finally:
            if aborted:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            with contextlib.suppress(OSError):
                proc.stdout.close()
            with contextlib.suppress(OSError):
                proc.stderr.read()
            with contextlib.suppress(OSError):
                proc.stderr.close()
            feeder.join(timeout=2)
            if proc.poll() is None:
                proc.wait()


def open_transport(uri: str) -> LocalBackupTransport | SSHBackupTransport:
    """Open a read-only backup transport from a local path or ssh://host/abs/path URI."""
    if uri.startswith("ssh://"):
        parsed = urlparse(uri)
        host = parsed.netloc
        remote_dir = unquote(parsed.path)
        if not host or not remote_dir:
            raise ValueError(f"Invalid SSH backup URI: {uri!r}")
        return SSHBackupTransport(host=host, remote_dir=remote_dir)
    return LocalBackupTransport(Path(uri).expanduser())


def format_backup_timestamp(raw_dt: Any) -> str | None:
    """Format an Apple plist Last Backup Date as ISO-8601 UTC YYYY-MM-DDTHH:MM:SSZ."""
    if isinstance(raw_dt, dt.datetime):
        utc_dt = raw_dt.astimezone(dt.timezone.utc) if raw_dt.tzinfo is not None else raw_dt
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if raw_dt:
        return str(raw_dt)[:19]
    return None


def read_backup_metadata(entry: Path) -> dict[str, Any]:
    """Read Manifest.plist and Info.plist metadata from a local backup directory."""
    meta: dict[str, Any] = {}
    manifest_plist = entry / "Manifest.plist"
    info_plist = entry / "Info.plist"
    try:
        if manifest_plist.exists():
            with manifest_plist.open("rb") as fh:
                m = plistlib.load(fh)
            meta["is_encrypted"] = bool(m.get("IsEncrypted"))
            meta["version"] = str(m.get("Version", ""))
        if info_plist.exists():
            with info_plist.open("rb") as fh:
                info = plistlib.load(fh)
            meta["device_name"] = info.get("Device Name")
            meta["product_name"] = info.get("Product Name")
            meta["product_version"] = info.get("Product Version")
            meta["last_backup_date"] = format_backup_timestamp(info.get("Last Backup Date"))
    except PermissionError:
        meta["error"] = "Permission denied"
    except Exception as exc:
        meta["error"] = str(exc)
    return meta


def discover_local_backups() -> list[dict]:
    """Scan standard macOS MobileSync backup directory without raising on TCC denials."""
    base = Path.home() / "Library" / "Application Support" / "MobileSync" / "Backup"
    if not base.exists():
        return []
    results: list[dict] = []
    try:
        entries = sorted(base.iterdir())
    except PermissionError:
        return [{"path": str(base), "error": "Permission denied (enable Full Disk Access)"}]

    for entry in entries:
        if not entry.is_dir():
            continue
        item: dict = {"path": str(entry), "name": entry.name}
        item.update(read_backup_metadata(entry))
        results.append(item)
    return results
