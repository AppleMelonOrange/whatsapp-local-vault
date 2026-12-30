# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Shared in-process priority + cross-process advisory lock for local MLX GPU/RAM work."""

from __future__ import annotations

import fcntl
import os
import sys
import threading
import time
from pathlib import Path

from wa_vault.crypto import chmod_private

_VALID_PRIORITIES: tuple[str, ...] = ("interactive", "background")
_POLL_SLEEP_S = 0.05


def _resolve_default_mlx_lock_path() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WhatsAppVault" / "mlx.lock"
    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_config).expanduser() if xdg_config else (Path.home() / ".config")
    return base / "wa-vault" / "mlx.lock"


def _ensure_lock_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    chmod_private(path.parent, is_dir=True)
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    chmod_private(path)


def default_mlx_lock_path() -> Path:
    """Return the OS-appropriate MLX lock path, ensuring private dir (0700) and file (0600)."""
    path = _resolve_default_mlx_lock_path()
    _ensure_lock_file(path)
    return path


def _validate_priority(priority: str) -> str:
    if priority not in _VALID_PRIORITIES:
        raise ValueError(f"priority must be one of {_VALID_PRIORITIES}; got {priority!r}")
    return priority


class _MlxLockLease:
    """Context-managed lease holding both the in-process slot and cross-process flock."""

    def __init__(self, owner: "MlxResourceLock", fd: int, priority: str) -> None:
        self._owner = owner
        self._fd = fd
        self.priority = priority
        self._release_lock = threading.Lock()
        self._released = False

    def release(self) -> None:
        with self._release_lock:
            if self._released:
                return
            self._released = True
            fd = self._fd
        self._owner._release(fd)

    def __enter__(self) -> "_MlxLockLease":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


class MlxResourceLock:
    """Priority coordinator (interactive > background) paired with advisory fcntl.flock."""

    def __init__(self, lock_path: Path | None = None) -> None:
        self.lock_path = Path(lock_path) if lock_path is not None else _resolve_default_mlx_lock_path()
        self._cond = threading.Condition(threading.Lock())
        self._holder: str | None = None
        self._holder_fd: int | None = None
        self._interactive_waiters: int = 0

    def _open_lock_fd(self) -> int:
        _ensure_lock_file(self.lock_path)
        return os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)

    @property
    def interactive_waiting(self) -> bool:
        """True while an interactive request is queued or currently holds the lock."""
        with self._cond:
            return self._interactive_waiters > 0 or self._holder == "interactive"

    def should_yield(self) -> bool:
        """True while at least one interactive caller is waiting for background work to exit."""
        with self._cond:
            return self._interactive_waiters > 0

    def _release(self, fd: int) -> None:
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            with self._cond:
                if self._holder_fd == fd:
                    self._holder_fd = None
                self._holder = None
                self._cond.notify_all()

    def _acquire_interactive(self, deadline: float | None) -> _MlxLockLease:
        with self._cond:
            self._interactive_waiters += 1
            try:
                while self._holder is not None:
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError("Timed out waiting for MLX lock (interactive).")
                        self._cond.wait(timeout=rem)
                    else:
                        self._cond.wait()
                self._holder = "interactive"
            except BaseException:
                self._interactive_waiters -= 1
                self._cond.notify_all()
                raise

        fd: int | None = None
        try:
            fd = self._open_lock_fd()
            if deadline is None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError(
                                "Timed out waiting for cross-process MLX flock (interactive)."
                            ) from None
                        time.sleep(min(_POLL_SLEEP_S, rem))
        except BaseException:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            with self._cond:
                self._holder = None
                self._interactive_waiters -= 1
                self._cond.notify_all()
            raise

        with self._cond:
            self._holder_fd = fd
            self._interactive_waiters -= 1
            self._cond.notify_all()
        return _MlxLockLease(self, fd, priority="interactive")

    def _acquire_background(self, deadline: float | None) -> _MlxLockLease:
        while True:
            with self._cond:
                while self._holder is not None or self._interactive_waiters > 0:
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError("Timed out waiting for MLX lock (background).")
                        self._cond.wait(timeout=rem)
                    else:
                        self._cond.wait()
                self._holder = "background"

            fd: int | None = None
            try:
                fd = self._open_lock_fd()
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                # Drop reservation before sleeping so arriving interactive callers jump ahead.
                with self._cond:
                    self._holder = None
                    self._cond.notify_all()
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError(
                            "Timed out waiting for cross-process MLX flock (background)."
                        ) from None
                    time.sleep(min(_POLL_SLEEP_S, rem))
                else:
                    time.sleep(_POLL_SLEEP_S)
                continue
            except BaseException:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                with self._cond:
                    self._holder = None
                    self._cond.notify_all()
                raise

            with self._cond:
                self._holder_fd = fd
            return _MlxLockLease(self, fd, priority="background")

    def acquire(
        self,
        priority: str = "background",
        *,
        timeout: float | None = None,
    ) -> _MlxLockLease:
        """Acquire the MLX resource lock with interactive-over-background priority."""
        prio = _validate_priority(priority)
        if timeout is not None and timeout < 0:
            raise ValueError(f"timeout must be >= 0; got {timeout!r}")
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        if prio == "interactive":
            return self._acquire_interactive(deadline)
        return self._acquire_background(deadline)

    def try_acquire(self, priority: str = "background") -> _MlxLockLease | None:
        """Attempt a non-blocking acquire; return None immediately if contended."""
        prio = _validate_priority(priority)
        with self._cond:
            if self._holder is not None:
                return None
            if prio == "background" and self._interactive_waiters > 0:
                return None
            self._holder = prio

        fd: int | None = None
        try:
            fd = self._open_lock_fd()
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            with self._cond:
                self._holder = None
                self._cond.notify_all()
            return None
        except BaseException:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            with self._cond:
                self._holder = None
                self._cond.notify_all()
            raise

        with self._cond:
            self._holder_fd = fd
        return _MlxLockLease(self, fd, priority=prio)

    def is_busy(self) -> bool:
        """Return True if held/queued in-process or locked by another process."""
        with self._cond:
            if self._holder is not None or self._interactive_waiters > 0:
                return True
            fd = self._open_lock_fd()
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return True
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                return False
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass


_SINGLETON_LOCK = threading.Lock()
_DEFAULT_MLX_LOCK: MlxResourceLock | None = None


def get_mlx_lock() -> MlxResourceLock:
    """Return the process-wide shared MlxResourceLock singleton."""
    global _DEFAULT_MLX_LOCK
    with _SINGLETON_LOCK:
        if _DEFAULT_MLX_LOCK is None:
            _DEFAULT_MLX_LOCK = MlxResourceLock()
        return _DEFAULT_MLX_LOCK
