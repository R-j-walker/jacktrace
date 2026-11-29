"""FastAPI dependency providers for JackTrace routers.

Replaces lazy circular ``from .. import main as _m`` imports inside routers with
standard FastAPI ``Depends(get_runtime)`` injection while preserving backwards
compatibility with tests that mutate ``app.main.runtime`` or monkeypatch
``app.main.DATA_DIR`` / ``app.main.save_tdr_calibration``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Optional

from fastapi import Depends, HTTPException

from .audit import DATA_DIR as DEFAULT_DATA_DIR
from .tdr import save_tdr_calibration as default_save_tdr_calibration

if TYPE_CHECKING:
    from .main import TesterRuntime

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

_runtime: Optional["TesterRuntime"] = None
_registered_main_runtime: Optional["TesterRuntime"] = None


def register_runtime(rt: "TesterRuntime") -> None:
    global _runtime, _registered_main_runtime
    _runtime = rt
    main_mod = sys.modules.get("app.main")
    if main_mod is not None and getattr(main_mod, "runtime", None) is rt:
        _registered_main_runtime = rt


def get_runtime() -> "TesterRuntime":
    main_mod = sys.modules.get("app.main")
    main_rt = getattr(main_mod, "runtime", None) if main_mod is not None else None
    # Honor tests that monkeypatch app.main.runtime directly
    if main_rt is not None and _registered_main_runtime is not None and main_rt is not _registered_main_runtime:
        return main_rt
    if _runtime is not None:
        return _runtime
    if main_rt is not None:
        return main_rt
    raise RuntimeError("TesterRuntime has not been initialized yet")


def get_data_dir() -> Path:
    main_mod = sys.modules.get("app.main")
    if main_mod is not None and hasattr(main_mod, "DATA_DIR"):
        return Path(main_mod.DATA_DIR)
    return DEFAULT_DATA_DIR


def get_static_dir() -> Path:
    main_mod = sys.modules.get("app.main")
    if main_mod is not None and hasattr(main_mod, "STATIC_DIR"):
        return Path(main_mod.STATIC_DIR)
    return STATIC_DIR


def get_save_tdr_calibration() -> Callable[..., tuple]:
    main_mod = sys.modules.get("app.main")
    if main_mod is not None and hasattr(main_mod, "save_tdr_calibration"):
        return main_mod.save_tdr_calibration
    return default_save_tdr_calibration


def require_pentest_mode(rt: "TesterRuntime" = Depends(get_runtime)) -> "TesterRuntime":
    if not rt.pentest_mgr.enabled:
        raise HTTPException(
            status_code=403,
            detail="Pentest Mode is disabled — enable Pentest Mode first",
        )
    return rt
