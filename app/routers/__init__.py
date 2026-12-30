from .audit import router as audit_router
from .core import router as core_router
from .diagnostics import router as diagnostics_router
from .pentest_serial import router as pentest_serial_router
from .pro_features import router as pro_features_router
from .system import router as system_router
from .wifi import router as wifi_router

all_routers = [
    core_router,
    system_router,
    diagnostics_router,
    wifi_router,
    audit_router,
    pentest_serial_router,
    pro_features_router,
]

__all__ = [
    "all_routers",
    "audit_router",
    "core_router",
    "diagnostics_router",
    "pentest_serial_router",
    "pro_features_router",
    "system_router",
    "wifi_router",
]
