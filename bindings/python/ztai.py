import ctypes
import os
import platform
from pathlib import Path


class SecurityViolationError(Exception):
    pass


def _find_library() -> str:
    root = Path(__file__).resolve().parents[2]
    system = platform.system()
    candidates = []
    if system == "Windows":
        candidates = [root / "build" / "libztai.dll", root / "build" / "ztai.dll"]
    elif system == "Darwin":
        candidates = [root / "build" / "libztai.dylib"]
    else:
        candidates = [root / "build" / "libztai.so"]

    for path in candidates:
        if path.exists():
            return str(path)
    raise FileNotFoundError(f"ZeroTrust-AI shared library not found in {candidates}")


class ZeroTrustKernel:
    def __init__(self, master_secret: str):
        self._lib = ctypes.CDLL(_find_library(), winmode=0) if platform.system() == "Windows" else ctypes.CDLL(_find_library(), winmode=0) if platform.system() == "Windows" else ctypes.CDLL(_find_library())
        self._setup_signatures()
        self._handle = self._lib.ztai_kernel_create(master_secret.encode("utf-8"))
        if not self._handle:
            raise ValueError("Failed to initialize ZeroTrust-AI kernel (secret must be >= 16 bytes)")

    def _setup_signatures(self):
        L = self._lib
        L.ztai_kernel_create.argtypes = [ctypes.c_char_p]
        L.ztai_kernel_create.restype = ctypes.c_void_p

        L.ztai_kernel_destroy.argtypes = [ctypes.c_void_p]
        L.ztai_kernel_destroy.restype = None

        L.ztai_register_policy.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_double, ctypes.c_int]
        L.ztai_register_policy.restype = ctypes.c_int

        L.ztai_mint_token.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int64, ctypes.c_char_p, ctypes.c_size_t]
        L.ztai_mint_token.restype = ctypes.c_int

        L.ztai_enforce_execution.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
            ctypes.c_double, ctypes.c_char_p, ctypes.c_size_t
        ]
        L.ztai_enforce_execution.restype = ctypes.c_int

        L.ztai_vault_seal.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        L.ztai_vault_seal.restype = ctypes.c_int

        L.ztai_vault_unseal.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        L.ztai_vault_unseal.restype = ctypes.c_int

        L.ztai_audit_verify_integrity.argtypes = [ctypes.c_void_p]
        L.ztai_audit_verify_integrity.restype = ctypes.c_int

        L.ztai_audit_count.argtypes = [ctypes.c_void_p]
        L.ztai_audit_count.restype = ctypes.c_size_t

    def register_policy(self, action: str, allow_tainted: bool = False, max_amount: float = 0.0, check_amount: bool = False):
        rc = self._lib.ztai_register_policy(self._handle, action.encode(), int(allow_tainted), max_amount, int(check_amount))
        if rc != 0:
            raise RuntimeError(f"Policy registration failed: {rc}")

    def mint_token(self, action: str, resource: str, ttl_seconds: int = 30) -> str:
        buf = ctypes.create_string_buffer(512)
        rc = self._lib.ztai_mint_token(self._handle, action.encode(), resource.encode(), ttl_seconds, buf, len(buf))
        if rc != 0:
            raise SecurityViolationError("Failed to mint capability token")
        return buf.value.decode("utf-8")

    def enforce(self, agent_id: str, action: str, resource: str, token: str, arg: str, is_tainted: bool, source: str, amount: float = 0.0):
        reason_buf = ctypes.create_string_buffer(512)
        rc = self._lib.ztai_enforce_execution(
            self._handle, agent_id.encode(), action.encode(), resource.encode(),
            token.encode(), arg.encode(), int(is_tainted), source.encode(),
            amount, reason_buf, len(reason_buf)
        )
        if rc != 0:
            raise SecurityViolationError(reason_buf.value.decode("utf-8"))

    def vault_seal(self, secret: str, allowed_action: str, allowed_resource: str) -> str:
        buf = ctypes.create_string_buffer(128)
        rc = self._lib.ztai_vault_seal(self._handle, secret.encode(), allowed_action.encode(), allowed_resource.encode(), buf, len(buf))
        if rc != 0:
            raise RuntimeError("Vault seal failed")
        return buf.value.decode("utf-8")

    def vault_unseal(self, handle: str, token: str, target_action: str, target_resource: str) -> str:
        buf = ctypes.create_string_buffer(1024)
        rc = self._lib.ztai_vault_unseal(self._handle, handle.encode(), token.encode(), target_action.encode(), target_resource.encode(), buf, len(buf))
        if rc != 0:
            raise SecurityViolationError("Vault unseal blocked by kernel")
        return buf.value.decode("utf-8")

    def verify_audit_chain(self) -> bool:
        return self._lib.ztai_audit_verify_integrity(self._handle) == 1

    def audit_count(self) -> int:
        return int(self._lib.ztai_audit_count(self._handle))

    def __del__(self):
        if getattr(self, "_handle", None):
            self._lib.ztai_kernel_destroy(self._handle)
            self._handle = None
