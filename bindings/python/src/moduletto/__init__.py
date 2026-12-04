"""ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), through the
C ABI of moduletto (``libmoduletto_ffi``) with ctypes.

    from moduletto import ML_KEM_768, ML_DSA_65

    ek, dk = ML_KEM_768.keygen()
    ct, ss = ML_KEM_768.encaps(ek)
    assert ML_KEM_768.decaps(dk, ct) == ss

    pk, sk = ML_DSA_65.keygen()
    sig = ML_DSA_65.sign(sk, b"message", ctx=b"app")
    assert ML_DSA_65.verify(pk, b"message", sig, ctx=b"app")

Public values come back as ``bytes``. Secrets (decapsulation and secret keys,
shared secrets) come back as ``bytearray`` so that the caller can wipe them
(``wipe(dk)``); the library wipes its own copies. Inputs are passed to the
library without copying when they are ``bytes`` or a writable buffer.

The library is found, in order, at ``$MODULETTO_LIB``, next to this package,
in the repository's ``target/release``, or on the system library path.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
from pathlib import Path
from typing import Optional, Tuple, Union

from ._sets import ERRORS, FUNCTIONS, SETS

__all__ = [
    "Kem",
    "Signature",
    "ModulettoError",
    "ML_KEM_512",
    "ML_KEM_768",
    "ML_KEM_1024",
    "ML_DSA_65",
    "ML_DSA_87",
    "SLH_DSA_SHAKE_256S",
    "SLH_DSA_SHAKE_256F",
    "KEMS",
    "SIGNATURES",
    "version",
    "wipe",
]

Buffer = Union[bytes, bytearray, memoryview]


def _library_name() -> str:
    if sys.platform == "darwin":
        return "libmoduletto_ffi.dylib"
    if sys.platform == "win32":
        return "moduletto_ffi.dll"
    return "libmoduletto_ffi.so"


def _load() -> ctypes.CDLL:
    env = os.environ.get("MODULETTO_LIB")
    if env:
        return ctypes.CDLL(env)
    name = _library_name()
    here = Path(__file__).resolve().parent
    for candidate in (here / name, here.parents[3] / "target" / "release" / name):
        if candidate.exists():
            return ctypes.CDLL(str(candidate))
    found = ctypes.util.find_library("moduletto_ffi")
    if found:
        return ctypes.CDLL(found)
    raise OSError(
        f"moduletto: cannot find {name}; build it with "
        "`cargo build --release -p moduletto-ffi` or set MODULETTO_LIB"
    )


_lib = _load()
_lib.moduletto_version.restype = ctypes.c_char_p
_lib.moduletto_version.argtypes = []
_lib.moduletto_error_message.restype = ctypes.c_char_p
_lib.moduletto_error_message.argtypes = [ctypes.c_int32]
for _set in SETS:
    for _suffix, _buffers in FUNCTIONS[_set[3]]:
        _f = getattr(_lib, f"moduletto_{_set[1]}_{_suffix}")
        _f.restype = ctypes.c_int32
        _f.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * _buffers


class ModulettoError(Exception):
    """A negative return code of the C ABI; ``code`` is the code and
    ``name`` its MODULETTO_ERR_* suffix."""

    def __init__(self, code: int):
        self.code = code
        self.name = ERRORS.get(code, ("UNKNOWN", ""))[0]
        super().__init__(f"moduletto error {code}: {_lib.moduletto_error_message(code).decode()}")


def _check(rc: int) -> None:
    if rc != 0:
        raise ModulettoError(rc)


def _in(data: Optional[Buffer]):
    """(pointer, length) of an input, without a copy where possible."""
    if data is None:
        return None, 0
    if isinstance(data, bytes):
        return (data if data else None), len(data)
    view = memoryview(data).cast("B")
    n = view.nbytes
    if n == 0:
        return None, 0
    if view.readonly:
        return bytes(view), n
    return (ctypes.c_char * n).from_buffer(view), n


def _out(n: int):
    buf = bytearray(n)
    return buf, (ctypes.c_char * n).from_buffer(buf), n


def wipe(buf: Union[bytearray, memoryview]) -> None:
    """Overwrite a writable buffer (a returned secret) with zeros."""
    view = memoryview(buf).cast("B")
    if view.nbytes:
        ctypes.memset((ctypes.c_char * view.nbytes).from_buffer(view), 0, view.nbytes)


def version() -> str:
    """The version of the loaded library."""
    return _lib.moduletto_version().decode()


class _ParameterSet:
    def __init__(self, sym: str, name: str):
        self.name = name
        self._sym = sym

    def _call(self, suffix: str, *args) -> None:
        flat = []
        for ptr, n in args:
            flat += [ptr, n]
        _check(getattr(_lib, f"moduletto_{self._sym}_{suffix}")(*flat))

    def __repr__(self) -> str:
        return f"<moduletto {self.name}>"


class Kem(_ParameterSet):
    """An ML-KEM parameter set (FIPS 203)."""

    def __init__(self, sym, name, ek, dk, ct, ss, seed):
        super().__init__(sym, name)
        self.encapsulation_key_size = ek
        self.decapsulation_key_size = dk
        self.ciphertext_size = ct
        self.shared_secret_size = ss
        self.seed_size = seed

    def _keypair(self, suffix: str, *inputs) -> Tuple[bytes, bytearray]:
        ek, ek_c, ek_n = _out(self.encapsulation_key_size)
        dk, dk_c, dk_n = _out(self.decapsulation_key_size)
        self._call(suffix, *inputs, (ek_c, ek_n), (dk_c, dk_n))
        return bytes(ek), dk

    def keygen(self) -> Tuple[bytes, bytearray]:
        """A fresh key pair: (encapsulation key, decapsulation key)."""
        return self._keypair("keygen")

    def keygen_from_seed(self, seed: Buffer) -> Tuple[bytes, bytearray]:
        """The key pair of a 64-byte seed d || z (FIPS 203 ML-KEM.KeyGen_internal)."""
        return self._keypair("keygen_from_seed", _in(seed))

    def encaps(self, ek: Buffer) -> Tuple[bytes, bytearray]:
        """Encapsulate a fresh secret to ek: (ciphertext, shared secret)."""
        ct, ct_c, ct_n = _out(self.ciphertext_size)
        ss, ss_c, ss_n = _out(self.shared_secret_size)
        self._call("encaps", _in(ek), (ct_c, ct_n), (ss_c, ss_n))
        return bytes(ct), ss

    def decaps(self, dk: Buffer, ct: Buffer) -> bytearray:
        """The shared secret of ct. An invalid ciphertext gives the
        implicit-rejection secret, not an error."""
        ss, ss_c, ss_n = _out(self.shared_secret_size)
        self._call("decaps", _in(dk), _in(ct), (ss_c, ss_n))
        return ss

    def check_encapsulation_key(self, ek: Buffer) -> None:
        """Raise ModulettoError unless ek passes the FIPS 203 7.2 check."""
        self._call("check_encapsulation_key", _in(ek))

    def check_decapsulation_key(self, dk: Buffer) -> None:
        """Raise ModulettoError unless dk passes the FIPS 203 7.3 check."""
        self._call("check_decapsulation_key", _in(dk))


class Signature(_ParameterSet):
    """An ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) parameter set."""

    def __init__(self, sym, name, pk, sk, sig, seed):
        super().__init__(sym, name)
        self.public_key_size = pk
        self.secret_key_size = sk
        self.signature_size = sig
        self.seed_size = seed

    def _keypair(self, suffix: str, *inputs) -> Tuple[bytes, bytearray]:
        pk, pk_c, pk_n = _out(self.public_key_size)
        sk, sk_c, sk_n = _out(self.secret_key_size)
        self._call(suffix, *inputs, (pk_c, pk_n), (sk_c, sk_n))
        return bytes(pk), sk

    def keygen(self) -> Tuple[bytes, bytearray]:
        """A fresh key pair: (public key, secret key)."""
        return self._keypair("keygen")

    def keygen_from_seed(self, seed: Buffer) -> Tuple[bytes, bytearray]:
        """The key pair of a seed: 32 bytes xi for ML-DSA; 96 bytes
        SK.seed || SK.prf || PK.seed for SLH-DSA."""
        return self._keypair("keygen_from_seed", _in(seed))

    def sign(self, sk: Buffer, msg: Buffer, ctx: Buffer = b"", *, deterministic: bool = False) -> bytes:
        """Sign msg under the context string ctx (at most 255 bytes); hedged
        with fresh randomness unless deterministic is set."""
        sig, sig_c, sig_n = _out(self.signature_size)
        suffix = "sign_deterministic" if deterministic else "sign"
        self._call(suffix, _in(sk), _in(msg), _in(ctx), (sig_c, sig_n))
        return bytes(sig)

    def verify(self, pk: Buffer, msg: Buffer, sig: Buffer, ctx: Buffer = b"") -> bool:
        """True if sig is a valid signature of msg under ctx and pk. Raises
        ModulettoError for a key or signature of the wrong size or a context
        string over 255 bytes."""
        try:
            self._call("verify", _in(pk), _in(msg), _in(ctx), _in(sig))
        except ModulettoError as e:
            if e.name == "VERIFY":
                return False
            raise
        return True


def _make(row):
    _id, sym, name, kind, pk, sk, ct, ss, seed = row
    return Kem(sym, name, pk, sk, ct, ss, seed) if kind == "kem" else Signature(sym, name, pk, sk, ct, seed)


_by_sym = {row[1]: _make(row) for row in SETS}
ML_KEM_512: Kem = _by_sym["ml_kem_512"]
ML_KEM_768: Kem = _by_sym["ml_kem_768"]
ML_KEM_1024: Kem = _by_sym["ml_kem_1024"]
ML_DSA_65: Signature = _by_sym["ml_dsa_65"]
ML_DSA_87: Signature = _by_sym["ml_dsa_87"]
SLH_DSA_SHAKE_256S: Signature = _by_sym["slh_dsa_shake_256s"]
SLH_DSA_SHAKE_256F: Signature = _by_sym["slh_dsa_shake_256f"]
KEMS = tuple(s for s in _by_sym.values() if isinstance(s, Kem))
SIGNATURES = tuple(s for s in _by_sym.values() if isinstance(s, Signature))
