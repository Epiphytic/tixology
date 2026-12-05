"""Make private, noninteractive macOS Keychains for QA subprocesses."""

from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile


def require_isolated_vm():
    guidance = (
        "Native Keychain QA requires an isolated macOS VM with TIX_QA_MACOS_VM=1. "
        "For Linux coverage, use the disposable Linux keyring via qa/secret-service.sh."
    )
    if sys.platform != "darwin" or os.environ.get("TIX_QA_MACOS_VM") != "1":
        raise RuntimeError(guidance)
    try:
        result = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"],
            check=True, capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(guidance) from error
    if result.stdout.strip() != "1":
        raise RuntimeError(guidance)


@contextmanager
def fixture_keychain(root):
    require_isolated_vm()
    with tempfile.TemporaryDirectory(prefix="tix-keychain-", dir=root) as directory:
        path = Path(directory).resolve() / "fixture.keychain-db"
        subprocess.run(
            [sys.executable, Path(__file__).resolve(), "create", path],
            check=True, timeout=15, stdin=subprocess.DEVNULL,
        )
        if not path.is_file():
            raise RuntimeError("private fixture Keychain was not created")
        yield {
            "TIXOLOGY_KEYCHAIN": str(path),
            "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE": "1",
        }
        # Private Keychains are excluded from the search list by Security.framework.
        # Remove the enclosing directory without calling SecKeychainDelete.


def contains_keychain_item(path, service, account):
    """Look up an item's metadata in a private fixture without reading its secret."""
    result = subprocess.run(
        [sys.executable, Path(__file__).resolve(), "contains", service, account, path],
        timeout=15, stdin=subprocess.DEVNULL,
    )
    if result.returncode not in (0, 1):
        result.check_returncode()
    return result.returncode == 0


def native_call(library, name, argtypes, *args, missing_ok=False):
    function = getattr(library, name)
    function.argtypes = argtypes
    function.restype = c.c_int32
    status = function(*args)
    if status == -25300 and missing_ok:
        return False
    if status:
        raise RuntimeError(f"{name} failed with macOS Keychain status {status}")
    return True


def run_native(operation, path, item):
    require_isolated_vm()
    if (not path.is_absolute() or path.name != "fixture.keychain-db"
            or not path.parent.name.startswith("tix-keychain-")
            or "/login.keychain" in str(path.resolve())):
        raise RuntimeError("a private fixture Keychain path is required")
    security = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
    core = c.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    core.CFRelease.argtypes = (c.c_void_p,)
    core.CFRelease.restype = None
    native_call(security, "SecKeychainSetUserInteractionAllowed", (c.c_ubyte,), False)
    keychain = c.c_void_p()
    try:
        if operation == "create":
            if path.exists():
                raise RuntimeError("fixture Keychain already exists")
            password = secrets.token_hex(24).encode()
            native_call(
                security, "SecKeychainCreate",
                (c.c_char_p, c.c_uint32, c.c_char_p, c.c_ubyte, c.c_void_p, c.POINTER(c.c_void_p)),
                os.fsencode(path), len(password), password, False, None, c.byref(keychain),
            )
            if not keychain:
                raise RuntimeError("macOS did not return the created fixture Keychain")
            native_call(
                security, "SecKeychainUnlock", (c.c_void_p, c.c_uint32, c.c_char_p, c.c_ubyte),
                keychain, len(password), password, True,
            )
            return 0
        service, account = (value.encode() for value in item)
        native_call(
            security, "SecKeychainOpen", (c.c_char_p, c.POINTER(c.c_void_p)),
            os.fsencode(path), c.byref(keychain),
        )
        if not keychain:
            raise RuntimeError("macOS did not open the explicit fixture Keychain")
        found = native_call(
            security, "SecKeychainFindGenericPassword",
            (c.c_void_p, c.c_uint32, c.c_char_p, c.c_uint32, c.c_char_p,
             c.c_void_p, c.c_void_p, c.c_void_p),
            keychain, len(service), service, len(account), account, None, None, None,
            missing_ok=True,
        )
        return 0 if found else 1
    finally:
        if keychain:
            core.CFRelease(keychain)


if __name__ == "__main__":
    try:
        operation, *item, name = sys.argv[1:]
        if (operation, len(item)) not in (("create", 0), ("contains", 2)):
            raise RuntimeError("invalid private fixture Keychain operation")
        sys.exit(run_native(operation, Path(name), item))
    except (RuntimeError, OSError) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
