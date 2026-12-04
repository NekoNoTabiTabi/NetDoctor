"""Local authentication and permission checks for NetDoctor.

Passwords are stored only as PBKDF2-HMAC-SHA256 digests with independent salts.
The default bootstrap administrator must change the generated temporary password.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Optional

from . import config

ITERATIONS = 310_000
SALT_BYTES = 16
DEFAULT_USERS_PATH = config.DATA_DIR / "users.json"
PERMISSIONS = {
    "block_ip": "Administrator",
    "continuous_ping": "Administrator",
    "traceroute": "Administrator",
    "manage_users": "Administrator",
}
_current_user: Optional[dict] = None


class AuthenticationError(Exception):
    """Login, account store, or password update failed."""


def hash_password(password: str, salt: Optional[bytes] = None,
                  iterations: int = ITERATIONS) -> tuple[str, str]:
    if not isinstance(password, str) or len(password) < 10:
        raise ValueError("Password must contain at least 10 characters.")
    salt = salt or secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, digest_hex: str,
                     iterations: int = ITERATIONS) -> bool:
    try:
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                        bytes.fromhex(salt_hex), iterations).hex()
    except (ValueError, TypeError, AttributeError):
        return False
    return hmac.compare_digest(candidate, digest_hex)


def _read_users(path: Path | str = DEFAULT_USERS_PATH) -> dict:
    path = Path(path)
    if not path.exists():
        return {"version": 1, "users": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("users"), list):
            raise ValueError("user store must be an object containing a users list")
        return data
    except (OSError, ValueError, TypeError) as exc:
        raise AuthenticationError(f"Could not read user store {path}: {exc}") from exc


def _write_users(data: dict, path: Path | str = DEFAULT_USERS_PATH) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def ensure_default_admin(path: Path | str = DEFAULT_USERS_PATH) -> Optional[str]:
    """Create a one-time admin password on first run; return it only once."""
    data = _read_users(path)
    if data["users"]:
        return None
    temporary = secrets.token_urlsafe(15)
    salt, digest = hash_password(temporary)
    data["users"].append({"username": "admin", "role": "Administrator",
                          "salt": salt, "password_hash": digest,
                          "iterations": ITERATIONS, "must_change_password": True})
    _write_users(data, path)
    return temporary


def create_user(username: str, password: str, role: str,
                path: Path | str = DEFAULT_USERS_PATH,
                must_change_password: bool = False) -> None:
    username = username.strip()
    if not username or role not in ("Regular", "Administrator"):
        raise ValueError("Provide a username and a valid user role.")
    data = _read_users(path)
    if any(u.get("username", "").casefold() == username.casefold() for u in data["users"]):
        raise ValueError("That username already exists.")
    salt, digest = hash_password(password)
    data["users"].append({"username": username, "role": role, "salt": salt,
                          "password_hash": digest, "iterations": ITERATIONS,
                          "must_change_password": bool(must_change_password)})
    _write_users(data, path)


def authenticate(username: str, password: str,
                 path: Path | str = DEFAULT_USERS_PATH) -> dict:
    data = _read_users(path)
    for user in data["users"]:
        if user.get("username", "").casefold() == username.strip().casefold():
            try:
                iterations = int(user.get("iterations", ITERATIONS))
            except (TypeError, ValueError) as exc:
                raise AuthenticationError("The account record has invalid password metadata.") from exc
            if verify_password(password, user.get("salt", ""),
                               user.get("password_hash", ""), iterations):
                return {"username": user["username"], "role": user["role"],
                        "must_change_password": bool(user.get("must_change_password"))}
            break
    raise AuthenticationError("Username or password is incorrect.")


def change_password(username: str, new_password: str,
                    path: Path | str = DEFAULT_USERS_PATH) -> None:
    data = _read_users(path)
    for user in data["users"]:
        if user.get("username", "").casefold() == username.casefold():
            salt, digest = hash_password(new_password)
            user.update(salt=salt, password_hash=digest, iterations=ITERATIONS,
                        must_change_password=False)
            _write_users(data, path)
            return
    raise AuthenticationError("The signed-in account could not be found.")


def set_current_user(user: Optional[dict]) -> None:
    global _current_user
    _current_user = dict(user) if user else None


def current_user() -> Optional[dict]:
    return dict(_current_user) if _current_user else None


def can(permission: str) -> bool:
    """Return whether the signed-in user may perform a named permission."""
    if _current_user is None:
        return False
    required = PERMISSIONS.get(permission)
    if required is None:
        return False
    return _current_user.get("role") == required
