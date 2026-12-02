"""Open and validate the three credential files before reading any of them."""

from contextlib import ExitStack
import os
import re
import stat

from . import redact, rs256


class CredsError(Exception):
    def __init__(self, slug):
        self.slug = slug
        super().__init__(slug)


class Creds:
    __slots__ = ("app_id", "installation_id", "_key")

    def __init__(self, app_id, installation_id, key):
        self.app_id = app_id
        self.installation_id = installation_id
        self._key = key


_ID = re.compile(rb"([1-9][0-9]{0,19})(?:\r?\n)?")
_KEY_LIMIT = 16384
_ID_LIMIT = 32
_OPEN_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


def _open_file(stack, path, limit):
    real = os.path.realpath(path, strict=True)
    if not stat.S_ISREG(os.stat(real).st_mode):
        raise CredsError("file-invalid")
    fd = os.open(real, _OPEN_FLAGS)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise CredsError("file-invalid")
    if info.st_mode & 0o007:
        raise CredsError("file-mode")
    if not 0 < info.st_size <= limit:
        raise CredsError("file-invalid")
    return real, fd, info


def _read_file(fd, size, limit):
    data = os.read(fd, limit + 1)
    if len(data) != size:
        raise CredsError("file-invalid")
    return data


def _parse_id(data):
    match = _ID.fullmatch(data)
    if match is None:
        raise CredsError("ids")
    return match[1].decode("ascii")


def _load_files(key_path, app_id_path, installation_id_path, on_validated):
    files = (
        ("key", key_path, _KEY_LIMIT),
        ("app_id", app_id_path, _ID_LIMIT),
        ("installation_id", installation_id_path, _ID_LIMIT),
    )
    try:
        with ExitStack() as stack:
            opened = [_open_file(stack, path, limit) for _, path, limit in files]
            if on_validated is not None:
                on_validated([
                    {
                        "name": name,
                        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
                        "uid": info.st_uid,
                        "gid": info.st_gid,
                    }
                    for (name, _, _), (_, _, info) in zip(files, opened)
                ])
            paths = {real for real, _, _ in opened}
            inodes = {(info.st_dev, info.st_ino) for _, _, info in opened}
            if len(paths) != len(files) or len(inodes) != len(files):
                raise CredsError("file-invalid")
            key_data, app_data, installation_data = (
                _read_file(fd, info.st_size, limit)
                for (_, _, limit), (_, fd, info) in zip(files, opened)
            )
    except (OSError, TypeError, ValueError):
        raise CredsError("file-invalid") from None

    app_id = _parse_id(app_data)
    installation_id = _parse_id(installation_data)
    try:
        pem = key_data.decode("ascii")
        key = rs256.load_private_key(pem)
    except (ValueError, IndexError):
        raise CredsError("file-invalid") from None

    redact.register(app_id)
    redact.register(installation_id)
    redact.register(pem)
    for line in pem.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("-----"):
            continue
        redact.register(stripped)
        if line != stripped:
            redact.register(line)
    return Creds(app_id, installation_id, key)


def load_files(key_path, app_id_path, installation_id_path) -> Creds:
    return _load_files(key_path, app_id_path, installation_id_path, None)
