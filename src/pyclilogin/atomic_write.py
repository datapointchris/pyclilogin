"""Replacing a file through a rename, so a reader never sees half of it.

The token file and the config file are both written this way. Each passes the
modes it needs, and the steps that make the write atomic are written once here.
"""

from __future__ import annotations

import contextlib
import os
import tempfile


def replace(path, content, *, directory_mode, file_mode):
    """Write `content` to `path` through a staging file in the same directory, then rename it over `path`.

    The parent directory is created at `directory_mode` where it is missing.
    The staging file is set to `file_mode` before the rename, so the file is
    never visible at any other mode. A failure removes the staging file.
    """
    path.parent.mkdir(mode=directory_mode, parents=True, exist_ok=True)
    descriptor, staging = tempfile.mkstemp(dir=path.parent, prefix=f'.{path.name}.')
    try:
        with os.fdopen(descriptor, 'w') as handle:
            handle.write(content)
        os.chmod(staging, file_mode)
        os.replace(staging, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(staging)
        raise
