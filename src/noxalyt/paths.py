"""Locations shared by the repository's command-line tools."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[2]
LOCAL_DATA = ROOT / "data/local"
SSH_SAMPLE = ROOT / "data/samples/ssh"


def check_outputs(captures, outputs):
    destinations = {path.resolve() for path in outputs.values()}
    if len(destinations) != len(outputs):
        raise ValueError("output files must have distinct destinations")
    if {path.resolve() for path in captures} & destinations:
        raise ValueError("outputs must not overwrite raw captures")



@contextmanager
def atomic_binary_writer(path):
    """Publish a complete file at a stable path."""
    with NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
