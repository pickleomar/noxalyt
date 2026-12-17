"""Locations shared by the repository's command-line tools."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCAL_DATA = ROOT / "data/local"
SSH_SAMPLE = ROOT / "data/samples/ssh"
