"""pytest entry point: pin the process to scratch resources before any test imports the app."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from environment import bootstrap_scratch_env  # noqa: E402

bootstrap_scratch_env()
