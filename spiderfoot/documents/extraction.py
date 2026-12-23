"""Read an uploaded file in a separate, restricted process (see ``extract_worker``)."""
from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from spiderfoot.documents.extract_worker import KINDS

log = logging.getLogger("spiderfoot.documents")

MAX_FILE_BYTES = 20 * 1024 * 1024
TIMEOUT_SECONDS = 60
WAIT_SECONDS = 90
WORKER = Path(__file__).with_name("extract_worker.py")

# One file at a time in each API process: the memory a file may take is limited per file, so this limits the total.
_one_at_a_time = threading.Semaphore(1)


class ExtractionError(Exception):
    """The file could not be read. The message is for the person who uploaded it."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.reason = message


@dataclass
class Extracted:
    """What was read out of a file."""

    kind: str
    text: str = ""
    pages: int = 0
    metadata: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def extract(data: bytes, filename: str) -> Extracted:
    """The text and metadata of a file. Blocks for up to a couple of minutes; raises ExtractionError."""
    if not _one_at_a_time.acquire(timeout=WAIT_SECONDS):
        raise ExtractionError("busy", "Other documents are still being read. Try again in a minute.")
    try:
        # -I: no PYTHON* variables and no current directory on the path. An empty environment: no secrets to steal.
        done = subprocess.run([sys.executable, "-I", str(WORKER), filename[-200:]], input=data, capture_output=True,
                              timeout=TIMEOUT_SECONDS, env={}, cwd="/", check=False)
    except subprocess.TimeoutExpired:
        raise ExtractionError("timeout", "Reading the file took too long, so it was stopped.") from None
    finally:
        _one_at_a_time.release()
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        # Killed by a limit (processor time, memory) or crashed. Its messages can quote the file, so only the code is logged.
        log.warning("Reading an uploaded file ended with code %s", done.returncode)
        raise ExtractionError("stopped", "Reading the file took too much time or memory, so it was stopped.") from None
    if not answer.get("ok"):
        if answer.get("detail"):
            log.info("An uploaded file could not be read (%s)", answer["detail"])
        raise ExtractionError(str(answer.get("code") or "damaged"), str(answer.get("error") or "The file cannot be read."))
    if answer.get("kind") not in KINDS:
        raise ExtractionError("damaged", "The file cannot be read.")
    return Extracted(kind=answer["kind"], text=answer["text"], pages=int(answer["pages"]), metadata=answer["metadata"],
                     warnings=answer["warnings"])
