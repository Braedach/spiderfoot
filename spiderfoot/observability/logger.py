"""Logging infrastructure for SpiderFoot.

Provides :class:`SpiderFootDbLogHandler` (database-backed log handler),
:class:`SpiderFootLogHandler` (queue-based async handler), and
log-rotation via :class:`TimedRotatingFileHandler`.  Designed so that
every scan's log entries are queryable from the database.
"""

from __future__ import annotations

import atexit
import logging
import os
from typing import Any
import sys
import time
from contextlib import suppress
from logging.handlers import QueueHandler, QueueListener
from queue import Empty, Queue
from threading import Event, Thread

from spiderfoot import SpiderFootDb, SpiderFootHelpers
from spiderfoot.observability.logging_config import LOG_FORMAT_DEBUG, LOG_FORMAT_TEXT


class SpiderFootDbLogHandler(logging.Handler):
    """Handler for logging to database.

    This ensures all DB logging is done from a single process and a
    single database handle.
    """

    FLUSH_SECONDS = 3.0     # a line waits at most this long for others to be saved with

    def __init__(self, opts: dict) -> None:
        """Initialize the database log handler.

        Args:
            opts (dict): Configuration options
        """
        self.opts = opts
        self.dbh = None
        self.batch = []
        if self.opts.get('_debug', False):
            self.batch_size = 100
        else:
            self.batch_size = 5
        self.waiting_since = None
        self.stopped = Event()
        self.shutdown_hook = False
        self.log_file = os.path.join(
            SpiderFootHelpers.logPath(), "spiderfoot.db.log")
        self.backup_count = 30
        self.rotate_logs()
        self.log_queue = Queue()
        self._formatter = logging.Formatter(LOG_FORMAT_TEXT)
        self.logging_thread = Thread(target=self.process_log_queue)
        self.logging_thread.daemon = True
        self.logging_thread.start()
        super().__init__()

    def emit(self, record: 'logging.LogRecord') -> None:
        """Emit a log record.

        Args:
            record (logging.LogRecord): Log event record
        """
        if not self.shutdown_hook:
            atexit.register(self.stop)
            self.shutdown_hook = True
        scanId = getattr(record, "scanId", None)
        component = getattr(record, "module", None)
        # A module logs through its base class, so record.module names that file ("plugin") for every module. The logger's
        # own name says which module it is.
        logger_name = str(getattr(record, "name", "") or "").rsplit(".", 1)[-1]
        if logger_name.startswith("sfp_"):
            component = logger_name
        if scanId:
            level = ("STATUS" if record.levelname ==
                     "INFO" else record.levelname)
            # Put directly into queue instead of batch
            self.log_queue.put(
                (scanId, level, record.getMessage(), component, time.time()))

    def logBatch(self) -> None:
        """Save the waiting records once there are enough of them, or the oldest has waited long enough."""
        # Process all items in queue
        batch_items = []
        while not self.log_queue.empty():
            try:
                item = self.log_queue.get_nowait()
                batch_items.append(item)
            except Empty:
                break

        if batch_items:
            self.batch.extend(batch_items)

        if not self.batch:
            self.waiting_since = None
            return
        if self.waiting_since is None:
            self.waiting_since = time.monotonic()
        if len(self.batch) >= self.batch_size or time.monotonic() - self.waiting_since >= self.FLUSH_SECONDS:
            self.process_log_batch()
            self.waiting_since = None

    def process_log_batch(self) -> None:
        """Process a batch of log records."""
        if not self.batch:
            return

        batch = self.batch[:]
        self.batch = []

        if self.dbh is None:
            # Create a new database handle when the first log batch is processed
            self.makeDbh()

        if self.dbh is None:
            # If still no database handle, put items back in batch
            self.batch = batch
            return

        logResult = self.dbh.scanLogEvents(batch)
        if logResult is False:
            # Try to recreate database handle if insert failed
            self.makeDbh()
            if self.dbh:
                self.dbh.scanLogEvents(batch)

    def makeDbh(self) -> None:
        """Create a new database handle."""
        try:
            self.dbh = SpiderFootDb(self.opts)
            # Test the connection with a simple query
            if hasattr(self.dbh, 'db_type') and self.dbh.db_type == 'postgresql':
                # For PostgreSQL, test with a simple query
                with self.dbh.dbhLock:
                    self.dbh.dbh.execute("SELECT 1")
        except Exception as e:
            self.dbh = None

    def rotate_logs(self) -> None:
        """Rotate and archive log files."""
        if os.path.exists(self.log_file):
            if os.path.getsize(self.log_file) > 10 * 1024 * 1024:  # 10 MB
                for i in range(self.backup_count - 1, 0, -1):
                    sfn = f"{self.log_file}.{i}"
                    dfn = f"{self.log_file}.{i + 1}"
                    if os.path.exists(sfn):
                        os.rename(sfn, dfn)
                dfn = self.log_file + ".1"
                os.rename(self.log_file, dfn)
                with open(self.log_file, 'w', encoding='utf-8'):
                    pass

    def stop(self) -> None:
        """End the background thread and save every record that is still waiting."""
        self.stopped.set()
        atexit.unregister(self.stop)
        self.shutdown_hook = True  # prevent new atexit registration
        with suppress(Exception):
            self.logging_thread.join(timeout=10)
            self.logBatch()
            self.process_log_batch()

    def filter(self, record: 'logging.LogRecord') -> bool:
        """Filter log records based on log levels.

        Args:
            record (logging.LogRecord): Log event record

        Returns:
            bool: Whether the record should be logged
        """
        return record.levelno >= self.level

    def format(self, record: 'logging.LogRecord') -> str:
        """Format log records.

        Args:
            record (logging.LogRecord): Log event record

        Returns:
            str: Formatted log message
        """
        return self._formatter.format(record)

    def process_log_queue(self) -> None:
        """Process log records from the queue."""
        while not self.stopped.wait(1):
            with suppress(Exception):       # a failed save must not end the thread
                self.logBatch()


class ScanLogListener(QueueListener):
    """A log listener that also saves the last lines and ends the database handler's thread when it stops."""

    def stop(self) -> None:
        """Pass on what is in the queue, then save it."""
        super().stop()
        for handler in self.handlers:
            if isinstance(handler, SpiderFootDbLogHandler):
                handler.stop()


def logListenerSetup(loggingQueue: Any, opts: dict = None) -> 'logging.handlers.QueueListener':
    """Create and start a SpiderFoot log listener in its own thread.

    This function should be called as soon as possible in the main
    process, or whichever process is attached to stdin/stdout.

    Args:
        loggingQueue (Queue): Queue (accepts both normal and multiprocessing queue types)
                              Must be instantiated in the main process.
        opts (dict): SpiderFoot config

    Returns:
        spiderFootLogListener (logging.handlers.QueueListener): Log listener
    """
    if opts is None:
        opts = dict()
    doLogging = opts.get("__logging", True)
    debug = opts.get("_debug", False)

    # Determine log level - if __logging is False (quiet mode), use WARNING level
    if not doLogging:
        logLevel = logging.WARNING
    elif debug:
        logLevel = logging.DEBUG
    else:
        logLevel = logging.INFO

    # Log to terminal
    console_handler = logging.StreamHandler(sys.stderr)

    # Log format
    log_format = logging.Formatter(LOG_FORMAT_TEXT)
    debug_format = logging.Formatter(LOG_FORMAT_DEBUG)
    console_handler.addFilter(lambda x: x.levelno >= logLevel)
    console_handler.setFormatter(log_format)

    # Attempt file handlers — may fail on read-only container filesystems
    debug_handler = None
    error_handler = None
    try:
        log_dir = SpiderFootHelpers.logPath()
        _dh = logging.handlers.TimedRotatingFileHandler(
            f"{log_dir}/spiderfoot.debug.log",
            when="d",
            interval=1,
            backupCount=30,
        )
        _dh.addFilter(lambda x: x.levelno >= logging.DEBUG)
        _dh.setFormatter(debug_format)
        debug_handler = _dh

        _eh = logging.handlers.TimedRotatingFileHandler(
            f"{log_dir}/spiderfoot.error.log",
            when="d",
            interval=1,
            backupCount=30,
        )
        _eh.addFilter(lambda x: x.levelno >= logging.WARN)
        _eh.setFormatter(debug_format)
        error_handler = _eh
    except (OSError, PermissionError) as exc:
        # Container with read-only rootfs or missing write permission — log to
        # stderr only; this is not fatal.
        sys.stderr.write(f"[spiderfoot] WARNING: file logging unavailable ({exc}), using stderr only\n")

    if doLogging:
        handlers = [console_handler]
        if debug_handler is not None:
            handlers.append(debug_handler)
        if error_handler is not None:
            handlers.append(error_handler)
    else:
        handlers = []

    if doLogging and opts is not None:
        db_handler = SpiderFootDbLogHandler(opts)
        db_handler.setLevel(logLevel)
        db_handler.setFormatter(log_format)
        handlers.append(db_handler)
    spiderFootLogListener = ScanLogListener(loggingQueue, *handlers)
    spiderFootLogListener.start()
    atexit.register(stop_listener, spiderFootLogListener)
    return spiderFootLogListener


def logWorkerSetup(loggingQueue: Any) -> 'logging.Logger':
    """Root SpiderFoot logger.

    Attaches a QueueHandler to the 'spiderfoot' logger so that all log
    records emitted by modules and the SpiderFoot core are forwarded to
    *loggingQueue*.  Any existing QueueHandler(s) from a previous scan
    (Celery reuses the same worker process) are removed first so the
    new scan's listener receives the records.

    Args:
        loggingQueue (Queue): Queue for logging events

    Returns:
        logging.Logger: Logger
    """
    log = logging.getLogger("spiderfoot")
    log.setLevel(logging.DEBUG)
    # Remove any stale QueueHandlers from a previous scan on this worker
    for handler in list(log.handlers):
        if isinstance(handler, QueueHandler):
            log.removeHandler(handler)
    queue_handler = QueueHandler(loggingQueue)
    log.addHandler(queue_handler)
    return log


def stop_listener(listener: 'logging.handlers.QueueListener') -> None:
    """Stop the log listener.

    Args:
        listener: (logging.handlers.QueueListener): Log listener
    """
    with suppress(Exception):
        listener.stop()
