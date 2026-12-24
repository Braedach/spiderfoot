from __future__ import annotations

"""SpiderFoot plug-in module: _stor_db."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_stor_db
# Purpose:      SpiderFoot plug-in for storing events to the configured database
#               backend (PostgreSQL).
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     14/05/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import time

from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp__stor_db(SpiderFootModernPlugin):
    """SpiderFoot plug-in for storing events to the configured database
    backend.

    This class is responsible for storing scan results into the back-end
    SpiderFoot database (PostgreSQL).
    """

    module_type = ModuleType(
        category=Category.STORAGE,
        contacts={Contact.NONE},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "Database Storage",
        'summary': "Stores scan results into the back-end database. You will need this.",
    }

    _priority = 0

    # Whole pages that modules downloaded. They are most of a scan's volume, and what modules find in them is stored as
    # results of their own, so 'maxstorage' cuts these only.
    PAGE_TYPES = frozenset({"TARGET_WEB_CONTENT", "AFFILIATE_WEB_CONTENT", "SEARCH_ENGINE_WEB_CONTENT"})

    # Any other result is kept whole. This only stops a runaway one from filling the database.
    MAX_RESULT = 1_000_000

    opts = {
        'maxstorage': 1024,
        '_store': True,
    }

    optdescs = {
        'maxstorage': "Maximum characters to store of each web page retrieved (0 = up to 1,000,000). Every other kind of result is stored whole.",
    }

    ATTEMPTS = 3
    RETRY_DELAY = 0.5

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module. Results go through the scan's own database handle, which reconnects by itself.

        Args:
            sfc: SpiderFoot instance
            userOpts (dict): User options
        """
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.lost = 0

        if getattr(sfc, 'dbh', None) is None:
            self.error("SpiderFoot database handle not initialized - cannot store events")
            self.errorState = True

    def watchedEvents(self) -> list:
        """Define the events this module is interested in for input.

        Returns:
            list: List of event types
        """
        return ["*"]

    def handleEvent(self, sfEvent: SpiderFootEvent) -> None:
        """Store an event. One that can not be stored does not stop the storage of later ones.

        Args:
            sfEvent: SpiderFoot event
        """
        if not self.opts['_store'] or self.errorState:
            return

        size_limit = self.MAX_RESULT
        if sfEvent.eventType in self.PAGE_TYPES:
            size_limit = min(int(self.opts['maxstorage']) or size_limit, size_limit)
        limit = [size_limit] if len(sfEvent.data) > size_limit else []
        if limit and sfEvent.eventType not in self.PAGE_TYPES:
            self.error(f"Only the first {size_limit:,} of {len(sfEvent.data):,} characters of a result were stored: "
                       f"{sfEvent.eventType} from {sfEvent.module}")
        self.debug("Storing an event: " + sfEvent.eventType)
        for attempt in range(1, self.ATTEMPTS + 1):
            try:
                self.sf.dbh.scanEventStore(self.getScanId(), sfEvent, *limit)
                return
            except (TypeError, ValueError) as e:                # the event itself is not valid
                problem = e
                break
            except Exception as e:
                problem = e
                if attempt < self.ATTEMPTS:
                    time.sleep(self.RETRY_DELAY * attempt)
        self.lost += 1
        self.error(f"A result was not stored ({self.lost} so far): {sfEvent.eventType} from {sfEvent.module}: "
                   f"{type(problem).__name__}: {problem}")

# End of sfp__stor_db class
