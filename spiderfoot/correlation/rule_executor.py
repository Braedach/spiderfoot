# -------------------------------------------------------------------------------
# Name:         Modular SpiderFoot Correlation Engine
# Purpose:      Common functions for enriching events with contextual information.
#
# Author:      Agostino Panico @poppopjmp
#
# Created:     30/06/2025
# Copyright:   (c) Agostino Panico 2025
# Licence:     MIT
# -------------------------------------------------------------------------------
from __future__ import annotations

"""Executes correlation rules against scan data using pluggable strategies."""

import ipaddress
import logging
import re
import threading
from collections import defaultdict
from typing import Any, Callable
from spiderfoot.correlation.rule_loader import RuleLoader

# One run at a time per scan inside a process, so two triggers for the same scan cannot interleave their clear and write.
_SCAN_RUN_LOCKS: dict[str, threading.Lock] = {}
_SCAN_RUN_LOCKS_GUARD = threading.Lock()


def _scan_lock(scan_id: str) -> threading.Lock:
    with _SCAN_RUN_LOCKS_GUARD:
        return _SCAN_RUN_LOCKS.setdefault(scan_id, threading.Lock())


class RuleExecutionStrategy:
    """Base class for pluggable rule execution strategies."""
    def execute(self, dbh: Any, rule: dict, scan_ids: list[str]) -> dict:
        """Execute a correlation rule against scan data and return results."""
        raise NotImplementedError

def _network(value: str):
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


_NEGATION = re.compile(r"^not\s+")
_PLACEHOLDER = re.compile(r"\{([a-z_.]+)\}")
MAX_TITLE_VALUE = 300


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _entity_types() -> frozenset:
    """The event types that count as an entity (a host, an address, a person), plus the scan target itself."""
    global _ENTITY_TYPES
    if _ENTITY_TYPES is None:
        from spiderfoot.db.db_core import DbCore
        _ENTITY_TYPES = frozenset(e[0] for e in DbCore.eventDetails if e[3] in ("ENTITY", "INTERNAL"))
    return _ENTITY_TYPES


_ENTITY_TYPES: frozenset | None = None


def collect_blocks(rule: dict) -> list[list[dict]]:
    """The rule's ``collect`` blocks, each a list of match methods.

    Accepted: ``collections: {collect: [methods]}``, ``collections: {collect: [[methods], [methods]]}`` (what the loader
    makes of a repeated ``collect`` key) and ``collections: [{collect: [methods]}, ...]``.
    """
    blocks: list[list[dict]] = []
    for part in _as_list(rule.get('collections')):
        collect = part.get('collect') if isinstance(part, dict) else None
        if not collect:
            continue
        if isinstance(collect[0], list):
            blocks.extend(c for c in collect if c)
        else:
            blocks.append(collect)
    return blocks


class _ScanData:
    """One scan's results, with the links needed for the ``source.``, ``child.`` and ``entity.`` fields."""

    def __init__(self, events: list[dict]) -> None:
        self.events = events
        self.by_hash = {e.get('hash'): e for e in events}
        self.children: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            parent = e.get('source_event_hash')
            if parent and parent != e.get('hash'):
                self.children[parent].append(e)
        self._entities: dict[str, dict | None] = {}

    def source(self, event: dict) -> dict | None:
        parent = event.get('source_event_hash')
        return self.by_hash.get(parent) if parent and parent != event.get('hash') else None

    def entity(self, event: dict) -> dict | None:
        """The nearest result above this one that is an entity: the host a page belongs to, for example."""
        chain, seen, found = [], set(), None
        current: dict | None = event
        while current is not None and current.get('hash') not in seen:
            key = current.get('hash')
            if key in self._entities:
                found = self._entities[key]
                break
            seen.add(key)
            chain.append(key)
            parent = self.source(current)
            if parent is not None and parent.get('type') in _entity_types():
                found = parent
                break
            current = parent
        for key in chain:
            self._entities[key] = found
        return found


class DefaultRuleExecutionStrategy(RuleExecutionStrategy):
    """Default strategy: collect, aggregate, analyse, then store one result for each group that is left.

    One instance reads each scan's results once and uses them for every rule, so create one per run.
    """

    def __init__(self) -> None:
        self._scans: dict[str, _ScanData] = {}

    def execute(self, dbh: Any, rule: dict, scan_ids: list[str]) -> dict:
        """Execute correlation rule and save results to database."""
        log = logging.getLogger("spiderfoot.correlation.strategy")
        log.debug("Processing rule %s for scans %s", rule.get('id', 'unknown'), scan_ids)

        collected_events = self._collect_events(dbh, rule, scan_ids)
        if not collected_events:
            return {'meta': rule['meta'], 'matched': False, 'events': [], 'correlations_created': 0}

        groups = self._aggregate_events(collected_events, rule.get('aggregation', {}))
        groups = self._analyze_groups(groups, rule.get('analysis', []), rule)
        log.debug("%s events, %s groups left", len(collected_events), len(groups))

        correlations_created = 0
        for group_key, events in groups.items():
            if self._create_correlation_result(dbh, rule, scan_ids, group_key, events):
                correlations_created += 1

        return {
            'meta': rule['meta'],
            'matched': correlations_created > 0,
            'events': collected_events,
            'correlations_created': correlations_created
        }

    def _collect_events(self, dbh, rule, scan_ids) -> list:
        """Every result matched by any of the rule's ``collect`` blocks; ``_collection`` says which block it was."""
        blocks = collect_blocks(rule)
        if not blocks:
            logging.getLogger("spiderfoot.correlation.collect").warning(
                "Rule %s has no collection rules", rule.get('id', 'unknown'))
            return []
        collected = []
        for number, block in enumerate(blocks):
            for scan_id in scan_ids:
                collected.extend({**e, '_collection': number} for e in self._get_scan_events(dbh, scan_id, block))
        return collected

    def _get_scan_events(self, dbh, scan_id, collect_rules) -> list:
        """The results of one scan that match every method of one ``collect`` block."""
        if scan_id not in self._scans:
            events = self._read_scan(dbh, scan_id)
            if events is None:
                return []
            self._scans[scan_id] = _ScanData(events)
        events = self._scans[scan_id].events
        for collect_rule in collect_rules:
            events = self._apply_collection_filter(events, collect_rule)
        return events

    def _read_scan(self, dbh, scan_id) -> list | None:
        """Read a scan's results from the database; None when that failed."""
        log = logging.getLogger("spiderfoot.correlation.collect")
        from spiderfoot.db.db_utils import get_placeholder

        # Determine placeholder based on db type
        db_type = getattr(dbh, 'db_type', 'postgresql')
        ph = get_placeholder(db_type)

        try:
            # Check which table schema we're working with
            # Try the simplified test schema first
            _test_schema = False
            dbh_lock = getattr(dbh, 'dbhLock', None)
            try:
                # The simplified test schema has no such column on a real database: Postgres logged an ERROR for this probe
                # for every rule at every scan end (190 per scan). Once it has failed, remember that and skip it.
                if getattr(dbh, '_sf_simplified_schema', None) is False:
                    raise RuntimeError("production schema (probe already failed once)")
                # Ask whether the column exists instead of querying it: the failing query was logged by Postgres as an
                # ERROR on every scan (seen again on rc.62). SQLite test databases have no information_schema.
                probe = ("SELECT 1 FROM information_schema.columns WHERE table_name = 'tbl_scan_results'"
                         " AND column_name = 'scan_id'") if db_type == 'postgresql' else \
                    f"SELECT scan_id FROM tbl_scan_results WHERE scan_id = {ph} LIMIT 1"
                params = [] if db_type == 'postgresql' else [scan_id]
                if dbh_lock:
                    with dbh_lock:
                        dbh.dbh.execute(probe, params)
                        found = dbh.dbh.fetchone()
                else:
                    # For tests without lock
                    dbh.dbh.execute(probe, params)
                    found = dbh.dbh.fetchone()
                if db_type == 'postgresql' and not found:
                    raise RuntimeError("production schema (no scan_id column)")

                # Use simplified schema for tests — generate deterministic hashes
                import hashlib
                base_query = f"SELECT type, data, 'test_module' as module, 0 as created, 'ROOT' as source_event_hash FROM tbl_scan_results WHERE scan_id = {ph}"
                query_params = [scan_id]
                _test_schema = True
                try:
                    dbh._sf_simplified_schema = True
                except Exception:
                    pass

            except Exception as e:
                try:
                    dbh._sf_simplified_schema = False
                except Exception:
                    pass
                # Rollback the failed test query (required for PostgreSQL)
                try:
                    if hasattr(dbh, 'conn') and dbh.conn:
                        dbh.conn.rollback()
                except Exception:
                    pass
                # Use full production schema
                base_query = f"""
                    SELECT hash, type, data, module, generated, source_event_hash
                    FROM tbl_scan_results
                    WHERE scan_instance_id = {ph} AND false_positive = 0
                """
                query_params = [scan_id]

            # Execute query
            events = []
            if dbh_lock:
                with dbh_lock:
                    dbh.dbh.execute(base_query, query_params)
                    rows = dbh.dbh.fetchall()
            else:
                dbh.dbh.execute(base_query, query_params)
                rows = dbh.dbh.fetchall()

            # Convert to dict format for easier processing
            for row in rows:
                if _test_schema:
                    # Test schema: columns are (type, data, module, created, source_event_hash)
                    import hashlib
                    event_hash = hashlib.sha256(f"{scan_id}:{row[0]}:{row[1]}".encode()).hexdigest()[:16]
                    event = {
                        'hash': event_hash,
                        'type': row[0],
                        'data': row[1],
                        'module': row[2],
                        'created': row[3],
                        'source_event_hash': row[4],
                        'scan_id': scan_id
                    }
                else:
                    # Production schema: columns are (hash, type, data, module, generated, source_event_hash)
                    event = {
                        'hash': row[0],
                        'type': row[1],
                        'data': row[2],
                        'module': row[3],
                        'created': row[4],
                        'source_event_hash': row[5],
                        'scan_id': scan_id
                    }
                events.append(event)

            log.debug("Retrieved %s base events for scan %s", len(events), scan_id)

            return events

        except Exception as e:
            log.error("Error collecting events for scan %s: %s", scan_id, e)
            return None

    def _apply_collection_filter(self, events, collect_rule) -> list:
        """Apply one match method to events.

        A value that starts with "not " excludes. With several values, an event is kept when none of the "not" values
        match and, if there are other values, at least one of those does.
        """
        log = logging.getLogger("spiderfoot.correlation")
        method = collect_rule.get('method', '')
        field = collect_rule.get('field', '')

        if method not in ('exact', 'regex'):
            log.warning("Unknown filter method '%s' — returning all events unfiltered", method)
            return events

        wanted, unwanted = [], []
        for value in _as_list(collect_rule.get('value', '')):
            value = str(value)
            target = unwanted if _NEGATION.match(value) else wanted
            value = _NEGATION.sub('', value)
            if method == 'exact':
                target.append(value.__eq__)
                continue
            try:
                target.append(re.compile(value).search)
            except re.error as exc:
                # One malformed pattern must not stop the whole run.
                log.warning("Invalid regex %r in collection filter (field=%s): %s — skipping this pattern",
                            value, field, exc)
        if not wanted and not unwanted:
            return []

        def matches(value: str) -> bool:
            return not any(m(value) for m in unwanted) and (not wanted or any(m(value) for m in wanted))

        if field.startswith('child.'):
            # Keep the children that match, so later methods and the headline only see those.
            name, kept = field[6:], []
            for event in events:
                children = [c for c in self._children(event) if matches(str(c.get(name, '')))]
                if children:
                    kept.append({**event, '_children': children})
            return kept

        def keep(event: dict) -> bool:
            values = self._field_values(event, field)
            return any(matches(v) for v in values) if values else not wanted

        return [e for e in events if keep(e)]

    def _children(self, event) -> list:
        if '_children' in event:
            return event['_children']
        scan = self._scans.get(event.get('scan_id'))
        return scan.children.get(event.get('hash'), []) if scan else []

    def _field_values(self, event, field) -> list[str]:
        """The values of a field: one for the event itself, its source or its entity, any number for its children."""
        prefix, _, name = field.rpartition('.')
        if not prefix:
            return [str(event[field])] if event.get(field) is not None else []
        if prefix == 'child':
            related = self._children(event)
        else:
            scan = self._scans.get(event.get('scan_id'))
            found = getattr(scan, prefix)(event) if scan and prefix in ('source', 'entity') else None
            related = [found] if found else []
        return [str(r[name]) for r in related if r.get(name) is not None]

    def _aggregate_events(self, events, aggregation) -> dict:
        """Group events by a field. Events that do not have the field belong to no group."""
        if not aggregation or not events:
            return {'all': events}
        field = aggregation.get('field', 'data')
        groups = defaultdict(list)
        for event in events:
            for value in dict.fromkeys(self._field_values(event, field)):
                groups[value].append(event)
        return dict(groups)

    def _analyze_groups(self, groups, analysis_rules, rule=None) -> dict:
        """Apply the analysis methods in order, dropping the groups that do not pass.

        ``meta.type: multi-scan`` additionally needs results from more than one scan in a group.
        """
        if rule and rule.get('meta', {}).get('type') == 'multi-scan':
            groups = {k: v for k, v in groups.items() if len({e.get('scan_id') for e in v}) > 1}
        for analysis in analysis_rules or []:
            method = analysis.get('method', '')
            handler = {
                'threshold': self._threshold,
                'outlier': self._outlier,
                'first_collection_only': self._first_collection_only,
                'match_all_to_first_collection': self._match_all_to_first_collection,
            }.get(method)
            if handler is None:
                logging.getLogger("spiderfoot.correlation").warning(
                    "Unknown analysis method '%s' in rule %s — ignored", method, (rule or {}).get('id', 'unknown'))
                continue
            groups = {k: v for k, v in handler(groups, analysis).items() if v}
        return groups

    def _threshold(self, groups, analysis) -> dict:
        minimum = analysis.get('minimum', 1)
        maximum = analysis.get('maximum')
        field = analysis.get('field')
        kept = {}
        for key, events in groups.items():
            events_once = {e.get('hash', id(e)): e for e in events}.values()
            if analysis.get('count_unique_only') and field:
                count = len({v for e in events_once for v in self._field_values(e, field)})
            else:
                count = len(events_once)
            if count >= minimum and (maximum is None or count <= maximum):
                kept[key] = events
        return kept

    def _outlier(self, groups, analysis) -> dict:
        """Groups holding no more than ``maximum_percent`` of all the results.

        Nothing is an outlier when the groups are all small: below an average of ``noisy_percent`` per group.
        """
        total = sum(len(v) for v in groups.values())
        if not total or 100 / len(groups) < float(analysis.get('noisy_percent', 10)):
            return {}
        maximum = float(analysis.get('maximum_percent', 10))
        return {k: v for k, v in groups.items() if len(v) / total * 100 <= maximum}

    def _first_collection_only(self, groups, analysis) -> dict:
        """Results of the first ``collect`` block whose value no other block found."""
        field = analysis.get('field', 'data')
        others = {v for events in groups.values() for e in events if e.get('_collection')
                  for v in self._field_values(e, field)}
        return {k: [e for e in events if not e.get('_collection')
                    and not others.intersection(self._field_values(e, field))]
                for k, events in groups.items()}

    def _match_all_to_first_collection(self, groups, analysis) -> dict:
        """Results of the later ``collect`` blocks that match a value of the first (``exact``, ``contains``, ``subnet``)."""
        field = analysis.get('field', 'data')
        how = analysis.get('match_method', 'exact')
        first = {v for events in groups.values() for e in events if not e.get('_collection')
                 for v in self._field_values(e, field)}
        if how == 'subnet':
            networks = [n for n in (_network(v) for v in first) if n]

            def found(value: str) -> bool:
                address = _network(value)
                return bool(address) and any(address.version == n.version and address.subnet_of(n) for n in networks)
        elif how == 'contains':
            def found(value: str) -> bool:
                return any(f in value for f in first)
        else:
            found = first.__contains__
        return {k: [e for e in events if e.get('_collection')
                    and any(found(v) for v in self._field_values(e, field))]
                for k, events in groups.items()}

    def _headline(self, rule, group_key, events) -> str:
        """Fill in the headline's ``{data}``, ``{type}``, ``{count}``, ``{source.*}``, ``{entity.*}`` and ``{child.*}``."""
        grouped_by = (rule.get('aggregation') or {}).get('field', 'data') if rule.get('aggregation') else None

        def fill(match) -> str:
            field = match.group(1)
            if field == 'count':
                return str(len({e.get('hash', id(e)) for e in events}))
            if field == grouped_by:
                value = str(group_key)
            else:
                values = self._field_values(events[0], field) if events else []
                value = values[0] if values else str(group_key)
            value = ' '.join(value.split())
            return value if len(value) <= MAX_TITLE_VALUE else value[:MAX_TITLE_VALUE] + '…'

        return _PLACEHOLDER.sub(fill, rule.get('headline', 'Correlation found'))

    def _create_correlation_result(self, dbh, rule, scan_ids, group_key, events) -> str | None:
        """
        Create a correlation result in the database.

        Args:
            dbh: Database handle.
            rule (dict): The correlation rule being processed.
            scan_ids (list): List of scan IDs involved.
            group_key: The key for the group of events.
            events (list): List of event dicts in the group.

        Returns:
            str or None: Correlation ID if created, else None.
        """
        log = logging.getLogger("spiderfoot.correlation.create")

        try:
            correlation_title = self._headline(rule, group_key, events)

            # Use first scan ID as the primary scan
            scan_id = scan_ids[0] if scan_ids else 'unknown'

            # Use first event hash as the event hash
            event_hash = events[0]['hash'] if events else 'ROOT'

            # Extract rule information
            rule_id = rule.get('id', 'unknown')
            rule_name = rule.get('meta', {}).get('name', 'Unknown Rule')
            rule_descr = rule.get('meta', {}).get('description', '')
            rule_risk = rule.get('meta', {}).get('risk', 'INFO')
            rule_yaml = rule.get('rawYaml', '')

            # Collect all event hashes
            event_hashes = list(dict.fromkeys(event['hash'] for event in events))

            # Check if dbh has correlationResultCreate method (production) or if it's a test
            if hasattr(dbh, 'correlationResultCreate') and callable(dbh.correlationResultCreate):
                # Create correlation result in database
                correlation_id = dbh.correlationResultCreate(
                    instanceId=scan_id,
                    event_hash=event_hash,
                    ruleId=rule_id,
                    ruleName=rule_name,
                    ruleDescr=rule_descr,
                    ruleRisk=rule_risk,
                    ruleYaml=rule_yaml,
                    correlationTitle=correlation_title,
                    eventHashes=event_hashes
                )
                log.info("Created correlation %s for rule %s: %s", correlation_id, rule_id, correlation_title)
                return correlation_id
            # For tests, just return a mock correlation ID
            import uuid
            correlation_id = str(uuid.uuid4())
            log.info("Test mode: Mock correlation %s for rule %s: %s", correlation_id, rule_id, correlation_title)
            return correlation_id

        except Exception as e:
            log.error(f"Error creating correlation result: {e}", exc_info=True)
            return None

class RuleExecutor:
    """Orchestrates correlation rule execution with pluggable strategies."""
    _strategy_registry = {}
    _event_hooks = {
        'pre_rule': [],
        'post_rule': [],
        'pre_aggregate': [],
        'post_aggregate': [],
    }

    @classmethod
    def register_strategy(cls, rule_type: str, strategy: RuleExecutionStrategy) -> None:
        """Register a custom execution strategy for the given rule type."""
        cls._strategy_registry[rule_type] = strategy

    @classmethod
    def register_event_hook(cls, hook_name: str, func: Callable) -> None:
        """Register a callback function for the specified rule lifecycle hook."""
        if hook_name in cls._event_hooks:
            cls._event_hooks[hook_name].append(func)

    def __init__(self, dbh: Any, rules: list, scan_ids: list[str] | None = None, debug: bool = False) -> None:
        """Initialize the rule executor with a database handle, rules, and scan IDs.

        Rules with ``scope: workspace`` compare scans with each other, which one scan can not answer, so they are
        skipped here; ``spiderfoot.correlation.workspace_correlations`` runs them across a workspace's scans.
        """
        self.log = logging.getLogger("spiderfoot.correlation.executor")
        self.dbh = dbh
        self.rules = rules
        self.scan_ids = scan_ids if scan_ids else []
        self.results = {}
        self.debug = debug
        self._default_strategy = DefaultRuleExecutionStrategy()

    def run(self) -> dict:
        """Execute all enabled rules in sequence and return aggregated results.

        For a single scan the results are replaced, not added to: the scanner, the correlation service and the manual
        "run correlations" action can all run the same scan, and each used to add a full copy.
        """
        if len(self.scan_ids) == 1 and hasattr(self.dbh, 'correlationResultsClear'):
            with _scan_lock(self.scan_ids[0]):
                try:
                    removed = self.dbh.correlationResultsClear(self.scan_ids[0])
                    if removed:
                        self.log.info("Replacing %s earlier correlation result(s) for scan %s", removed, self.scan_ids[0])
                except Exception as e:
                    self.log.warning("Could not clear earlier correlation results for %s: %s", self.scan_ids[0], e)
                return self._run_rules()
        return self._run_rules()

    def _run_rules(self) -> dict:
        self._default_strategy = DefaultRuleExecutionStrategy()          # reads each scan once, for all the rules
        try:
            return self._run_each_rule()
        finally:
            self._default_strategy = DefaultRuleExecutionStrategy()      # let go of the scan's results

    def _run_each_rule(self) -> dict:
        for rule in self.rules:
            if str((rule.get('meta') or {}).get('scope', '')).strip().lower() == 'workspace':
                continue
            if not rule.get('enabled', True):
                self.log.info(f"Skipping disabled rule: {rule.get('id', rule.get('meta', {}).get('name', 'unknown'))}")
                continue
            try:
                if self.debug:
                    self.log.debug("Evaluating rule: %s", rule.get('id', rule.get('meta', {}).get('name', 'unknown')))
                for hook in self._event_hooks['pre_rule']:
                    hook(rule, self.scan_ids)
                rule_result = self.process_rule(rule)
                if self.debug:
                    self.log.debug("Rule result: %s", rule_result)
                for hook in self._event_hooks['post_rule']:
                    hook(rule, rule_result, self.scan_ids)
                self.results[rule.get('id', rule.get('meta', {}).get('name', 'unknown'))] = rule_result
            except Exception as e:
                self.log.error(
                    "Error processing rule %s: %s",
                    rule.get('id', rule.get('meta', {}).get('name', 'unknown')),
                    e,
                )
        return self.results

    def process_rule(self, rule: dict) -> dict:
        """Process a single rule by dispatching to the appropriate execution strategy."""
        rule_type = rule.get('meta', {}).get('type', 'default')
        strategy = self._strategy_registry.get(rule_type, self._default_strategy)
        if self.debug:
            self.log.debug("Using strategy: %s", strategy.__class__.__name__)
        return strategy.execute(self.dbh, rule, self.scan_ids)

# Example: Register a custom strategy for a new rule type
# class CustomRuleStrategy(RuleExecutionStrategy):
#     def execute(self, dbh, rule, scan_ids):
#         # Custom logic here
#         return {...}
# RuleExecutor.register_strategy('custom_type', CustomRuleStrategy())

# Example: Register an event hook
# def my_pre_rule_hook(rule, scan_ids):
#     print(f"Pre-processing rule: {rule.get('id')}")
# RuleExecutor.register_event_hook('pre_rule', my_pre_rule_hook)
