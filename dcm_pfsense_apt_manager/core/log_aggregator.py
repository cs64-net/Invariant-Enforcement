"""
Log Aggregator for DCM Pfsense APT Manager.

Aggregates and queries log entries across all registered firewalls.
Reads per-firewall NDJSON log files, applies server-side filtering,
sorting, and pagination for the Central Activity Log feature.
"""

import json
import math
import logging
from typing import Optional, List, Dict, Any

from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry

logger = logging.getLogger(__name__)


class LogAggregator:
    """Aggregates and queries log entries across all registered firewalls."""

    def __init__(self, firewall_registry: FirewallRegistry):
        self.registry = firewall_registry

    def _read_firewall_logs(
        self,
        fw_id: str,
        fw_name: str,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Read and filter a single firewall's NDJSON log file.

        Reads line-by-line, parses each JSON line, injects firewall context,
        and applies filters during the read pass. Skips missing/unreadable
        files (returns empty list, logs warning). Skips malformed lines
        (logs warning, continues).

        Args:
            fw_id: Firewall identifier.
            fw_name: Firewall display name.
            event_type: Optional event type filter.
            severity: Optional severity filter.
            search: Optional case-insensitive substring search on details.

        Returns:
            List of log entry dicts with firewall_id and firewall_name injected.
        """
        log_file = self.registry.get_log_file(fw_id)
        entries: List[Dict[str, Any]] = []

        try:
            with open(log_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    try:
                        entry = json.loads(line)
                    except (json.JSONDecodeError, ValueError) as e:
                        logger.warning(f"Malformed NDJSON line in {log_file}: {e}")
                        continue

                    # Apply filters during read
                    if event_type and entry.get('event_type') != event_type:
                        continue
                    # When filtering by change_detected, exclude "no changes" entries
                    if event_type == 'change_detected':
                        details = entry.get('details', {})
                        changes = details.get('changes', {})
                        if not (changes.get('has_changes') or details.get('has_changes')):
                            continue
                    if severity and entry.get('severity') != severity:
                        continue
                    if search:
                        details_str = json.dumps(entry.get('details', {}))
                        if search.lower() not in details_str.lower():
                            continue

                    # Inject firewall context
                    entry['firewall_id'] = fw_id
                    entry['firewall_name'] = fw_name

                    entries.append(entry)

        except OSError as e:
            logger.warning(f"Cannot read log file for firewall {fw_id} ({fw_name}): {e}")
            return []

        return entries

    def get_logs(
        self,
        firewall_id: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
        page: int = 1,
        per_page: int = 50,
    ) -> Dict[str, Any]:
        """
        Aggregate, filter, sort, and paginate log entries.

        Iterates over all registered firewalls (or a single filtered one),
        reads and filters each firewall's logs, merges results, sorts by
        timestamp descending, and applies pagination.

        Args:
            firewall_id: Optional filter to a single firewall.
            event_type: Optional event type filter.
            severity: Optional severity filter.
            search: Optional case-insensitive text search on details.
            page: Page number (clamped to >= 1).
            per_page: Entries per page (clamped to [1, 200]).

        Returns:
            Dict with entries, total, page, per_page, pages, count.
        """
        # Clamp pagination params
        page = max(1, page)
        per_page = max(1, min(200, per_page))

        firewalls = self.registry.list_firewalls()
        all_entries: List[Dict[str, Any]] = []

        for fw in firewalls:
            if firewall_id and fw.id != firewall_id:
                continue
            entries = self._read_firewall_logs(
                fw.id, fw.name,
                event_type=event_type,
                severity=severity,
                search=search,
            )
            all_entries.extend(entries)

        # Sort by timestamp descending
        all_entries.sort(key=lambda e: e.get('timestamp', ''), reverse=True)

        total = len(all_entries)
        pages = math.ceil(total / per_page) if total > 0 else 0

        # Clamp page to valid range
        if pages > 0:
            page = max(1, min(page, pages))
        else:
            page = 1

        # Paginate via slicing
        start = (page - 1) * per_page
        end = start + per_page
        page_entries = all_entries[start:end]

        return {
            'entries': page_entries,
            'total': total,
            'page': page,
            'per_page': per_page,
            'pages': pages,
            'count': len(page_entries),
        }

    def get_stats(self) -> Dict[str, Any]:
        """
        Return unfiltered event-type counts across all firewalls.

        Returns:
            Dict with counts per event_type and total.
        """
        counts = {
            'change_detected': 0,
            'enforcement': 0,
            'error': 0,
            'baseline_update': 0,
        }

        firewalls = self.registry.list_firewalls()

        for fw in firewalls:
            entries = self._read_firewall_logs(fw.id, fw.name)
            for entry in entries:
                et = entry.get('event_type')
                if et in counts:
                    counts[et] += 1

        counts['total'] = sum(counts.values())
        return counts
