"""
Change Logger for DCM Pfsense APT Manager.

This module provides the ChangeLogger class for maintaining an audit trail
of all detected changes and enforcement actions.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict
import threading
import logging

logger = logging.getLogger(__name__)


@dataclass
class LogEntry:
    """Represents a single log entry."""
    timestamp: datetime
    event_type: str  # "change_detected", "enforcement", "error", "baseline_update"
    details: Dict[str, Any]
    severity: str  # "info", "warning", "critical"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            'timestamp': self.timestamp.isoformat(),
            'event_type': self.event_type,
            'details': self.details,
            'severity': self.severity
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'LogEntry':
        """Create LogEntry from dictionary."""
        return cls(
            timestamp=datetime.fromisoformat(data['timestamp']),
            event_type=data['event_type'],
            details=data['details'],
            severity=data['severity']
        )


class ChangeLogger:
    """
    Maintains an audit trail of configuration changes and enforcement actions.
    
    Uses NDJSON (newline-delimited JSON) format for append-only logging
    with integrity and easy parsing.
    """
    
    def __init__(self, log_path: str):
        """
        Initialize Change Logger.
        
        Args:
            log_path: Path to the log file
        """
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        
        # Create log file if it doesn't exist
        if not self.log_path.exists():
            self.log_path.touch()
        
        logger.info(f"Initialized ChangeLogger with log file at {self.log_path}")
    
    def log_change(self, diff: Any, action_taken: str) -> None:
        """
        Log a detected configuration change.
        
        Args:
            diff: ConfigDiff object containing change details
            action_taken: Action taken in response (e.g., "logged", "reverted")
        """
        # Convert ConfigDiff to dict if it has to_dict method
        if hasattr(diff, 'to_dict'):
            diff_dict = diff.to_dict()
        else:
            diff_dict = diff
        
        details = {
            'action_taken': action_taken,
            'changes': diff_dict,
            'has_changes': diff_dict.get('has_changes', False)
        }
        
        # Determine severity based on whether changes were detected
        severity = 'warning' if diff_dict.get('has_changes', False) else 'info'
        
        entry = LogEntry(
            timestamp=datetime.utcnow(),
            event_type='change_detected',
            details=details,
            severity=severity
        )
        
        self._write_entry(entry)
        logger.info(f"Logged change detection: {action_taken}")
    
    def log_enforcement(self, result: Dict[str, Any]) -> None:
        """
        Log an enforcement action (configuration reversion).
        
        Args:
            result: Dictionary containing enforcement result details
        """
        details = {
            'success': result.get('success', False),
            'components_reverted': result.get('components', []),
            'error': result.get('error'),
            'verification': result.get('verification', {})
        }
        
        severity = 'info' if result.get('success', False) else 'critical'
        
        entry = LogEntry(
            timestamp=datetime.utcnow(),
            event_type='enforcement',
            details=details,
            severity=severity
        )
        
        self._write_entry(entry)
        logger.info(f"Logged enforcement action: success={result.get('success', False)}")
    
    def log_error(self, error: Exception, context: str) -> None:
        """
        Log an error condition.
        
        Args:
            error: Exception that occurred
            context: Context description of where/when error occurred
        """
        details = {
            'error_type': type(error).__name__,
            'error_message': str(error),
            'context': context
        }
        
        entry = LogEntry(
            timestamp=datetime.utcnow(),
            event_type='error',
            details=details,
            severity='critical'
        )
        
        self._write_entry(entry)
        logger.error(f"Logged error: {context} - {error}")
    
    def log_baseline_update(self, baseline_id: str, label: str) -> None:
        """
        Log a baseline configuration update.
        
        Args:
            baseline_id: ID of the new baseline
            label: Label for the baseline
        """
        details = {
            'baseline_id': baseline_id,
            'label': label
        }
        
        entry = LogEntry(
            timestamp=datetime.utcnow(),
            event_type='baseline_update',
            details=details,
            severity='info'
        )
        
        self._write_entry(entry)
        logger.info(f"Logged baseline update: {baseline_id} ({label})")
    
    def get_logs(
        self,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        filter_type: Optional[str] = None
    ) -> List[LogEntry]:
        """
        Retrieve log entries with optional filtering.
        
        Args:
            start_date: Filter entries after this date (inclusive)
            end_date: Filter entries before this date (inclusive)
            filter_type: Filter by event type
            
        Returns:
            List of LogEntry objects in chronological order
        """
        entries = []
        
        if not self.log_path.exists():
            return entries
        
        with open(self.log_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                
                try:
                    data = json.loads(line)
                    entry = LogEntry.from_dict(data)
                    
                    # Apply filters
                    if start_date and entry.timestamp < start_date:
                        continue
                    if end_date and entry.timestamp > end_date:
                        continue
                    if filter_type and entry.event_type != filter_type:
                        continue
                    
                    entries.append(entry)
                except (json.JSONDecodeError, KeyError, ValueError) as e:
                    logger.warning(f"Failed to parse log entry: {e}")
                    continue
        
        # Sort by timestamp (chronological order)
        entries.sort(key=lambda x: x.timestamp)
        
        logger.info(f"Retrieved {len(entries)} log entries")
        return entries
    
    def export_logs(self, format: str = "json") -> str:
        """
        Export logs in specified format.
        
        Args:
            format: Export format ("json" or "ndjson")
            
        Returns:
            Formatted log data as string
        """
        entries = self.get_logs()
        
        if format == "json":
            # Export as JSON array
            entries_dict = [entry.to_dict() for entry in entries]
            return json.dumps(entries_dict, indent=2)
        elif format == "ndjson":
            # Export as NDJSON (one JSON object per line)
            lines = [json.dumps(entry.to_dict()) for entry in entries]
            return '\n'.join(lines)
        else:
            raise ValueError(f"Unsupported export format: {format}")
    
    def _write_entry(self, entry: LogEntry) -> None:
        """
        Write a log entry to the file (append-only).
        
        Args:
            entry: LogEntry to write
        """
        with self._write_lock:
            with open(self.log_path, 'a') as f:
                json_line = json.dumps(entry.to_dict())
                f.write(json_line + '\n')
                f.flush()  # Ensure immediate write
