"""
Configuration Manager for DCM Pfsense APT Manager.

This module provides the ConfigurationManager class for managing baseline
configurations, performing comparisons, and handling storage.
"""

import json
import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict
import logging

logger = logging.getLogger(__name__)


@dataclass
class ConfigDiff:
    """Represents differences between two configurations."""
    has_changes: bool
    rules_changed: List[Dict[str, Any]]
    users_changed: List[Dict[str, Any]]
    interfaces_changed: List[Dict[str, Any]]
    system_settings_changed: List[Dict[str, Any]]
    nat_rules_changed: List[Dict[str, Any]]
    timestamp: datetime
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        result = asdict(self)
        result['timestamp'] = self.timestamp.isoformat()
        return result


class ConfigurationManager:
    """
    Manages baseline configurations and performs comparisons.
    
    This class handles storage, retrieval, and comparison of PFSense
    firewall configurations.
    """
    
    def __init__(self, storage_path: str):
        """
        Initialize Configuration Manager.
        
        Args:
            storage_path: Directory path for storing baseline configurations
        """
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        logger.info(f"Initialized ConfigurationManager with storage at {self.storage_path}")
    
    def save_baseline(
        self,
        config: Dict[str, Any],
        label: str = "default",
        comment: str = ""
    ) -> str:
        """
        Save a baseline configuration.
        
        Args:
            config: Configuration dictionary to save
            label: Human-readable label for this baseline
            comment: Optional comment describing the baseline
            
        Returns:
            Baseline ID (UUID)
        """
        baseline_id = str(uuid.uuid4())
        timestamp = datetime.utcnow()
        
        # Extract raw XML if present (for restoration)
        raw_xml = config.pop('_raw_xml', None)
        parse_error = config.pop('_parse_error', None)
        
        # Calculate checksum for integrity verification
        config_json = json.dumps(config, sort_keys=True)
        checksum = hashlib.sha256(config_json.encode()).hexdigest()
        
        # Create baseline object
        baseline = {
            'baseline_id': baseline_id,
            'timestamp': timestamp.isoformat(),
            'label': label,
            'comment': comment,
            'config': config,
            'checksum': checksum,
            'has_raw_xml': raw_xml is not None,
            'parse_error': parse_error
        }
        
        # Save to file
        baseline_file = self.storage_path / f"{baseline_id}.json"
        with open(baseline_file, 'w') as f:
            json.dump(baseline, f, indent=2)
        
        # Save raw XML separately if present
        if raw_xml:
            raw_xml_file = self.storage_path / f"{baseline_id}.xml"
            with open(raw_xml_file, 'w', encoding='utf-8') as f:
                f.write(raw_xml)
            logger.info(f"Saved raw XML for baseline {baseline_id}")
        
        # Update latest baseline reference
        latest_file = self.storage_path / "latest.txt"
        with open(latest_file, 'w') as f:
            f.write(baseline_id)
        
        logger.info(f"Saved baseline {baseline_id} with label '{label}'")
        return baseline_id
    
    def load_baseline(self, baseline_id: str = "latest") -> Dict[str, Any]:
        """
        Load a baseline configuration.
        
        Args:
            baseline_id: Baseline ID to load, or "latest" for most recent
            
        Returns:
            Configuration dictionary
            
        Raises:
            FileNotFoundError: If baseline doesn't exist
            ValueError: If baseline is corrupted
        """
        # Handle "latest" special case
        if baseline_id == "latest":
            latest_file = self.storage_path / "latest.txt"
            if not latest_file.exists():
                raise FileNotFoundError("No baselines found")
            with open(latest_file, 'r') as f:
                baseline_id = f.read().strip()
        
        # Load baseline file
        baseline_file = self.storage_path / f"{baseline_id}.json"
        if not baseline_file.exists():
            raise FileNotFoundError(f"Baseline {baseline_id} not found")
        
        with open(baseline_file, 'r') as f:
            baseline = json.load(f)
        
        # Verify checksum
        config = baseline['config']
        config_json = json.dumps(config, sort_keys=True)
        calculated_checksum = hashlib.sha256(config_json.encode()).hexdigest()
        
        if calculated_checksum != baseline['checksum']:
            raise ValueError(
                f"Baseline {baseline_id} is corrupted (checksum mismatch)"
            )
        
        # Load raw XML if it exists
        raw_xml_file = self.storage_path / f"{baseline_id}.xml"
        if raw_xml_file.exists():
            with open(raw_xml_file, 'r', encoding='utf-8') as f:
                config['_raw_xml'] = f.read()
            logger.info(f"Loaded raw XML for baseline {baseline_id}")
        
        logger.info(f"Loaded baseline {baseline_id}")
        return config
    
    def list_baselines(self) -> List[Dict[str, Any]]:
        """
        List all stored baselines.
        
        Returns:
            List of baseline metadata dictionaries
        """
        baselines = []
        
        for baseline_file in self.storage_path.glob("*.json"):
            try:
                with open(baseline_file, 'r') as f:
                    baseline = json.load(f)
                
                # Extract metadata only
                metadata = {
                    'baseline_id': baseline['baseline_id'],
                    'timestamp': baseline['timestamp'],
                    'label': baseline['label'],
                    'comment': baseline.get('comment', ''),
                    'checksum': baseline['checksum']
                }
                baselines.append(metadata)
            except Exception as e:
                logger.warning(f"Failed to read baseline {baseline_file}: {e}")
                continue
        
        # Sort by timestamp (newest first)
        baselines.sort(key=lambda x: x['timestamp'], reverse=True)
        
        logger.info(f"Found {len(baselines)} baselines")
        return baselines
    
    def get_baseline_history(self) -> List[Dict[str, Any]]:
        """
        Get baseline history with full details.
        
        Returns:
            List of baseline metadata in chronological order
        """
        return self.list_baselines()
    
    def compare_configs(
        self,
        baseline: Dict[str, Any],
        current: Dict[str, Any]
    ) -> ConfigDiff:
        """
        Compare two configurations and identify differences.
        
        Normalizes configurations before comparison and categorizes all
        changes by type (rules, users, interfaces, NAT, system settings).
        
        Args:
            baseline: Baseline configuration
            current: Current configuration to compare
            
        Returns:
            ConfigDiff object containing all differences categorized by type
        """
        # Check if we have raw XML for both - if so, use that for comparison
        baseline_raw = baseline.get('_raw_xml')
        current_raw = current.get('_raw_xml')
        
        if baseline_raw and current_raw:
            # Use raw XML comparison
            logger.info("Using raw XML comparison (parsed data unavailable)")
            return self._compare_raw_xml(baseline_raw, current_raw)
        
        # Normalize both configurations before comparison
        baseline_normalized = self._normalize_config(baseline)
        current_normalized = self._normalize_config(current)
        
        # Compare firewall rules
        rules_changed = self._compare_lists(
            baseline_normalized.get('firewall', {}).get('rules', []),
            current_normalized.get('firewall', {}).get('rules', [])
        )
        
        # Compare users
        users_changed = self._compare_lists(
            baseline_normalized.get('users', []),
            current_normalized.get('users', [])
        )
        
        # Compare interfaces
        interfaces_changed = self._compare_dicts(
            baseline_normalized.get('interfaces', {}),
            current_normalized.get('interfaces', {})
        )
        
        # Compare system settings
        system_changed = self._compare_dicts(
            baseline_normalized.get('system', {}),
            current_normalized.get('system', {})
        )
        
        # Compare NAT rules
        nat_changed = self._compare_dicts(
            baseline_normalized.get('firewall', {}).get('nat', {}),
            current_normalized.get('firewall', {}).get('nat', {})
        )
        
        # Determine if there are any changes
        has_changes = bool(
            rules_changed or users_changed or interfaces_changed or
            system_changed or nat_changed
        )
        
        diff = ConfigDiff(
            has_changes=has_changes,
            rules_changed=rules_changed,
            users_changed=users_changed,
            interfaces_changed=interfaces_changed,
            system_settings_changed=system_changed,
            nat_rules_changed=nat_changed,
            timestamp=datetime.utcnow()
        )
        
        if has_changes:
            logger.warning(f"Configuration changes detected: {self._summarize_changes(diff)}")
        else:
            logger.info("No configuration changes detected")
        
        return diff
    
    def _compare_raw_xml(self, baseline_xml: str, current_xml: str) -> ConfigDiff:
        """
        Compare raw XML configurations when parsing fails.
        
        Args:
            baseline_xml: Baseline XML string
            current_xml: Current XML string
            
        Returns:
            ConfigDiff with changes detected
        """
        import difflib
        import re
        
        # Function to normalize XML for comparison (remove dynamic content)
        def normalize_xml_line(line: str) -> str:
            """Remove timestamps and other dynamic content from XML lines"""
            # Remove timestamps (various formats)
            line = re.sub(r'<time>\d+</time>', '<time>TIMESTAMP</time>', line)
            line = re.sub(r'<updated>\d+</updated>', '<updated>TIMESTAMP</updated>', line)
            line = re.sub(r'<created>\d+</created>', '<created>TIMESTAMP</created>', line)
            line = re.sub(r'<lastmod>\d+</lastmod>', '<lastmod>TIMESTAMP</lastmod>', line)
            
            # Remove version numbers that change frequently
            line = re.sub(r'<version>[\d\.]+</version>', '<version>VERSION</version>', line)
            
            # Remove dynamic IDs that may change
            line = re.sub(r'<id>\d+</id>', '<id>ID</id>', line)
            
            # Remove whitespace for comparison
            return line.strip()
        
        # Function to check if line should be completely ignored
        def should_ignore_line(line: str) -> bool:
            """Check if this line should be completely ignored in comparison"""
            line_lower = line.lower()
            
            # Only ignore if it's JUST these tags (not part of larger content)
            # This prevents over-filtering
            if line_lower.strip() in ['<lastchange></lastchange>', '<lastchange />']:
                return True
            
            return False
        
        # Normalize whitespace and filter out dynamic content
        baseline_lines = []
        current_lines = []
        
        in_revision_block = False
        
        for line in baseline_xml.split('\n'):
            line = line.strip()
            if not line:
                continue
            
            # Track revision blocks
            if '<revision>' in line.lower():
                in_revision_block = True
                continue
            if '</revision>' in line.lower():
                in_revision_block = False
                continue
            
            # Skip lines in revision block or that should be ignored
            if in_revision_block or should_ignore_line(line):
                continue
            
            normalized = normalize_xml_line(line)
            if normalized:
                baseline_lines.append(normalized)
        
        in_revision_block = False
        
        for line in current_xml.split('\n'):
            line = line.strip()
            if not line:
                continue
            
            # Track revision blocks
            if '<revision>' in line.lower():
                in_revision_block = True
                continue
            if '</revision>' in line.lower():
                in_revision_block = False
                continue
            
            # Skip lines in revision block or that should be ignored
            if in_revision_block or should_ignore_line(line):
                continue
            
            normalized = normalize_xml_line(line)
            if normalized:
                current_lines.append(normalized)
        
        # Use difflib to find differences
        differ = difflib.Differ()
        diff = list(differ.compare(baseline_lines, current_lines))
        
        # Count changes (ignore lines that start with '?')
        added = [line for line in diff if line.startswith('+ ') and not line.startswith('? ')]
        removed = [line for line in diff if line.startswith('- ') and not line.startswith('? ')]
        
        has_changes = len(added) > 0 or len(removed) > 0
        
        # Try to categorize changes by looking at XML tags
        rules_changed = []
        users_changed = []
        interfaces_changed = []
        system_changed = []
        nat_changed = []
        
        # Helper to extract rule description from XML context
        def extract_rule_info(lines: List[str], index: int) -> Dict[str, Any]:
            """Try to extract rule information from surrounding XML lines"""
            info = {'type': 'unknown', 'content': ''}
            
            # Look at surrounding lines for context
            start = max(0, index - 10)
            end = min(len(lines), index + 10)
            context = lines[start:end]
            
            # Try to find description
            for ctx_line in context:
                if '<descr>' in ctx_line.lower() and ']]>' in ctx_line:
                    # Extract CDATA content
                    match = re.search(r'<descr><!\[CDATA\[(.*?)\]\]></descr>', ctx_line, re.IGNORECASE)
                    if match:
                        info['descr'] = match.group(1)
                        break
            
            return info
        
        # Process removed lines
        for i, line in enumerate(removed):
            line_content = line[2:]  # Remove '- ' prefix
            line_lower = line_content.lower()
            
            change_detail = {
                'type': 'removed',
                'content': line_content[:200]  # Limit length
            }
            
            # Check if this is a significant change (not just whitespace or formatting)
            if len(line_content.strip()) < 3:
                continue
            
            if '<rule>' in line_lower:
                # Try to extract rule info from context
                rule_info = extract_rule_info(removed, i)
                if rule_info.get('descr'):
                    change_detail['descr'] = rule_info['descr']
                rules_changed.append(change_detail)
            elif '<descr>' in line_lower and '<rule' in ''.join(removed[max(0, i-5):i]):
                # This is a rule description
                match = re.search(r'<descr><!\[CDATA\[(.*?)\]\]></descr>', line_content, re.IGNORECASE)
                if match:
                    change_detail['descr'] = match.group(1)
                    change_detail['content'] = f"Rule: {match.group(1)}"
                    rules_changed.append(change_detail)
            elif '<user>' in line_lower:
                users_changed.append(change_detail)
            elif '<name>' in line_lower and '<user' in ''.join(removed[max(0, i-5):i]):
                # This is a username
                match = re.search(r'<name>(.*?)</name>', line_content, re.IGNORECASE)
                if match:
                    change_detail['name'] = match.group(1)
                    change_detail['content'] = f"User: {match.group(1)}"
                    users_changed.append(change_detail)
            elif '<interface' in line_lower or '<wan>' in line_lower or '<lan>' in line_lower:
                interfaces_changed.append(change_detail)
            elif '<nat>' in line_lower:
                nat_changed.append(change_detail)
            elif '<system>' in line_lower or '<hostname>' in line_lower or '<domain>' in line_lower or '<ssh>' in line_lower or '<enablesshd>' in line_lower or 'sshdport' in line_lower or 'webconfigurator' in line_lower or ('<enable>' in line_lower and '<ssh>' in ''.join(removed[max(0, i-5):i]).lower()):
                # Try to extract SSH-specific information
                if '<ssh>' in line_lower and '</ssh>' not in line_lower:
                    change_detail['content'] = 'SSH: Disabled (block removed)'
                    change_detail['setting'] = 'SSH Status'
                elif '<enable>' in line_lower or '<enable/>' in line_lower:
                    context = ''.join(removed[max(0, i-5):i]).lower()
                    if '<ssh>' in context:
                        change_detail['content'] = 'SSH: Disabled'
                        change_detail['setting'] = 'SSH Status'
                elif '<enablesshd>yes</enablesshd>' in line_content.lower():
                    change_detail['content'] = 'SSH: Disabled (was enabled)'
                    change_detail['setting'] = 'SSH Status'
                elif '<enablesshd>no</enablesshd>' in line_content.lower() or '<enablesshd></enablesshd>' in line_content.lower():
                    change_detail['content'] = 'SSH: Was disabled'
                    change_detail['setting'] = 'SSH Status'
                elif 'sshdport' in line_lower:
                    match = re.search(r'<sshdport>(\d+)</sshdport>', line_content, re.IGNORECASE)
                    if match:
                        change_detail['content'] = f'SSH Port removed: {match.group(1)}'
                        change_detail['setting'] = 'SSH Port'
                elif '<port>' in line_lower:
                    context = ''.join(removed[max(0, i-5):i]).lower()
                    if '<ssh>' in context:
                        match = re.search(r'<port>(\d+)</port>', line_content, re.IGNORECASE)
                        if match:
                            change_detail['content'] = f'SSH Port removed: {match.group(1)}'
                            change_detail['setting'] = 'SSH Port'
                elif 'webconfigurator' in line_lower:
                    change_detail['setting'] = 'Web Configurator'
                system_changed.append(change_detail)
        
        # Process added lines
        for i, line in enumerate(added):
            line_content = line[2:]  # Remove '+ ' prefix
            line_lower = line_content.lower()
            
            change_detail = {
                'type': 'added',
                'content': line_content[:200]  # Limit length
            }
            
            # Check if this is a significant change (not just whitespace or formatting)
            if len(line_content.strip()) < 3:
                continue
            
            if '<rule>' in line_lower:
                # Try to extract rule info from context
                rule_info = extract_rule_info(added, i)
                if rule_info.get('descr'):
                    change_detail['descr'] = rule_info['descr']
                rules_changed.append(change_detail)
            elif '<descr>' in line_lower and '<rule' in ''.join(added[max(0, i-5):i]):
                # This is a rule description
                match = re.search(r'<descr><!\[CDATA\[(.*?)\]\]></descr>', line_content, re.IGNORECASE)
                if match:
                    change_detail['descr'] = match.group(1)
                    change_detail['content'] = f"Rule: {match.group(1)}"
                    rules_changed.append(change_detail)
            elif '<user>' in line_lower:
                users_changed.append(change_detail)
            elif '<name>' in line_lower and '<user' in ''.join(added[max(0, i-5):i]):
                # This is a username
                match = re.search(r'<name>(.*?)</name>', line_content, re.IGNORECASE)
                if match:
                    change_detail['name'] = match.group(1)
                    change_detail['content'] = f"User: {match.group(1)}"
                    users_changed.append(change_detail)
            elif '<interface' in line_lower or '<wan>' in line_lower or '<lan>' in line_lower:
                interfaces_changed.append(change_detail)
            elif '<nat>' in line_lower:
                nat_changed.append(change_detail)
            elif '<system>' in line_lower or '<hostname>' in line_lower or '<domain>' in line_lower or '<ssh>' in line_lower or '<enablesshd>' in line_lower or 'sshdport' in line_lower or 'webconfigurator' in line_lower or ('<enable>' in line_lower and '<ssh>' in ''.join(added[max(0, i-5):i]).lower()):
                # Try to extract SSH-specific information
                if '<ssh>' in line_lower and '</ssh>' not in line_lower:
                    change_detail['content'] = 'SSH: Enabled (block added)'
                    change_detail['setting'] = 'SSH Status'
                elif '<enable>' in line_lower or '<enable/>' in line_lower:
                    context = ''.join(added[max(0, i-5):i]).lower()
                    if '<ssh>' in context:
                        change_detail['content'] = 'SSH: Enabled'
                        change_detail['setting'] = 'SSH Status'
                elif '<enablesshd>yes</enablesshd>' in line_content.lower():
                    change_detail['content'] = 'SSH: Enabled'
                    change_detail['setting'] = 'SSH Status'
                elif '<enablesshd>no</enablesshd>' in line_content.lower() or '<enablesshd></enablesshd>' in line_content.lower():
                    change_detail['content'] = 'SSH: Disabled'
                    change_detail['setting'] = 'SSH Status'
                elif 'sshdport' in line_lower:
                    match = re.search(r'<sshdport>(\d+)</sshdport>', line_content, re.IGNORECASE)
                    if match:
                        change_detail['content'] = f'SSH Port: {match.group(1)}'
                        change_detail['setting'] = 'SSH Port'
                elif '<port>' in line_lower:
                    context = ''.join(added[max(0, i-5):i]).lower()
                    if '<ssh>' in context:
                        match = re.search(r'<port>(\d+)</port>', line_content, re.IGNORECASE)
                        if match:
                            change_detail['content'] = f'SSH Port: {match.group(1)}'
                            change_detail['setting'] = 'SSH Port'
                elif 'webconfigurator' in line_lower:
                    change_detail['setting'] = 'Web Configurator'
                system_changed.append(change_detail)
        
        diff_obj = ConfigDiff(
            has_changes=has_changes,
            rules_changed=rules_changed,
            users_changed=users_changed,
            interfaces_changed=interfaces_changed,
            system_settings_changed=system_changed,
            nat_rules_changed=nat_changed,
            timestamp=datetime.utcnow()
        )
        
        # If we have changes but nothing was categorized, try to categorize uncategorized changes
        if has_changes and not (rules_changed or users_changed or interfaces_changed or system_changed or nat_changed):
            # Categorize remaining changes more aggressively
            all_changes = added + removed
            for line in all_changes:
                line_content = line[2:] if len(line) > 2 else line
                line_lower = line_content.lower()
                change_type = 'added' if line.startswith('+') else 'removed'
                
                change_detail = {
                    'type': change_type,
                    'content': line_content[:200]
                }
                
                # Skip very short lines
                if len(line_content.strip()) < 5:
                    continue
                
                # More aggressive categorization
                if any(tag in line_lower for tag in ['<filter>', '<rule', '<tracker>', '<source>', '<destination>', '<protocol>', '<statetype>']):
                    rules_changed.append(change_detail)
                elif any(tag in line_lower for tag in ['<user', '<uid>', '<scope>', '<priv>', '<authorizedkeys>']):
                    users_changed.append(change_detail)
                elif any(tag in line_lower for tag in ['<if>', '<ipaddr>', '<subnet>', '<gateway>', '<media>', '<descr>' ]) and 'interface' in ''.join(all_changes[:20]).lower():
                    interfaces_changed.append(change_detail)
                elif any(tag in line_lower for tag in ['<outbound>', '<inbound>', '<associated-rule-id>', '<target>', '<local-port>']):
                    nat_changed.append(change_detail)
                elif any(tag in line_lower for tag in ['<system', '<hostname>', '<domain>', '<timezone>', '<dns', '<ssh', '<webgui', '<port>', '<https', '<bogons', '<maximumtableentries>']):
                    system_changed.append(change_detail)
                elif '<' in line_content and '>' in line_content:
                    # Any other XML tag - put in system as a catch-all
                    system_changed.append(change_detail)
            
            # Update the diff object with newly categorized changes
            diff_obj = ConfigDiff(
                has_changes=has_changes,
                rules_changed=rules_changed,
                users_changed=users_changed,
                interfaces_changed=interfaces_changed,
                system_settings_changed=system_changed,
                nat_rules_changed=nat_changed,
                timestamp=datetime.utcnow()
            )
        
        if has_changes:
            logger.warning(f"Raw XML changes detected: {len(added)} additions, {len(removed)} removals")
            logger.info(f"Change summary: {self._summarize_changes(diff_obj)}")
            logger.debug(f"Rules: {len(rules_changed)}, Users: {len(users_changed)}, Interfaces: {len(interfaces_changed)}, NAT: {len(nat_changed)}, System: {len(system_changed)}")
            
            # Log first few changes for debugging
            if rules_changed:
                logger.debug(f"First rule change: {rules_changed[0]}")
            if added:
                logger.debug(f"First addition: {added[0][:100]}")
            if removed:
                logger.debug(f"First removal: {removed[0][:100]}")
        else:
            logger.info("No raw XML changes detected (after filtering dynamic content)")
        
        return diff_obj
    
    def _normalize_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize configuration to handle formatting differences.
        
        This ensures consistent structure and removes irrelevant differences
        like whitespace, ordering of certain elements, etc.
        
        Args:
            config: Configuration to normalize
            
        Returns:
            Normalized configuration
        """
        normalized = {}
        
        # Normalize system section
        if 'system' in config:
            normalized['system'] = self._normalize_dict(config['system'])
        
        # Normalize interfaces section
        if 'interfaces' in config:
            normalized['interfaces'] = self._normalize_dict(config['interfaces'])
        
        # Normalize firewall section
        if 'firewall' in config:
            firewall = {}
            if 'rules' in config['firewall']:
                # Sort rules by a consistent key if possible
                rules = config['firewall']['rules']
                if isinstance(rules, list):
                    firewall['rules'] = [self._normalize_dict(r) for r in rules]
                else:
                    firewall['rules'] = []
            
            if 'nat' in config['firewall']:
                firewall['nat'] = self._normalize_dict(config['firewall']['nat'])
            
            normalized['firewall'] = firewall
        
        # Normalize users section
        if 'users' in config:
            users = config['users']
            if isinstance(users, list):
                normalized['users'] = [self._normalize_dict(u) for u in users]
            else:
                normalized['users'] = []
        
        # Preserve version
        if 'version' in config:
            normalized['version'] = config['version']
        
        return normalized
    
    def _normalize_dict(self, data: Any) -> Any:
        """
        Recursively normalize dictionary values.
        
        Args:
            data: Data to normalize
            
        Returns:
            Normalized data
        """
        if isinstance(data, dict):
            # Remove None values and empty strings
            return {
                k: self._normalize_dict(v)
                for k, v in data.items()
                if v is not None and v != ''
            }
        elif isinstance(data, list):
            return [self._normalize_dict(item) for item in data]
        elif isinstance(data, str):
            # Normalize whitespace
            return data.strip()
        else:
            return data
    
    def _compare_lists(
        self,
        baseline_list: List[Any],
        current_list: List[Any]
    ) -> List[Dict[str, Any]]:
        """
        Compare two lists and return differences.
        
        Args:
            baseline_list: Baseline list
            current_list: Current list
            
        Returns:
            List of changes with type (added/removed/modified)
        """
        changes = []
        
        # Normalize lists
        baseline_list = baseline_list if isinstance(baseline_list, list) else []
        current_list = current_list if isinstance(current_list, list) else []
        
        # Convert to JSON strings for comparison
        baseline_items = [json.dumps(item, sort_keys=True) for item in baseline_list]
        current_items = [json.dumps(item, sort_keys=True) for item in current_list]
        
        # Find added items
        for i, item_str in enumerate(current_items):
            if item_str not in baseline_items:
                changes.append({
                    'type': 'added',
                    'item': current_list[i]
                })
        
        # Find removed items
        for i, item_str in enumerate(baseline_items):
            if item_str not in current_items:
                changes.append({
                    'type': 'removed',
                    'item': baseline_list[i]
                })
        
        return changes
    
    def _compare_dicts(
        self,
        baseline_dict: Dict[str, Any],
        current_dict: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Compare two dictionaries and return differences.
        
        Args:
            baseline_dict: Baseline dictionary
            current_dict: Current dictionary
            
        Returns:
            List of changes with key and values
        """
        changes = []
        
        # Get all keys
        all_keys = set(baseline_dict.keys()) | set(current_dict.keys())
        
        for key in all_keys:
            baseline_value = baseline_dict.get(key)
            current_value = current_dict.get(key)
            
            if baseline_value != current_value:
                changes.append({
                    'key': key,
                    'baseline_value': baseline_value,
                    'current_value': current_value
                })
        
        return changes
    
    def _summarize_changes(self, diff: ConfigDiff) -> str:
        """
        Create a human-readable summary of changes.
        
        Args:
            diff: ConfigDiff object
            
        Returns:
            Summary string
        """
        summary_parts = []
        
        if diff.rules_changed:
            summary_parts.append(f"{len(diff.rules_changed)} firewall rule changes")
        if diff.users_changed:
            summary_parts.append(f"{len(diff.users_changed)} user changes")
        if diff.interfaces_changed:
            summary_parts.append(f"{len(diff.interfaces_changed)} interface changes")
        if diff.system_settings_changed:
            summary_parts.append(f"{len(diff.system_settings_changed)} system setting changes")
        if diff.nat_rules_changed:
            summary_parts.append(f"{len(diff.nat_rules_changed)} NAT rule changes")
        
        return ", ".join(summary_parts) if summary_parts else "no changes"
