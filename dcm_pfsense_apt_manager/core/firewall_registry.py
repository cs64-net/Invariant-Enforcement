"""
Firewall Registry for DCM Pfsense APT Manager.

Manages multiple firewall profiles. Each firewall gets its own
config directory with settings, baselines, and logs.
"""

import json
import uuid
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


@dataclass
class FirewallProfile:
    """A registered firewall."""
    id: str
    name: str
    host: str
    added_at: str  # ISO timestamp
    last_seen: Optional[str] = None
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'FirewallProfile':
        return cls(**{k: v for k, v in data.items() if k in cls.__annotations__})


class FirewallRegistry:
    """Manages the list of registered firewalls."""

    def __init__(self, data_dir: str):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.registry_file = self.data_dir / 'firewalls.json'
        self._ensure_registry()

    def _ensure_registry(self):
        """Create registry file if it doesn't exist. Migrate single-firewall setups."""
        if self.registry_file.exists():
            return

        # Check for legacy single-firewall config and auto-migrate
        legacy_config = self.data_dir / 'config.json'
        if legacy_config.exists():
            self._migrate_legacy(legacy_config)
        else:
            self._save_registry([])

    def _migrate_legacy(self, legacy_config: Path):
        """Migrate a single-firewall setup to multi-firewall."""
        try:
            with open(legacy_config, 'r') as f:
                data = json.load(f)

            host = data.get('pfsense', {}).get('host', 'Unknown')
            fw_id = str(uuid.uuid4())[:8]
            name = host.replace('https://', '').replace('http://', '').rstrip('/')

            profile = FirewallProfile(
                id=fw_id,
                name=name,
                host=host,
                added_at=datetime.utcnow().isoformat(),
            )

            # Move legacy files into firewall-specific directory
            fw_dir = self.data_dir / 'firewalls' / fw_id
            fw_dir.mkdir(parents=True, exist_ok=True)

            import shutil
            # Move config.json
            shutil.copy2(legacy_config, fw_dir / 'config.json')
            legacy_config.unlink()

            # Move baselines directory
            legacy_baselines = self.data_dir / 'baselines'
            if legacy_baselines.exists():
                shutil.copytree(legacy_baselines, fw_dir / 'baselines', dirs_exist_ok=True)
                shutil.rmtree(legacy_baselines)

            # Move log file
            legacy_log = self.data_dir / 'changes.log'
            if legacy_log.exists():
                shutil.copy2(legacy_log, fw_dir / 'changes.log')
                legacy_log.unlink()

            # Move encryption key (needed for decrypting passwords)
            legacy_key = self.data_dir / '.encryption_key'
            if legacy_key.exists():
                shutil.copy2(legacy_key, fw_dir / '.encryption_key')
                legacy_key.unlink()

            self._save_registry([profile])
            logger.info(f"Migrated legacy single-firewall setup to multi-firewall: {fw_id} ({name})")

        except Exception as e:
            logger.error(f"Failed to migrate legacy config: {e}")
            self._save_registry([])

    def _load_registry(self) -> List[FirewallProfile]:
        if not self.registry_file.exists():
            return []
        try:
            with open(self.registry_file, 'r') as f:
                data = json.load(f)
            return [FirewallProfile.from_dict(fw) for fw in data]
        except Exception as e:
            logger.error(f"Failed to load firewall registry: {e}")
            return []

    def _save_registry(self, firewalls: List[FirewallProfile]):
        with open(self.registry_file, 'w') as f:
            json.dump([fw.to_dict() for fw in firewalls], f, indent=2)

    def list_firewalls(self) -> List[FirewallProfile]:
        return self._load_registry()

    def get_firewall(self, fw_id: str) -> Optional[FirewallProfile]:
        for fw in self._load_registry():
            if fw.id == fw_id:
                return fw
        return None

    def add_firewall(self, name: str, host: str, notes: str = "") -> FirewallProfile:
        """Register a new firewall and create its data directory."""
        firewalls = self._load_registry()
        fw_id = str(uuid.uuid4())[:8]

        profile = FirewallProfile(
            id=fw_id,
            name=name,
            host=host,
            added_at=datetime.utcnow().isoformat(),
            notes=notes,
        )

        # Create firewall data directory
        fw_dir = self.get_firewall_dir(fw_id)
        fw_dir.mkdir(parents=True, exist_ok=True)
        (fw_dir / 'baselines').mkdir(exist_ok=True)

        firewalls.append(profile)
        self._save_registry(firewalls)
        logger.info(f"Added firewall: {fw_id} ({name}) at {host}")
        return profile

    def remove_firewall(self, fw_id: str) -> bool:
        """Remove a firewall and its data."""
        firewalls = self._load_registry()
        original_len = len(firewalls)
        firewalls = [fw for fw in firewalls if fw.id != fw_id]

        if len(firewalls) == original_len:
            return False

        # Remove data directory
        import shutil
        fw_dir = self.get_firewall_dir(fw_id)
        if fw_dir.exists():
            shutil.rmtree(fw_dir)

        self._save_registry(firewalls)
        logger.info(f"Removed firewall: {fw_id}")
        return True

    def update_firewall(self, fw_id: str, **kwargs) -> Optional[FirewallProfile]:
        """Update firewall profile fields."""
        firewalls = self._load_registry()
        for fw in firewalls:
            if fw.id == fw_id:
                for key, value in kwargs.items():
                    if hasattr(fw, key):
                        setattr(fw, key, value)
                self._save_registry(firewalls)
                return fw
        return None

    def get_firewall_dir(self, fw_id: str) -> Path:
        """Get the data directory for a specific firewall."""
        return self.data_dir / 'firewalls' / fw_id

    def get_config_file(self, fw_id: str) -> Path:
        return self.get_firewall_dir(fw_id) / 'config.json'

    def get_baseline_dir(self, fw_id: str) -> Path:
        return self.get_firewall_dir(fw_id) / 'baselines'

    def get_log_file(self, fw_id: str) -> Path:
        return self.get_firewall_dir(fw_id) / 'changes.log'
