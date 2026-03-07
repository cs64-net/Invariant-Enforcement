"""
CLI Interface for DCM Pfsense APT Manager.

This module provides the command-line interface using Click.
"""

import click
import sys
import os
from pathlib import Path
from getpass import getpass

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from dcm_pfsense_apt_manager.core.pfsense_client import PFSenseClient, PFSenseConnectionError
from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager, Settings
from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine


# Support Docker environment variable for data directory
DATA_DIR = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
DEFAULT_CONFIG_DIR = Path(DATA_DIR)
DEFAULT_CONFIG_FILE = DEFAULT_CONFIG_DIR / 'config.json'
DEFAULT_BASELINE_DIR = DEFAULT_CONFIG_DIR / 'baselines'
DEFAULT_LOG_FILE = DEFAULT_CONFIG_DIR / 'changes.log'


@click.group()
@click.version_option(version='0.1.0', prog_name='DCM Pfsense APT Manager')
def cli():
    """
    DCM Pfsense APT Manager - Monitor and protect PFSense firewall configurations.
    
    A modern security application that monitors PFSense firewall configurations
    for unauthorized changes and automatically reverts them to a known good baseline.
    """
    pass


@cli.command()
@click.option('--host', prompt='PFSense IP address', help='PFSense firewall IP address or hostname')
@click.option('--username', prompt='Username', help='PFSense admin username')
@click.option('--password', prompt=True, hide_input=True, help='PFSense admin password')
def init(host, username, password):
    """Initialize DCM APT Manager with PFSense connection details."""
    click.echo("🔧 Initializing DCM Pfsense APT Manager...")
    
    try:
        # Create config directory
        DEFAULT_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        
        # Test connection
        click.echo(f"Testing connection to {host}...")
        with PFSenseClient(host, username, password) as client:
            client.test_connection()
            click.echo("✅ Connection successful!")
        
        # Save settings
        settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
        settings = Settings(
            pfsense_host=host,
            pfsense_username=username,
            pfsense_password=password,
            enforcement_enabled=False,
            scan_frequency_seconds=60,
            enforcement_frequency_seconds=300
        )
        settings_manager.save_settings(settings)
        
        click.echo(f"✅ Configuration saved to {DEFAULT_CONFIG_FILE}")
        click.echo("\n📋 Next steps:")
        click.echo("  1. Capture a baseline: dcm-apt-manager baseline capture")
        click.echo("  2. Start monitoring: dcm-apt-manager monitor start")
        
    except PFSenseConnectionError as e:
        click.echo(f"❌ Connection failed: {e}", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"❌ Initialization failed: {e}", err=True)
        sys.exit(1)


@cli.group()
def baseline():
    """Manage baseline configurations."""
    pass


@baseline.command('capture')
@click.option('--label', default='default', help='Label for this baseline')
def baseline_capture(label):
    """Capture a new baseline configuration from the firewall."""
    click.echo(f"📸 Capturing baseline configuration with label '{label}'...")
    
    try:
        # Load settings
        settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
        settings = settings_manager.load_settings()
        
        if not settings.pfsense_host:
            click.echo("❌ Not initialized. Run 'dcm-apt-manager init' first.", err=True)
            sys.exit(1)
        
        # Connect and get config
        with PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password
        ) as client:
            config = client.get_config()
        
        # Save baseline
        config_manager = ConfigurationManager(str(DEFAULT_BASELINE_DIR))
        baseline_id = config_manager.save_baseline(config, label)
        
        # Update settings to use this baseline
        settings.baseline_id = baseline_id
        settings_manager.save_settings(settings)
        
        # Log baseline update
        change_logger = ChangeLogger(str(DEFAULT_LOG_FILE))
        change_logger.log_baseline_update(baseline_id, label)
        
        click.echo(f"✅ Baseline captured successfully!")
        click.echo(f"   Baseline ID: {baseline_id}")
        click.echo(f"   Label: {label}")
        
    except Exception as e:
        click.echo(f"❌ Failed to capture baseline: {e}", err=True)
        sys.exit(1)


@baseline.command('list')
def baseline_list():
    """List all stored baseline configurations."""
    try:
        config_manager = ConfigurationManager(str(DEFAULT_BASELINE_DIR))
        baselines = config_manager.list_baselines()
        
        if not baselines:
            click.echo("No baselines found.")
            return
        
        click.echo(f"\n📋 Found {len(baselines)} baseline(s):\n")
        for baseline in baselines:
            click.echo(f"  ID: {baseline['baseline_id']}")
            click.echo(f"  Label: {baseline['label']}")
            click.echo(f"  Timestamp: {baseline['timestamp']}")
            click.echo(f"  Checksum: {baseline['checksum'][:16]}...")
            click.echo()
        
    except Exception as e:
        click.echo(f"❌ Failed to list baselines: {e}", err=True)
        sys.exit(1)


@cli.group()
def monitor():
    """Control monitoring operations."""
    pass


@monitor.command('start')
@click.option('--daemon', is_flag=True, help='Run in daemon mode (background)')
def monitor_start(daemon):
    """Start monitoring the firewall configuration."""
    click.echo("🚀 Starting monitoring...")
    
    try:
        # Load settings
        settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
        settings = settings_manager.load_settings()
        
        if not settings.pfsense_host:
            click.echo("❌ Not initialized. Run 'dcm-apt-manager init' first.", err=True)
            sys.exit(1)
        
        # Check if baseline exists
        config_manager = ConfigurationManager(str(DEFAULT_BASELINE_DIR))
        try:
            config_manager.load_baseline(settings.baseline_id)
        except FileNotFoundError:
            click.echo("❌ No baseline found. Run 'dcm-apt-manager baseline capture' first.", err=True)
            sys.exit(1)
        
        # Initialize components
        pfsense_client = PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password
        )
        change_logger = ChangeLogger(str(DEFAULT_LOG_FILE))
        
        # Create monitoring engine
        engine = MonitoringEngine(
            pfsense_client,
            config_manager,
            settings,
            change_logger
        )
        
        # Start monitoring
        engine.start_monitoring()
        
        click.echo("✅ Monitoring started!")
        click.echo(f"   Scan frequency: {settings.scan_frequency_seconds}s")
        click.echo(f"   Enforcement: {'ENABLED' if settings.enforcement_enabled else 'DISABLED'}")
        
        if daemon:
            click.echo("   Running in daemon mode...")
            # In daemon mode, keep running
            import time
            try:
                while engine.is_running():
                    time.sleep(1)
            except KeyboardInterrupt:
                click.echo("\n⏹️  Stopping monitoring...")
                engine.stop_monitoring()
        else:
            click.echo("\n💡 Monitoring is running in the background.")
            click.echo("   Use 'dcm-apt-manager monitor stop' to stop.")
        
    except Exception as e:
        click.echo(f"❌ Failed to start monitoring: {e}", err=True)
        sys.exit(1)


@monitor.command('stop')
def monitor_stop():
    """Stop monitoring the firewall configuration."""
    click.echo("⏹️  Stopping monitoring...")
    click.echo("💡 Note: This command stops the current session only.")
    click.echo("   For persistent monitoring, use a process manager like systemd.")


@monitor.command('status')
def monitor_status():
    """Show current monitoring status."""
    try:
        settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
        settings = settings_manager.load_settings()
        
        click.echo("\n📊 Monitoring Status:\n")
        click.echo(f"  PFSense Host: {settings.pfsense_host or 'Not configured'}")
        click.echo(f"  Baseline ID: {settings.baseline_id}")
        click.echo(f"  Enforcement: {'ENABLED ⚠️' if settings.enforcement_enabled else 'DISABLED'}")
        click.echo(f"  Scan Frequency: {settings.scan_frequency_seconds}s")
        click.echo(f"  Enforcement Frequency: {settings.enforcement_frequency_seconds}s")
        click.echo()
        
    except Exception as e:
        click.echo(f"❌ Failed to get status: {e}", err=True)
        sys.exit(1)


@cli.group()
def logs():
    """View and manage change logs."""
    pass


@logs.command('show')
@click.option('--filter', 'filter_type', help='Filter by event type (change_detected, enforcement, error, baseline_update)')
@click.option('--since', help='Show logs since date (YYYY-MM-DD)')
@click.option('--limit', default=50, help='Maximum number of entries to show')
def logs_show(filter_type, since, limit):
    """Show change logs with optional filtering."""
    try:
        from datetime import datetime
        
        change_logger = ChangeLogger(str(DEFAULT_LOG_FILE))
        
        # Parse since date if provided
        start_date = None
        if since:
            try:
                start_date = datetime.fromisoformat(since)
            except ValueError:
                click.echo(f"❌ Invalid date format. Use YYYY-MM-DD", err=True)
                sys.exit(1)
        
        # Get logs
        entries = change_logger.get_logs(
            start_date=start_date,
            filter_type=filter_type
        )
        
        if not entries:
            click.echo("No log entries found.")
            return
        
        # Limit entries
        entries = entries[-limit:]
        
        click.echo(f"\n📋 Showing {len(entries)} log entries:\n")
        
        for entry in entries:
            # Color code by severity
            severity_icon = {
                'info': '✅',
                'warning': '⚠️',
                'critical': '🔴'
            }.get(entry.severity, '📝')
            
            click.echo(f"{severity_icon} [{entry.timestamp.strftime('%Y-%m-%d %H:%M:%S')}] {entry.event_type.upper()}")
            
            # Show relevant details
            if entry.event_type == 'change_detected':
                has_changes = entry.details.get('has_changes', False)
                action = entry.details.get('action_taken', 'unknown')
                click.echo(f"   Changes: {has_changes}, Action: {action}")
            elif entry.event_type == 'enforcement':
                success = entry.details.get('success', False)
                click.echo(f"   Success: {success}")
            elif entry.event_type == 'error':
                error_msg = entry.details.get('error_message', 'Unknown error')
                click.echo(f"   Error: {error_msg}")
            elif entry.event_type == 'baseline_update':
                label = entry.details.get('label', 'unknown')
                click.echo(f"   Label: {label}")
            
            click.echo()
        
    except Exception as e:
        click.echo(f"❌ Failed to show logs: {e}", err=True)
        sys.exit(1)


@cli.group()
def settings():
    """Manage application settings."""
    pass


@settings.command('show')
def settings_show():
    """Show current settings."""
    try:
        settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
        settings_obj = settings_manager.load_settings()
        
        click.echo("\n⚙️  Current Settings:\n")
        click.echo("PFSense Configuration:")
        click.echo(f"  Host: {settings_obj.pfsense_host or 'Not set'}")
        click.echo(f"  Username: {settings_obj.pfsense_username or 'Not set'}")
        click.echo(f"  Password: {'***' if settings_obj.pfsense_password else 'Not set'}")
        click.echo()
        click.echo("Monitoring Configuration:")
        click.echo(f"  Enforcement Enabled: {settings_obj.enforcement_enabled}")
        click.echo(f"  Scan Frequency: {settings_obj.scan_frequency_seconds}s")
        click.echo(f"  Enforcement Frequency: {settings_obj.enforcement_frequency_seconds}s")
        click.echo(f"  Baseline ID: {settings_obj.baseline_id}")
        click.echo()
        click.echo("Web Interface:")
        click.echo(f"  Port: {settings_obj.web_interface_port}")
        click.echo(f"  Username: {settings_obj.web_interface_username}")
        click.echo()
        
    except Exception as e:
        click.echo(f"❌ Failed to show settings: {e}", err=True)
        sys.exit(1)


@settings.command('set')
@click.argument('key')
@click.argument('value')
def settings_set(key, value):
    """Set a configuration value."""
    try:
        settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
        
        # Convert value to appropriate type
        if key in ['enforcement_enabled']:
            value = value.lower() in ['true', '1', 'yes', 'on']
        elif key in ['scan_frequency_seconds', 'enforcement_frequency_seconds', 'web_interface_port']:
            value = int(value)
        
        settings_manager.set(key, value)
        click.echo(f"✅ Setting '{key}' updated to: {value}")
        
    except ValueError as e:
        click.echo(f"❌ Invalid value: {e}", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"❌ Failed to set setting: {e}", err=True)
        sys.exit(1)


if __name__ == '__main__':
    cli()
