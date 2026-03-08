<p align="center"><img src="static/logo.svg" alt="Invariant Enforcement" width="120"></p>
<h1 align="center">Invariant Enforcement</h1>
<p align="center"><strong>Part of the Cyber Membrane Suite</strong></p>
<p align="center">Multi-firewall configuration enforcement that continuously monitors for unauthorised changes, automatically reverts them to a known-good baseline, monitors active sessions, and hardens your perimeter — currently supporting pfSense with more platforms planned.</p>

---

## Screenshots

| Dashboard | Scan Feature |
|:-:|:-:|
| ![Dashboard](demo/demo1-maindashboard.png) | ![Scan Feature](demo/demo2-scanfeature.png) |
| Change Log | Live Sessions & Baseline |
|:-:|:-:|
| ![Change Log](demo/demo3-changelog.png) | ![Live Sessions & Baseline](demo/demo4-liveSessions-baseline.png) |

<p align="center"><img src="demo/demo5-hardening.png" alt="Hardening" width="700"></p>

---

## Key Features

- **Automatic Configuration Enforcement** — Detects unauthorised config changes and reverts them to baseline via SSH, Web, or API
- **Multi-Firewall Management** — Central dashboard to manage, monitor, and enforce across multiple firewalls simultaneously
- **Web-Based SSH Terminal** — Browser-based terminal with persistent sessions that survive page refreshes and reattach on reconnect
- **Session Monitoring & Enforcement** — Real-time detection of active SSH and Web GUI sessions with optional auto-blocking of untrusted connections
- **Connection Manager** — Persistent SSH connections with keep-alive, automatic reconnection, failure cooldown, and credential fallback
- **Security Hardening** — System user auditing, PHP file integrity checks, firewall rule locking, and active session monitoring
- **Diff Viewer** — Side-by-side comparison of exactly what changed between scans
- **Baseline Management** — Capture, label, and switch between multiple known-good configuration snapshots
- **Sound & Notification Alerts** — Audible alerts and modal notifications for drift detection, remediation, and new sessions
- **Syslog / SIEM Integration** — Forward events to external logging infrastructure with configurable levels
- **Audit Logging** — Full trail of all configuration changes, enforcement actions, and session events
- **Background Task Queue** — Concurrent task execution with configurable workers, queue size, and timeouts

## Supported Devices

| Device | Status |
|---|---|
| pfSense | Supported |
| OPNsense | Planned |
| Fortinet FortiGate | Planned |

## Quick Start (Docker)

```bash
# Clone the repository
git clone https://github.com/cs64-net/dcm_pfsense_apt_manager.git && cd dcm_pfsense_apt_manager

# Start
docker compose up -d

# Access the dashboard
open http://localhost:8001
```

Default credentials: `admin` / `admin` — you'll be prompted to change the password on first login.

## Docker Compose

```yaml
services:
  invariant-enforcement:
    build: .
    container_name: invariant_enforcement
    ports:
      - "${WEB_PORT:-8001}:8001"
    volumes:
      - invariant-data:/data
      - invariant-config:/app/config
      - ./logs:/app/logs
    environment:
      - DCM_DATA_DIR=${DCM_DATA_DIR:-/data}
      - FLASK_ENV=${FLASK_ENV:-production}
    command: python web.py
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "python", "-c", "import requests; requests.get('http://localhost:8001/api/health')"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 10s

volumes:
  invariant-data:
  invariant-config:
```

## Manual Setup

```bash
pip install -r requirements.txt
python web.py
```

Runs on `http://localhost:8001`.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `DCM_DATA_DIR` | `~/.dcm-apt-manager` | Data directory for configs, baselines, and logs |
| `WEB_PORT` | `8001` | Host port mapping for Docker |
| `FLASK_ENV` | `production` | Flask environment |

---

<p align="center"><strong>Lab Edition</strong> — Not for commercial use.<br>
Copyright © 2024 — Designed by Jordan I — 6 Cyber ®</p>
