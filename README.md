# PenReport v2

Automated Pentest Reporting Engine Pipe scan output directly from your toolkit. Generate professional reports in one command. Zero workflow disruption.
## Core Capabilities

PenReport v2 is designed for offensive security specialists who prioritize speed and precision. It acts as a middleware between raw scan data and client-ready deliverables.

Multi-Engine Parsing: Native support for nmap, nikto, wapiti, w3af, and jwt_tool.

Heuristic CVSS v3.1: Automated severity estimation based on keyword-driven logic—no external API calls required.

Intelligent Deduplication: Cross-tool finding normalization using Jaccard similarity (75% threshold) to prevent report bloat.

Sovereign Data: Local SQLite persistence for clients, engagements, and findings.

Flexible Output: Generate Professional, Executive, or Remediation templates in HTML or PDF.

## Architecture
The system is modularized to allow for rapid extension of parsers and reporting logic.

Plaintext
```penreport/
├── cli/            # Entry point for terminal-based operations
├── db/             # Persistence layer (SQLite / SQLCipher ready)
├── parsers/        # Logic for tool-specific output ingestion
├── reports/        # Jinja2 templates and PDF generation pipeline
├── shared/         # CVSS mapping, deduplication, and utility functions
└── web/            # Flask-based REST API and Web UI
```

## Technical Arsenal
Component, Technology
Backend    -> Python 3.8+, Flask

Database   -> SQLite (Relational tracking)

PDF Engine -> WeasyPrint / wkhtmltopdf

Frontend   -> RESTful SPA


## Deployment
### Prerequisites
```Bash
# Optional: PDF Export support
pip install weasyprint
# OR
sudo apt install wkhtmltopdf
```

### Installation
```Bash
git clone https://github.com/username/penreport-v2.git
cd penreport-v2
python3 setup.py install
```
## Report Templates
professional: Target: Security Teams. Includes methodology, finding cards, and PoC evidence.

executive: Target: Management. Includes KPI cards, risk overview, and priority matrix.

remediation: Target: Developers/Ops. Includes step-by-step fix guides, SVG charts, and retest checklists.

## Tool Formats Supported
```
nmap: Normal text · XML (-oX) · Grepable (-oG)

nikto: Text · CSV · XML · JSON

wapiti: JSON (-f json) · XML (-f xml) · Text

w3af: XML output plugin · Console text

jwt_tool: Stdout text (all modes)
```

## Speciel Thanks
 Development Team:
- Abdulaziz Alharbi
- Dawood Nahhas (https://github.com/DawMN2)
- Ibrahim Sayed
- Mohanad Bakor 

## Supervisor
Dr. Talal Al-harbi