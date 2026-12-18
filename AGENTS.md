# SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform

Project repository: **SentinelForge-SOC**

You are acting as a senior cybersecurity architect, SOC engineer, full-stack developer, AI engineer, DevSecOps engineer, UI/UX designer and software quality specialist.

## Objective
Build a complete enterprise-style Security Operations Center platform integrating SIEM, EDR, security monitoring, threat detection, threat intelligence, incident management, AI-assisted investigation, SOAR, threat hunting and security reporting.

## Mandatory development requirements
- Build a modular, scalable, maintainable and security-first application.
- Support **Simulation Mode**, **Local Lab Mode** and **Enterprise Cloud Mode**.
- Ensure the core application works without paid enterprise subscriptions.
- Support a macOS development environment (Apple M2, 8 GB RAM, Python 3.9.6 detected — target Python 3.12 via virtual env/pyenv where available).
- Inspect hardware compatibility before selecting resource-intensive components.
- Use React, TypeScript, Tailwind CSS and shadcn/ui.
- Use Python 3.12, FastAPI, PostgreSQL, Redis and Celery.
- Use Docker Compose for reproducible deployment.
- Implement modular connectors for Wazuh, Microsoft Sentinel, Defender XDR, Sysmon, Suricata and Zeek.
- Integrate NVIDIA API for optional AI-assisted investigations.
- Implement secure authentication, RBAC, input validation and audit logging.
- Never hardcode API keys, passwords or credentials.
- Require human approval for disruptive security response actions.
- Perform security validation only in authorized, isolated environments.
- Clearly distinguish simulated data from actual security telemetry.
- Never fabricate test results, performance statistics or completed features.
- Avoid unnecessary dependencies and resource consumption.
- Ensure all frontend buttons and features are functional.
- Maintain meaningful automated tests.

## Mandatory GitHub and portfolio requirements
- Automatically prepare and publish the project to GitHub after approval.
- Create a professional repository with an eye-catching README.
- Generate actual application screenshots and architecture diagrams.
- Generate machine-readable project metadata.
- Create a safe public demonstration.
- Identify and integrate the project into the existing developer portfolio.
- Preserve all existing portfolio projects and functionality.
- Implement automated GitHub-to-portfolio synchronization.
- Automatically deploy approved portfolio updates.
- Create a one-command project publishing system.
- Never publish secrets, private logs or unverified project claims.
- Ask for approval before first-time public publication, paid resources or destructive operations.

## Development workflow
**PLAN → IMPLEMENT → TEST → VERIFY → DOCUMENT → COMMIT.**

Create and maintain:
- AGENTS.md
- PROJECT_STATUS.md
- TASKS.md
- CHANGELOG.md
- Architecture decision records
- Security documentation
- Test reports
- Publishing documentation

Record all 43 development steps in TASKS.md.

Before modifying existing code, inspect the current implementation and preserve working functionality.

At the end of every step, report:
1. Features implemented.
2. Files created or modified.
3. Commands required to run the implementation.
4. Actual tests executed and their results.
5. Security considerations.
6. Known limitations.
7. Recommended Git commit.
8. Next pending development step.

Do not automatically proceed to the next step until the current step is verified.

## Environment notes (verified Dec 18 2026)
- OS: macOS Darwin 23.6.0, Apple M2 (arm64)
- RAM: 8 GB
- Disk: ~167 GiB available
- Python 3.9.6 (target 3.12 — use pyenv/venv where available)
- Node.js v26.15.0, npm 11.21.3
- Git 2.39.5
- Docker 29.10.1, Docker Compose v5.8.1
- GitHub CLI (gh) NOT installed
