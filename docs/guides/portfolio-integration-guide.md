# Portfolio Integration Guide

## Overview

SentinelForge can be integrated with your existing developer portfolio to showcase your cybersecurity project.

## Portfolio Integration

### Prerequisites

- Existing developer portfolio repository
- GitHub App or scoped credentials
- Portfolio repository access

### Integration Steps

1. **Identify Portfolio Repository**

   ```bash
   # List your repositories
   gh repo list

   # Select portfolio repository
   ```

2. **Configure Portfolio Synchronization**

   - Identify portfolio repository name
   - Identify existing framework
   - Identify technology stack
   - Identify project listing structure
   - Identify project data source
   - Identify existing design system
   - Identify deployment provider
   - Identify GitHub integration
   - Identify existing CI/CD configuration
   - Identify live portfolio URL

3. **Create Integration Plan**

   - Identify integration points
   - Plan data synchronization
   - Plan deployment pipeline
   - Plan failure handling

4. **Run Synchronization**

   ```bash
   make portfolio-sync
   ```

### Portfolio Entry Structure

| Field | Description |
|-------|-------------|
| Project Name | SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform |
| Category | Cybersecurity | Security Operations | Detection Engineering | AI |
| Description | Enterprise SOC platform with SIEM, EDR, detection engineering, AI-assisted investigations, incident management, and automated security response |
| Repository URL | https://github.com/username/SentinelForge-SOC |
| Live Demo URL | https://your-demo-url.com |
| Technology Stack | Python, FastAPI, React, PostgreSQL, Redis, Celery, Docker |
| Completed Features | 30+ detection rules, 10+ SOAR playbooks, 20+ hunting queries |
| Screenshot References | screenshots/dashboard.png, screenshots/alerts.png, ... |
| Documentation Links | docs/architecture/, docs/guides/ |
| Project Status | Active |
| Last Updated | 2026-12-19 |

## Portfolio Synchronization Workflow

1. **Run Tests and Security Checks**

   ```bash
   make test
   make security
   ```

2. **Generate Project Metadata**

   ```bash
   make metadata
   ```

3. **Refresh Approved Screenshots**

   ```bash
   make screenshots
   ```

4. **Update GitHub Documentation**

   - Update README
   - Update documentation
   - Update screenshots

5. **Synchronize Portfolio Entry**

   ```bash
   make portfolio-sync
   ```

6. **Create Portfolio Pull Request**

   - Create PR in portfolio repository
   - Review changes
   - Merge if approved

7. **Run Portfolio Build and Tests**

   - Build portfolio site
   - Run portfolio tests

8. **Trigger Portfolio Deployment Pipeline**

   - Deploy portfolio changes
   - Verify deployment

9. **Verify Deployed Portfolio Project Page**

   - Open portfolio project page
   - Verify SentinelForge entry
   - Verify links and screenshots

## Portfolio Card Information

| Field | Value |
|-------|-------|
| Project Title | SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform |
| Category | Cybersecurity | Security Operations | Detection Engineering | AI |
| Description | Enterprise SOC simulation platform featuring SIEM and EDR integrations, detection engineering, AI-assisted threat investigation, incident management and automated security response. |
| Repository URL | https://github.com/username/SentinelForge-SOC |
| Live Demo URL | https://your-demo-url.com |
| Release Version | 1.0.0 |
| Technology Stack | Python, FastAPI, React, PostgreSQL, Redis, Celery, Docker |
| Completed Features | 30+ detection rules, 10+ SOAR playbooks, 20+ hunting queries |
| Screenshot References | screenshots/dashboard.png, screenshots/alerts.png, ... |
| Documentation Links | docs/architecture/, docs/guides/ |
| Project Status | Active |
| Last Updated | 2026-12-19 |

## Synchronization Workflow

1. **Run Required Tests and Security Checks**

   ```bash
   make test
   make security
   ```

2. **Generate Updated Project Metadata**

   ```bash
   make metadata
   ```

3. **Refresh Approved Screenshots**

   ```bash
   make screenshots
   ```

4. **Update GitHub Documentation**

   - Update README
   - Update documentation
   - Update screenshots

5. **Synchronize SentinelForge Entry in Portfolio Repository**

   ```bash
   make portfolio-sync
   ```

6. **Create Portfolio Pull Request**

   - Create PR in portfolio repository
   - Review changes
   - Merge if approved

7. **Run Portfolio Build and Tests**

   - Build portfolio site
   - Run portfolio tests

8. **Automatically Merge Update**

   - If automatic merging is enabled
   - All required checks pass

9. **Trigger Portfolio Deployment Pipeline**

   - Deploy portfolio changes

10. **Verify Deployed Portfolio Project Page**

    - Open portfolio project page
    - Verify SentinelForge entry
    - Verify links and screenshots

## Least-Privilege Cross-Repository Authentication

Use GitHub App or appropriately scoped credentials for cross-repository authentication:

1. Create GitHub App
2. Configure repository permissions
3. Install GitHub App on portfolio repository
4. Configure workflow with credentials
5. Never store access tokens in source code

## Preventing Recursive Workflow Triggers

1. Use workflow conditions
2. Check event type
3. Check branch name
4. Check commit message
5. Use environment variables

## Failure Notifications

1. Configure workflow notifications
2. Set up Slack notifications
3. Set up email notifications
4. Create failure reports

## Preserving Unrelated Portfolio Content

1. Only update SentinelForge entry
2. Preserve unrelated portfolio content
3. Create targeted pull request
4. Review changes before merging

## Reusability

The synchronization mechanism can be reused for other projects:

1. Create project-metadata.json for each project
2. Configure synchronization for each project
3. Test synchronization for each project
4. Deploy synchronization for each project