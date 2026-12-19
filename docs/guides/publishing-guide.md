# Publishing Guide

## Overview

This guide covers publishing SentinelForge to GitHub and synchronizing with developer portfolios.

## GitHub Publishing

### Prerequisites

- GitHub account
- GitHub CLI (gh) installed
- Git configured

### Publishing Steps

1. **Configure GitHub Authentication**

   ```bash
   gh auth login
   ```

2. **Verify Authentication**

   ```bash
   gh auth status
   ```

3. **Check if Repository Exists**

   ```bash
   gh repo view SentinelForge-SOC
   ```

4. **Create Repository**

   ```bash
   make publish
   ```

   Or manually:
   ```bash
   gh repo create SentinelForge-SOC --description "Enterprise SOC simulation platform..." --public
   git remote add origin https://github.com/username/SentinelForge-SOC.git
   git push -u origin main
   ```

### Publishing Checklist

- [ ] Repository created
- [ ] README updated
- [ ] Screenshots added
- [ ] Architecture diagrams added
- + CI/CD badges added
- [ ] License added
- [ ] Contribution guidelines added
- [ ] Security policy added
- [ ] Issue templates added
- [ ] Pull request templates added

## Portfolio Synchronization

### Overview

SentinelForge can automatically synchronize with your developer portfolio.

### Prerequisites

- Existing portfolio repository
- GitHub App or scoped credentials
- Portfolio repository access

### Configuration

1. Identify portfolio repository
2. Configure portfolio synchronization
3. Run synchronization:

   ```bash
   make portfolio-sync
   ```

### Synchronization Process

1. Run required tests and security checks
2. Generate updated project metadata
3. Refresh approved screenshots
4. Update GitHub documentation
5. Synchronize SentinelForge entry in portfolio repository
6. Create portfolio pull request
7. Run portfolio build and tests
8. Automatically merge update (if enabled)
9. Trigger portfolio deployment pipeline
10. Verify deployed portfolio project page

## Publishing Commands

| Command | Description |
|---------|-------------|
| `make setup` | Configure development environment |
| `make up` | Start application |
| `make down` | Stop application |
| `make demo` | Load demonstration data |
| `make test` | Execute automated tests |
| `make security` | Execute security checks |
| `make screenshots` | Generate application screenshots |
| `make metadata` | Generate project metadata |
| `make publish` | Publish to GitHub |
| `make portfolio-sync` | Synchronize with portfolio |
| `make release` | Prepare versioned release |
| `make dry-run` | Validate publish pipeline without external changes |

## Publishing Checklist

- [ ] All tests pass
- [ ] All security scans pass
- [ ] Documentation is up to date
- [ ] Screenshots are current
    - README is updated
    - Repository is accessible
    - CI/CD workflows pass
    - Release metadata is accurate
    - Live demonstration is accessible
    - Portfolio project card is updated
    - Portfolio case study is updated

## Release Process

1. **Prepare Release**

   ```bash
   make release
   ```

2. **Verify Release Criteria**

   - All tests pass
   - All security scans pass
   - Documentation is complete
   - Screenshots are current
   - Live demonstration is accessible
   - Portfolio entry is updated

3. **Create Release**

   - Tag release: `git tag v1.0.0`
   - Push tags: `git push origin v1.0.0`
   - Create GitHub release

4. **Verify Release**

   - Repository is accessible
   - README renders correctly
   - Screenshots are available
   - Architecture diagrams render
   - Installation instructions work
   - CI/CD workflows pass
   - Release metadata is accurate
   - Live demonstration is accessible
   - Portfolio project card is verified
   - Portfolio case study is verified