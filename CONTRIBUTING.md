# Contributing to SentinelForge

Thank you for your interest in contributing to SentinelForge! This document provides guidelines for contributing to the project.

## How to Contribute

### Reporting Bugs

1. Check if the issue has already been reported
2. Create a new issue with:
   - Clear title
   - Description of the bug
   - Steps to reproduce
   - Expected behavior
   - Actual behavior
   - Environment details
   - Screenshots (if applicable)

### Suggesting Enhancements

1. Check if the enhancement has already been suggested
2. Create a new issue with:
   - Clear title
   - Description of the enhancement
   - Use case
   - Benefits
   - Implementation suggestions

### Submitting Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/feature-name`)
3. Make your changes
4. Run tests (`make test`)
5. Run security scans (`make security`)
6. Commit your changes (`git commit -am 'Add feature'`)
7. Push to the branch (`git push origin feature/feature-name`)
8. Open a Pull Request

## Development Setup

### Prerequisites

- Python 3.12+
- Node.js 18+
- Docker & Docker Compose
- Git

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/SentinelForge-SOC.git
cd SentinelForge-SOC

# Copy environment template
cp .env.example .env
# Edit .env with your configuration

# Install backend dependencies
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Install frontend dependencies
cd ../frontend
npm install

# Start the application
cd ..
make up
```

## Coding Standards

### Python

- Follow PEP 8 style guidelines
- Use type hints
- Write docstrings
- Write unit tests
- Run ruff linting
- Run bandit security scans

### Frontend

- Use TypeScript
- Use Tailwind CSS
- Use shadcn/ui components
- Write unit tests
- Run ESLint
- Run TypeScript type checking

### Git

- Use conventional commits
- Write meaningful commit messages
- Keep commits small and focused
- Rebase before merging

## Code Review

All pull requests require:

1. Code review by at least one maintainer
2. All tests pass
3. All security scans pass
4. Documentation updated (if applicable)
5. Changelog updated (if applicable)

## Code of Conduct

### Our Pledge

We pledge to make participation in our project a harassment-free experience for everyone, regardless of age, body size, disability, ethnicity, gender identity and expression, level of experience, education, socio-economic status, nationality, personal appearance, race, religion, or sexual identity and orientation.

### Our Standards

Examples of behavior that contributes to creating a positive environment include:

- Using welcoming and inclusive language
- Being respectful of differing viewpoints and experiences
- Gracefully accepting constructive criticism
- Focusing on what is best for the community
- Showing empathy towards other community members

Examples of unacceptable behavior include:

- The use of sexualized language or imagery
- Trolling, insulting/derogatory comments, and personal or political attacks
- Public or private harassment
- Publishing others' private information without explicit permission
- Other conduct which could reasonably be considered inappropriate in a professional setting

### Enforcement

Instances of abusive, harassing, or otherwise unacceptable behavior may be reported to the project team at adityaatmakuri@gmail.com. All complaints will be reviewed and investigated promptly and fairly.

## Attribution

This Code of Conduct is adapted from the Contributor Covenant, version 1.4, available at https://www.contributor-covenant.org/version/1/4/code-of-conduct.html
