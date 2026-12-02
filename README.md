# AI Security Agent

**An AI-assisted GitHub repository security scanner built with NestJS and React.**

Analyze GitHub repositories, detect common security risks, review dependency vulnerabilities, and generate AI-assisted remediation suggestions — all through a web dashboard and REST API.

<!-- Add project screenshots here -->
<!-- ![Dashboard](docs/images/dashboard.png) -->

## Overview

AI Security Agent is a repository analysis and security scanning application that works with public and authorized GitHub repositories.

It combines repository metadata analysis, static security checks, optional Semgrep rules, npm dependency auditing, and AI-assisted finding analysis in one workflow.

The application includes:
- A NestJS backend for GitHub integration and security scanning.
- A React dashboard for repository analysis and scan results.
- Security scan history with persisted summaries.
- Optional AI-powered root-cause analysis and fix suggestions.
- GitHub Actions workflows for CI and automated security scanning.

## Key Features

### Repository Analysis
- Analyze public and authorized GitHub repositories.
- Retrieve repository metadata and recursive file and folder paths.
- Identify likely important source files.
- Detect languages and frameworks.
- Parse root `package.json` and categorize dependencies.
- Identify package managers and manifest paths.
- Report GitHub tree truncation for very large repositories.

### Security Scanning

The scanner performs read-only checks against a selected repository branch.

| Scanner | What it checks |
|---|---|
| Secret detection | Hardcoded secrets and credential-like patterns |
| Static checks | Unsafe `eval` and `Function` patterns, unsafe command execution, and basic misconfigurations |
| Semgrep | Additional rule-based static analysis when the CLI and rules file are available |
| npm audit | Dependency vulnerabilities for projects with supported npm lockfiles |

**Important scanning boundaries**

- Pattern-based checks process up to the first 100 JavaScript/TypeScript files.
- Generated and dependency directories are excluded from project discovery.
- npm audit runs separately for each eligible project.
- Dependency auditing does not install packages or execute lifecycle scripts.
- Temporary repository workspaces are removed after scanning.
- Credential-like text in finding evidence is redacted before API responses.
- Finding evidence is excluded from persisted scan history.

These checks are intended to support security reviews, not replace a full repository-wide security assessment.

### Scanner Status Reporting

Each scanner reports one of the following statuses:

`completed` · `partial` · `skipped` · `unavailable` · `failed`

A scanner that did not run reports `findings: null`, rather than `0`. This prevents skipped or unavailable checks from being mistaken for a clean security result.

### AI-Assisted Finding Analysis

The application provides two AI-assisted endpoints:

- **Finding analysis:** Returns structured root-cause analysis for a scanner finding.
- **Fix generation:** Returns a proposed replacement for the affected file.

Source context is redacted for common credential patterns before being sent to the configured OpenAI-compatible endpoint.

Generated fixes are suggestions only: they are not automatically committed to GitHub or marked as verified.

### Security Dashboard

The React dashboard provides a UI for working with the NestJS API.

- Analyze repositories.
- Trigger security scans.
- View scan reports.
- Review recent scan history.
- Work with AI-assisted finding analysis and proposed fixes.

### Scan History

Successful scan summaries are persisted locally.

- Default location: `data/scan-history.json`
- Maximum retained records: 100
- Writes are serialized and performed atomically.
- Finding evidence is not stored in history.
- The default store is designed for a single application instance, not a multi-replica deployment.

## Architecture

```mermaid
flowchart TD
    U[User] --> UI[React Dashboard]
    UI --> API[NestJS REST API]

    API --> GH[GitHub API]
    API --> SA[Security Scanner]

    SA --> SD[Secret Detection]
    SA --> ST[Static Checks]
    SA --> SG[Semgrep - Optional]
    SA --> NA[npm audit]

    API --> AI[AI Analysis Endpoint]
    API --> SH[Scan History Store]

    GH --> API
    SD --> SA
    ST --> SA
    SG --> SA
    NA --> SA
```

## Technology Stack

| Area | Technology |
|---|---|
| Backend | NestJS, Node.js, TypeScript |
| Frontend | React, Vite |
| Repository integration | GitHub API |
| Static analysis | Custom pattern-based checks, Semgrep |
| Dependency auditing | npm audit |
| AI integration | OpenAI-compatible API |
| CI/CD | GitHub Actions |
| Testing | Jest, end-to-end tests |

## Project Structure

```text
.
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── security-scan.yml
├── client/                 # React dashboard
├── server/                 # NestJS backend source
├── data/
│   └── scan-history.json   # Default scan history location
├── .semgrep.yml
├── .env.example
└── README.md
```

## Getting Started

### Prerequisites

- Node.js and npm
- Git
- Python, if installing Semgrep using the local virtual environment
- A GitHub token for authenticated repository listing or private repository access
- OpenAI-compatible API credentials for AI-assisted features

### 1. Clone the repository

```bash
git clone https://github.com/sunnyk19/ai-security-agent.git
cd ai-security-agent
```

### 2. Install backend dependencies

```bash
npm install
```

### 3. Configure environment variables

Copy `.env.example` to `.env` and configure the required values.

```env
GITHUB_TOKEN=your_github_token
PORT=3000

TEST_REPOSITORY_OWNER=nestjs
TEST_REPOSITORY_NAME=nest

OPENAI_API_KEY=your_openai_api_key
OPENAI_MODEL=your_model
OPENAI_BASE_URL=your_openai_compatible_base_url

SCAN_HISTORY_PATH=data/scan-history.json
```

The GitHub token is required for authenticated-user repository listing and private repository access. Public repository analysis and scanning can work without credentials.

AI variables are optional unless you want to use AI-assisted analysis features.

**Security:** Keep credentials in the backend environment. Never put GitHub or OpenAI credentials in `client/.env` or expose them through `VITE_*` variables.

### 4. Start the backend

```bash
npm run start:dev
```

### 5. Start the React dashboard

Open a second terminal:

```bash
cd client
npm install
npm run dev
```

The Vite development proxy forwards `/api` requests to `http://localhost:3001` by default. Configure `API_PROXY_TARGET` in `client/.env` if your backend uses a different address.

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/repositories/test` | Analyze the configured test repository |
| `GET` | `/repositories/:owner/:repository/analyze` | Analyze a selected repository |
| `POST` | `/repositories/test/scan` | Scan the configured test repository |
| `POST` | `/repositories/:owner/:repository/scan` | Scan a selected repository |
| `GET` | `/repositories/scan-history?limit=20` | Retrieve recent scan summaries |
| `POST` | `/repositories/:owner/:repository/analyze-finding` | Generate AI-assisted finding analysis |
| `POST` | `/repositories/:owner/:repository/generate-fix` | Generate a proposed code replacement |

### Scan a repository

```http
POST /repositories/:owner/:repository/scan
Content-Type: application/json
```

An optional branch can be provided:

```json
{
  "branch": "main"
}
```

If omitted, the repository's default branch is used.

### Analyze the test repository

```http
GET /repositories/test
```

The default test repository is `nestjs/nest`. Configure `TEST_REPOSITORY_OWNER` and `TEST_REPOSITORY_NAME` to change it.

## Optional Semgrep Setup

Semgrep is optional. If the CLI or project rules file is missing, its status is reported as `unavailable`.

On Windows, a project-local virtual environment can be used:

```powershell
winget install Python.Python.3.12 --accept-source-agreements --accept-package-agreements

python -m venv .venv-semgrep

.\.venv-semgrep\Scripts\python.exe -m pip install --upgrade pip

.\.venv-semgrep\Scripts\python.exe -m pip install semgrep

.\.venv-semgrep\Scripts\semgrep.exe --version
```

The backend checks `SEMGREP_PATH`, then `.venv-semgrep\Scripts/semgrep.exe`, and finally `PATH`.

To configure a different executable, set `SEMGREP_PATH` in the backend process environment. An absolute path is recommended.

## npm Audit Requirements

npm dependency auditing requires both:
- `package.json`
- `package-lock.json` or `npm-shrinkwrap.json`

Both files must exist in the same project directory.

Projects without a supported lockfile are reported as `skipped` with `findings: null`. Commit lockfiles in npm projects to enable dependency auditing.

## GitHub Actions

Two workflows are included.

### CI Workflow

`.github/workflows/ci.yml`

Runs on pushes to `main` and pull requests targeting `main`.

It lints, builds, and tests the NestJS backend and React dashboard. Build artifacts are uploaded for downstream jobs.

### Security Scan Workflow

`.github/workflows/security-scan.yml`

Runs on:
- Pushes to `main`
- Pull requests targeting `main`
- Manual `workflow_dispatch`

The workflow installs Semgrep, builds the backend, and runs the existing scanner through `server/src/security-scan-cli.ts`.

The scan report is uploaded as an artifact. The job fails if any scanner reports a `failed` status.

**Workflow security**
- Uses the built-in `${{ secrets.GITHUB_TOKEN }}`.
- Does not require custom secrets for the repository scan.
- Does not run the security scan for forked pull requests, avoiding execution with a privileged token.
- Supports manual scans with an optional repository and branch.

To run a scan manually, open the repository's **Actions** tab, select **Security Scan**, and choose **Run workflow**.

## Testing

Backend tests:

```bash
npm run test
npm run test:e2e
npm run test:cov
```

Frontend tests:

```bash
cd client
npm run test
```

## Deployment

Build the backend from the project root:

```bash
npm run build
npm run start:prod
```

Build the frontend:

```bash
cd client
npm run build
```

Serve the generated `client/dist/` assets through a static host or reverse proxy. Configure the production reverse proxy to forward `/repositories` requests to NestJS and provide a same-origin API base or the appropriate `VITE_API_BASE_URL` at frontend build time.

Use the deployment platform's secret manager for credentials.

### Production Security Considerations

- Keep the backend `.env` out of source control.
- Store GitHub and OpenAI credentials only on the server.
- Keep scan history behind a trusted network or authenticated reverse proxy.
- The scan-history endpoint does not provide per-user application authorization.
- The default history store is local and single-instance; it is not a distributed database.
- Do not expose scan history publicly when private repositories are involved.
- Verify scanner statuses before interpreting a report as clean.

## Configuration Reference

| Variable | Purpose |
|---|---|
| `GITHUB_TOKEN` | Authenticated repository listing and private repository access |
| `PORT` | Backend port; defaults to `3000` |
| `TEST_REPOSITORY_OWNER` | Test repository owner |
| `TEST_REPOSITORY_NAME` | Test repository name |
| `OPENAI_API_KEY` | AI provider API key |
| `OPENAI_MODEL` | AI model name |
| `OPENAI_BASE_URL` | Optional OpenAI-compatible API base URL |
| `SCAN_HISTORY_PATH` | Server-side scan history file path |
| `SEMGREP_PATH` | Optional Semgrep executable path |
| `API_PROXY_TARGET` | Frontend development proxy target |

## Current Limitations

- Pattern-based secret and static checks cover only the selected JavaScript/TypeScript files, up to the first 100.
- Semgrep is optional and depends on local CLI and rules availability.
- npm audit requires a supported lockfile.
- GitHub may truncate recursive trees for very large repositories.
- Scan history is a local, single-instance store.
- Scan endpoints and scan history do not provide per-user application authorization.
- AI-generated fixes are proposals and are not automatically committed or verified.

## Contributing

Contributions, bug reports, and feature suggestions are welcome.

1. Fork the repository.
2. Create a feature branch.
3. Make your changes and add or update tests.
4. Run the relevant test and lint commands.
5. Open a pull request with a clear description of the change.

## License

This project uses the license specified in the repository's `LICENSE` file.

---

**Built by [Sunny Kalaskar](https://github.com/sunnyk19)**

[GitHub Repository](https://github.com/sunnyk19/ai-security-agent)
