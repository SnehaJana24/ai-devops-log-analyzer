[![CI](https://github.com/SnehaJana24/ai-incident-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/SnehaJana24/ai-incident-log-analyzer/actions)

# AI DevOps Log Analyzer

Paste logs from Kubernetes, Docker or any service and get a root-cause diagnosis: severity, timeline, likely causes with evidence, suggested fixes and a failure-cascade graph. Secrets are masked before anything is sent to an AI model.

![Log scan](docs/screenshot-scan.png)
![AI diagnosis](docs/screenshot-diagnosis.png)

## What it does

1. **Scans locally**: counts log levels, groups repeating errors (ignoring changing IPs and numbers) and finds the noisiest services. This works with no API key.
2. **Masks secrets**: tokens, passwords, API keys and emails are redacted before logs leave the server.
3. **Asks an AI model** (Gemini, Claude or a local Ollama model) for a structured diagnosis, returned as JSON so the page can render it.

## Architecture

```mermaid
flowchart LR
  B[Browser] --> A[FastAPI /analyze]
  A --> S[Local scan]
  A --> R[Redact secrets]
  R --> L{LLM provider}
  L --> G[Gemini]
  L --> C[Claude]
  L --> O[Ollama]
```

CI runs on every push:

```mermaid
flowchart LR
  P[Push] --> T[Lint and tests]
  T --> D[Docker build and smoke test]
  D --> V[Trivy vulnerability scan]
  P --> K[Kubernetes manifest validation]
```

## What this project demonstrates

- **Docker:** non-root user, health check, patched base image
- **Kubernetes:** Deployment, Service, probes, resource limits, Secrets, read-only root filesystem, dropped capabilities
- **CI:** lint, tests, container smoke test, Trivy image scan that fails the build on HIGH findings, manifest validation
- **Security:** secret redaction with tests that check secrets never reach the model
- **Testing:** unit tests plus API tests with the AI providers mocked

## Design decisions

- **Redact before sending.** Logs often contain tokens and passwords, so masking happens on the server before any provider is called.
- **Works without an API key.** The local scan runs on its own. The AI step turns on only when a provider is configured.
- **Provider-agnostic.** Gemini has a free tier, Claude is paid, and Ollama runs locally. One setting switches between them.
- **Security gate in CI.** Trivy blocks HIGH and CRITICAL findings that already have a fix. It caught vulnerable Starlette and Debian packages, which were fixed by upgrading FastAPI and patching the base image.
- **Optional Kubernetes Secret.** Pods start without a key and fall back to the local scan.

## Run it

**Locally (Windows PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest -q
$env:GEMINI_API_KEY="your-key"
$env:GEMINI_MODEL="gemini-3.5-flash-lite"
python -m uvicorn app.main:app --reload --port 8001
```

Open http://localhost:8001. Without a key you get the local scan only.

**Docker**

```powershell
docker build -t log-analyzer:0.1.0 .
docker run --rm -p 8001:8000 -e GEMINI_API_KEY -e GEMINI_MODEL log-analyzer:0.1.0
```

**Kubernetes (Minikube)**

```powershell
minikube start
minikube image load log-analyzer:0.1.0
kubectl apply -f k8s/namespace.yaml
kubectl -n log-analyzer create secret generic llm-api-keys "--from-literal=GEMINI_API_KEY=$env:GEMINI_API_KEY"
kubectl apply -f k8s/deployment.yaml -f k8s/service.yaml
kubectl -n log-analyzer set env deployment/log-analyzer GEMINI_MODEL=gemini-3.5-flash-lite
kubectl -n log-analyzer port-forward svc/log-analyzer 8080:80
```

Open http://localhost:8080.

## Configuration

| Variable                               | Purpose                                                                                           |
| -------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `LLM_PROVIDER`                         | `gemini`, `anthropic` or `ollama`. If unset, the provider is chosen from whichever API key is set |
| `GEMINI_API_KEY`, `GEMINI_MODEL`       | Google Gemini (has a free tier). Check model names in Google AI Studio                            |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` | Claude (paid)                                                                                     |
| `OLLAMA_URL`, `OLLAMA_MODEL`           | Local models through Ollama                                                                       |
| `REDACT_LOGS`                          | `true` by default. Masks secrets before the AI call                                               |

## Supported log formats

Plain text such as `2026-12-06T08:04:02Z ERROR [api] ...` and JSON lines from structured loggers. For JSON, the level, service and message are read from common field names. Text and JSON lines can be mixed.

## Limitations

- AI diagnoses are hypotheses. Check suggested commands against your own cluster before running them.
- Secret redaction is pattern-based and will not catch every possible secret.
- Free-tier AI providers have rate limits.
