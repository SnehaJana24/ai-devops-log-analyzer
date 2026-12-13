![CI](https://github.com/SnehaJana24/ai-incident-log-analyzer/actions/workflows/ci.yml/badge.svg)

# AI DevOps Log Analyzer

A FastAPI service that scans logs locally (level counts, repeating errors, noisy components) and asks an AI model (Gemini, Claude or a local Ollama model) for a diagnosis: severity, timeline, root causes, fix commands, prevention advice and a failure-cascade graph. Packaged with Docker and deployable to Kubernetes.

```
browser / curl ──► Ingress ──► Service ──► Pod (FastAPI) ──► Claude API
                                             └─ /health (probes)
```

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
# optional AI provider - without one you get the local scan only (see 'AI providers')
uvicorn app.main:app --reload            # open http://localhost:8000
pytest
```

API:

```bash
curl -s localhost:8000/analyze -H 'Content-Type: application/json' \
  -d '{"logs":"2026-12-06T08:04:02Z ERROR [api] connection refused","context":"Kubernetes"}'
```

## Docker

```bash
docker build -t log-analyzer:0.1.0 .
docker run --rm -p 8000:8000 -e GEMINI_API_KEY log-analyzer:0.1.0
```

## Kubernetes (kind)

```bash
kind create cluster --name logs
kind load docker-image log-analyzer:0.1.0 --name logs

kubectl apply -f k8s/namespace.yaml
# optional - without this secret the app runs in local-scan-only mode
kubectl -n log-analyzer create secret generic llm-api-keys \
  --from-literal=GEMINI_API_KEY="$GEMINI_API_KEY"
kubectl apply -f k8s/deployment.yaml -f k8s/service.yaml

kubectl -n log-analyzer get pods
kubectl -n log-analyzer port-forward svc/log-analyzer 8080:80   # http://localhost:8080
```

Optional: `k8s/ingress.yaml` needs an NGINX ingress controller; `k8s/hpa.yaml` needs metrics-server.

## AI providers

Pick one (or none, for local-scan-only). PowerShell examples:

```powershell
# Google Gemini (free tier with rate limits): key from https://aistudio.google.com
$env:GEMINI_API_KEY="your-key"

# Local Ollama (no key; install Ollama, then: ollama pull llama3.2)
$env:LLM_PROVIDER="ollama"

# Anthropic Claude (prepaid credits)
$env:ANTHROPIC_API_KEY="your-key"
```

Then start the app. The page shows which provider answered. Inside Docker/Kubernetes, `localhost` is the container, so point `OLLAMA_URL` at the host instead (for Docker Desktop: `http://host.docker.internal:11434`).

## Config

| Variable                      | Default                               | Purpose                                                                                         |
| ----------------------------- | ------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `LLM_PROVIDER`                | auto                                  | `gemini`, `anthropic` or `ollama`. Auto-picks Anthropic, then Gemini, based on which key is set |
| `GEMINI_API_KEY`              | –                                     | Google AI Studio key (has a free tier)                                                          |
| `GEMINI_MODEL`                | `gemini-2.5-flash`                    | Check model names in AI Studio if you get a 404                                                 |
| `ANTHROPIC_API_KEY`           | –                                     | Claude API key (paid)                                                                           |
| `ANTHROPIC_MODEL`             | `claude-sonnet-5-5`                   | Claude model                                                                                    |
| `OLLAMA_URL` / `OLLAMA_MODEL` | `http://localhost:11434` / `llama3.2` | Local model via Ollama                                                                          |
| `MAX_LOG_CHARS`               | `12000`                               | Max log size sent to the model                                                                  |
| `REDACT_LOGS`                 | `true`                                | Mask secrets/emails before logs go to the model                                                 |

## Secret redaction

Before logs are sent to Claude, `app/redact.py` masks bearer/basic tokens, JWTs, AWS keys, `sk-` API keys, GitHub tokens, private key blocks, credentials inside URLs, `password=`/`token=`-style values and email addresses. The response includes a `redactions` count per rule. This is pattern-based, so still review logs that may contain other sensitive data.

## CI

`.github/workflows/ci.yml` runs on every push and PR: lint (ruff) + tests, Docker build with a container smoke test, and Kubernetes manifest validation (kubeconform).

## Ideas to extend

- Push the image to a registry (GHCR) from CI on tags
- Helm chart or Kustomize overlays (dev/prod)
- Prometheus `/metrics` and a Grafana dashboard
- Rate limiting and auth in front of `/analyze`
