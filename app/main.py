"""AI DevOps Log Analyzer - FastAPI service."""
import json
import os
import re
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app import llm
from app.redact import redact

MAX_CHARS = int(os.getenv("MAX_LOG_CHARS", "12000"))
REDACT = os.getenv("REDACT_LOGS", "true").lower() != "false"
STATIC = Path(__file__).parent / "static"

app = FastAPI(title="AI DevOps Log Analyzer", version="0.1.0")

LEVELS = ["FATAL", "ERROR", "WARN", "INFO", "DEBUG"]
_LEVEL_RES = [
    ("FATAL", re.compile(r"\b(FATAL|CRITICAL|PANIC)\b", re.I)),
    ("ERROR", re.compile(r"\b(ERROR|ERR|EXCEPTION|FAILED)\b", re.I)),
    ("WARN", re.compile(r"\b(WARN|WARNING)\b", re.I)),
    ("DEBUG", re.compile(r"\b(DEBUG|TRACE)\b", re.I)),
    ("INFO", re.compile(r"\bINFO\b", re.I)),
]
_TS = re.compile(r"^\S*\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*\s*")
_COMP = re.compile(r"\[([^\]]+)\]")

PROMPT = """You are a senior SRE. Analyze these __CONTEXT__ logs. Respond ONLY with JSON (no markdown fences) of this shape:
{"severity":"critical|high|medium|low|healthy","summary":"2-3 sentences","timeline":["short ordered events"],"root_causes":[{"title":"","confidence":"high|medium|low","explanation":"","evidence":"1-3 exact log lines"}],"fixes":[{"title":"","details":"","command":"optional shell/kubectl command or config snippet"}],"prevention":["monitoring/alerting/config advice"],"cascade":{"nodes":[{"id":"short component name","status":"failing|degraded|ok"}],"edges":[{"from":"cause component","to":"impacted component","label":"short reason"}]}}
Distinguish root causes from symptoms. Be specific; do not invent facts not supported by the logs.

LOGS:
__LOGS__"""


class AnalyzeRequest(BaseModel):
    logs: str = Field(min_length=1, max_length=500_000)
    context: str = Field(default="Kubernetes", max_length=60)


def level_of(line: str):
    for name, rx in _LEVEL_RES:
        if rx.search(line):
            return name
    return None


def normalize(line: str) -> str:
    line = _TS.sub("", line)
    line = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27}\b", "<id>", line, flags=re.I)
    line = re.sub(r"\b0x[0-9a-f]+\b", "<hex>", line, flags=re.I)
    line = re.sub(r"\b\d+(?:\.\d+){3}(?::\d+)?\b", "<ip>", line)
    line = re.sub(r"\b\d+(?:ms|s|Mi|MB)?\b", "<n>", line)
    return line[:140]


_LEVEL_ALIASES = {
    "FATAL": "FATAL", "CRITICAL": "FATAL", "PANIC": "FATAL", "EMERG": "FATAL", "EMERGENCY": "FATAL", "ALERT": "FATAL",
    "ERROR": "ERROR", "ERR": "ERROR", "SEVERE": "ERROR",
    "WARN": "WARN", "WARNING": "WARN",
    "INFO": "INFO", "NOTICE": "INFO",
    "DEBUG": "DEBUG", "TRACE": "DEBUG",
}
_NUMERIC_LEVELS = {10: "DEBUG", 20: "DEBUG", 30: "INFO", 40: "WARN", 50: "ERROR", 60: "FATAL"}  # pino/bunyan
_LEVEL_KEYS = ("level", "severity", "lvl", "levelname", "loglevel", "log_level")
_COMP_KEYS = ("service", "service_name", "app", "component", "container_name", "container", "logger", "name")
_MSG_KEYS = ("message", "msg", "error", "err", "log", "event")


def _pick(obj: dict, keys) -> object:
    """First non-empty scalar for any of `keys`: top level first, then one level of nesting."""
    levels = [{str(k).lower(): v for k, v in obj.items()}]
    levels += [{str(k).lower(): x for k, x in v.items()} for v in levels[0].values() if isinstance(v, dict)]
    for scope in levels:
        for k in keys:
            v = scope.get(k)
            if v not in (None, "") and not isinstance(v, (dict, list)):
                return v
    return None


def _norm_level(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) or str(value).strip().isdigit():
        return _NUMERIC_LEVELS.get(int(value))
    return _LEVEL_ALIASES.get(str(value).strip().upper())


def parse_line(line: str) -> dict:
    """Understand one log line: JSON objects (structured logs) or plain text."""
    s = line.strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            msg = _pick(obj, _MSG_KEYS)
            msg = s if msg is None else str(msg)
            comp = _pick(obj, _COMP_KEYS)
            return {
                "level": _norm_level(_pick(obj, _LEVEL_KEYS)) or level_of(msg),
                "component": re.sub(r"-[0-9a-f]{8,}(-[a-z0-9]+)?$", "", str(comp)) if comp else None,
                "message": msg,
                "json": True,
            }
    m = _COMP.search(line)
    return {
        "level": level_of(line),
        "component": re.sub(r"-[0-9a-f]{4,}.*$", "", m.group(1)) if m else None,
        "message": line,
        "json": False,
    }


def scan(text: str) -> dict:
    """Fast local stats: level counts, repeating problems, noisiest components."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    counts, groups, comps = Counter(), Counter(), Counter()
    for line in lines:
        pl = parse_line(line)
        lv = pl["level"]
        if lv:
            counts[lv] += 1
        if lv in ("FATAL", "ERROR", "WARN"):
            pattern = normalize(pl["message"] if pl["json"] else line)
            if pl["json"] and pl["component"]:
                pattern = f"{pl['component']}: {pattern}"
            groups[(lv, pattern)] += 1
            if pl["component"]:
                comps[pl["component"]] += 1
    return {
        "total": len(lines),
        "counts": {lv: counts.get(lv, 0) for lv in LEVELS},
        "top_patterns": [{"level": lv, "pattern": p, "count": n} for (lv, p), n in groups.most_common(8)],
        "components": [{"name": n, "count": c} for n, c in comps.most_common(6)],
    }


def trim_logs(text: str, max_chars: int = MAX_CHARS) -> str:
    """Keep head, tail and every warning/error line when logs are too long."""
    if len(text) <= max_chars:
        return text
    lines = [ln for ln in text.splitlines() if ln.strip()]
    important = [ln for ln in lines if parse_line(ln)["level"] in ("FATAL", "ERROR", "WARN")]
    out = "\n".join(dict.fromkeys(lines[:30] + important + lines[-60:]))
    return out[:max_chars] + ("\n...[truncated]" if len(out) > max_chars else "")


def extract_json(text: str) -> dict:
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in model reply")
    return json.loads(text[start : end + 1])


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    result = {"scan": scan(req.logs), "diagnosis": None}
    try:
        provider = llm.pick_provider()
    except llm.LLMError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if provider is None:
        result["warning"] = (
            "No AI provider configured (set GEMINI_API_KEY or ANTHROPIC_API_KEY, "
            "or LLM_PROVIDER=ollama); returning local scan only."
        )
        return result
    logs, found = redact(req.logs) if REDACT else (req.logs, {})
    result["redactions"] = found
    result["provider"] = provider
    prompt = PROMPT.replace("__CONTEXT__", req.context).replace("__LOGS__", trim_logs(logs))
    try:
        text = llm.complete(provider, prompt)
    except llm.LLMError as e:
        raise HTTPException(status_code=502, detail=str(e))
    try:
        result["diagnosis"] = extract_json(text)
    except ValueError:
        raise HTTPException(status_code=502, detail="Model did not return valid JSON")
    return result
