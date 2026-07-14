"""Markdown / HTML report rendering for scanner results."""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any

from jinja2 import Template


_HTML_TEMPLATE = Template(
    """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sentinel Report</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 0; padding: 24px; background: #0b1020; color: #e8ecff; }
    .wrap { max-width: 1100px; margin: 0 auto; }
    h1, h2, h3 { margin: 0 0 12px; }
    .card { background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.12); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; border-bottom: 1px solid rgba(255,255,255,0.08); padding: 8px 10px; vertical-align: top; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    pre { white-space: pre-wrap; word-break: break-word; }
    .muted { color: #99a3c7; }
  </style>
</head>
<body>
<div class="wrap">
  <h1>Sentinel report</h1>
  <div class="card">
    <div><strong>{{ file_name }}</strong></div>
    <div class="muted">{{ verdict }} · score {{ score }}/100 · confidence {{ confidence }} · {{ duration_ms }} ms</div>
    <div>{{ summary }}</div>
  </div>
  <div class="card">
    <h2>Analysis modules</h2>
    <div class="muted">{{ module_summary }}</div>
    <table>
      <thead><tr><th>Module</th><th>Type</th><th>Status</th><th>Result</th><th>Evidence</th></tr></thead>
      <tbody>
      {% for module in modules %}
        <tr><td>{{ module.name }}</td><td>{{ module.kind }}</td><td>{{ module.status }}</td><td>{{ module.result }}{% if module.detection %}: {{ module.detection }}{% endif %}</td><td>{{ module.evidence }}</td></tr>
      {% endfor %}
      </tbody>
    </table>
    <div class="muted">{{ module_disclaimer }}</div>
  </div>
  <div class="card">
    <h2>Score breakdown</h2>
    <table>
      <thead><tr><th>Bucket</th><th>Score</th></tr></thead>
      <tbody>
      {% for k, v in breakdown.items() %}
        <tr><td>{{ k }}</td><td>{{ v }}</td></tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  <div class="card">
    <h2>Evidence</h2>
    <table>
      <thead><tr><th>Category</th><th>Label</th><th>Weight</th><th>Detail</th></tr></thead>
      <tbody>
      {% for factor in factors %}
        <tr><td>{{ factor.category }}</td><td>{{ factor.label }}</td><td>{{ factor.weight }}</td><td>{{ factor.detail }}</td></tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  <div class="card">
    <h2>Signature / reputation</h2>
    <pre>{{ signature_text }}</pre>
    <pre>{{ reputation_text }}</pre>
    <pre>{{ threat_intel_text }}</pre>
  </div>
  <div class="card">
    <h2>IOCs</h2>
    <pre>{{ iocs_text }}</pre>
  </div>
  <div class="card">
    <h2>Container analysis</h2>
    <pre>{{ container_text }}</pre>
  </div>
  <div class="card">
    <h2>Raw JSON</h2>
    <pre>{{ raw_json }}</pre>
  </div>
</div>
</body>
</html>""",
    autoescape=True,
)


def _asdict(obj: Any) -> Any:
    if is_dataclass(obj):
        return asdict(obj)
    return obj


def render_markdown(report: Any) -> str:
    data = _asdict(report)
    lines = [
        "# Sentinel report",
        "",
        f"- File: `{data['file']['name']}`",
        f"- Verdict: **{data['verdict']}**",
        f"- Score: `{data['score']}/100`",
        f"- Confidence: `{data.get('confidence', 'low')}`",
        f"- Duration: `{data.get('duration_ms', 0)} ms`",
        "",
        "## Summary",
        data.get("summary", {}).get("text", "No summary available."),
    ]
    multi_engine = data.get("multi_engine") or {}
    lines.extend([
        "",
        "## Analysis modules",
        multi_engine.get("summary", "No standardized module results available."),
    ])
    for module in multi_engine.get("modules") or []:
        lines.append(
            f"- {module.get('name', module.get('id', 'Module'))}: "
            f"{module.get('result', module.get('status', 'unknown'))} — "
            f"{module.get('detection', '')} ({module.get('evidence', '')})"
        )
    if multi_engine.get("disclaimer"):
        lines.extend(["", f"_{multi_engine['disclaimer']}_"])
    lines.extend([
        "",
        "## External reputation",
        "```json",
        json.dumps(data.get("external_reputation", {}), indent=2, ensure_ascii=False),
        "```",
    ])
    lines.extend(["", "## Score breakdown"])
    for k, v in (data.get("score_breakdown") or {}).items():
        lines.append(f"- {k}: {v}")
    lines.extend(["", "## Evidence"])
    for f in data.get("factors") or []:
        lines.append(f"- [{f['category']}] {f['label']} (+{f['weight']}): {f.get('detail', '')}")
    lines.extend([
        "",
        "## Signature",
        "```json",
        json.dumps(data.get("signature", {}), indent=2, ensure_ascii=False),
        "```",
        "",
        "## Reputation",
        "```json",
        json.dumps(data.get("reputation", {}), indent=2, ensure_ascii=False),
        "```",
        "",
        "## Threat intelligence",
        "```json",
        json.dumps(data.get("threat_intel", {}), indent=2, ensure_ascii=False),
        "```",
        "",
        "## IOCs",
        "```json",
        json.dumps(data.get("iocs", {}), indent=2, ensure_ascii=False),
        "```",
        "",
        "## Container analysis",
        "```json",
        json.dumps(data.get("container", {}), indent=2, ensure_ascii=False),
        "```",
        "",
        "## Raw JSON",
        "```json",
        json.dumps(data, indent=2, ensure_ascii=False),
        "```",
    ])
    return "\n".join(lines)


def render_html(report: Any) -> str:
    data = _asdict(report)
    multi_engine = data.get("multi_engine") or {}
    return _HTML_TEMPLATE.render(
        file_name=str(data["file"]["name"]),
        verdict=str(data["verdict"]),
        score=data["score"],
        confidence=str(data.get("confidence", "low")),
        duration_ms=data.get("duration_ms", 0),
        summary=str(data.get("summary", {}).get("text", "No summary available.")),
        module_summary=str(multi_engine.get("summary", "No standardized module results available.")),
        module_disclaimer=str(multi_engine.get("disclaimer", "")),
        modules=multi_engine.get("modules") or [],
        breakdown=data.get("score_breakdown") or {},
        factors=data.get("factors") or [],
        signature_text=json.dumps(data.get("signature", {}), indent=2, ensure_ascii=False),
        reputation_text=json.dumps(data.get("reputation", {}), indent=2, ensure_ascii=False),
        threat_intel_text=json.dumps(data.get("threat_intel", {}), indent=2, ensure_ascii=False),
        iocs_text=json.dumps(data.get("iocs", {}), indent=2, ensure_ascii=False),
        container_text=json.dumps(data.get("container", {}), indent=2, ensure_ascii=False),
        raw_json=json.dumps(data, indent=2, ensure_ascii=False),
    )


def render_report(report: Any, fmt: str) -> str:
    fmt = fmt.lower()
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    raise ValueError(f"Unsupported report format: {fmt}")
