"""Aggregate corpus.json into tables and figures for the thesis."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
FIG = ROOT / "figures"
FIG.mkdir(exist_ok=True)

# Match thesis template — Times-like font, modest sizes.
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 11,
    "axes.titlesize": 12,
    "axes.labelsize": 11,
    "legend.fontsize": 10,
    "figure.dpi": 130,
    "savefig.dpi": 200,
    "savefig.bbox": "tight",
})

VERDICT_ORDER = ["Clean", "Low risk", "Suspicious", "Likely malicious", "Malicious"]
VERDICT_COLOURS = {
    "Clean":            "#34d399",
    "Low risk":         "#86efac",
    "Suspicious":       "#facc15",
    "Likely malicious": "#fb923c",
    "Malicious":        "#ef4444",
}
CATEGORY_PRETTY = {
    "clean_baseline":  "Clean baseline (Wine DLLs)",
    "installers":      "Real-world installers",
    "ctf_crackme":     "CTF / crackme",
    "test_signature":  "EICAR test signature",
    "repo_samples":    "Repo samples",
}


def load() -> list[dict]:
    return json.loads((RESULTS / "corpus.json").read_text())


# ---------------------------------------------------------------------------
def fig_score_distribution(data: list[dict]) -> Path:
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    scores = [r["score"] for r in data]
    bins = np.arange(0, 105, 5)
    ax.hist(scores, bins=bins, color="#6366f1", edgecolor="white", alpha=0.85)
    ax.set_xlabel("Confidence score (0–100)")
    ax.set_ylabel("Number of files")
    ax.set_title("Score distribution across the 112-file corpus")
    ax.set_xticks(np.arange(0, 101, 10))
    # Verdict-band shading
    bands = [(0, 20, "#34d399"), (20, 45, "#86efac"), (45, 70, "#facc15"),
             (70, 90, "#fb923c"), (90, 101, "#ef4444")]
    for lo, hi, c in bands:
        ax.axvspan(lo, hi, alpha=0.07, color=c, zorder=0)
    for x in (20, 45, 70, 90):
        ax.axvline(x, color="#9ca3af", linestyle="--", linewidth=0.7)
    ax.grid(axis="y", alpha=0.3)
    out = FIG / "score_distribution.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig_verdict_by_category(data: list[dict]) -> Path:
    cats = sorted({r["_category"] for r in data},
                  key=lambda c: list(CATEGORY_PRETTY).index(c))
    counts = {c: Counter() for c in cats}
    for r in data:
        counts[r["_category"]][r["verdict"]] += 1

    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    bottoms = np.zeros(len(cats))
    x = np.arange(len(cats))
    for v in VERDICT_ORDER:
        vals = np.array([counts[c].get(v, 0) for c in cats])
        ax.bar(x, vals, bottom=bottoms, label=v,
               color=VERDICT_COLOURS[v], edgecolor="white", linewidth=0.5)
        bottoms += vals
    ax.set_xticks(x)
    ax.set_xticklabels([CATEGORY_PRETTY[c] for c in cats], rotation=18, ha="right")
    ax.set_ylabel("Number of files")
    ax.set_title("Verdict breakdown by sample category")
    ax.legend(loc="upper right", framealpha=0.95, ncol=1)
    ax.grid(axis="y", alpha=0.3)
    out = FIG / "verdict_by_category.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig_factor_contribution(data: list[dict]) -> Path:
    """Total weight contributed per category-of-factor, summed over the corpus."""
    totals: Counter = Counter()
    counts_per_file: Counter = Counter()
    for r in data:
        seen = set()
        for f in r["factors"]:
            cat = f["category"]
            totals[cat] += f["weight"]
            seen.add(cat)
        for cat in seen:
            counts_per_file[cat] += 1

    cats = sorted(totals.keys(), key=lambda c: totals[c], reverse=True)
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    y = np.arange(len(cats))
    weights = [totals[c] for c in cats]
    files_hit = [counts_per_file[c] for c in cats]
    ax.barh(y, weights, color="#6366f1", edgecolor="white")
    ax.set_yticks(y)
    ax.set_yticklabels(cats)
    ax.invert_yaxis()
    ax.set_xlabel("Total weight contributed across corpus")
    ax.set_title("Detection signal contribution by category")
    for i, (w, n) in enumerate(zip(weights, files_hit)):
        ax.text(w + 5, i, f"{w} pts · {n} files", va="center", fontsize=9)
    ax.set_xlim(0, max(weights) * 1.35)
    ax.grid(axis="x", alpha=0.3)
    out = FIG / "factor_contribution.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig_api_group_freq(data: list[dict]) -> Path:
    """How often each suspicious-API group was triggered."""
    freq: Counter = Counter()
    for r in data:
        for group in (r["pe"].get("suspicious_apis") or {}):
            freq[group] += 1

    groups = sorted(freq.keys(), key=lambda g: freq[g], reverse=True)
    if not groups:
        return None
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    y = np.arange(len(groups))
    vals = [freq[g] for g in groups]
    ax.barh(y, vals, color="#a855f7", edgecolor="white")
    ax.set_yticks(y)
    ax.set_yticklabels([g.replace("_", " ").title() for g in groups])
    ax.invert_yaxis()
    ax.set_xlabel("Number of files where the group fired")
    ax.set_title("Suspicious-API group hit frequency")
    for i, v in enumerate(vals):
        ax.text(v + 0.3, i, str(v), va="center", fontsize=9)
    ax.set_xlim(0, max(vals) * 1.18)
    ax.grid(axis="x", alpha=0.3)
    out = FIG / "api_group_freq.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig_yara_rule_freq(data: list[dict]) -> Path | None:
    freq: Counter = Counter()
    for r in data:
        for m in r["yara"]:
            freq[m["rule"]] += 1
    if not freq:
        return None
    rules = sorted(freq.keys(), key=lambda x: freq[x], reverse=True)
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    y = np.arange(len(rules))
    vals = [freq[r] for r in rules]
    ax.barh(y, vals, color="#0ea5e9", edgecolor="white")
    ax.set_yticks(y)
    ax.set_yticklabels(rules)
    ax.invert_yaxis()
    ax.set_xlabel("Number of files matched")
    ax.set_title("YARA rule hit frequency")
    for i, v in enumerate(vals):
        ax.text(v + 0.2, i, str(v), va="center", fontsize=9)
    ax.set_xlim(0, max(vals) * 1.2)
    ax.grid(axis="x", alpha=0.3)
    out = FIG / "yara_rule_freq.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig_scan_time_vs_size(data: list[dict]) -> Path:
    sizes = np.array([r["file"]["size"] / 1024 for r in data])
    times = np.array([r["duration_ms"] for r in data])
    cats = [r["_category"] for r in data]

    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    colours = {c: col for c, col in zip(
        CATEGORY_PRETTY.keys(),
        ["#22c55e", "#6366f1", "#a855f7", "#ef4444", "#f97316"]
    )}
    for c in CATEGORY_PRETTY.keys():
        mask = np.array([cat == c for cat in cats])
        if mask.sum() == 0:
            continue
        ax.scatter(sizes[mask], times[mask], label=CATEGORY_PRETTY[c],
                   alpha=0.75, s=32, color=colours[c], edgecolor="white",
                   linewidth=0.4)
    ax.set_xscale("log")
    ax.set_xlabel("File size (KB, log scale)")
    ax.set_ylabel("Scan time (ms)")
    ax.set_title("Scan time vs. file size")
    ax.legend(loc="upper left", framealpha=0.95, fontsize=9)
    ax.grid(alpha=0.3)
    out = FIG / "scan_time_vs_size.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig_entropy_histogram(data: list[dict]) -> Path:
    """Distribution of per-section entropy values."""
    benign, ctf, mal = [], [], []
    for r in data:
        sect_ents = [s["entropy"] for s in r["pe"].get("sections", [])]
        if r["_category"] == "clean_baseline":
            benign.extend(sect_ents)
        elif r["_category"] == "ctf_crackme":
            ctf.extend(sect_ents)
        elif r["verdict"] == "Malicious":
            mal.extend(sect_ents)

    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    bins = np.arange(0, 8.5, 0.25)
    ax.hist(benign, bins=bins, alpha=0.55, label=f"Clean Wine DLLs (n={len(benign)})",
            color="#34d399", edgecolor="white")
    ax.hist(ctf,    bins=bins, alpha=0.55, label=f"CTF / crackme (n={len(ctf)})",
            color="#6366f1", edgecolor="white")
    if mal:
        ax.hist(mal, bins=bins, alpha=0.7, label=f"Verdict=Malicious (n={len(mal)})",
                color="#ef4444", edgecolor="white")
    ax.axvline(7.2, color="#374151", linestyle="--", linewidth=0.8,
               label="Anomaly threshold 7.2")
    ax.set_xlabel("Section entropy")
    ax.set_ylabel("Number of sections")
    ax.set_title("Section entropy distribution by category")
    ax.legend(framealpha=0.95, fontsize=9)
    ax.grid(axis="y", alpha=0.3)
    out = FIG / "entropy_histogram.png"
    fig.savefig(out)
    plt.close(fig)
    return out


# ---------------------------------------------------------------------------
# Summary stats for the report
# ---------------------------------------------------------------------------

def summarise(data: list[dict]) -> dict:
    by_cat: dict[str, list[dict]] = defaultdict(list)
    for r in data:
        by_cat[r["_category"]].append(r)

    summary = {"total": len(data), "by_category": {}}
    for c, rows in by_cat.items():
        scores = np.array([r["score"] for r in rows])
        verdicts = Counter(r["verdict"] for r in rows)
        summary["by_category"][c] = {
            "n": len(rows),
            "mean": float(scores.mean()),
            "median": float(np.median(scores)),
            "std": float(scores.std(ddof=0)),
            "min": int(scores.min()),
            "max": int(scores.max()),
            "verdicts": dict(verdicts),
        }

    # FPR / detection rate at standard thresholds.
    clean_rows  = [r for r in data if r["_category"] in ("clean_baseline", "installers", "repo_samples")]
    eicar_rows  = [r for r in data if r["_category"] == "test_signature"]
    summary["thresholds"] = {}
    for thr in (45, 70, 90):
        clean_above = sum(1 for r in clean_rows if r["score"] >= thr)
        mal_above   = sum(1 for r in eicar_rows  if r["score"] >= thr)
        summary["thresholds"][thr] = {
            "clean_n": len(clean_rows),
            "clean_above": clean_above,
            "fpr": clean_above / len(clean_rows) if clean_rows else 0.0,
            "eicar_above": mal_above,
        }

    times = np.array([r["duration_ms"] for r in data])
    sizes = np.array([r["file"]["size"] for r in data])
    summary["performance"] = {
        "mean_ms": float(times.mean()),
        "median_ms": float(np.median(times)),
        "p95_ms": float(np.percentile(times, 95)),
        "max_ms": int(times.max()),
        "total_bytes": int(sizes.sum()),
        "mean_size_kb": float(sizes.mean() / 1024),
    }

    # Factor / API / YARA top lists.
    factor_cats = Counter()
    api_groups = Counter()
    yara_rules = Counter()
    anomalies = Counter()
    for r in data:
        for f in r["factors"]:
            factor_cats[f["category"]] += 1
        for g in (r["pe"].get("suspicious_apis") or {}):
            api_groups[g] += 1
        for m in r["yara"]:
            yara_rules[m["rule"]] += 1
        for a in r["pe"].get("anomalies", []):
            anomalies[a["label"]] += 1
    summary["factor_categories"] = dict(factor_cats)
    summary["api_groups"] = dict(api_groups)
    summary["yara_rules"] = dict(yara_rules)
    summary["anomalies_top"] = dict(anomalies.most_common(10))

    # File-level details for the report's “interesting cases” table.
    notable = []
    for r in data:
        notable.append({
            "name": r["file"]["name"],
            "category": r["_category"],
            "size_kb": r["file"]["size"] / 1024,
            "verdict": r["verdict"],
            "score": r["score"],
            "top_factor": r["factors"][0]["label"] if r["factors"] else "—",
            "yara": [m["rule"] for m in r["yara"]],
            "duration_ms": r["duration_ms"],
        })
    summary["files"] = notable
    return summary


def main() -> None:
    data = load()
    print(f"Loaded {len(data)} records.")

    figs = [
        fig_score_distribution(data),
        fig_verdict_by_category(data),
        fig_factor_contribution(data),
        fig_api_group_freq(data),
        fig_yara_rule_freq(data),
        fig_scan_time_vs_size(data),
        fig_entropy_histogram(data),
    ]
    for f in figs:
        if f:
            print(f"  Wrote {f}")

    summary = summarise(data)
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"  Wrote {RESULTS / 'summary.json'}")


if __name__ == "__main__":
    main()
