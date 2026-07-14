"""Render report figures from a completed DikeDataset benchmark run."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402


def _percent(value: float | None) -> float:
    return 100.0 * float(value or 0.0)


def render(metrics_path: Path, output_dir: Path) -> list[Path]:
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    output_dir.mkdir(parents=True, exist_ok=True)
    primary = metrics["sentinel_full"]["70"]

    matrix = np.array([
        [primary["tn"], primary["fp"]],
        [primary["fn"], primary["tp"]],
    ])
    fig, axis = plt.subplots(figsize=(6.6, 5.2))
    image = axis.imshow(matrix, cmap="Blues", vmin=0, vmax=max(1, int(matrix.max())))
    for row in range(2):
        for column in range(2):
            value = int(matrix[row, column])
            axis.text(
                column,
                row,
                str(value),
                ha="center",
                va="center",
                fontsize=20,
                fontweight="bold",
                color="white" if value > matrix.max() / 2 else "#172033",
            )
    axis.set_xticks([0, 1], labels=["Predicted benign", "Predicted malware"])
    axis.set_yticks([0, 1], labels=["Actual benign", "Actual malware"])
    axis.set_title("Sentinel at score threshold 70")
    axis.set_xlabel(
        f"Balanced DikeDataset PE pilot (n={primary['n']}); "
        f"F1={_percent(primary['f1']):.1f}%"
    )
    fig.colorbar(image, ax=axis, fraction=0.046, pad=0.04, label="Sample count")
    fig.tight_layout()
    confusion_path = output_dir / "dike_pilot_confusion_matrix.png"
    fig.savefig(confusion_path, dpi=220, bbox_inches="tight")
    plt.close(fig)

    thresholds = [45, 70, 90]
    rows = [metrics["sentinel_full"][str(threshold)] for threshold in thresholds]
    fig, axis = plt.subplots(figsize=(8.8, 5.0))
    axis.plot(thresholds, [_percent(row["recall"]) for row in rows], marker="o", lw=2.2,
              label="Malware recall")
    axis.plot(thresholds, [_percent(row["specificity"]) for row in rows], marker="s", lw=2.2,
              label="Benign specificity")
    axis.plot(thresholds, [_percent(row["f1"]) for row in rows], marker="^", lw=2.2,
              label="F1 score")
    axis.axvline(70, color="#667085", linestyle="--", lw=1.2, label="Primary threshold")
    axis.set_xticks(thresholds)
    axis.set_ylim(0, 103)
    axis.set_xlabel("Sentinel score threshold")
    axis.set_ylabel("Metric (%)")
    axis.set_title("Threshold sensitivity on the balanced DikeDataset PE pilot")
    axis.grid(axis="y", alpha=0.25)
    axis.legend(loc="lower left", ncol=2)
    fig.tight_layout()
    thresholds_path = output_dir / "dike_pilot_thresholds.png"
    fig.savefig(thresholds_path, dpi=220, bbox_inches="tight")
    plt.close(fig)
    return [confusion_path, thresholds_path]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metrics", type=Path)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    for path in render(args.metrics, args.output_dir):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
