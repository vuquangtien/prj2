"""Build a labelled corpus from local PE files and run Sentinel against it.

Categories:
  - clean_baseline : Wine system DLLs (large set of legitimate code)
  - installers     : real Windows installers (Python, WinRAR, Notepad++, …)
  - ctf_crackme    : CTF / crackme samples (often packed or anti-debug)
  - test_signature : EICAR test file
  - repo_samples   : files shipped in the repo's samples/ folder

Writes one JSON report per file plus a consolidated corpus.json.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner.core import Scanner  # noqa: E402

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results"
OUT.mkdir(exist_ok=True)


def collect() -> list[tuple[str, str, Path]]:
    """Return list of (category, label, path) tuples."""
    corpus: list[tuple[str, str, Path]] = []

    # Wine system DLLs — random sample of 80 for clean baseline.
    wine_dir = Path("/usr/lib/wine/x86_64-windows")
    if wine_dir.is_dir():
        wine_files = sorted(wine_dir.glob("*.dll"))
        random.seed(42)
        for p in random.sample(wine_files, min(80, len(wine_files))):
            corpus.append(("clean_baseline", "Wine system DLL", p))

    # Installers / well-known apps from Downloads
    installer_names = [
        "python-3.11.5-amd64.exe",
        "BvSshClient-Inst.exe",
        "npp.8.8.7.Installer.x64.exe",
        "winrar-x64-713vn.exe",
        "Notepad.exe",
        "VisualBoyAdvance-SDL.exe",
    ]
    for name in installer_names:
        for candidate in Path("/home/vqt/Downloads").rglob(name):
            if candidate.is_file():
                corpus.append(("installers", name, candidate))
                break

    # CTF / crackme samples — these often have anti-debug, packing, embedded
    # payloads → great stress test for heuristics.
    ctf_paths = [
        "/home/vqt/Downloads/ch15.exe",
        "/home/vqt/Downloads/WinAntiDbg0x100.exe",
        "/home/vqt/Downloads/check_key.exe",
        "/home/vqt/Downloads/go.exe",
        "/home/vqt/Downloads/reverse_or_reserve.exe",
        "/home/vqt/Downloads/Anti.exe",
        "/home/vqt/Downloads/chall.exe",
        "/home/vqt/Downloads/ImagePrc.exe",
        "/home/vqt/Downloads/Replace.exe",
        "/home/vqt/Downloads/skippy.exe",
        "/home/vqt/Downloads/DrillBabyDrill.exe",
        "/home/vqt/Downloads/Crackme1.exe",
        "/home/vqt/Downloads/tiny.exe",
        "/home/vqt/Downloads/x360ce.exe",
        "/home/vqt/Downloads/671f212f9b533b4c22bd1edd/VeryEasyCrackme.exe",
        "/home/vqt/Downloads/505de6ac-ae98-45cd-ad31-a456cd54596a/chall9.exe",
        "/home/vqt/Downloads/Easy_KeygenMe/Easy Keygen.exe",
        "/home/vqt/Downloads/Easy_UnpackMe/Easy_UnpackMe.exe",
        "/home/vqt/Downloads/2014_FLAREOn_Challenges/C1.exe",
        "/home/vqt/Downloads/Music_Player/Music_Player.exe",
        "/home/vqt/Downloads/WinAntiDbg0x300/WinAntiDbg0x300.exe",
        "/home/vqt/Downloads/Project STEM/bruterforced.exe",
        "/home/vqt/Downloads/OllyDbg_tut26/bitarts_evaluation.c.exe",
    ]
    for p_str in ctf_paths:
        p = Path(p_str)
        if p.is_file():
            corpus.append(("ctf_crackme", p.name, p))

    # EICAR — generate it ourselves to avoid checking a malware file in.
    eicar_path = ROOT / "_eicar.com"
    eicar_path.write_bytes(
        rb'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    )
    corpus.append(("test_signature", "EICAR", eicar_path))

    # Repo samples
    for name in ("notepad.exe", "test.exe"):
        p = Path("/home/vqt/prj2/samples") / name
        if p.is_file():
            corpus.append(("repo_samples", name, p))

    return corpus


def main() -> None:
    corpus = collect()
    print(f"Corpus size: {len(corpus)} files")

    scanner = Scanner()
    print(f"YARA compiled: {scanner.yara_error is None}")
    print(f"Hash DB entries: {scanner.hash_db_size}")

    consolidated: list[dict] = []
    for i, (category, label, path) in enumerate(corpus, 1):
        try:
            result = scanner.scan(path)
            row = result.to_dict()
            row["_category"] = category
            row["_label"] = label
            row["_source_path"] = str(path)
            consolidated.append(row)
            print(f"  [{i:3}/{len(corpus)}] {category:18} "
                  f"{path.name:50} verdict={result.verdict:18} score={result.score:3}")
        except Exception as e:
            print(f"  [{i:3}/{len(corpus)}] FAILED {path}: {e}")

    out_file = OUT / "corpus.json"
    out_file.write_text(json.dumps(consolidated, indent=2, ensure_ascii=False))
    print(f"\nWrote {len(consolidated)} records to {out_file}")


if __name__ == "__main__":
    main()
