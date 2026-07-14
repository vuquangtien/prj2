"""Authenticode signature inspection for Windows PE files.

The analysis is intentionally offline and unverified. We only extract
certificate material embedded in the PE security directory; we do not build
or validate a trust chain.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pefile
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs7


def _dt(value: datetime | None) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _fingerprint(cert: x509.Certificate, algorithm: hashes.HashAlgorithm) -> str:
    return cert.fingerprint(algorithm).hex()


def analyze(path: str | Path) -> dict:
    out = {
        "present": False,
        "status": "absent",
        "issuer_subjects": [],
        "signer_subjects": [],
        "certificates": [],
        "table_size": 0,
        "table_offset": None,
        "notes": [],
    }

    try:
        pe = pefile.PE(str(path), fast_load=True)
    except Exception as e:  # pragma: no cover - caller already handles PE parse errors
        out["notes"].append(str(e))
        return out

    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    except Exception:
        pe.close()
        return out

    table_offset = int(getattr(sec_dir, "VirtualAddress", 0) or 0)
    table_size = int(getattr(sec_dir, "Size", 0) or 0)
    out["table_offset"] = table_offset or None
    out["table_size"] = table_size

    if not table_offset or not table_size:
        pe.close()
        return out

    out["present"] = True
    out["status"] = "present_unverified"
    out["notes"].append("Authenticode certificate table present but trust chain not validated.")

    try:
        with open(path, "rb") as f:
            f.seek(table_offset)
            blob = f.read(table_size)
    except OSError as e:
        out["status"] = "read_error"
        out["notes"].append(str(e))
        pe.close()
        return out

    pos = 0
    while pos + 8 <= len(blob):
        dw_length = int.from_bytes(blob[pos:pos + 4], "little")
        if dw_length < 8:
            break
        cert_bytes = blob[pos + 8: pos + dw_length]
        try:
            certs = pkcs7.load_der_pkcs7_certificates(cert_bytes)
        except Exception as e:
            out["notes"].append(f"PKCS7 parse error: {e}")
            certs = []

        for cert in certs:
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            out["signer_subjects"].append(subject)
            out["issuer_subjects"].append(issuer)
            out["certificates"].append({
                "subject": subject,
                "issuer": issuer,
                "serial_number": str(cert.serial_number),
                "not_valid_before": _dt(getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before),
                "not_valid_after": _dt(getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after),
                "fingerprint_sha256": _fingerprint(cert, hashes.SHA256()),
                "fingerprint_sha1": _fingerprint(cert, hashes.SHA1()),
            })

        step = ((dw_length + 7) // 8) * 8
        pos += step

    if not out["certificates"]:
        out["notes"].append("Certificate table could not be decoded into X.509 certificates.")

    pe.close()
    return out
