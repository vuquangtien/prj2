"""PE static analysis: headers, sections, imports, exports, resources, overlay,
TLS callbacks, packer detection, suspicious-API categorisation."""

from __future__ import annotations

import math
import os
import re
from datetime import datetime, timezone
from typing import Optional

import pefile


# Suspicious Windows APIs grouped by behaviour. Each group has a weight used by
# the scoring engine.
API_GROUPS: dict[str, dict] = {
    "code_injection": {
        "weight": 18,
        "label": "Code injection",
        "apis": {
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
            "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
            "SetWindowsHookExA", "SetWindowsHookExW", "NtMapViewOfSection",
            "ZwMapViewOfSection", "NtUnmapViewOfSection", "NtWriteVirtualMemory",
        },
    },
    "process_manipulation": {
        "weight": 12,
        "label": "Process manipulation",
        "apis": {
            "OpenProcess", "TerminateProcess", "CreateToolhelp32Snapshot",
            "Process32First", "Process32Next", "EnumProcesses",
            "DebugActiveProcess", "NtSuspendProcess", "NtResumeProcess",
        },
    },
    "persistence": {
        "weight": 14,
        "label": "Persistence",
        "apis": {
            "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
            "RegCreateKeyExW", "CreateServiceA", "CreateServiceW",
            "StartServiceA", "StartServiceW", "SetServiceStatus",
            "ChangeServiceConfigA", "ChangeServiceConfigW",
        },
    },
    "anti_analysis": {
        "weight": 14,
        "label": "Anti-debug / anti-VM",
        "apis": {
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess", "OutputDebugStringA",
            "GetTickCount", "QueryPerformanceCounter", "Sleep",
            "NtSetInformationThread", "NtQuerySystemInformation",
            "ZwQueryInformationProcess",
        },
    },
    "network": {
        "weight": 10,
        "label": "Network / C2",
        "apis": {
            "InternetOpenA", "InternetOpenW", "InternetConnectA",
            "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW",
            "HttpSendRequestA", "HttpSendRequestW", "InternetReadFile",
            "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
            "WSAStartup", "WSAConnect", "connect", "send", "recv",
            "URLDownloadToFileA", "URLDownloadToFileW",
        },
    },
    "credential_theft": {
        "weight": 16,
        "label": "Credential theft",
        "apis": {
            "GetKeyState", "GetAsyncKeyState", "GetForegroundWindow",
            "AttachThreadInput", "CredEnumerateA", "CredEnumerateW",
            "CryptUnprotectData", "LsaEnumerateLogonSessions",
            "SamConnect", "NetUserEnum",
        },
    },
    "crypto": {
        "weight": 8,
        "label": "Cryptography",
        "apis": {
            "CryptEncrypt", "CryptDecrypt", "CryptGenKey",
            "CryptAcquireContextA", "CryptAcquireContextW",
            "BCryptEncrypt", "BCryptDecrypt",
        },
    },
    "dynamic_loading": {
        "weight": 6,
        "label": "Dynamic resolution",
        "apis": {
            "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
            "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
        },
    },
    "filesystem": {
        "weight": 4,
        "label": "Filesystem",
        "apis": {
            "CreateFileA", "CreateFileW", "WriteFile", "DeleteFileA",
            "DeleteFileW", "MoveFileA", "MoveFileW", "FindFirstFileA",
            "FindFirstFileW", "SetFileAttributesA", "SetFileAttributesW",
        },
    },
}

PACKER_SECTION_HINTS: dict[str, str] = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", ".UPX0": "UPX", ".UPX1": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".themida": "Themida", ".winlice": "Themida",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".petite": "Petite",
    ".nsp0": "NsPack", ".nsp1": "NsPack",
    ".pec1": "PECompact", ".pec2": "PECompact",
    ".enigma1": "Enigma", ".enigma2": "Enigma",
    ".y0da": "Yoda's Crypter",
    ".boom": "BoomCrypt",
}

SUBSYSTEM_NAMES = {
    1: "Native", 2: "Windows GUI", 3: "Windows CUI", 5: "OS/2 CUI",
    7: "POSIX CUI", 9: "Windows CE GUI", 10: "EFI Application",
    11: "EFI Boot Service Driver", 12: "EFI Runtime Driver", 13: "EFI ROM",
    14: "Xbox", 16: "Windows Boot Application",
}

MACHINE_NAMES = {
    0x014c: "x86 (i386)", 0x8664: "x64 (AMD64)", 0x01c0: "ARM",
    0xaa64: "ARM64", 0x0200: "IA64",
}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    h = 0.0
    for c in freq:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def _decode(name: bytes) -> str:
    return name.decode("utf-8", errors="replace").rstrip("\x00")


def _is_printable_section_name(name: str) -> bool:
    return bool(name) and all(0x20 <= ord(c) < 0x7F for c in name)


def analyze(path: str) -> dict:
    """Analyse a Windows PE file and return a structured findings dict.

    The returned dict always carries an ``is_pe`` flag plus an ``error``
    message when parsing failed; callers should treat ``is_pe == False`` as
    "not a Windows executable" rather than as a hard error.
    """

    out: dict = {
        "is_pe": False, "error": None,
        "headers": {}, "sections": [], "imports": [], "exports": [],
        "delay_imports": [], "resources": [], "overlay": None, "tls_callbacks": [],
        "suspicious_apis": {},          # group_key -> list[str]
        "packer": None, "imphash": None,
        "anomalies": [],                # list[dict(severity,label,detail)]
        "checksum": {}, "entry_point_section": None, "data_directories": [],
    }

    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError as e:
        out["error"] = f"Not a valid PE file: {e}"
        return out
    except Exception as e:  # pragma: no cover
        out["error"] = f"PE parse failed: {e}"
        return out

    out["is_pe"] = True

    # ---- Headers -----------------------------------------------------------
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    timestamp = int(fh.TimeDateStamp)
    iso_ts: Optional[str]
    try:
        iso_ts = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OSError, ValueError, OverflowError):
        iso_ts = None
    out["headers"] = {
        "machine": MACHINE_NAMES.get(fh.Machine, hex(fh.Machine)),
        "machine_raw": fh.Machine,
        "subsystem": SUBSYSTEM_NAMES.get(oh.Subsystem, str(oh.Subsystem)),
        "compile_timestamp": timestamp,
        "compile_time_iso": iso_ts,
        "image_base": hex(oh.ImageBase),
        "entry_point": hex(oh.AddressOfEntryPoint),
        "size_of_code": oh.SizeOfCode,
        "size_of_image": oh.SizeOfImage,
        "characteristics": fh.Characteristics,
        "dll": bool(fh.Characteristics & 0x2000),
        "is_dotnet": bool(
            len(oh.DATA_DIRECTORY) > 14
            and oh.DATA_DIRECTORY[14].VirtualAddress != 0
        ),
        "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
    }

    try:
        reported_checksum = int(getattr(oh, "CheckSum", 0))
        generated_checksum = int(pe.generate_checksum())
        out["checksum"] = {
            "reported": reported_checksum,
            "generated": generated_checksum,
            "valid": reported_checksum == generated_checksum,
        }
    except Exception:
        out["checksum"] = {"reported": int(getattr(oh, "CheckSum", 0)), "generated": None, "valid": None}

    directory_names = [
        "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG",
        "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT",
        "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
    ]
    for idx, entry in enumerate(getattr(oh, "DATA_DIRECTORY", [])):
        if idx >= len(directory_names):
            break
        out["data_directories"].append({
            "name": directory_names[idx],
            "virtual_address": int(getattr(entry, "VirtualAddress", 0) or 0),
            "size": int(getattr(entry, "Size", 0) or 0),
        })

    # Suspicious timestamps
    if timestamp == 0:
        out["anomalies"].append({"severity": "low", "label": "Zero compile timestamp",
                                 "detail": "PE TimeDateStamp is 0, often used to obscure build origin."})
    elif iso_ts:
        year = datetime.fromtimestamp(timestamp, tz=timezone.utc).year
        if year < 1995 or year > datetime.now(timezone.utc).year + 1:
            out["anomalies"].append({"severity": "medium", "label": "Implausible compile timestamp",
                                     "detail": f"Compile time {iso_ts} is outside the plausible range."})

    # ---- Sections ----------------------------------------------------------
    detected_packer: Optional[str] = None
    entry_point_rva = int(oh.AddressOfEntryPoint)
    entry_point_section_name: Optional[str] = None
    for sec in pe.sections:
        raw_name = _decode(sec.Name)
        data = sec.get_data() or b""
        ent = round(_entropy(data), 4)
        characteristics = int(sec.Characteristics)
        info = {
            "name": raw_name,
            "virtual_address": hex(sec.VirtualAddress),
            "virtual_size": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": ent,
            "characteristics": hex(characteristics),
            "executable": bool(characteristics & 0x20000000),
            "writable": bool(characteristics & 0x80000000),
            "readable": bool(characteristics & 0x40000000),
            "risk": "low",
        }
        out["sections"].append(info)

        if raw_name in PACKER_SECTION_HINTS:
            detected_packer = PACKER_SECTION_HINTS[raw_name]
        if not _is_printable_section_name(raw_name):
            out["anomalies"].append({"severity": "low", "label": "Non-printable section name",
                                     "detail": f"Section name {raw_name!r} contains non-printable bytes."})
        # Entropy slightly above 7 is normal in resources and compressed .NET
        # assemblies. Use a stricter threshold and require a meaningful size.
        entropy_threshold = 7.35 if info["executable"] else 7.65
        if ent > entropy_threshold and sec.SizeOfRawData > 4096:
            out["anomalies"].append({"severity": "medium", "label": f"High-entropy section {raw_name!r}",
                                     "detail": f"Entropy {ent} suggests packing/encryption."})
            info["risk"] = "medium"
        if info["executable"] and info["writable"]:
            out["anomalies"].append({"severity": "medium", "label": f"W+X section {raw_name!r}",
                                     "detail": "Section is both writable and executable — common with packers / shellcode loaders."})
            info["risk"] = "high"
        if sec.SizeOfRawData == 0 and sec.Misc_VirtualSize > 0:
            out["anomalies"].append({"severity": "low", "label": f"Section {raw_name!r} has zero raw size",
                                     "detail": "Allocated but unmapped on disk; can indicate unpacking stub."})
        if entry_point_rva and sec.VirtualAddress <= entry_point_rva < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData, 1):
            entry_point_section_name = raw_name
            out["sections"][-1]["entry_point"] = True

    if entry_point_section_name:
        out["entry_point_section"] = entry_point_section_name
        out["headers"]["entry_point_section"] = entry_point_section_name

    if detected_packer:
        out["packer"] = detected_packer
        out["anomalies"].append({"severity": "high", "label": f"Packer detected: {detected_packer}",
                                 "detail": "Packed binaries hide their real payload from static analysis."})

    # The entry point should resolve into an executable section. An invalid or
    # non-executable entry point is substantially stronger than entropy alone.
    ep = int(oh.AddressOfEntryPoint)
    if ep:
        ep_section = pe.get_section_by_rva(ep)
        if ep_section is None:
            out["anomalies"].append({"severity": "high", "label": "Entry point outside sections",
                                     "detail": "AddressOfEntryPoint does not map to any PE section."})
        elif not (int(ep_section.Characteristics) & 0x20000000):
            out["anomalies"].append({"severity": "high", "label": "Entry point is not executable",
                                     "detail": "AddressOfEntryPoint maps to a non-executable section."})

    if len(pe.sections) > 20:
        out["anomalies"].append({"severity": "medium", "label": "Unusually many sections",
                                 "detail": f"PE contains {len(pe.sections)} sections."})

    # ---- Imports / suspicious APIs ----------------------------------------
    api_to_group: dict[str, str] = {}
    for group_key, group in API_GROUPS.items():
        for api in group["apis"]:
            api_to_group[api] = group_key
    grouped: dict[str, set[str]] = {k: set() for k in API_GROUPS}

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = _decode(entry.dll or b"")
            funcs: list[str] = []
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode("utf-8", errors="replace")
                    funcs.append(name)
                    g = api_to_group.get(name)
                    if g:
                        grouped[g].add(name)
                elif imp.ordinal is not None:
                    funcs.append(f"ord_{imp.ordinal}")
            out["imports"].append({"dll": dll, "functions": funcs})

    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            dll = _decode(entry.dll or b"")
            funcs: list[str] = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("utf-8", errors="replace"))
                elif imp.ordinal is not None:
                    funcs.append(f"ord_{imp.ordinal}")
            out["delay_imports"].append({"dll": dll, "functions": funcs})

    out["suspicious_apis"] = {k: sorted(v) for k, v in grouped.items() if v}

    # ---- Exports ----------------------------------------------------------
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            out["exports"].append({
                "name": _decode(exp.name) if exp.name else None,
                "ordinal": exp.ordinal,
                "address": hex(exp.address),
            })

    # ---- Resources --------------------------------------------------------
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for res in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            res_id = res.name.string.decode("utf-8", "replace") if res.name else f"id_{res.struct.Id}"
            size = None
            try:
                lang = res.directory.entries[0].directory.entries[0]
                data_entry = lang.data.struct
                size = int(data_entry.Size)
            except Exception:
                pass
            out["resources"].append({"type": res_id, "size": size})

    # ---- TLS callbacks ----------------------------------------------------
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        callback_addr = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        if callback_addr:
            out["tls_callbacks"].append(hex(callback_addr))
            out["anomalies"].append({"severity": "medium", "label": "TLS callbacks present",
                                     "detail": "TLS callbacks run before the entry point — often abused for anti-debug."})

    # ---- Overlay ----------------------------------------------------------
    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset:
        try:
            with open(path, "rb") as f:
                f.seek(overlay_offset)
                overlay_bytes = f.read()
            out["overlay"] = {
                "offset": overlay_offset,
                "size": len(overlay_bytes),
                "entropy": round(_entropy(overlay_bytes), 4),
                "ratio": round(len(overlay_bytes) / max(1, os.path.getsize(path)), 4),
            }
            if len(overlay_bytes) > 4096 and _entropy(overlay_bytes) > 7.0:
                out["anomalies"].append({"severity": "medium", "label": "High-entropy overlay",
                                         "detail": "Large appended data block with high entropy — possible embedded payload."})
        except OSError:
            pass

    # ---- imphash ----------------------------------------------------------
    try:
        out["imphash"] = pe.get_imphash()
    except Exception:  # pragma: no cover
        out["imphash"] = None

    pe.close()
    return out


# ---------------------------------------------------------------------------
# String / IOC extraction (operates on raw bytes; doesn't need pefile state)
# ---------------------------------------------------------------------------

_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/\-?&=%#@!+,;]{4,}", re.IGNORECASE)
_DOMAIN_RE = re.compile(rb"\b(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
_EMAIL_RE = re.compile(rb"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_IPV4_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REG_KEY_RE = re.compile(
    rb"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[A-Za-z0-9_\\\- .]+",
    re.IGNORECASE,
)
_REG_RUN_RE = re.compile(rb"Software\\Microsoft\\Windows\\CurrentVersion\\Run", re.IGNORECASE)
_PS_ENC_RE = re.compile(rb"powershell(?:\.exe)?[^\n\r]{0,40}-(?:enc|e |ec )", re.IGNORECASE)
_CMD_DOWNLOAD_RE = re.compile(
    rb"(?:certutil\s+-urlcache|bitsadmin\s+/transfer|wget\s+http|curl\s+http)",
    re.IGNORECASE,
)
_AMSI_BYPASS_RE = re.compile(rb"AmsiScanBuffer|amsi\.dll", re.IGNORECASE)
_SUSP_PATH_RE = re.compile(
    rb"(?:\\AppData\\Roaming\\|\\Temp\\|\\Startup\\|C:\\Windows\\System32\\drivers\\)",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(rb"(?:[A-Za-z]:\\|\\\\)[^\x00\r\n\"<>|]{3,}")
_MUTEX_RE = re.compile(rb"(?:(?:Global|Local)\\)?[A-Za-z0-9._-]{6,40}Mutex[A-Za-z0-9._-]{0,40}", re.IGNORECASE)

_COMMON_TLDS = {
    "com", "net", "org", "io", "co", "us", "uk", "de", "fr", "jp", "cn",
    "ru", "biz", "info", "dev", "app", "site", "xyz", "top", "me", "tv",
    "online", "tech", "blog", "ai", "edu", "gov", "mil", "int", "pro",
}


def _ascii_strings(data: bytes, min_len: int = 6) -> list[str]:
    out, run = [], bytearray()
    for b in data:
        if 0x20 <= b < 0x7F:
            run.append(b)
            continue
        if len(run) >= min_len:
            out.append(run.decode("ascii", "ignore"))
        run.clear()
    if len(run) >= min_len:
        out.append(run.decode("ascii", "ignore"))
    return out


def _utf16_strings(data: bytes, min_len: int = 6) -> list[str]:
    out, run = [], bytearray()
    i = 0
    while i + 1 < len(data):
        b1, b2 = data[i], data[i + 1]
        if b2 == 0 and 0x20 <= b1 < 0x7F:
            run.append(b1)
            i += 2
            continue
        if len(run) >= min_len:
            out.append(run.decode("ascii", "ignore"))
        run.clear()
        i += 1
    if len(run) >= min_len:
        out.append(run.decode("ascii", "ignore"))
    return out


def _looks_like_domain(text: str) -> bool:
    lower = text.lower()
    if "." not in lower:
        return False
    if lower.endswith((".dll", ".exe", ".pdb", ".config", ".resources", ".app")):
        return False
    if lower.startswith(("system.", "microsoft.", "windows.", "qsystem.", "3system.", "myapplication.")):
        return False
    parts = lower.split(".")
    if len(parts) < 2 or len(parts[-1]) < 2:
        return False
    if parts[-1] not in _COMMON_TLDS:
        return False
    if any(part in {"resources", "runtime", "compiler", "diagnostics", "reflection", "forms", "drawing", "security", "windows", "componentmodel"} for part in parts[:-1]):
        return False
    return all(part and all(c.isalnum() or c == "-" for c in part) for part in parts)


def _looks_like_windows_path(text: str) -> bool:
    lower = text.lower()
    if any(ord(c) < 32 for c in text):
        return False
    if lower.startswith("\\\\"):
        if lower in {"\\\\", "\\\\\\", "\\\\\\\\"}:
            return False
        if lower.count("\\") < 4:
            return False
        return any(token in lower for token in ("\\appdata\\", "\\temp\\", "\\startup\\", "\\system32\\drivers\\"))
    if len(lower) >= 3 and lower[1:3] == ":\\":
        return any(token in lower for token in ("\\appdata\\", "\\temp\\", "\\startup\\", "\\system32\\drivers\\"))
    return False


def extract_iocs(path: str, max_bytes: int = 20 * 1024 * 1024) -> dict:
    """Pull URLs / IPv4s / suspicious shell commands out of the binary."""
    with open(path, "rb") as f:
        data = f.read(max_bytes)

    urls = sorted({m.decode("ascii", "ignore") for m in _URL_RE.findall(data)})
    domains = sorted({
        text
        for m in _DOMAIN_RE.findall(data)
        if b":" not in m and not m.startswith(b"www.")
        for text in [m.decode("ascii", "ignore").lower()]
        if _looks_like_domain(text)
    })
    emails = sorted({m.decode("ascii", "ignore") for m in _EMAIL_RE.findall(data)})
    ips_raw = sorted({m.decode("ascii", "ignore") for m in _IPV4_RE.findall(data)})
    # Drop common version-string false positives (e.g. "1.0.0.0").
    ips = [ip for ip in ips_raw if all(0 <= int(o) <= 255 for o in ip.split("."))
           and not all(int(o) <= 9 for o in ip.split("."))]

    flags: list[str] = []
    if _REG_RUN_RE.search(data):
        flags.append("Registry Run key reference")
    if _PS_ENC_RE.search(data):
        flags.append("Encoded PowerShell command")
    if _CMD_DOWNLOAD_RE.search(data):
        flags.append("LOLBin download command")
    if _AMSI_BYPASS_RE.search(data):
        flags.append("AMSI reference")
    if _SUSP_PATH_RE.search(data):
        flags.append("Suspicious filesystem path")
    if _MUTEX_RE.search(data):
        flags.append("Mutex-like string")

    registry_keys = sorted({m.decode("ascii", "ignore") for m in _REG_KEY_RE.findall(data)})
    windows_paths = sorted({
        text
        for m in _WIN_PATH_RE.findall(data)
        for text in [m.decode("ascii", "ignore")]
        if _looks_like_windows_path(text)
    })
    mutexes = sorted({m.decode("ascii", "ignore") for m in _MUTEX_RE.findall(data)})

    strings = _ascii_strings(data) + _utf16_strings(data)
    # Cap printed strings list to keep responses small; full set lives in IOC fields.
    return {
        "urls": urls[:200],
        "domains": domains[:200],
        "emails": emails[:200],
        "ipv4": ips[:200],
        "registry_keys": registry_keys[:100],
        "windows_paths": windows_paths[:100],
        "mutexes": mutexes[:50],
        "behavior_flags": flags,
        "string_sample": strings[:300],
        "string_count": len(strings),
    }
