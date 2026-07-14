/*
 * Curated YARA rules for the educational malware scanner.
 *
 * Each rule declares meta.severity and meta.score so the scoring engine
 * knows how strongly to weight a match. None of these rules fire on every
 * PE file — that was a real false-positive trap in the previous version.
 */

import "pe"


rule EICAR_Test_File
{
    meta:
        author      = "scanner"
        description = "EICAR antivirus test file (industry-standard test signature)"
        severity    = "test"
        score       = 60
        reference   = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 and filesize >= 68 and filesize <= 128 and
        (
            filesize == 68 or
            for all i in (68 .. filesize - 1):
            (
                uint8(i) == 0x09 or uint8(i) == 0x0a or
                uint8(i) == 0x0d or uint8(i) == 0x1a or uint8(i) == 0x20
            )
        )
}


rule Suspicious_PowerShell_Encoded
{
    meta:
        author      = "scanner"
        description = "Embedded encoded PowerShell command line"
        severity    = "high"
        score       = 30
    strings:
        $a = "powershell" nocase
        $b = "-enc" nocase
        $c = "FromBase64String" nocase
        $d = "IEX(" nocase
        $e = "Invoke-Expression" nocase
    condition:
        $a and (2 of ($b, $c, $d, $e))
}


rule Suspicious_LOLBin_Download
{
    meta:
        author      = "scanner"
        description = "Living-off-the-land download command (certutil/bitsadmin)"
        severity    = "high"
        score       = 25
    strings:
        $a = "certutil -urlcache" nocase
        $b = "bitsadmin /transfer" nocase
        $c = "mshta http" nocase
        $d = "regsvr32 /s /n /u /i:http" nocase
    condition:
        any of them
}


rule Suspicious_Persistence_RunKey
{
    meta:
        author      = "scanner"
        description = "References the Windows Run autostart registry key"
        severity    = "medium"
        score       = 15
    strings:
        $a = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $b = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase
    condition:
        any of them
}


rule Suspicious_Code_Injection_Pair
{
    meta:
        author      = "scanner"
        description = "Imports the classic VirtualAllocEx + WriteProcessMemory + CreateRemoteThread chain"
        severity    = "high"
        score       = 30
    condition:
        pe.is_pe and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "CreateRemoteThread")
}


rule Suspicious_Reflective_Loader_Strings
{
    meta:
        author      = "scanner"
        description = "Strings consistent with a reflective DLL loader"
        severity    = "high"
        score       = 30
    strings:
        $a = "ReflectiveLoader"
        $b = "_ReflectiveLoader@4"
        $c = "DllRegisterServer"
        $d = "VirtualAlloc"
        $e = "LoadLibraryA"
        $f = "GetProcAddress"
    condition:
        ($a or $b) and 3 of ($c, $d, $e, $f)
}


rule Suspicious_AMSI_Bypass
{
    meta:
        author      = "scanner"
        description = "References AMSI internals associated with bypass tooling"
        severity    = "high"
        score       = 28
    strings:
        $a = "AmsiScanBuffer"
        $b = "amsi.dll" nocase
        $c = "AmsiInitialize"
    condition:
        $a and ($b or $c)
}


rule Mimikatz_Markers
{
    meta:
        author      = "scanner"
        description = "Strings frequently produced by Mimikatz-derived credential dumpers"
        severity    = "critical"
        score       = 60
    strings:
        $a = "sekurlsa::logonpasswords" nocase
        $b = "mimikatz" nocase
        $c = "kerberos::list" nocase
        $d = "lsadump::sam" nocase
        $e = "gentilkiwi" nocase
    condition:
        2 of them
}


rule Ransomware_Generic_Notes
{
    meta:
        author      = "scanner"
        description = "Common phrasing from ransom-note / extortion strings"
        severity    = "high"
        score       = 25
    strings:
        $a = "Your files have been encrypted" nocase
        $b = "decryption key" nocase
        $c = "send bitcoin" nocase
        $d = "READ_ME.txt" nocase
        $e = ".onion" nocase
    condition:
        2 of them
}


rule UPX_Packed_Sections
{
    meta:
        author      = "scanner"
        description = "PE has UPX-style section names (likely UPX-packed)"
        severity    = "medium"
        score       = 18
    condition:
        pe.is_pe and
        for any i in (0 .. pe.number_of_sections - 1):
            (
                pe.sections[i].name == "UPX0" or
                pe.sections[i].name == "UPX1"
            )
}


rule Embedded_PE_In_Resource
{
    meta:
        author      = "scanner"
        description = "Embedded MZ/PE header far from the start of the file (possible dropper)"
        severity    = "medium"
        score       = 10
    strings:
        $mz = { 4D 5A }
    condition:
        pe.is_pe and #mz > 1 and
        for any i in (1 .. #mz):
            (
                @mz[i] > 0x800 and
                uint32(@mz[i] + uint32(@mz[i] + 0x3c)) == 0x00004550
            )
}


rule Suspicious_Webhook_C2
{
    meta:
        author      = "scanner"
        description = "Webhook or bot API strings that often indicate lightweight C2"
        severity    = "high"
        score       = 30
        reference   = "https://discord.com/developers/docs/resources/webhook"
    strings:
        $d1 = "discord.com/api/webhooks" nocase
        $d2 = "canary.discord.com/api/webhooks" nocase
        $t1 = "api.telegram.org/bot" nocase
        $j1 = "\"content-type\":\"application/json\"" nocase
    condition:
        (1 of ($d1, $d2, $t1)) and $j1
}


rule Suspicious_Browser_Credential_Store
{
    meta:
        author      = "scanner"
        description = "Browser credential-store strings and DPAPI access"
        severity    = "high"
        score       = 28
    strings:
        $l1 = "Login Data" nocase
        $l2 = "Local State" nocase
        $d1 = "CryptUnprotectData" nocase
        $d2 = "AESGCM" nocase
    condition:
        (1 of ($l1, $l2)) and 2 of ($d1, $d2)
}


rule Suspicious_API_Hashing_Constants
{
    meta:
        author      = "scanner"
        description = "API hashing / dynamic resolution constants"
        severity    = "medium"
        score       = 18
    strings:
        $a = "0x45" ascii
        $b = "0x2e" ascii
        $c = "GetProcAddress" nocase
        $d = "LoadLibraryA" nocase
        $e = "LoadLibraryW" nocase
    condition:
        $c and (1 of ($d, $e)) and 1 of ($a, $b)
}
