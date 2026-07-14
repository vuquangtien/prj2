# Third-party notices

## EMBER2024 / thrember

Sentinel can optionally use the `EMBER2024_PE.model` benchmark classifier and
the thrember feature extractor from
[FutureComputing4AI/EMBER2024](https://github.com/FutureComputing4AI/EMBER2024).
The upstream code and benchmark-model repository declare the Apache License
2.0. The installer pins upstream commit
`0ef753e81d98bf209f71b03cd331dfc190b5b54d` and verifies model SHA-256
`4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99`.
The isolated installer pins `signify==0.7.1` because that upstream thrember
commit imports the pre-0.9 Signify API.

EMBER2024 is a research benchmark model. Sentinel labels its output as an
uncalibrated model score rather than a probability or an antivirus-vendor
verdict.

## ClamAV

Sentinel optionally connects to ClamAV as an independent antivirus adapter.
ClamAV is developed by Cisco Talos and distributed separately under its own
license. The container image is not part of Sentinel source; see
https://github.com/Cisco-Talos/clamav and https://docs.clamav.net/.

## MalwareBazaar

The local SHA-256 feed can be generated from MalwareBazaar by abuse.ch. The
snapshot is external threat intelligence, not authored by Sentinel, and is
ignored by Git. Review the provider's fair-use and API terms before redistributing
data: https://bazaar.abuse.ch/faq/.

## VirusTotal

VirusTotal enrichment is disabled by default and uses the user's own API key.
Sentinel performs a SHA-256 report lookup only and never redistributes the API
or vendor data as its own engine output. Usage remains subject to VirusTotal's
terms and quota: https://docs.virustotal.com/reference/public-vs-premium-api.

## DikeDataset

The optional evaluation corpus comes from
[DikeDataset](https://github.com/iosifache/DikeDataset). Its repository
documents the original PE/OLE sources, licensing, and VirusTotal-derived
malice-label method. The raw corpus is local evaluation input, is excluded by
the Git ignore rules, and is not redistributed as part of Sentinel. Only
aggregate metrics and figures should be published after reviewing the
dataset's source licences and citation requirements.

## Python libraries

Sentinel depends on FastAPI, Uvicorn, pefile, yara-python, cryptography, Jinja2
and python-multipart. Each package remains governed by its upstream license;
the exact tested versions are listed in README.md.
