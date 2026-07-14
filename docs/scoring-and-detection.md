# Scoring and detection

Sentinel tra ve `score` (0-100, muc do tin tuong file co hanh vi malware) va
`confidence` (`low`, `medium`, `high`, do manh/da dang cua bang chung).

| Score | Verdict |
|---:|---|
| 0-19 | No detection |
| 20-44 | Low risk |
| 45-69 | Suspicious |
| 70-89 | Likely malicious |
| 90-100 | Malicious |

## Nguyen tac calibration

Scanner khong cong tat ca signal mot cach tuyen tinh. `Sleep`, `CreateFile`,
`LoadLibrary`, entropy cao va nhieu YARA rule co the hoan toan binh thuong
hoac cung mo ta mot bang chung. Cong truc tiep chung tao false positive.

1. Known-bad hash la bang chung truc tiep, dat score 95 hoac 100.
   EICAR dung format chuan nhung co whitespace hop le cung dat 100 qua bucket
   `test_signature`; rule nay bi rang buoc offset 0 va do dai 68--128 byte.
2. Exact SHA-256 trong MalwareBazaar offline feed dat 95. Feed duoc update
   rieng; scanner khong goi network trong request.
3. Ket qua malicious tu antivirus adapter doc lap da hoan tat dat 95. Engine
   unavailable, timeout hoac error khong duoc tinh nhu mot phieu clean.
4. EMBER2024 la mot floor rieng: model score >=0.90 tao 70, >=0.70 tao 45.
   Model score khong duoc goi la probability va khong cong tuyen tinh voi PE/YARA.
5. VT cached report co it nhat 3 vendor malicious tao mot remote reputation
   factor 95; tung vendor khong bi gia lam engine local.
6. YARA lay rule manh nhat; rule sau chi dong gop 25%, bucket toi da 70.
7. API chi co diem khi tao capability dang chu y. API runtime pho bien khong
   co diem khi dung mot minh.
8. PE anomaly duoc deduplicate; chi mot entropy finding duoc tinh, bucket cap 24.
9. IOC trung voi YARA chi duoc reinforcement nho de tranh double count.
10. Cac nguon doc lap dong thuan tao correlation bonus, toi da 20.
11. Exact benign hash trong `reputation` cap cac heuristic yeu ve No detection/Low,
   nhung khong ghi de known-bad hash.
12. Authenticode `signature` chi la context, khong duoc tinh nhu trust chain.
13. Archive lay verdict manh nhat cua member de truyen len cha. Neu member bi
   bo qua do depth/size/encryption thi archive khong duoc am tham gan an toan;
   gioi han nguy hiem nhu compression ratio tao verdict Suspicious.

## Score breakdown

```json
{
  "hash": 0,
  "threat_intel": 0,
  "antivirus": 0,
  "machine_learning": 0,
  "test_signature": 0,
  "yara": 30,
  "imports": 24,
  "pe": 7,
  "behavior": 2,
  "correlation": 10,
  "container": 0
}
```

Tong bucket duoc clamp ve `[0, 100]`. Neu hash match, hash la authoritative;
cac bucket con lai chi giai thich them.

## Capability chains

Code injection, persistence, credential theft va anti-analysis API manh co
the dong gop truc tiep. Process manipulation chi co diem khi di cung code
injection. Network, crypto, filesystem va dynamic loading chi tang score khi
ket hop voi endpoint, IOC, packing hoac capability nguy hiem khac.

Correlation bonus co the den tu:

- `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` + `OpenProcess`.
- Network imports + URL/IP nhung.
- Persistence imports + Registry Run-key string.
- Packer + YARA/API evidence doc lap.

## Confidence

- `high`: hash, YARA rat manh, hoac it nhat ba nguon doc lap.
- `medium`: it nhat hai nguon, hoac mot bucket co trong so dang ke.
- `low`: chi co heuristic yeu.

`No detection` voi `confidence=low` khong khang dinh file an toan. Day la static
scanner; packed/obfuscated malware van co the vuot qua phan tich.

## Historical pre-upgrade regression benchmark

Corpus gom 112 file, trong do 88 file la clean baseline, installer va repo
samples. EICAR van dat 100/100.

| Threshold | Truoc calibration | Hien tai |
|---:|---:|---:|
| 45 | 34.09% | 3.41% |
| 70 | 9.09% | 0.00% |
| 90 | 4.55% | 0.00% |

Day la false-positive regression benchmark cua engine truoc upgrade,
khong phai malware detection-rate benchmark; corpus chi co mot test
signature duoc gan nhan malware chac chan. Cac so lieu "truoc calibration"
va "hien tai" o bang tren chi co y nghia lich su de minh hoa muc do giam
false positive sau cac dieu chinh scoring moi.

## Kiem thu

```bash
python -m unittest discover -s tests -v
python analysis/run_corpus.py
python analysis/analyze.py
```
