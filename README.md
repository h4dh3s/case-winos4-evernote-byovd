# Case Study: Winos 4.0 / ValleyRAT Loader via Evernote DLL Side-Loading & Dual BYOVD (`RCFlCtrl.sys` / `ardrv.sys`)

> **Classification:** `TLP:CLEAR` · **Report Date:** 27 December 2026 · **Author:** [`h4dh3s`](https://github.com/h4dh3s) · **Portfolio:** [h4dh3s.pages.dev](https://h4dh3s.pages.dev/)

Sanitized, reproducible DFIR, reverse engineering, and detection engineering case study analyzing the UDF/ISO disk image container `32-PAN-JJHWG6500Z_A9C8D42B_3692.img` (SHA-256 `fae6e33bf9d9e2f8c07bd2864970c3816704189747774a39b7ea1a5f4e347ea0`). All dynamic detonations (Run-1 through Run-5) were conducted inside an air-gapped FLARE-VM Windows 10 Pro 22H2 (`Build 10.0.19045.2965`) lab with zero live interaction with external attacker infrastructure.

![Attack Chain Overview](figures/fig01_rantai_serangan.png)

---

## Executive Highlights

- **Initial Access & Evernote DLL Side-Loading (`T1566.003`, `T1574.001`):** Delivers a UDF/ISO `.img` container housing a validly signed Evernote binary (`JJHWG6500Z.exe` / `EvernoteTray.exe` v6.9.7.6770) alongside a hidden, VMProtect-wrapped unsigned loader (`EnCRaSHreP.dll`, compiled 16 December 2026). Empirical Mark-of-the-Web testing (Run-4) verified `IInternetSecurityManager::MapUrlToZone` returns `zone=3` on mounted UDF volumes while dropping to `zone=0` when copied out to NTFS.
- **Date-Gated Execution Kill Switch (`2026-12-21`):** On Run-1/Run-2 (27 Dec 2026), the loader exited silently within ~2.4s due to an embedded `@2026-12-21#` expiration gate inside its RC4-encrypted configuration. Rolling the lab clock back to 18 Dec 2026 (Run-3/4/5) unlocked full execution.
- **UAC Bypass (`T1548.002`) & Dual BYOVD (`T1068`, `T1562.001`):** Stages itself into a randomized `C:\Users\Public\@@@*` directory, elevates via COM `CMSTPLUA` without UAC prompt, and loads two vulnerable signed kernel drivers (`RCFlCtrl.sys` and conditionally `ardrv.sys` when Avast/AVG/Norton/Symantec process names are detected — empirically proven in Run-5). Both drivers appear in LOLDrivers yet were **absent** from Microsoft Vulnerable Driver Blocklist `10.0.29545.0`.
- **Mutual Watchdog, Frida 17 RC4 Extraction & 16-Byte Binary C2 (`T1071`, `T1573.001`):** Establishes bidirectional self-healing persistence with `rundll32.exe` (`_MicrosoftEdgeUpdateCore@16`), extracts full 40-char & 19-char RC4 keys via Frida 17 (`AB2E4C78...` / `A9C8D42B5CDE2071CB0`), and beacons 16-byte binary handshakes to `shjwnq[.]cc` (TCP/443 & TCP/80) plus periodic Alibaba Cloud OSS batch fetches (`hdsnjksdn.bat`).
- **Enterprise-Scale Validated Detection Pack:** **6 Sigma rules** (`17`/`14`/`15` Chainsaw 2.16.4 hits across Run-3/4/5 with randomized filenames, `0` FP), **4 Suricata 7.0.10 rules** (`418` alerts, documenting real `stream_size:client=17` engine semantics, `0` FP across 518 HTTP + 156 TLS sessions), and **2 YARA 4.5.2 rules** (`3/3` TP, **`0 / 46,162` clean Windows PE/system files FP = 0.00%**).

---

## Repository Contents

| Artifact | Description |
| :--- | :--- |
| [`report.md`](report.md) | Full end-to-end technical DFIR & reverse engineering report (`TLP:CLEAR`, English) |
| [`report.pdf`](report.pdf) | Formal print-ready A4 PDF edition of the investigation report |
| [`technical_appendix.md`](technical_appendix.md) | Deep static/dynamic reversing notes, Frida 17 RC4 key extraction, IOCTL structures, and raw telemetry excerpts |
| [`claims_ledger.md`](claims_ledger.md) | Claim-by-claim evidence traceability across Run-1 through Run-5 (34 claims) |
| [`iocs.csv`](iocs.csv) | Structured, defanged Atomic & Computed IOCs (hashes, C2 domains/URLs, RC4 keys, mutexes, drivers, registry/file paths) |
| [`detections/`](detections/) | Validated Sigma (`01–06`), Suricata (`suricata_case1_winos4.rules`), YARA (`yara_case1_winos4_evernote_byovd.yar`), and full benchmark outputs |
| [`figures/`](figures/) | 14 original evidence captures & diagrams (attack chain, process tree, service termination, LOLDrivers hashes, C2 16-byte packet structure, timeline, Diamond Model, YARA/Sigma/Suricata test proofs) |
| [`CHANGELOG.md`](CHANGELOG.md) | Iterative forensic audit & correction history (v1 → v3) |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Integrity manifest for all public deliverables |

---

## Evidence Retention & Safety Notice

> **Non-Evidence Public Release (`TLP:CLEAR`):** No raw malware binaries (`.img`, `.exe`, `.dll`, `.sys`), raw memory dumps, or unredacted PCAP/EVTX archives are committed to this repository. All live malware samples and VM snapshots are retained strictly offline in an isolated lab environment.
