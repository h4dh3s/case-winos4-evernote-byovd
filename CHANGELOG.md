# CHANGELOG — Comparison of Report v2 Against Prior Reports (Case 1)

- **Update Date:** December 27, 2026 (editorial revision v2.2; see Section 5)
- **New Documents:** `report_v2/report.md` and `report_v2/report.docx` (identical content; superseding both prior report versions — the initial malware report `2026-12-27_malware-32-PAN-JJHWG6500Z-report.*` and the prior Case 1 DFIR report)
- **Prior Documents:** Preserved intact without modification in the `reports/` directory.

---

## 1. Retracted or Downgraded Claims (Top Priority)

1. **Retracted — Keylogging, screen capture, and WhatsApp/browser DOM inspection capabilities (`T1056.001`, `T1113`):**
   - *Prior report:* Claimed `EnCRaSHreP.dll` could perform keylogging (`SetWindowsHookExW`, `GetAsyncKeyState`), screen capture (`BitBlt`), and DOM inspection (`OLEACC.dll!AccessibleObjectFromWindow`) based solely on the Import Address Table.
   - *Change & rationale:* Fully retracted along with `T1056.001` and `T1113` mappings. Static disassembly inside the analysis VM proved that all call sites to these four APIs in `.text` belong to statically linked **Microsoft MFC** library routines (thread-local `WH_MSGFILTER` and `WH_CBT`, `Ctrl+Tab`/`PageUp`/`PageDown` handling in `CPropertySheet::PreTranslateMessage`, `CWnd` MSAA support, and `CDC` icon-drawing routines).
2. **Downgraded — "Full OS Takeover FULLY PROVEN" and "Active C2 + Stage-3 `hdsnjksdn.bat` script execution":**
   - *Prior report:* Stated that C2 `shjwnq[.]cc` was active and that Stage-3 script `hdsnjksdn.bat` from Alibaba Cloud OSS executed every 60 seconds.
   - *Change & rationale:* Downgraded to **outbound connection attempts** answered entirely by the local FakeNet-NG sinkhole (`192.0.2.123`). All four `%TEMP%\~<32-digit>.Bat` files executed by `cmd.exe` were exactly 1,447 bytes with `SHA-256: fe4b63ad9f486b7664c240397ccdee91fabf15df5ccd39b80b0eeaa6a47b86e4` (Sysmon EID 23), matching the default FakeNet-NG HTML response bit-for-bit. The real Stage-3 payload and live C2 commands were never retrieved.
3. **Retracted — "Microsoft Vulnerable Driver Blocklist will block `RCFlCtrl.sys` and `ardrv.sys`":**
   - *Prior report:* Recommended enabling Microsoft's built-in blocklist as a direct countermeasure against both drivers.
   - *Change & rationale:* Direct inspection of the official `DriverPolicy_Enforced.xml` (`VersionEx 10.0.29545.0` from `aka.ms/VulnerableDriverBlockList`) proved that **neither** driver (by filename, SHA-256, SHA-1, Authentihash, or signer) is listed in Microsoft's default blocklist, even though both are cataloged in LOLDrivers. Replaced with a recommendation for custom WDAC / App Control for Business *Deny* rules based on Authentihash.
4. **Retracted & Corrected — "All 14 WhatsApp honeyfiles 100% INTACT" (and inconsistency with "8 paths INTACT"):**
   - *Prior report:* Claimed 14 files were 100% intact in one section and 8 paths intact in another, while omitting the `MISSING` status of `Chrome\Local Storage\leveldb\000003.log` and failing to audit read operations.
   - *Change & rationale:* Corrected to exact facts: 14 files were planted, only 8 paths were hash-verified (7 `INTACT`, 1 Chrome file `MISSING` due to normal startup log rotation identical to Run-1 & Run-2), and 6 were not hash-checked. Auditing all 7,954,951 rows of Run-3 Process Monitor telemetry confirmed **0 read/write accesses** by any malware PID against all 14 decoy paths.
5. **Retracted & Corrected — "291 TCP connections to `shjwnq[.]cc`":**
   - *Prior report:* Counted all 291 Sysmon EID 3 events as TCP C2 connections.
   - *Change & rationale:* The 291 total combines 145 UDP/53 DNS queries + 146 TCP connections (including 2 HTTPS connections to Alibaba OSS and 1 HTTP connection to `ctldl.windowsupdate.com`). TCP attempts to `shjwnq[.]cc` totaled 143 in Sysmon and 138 16-byte binary frames in the PCAP (`69` on port 80, `69` on port 443) over 602.96 seconds (10.05 minutes) per `GetTickCount()`.
6. **Downgraded — Direct attribution to the Silver Fox threat group:**
   - *Prior report:* Directly labeled the sample "Silver Fox Loader" citing Chinese-language PE sections and a pinyin bucket name.
   - *Change & rationale:* Separated into three distinct tiers: malware family/framework **Winos 4.0 / ValleyRAT** (high confidence, backed by the fully decrypted configuration, `FaCai2024`, and `IpDates_i4`), threat actor cluster **Silver Fox** (low confidence / no definitive attribution because the framework is widely circulated), and Chinese/pinyin artifacts classified as weak signals.
7. **Retracted — Automatic Mark-of-the-Web (MotW) bypass by `.img` containers:**
   - *Prior report:* Stated categorically that the `.img` format bypasses MotW.
   - *Change & rationale:* Run-4 testing on Windows 10 build `10.0.19045.2965` demonstrated that `MapUrlToZone` still returns the Internet Zone for files inside a mounted `.img` carrying `Zone.Identifier`. Only zone values were tested, not SmartScreen prompts. In Run-3, the sample had been copied in without `Zone.Identifier`.
8. **Downgraded — WhatsApp delivery vector:**
   - *Prior report:* Presented WhatsApp delivery as a verified fact.
   - *Change & rationale:* Revised to "reportedly received via WhatsApp" because the original evidence archive did not contain chat exports or WhatsApp databases.
9. **Corrected — *Mutual watchdog* and persistence claims:**
   - *Prior report:* Described `rundll32.exe` as a *mutual watchdog* and placed it under persistence without distinguishing cross-reboot persistence.
   - *Change & rationale:* The *mutual watchdog* role is now **observed** following bidirectional forced-termination testing in Run-4 and Run-5. Its scope is limited to the active session: **no cross-reboot auto-start persistence exists** (only residual *demand-start* driver service entries and the `C:\Users\Public\@@@...` directory).
10. **Corrected — `HKLM\SOFTWARE\IpDates_i4` and `ardrv.sys`:**
    - *Prior report:* Referred to `HKLM\SOFTWARE\IpDates_i4` as though it were an active subkey and conflated `ardrv.sys` with dynamic evidence.
    - *Change & rationale:* Clarified that `IpDates_i4` is a **value** (`REG_BINARY`) under the `HKLM\SOFTWARE` key with **static** status (0 operations in Run-3 Procmon/Registry); `ardrv.sys` was not dropped in Run-3, but was **observed** loading and terminating two decoy processes in Run-5.
11. **Downgraded — Three high-entropy blobs in `a1c169ec-...`:**
    - *Prior report:* Labeled them as "additional encrypted data blobs."
    - *Change & rationale:* Recorded as an **open question** because they were never accessed during Run-3, are unreferenced in `.text`, and failed decryption under the loader's keystreams.

---

## 2. Major Correction Elevating Observed Evidence (Based on Raw Telemetry)

- **Proof of Ring-0 Loading and Active BYOVD Exploitation of `RCFlCtrl.sys`:**
  - *Prior report:* Erroneously stated in a footnote that `RCFlCtrl.sys` *"was only dropped to `%TEMP%` and not registered with the SCM because no target AV/EDR was installed."*
  - *Raw Run-3 evidence:* Re-auditing `System.evtx`, `Sysmon_Operational.evtx`, `procmon.csv`, `drivers_post.txt` (UTF-16LE), and disassembly at `0x1001c5e0..0x1001c684` proved that `RCFlCtrl.sys` **was actively registered as kernel service `RCFlCtrl` (`System EID 7045`, `03:01:15.921 UTC`), loaded into Ring-0 kernel memory (`Sysmon EID 6`, `03:01:15.937 UTC`), remained active (`STATE: 4 RUNNING`), and was invoked via `DeviceIoControl` IOCTL `0x85000158` (`Sysmon EID 10`, while `OpenProcess` is absent from the IAT) to terminate `SecurityHealthSystray.exe` (1x) and `Windows Security Service` (4 consecutive times, `System EID 7031/7034`)**. This finding disproved a reviewer's hypothesis that Ring-0 capability was purely static.

---

## 3. Technical, Detection, Remediation, and Editorial Improvements

- **Chronology & `T+` Timestamp Reconciliation:** Explained that PCAP filename `..._100033` denotes FakeNet startup whereas Frame #1 started at `10:00:40.828 WIB`, aligning Frame #1362 (`10:01:21.749 WIB`) and #1370 (`10:01:22.078 WIB`) 100% with FakeNet. Separated `DllHost.exe` creation (`T+2.99 s`) from `ts_submit_job_with_try.exe` (`T+3.51 s`), corrected C2 start time from `T+21.50 s` to `T+22.17 s` (DNS) / `T+22.50 s` (TCP), and documented the `vmtoolsd.exe` clock jump at `T+240.59 s` along with Sysmon `UtcTime` skew.
- **Comparison with Acronis TRU Research (December 17, 2026):** Added a side-by-side comparison table and analysis between this case and the WA Extractor / WA Sync campaign (clearly distinguishing matching behavioral patterns vs 0 IOC overlap).
- **MITRE ATT&CK Update (initially v19, updated to v20.2 in Section 5):** Replaced `T1574.002` (deprecated in v17) with `T1574.001`, replaced `T1566.001` with `T1566.003` (*Reported*), documented the split of `TA0005` (*Stealth*) and `TA0112` (*Defense Impairment*), and separated observed vs static techniques.
- **Detection Rule Enhancements & Testing:**
  - *Sigma:* Replaced 3 legacy rules (which missed extensionless numeric drivers) with 6 rules validated via `chainsaw 2.16.4` on Run-3 EVTX (**17/17 accurate detections**, including EID 7045, EID 6, and EID 7).
  - *YARA:* Updated ATT&CK tags and validated against **46,162 clean Windows files** in FLARE-VM (**0 false positives**).
  - *Suricata:* Tightened `sid:2026122702`, added `sid:2026122704`, and tested all four rules with the native Suricata 7.0.10 engine against the Run-3 PCAP (details in Section 4).
- **Remediation Fixes:** Replaced the incorrect `NoDriveTypeAutoRun` recommendation with valid ISO/IMG mount-blocking controls (`SCSI\CdRomMsft____Virtual_DVD-ROM_` + `ProgrammaticAccessOnly`), added custom WDAC deny rules, and established the proper post-compromise recovery sequence.
- **Publication Style & Editorial Cleanup:** Consolidated both prior report versions into a single publication-style DFIR report (modeled on industry threat research reports such as Acronis TRU); removed H1/H2/H3 hypothesis tables, CVSS/EPSS/SSVC scores, internal evidence IDs (`E-c1-*`), local file URI links, and host paths; sanitized lab usernames/hostnames; defanged all domains/URLs in the main report; redrew all three figures (`fig1_killchain_v2.png`, `fig2_timeline_v2.png`, `fig3_diamond_v2.png`); and visually inspected every page of `report.docx`.

---

## 4. Empirical Verification & Comprehensive Reversing Updates (Extended Phase: Run-4, Run-5, & Suricata 7.0.10)

With stakeholder approval to resolve every previously untested execution branch, we executed isolated Run-4 and Run-5 experiments on the clean `wa-analysis-ready` snapshot (*host-only* networking, `DefaultGatewayCount=0`, FakeNet-NG) alongside live validation using the native Suricata 7.0.10 RELEASE engine:

1. **Mark-of-the-Web Empirical Test (Run-4, Windows 10 22H2 Build `10.0.19045.2965`, `KB5026361`):**
   - Attaching `Zone.Identifier` (`ZoneId=3`, `ReferrerUrl=https://web.whatsapp.com/`) to the `.img` and mounting it via `Mount-DiskImage` proved that `IInternetSecurityManager::MapUrlToZone` propagates **`zone=3` (Internet Zone)** to `E:\JJHWG6500Z.exe` and `E:\EnCRaSHreP.dll` when accessed on the mounted volume (despite UDF not storing NTFS ADS), reverting to `zone=0` when files are copied out to NTFS via `Copy-Item` or `Shell.Application::CopyHere`. The MotW claim status in the ledger was updated from `Unproven` to `Refuted` (disproving automatic MotW bypass on modern Windows).
2. **Empirical Proof of Bidirectional *Mutual Watchdog* (Run-4 & Run-5, Sysmon EVTX):**
   - *Mutual watchdog* status was elevated from `Inference` to **`Observed`**: forcibly killing Stage-2 (`CFDictionary.GetBoolean.exe`, `PID 6344`) triggered `rundll32.exe` (`PID 6572`, mutex `9F876116259BF0CB24A`) to respawn it (`PID 6612`) in **33 milliseconds**; conversely, killing `rundll32.exe` triggered Stage-2 to relaunch it via `cmd.exe /c start ""` within **0.91 seconds** (Run-4) and **10.56 seconds** after the 15-second boot delay (Run-5). Absence of cross-reboot auto-start remained confirmed.
3. **Empirical Proof of Active Dual-Driver BYOVD Architecture (`ardrv.sys` Live in Run-5):**
   - `ardrv.sys` status was elevated from `Static` to **`Observed` (conditional)**: full RC4 decryption exposed a dedicated list of 49 Avast/AVG/Norton/Symantec processes (`0x1015c6f8`) for `ardrv.sys` and >220 AV/EDR processes (including Defender/MDE, CrowdStrike, SentinelOne, Cortex XDR, and **Smadav**) for `RCFlCtrl.sys` (`0x1015cea0`). When decoy processes `aswEngSrv.exe` and `AFWSERV.exe` were launched in Run-5, the loader automatically extracted `QT5WEBENGINECORE`, loaded kernel service `ardrv` (`STATE: 4 RUNNING`), and terminated both decoy processes from Ring-0.
4. **Complete Recovery of Winos 4.0 Configuration (`msedge_200_percent`), 16-Byte Protocol, and Stage-4 Chain:**
   - Both the `.rdata` RC4 key (`AB2E4C78F3CA9A79BE1BB448B76E80DEBB382858`) and the configuration RC4 key (`A9C8D42B5CDE2071CB0`, whose first 8 characters match the `.img` filename tag) were recovered via Frida 17 at `0x100215f0`, decrypting 100% of the Winos 4.0 configuration (`@2026-12-21#`, `A1/S2:shjwnq[.]cc`, `dd:10`, `fz:默认`, `bb:12170230`, `bz:2026.12.17`).
   - All 1,174 custom functions (`0x10001000..0x1002b000`) were mapped, including Stage-2 name and DLL casing randomization (`mt19937`, `0x1001b6f0`), the orphaned tray icon cleaner `Shell_NotifyIconW(NIM_DELETE)` (`0x10017c10..0x100180d3`), the 16-byte C2 packet XOR `+0x36` formula (`0x10002280`, constant byte `b[13]=0x00`), and the static Stage-4 chain `HKCU\Console\0` + `FaCai2024` + `IpDates_i4` + *process hollowing* (`0x1001fdc0..0x10020dc0`, `T1055.012`).
5. **Native Suricata 7.0.10 RELEASE Validation & Cross-Run Sigma Verification:**
   - Direct testing with **Suricata 7.0.10 RELEASE** against the Run-3 PCAP caught and fixed a silent bug in `sid:2026122702` rev:2 (`app-layer-protocol:!http` and `stream_size:client,=,16` triggered 0 alerts); after upgrading to `rev:3` (`stream_size:client,=,17` + `content:"|00|"; offset:13; depth:1;`), all four rules passed `-T` and generated **418 accurate alerts** with **0 FP**.
   - All six Sigma rules were re-validated against Run-4 EVTX (14 detections) and Run-5 EVTX (15 detections), confirming detection resilience even when the Stage-2 executable name is randomized.

---

## 5. Editorial Corrections v2.2 (December 27, 2026)

This pass refined claim phrasing, framework mappings, and citations. No new experiments were run, and raw Run-3, Run-4, and Run-5 evidence was not reopened.

1. **AV/EDR termination claims narrowed.** Only `SecurityHealthSystray.exe`, `SecurityHealthService.exe`, and two decoy processes named after Avast components were observed terminating. The title, Key Takeaways, Summary, Impact, and BYOVD sections were adjusted accordingly. The Defender engine and real third-party EDR products are described strictly as targets in the embedded lists.
2. **MITRE ATT&CK updated to v20.2.** `T1562.001` was replaced with `T1685`. Tactics for `T1112`, `T1574.001`, `T1497.003`, and `T1055.012`, as well as the technique names for `T1497.003` and `T1036.005`, were corrected.
3. **Sigma tags and YARA metadata aligned.** Sigma tags now use hyphens alongside `attack.stealth`, `attack.defense-impairment`, and `attack.t1685`, matching SigmaHQ repository conventions. The earlier published Sigma 2.1.0 tag specification still referenced `defense-evasion`. Detection logic was unchanged and rules were not re-executed.
4. **Limitations expanded.** Clarified that UAC bypass was observed only in Run-3, the MotW test queried zone values only, and the absence of `OpenProcess` from the IAT is a supporting indicator only.
5. **Hunting queries fixed.** Query 2 was converted from KQL to Sysmon EID 10 SPL because `OpenProcessApiCall` coverage for these target processes is undocumented. Query 5 switched from `orig_ip_bytes=16` to `orig_bytes=16`, and invalid `//` comments were removed from SPL queries. Queries have not been executed on their native platforms.
6. **Reference 7 replaced** with five cited sources including titles and URLs. The exact string `IpDates_i4` was not found in public reporting.
7. **Sanitization and editorial polish.** Defanged C2 domains in the appendix and ledger, stripped host usernames from paths, and tightened Key Takeaways and Executive Summary. Synchronized `report.docx` with `report.md`.

**Still open:** Raw evidence hashes for Run-4 and Run-5 have not yet been added to the manifest, the API resolution mechanism for `OpenProcess` in Stage-4 code has not been confirmed, SmartScreen behavior has not been tested, and the report does not yet include native tool screenshots of raw evidence.

---

## 6. Figure Additions v2.3 (December 27, 2026)

- **Figures 2, 3, and 6** (process tree, four Windows Security Service terminations, and 16-byte packet layout) were redrawn from Run-3 log and PCAP values already documented in the report. All three are labeled "Not a screenshot."
- **Figures 4 and 5** are authentic screenshots of the public LOLDrivers pages for `RCFlCtrl.sys` and `ardrv.sys`, captured December 27, 2026. Images were cropped only; content was unaltered.
- Former Figures 2 and 3 were renumbered to Figures 7 and 8.
- Native analysis tool screenshots (Event Viewer, Process Monitor, Wireshark) are not yet included because the raw evidence files were not present on the editing workstation.

---

## 7. v3 Redesign (December 27, 2026)

No new experiments were conducted and analytical conclusions remain unchanged. `report_v2` was preserved untouched.

- **Layout.** `report.docx` was rebuilt from `report.md` using a clean template featuring a cover summary table, table of contents, native Word heading styles, and standard Windows fonts.
- **Prose structure.** Dense paragraphs were split. Configuration fields, driver comparisons, and targeted security product lists were moved into structured tables. Imphash and Authentihash values were placed into the hash column. Two driver subsection headings were tightened.
- **Diagrams (Figures 1, 2, 3, 6, 8, 9)** were redrawn with larger typography using values already documented in the report.
- **LOLDrivers (Figures 4, 5)** were recaptured from the public pages so the cropped views clearly display the exact sample hashes matching this case.
- **PowerShell (Figures 7, 10, 11, 12, 13)** are authentic screenshots from the editing workstation. Figure 7 recalculates the packet formula. Figures 10 through 13 display the saved test logs in `detections/`; the tests were not re-executed.
- **Not yet included:** Event Viewer, Process Monitor, and Wireshark screenshots, as raw EVTX, PML, and PCAP files were not present on the editing workstation.
