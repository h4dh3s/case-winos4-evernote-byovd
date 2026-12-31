# Technical Appendix — Static Analysis, Disassembly, and Raw Telemetry for Case 1

- **Classification:** `TLP:CLEAR`
- **Date:** December 27, 2026
- **Scope:** Detailed PE offsets, section layout, import/export tables, BYOVD execution-path disassembly (`0x1001c200..0x1001c6c0`), MFC false-positive import verification (`SetWindowsHookExW`, `GetAsyncKeyState`, `BitBlt`, `AccessibleObjectFromWindow`), XOR keystream analysis, `a1c169ec-c5ac-44be-873b-36e82d3e955f/` artifacts, complete Frida trace, and PCAP/EVTX metric reconciliation. All static analysis of malicious binaries was conducted inside an isolated analysis VM (`wa-analysis-ready`) without executing the samples.

---

## 1. Complete Artifact Inventory & Cryptographic Hashes

| File | Size (B) | MD5 | SHA-1 | SHA-256 | Notes |
|---|---:|---|---|---|---|
| `32-PAN-JJHWG6500Z_A9C8D42B_3692.img` | 4,063,232 | `238ee853172a5d4137af29a648250426` | `d400658797ce099e753d2eecffa8e3ec83363909` | `fae6e33bf9d9e2f8c07bd2864970c3816704189747774a39b7ea1a5f4e347ea0` | UDF/ISO 9660 container (`ImgBurn v2.5.8.0`) |
| `JJHWG6500Z.exe` (`ts_submit_job_with_try.exe`) | 482,016 | `61498b958ee603c09c79180692dbb409` | `1090642c340261558bda3a7106a3f1854441f31d` | `22e6e483b3727c52d1a03a858f577bb58b92731a1e0c60a715db72a7813f1c08` | PE32 x86, Signed (`Evernote Corp.`, `EvernoteTray.exe` v6.9.7.6770, Imphash `ab5537b8e08ed5b26609beeb03333d30`) |
| `EnCRaSHreP.dll` | 2,962,944 | `e68ba3446ab7c019080c6fa510069326` | `2793d713494b17ee0f4d9c23c10355f1bfb6e42b` | `7a22cf082edb61f8fa6add00c5b8fabe265a41d086c110d5e6bfd4b75b7cc2db` | PE32 x86, Unsigned, VMProtect `.添加`, compile `2026-12-16 17:50:44 UTC`, Imphash `2f8c3057bce40aceb9798003a06a72aa` |
| `RCFlCtrl.sys` (`661838338283776588488592`, `.rsrc\QT5WEBENGINEWIDGETS`) | 107,160 | `e53dd75097a7afbb9bdf68713d47df01` | `8f0cb2d25448e326f4dcdb0d452b968938383d49` | `04bdcd0c70fb07e1c551be3078cf0e82cf53dd4dba3752b74e5db4a715933d16` | PE32+ x64 Native Driver, Signed (`SGA Solutions Co., Ltd.`, GlobalSign EV), Authentihash SHA-256 `7a91bee028b7db8d24a406115c973a3d05e8403d8dda50293a802f5e7610ae97`, Imphash `e6952bf01526fcb4c51de27a2dd72f93` |
| `ardrv.sys` (`.rsrc\QT5WEBENGINECORE`, loaded live in Run-5) | 17,224 | `1569d08f94cca34993ae1ccb763de7d0` | `590df795c95b229360abb5cd1d83c1eaef755e01` | `6b208ce68ba3f6c788bd89ba677ebf1c2407a55f9f43a42ea7207635634baf66` | PE32+ x64 Native Driver, Signed (`OPSWAT, Inc.`, Symantec), Authentihash SHA-256 `40d9ef785f8363522bd79f70b03c30f8e82902860b3d40cebff42f95130c8cd4`, Imphash `04becf2aed91570c44993f040922303d` |
| `a1c169ec-.../#{{=...(~%.inf` | 1,715 | `c1de31db5ea892308ffdba12bd086462` | `5f5dcc312584754142e6e98bee98fdede621aa1d` | `16813be39c6aad69f1b089ec0f661100ed006c872c60525e46d089fc3f5656e4` | High-entropy blob (`7.875`); not accessed during Run-3 |
| `a1c169ec-.../'^}[$...{$+'.cfg` | 1,381 | `f59c369c63947b65551140ad5f9670d6` | `92fc286a38bde588cc0cd360fac782f63b3e884a` | `abb5444e0767d5b5fe182ccc2accb7a6957a3290e83f6ad8c06f615be9dd8e34` | High-entropy blob (`7.870`); not accessed during Run-3 |
| `a1c169ec-.../~]```...&(!.doc` | 1,292 | `866e817619a85a7760c3a1ae3485e2f3` | `8609258afed10f3141c02929fb7c37b31a36bf1c` | `7e13c48a59de5f4b75b888909fa325106fe0460848e41c349cc2eca79a517337` | High-entropy blob (`7.850`); not accessed during Run-3 |
| `a1c169ec-.../KBDBASH.DLL` | 7,168 | `43950a63cb8691c53380fd9ea3a8156d` | `a0ada4b249c47ca9d5d0a48ca6ceef0ee2299459` | `fe0d0d0233a54021471847c4394abedcd75312476f5d5c08acd93892fb59a76d` | Clean Windows keyboard layout DLL (decoy/filler) |
| `a1c169ec-.../KBDTAT.DLL` | 7,680 | `7568ae210673458b1512dd174f4c8bc0` | `f3802e19698b58f5d7773c7bf4a3c31ee527720a` | `8ef214c87fa85769602d6e4546f4579db4feab5165cf8c37d09a277327126e27` | Clean Windows keyboard layout DLL (decoy/filler) |
| `a1c169ec-.../KBDTH2.DLL` | 7,168 | `96a3ee9451f9280aadb3e9b9420030e5` | `282b966d9e8323c3dadd567ba3d7ed70e8e869ec` | `50ad50aef2bc50742867bfb352d633276d306658d07be897bf409d600c6c49d1` | Clean Windows keyboard layout DLL (decoy/filler) |
| `a1c169ec-.../comres.dll` | 2,560 | `6a909940c7c8830891144fc89d97c219` | `ad5697dfa52e8547d608e6860597c6d7fd0ac4b7` | `059d00cb6da7e91d7027407e77d6c0494530b609b8a8ad13c99199d90a4b8d38` | Clean Windows COM resource DLL (decoy/filler) |

---

## 2. Section Layout & Export/Import Table of `EnCRaSHreP.dll`

- **ImageBase:** `0x10000000`, **AddressOfEntryPoint:** `0x00077fb0`, **TLS Callbacks VA:** `0x10138b24`

| Section | VirtualAddress | VirtualSize | RawOffset | RawSize | Characteristics | Entropy | Notes |
|---|---:|---:|---:|---:|---|---:|---|
| `.text` | `0x00001000` | `0x136aea` | `0x000400` | `0x136c00` | `0x60000020` (RX) | 6.73 | Custom helper code (`0x10001000..0x10025000`) + static MFC/CRT libraries (`0x1002a000..0x10136000`) |
| `.rdata` | `0x00138000` | `0x03a978` | `0x137000` | `0x03aa00` | `0x40000040` (R) | 5.99 | IAT (`0x10138000+`), 21 encrypted wide-hex strings (`0x1015fb64..0x10160b18`), string `"rc_logd.exe"` (`0x10160964`), MFC/ATL RTTI |
| `.data` | `0x00173000` | `0x00bca4` | `0x171a00` | `0x004a00` | `0xc0000040` (RW) | 4.01 | Global variables, `msedge_200_percent` hex data (`0x10174020`), configuration buffer `0x1017cdc8` |
| `.fptable` | `0x0017f000` | `0x000080` | `0x176400` | `0x000200` | `0xc0000040` (RW) | 0.00 | Zero-filled function table |
| `UPX0` | `0x00180000` | `0x010000` | `0x176600` | `0x010000` | `0xe0000040` (RWX) | 3.88 | 64 KB RWX section (masqueraded UPX section name) |
| `.添加` (UTF-8 `2E E6 B7 BB E5 8A A0 E5`) | `0x00190000` | `0x11cc8c` | `0x186600` | `0x11ce00` | `0x60000020` (RX) | 7.69 | VMProtect bytecode & handlers (primary orchestrator for BYOVD function calls, time-bomb, watchdog, C2, `URLDownloadToFileW`) |
| `.rsrc` | `0x002ad000` | `0x01fcee` | `0x2a3400` | `0x01fe00` | `0x40000040` (R) | 7.99 | Encrypted resources `QT5WEBENGINECORE` (ID 110, 17,224 B) & `QT5WEBENGINEWIDGETS` (ID 111, 107,160 B) |
| `.reloc` | `0x002cd000` | `0x0103e0` | `0x2c3200` | `0x010400` | `0x42000040` (R) | 6.65 | Base relocations |

### Export Table of `EnCRaSHreP.dll` (16 Symbols)
- `ord 1–7, 15`: `EnCrashRepClearInfo`, `EnCrashRepCreateDumpFile`, `EnCrashRepCreateStackFile`, `EnCrashRepExceptionFilter`, `EnCrashRepSetInfo`, `EnCrashRepSetOptions`, `EnCrashRepSubmitReport`, `MicrosoftEdgeUpdate` -> all jump to `RVA 0x1be70` (`jmp 0x10019296` -> `.添加`).
- `ord 16`: `_MicrosoftEdgeUpdateCore@16` (`RVA 0x1beb0` -> `jmp 0x101a172a` in `.添加`), invoked via `SysWOW64\rundll32.exe`.
- `ord 8–14`: Microsoft Edge/Copilot masquerade symbols (`CopilotoverlayunscaledimagespakDATA`, `LogoCopilot`, `LogoCopilotDev`, `SmallLogoCopilot`, `msedge_200_percent`).

### Summary of Notable IAT Xrefs (Verified in `wa-analysis-ready`)
- **Kernel Driver / BYOVD:** `OpenSCManagerW` (`0x10138038`, 5 xrefs in `0x1001c291..0x1001c565`), `CreateServiceW` (`0x1013803c`, `0x1001c2d1`), `StartServiceW` (`0x10138048`, `0x1001c3a0`), `DeleteService` (`0x10138054`, `0x1001c5a2`), `DeviceIoControl` (`0x1013835c`, `0x1001c680`). `OpenProcess` is not listed in the IAT, although Stage-4 code at `0x1001fa70..0x1001fb89` invokes it (Section 8); how this API is resolved has not yet been confirmed.
- **Downloader & Process Termination:** `URLDownloadToFileW` (`0x10138a4c`, invoked directly from `.添加` at `0x10270022`), `TerminateProcess` (`0x101383a8`, invoked from `.添加` at `0x101b9c1d` & `0x1029a268`).
- **Winos 4.0 Static Loader:** `RegSetValueExW` (`0x10138030`, `0x1001fa28` for the `IpDates_i4` value), `VirtualAlloc` (`0x101384f0`, `0x1001feba`, `0x1001ff9c`), `WriteProcessMemory` (`0x10138354`, `0x1002046f`, `0x10020bf3`).

---

## 3. Disassembly Evidence of Ring-0 BYOVD Execution (`0x1001c200..0x1001c6c0`)

All BYOVD helper routines reside in the `0x1001c200..0x1001c6be` block and are invoked directly from VMProtect `.添加` bytecode (0 callers in `.text`):

1. **`0x1001c200` (`OpenDriverDevice`):** Calls `CreateFileW(devicePath, GENERIC_READ|GENERIC_WRITE [0xc0000000], 0, NULL, OPEN_EXISTING [3], 0x80, NULL)` up to 3 attempts (with `Sleep(250)` backoff on `ERROR_FILE_NOT_FOUND=2` or `ERROR_PATH_NOT_FOUND=3`).
2. **`0x1001c260` (`InstallKernelService`):** Calls `OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE|SC_MANAGER_CONNECT [3])` followed by `CreateServiceW(hSCM, name, displayName, 0x10034, SERVICE_KERNEL_DRIVER [1], SERVICE_DEMAND_START [3], SERVICE_ERROR_NORMAL [1], imagePath, ...)`.
3. **`0x1001c340` (`StartKernelService`):** Calls `OpenSCManagerW` -> `OpenServiceW(..., 0x14)` -> `StartServiceW` (treats `ERROR_SERVICE_ALREADY_RUNNING=0x420` as success).
4. **`0x1001c5e0` (`SendByovdKillIoctl`) — Exact Callsite Matched in `Sysmon EID 10 CallTrace`:**

```asm
0x1001c613: cmp     edi, 0x85000158            ; RCFlCtrl.sys process-termination IOCTL
0x1001c619: jne     0x1001c660                 ; alternate branch (4-byte PID buffer, e.g., ardrv.sys)
0x1001c61b: mov     eax, dword ptr [ebp + 8]   ; target PID argument
0x1001c621: push    0x10160964                 ; ASCII string "rc_logd.exe" (RCFlCtrl validation token)
0x1001c626: mov     dword ptr [esp + 0x18], eax
...
0x1001c658: push    0x18                       ; nInBufferSize = 24 bytes (PID + "rc_logd.exe")
0x1001c65a: lea     eax, [esp + 0x28]
0x1001c65e: jmp     0x1001c67b
0x1001c660: ; non-0x85000158 branch: nInBufferSize=4, nOutBufferSize=4, buffer=[ebp+8] (PID)
...
0x1001c67b: push    eax                        ; lpInBuffer
0x1001c67c: push    edi                        ; dwIoControlCode
0x1001c67d: push    esi                        ; hDevice
0x1001c67e: call    dword ptr [0x1013835c]     ; IAT: KERNEL32.dll!DeviceIoControl
0x1001c684: mov     esi, eax                   ; <-- EXACT RETURN ADDRESS IN SYSMON EID 10!
```

### Address Resolution of `Sysmon EID 10 CallTrace` (Windows 10 Build `10.0.19045.2965`)
Each of the 5 `Sysmon EID 10` events (`GrantedAccess=0x00000001` from PID 7412 targeting `SecurityHealthSystray.exe` [1x] and `SecurityHealthService.exe` [4x]) records an identical call stack:
- `encrashrep.dll+0x1a541f` (VMProtect `.添加`) -> `encrashrep.dll+0x1c684` (immediately following `call [DeviceIoControl]`)
- `kernel32.dll+0x1fc4b` = **`DeviceIoControl+0x4b`** (export RVA `0x1fc00`)
- `kernelbase.dll+0x117350` = **`DeviceIoControl+0x40`** (export RVA `0x117310`)
- `ntdll.dll+0x72adc` = **`NtDeviceIoControlFile+0xc`** (export RVA `0x72ad0`) -> WOW64 transition -> kernel `RCFlCtrl.sys` -> `ntoskrnl.exe!ZwOpenProcess(0x1)` + `ZwTerminateProcess`.

### Internal Metadata of the BYOVD Drivers
- **`RCFlCtrl.sys`:** Devices `\Device\RCFlCtrl`, `\DosDevices\RCFlCtrl`, `\Device\RCFlFilt`; internal authentication string `"rc_logd.exe"`; PDB `d:\01_work\rc_win\01_redcastle_ver\08_rc_ver4009.0\64bitsrc\rcctrldrv_v6\objfre_wnet_amd64\amd64\RCFlCtrl.pdb`; IOCTL constant `0x85000158` at raw offset `0x91d4`.
- **`ardrv.sys`:** Devices `\Device\ardrv`, `\DosDevices\ardrv`; PDB `x:\buildagent\work\e8470f9961ced0e7\removal\ardrv\objfre_win7_amd64\amd64\ardrv.pdb`; imports `ZwTerminateProcess`, `ZwTerminateJobObject`, `PsLookupProcessByProcessId`.

---

## 4. Verification of MFC False-Positive Imports (Retraction of Keylogging/Screenshot/DOM Claims)

Four APIs previously cited as evidence of keylogging, screen capture, and WhatsApp DOM inspection were proven to originate exclusively from statically linked **Microsoft MFC** library code (`0x1002a000..0x100d5000`):

1. **`SetWindowsHookExW` (`0x10138888`, 3 xrefs):**
   - `0x1002f03d`: `push GetCurrentThreadId(); push 0; push 0x1002f968; push -1 [WH_MSGFILTER]; call SetWindowsHookExW` — standard MFC thread-local hook (`_AfxMsgFilterHook`), not a global keyboard hook (`WH_KEYBOARD_LL = 13`).
   - `0x10032e36`: `push GetCurrentThreadId(); push 0; push 0x100383ed; push 5 [WH_CBT]; call SetWindowsHookExW` — standard MFC thread-local hook (`AfxHookWindowCreate`) for `CWnd` window creation.
   - `0x10079cb1`: `jmp [SetWindowsHookExW]` thunk with **0 callers** in `.text`.
2. **`GetAsyncKeyState` (`0x10138784`, 2 xrefs):**
   - `0x100564ec`: checks `WM_KEYDOWN (0x100)` + `GetAsyncKeyState(VK_CONTROL=0x11)` + `VK_TAB (0x09)`, `VK_PRIOR (0x21)`, or `VK_NEXT (0x22)` and then calls `SendMessageW(hwnd, 0x475 [PSM_ISDIALOGMESSAGE], ...)` — standard MFC `CPropertySheet::PreTranslateMessage` implementation for dialog tab navigation.
   - `0x10079f57`: `jmp [GetAsyncKeyState]` thunk with **0 callers** in `.text`.
3. **`AccessibleObjectFromWindow` (`0x1013855c`, 1 xref):**
   - Thunk `0x100d5034` has only **1 caller** at `0x10034a09` (`push esi; push 0x1014a7a0; push 0 [OBJID_WINDOW]; push eax; call 0x100d5034`), which is standard MFC `CWnd` accessibility (MSAA) boilerplate, not browser/Electron DOM scraping.
4. **`BitBlt` (`0x101380b8`, 23 xrefs):**
   - All 23 references fall within `0x1004bb9c..0x100d4ddd` (standard MFC `CDC` & `CImageList` icon/bitmap rendering routines using ROPs `0xcc0020 [SRCCOPY]` and `0xee0086 [SRCPAINT]`).

---

## 5. `.rdata` String Decryption, `QT5` Keystream, and Winos 4.0 Markers

- **47-Byte `.rdata` Keystream (`0x1015fb64..0x10160b18`):** `9ab18556b73b51ec26aedffd2adc372a8301993354a37339bc0bea9ca56fb9eca51f952b7ac90034a59c461c3c3520`.
  Decrypted strings include: `Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`, `SOFTWARE\CLASSES\MS-SETTINGS\SHELL\OPEN\COMMAND`, `DELEGATEEXECUTE`, `\SYSTEM32\COMPUTERDEFAULTS.EXE`, `avp.exe`, `avpmapp.exe`, `arwsrvc.exe`, `sophosHealth.exe`, `bdservicehost.exe`, `../../USERS/PUBLIC/%s/%s`, `\SYSWOW64\RUNDLL32.EXE`, `\SYSTEM32\CMD.EXE`.
- **Driver Resource Keystream (`QT5WEBENGINEWIDGETS` / `QT5WEBENGINECORE`):** Non-periodic for periods <= 256 bytes; first 32 bytes are `ea9d154f746f8f22bfa42f08ee4a24128e231458a3585903957e2c083502b449` (identical across both resources, enabling full decryption of `QT5WEBENGINECORE` into the 17,224-byte `ardrv.sys`).
- **Winos 4.0 / ValleyRAT Markers (`0x1001f8e0`):** Constructs stack string `FaCai2024` (`0x61436146`, `0x32303269`, `0x34`), copies a `0x12a0`-byte (4,768-byte) configuration structure from `0x1017cdc8`, and writes a `REG_BINARY` value named **`IpDates_i4`** under `HKLM\SOFTWARE`. This code path **did not execute during Run-3**.

---

## 6. PCAP/Sysmon Network Metrics Summary & Lab Clock Anomaly (Run-3)

### PCAP vs. FakeNet vs. Sysmon Timestamp Reconciliation
- `vmtoolsd.exe` (PID 2424) is recorded in `System.evtx` EID 1 (`Kernel-General`) automatically resynchronizing the guest clock when `vmrun snapshot` ran: `2026-12-18 03:05:00.167 UTC` jumped to `2026-12-27 04:19:58.511 UTC`.
- Because `Set-Date` was set backward to `2026-12-18` while the Sysmon v15.22 service was already running, the `EventData.UtcTime` field in EID 3 and EID 22 experienced QPC-based clock drift (`2026-12-19` / `2026-12-27`), whereas `System.TimeCreated`, PCAP `frame.time`, and `fakenet.log` remained consistent and are used as the authoritative time reference.
- PCAP Frame #1 was captured at `2026-12-18 10:00:40.828 WIB` (`rel=0.000 s`), rather than `10:00:33 WIB` (the FakeNet process start timestamp in the filename). Accordingly, Frame #1362 (`rel=40.921 s`, DNS query for `shjwnq[.]cc`) falls precisely at `10:01:21.749 WIB` (`03:01:21.749 UTC`), and Frame #1370 (`rel=41.250 s`, first 16B frame) falls at `10:01:22.078 WIB` (`03:01:22.078 UTC`).

### Traffic Breakdown for `PID 7412` (`ts_submit_job_with_try.exe`)
- **Sysmon EID 3 (291 events total):** `145` UDP/53 (`192.168.153.128:53`), `73` TCP/80 (`192.0.2.123:80`), `73` TCP/443 (`192.0.2.123:443`). Of those 146 TCP connections, 2 were TLS connections to `sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com:443` and 1 was HTTP to `ctldl.windowsupdate.com:80`, leaving **143 TCP attempts to `shjwnq[.]cc`**.
- **PCAP (original outbound side `192.168.153.128 -> 192.0.2.123`):** **138 binary 16-byte frames** (`69` on port 80, `69` on port 443; `275` frames when including WinDivert loopback reflections). `GetTickCount()` span inside the payload (`offset +4`, `uint32 LE`): Frame #1370 `182,234 ms` through Frame #11766 `785,192 ms` = **`602.958 seconds` (`10.05 minutes`)**, comprising 94 short intervals (mean `1.295 s`) and 43 inter-cycle intervals (mean `11.191 s`).
- **Verification of `~<32-digit>.Bat` Contents:** All four temporary batch files executed by `cmd.exe /c` (`PID 8028, 6764, 2704, 6536`) measured exactly `1,447 bytes` with `SHA-256: FE4B63AD9F486B7664C240397CCDEE91FABF15DF5CCD39B80B0EEAA6A47B86E4` (`MD5: C3DB1EC52176574CD44762A7407F3905`) in Sysmon EID 23 — bit-for-bit identical to the default FakeNet-NG HTML response (`tcp.stream 58`).

---

## 7. Audit of 14 WhatsApp & Browser Honeyfiles

`prep_wa_baseline.ps1` planted **14** decoy files; the post-detonation collection script (`dyn_collect_case1_run3.ps1`) verified hashes for only **8** paths (7 `INTACT`, 1 `Chrome\Local Storage\leveldb\000003.log` reporting `MISSING`, matching Run-1 & Run-2 due to Chrome startup rotation) and **did not** hash-check the other 6 paths (Edge Local Storage, Firefox `logins.json`, `key4.db`, `whatsapp_session_honey.sqlite`, WhatsApp Electron IndexedDB, and UWP `settings.db`). However, a full scan across all **7,954,951 rows** of Run-3 `procmon.csv` confirmed **0 filesystem operations** (`CreateFile`, `ReadFile`, `QueryDirectory`, `QueryOpen`, `WriteFile`) by any malware process (`PID 3300, 4376, 7412, 7364, 7608, 8028, 6764, 2704, 6536`) targeting any of the 14 honeyfile paths or browser profiles, WhatsApp, Desktop, Documents, and Downloads directories.

---

## 8. Complete Custom Function Map of `EnCRaSHreP.dll` (`0x10001000..0x1002b000`)

Scanning `0xCC` padding boundaries across the custom code range preceding the statically linked Microsoft MFC library (`~0x10028740`) identified **1,174 functions**. The primary subsystems directly tied to the attack chain are mapped below:

| VA Range | Component / Subsystem | Key Mechanisms & APIs | Execution Status |
|---|---|---|---|
| `0x100011e0..0x1000dfff` | **HP-Socket** asynchronous network client | `WSAStartup`, `WSAEventSelect`, `CreateWaitableTimerW`, `timeGetTime`, `setsockopt(SO_SNDBUF/SO_RCVBUF=0x40000)`; `0x10002280` (XOR obfuscator `+0x36` mod 10); `0x1000ad20` (16B teardown packet `0x1015c518`); `0x1000b930`/`0x1000c3c0` (UDP/ARQ client magic `0xbb4f` for unused `t3:0`); `0x10009060`/`0x10009d30` jump into VMProtect `.添加`. | Observed (TCP) / Static (UDP ARQ) |
| `0x1000e090..0x1000e14f` | Target process enumerator | `CreateToolhelp32Snapshot` + `Process32FirstW`/`Process32NextW`, comparing process names (used for AV scanning). | Observed |
| `0x1000e150..0x1000e39e` | Recursive directory creator | `GetFileAttributesW` + `CreateDirectoryW`. | Observed |
| `0x1000e3a0..0x1000e567` | Token privilege enabler | `OpenProcessToken(TOKEN_ADJUST_PRIVILEGES)` + `LookupPrivilegeValueW` + `AdjustTokenPrivileges(SE_PRIVILEGE_ENABLED=2)` over a vector of privilege names. | Static |
| `0x1000e570..0x1000e715` | Elevation check gate | Verifies whether the token user SID is `NT AUTHORITY\SYSTEM` (`S-1-5-18`) **or** a member of `BUILTIN\Administrators` (`S-1-5-32-544`) with a non-zero `TokenElevation` (`TokenInfoClass=0x14`). | Observed |
| `0x1000e9a0..0x1000ed08` | 16-byte RC4 file decryptor | `CreateFileW` -> `CreateFileMappingW` -> `MapViewOfFile` -> standard RC4 (16-byte key, `and ecx, 0xf`) -> `WriteFile`. | Observed |
| `0x10017c10..0x100180d3` | Orphaned *system tray* icon cleaner | `0x10017c80` enumerates top-level windows (`EnumWindows`), *message-only* windows (`FindWindowExW(HWND_MESSAGE=-3)`), and *child windows* (`EnumChildWindows`) belonging to terminated PIDs; `0x10017f30`/`0x10017f80` calls `Shell_NotifyIconGetRect`; `0x10017fe0`/`0x10018060` removes orphaned icons via `Shell_NotifyIconW(NIM_DELETE=2)`. | Static |
| `0x10019300..0x100193b5` | Stage-2 thread dispatcher | `Sleep(15000)` (`0x3a98`), invokes `0x100180e0` (VMProtect) & `0x10015ec0` (`vision.theme-light.svg`), then spawns 3 worker threads (`0x10016c90`, `0x10016e20`, `0x100171c0`). | Observed |
| `0x1001b3a0..0x1001b8a6` | Folder name & DLL casing randomizer | `0x1001b3a0`/`0x1001b5d0` generates random folder names (`A-Za-z` + `~`@!(),+=[]{}#$%'^&` + 10 digits); `0x1001b6f0` uses a Mersenne Twister PRNG (`mt19937`, constant `0x6c078965`, 624 words) to randomize alphabetic casing (producing `ENCrAsHReP.Dll`). | Observed |
| `0x1001be70` & `0x1001beb0` | DLL export entry points | `EnCrashRep*` / `MicrosoftEdgeUpdate` (`0x1001be70`) & `_MicrosoftEdgeUpdateCore@16` (`0x1001beb0`) jump directly into VMProtect `.添加` handlers. | Observed |
| `0x1001c1f0..0x1001c6be` | BYOVD kernel driver engine | `OpenDriverDevice`, `InstallKernelService`, `StartKernelService`, `DeleteKernelService`, `SendByovdKillIoctl` (`0x85000158` + `"rc_logd.exe"` for `RCFlCtrl.sys`; 4-byte PID buffer for `ardrv.sys` IOCTL `0x00222000`). | Observed (both) |
| `0x1001f5f0..0x1001f6e6` | Process watchdog helper | `CreateProcessW` -> `WaitForSingleObject(3000)` -> polls `OpenMutexW(0x1f0001)` up to 80 times every 100 ms (8 seconds) -> 3-second pause -> re-checks `OpenMutexW` to confirm the peer process remains alive. | Observed |
| `0x1001fdc0..0x1002019b` | Stage-4 shellcode receiver & cache | Ignores packets prefixed with `0xc9`; for `0x65`-byte (101 B) packets, reads cache from `HKCU\Console\0` (`REG_BINARY`) and requests an updated plugin (`0x05` + `*.dll_bin`) on version mismatch; upon receiving the full shellcode, allocates RWX memory (`VirtualAlloc`), writes `0xa44 B header + shellcode` to `HKCU\Console\0`, and starts thread `0x1001f8e0`. | Static |
| `0x1001f8e0..0x10020dc0` | `FaCai2024` patcher, `IpDates_i4` writer, & *Process Hollowing* | Patches the `FaCai2024` marker in shellcode with the `0x12a0 B` configuration block (`0x1017cdc8`), writes the `IpDates_i4` (`REG_BINARY`) **value** under `HKLM\SOFTWARE`, then executes shellcode directly (`call [0x1017ec14]`) or injects it into a *suspended* system process (`0x100207e0`: `GetSystemDirectoryA` -> `CreateProcessA(4)` -> `VirtualAllocEx(RWX)` -> `WriteProcessMemory` -> `0x10020490` `GetThreadContext`/`SetThreadContext(Eax)`/`ResumeThread`) with a 3-second supervision loop (`OpenProcess` + `GetExitCodeProcess == 0x103`; `OpenProcess` is absent from the IAT and its resolution mechanism remains unconfirmed). | Static |
| `0x100215f0..0x10021bff` | Wide-hex RC4 string decryptor | `0x10021940` converts UTF-16LE to multibyte and calls `0x100215f0` (standard 256-byte RC4 KSA + PRGA with post-use buffer zeroing; error string `"Invalid hex string length"`). | Observed |

---

## 9. Full RC4 Decryption of Winos 4.0 Configuration (`msedge_200_percent`) and AV/EDR Target Lists

Frida 17 instrumentation of function `0x100215f0` (`dynamic_run5_verify/frida_stage2_normal_v2.log`) recovered both RC4 keys directly from memory:

1. **RC4 Key #1 (`.rdata` wide-hex strings):** `AB2E4C78F3CA9A79BE1BB448B76E80DEBB382858` (40 ASCII characters; stored directly as a wide string in `.rdata` at `0x1015c660`).
2. **RC4 Key #2 (`msedge_200_percent` @ `.data` `0x10174020`):** `A9C8D42B5CDE2071CB0` (19 ASCII characters; its first 8 characters `A9C8D42B` match the tag in the container filename `32-PAN-JJHWG6500Z_A9C8D42B_3692.img`, while its reverse `0BC1702EDC5B24D8C9A` is used as the primary mutex name).

### Offline Reproduction Script for `msedge_200_percent` Decryption (100% Offline)
```python
def rc4(data: bytes, key: bytes) -> bytes:
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0; out = bytearray(len(data))
    for k, b in enumerate(data):
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[k] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)

# m200_hex = 520 UTF-16LE characters from EnCRaSHreP.dll @ VA 0x10174020
pt_rev = rc4(bytes.fromhex(m200_hex[::-1]), b"A9C8D42B5CDE2071CB0")
config = pt_rev.decode("gb18030")[::-1]
```

### Complete Decrypted Winos 4.0 Configuration (260 Bytes)
```text
|0BC1702EDC5B24D8C9A$hxxps://sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com/hdsnjksdn.bat@2026-12-21#|A1:shjwnq[.]cc|o1:443|t1:1|S2:shjwnq[.]cc|o2:80|t2:1|p3:127.0.0.1|o3:450|t3:0|dd:10|cl:30|fz:默认|bb:12170230|bz:2026.12.17|jp:0|bh:0|ll:0|dl:0|sh:0|kl:0|bd:0|
```

| Field | Value | Technical Meaning |
|---|---|---|
| Header before `$` | `0BC1702EDC5B24D8C9A` | Primary Stage-1/Stage-2 mutex (reverse of RC4 key `A9C8D42B5CDE2071CB0`) |
| URL between `$` and `@` | `hxxps://sharenlaona147258[.]oss-ap-northeast-1[.]aliyuncs[.]com/hdsnjksdn.bat` | Stage-3 batch script URL (downloaded via `URLDownloadToFileW`) |
| Date between `@` and `#` | `2026-12-21` | Hard expiration date (*time-bomb kill-switch*) |
| `A1` / `o1` / `t1` | `shjwnq[.]cc` / `443` / `1` | Primary C2, port 443, transport `1` (TCP) |
| `S2` / `o2` / `t2` | `shjwnq[.]cc` / `80` / `1` | Secondary C2, port 80, transport `1` (TCP) |
| `p3` / `o3` / `t3` | `127.0.0.1` / `450` / `0` | Tertiary C2 (inactive/loopback), transport `0` (HP-Socket UDP/ARQ `0xbb4f`) |
| `dd` / `cl` | `10` / `30` | 10-second wait/reconnect interval (consistent with the ~11.2 s beacon cycle) / policy parameter 30 |
| `fz` | `默认` (GB18030 `C4 AC C8 CF`) | Winos 4.0 bot group (*fēnzǔ* = "Default") |
| `bb` / `bz` | `12170230` / `2026.12.17` | Build version (`12-17 02:30`) and campaign date remark (`2026.12.17`) |
| `jp`, `bh`, `ll`, `dl`, `sh`, `kl`, `bd` | All `0` | Seven Winos 4.0 runtime feature flags disabled in this build |

### RC4-Decrypted AV/EDR Target Lists (`AB2E4C78...`)

The following summary lists the targeted security processes. Processes actually observed being terminated were limited to `SecurityHealthSystray.exe` and `SecurityHealthService.exe` (Run-3), plus the decoy processes `aswEngSrv.exe` and `AFWSERV.exe` (Run-5).

- **`ardrv.sys` Driver List (`.rdata` `0x1015c6f8`, 457 bytes, 49 entries — Gen Digital / Avast / AVG / Norton / Symantec ecosystem):**
  `AFWSERV|ASWENGSRV|ASWTOOLSSVC|AVEMUPDATE|ASWIDSAGENT|NORTONSVC|NORTONUI|NLLTOOLSSVC|NORTONSVC|WSC_PROXY|VPNSVC|SYMCORPUI|AVASTSVC|AVASTUI|AVASTSVC|ICARUS|...|ICARUS_UI|OVERSEER|WA_3RD_PARTY_HOST_32|WA_3RD_PARTY_HOST_64|AVG|AVGNT|AVGSERV|DRIVERUPDSVC|AVGSVC|AVGTOOLSSVC|AVGUI|AVASTBROWSERUPDATE|CCSVCHST|SMC|SMCGUI|DOSCAN|SAVUI|SEPLIVEUPDATE|SNAC64|SEPWSCSVC64`.
- **`RCFlCtrl.sys` Driver List (`.rdata` `0x1015cea0`, 2,682 bytes, >220 entries — Defender/MDE + global & regional EDR/AV):**
  Includes Windows Defender & MDE (`MPCMDRUN`, `SECURITYHEALTHSYSTRAY`, `MSMPENG`, `NGCISO`, `SECURITYHEALTHHOST`, `SECURITYHEALTHSERVICE`, `MPDEFENDERCORESERVICE`, `NISSRV`, `MSSENSE`, `SENSEIR`, `DEFENDERSESSIONHELPER`, `DEFENDERAIPLATFORMHOST`), McAfee/Trellix (`MC-FW-HOST`, `MCSHIELD`, `MFEMMS`, `MFEAVSVC`, `MFEVTPS`, `MACMNSVC`, `MASVC`), Kaspersky (`AVP`, `AVPUI`, `AVPSUS`, `KLNAGENT`, `AVPMAPP`), Avira, Trend Micro (`TMLISTEN`, `PCCNTMON`, `NTRTSCAN`, `TMCCSF`, `TMBMSRV`), Bitdefender (`BDNTWRK`, `BDSERVICEHOST`, `BDAGENT`, `VSSERV`, `SECCENTER`), ESET (`EKRN`, `EGUI`, `EFWD`, `ESETSERVICE`), Emsisoft, F-Secure, G DATA, ClamAV, Sophos (`SOPHOSHEALTH`, `SOPHOSUI`, `SOPHOSNETFILTER`, `SOPHOSCLEAN`, `SOPHOSFS`), BullGuard, **CrowdStrike Falcon** (`CSFALCONSERVICE`, `WINDOWSSENSOR`), **SentinelOne** (`SENTINELAGENT`, `SENTINELSERVICEHOST`, `SENTINELHELPERSERVICE`, `SENTINELSTATICENGINE`), Cylance, Carbon Black (`REPMGR64`, `REPWSC64`), **Palo Alto Cortex XDR / Traps** (`CYVERASERVICE`, `CYVERACONSOLE`, `TRAPSAGENT`, `CYSERVER`, `TLAWORKER`), Check Point/ZoneAlarm, Heimdal, FortiClient, Ensign EDR, CyberArk, Acronis (`AAKORE`, `MMS`, `CYBER-PROTECT-SERVICE`, `TRUEIMAGEHOMESERVICE`), AhnLab V3 (`V3RC`, `V3SVC`, `V3LITE`), ALYac (`AYAGENT`, `ALYAC`), HitmanPro, OneDrive (`ONEDRIVE*`), eScan, **Smadav** (`SMADAVPROTECT32`, `SMADAVPROTECT64`, `SMRTP`, `SMADAV-UPDATER` — Indonesian local antivirus), Cisco AMP (`SFC`, `AMPCLI`), and K7 Security (`K7TSECURITY`, `K7RTSCAN`, `K7SYSMON`, etc.).

---

## 10. 16-Byte C2 Handshake Protocol Formula & Suricata 7.0.10 Validation

Based on function `0x10002280` (XOR routine with constant `+0x36`) and mathematical verification across all 138 binary 16-byte frames in the Run-3 PCAP (`packets_20261218_100033.pcap`):
- Bytes `[0..3]`: `10 00 00 00` (16-byte packet length, `uint32 LE`).
- Bytes `[4..7]`: `tick = GetTickCount()` (`uint32 LE`).
- Byte `[12]`: `0xD7 ^ (tick & 0xFF)` (matched 138/138 frames).
- Byte `[13]`: constant `0x00` across all 138/138 frames (leveraged by Suricata rule `sid:2026122702` rev:3).
- Byte `[14]`: `0x04 ^ ((tick + 0x36) & 0xFF)` and Byte `[15]`: `0x00 ^ ((tick + 0x36) & 0xFF)` (matched 138/138 frames).

Live engine validation using **Suricata 7.0.10 RELEASE** against the Run-3 PCAP confirmed:
- `suricata -T`: 4 rules passed syntax validation, 0 failed.
- `sid:2026122702` rev:3 (`stream_size:client,=,17` accounting for 1 SYN byte + 16 payload bytes + `content:"|00|"; offset:13; depth:1;`) triggered **275 alerts** (138 original outbound frames + 137 local FakeNet-NG NAT reflections) with **0 false positives** across all 518 HTTP transactions and 156 TLS sessions. (An earlier draft `rev:2` using `app-layer-protocol:!http` & `stream_size:client,=,16` triggered 0 alerts before being corrected against live engine output.)

---

## 11. Isolated Verification Experiments — Run-4 & Run-5 (`wa-analysis-ready`)

Run-4 and Run-5 were executed from an already-elevated session, causing the `0x1000e570` elevation check to pass immediately without re-exercising `CMSTPLUA`. UAC bypass was observed exclusively in Run-3.

### A. Mark-of-the-Web Propagation Test (Run-4, Windows 10 Pro 22H2 Build `10.0.19045.2965`, `KB5026361`)
1. Attaching a `Zone.Identifier` ADS (`ZoneId=3`, 151 bytes, `ReferrerUrl=https://web.whatsapp.com/`) to a copy of the `.img` confirmed `MapUrlToZone=3` and `IZoneIdentifier=3`.
2. After mounting to UDF drive `E:` (`Mount-DiskImage`), `E:\JJHWG6500Z.exe` and `E:\EnCRaSHreP.dll` carried no NTFS ADS (`:$DATA` only; `IZoneIdentifier::Load` = `0x80070002`), **yet `IInternetSecurityManager::MapUrlToZone` dynamically returned `zone=3` (Internet Zone) for both files on `E:`**.
3. When `E:\JJHWG6500Z.exe` was copied out to NTFS via either PowerShell `Copy-Item` or `Shell.Application::CopyHere`, no ADS stream was created and `MapUrlToZone` reverted to `zone=0`.
4. Limitation: this test only queried zone values. Whether SmartScreen displays a warning or blocks the validly signed Evernote binary was not tested.

### B. Bidirectional Mutual Watchdog Test (Run-4 & Run-5, Sysmon EVTX)
- **Run-5 Direction 1 (`rundll32.exe` respawns Stage-2 within 33 ms):**
  - `03:00:34.305 UTC` (`Sysmon EID 5`): `CFDictionary.GetBoolean.exe` (`PID 6344`) was forcibly terminated.
  - `03:00:34.338 UTC` (`Sysmon EID 1`): `rundll32.exe` (`PID 6572`, `_MicrosoftEdgeUpdateCore@16`, mutex `9F876116259BF0CB24A`) immediately spawned `CFDictionary.GetBoolean.exe` (`PID 6612`, `PPID 6572`, High integrity) **33 milliseconds later**.
- **Run-4 & Run-5 Direction 2 (Stage-2 respawns `rundll32.exe`):**
  - Run-4 (steady state): `rundll32.exe` (`PID 1344`) was terminated at `03:01:10.009 UTC` -> `CFDictionary.GetBoolean.exe` (`PID 6080`) launched `cmd.exe /c start ""` (`PID 6632`) -> `rundll32.exe` (`PID 6596`) at `03:01:10.942 UTC` (**0.91 seconds**).
  - Run-5 (post-Stage-2 respawn): `rundll32.exe` (`PID 6572`) was terminated at `03:00:40.446 UTC` -> `PID 6612` completed its 15-second initialization delay (`0x10019329`) and then spawned `cmd.exe` (`PID 6252`) -> `rundll32.exe` (`PID 4100`) at `03:00:51.035 UTC` (**10.56 seconds**).

### C. Conditional Second-Driver Trigger Test for `ardrv.sys` (Run-5)
- Running two decoy processes named `aswEngSrv.exe` (`PID 5960` / `1972`) and `AFWSERV.exe` (`PID 6032` / `2188`, both drawn from the 49-entry `0x1015c6f8` list) automatically caused the loader to extract `QT5WEBENGINECORE`, register and load the **`ardrv` (`TYPE: 1 KERNEL_DRIVER`, `STATE: 4 RUNNING`)** kernel service, and terminate both decoy processes from Ring-0 (`aswEngSrv_alive=False`, `AFWSERV_alive=False` across two consecutive trials: `ardrv_status.txt` & `ardrv_status_v2.txt`).
