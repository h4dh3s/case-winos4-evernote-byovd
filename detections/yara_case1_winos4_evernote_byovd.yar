/*
 * YARA Detection Rules - Case 1 (Winos 4.0 / Evernote DLL Side-Loading & Dual BYOVD Loader)
 * Author: h4dh3s
 * Date: 2026-12-27 (v2)
 * ATT&CK Mapping: MITRE ATT&CK v20.2 (Enterprise)
 */

import "pe"

rule MAL_Winos4_Evernote_SideLoad_Loader_Dec2026 {
    meta:
        description = "Detects x86 DLL side-loading loader (EnCRaSHreP.dll) masquerading as Evernote Crash Reporter and Microsoft Edge/Copilot with VMProtect section and dual encrypted QT5 BYOVD resources"
        author = "h4dh3s"
        date = "2026-12-27"
        severity = "critical"
        sha256 = "7a22cf082edb61f8fa6add00c5b8fabe265a41d086c110d5e6bfd4b75b7cc2db"
        mitre_attack = "T1574.001, T1548.002, T1068, T1685, T1218.011"

    strings:
        $exp1 = "EnCrashRepExceptionFilter" ascii
        $exp2 = "_MicrosoftEdgeUpdateCore@16" ascii
        $exp3 = "CopilotoverlayunscaledimagespakDATA" ascii
        $rsrc1 = "QT5WEBENGINECORE" wide
        $rsrc2 = "QT5WEBENGINEWIDGETS" wide
        $sec_cn = { 2E E6 B7 BB E5 8A A0 } // ".添加" UTF-8 VMProtect section name
        // Stack-built "FaCai2024" marker + "IpDates_i4" registry write sequence (Winos 4.0 / ValleyRAT)
        $winos_marker = { C7 44 24 10 46 61 43 61 C7 44 24 14 69 32 30 32 66 C7 44 24 18 34 00 }
        $winos_ipdates = { C7 44 24 5C 49 00 70 00 }
        $hex_ms_settings = "C9FEC302E07A03A97AED93BC798F7279DF4CCA1E" wide

    condition:
        uint16(0) == 0x5A4D and
        pe.is_dll() and
        filesize < 10MB and
        (
            ($exp1 and $exp2 and $exp3) or
            ($rsrc1 and $rsrc2 and ($sec_cn or $winos_marker)) or
            ($winos_marker and $winos_ipdates) or
            ($hex_ms_settings and $exp2)
        )
}

rule HACKTOOL_BYOVD_RCFlCtrl_Ardrv_Drivers {
    meta:
        description = "Detects the two signed x64 vulnerable kernel drivers embedded in the Case 1 loader (OPSWAT ardrv.sys v4.3.31.1 and SGA Solutions RCFlCtrl.sys v4.0.5.1)"
        author = "h4dh3s"
        date = "2026-12-27"
        severity = "high"
        sha256_ardrv = "6b208ce68ba3f6c788bd89ba677ebf1c2407a55f9f43a42ea7207635634baf66"
        sha256_rcflctrl = "04bdcd0c70fb07e1c551be3078cf0e82cf53dd4dba3752b74e5db4a715933d16"
        mitre_attack = "T1068, T1685"

    strings:
        $ardrv_1 = "ardrv.sys" wide ascii
        $ardrv_2 = "AppRemover Driver" wide
        $ardrv_3 = "OPSWAT, Inc." wide
        $rcfl_1 = "RCFlCtrl.sys" wide ascii
        $rcfl_2 = "RedCastle Control Driver" wide
        $rcfl_3 = "SGA Solutions Co,. Ltd." wide
        $kern_term = "ZwTerminateProcess" ascii
        $kern_lookup = "PsLookupProcessByProcessId" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.subsystem == pe.SUBSYSTEM_NATIVE and
        filesize < 500KB and
        $kern_term and $kern_lookup and
        (all of ($ardrv_*) or all of ($rcfl_*))
}
