// Generic, explainable heuristics. These indicate *suspicious* content, never
// a confirmed infection; administrators legitimately use some of these patterns.

rule PowerShell_EncodedCommand
{
    meta:
        albiz_kind = "suspicious"
        severity = "medium"
        confidence = "low"
        description = "Script or shortcut launches PowerShell with a base64-encoded command"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = /\s-(e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
    condition:
        filesize < 5MB and $ps and $enc
}

rule PowerShell_Download_And_Execute
{
    meta:
        albiz_kind = "suspicious"
        severity = "medium"
        confidence = "low"
        description = "Script downloads content and executes it in memory (IEX + web download)"
    strings:
        $iex1 = "Invoke-Expression" nocase ascii wide
        $iex2 = /\biex\s*[\(\$]/ nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "Invoke-WebRequest" nocase ascii wide
        $dl3 = "Net.WebClient" nocase ascii wide
    condition:
        filesize < 5MB and any of ($iex*) and any of ($dl*)
}

rule UPX_Packed_PE
{
    meta:
        albiz_kind = "informational"
        severity = "informational"
        confidence = "medium"
        description = "Executable is packed with UPX (common in both legitimate tools and malware)"
    strings:
        $mz = "MZ"
        $u0 = "UPX0"
        $u1 = "UPX1"
    condition:
        $mz at 0 and $u0 and $u1
}
