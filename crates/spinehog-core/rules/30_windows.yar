rule Win_PowerShell_DownloadCradle
{
    meta:
        description = "PowerShell downloads code from the Internet and runs it immediately (download cradle); legitimate installers sometimes do this too"
        severity = "medium"
        category = "downloader"
    strings:
        // download ... | iex   or   iex (... DownloadString ...)   on the same line
        $c1 = /(DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[^\n]{0,200}\|\s*(iex|Invoke-Expression)\b/ ascii wide nocase
        $c2 = /\b(iex|Invoke-Expression)\b[\s(]{1,4}[^\n]{0,120}(DownloadString|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)/ ascii wide nocase
        // The same command fetching an official installer (uv, .NET, Scoop, Chocolatey, Bun, Deno, rustup...).
        // Each one is subtracted from the count, so a file only matches when an unknown source is also present.
        $ok1 = /(DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[\s(]{1,4}['"]?https:\/\/(astral\.sh|dot\.net|get\.scoop\.sh|community\.chocolatey\.org|chocolatey\.org|bun\.sh|deno\.land|pixi\.sh|win\.rustup\.rs|get\.pnpm\.io|fnm\.vercel\.app|ohmyposh\.dev|aka\.ms)\/[^\n]{0,160}\|\s*(iex|Invoke-Expression)\b/ ascii wide nocase
        $ok2 = /\b(iex|Invoke-Expression)\b[\s(]{1,4}[^\n]{0,40}(DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[\s(]{1,4}['"]?https:\/\/(astral\.sh|dot\.net|get\.scoop\.sh|community\.chocolatey\.org|chocolatey\.org|bun\.sh|deno\.land|pixi\.sh|win\.rustup\.rs|get\.pnpm\.io|fnm\.vercel\.app|ohmyposh\.dev|aka\.ms)\// ascii wide nocase
    condition:
        filesize < 5MB and (#c1 > #ok1 or #c2 > #ok2)
}

rule Win_PowerShell_Hidden_Encoded
{
    meta:
        description = "Hidden PowerShell running a base64-encoded command, a typical malware technique"
        severity = "high"
        category = "downloader"
    strings:
        $ps = /powershell(\.exe)?|pwsh/ ascii wide nocase
        $h1 = /\s-(w|win|windowstyle)\s+h(idden)?\b/ ascii wide nocase
        $h2 = /\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ ascii wide nocase
        $h3 = /\s-(nop|noprofile)\b/ ascii wide nocase
    condition:
        $ps and $h2 and ($h1 or $h3)
}

rule Win_Mimikatz
{
    meta:
        description = "Mimikatz credential theft tool"
        severity = "critical"
        category = "credential-theft"
    strings:
        $m1 = "sekurlsa::logonpasswords" ascii wide nocase
        $m2 = "lsadump::sam" ascii wide nocase
        $m3 = "gentilkiwi" ascii wide nocase
        $m4 = "mimikatz" ascii wide nocase
        $m5 = "privilege::debug" ascii wide nocase
    condition:
        2 of them
}

rule Win_Ransomware_Preparation
{
    meta:
        description = "Deletes backups and disables recovery: a typical ransomware preparation step"
        severity = "high"
        category = "ransomware"
    strings:
        $v1 = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $v2 = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $v3 = /wbadmin(\.exe)?\s+delete\s+catalog/ ascii wide nocase
        $v4 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ ascii wide nocase
        $d1 = "Set-MpPreference -DisableRealtimeMonitoring" ascii wide nocase
        $d2 = "Add-MpPreference -ExclusionPath" ascii wide nocase
    condition:
        any of ($v*) or (any of ($d*) and filesize < 20MB)
}

rule Win_PE_Process_Injection
{
    meta:
        description = "PE file using the API set for injecting code into other processes (process injection / hollowing)"
        severity = "medium"
        category = "injection"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "QueueUserAPC" ascii
        $a6 = "SetThreadContext" ascii
    condition:
        uint16(0) == 0x5A4D and $a1 and $a2 and 2 of ($a3, $a4, $a5, $a6)
}

rule Win_Office_Macro_AutoExec
{
    meta:
        description = "Office document with an auto-run macro that executes system commands"
        severity = "medium"
        category = "macro"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $a1 = "AutoOpen" ascii nocase
        $a2 = "Document_Open" ascii nocase
        $a3 = "Workbook_Open" ascii nocase
        $a4 = "Auto_Open" ascii nocase
        $x1 = "WScript.Shell" ascii nocase
        $x2 = "powershell" ascii nocase
        $x3 = "URLDownloadToFile" ascii nocase
        $x4 = "Shell(" ascii nocase
        $x5 = "MSXML2.XMLHTTP" ascii nocase
    condition:
        $ole at 0 and any of ($a*) and any of ($x*)
}

rule Win_LNK_Malicious
{
    meta:
        description = "Malicious shortcut (.lnk) that launches hidden PowerShell/mshta/cmd"
        severity = "high"
        category = "dropper"
    strings:
        $hdr = { 4C 00 00 00 01 14 02 00 }
        $c1 = "powershell" ascii wide nocase
        $c2 = "mshta" ascii wide nocase
        $c3 = "cmd.exe /c" ascii wide nocase
        $c4 = "-windowstyle hidden" ascii wide nocase
        $c5 = "http" ascii wide nocase
    condition:
        $hdr at 0 and 2 of ($c*)
}
