rule MacOS_Stealer_AppleScript_PasswordPhish
{
    meta:
        description = "Fake AppleScript dialog asking for the macOS password (Atomic/AMOS, Cuckoo, Banshee stealer style)"
        severity = "critical"
        category = "stealer"
    strings:
        $o1 = "osascript" ascii
        $o2 = "display dialog" ascii nocase
        $h1 = "hidden answer" ascii nocase
        $h2 = "with hidden answer" ascii nocase
        $k1 = "login.keychain" ascii
        $k2 = "dscl . authonly" ascii
        $k3 = "Library/Keychains" ascii
        $k4 = "Cookies" ascii
        $k5 = "password" ascii nocase
    condition:
        $o2 and any of ($h*) and ($o1 or 2 of ($k*))
}

rule MacOS_Stealer_Harvest_Paths
{
    meta:
        description = "macOS code that gathers Keychain, browser and crypto wallet data"
        severity = "high"
        category = "stealer"
    strings:
        $p1 = "Library/Application Support/Google/Chrome" ascii
        $p2 = "Library/Application Support/BraveSoftware" ascii
        $p3 = "Library/Application Support/Firefox/Profiles" ascii
        $p4 = "Library/Keychains/login.keychain-db" ascii
        $p5 = "Library/Application Support/Exodus" ascii
        $p6 = "Library/Application Support/Electrum" ascii
        $p7 = "Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram" ascii
        $p8 = "Library/Application Support/Telegram Desktop" ascii
        $p9 = "Library/Cookies/Cookies.binarycookies" ascii
        $p10 = "Library/Application Support/Binance" ascii
        $x1 = "ditto -c -k" ascii
        $x2 = "/tmp/out.zip" ascii
        $x3 = "curl -X POST" ascii
    condition:
        5 of ($p*) or (3 of ($p*) and any of ($x*))
}

rule MacOS_Gatekeeper_Bypass
{
    meta:
        description = "Removes the quarantine flag or disables Gatekeeper to run apps Apple has not vetted"
        severity = "medium"
        category = "defense-evasion"
    strings:
        $g1 = /xattr\s+(-[rw]*d[rw]*|-c|-cr|-rc)\s+(com\.apple\.quarantine\s+)?/
        $g2 = "spctl --master-disable" ascii
        $g3 = "spctl --global-disable" ascii
        $g4 = "com.apple.quarantine" ascii
        $c1 = "curl " ascii
        $c2 = "chmod +x" ascii
        $c3 = "/tmp/" ascii
    condition:
        ($g2 or $g3) or ($g1 and $g4 and 2 of ($c*))
}

rule MacOS_LaunchAgent_Downloader
{
    meta:
        description = "LaunchAgent/LaunchDaemon that downloads and runs code from the Internet at every start"
        severity = "high"
        category = "persistence"
    strings:
        $plist = "<key>ProgramArguments</key>" ascii
        $d1 = /<string>[^<]{0,200}(curl|wget)\s[^<]{0,300}<\/string>/
        $d2 = /<string>[^<]{0,200}base64\s+(-d|--decode|-D)[^<]{0,200}<\/string>/
        $d3 = /<string>(\/bin\/)?(ba|z)?sh<\/string>\s*<string>-c<\/string>\s*<string>[^<]{0,50}(curl|python|osascript|eval)/
        $d4 = /<string>\/(tmp|private\/tmp|Users\/Shared|var\/tmp)\/[^<]+<\/string>/
    condition:
        $plist and any of ($d*)
}

rule MacOS_Keylogger_Indicators
{
    meta:
        description = "macOS keylogger indicators (system-wide keystroke capture and logging)"
        severity = "medium"
        category = "spyware"
    strings:
        $api1 = "CGEventTapCreate" ascii
        $api2 = "IOHIDManagerRegisterInputValueCallback" ascii
        $l1 = "keylog" ascii nocase
        $l2 = "keystrokes" ascii nocase
        $l3 = "[ENTER]" ascii
        $l4 = "[BACKSPACE]" ascii
    condition:
        any of ($api*) and 2 of ($l*)
}
