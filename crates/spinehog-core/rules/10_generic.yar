rule Generic_ReverseShell
{
    meta:
        description = "Reverse shell code: opens a shell and sends it to the attacker's machine"
        severity = "high"
        category = "backdoor"
    strings:
        $a1 = /bash\s+-i\s*>&\s*\/dev\/(tcp|udp)\//
        $a2 = /sh\s+-i\s*>&\s*\/dev\/(tcp|udp)\//
        $a3 = /\bnc(at)?\s+(-[a-z]*\s+)*-e\s+\/bin\/(ba)?sh/
        $a4 = "pty.spawn(\"/bin/" ascii
        $a5 = /0<&\d+;\s*exec\s+\d+<>\/dev\/tcp\//
        $a6 = /socat\s+(exec|system):['"]?(\/bin\/)?(ba)?sh/ nocase
        $py1 = "socket.socket(" ascii
        $py2 = "os.dup2(" ascii
        $py3 = "subprocess.call([\"/bin/" ascii
    condition:
        any of ($a*) or all of ($py*)
}

rule Generic_CryptoMiner
{
    meta:
        description = "Unauthorized cryptocurrency miner (cryptojacking)"
        severity = "high"
        category = "miner"
    strings:
        $s1 = "stratum+tcp://" ascii nocase
        $s2 = "stratum+ssl://" ascii nocase
        $s3 = "--donate-level" ascii
        $s4 = "xmrig" ascii nocase
        $s5 = "randomx" ascii nocase
        $s6 = "cryptonight" ascii nocase
        $s7 = "\"nicehash\"" ascii
    condition:
        ($s1 or $s2) or 3 of them
}

rule Generic_Webshell_PHP
{
    meta:
        description = "PHP webshell: executes commands from HTTP parameters"
        severity = "high"
        category = "webshell"
    strings:
        $php = "<?php" ascii nocase
        $e1 = /eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(/ nocase
        $e2 = /(eval|assert|system|passthru|shell_exec|exec|popen)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[/ nocase
        $e3 = /preg_replace\s*\(\s*['"].{1,40}\/e['"]/ nocase
        $e4 = /\$_(POST|GET|REQUEST)\s*\[\s*['"][^'"]{1,20}['"]\s*\]\s*\(\s*\$_(POST|GET|REQUEST)/ nocase
    condition:
        $php and any of ($e*)
}

rule Generic_Downloader_PipeToShell
{
    meta:
        description = "Downloads a script from the Internet and runs it immediately (curl/wget | sh)"
        severity = "medium"
        category = "downloader"
    strings:
        $p1 = /(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b/
        $p2 = /(ba|z)?sh\s+-c\s+["']?\$\((curl|wget)\s/
        $b64 = /echo\s+['"]?[A-Za-z0-9+\/=]{80,}['"]?\s*\|\s*base64\s+(-d|--decode|-D)\s*\|\s*(ba|z)?sh/
    condition:
        any of them
}

rule Generic_Infostealer_BrowserData
{
    meta:
        description = "Harvests passwords, cookies and crypto wallets from browsers and apps (infostealer)"
        severity = "high"
        category = "stealer"
    strings:
        $b1 = "Login Data" ascii wide
        $b2 = "Web Data" ascii wide
        $b3 = "Local State" ascii wide
        $b4 = "encrypted_key" ascii wide
        $b5 = "cookies.sqlite" ascii wide
        $b6 = "logins.json" ascii wide
        $b7 = "key4.db" ascii wide
        $w1 = "wallet.dat" ascii wide
        $w2 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w3 = "Exodus" ascii wide
        $w4 = "Electrum" ascii wide
        $w5 = "atomic/Local Storage" ascii wide
        $t1 = "Telegram Desktop" ascii wide
        $t2 = "tdata" ascii wide
        $t3 = "dQw4w9WgXcQ:" ascii wide
        $t4 = "discord" ascii wide nocase
    condition:
        filesize < 50MB and 4 of ($b*) and (2 of ($w*) or 2 of ($t*))
}

rule Generic_Ransomware_Note
{
    meta:
        description = "Ransomware ransom note"
        severity = "high"
        category = "ransomware"
    strings:
        $r1 = "your files have been encrypted" ascii wide nocase
        $r2 = "all your files are encrypted" ascii wide nocase
        $r3 = "to decrypt your files" ascii wide nocase
        $k1 = "bitcoin" ascii wide nocase
        $k2 = ".onion" ascii wide nocase
        $k3 = "tor browser" ascii wide nocase
        $k4 = "private key" ascii wide nocase
        $k5 = "do not rename" ascii wide nocase
    condition:
        filesize < 10MB and any of ($r*) and 2 of ($k*)
}
