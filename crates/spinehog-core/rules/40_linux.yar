rule Linux_LD_Preload_Rootkit
{
    meta:
        description = "Userland rootkit using /etc/ld.so.preload to hide processes/files"
        severity = "high"
        category = "rootkit"
    strings:
        $p = "/etc/ld.so.preload" ascii
        $h1 = "readdir" ascii
        $h2 = "readdir64" ascii
        $h3 = "fopen" ascii
        $h4 = "dlsym" ascii
    condition:
        uint32(0) == 0x464C457F and $p and $h4 and 2 of ($h1, $h2, $h3)
}

rule Linux_SSH_Key_Implant
{
    meta:
        description = "Plants the attacker's SSH key into authorized_keys"
        severity = "high"
        category = "persistence"
    strings:
        $k1 = /echo\s+['"]?ssh-(rsa|ed25519)\s+AAAA[^\n]{20,}>>\s*[^\n]*authorized_keys/
        $k2 = /chattr\s+\+i\s+[^\n]*authorized_keys/
    condition:
        any of them
}

rule Linux_IoT_Botnet
{
    meta:
        description = "Mirai/Gafgyt-style IoT bot"
        severity = "high"
        category = "botnet"
    strings:
        $b1 = "/bin/busybox" ascii
        $b2 = "/dev/watchdog" ascii
        $b3 = "/dev/misc/watchdog" ascii
        $s1 = "tftp" ascii
        $s2 = "wget" ascii
        $s3 = "HTTPFLOOD" ascii nocase
        $s4 = "UDPRAW" ascii nocase
    condition:
        uint32(0) == 0x464C457F and $b1 and ($b2 or $b3) and 2 of ($s*)
}
