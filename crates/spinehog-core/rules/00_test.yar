rule Spinehog_Test_EICAR
{
    meta:
        description = "EICAR standard test file (harmless, used to test antivirus software)"
        severity = "critical"
        category = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar in (0..256) and filesize < 1KB
}
