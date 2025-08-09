import "pe"

rule Cerber_APIs_Static_Heuristic
{
    meta:
        description = "Detects Cerber ransomware by API usage pattern"
        author = "Aziz Mirichkou"
        version = "1.0"
        malware_family = "Cerber"

    strings:
        // System-level API calls (file, memory, registry)
        $a1 = "CreateFileW"
        $a2 = "WriteFile"
        $a3 = "VirtualAlloc"
        $a4 = "RegSetValueExW"
        $a5 = "CreateThread"
        $a6 = "SleepEx"
        $a7 = "GetTickCount"
        $a8 = "SetFileTime"

        // Manifest or version info bait
        $m1 = "Form Filler And Password Mananger" ascii
        $m2 = "Elaborate    Bytes AG" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 3MB and
        pe.number_of_sections >= 3 and
        (5 of ($a*) and 1 of ($m*))
}