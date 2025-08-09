import "pe"

rule WannaCry_Composite_Detector
{
    meta:
        description = "Detects WannaCry ransomware statically"
        author = "Aziz Mirichkou + ChatGPT"
        version = "3.0"

    strings:
        $s1 = "WannaDecryptor"
        $s2 = "tor.exe"
        $s3 = "tasksche.exe"
        $s4 = "@WanaDecryptor@.exe"
        $s5 = "@Please_Read_Me@.txt"
        $s6 = "taskdl.exe"
        $s7 = "wcry.exe"
        $s8 = "Please read WANNACRY"

        $api1 = "CryptEncrypt"
        $api2 = "CryptAcquireContextA"
        $api3 = "InternetOpenUrlA"
        $api4 = "CreateFileA"
        $api5 = "WriteFile"

    condition:
        uint16(0) == 0x5A4D and 
        uint32(uint32(0x3C)) == 0x00004550 and 
        (
            (4 of ($s*) or 3 of ($api*)) and
            filesize > 100KB and filesize < 5MB
        )
        or
        (
            pe.number_of_sections == 5 and
            pe.overlay.offset > pe.sections[pe.number_of_sections - 1].raw_data_offset and
            pe.imphash() == "e8f5d4a6720b958f7f1ef3a8d9a2e1a4"
        )
}
