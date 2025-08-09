rule Jigsaw_BitcoinBlackmailer_Ransomware
{
    meta:
        description = "Detects Jigsaw ransomware variant (BitcoinBlackmailer)"
        author = "Aziz + ChatGPT"
        date = "2025-07-01"
        version = "2.1"
        family = "Jigsaw"

    strings:
        // Ransom note strings
        $r1 = "Your computer files have been encrypted" ascii wide
        $r2 = "You have 24 hours to pay 150 USD in Bitcoins" ascii wide
        $r3 = "Try anything funny and the computer has several safety measures" ascii wide
        $r4 = "After 72 hours all that are left will be deleted." ascii wide

        // UI + buttons
        $ui1 = "I made a payment, now give me back my files!" ascii wide
        $ui2 = "You haven't made payment yet! Try again!" ascii wide
        $ui3 = "I want to play a game" ascii wide
        $ui4 = "View encrypted files" ascii wide

        // BTC address
        $btc = "12Xspzstah37626slkwKhsKSHA" ascii wide

        // File/extension markers
        $ext = ".fun" ascii wide
        $list = "EncryptedFileList.txt" ascii wide

    condition:
        filesize < 2MB and
        any of ($r*) and
        4 of ($ui*, $btc, $ext, $list)
}
