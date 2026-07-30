rule Ransomware_File_Encryption_Behavior
{
    meta:
        description = "Detects common ransomware indicators"
        author = "Rivaldo Kurbah"
        severity = "critical"
        mitre = "T1486 Data Encrypted for Impact"

    strings:

        $ext1 = ".encrypted" nocase
        $ext2 = ".locked" nocase
        $ext3 = ".crypto" nocase
        $ext4 = ".enc" nocase

        $msg1 = "your files have been encrypted" nocase
        $msg2 = "decrypt your files" nocase
        $msg3 = "bitcoin payment" nocase
        $msg4 = "private key" nocase

        $api1 = "CryptEncrypt"
        $api2 = "CryptAcquireContext"
        $api3 = "CryptGenKey"

    condition:

        (2 of ($ext*)) or
        (2 of ($msg*)) or
        (1 of ($api*))
}