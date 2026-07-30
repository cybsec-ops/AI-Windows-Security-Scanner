rule Spyware_Data_Exfiltration
{
    meta:
        description = "Detect spyware indicators"
        author = "Rivaldo Kurbah"
        severity = "high"
        mitre = "T1056 Input Capture"

    strings:

        $key1 = "GetAsyncKeyState"
        $key2 = "SetWindowsHookEx"
        $key3 = "keylogger" nocase

        $screen1 = "BitBlt"
        $screen2 = "GetDC"

        $cred1 = "password"
        $cred2 = "credential"
        $cred3 = "login"

        $net1 = "http://"
        $net2 = "https://"

    condition:

        (1 of ($key*)) or
        (2 of ($cred*)) or
        (1 of ($screen*)) or
        (1 of ($net*))
}