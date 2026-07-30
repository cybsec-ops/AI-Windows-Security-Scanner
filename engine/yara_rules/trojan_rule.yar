rule Trojan_Backdoor_Generic
{
    meta:
        description = "Detect trojan/backdoor indicators"
        author = "Rivaldo Kurbah"

    strings:

        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $net1 = "socket"
        $net2 = "connect"
        $persist1 = "CurrentVersion\\Run"

    condition:

        any of them
}