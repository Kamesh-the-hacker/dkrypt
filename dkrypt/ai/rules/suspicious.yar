rule Suspicious_URL
{
    meta:
        author = "DKRYPT"
        description = "Detect HTTP/HTTPS URLs"

    strings:
        $http = "http://"
        $https = "https://"

    condition:
        any of them
}

rule PowerShell_Command
{
    meta:
        author = "DKRYPT"

    strings:
        $a = "powershell"
        $b = "-enc"
        $c = "FromBase64String"

    condition:
        any of them
}

rule CMD_Command
{
    strings:
        $a = "cmd.exe"
        $b = "/c"
        $c = "/k"

    condition:
        any of them
}