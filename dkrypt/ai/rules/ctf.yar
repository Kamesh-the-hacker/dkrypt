rule CTF_Flag
{
    strings:
        $1 = "flag{"
        $2 = "FLAG{"
        $3 = "CTF{"

    condition:
        any of them
}

rule Base64_Indicator
{
    strings:
        $a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    condition:
        $a
}

rule Hex_String
{
    strings:
        $hex = /[A-Fa-f0-9]{32,}/

    condition:
        $hex
}