rule SQL_Keywords
{
    strings:
        $a = "SELECT "
        $b = "UNION SELECT"
        $c = "DROP TABLE"
        $d = "INSERT INTO"

    condition:
        any of them
}

rule XSS_Payload
{
    strings:
        $a = "<script>"
        $b = "javascript:"
        $c = "onerror="
        $d = "onload="

    condition:
        any of them
}

rule PHP_Webshell
{
    strings:
        $a = "eval($_POST"
        $b = "system($_GET"
        $c = "shell_exec"

    condition:
        any of them
}