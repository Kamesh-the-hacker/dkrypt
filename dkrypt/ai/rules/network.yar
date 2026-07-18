rule IPv4_Address
{
    strings:
        $ip = /([0-9]{1,3}\.){3}[0-9]{1,3}/

    condition:
        $ip
}

rule Email_Address
{
    strings:
        $mail = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/

    condition:
        $mail
}

rule Domain_Name
{
    strings:
        $domain = /([A-Za-z0-9-]+\.)+[A-Za-z]{2,}/

    condition:
        $domain
}