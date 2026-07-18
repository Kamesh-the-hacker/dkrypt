rule AWS_Access_Key
{
    strings:
        $a = /AKIA[0-9A-Z]{16}/

    condition:
        $a
}

rule JWT_Token
{
    strings:
        $jwt = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/

    condition:
        $jwt
}

rule Private_Key
{
    strings:
        $a = "-----BEGIN PRIVATE KEY-----"
        $b = "-----BEGIN RSA PRIVATE KEY-----"

    condition:
        any of them
}