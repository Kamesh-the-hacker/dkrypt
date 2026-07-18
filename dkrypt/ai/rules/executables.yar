rule Windows_PE
{
    strings:
        $mz = {4D 5A}

    condition:
        $mz at 0
}

rule ELF_File
{
    strings:
        $elf = {7F 45 4C 46}

    condition:
        $elf at 0
}

rule Java_Class
{
    strings:
        $cafebabe = {CA FE BA BE}

    condition:
        $cafebabe at 0
}