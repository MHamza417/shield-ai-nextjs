rule Executable_PE_In_Upload {
    meta:
        description = "Windows executable signature; suspicious attachment type, not proof of malware"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}
rule Script_Execution_Indicators {
    meta:
        description = "Review script execution indicators without running this file"
    strings:
        $a = "WScript.Shell" ascii nocase
        $b = "powershell -enc" ascii nocase
    condition:
        any of them
}
