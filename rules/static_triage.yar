// Review indicators only. These rules do not establish malicious intent.
rule EncodedScriptReview : script review {
    meta:
        description = "Encoded PowerShell indicators can occur in legitimate administration."
        points = 15
    strings:
        $shell = "powershell" ascii wide nocase
        $encoded = "-encodedcommand" ascii wide nocase
        $decode = "FromBase64String" ascii wide nocase
    condition:
        $shell and ($encoded or $decode)
}
rule ProcessInjectionAPIReview : pe review {
    meta:
        description = "Process-memory API names warrant review; debuggers can contain them."
        points = 20
    strings:
        $allocate = "VirtualAllocEx" ascii
        $write = "WriteProcessMemory" ascii
        $thread = "CreateRemoteThread" ascii
    condition:
        uint16(0) == 0x5a4d and all of them
}
rule CyberSentinelHarmlessTestMarker : test {
    meta:
        description = "Harmless marker verifies the local YARA scan path."
        points = 0
    strings:
        $marker = "CYBERSENTINEL_STATIC_TEST_ONLY" ascii
    condition:
        $marker
}
