rule PHP_Webshell_System_GET
{
    meta:
        description = "Detects PHP web shell using system() with $_GET"
        author = "Custom Rule"
        date = "2025-11-24"
        
    strings:
        $php_tag = "<?php"
        $system1 = "system($_GET" nocase
        $system2 = "system( $_GET" nocase
        $system3 = "system(  $_GET" nocase
        
    condition:
        $php_tag and any of ($system*)
}

rule PHP_Webshell_Common_Functions
{
    meta:
        description = "Detects common PHP web shell functions"
        
    strings:
        $func1 = "system($_" nocase
        $func2 = "exec($_" nocase
        $func3 = "shell_exec($_" nocase
        $func4 = "passthru($_" nocase
        $func5 = "eval($_" nocase
        $func6 = "assert($_" nocase
        $func7 = "preg_replace('/e'," nocase
        $func8 = "create_function" nocase
        
    condition:
        any of them
}

rule PHP_Webshell_Suspicious_Patterns
{
    meta:
        description = "Detects suspicious PHP patterns commonly found in web shells"
        
    strings:
        $cmd1 = "cmd']" nocase
        $cmd2 = "cmd\"]" nocase
        $request1 = "$_GET[" nocase
        $request2 = "$_POST[" nocase
        $request3 = "$_REQUEST[" nocase
        $exec1 = "system(" nocase
        $exec2 = "exec(" nocase
        $exec3 = "shell_exec(" nocase
        
    condition:
        (any of ($cmd*) and any of ($request*) and any of ($exec*))
}
