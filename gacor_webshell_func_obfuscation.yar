rule PHP_Webshell_WP_OJS_Obfuscated_Family_v3
{
    meta:
        author = "Carlos Budiman"
        description = "Detects heavily obfuscated PHP webshells using string fragmentation, create_function, and DB-fed payload execution"
        malware_family = "PHP Obfuscated Webshell (WP/OJS)"
        confidence = "very high"
        false_positive_risk = "very low"
        date = "2025-12-23"

    strings:
        /* PHP context */
        $php = "<?php"

        /* Dynamic function construction */
        $create_frag1 = "cr\".\"ea\".\"te_" nocase
        $create_frag2 = "fun\".\"ction" nocase
        $create_func  = "create_function" nocase

        /* Fragmented eval patterns */
        $eval_frag1 = "\"e\".\"v\".\"al\"" nocase
        $eval_frag2 = "v\".\"al\"" nocase

        /* Fragmented base64_decode */
        $b64_frag1 = "base\".\"64\"" nocase
        $b64_frag2 = "_dec\".\"ode" nocase

        /* Payload execution */
        $payload_exec1 = "$x($r" nocase
        $payload_exec2 = "$r[\"code\"]" nocase
        $payload_exec3 = "mysqli_fetch_assoc" nocase

        /* Obfuscation indicators */
        $concat_op = "\".\""


    condition:
        $php and
        (
            /* Variant A: fragmented create_function + eval + base64 */
            (
                ( $create_func or ( $create_frag1 and $create_frag2 ) ) and
                1 of ($eval_frag*) and
                1 of ($b64_frag*) and
                $concat_op
            )

            or

            /* Variant B: DB-fed dynamic execution */
            (
                $payload_exec3 and
                $payload_exec2 and
                $payload_exec1
            )
        )
}
