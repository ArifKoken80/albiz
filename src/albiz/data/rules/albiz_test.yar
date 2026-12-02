// Synthetic test marker. Matches only files that START with this marker,
// so ALBIZ's detection pipeline can be verified end to end without any real
// malware and without EICAR (which Defender would quarantine).
rule ALBIZ_Synthetic_Test_Marker
{
    meta:
        albiz_kind = "detection"
        severity = "high"
        confidence = "high"
        description = "ALBIZ synthetic test file (harmless, used to verify detection)"
    strings:
        $m = "ALBIZ-SYNTHETIC-TEST-MARKER-6d1f2c"
    condition:
        $m at 0
}
