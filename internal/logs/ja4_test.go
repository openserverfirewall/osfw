package logs

import "testing"

func TestValidateAndExtractBaseJA4(t *testing.T) {
	valid := "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if !ValidateJA4(valid) {
		t.Fatalf("expected valid base JA4 %q", valid)
	}
	for _, bad := range []string{"", "too-short", "t13d1516h2_ZZZZZZZZZZZZ_e5627efa2ab1", valid + "extra"} {
		if ValidateJA4(bad) {
			t.Fatalf("expected invalid JA4 %q rejected", bad)
		}
	}
	if got := ExtractJA4FromJSON([]byte(`{"ja4":"` + valid + `"}`)); got != valid {
		t.Fatalf("expected extracted JA4 %q, got %q", valid, got)
	}
	if got := ExtractJA4FromJSON([]byte(`{"ja4":"evil"}`)); got != "" {
		t.Fatalf("expected malformed JA4 ignored, got %q", got)
	}
}
