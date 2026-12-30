package mailcheck

import "testing"

func TestEvaluateRecords(t *testing.T) {
	rep := EvaluateRecords(
		"example.com",
		[]string{"mail.example.com"},
		[]string{"v=spf1 mx +all"},
		[]string{"v=DMARC1; p=none"},
		"default",
		nil,
	)
	if rep.OK {
		t.Fatalf("expected failing report for +all SPF")
	}
	byID := map[string]Check{}
	for _, c := range rep.Checks {
		byID[c.ID] = c
	}
	if byID["spf"].Severity != "critical" {
		t.Fatalf("expected critical SPF, got %+v", byID["spf"])
	}
	if byID["dmarc"].Status != "warn" {
		t.Fatalf("expected warn DMARC p=none, got %+v", byID["dmarc"])
	}
	if byID["dkim:default"].Status != "warn" {
		t.Fatalf("expected warn missing DKIM, got %+v", byID["dkim:default"])
	}

	okRep := EvaluateRecords(
		"example.com",
		[]string{"mail.example.com"},
		[]string{"v=spf1 a mx -all"},
		[]string{"v=DMARC1; p=reject"},
		"default",
		[]string{"v=DKIM1; k=rsa; p=MIGf"},
	)
	if !okRep.OK {
		t.Fatalf("expected healthy report, got %+v", okRep)
	}
}
