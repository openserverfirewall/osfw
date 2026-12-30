package alert

import (
	"strings"
	"testing"
)

func TestChatFormatters(t *testing.T) {
	ev := Event{Kind: "advisory", Target: "php:CVE-2024-4577", Severity: "critical", Message: "Upgrade PHP immediately"}
	sl := FormatSlackPayload(ev)
	if !strings.Contains(sl["text"].(string), "CVE-2024-4577") {
		t.Fatalf("unexpected Slack payload: %+v", sl)
	}
	dc := FormatDiscordPayload(ev)
	if len(dc["embeds"].([]map[string]any)) != 1 {
		t.Fatalf("unexpected Discord payload: %+v", dc)
	}
	tg := FormatTelegramPayload("12345", ev)
	if tg["chat_id"] != "12345" || !strings.Contains(tg["text"].(string), "OSFW CRITICAL") {
		t.Fatalf("unexpected Telegram payload: %+v", tg)
	}
}
