package winlogs

import (
	"testing"
	"time"
)

func TestWindowsLoopbackIgnored(t *testing.T) {
	now := time.Now()
	for _, ip := range []string{"127.0.0.1", "::1", "0.0.0.0"} {
		xml := []byte(`<Event><System><EventID>4625</EventID></System><EventData><Data Name="IpAddress">` + ip + `</Data><Data Name="LogonType">10</Data></EventData></Event>`)
		if ev, ok := ParseEventXML(xml, now); ok {
			t.Fatalf("I11: loopback/unspecified IP %s must be ignored, got %+v", ip, ev)
		}
	}
}
