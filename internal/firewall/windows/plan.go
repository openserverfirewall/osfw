package winfw

import (
	"net/netip"
	"strings"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const RulePrefix = "nlkfw-block-"

// RuleNameFor creates a deterministic Windows Firewall rule name strictly scoped to nlkfw.
func RuleNameFor(target netip.Prefix, dir protocol.Direction) string {
	safe := strings.NewReplacer("/", "-", ":", "_", ".", "_").Replace(target.String())
	if !dir.Valid() {
		dir = protocol.DirectionBoth
	}
	return RulePrefix + string(dir) + "-" + safe
}

func formatRemote(p netip.Prefix) string {
	if p.Addr().Is4() && p.Bits() == 32 {
		return p.Addr().String()
	}
	if p.Addr().Is6() && p.Bits() == 128 {
		return p.Addr().String()
	}
	return p.String()
}

// BuildNetshAddArgs produces shell-free argument arrays for adding scoped block rules.
func BuildNetshAddArgs(req protocol.BanRequest) [][]string {
	n, err := req.Normalize()
	if err != nil {
		return nil
	}
	remote := formatRemote(n.Target)
	nameBase := RuleNameFor(n.Target, n.Direction)
	inArgs := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + nameBase + "-in",
		"dir=in",
		"action=block",
		"remoteip=" + remote,
		"enable=yes",
		"profile=any",
	}
	if n.Direction == protocol.DirectionInbound {
		return [][]string{inArgs}
	}
	outArgs := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + nameBase + "-out",
		"dir=out",
		"action=block",
		"remoteip=" + remote,
		"enable=yes",
		"profile=any",
	}
	return [][]string{inArgs, outArgs}
}

// BuildNetshDeleteArgs produces shell-free argument arrays removing ONLY nlkfw-block-* rules.
func BuildNetshDeleteArgs(target netip.Prefix, dir protocol.Direction) [][]string {
	cp, err := protocol.CanonicalPrefix(target)
	if err != nil {
		return nil
	}
	if !dir.Valid() {
		dir = protocol.DirectionBoth
	}
	nameBase := RuleNameFor(cp, dir)
	inDel := []string{"advfirewall", "firewall", "delete", "rule", "name=" + nameBase + "-in"}
	if dir == protocol.DirectionInbound {
		return [][]string{inDel}
	}
	outDel := []string{"advfirewall", "firewall", "delete", "rule", "name=" + nameBase + "-out"}
	return [][]string{inDel, outDel}
}
