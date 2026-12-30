package waap

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// DNSResolver abstracts PTR and A/AAAA lookups for deterministic FCrDNS testing.
type DNSResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]netip.Addr, error)
}

type netDNSResolver struct{}

func (netDNSResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, addr)
}

func (netDNSResolver) LookupIPAddr(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

type botDef struct {
	name     string
	uaSubstr string
	suffixes []string
}

var knownGoodBots = []botDef{
	{name: "googlebot", uaSubstr: "googlebot", suffixes: []string{".googlebot.com", ".google.com"}},
	{name: "bingbot", uaSubstr: "bingbot", suffixes: []string{".search.msn.com"}},
	{name: "duckduckbot", uaSubstr: "duckduckbot", suffixes: []string{".duckduckgo.com"}},
	{name: "applebot", uaSubstr: "applebot", suffixes: []string{".applebot.apple.com"}},
}

// BotVerdict classifies a claimed crawler User-Agent using FCrDNS verification.
type BotVerdict string

const (
	BotVerdictUnknown  BotVerdict = "unknown"  // not claiming a known crawler UA
	BotVerdictVerified BotVerdict = "verified" // PTR suffix matches AND forward lookup confirms IP
	BotVerdictSpoofed  BotVerdict = "spoofed"  // claims Googlebot/Bingbot etc. but fails FCrDNS!
)

type cacheEntry struct {
	verdict BotVerdict
	botName string
	expires time.Time
}

// BotVerifier prevents fake crawler spoofing by confirming claimed crawler IPs via FCrDNS.
type BotVerifier struct {
	resolver DNSResolver
	ttl      time.Duration

	mu    sync.Mutex
	cache map[string]cacheEntry
}

func NewBotVerifier(r DNSResolver, cacheTTL time.Duration) *BotVerifier {
	if r == nil {
		r = netDNSResolver{}
	}
	if cacheTTL <= 0 {
		cacheTTL = 6 * time.Hour
	}
	return &BotVerifier{
		resolver: r,
		ttl:      cacheTTL,
		cache:    make(map[string]cacheEntry),
	}
}

// Verify checks whether ip genuinely belongs to a known crawler claimed in userAgent.
func (v *BotVerifier) Verify(ctx context.Context, ip netip.Addr, userAgent string, now time.Time) (BotVerdict, string) {
	if !ip.IsValid() {
		return BotVerdictUnknown, ""
	}
	u := ip.Unmap()
	ua := strings.ToLower(userAgent)
	var matched *botDef
	for i := range knownGoodBots {
		if strings.Contains(ua, knownGoodBots[i].uaSubstr) {
			matched = &knownGoodBots[i]
			break
		}
	}
	if matched == nil {
		return BotVerdictUnknown, ""
	}

	key := u.String() + "|" + matched.name
	v.mu.Lock()
	if ce, ok := v.cache[key]; ok && now.Before(ce.expires) {
		v.mu.Unlock()
		return ce.verdict, ce.botName
	}
	v.mu.Unlock()

	verdict := BotVerdictSpoofed
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ptrs, err := v.resolver.LookupAddr(lctx, u.String())
	if err == nil {
		for _, ptr := range ptrs {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ptr), "."))
			suffixOK := false
			for _, sfx := range matched.suffixes {
				if strings.HasSuffix(host, sfx) {
					suffixOK = true
					break
				}
			}
			if !suffixOK {
				continue
			}
			fwd, ferr := v.resolver.LookupIPAddr(lctx, host)
			if ferr != nil {
				continue
			}
			var unmapped []netip.Addr
			for _, fip := range fwd {
				unmapped = append(unmapped, fip.Unmap())
			}
			if slices.Contains(unmapped, u) {
				verdict = BotVerdictVerified
				break
			}
		}
	}

	v.mu.Lock()
	if len(v.cache) > 10000 {
		for k, ce := range v.cache {
			if !now.Before(ce.expires) {
				delete(v.cache, k)
			}
		}
	}
	v.cache[key] = cacheEntry{verdict: verdict, botName: matched.name, expires: now.Add(v.ttl)}
	v.mu.Unlock()
	return verdict, matched.name
}
