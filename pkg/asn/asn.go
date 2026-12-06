package asn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"

	"netpulse/internal/netutil"
)

const (
	maxCacheSize    = 4096
	negativeCacheTT = 5 * time.Minute
)

type Record struct {
	ASN    string `json:"asn"`
	Prefix string `json:"prefix"`
	CC     string `json:"cc"`
	Org    string `json:"org"`
}

var (
	asnCache       = make(map[string]Record)
	negCache       = make(map[string]time.Time)
	orgCache       = make(map[string]string)
	asnCacheLock   sync.Mutex
	orgCacheLock   sync.Mutex
	_, cgnatNet, _ = net.ParseCIDR("100.64.0.0/10")
)

func queryTxtRecord(domain string) (string, error) {
	// 1. Bounded native Go DNS TXT lookup (fast, cross-platform, no subprocess overhead)
	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), 2*time.Second)
	txts, err := net.DefaultResolver.LookupTXT(dnsCtx, domain)
	dnsCancel()
	if err == nil {
		for _, txt := range txts {
			cleaned := strings.TrimSpace(strings.Trim(txt, "\""))
			if cleaned != "" && strings.Contains(cleaned, "|") {
				return cleaned, nil
			}
		}
	}

	// 2. Bounded dig fallback if installed
	if digPath, lookErr := exec.LookPath("dig"); lookErr == nil && digPath != "" {
		digCtx, digCancel := context.WithTimeout(context.Background(), 2*time.Second)
		digOut, digErr := exec.CommandContext(digCtx, digPath, "+time=2", "+tries=1", "+short", domain, "TXT").Output()
		digCancel()
		if digErr == nil {
			for _, line := range strings.Split(string(digOut), "\n") {
				cleaned := strings.TrimSpace(strings.Trim(line, "\""))
				if cleaned != "" && strings.Contains(cleaned, "|") {
					return cleaned, nil
				}
			}
		}
	}

	// 3. Bounded Cloudflare DoH (RFC 8484)
	if ans, dohErr := queryDoHTXT(fmt.Sprintf("https://cloudflare-dns.com/dns-query?name=%s&type=TXT", url.QueryEscape(domain)), true); dohErr == nil && ans != "" {
		return ans, nil
	}

	// 4. Bounded Google DoH
	if ans, dohErr := queryDoHTXT(fmt.Sprintf("https://dns.google/resolve?name=%s&type=TXT", url.QueryEscape(domain)), false); dohErr == nil && ans != "" {
		return ans, nil
	}

	return "", fmt.Errorf("TXT lookup failed for %s", domain)
}

func queryDoHTXT(reqURL string, acceptDNSJSON bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", err
	}
	if acceptDNSJSON {
		req.Header.Set("Accept", "application/dns-json")
	}
	req.Header.Set("User-Agent", "NetPulse/1.0")

	resp, err := netutil.DefaultHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}

	var data map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", err
	}
	if answers, ok := data["Answer"].([]interface{}); ok {
		for _, a := range answers {
			if answer, ok := a.(map[string]interface{}); ok {
				if d, ok := answer["data"].(string); ok {
					d = strings.TrimSpace(strings.Trim(d, "\""))
					if d != "" && strings.Contains(d, "|") {
						return d, nil
					}
				}
			}
		}
	}
	return "", nil
}

func LookupIP(ipStr string) (Record, error) {
	return ipToASN(ipStr)
}

func IPToASN(ipStr string) (Record, error) {
	return ipToASN(ipStr)
}

func parseCymruOriginTXT(raw string) (asn string, primaryASN string, prefix string, cc string, ok bool) {
	tokens := strings.Split(strings.TrimSpace(raw), "|")
	if len(tokens) == 0 {
		return "", "", "", "", false
	}
	rawASNs := strings.Fields(tokens[0])
	if len(rawASNs) == 0 {
		return "", "", "", "", false
	}
	primaryASN = strings.TrimPrefix(strings.TrimSpace(rawASNs[0]), "AS")
	if primaryASN == "" || strings.EqualFold(primaryASN, "NA") {
		return "", "", "", "", false
	}
	var formattedASNs []string
	for _, a := range rawASNs {
		aClean := strings.TrimPrefix(strings.TrimSpace(a), "AS")
		if aClean != "" {
			formattedASNs = append(formattedASNs, "AS"+aClean)
		}
	}
	asn = strings.Join(formattedASNs, "/")
	if len(tokens) > 1 {
		prefix = strings.TrimSpace(tokens[1])
	}
	if len(tokens) > 2 {
		cc = strings.TrimSpace(tokens[2])
	}
	return asn, primaryASN, prefix, cc, true
}

func ipToASN(ipStr string) (Record, error) {
	if ipStr == "" {
		return Record{}, fmt.Errorf("invalid IP")
	}

	// Strip any zone ID from IPv6 like fe80::1%en0
	cleanIPStr := strings.Split(ipStr, "%")[0]

	ip := net.ParseIP(cleanIPStr)
	if ip == nil {
		return Record{}, fmt.Errorf("invalid IP: %q", ipStr)
	}

	// Check local/special/private ranges
	if ip.To4() != nil {
		if ip.IsLoopback() {
			return Record{ASN: "LOOPBACK", Org: "Loopback Interface"}, nil
		}
		if cgnatNet.Contains(ip) {
			return Record{ASN: "RFC6598", Org: "Shared CG-NAT (ISP Distribution Network)"}, nil
		}
		if ip.IsPrivate() {
			return Record{ASN: "RFC1918", Org: "Private Network (RFC 1918)"}, nil
		}
		if ip.IsLinkLocalUnicast() {
			return Record{ASN: "RFC3927", Org: "Link-Local (RFC 3927)"}, nil
		}
		if ip.IsMulticast() {
			return Record{ASN: "RFC5771", Org: "Multicast (RFC 5771)"}, nil
		}
	} else {
		if ip.IsLoopback() {
			return Record{ASN: "LOOPBACK", Org: "IPv6 Loopback (::1)"}, nil
		}
		if ip.IsPrivate() {
			return Record{ASN: "RFC4193", Org: "IPv6 Unique Local (RFC 4193)"}, nil
		}
		if ip.IsLinkLocalUnicast() {
			return Record{ASN: "RFC4291", Org: "IPv6 Link-Local (RFC 4291)"}, nil
		}
		if ip.IsMulticast() {
			return Record{ASN: "RFC4291", Org: "IPv6 Multicast (RFC 4291)"}, nil
		}
	}

	cacheKey := ip.String()
	asnCacheLock.Lock()
	if record, ok := asnCache[cacheKey]; ok {
		asnCacheLock.Unlock()
		return record, nil
	}
	if failedAt, failed := negCache[cacheKey]; failed {
		if time.Since(failedAt) < negativeCacheTT {
			asnCacheLock.Unlock()
			return Record{}, fmt.Errorf("cached negative ASN lookup for %s", cacheKey)
		}
		delete(negCache, cacheKey)
	}
	asnCacheLock.Unlock()

	var query string
	if ip4 := ip.To4(); ip4 != nil {
		octets := strings.Split(ip4.String(), ".")
		for i, j := 0, len(octets)-1; i < j; i, j = i+1, j-1 {
			octets[i], octets[j] = octets[j], octets[i]
		}
		query = fmt.Sprintf("%s.origin.asn.cymru.com", strings.Join(octets, "."))
	} else {
		ip16 := ip.To16()
		var nibbles []string
		for i := len(ip16) - 1; i >= 0; i-- {
			nibbles = append(nibbles, fmt.Sprintf("%x", ip16[i]&0x0f), fmt.Sprintf("%x", (ip16[i]>>4)&0x0f))
		}
		query = fmt.Sprintf("%s.origin6.asn.cymru.com", strings.Join(nibbles, "."))
	}

	raw, err := queryTxtRecord(query)
	if err != nil || strings.TrimSpace(raw) == "" {
		recordNegativeCache(cacheKey)
		return Record{}, fmt.Errorf("empty ASN response for %s", cacheKey)
	}

	asnStr, primaryASN, prefix, cc, ok := parseCymruOriginTXT(raw)
	if !ok {
		recordNegativeCache(cacheKey)
		return Record{}, fmt.Errorf("invalid ASN DNS response for %s", cacheKey)
	}

	// Lookup Org name: AS<ASN>.asn.cymru.com (best-effort — preserve ASN/Prefix/CC if org lookup fails)
	var org string
	orgCacheLock.Lock()
	cachedOrg, orgCached := orgCache[primaryASN]
	orgCacheLock.Unlock()
	if orgCached {
		org = cachedOrg
	} else {
		orgQuery := fmt.Sprintf("AS%s.asn.cymru.com", primaryASN)
		if orgRaw, orgErr := queryTxtRecord(orgQuery); orgErr == nil && strings.TrimSpace(orgRaw) != "" {
			orgTokens := strings.Split(strings.TrimSpace(orgRaw), "|")
			if len(orgTokens) > 0 {
				org = strings.TrimSpace(orgTokens[len(orgTokens)-1])
			}
			if org != "" && org != "Unknown" {
				orgCacheLock.Lock()
				if len(orgCache) >= maxCacheSize {
					delete(orgCache, nextKey(orgCache))
				}
				orgCache[primaryASN] = org
				orgCacheLock.Unlock()
			}
		}
	}

	rec := Record{ASN: asnStr, Prefix: prefix, CC: cc, Org: org}
	asnCacheLock.Lock()
	if len(asnCache) >= maxCacheSize {
		delete(asnCache, nextKey(asnCache))
	}
	asnCache[cacheKey] = rec
	asnCacheLock.Unlock()

	return rec, nil
}

func recordNegativeCache(key string) {
	asnCacheLock.Lock()
	defer asnCacheLock.Unlock()
	if len(negCache) >= maxCacheSize {
		delete(negCache, nextKey(negCache))
	}
	negCache[key] = time.Now()
}

func nextKey[K comparable, V any](m map[K]V) K {
	for key := range m {
		return key
	}
	var zero K
	return zero
}
