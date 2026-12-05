package websig

import "net/netip"

// cloudflare are Cloudflare's address ranges, from
// https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
// (checked December 2026). A site behind Cloudflare logs these addresses
// instead of its visitors' unless the web server restores the real one
// (nginx real_ip, Apache mod_remoteip); they must never be reported.
var cloudflare = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsCloudflare reports whether ip belongs to Cloudflare.
func IsCloudflare(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range cloudflare {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
