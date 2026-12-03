package abuseipdb

import (
	"sort"
	"strconv"
	"strings"
)

// Categories maps AbuseIPDB category IDs to their names
// (https://www.abuseipdb.com/categories).
var Categories = map[int]string{
	1:  "DNS Compromise",
	2:  "DNS Poisoning",
	3:  "Fraud Orders",
	4:  "DDoS Attack",
	5:  "FTP Brute-Force",
	6:  "Ping of Death",
	7:  "Phishing",
	8:  "Fraud VoIP",
	9:  "Open Proxy",
	10: "Web Spam",
	11: "Email Spam",
	12: "Blog Spam",
	13: "VPN IP",
	14: "Port Scan",
	15: "Hacking",
	16: "SQL Injection",
	17: "Spoofing",
	18: "Brute-Force",
	19: "Bad Web Bot",
	20: "Exploited Host",
	21: "Web App Attack",
	22: "SSH",
	23: "IoT Targeted",
}

// CategoryName returns the name of id, or "Category N" if unknown.
func CategoryName(id int) string {
	if n, ok := Categories[id]; ok {
		return n
	}
	return "Category " + strconv.Itoa(id)
}

// JoinCategories formats ids as the API expects ("14,18,22").
func JoinCategories(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ",")
}

// ParseCategories parses "14,18,22". Unknown or malformed entries are skipped.
func ParseCategories(s string) []int {
	var out []int
	for _, p := range strings.Split(s, ",") {
		if id, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

// MergeCategories returns the sorted union of the given category lists.
func MergeCategories(lists ...[]int) []int {
	seen := map[int]bool{}
	var out []int
	for _, l := range lists {
		for _, id := range l {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Ints(out)
	return out
}
