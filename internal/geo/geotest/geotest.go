// Package geotest makes small stand-ins for the upstream files the geo data
// is built from, for tests of the conversion and of the online update.
package geotest

import (
	"fmt"
	"strings"
)

// CNRecords is how many mainland China IPv4 blocks APNIC returns, besides
// the special cases listed there.
const CNRecords = 1200

// APNIC returns a delegation file. Its mainland China IPv4 blocks are
// 11.a.b.0/24 for even b only, so they do not merge: 11.0.0.0/24 is in,
// 11.0.1.0/24 is not.
func APNIC() []byte {
	var b strings.Builder
	b.WriteString("2|apnic|20260101|3|19830613|20260101|+1000\n")
	b.WriteString("apnic|*|ipv4|*|3|summary\n")
	b.WriteString("apnic|JP|ipv4|198.51.100.0|256|20110414|allocated\n")
	b.WriteString("apnic|CN|asn|4134|1|20020801|allocated\n")
	for i := range CNRecords {
		fmt.Fprintf(&b, "apnic|CN|ipv4|11.%d.%d.0|256|20110414|allocated\n", i/128, i%128*2)
	}
	// A host count that is not a power of two: 203.0.113.0 - 203.0.115.255.
	b.WriteString("apnic|CN|ipv4|203.0.113.0|768|20110414|allocated\n")
	b.WriteString("apnic|CN|ipv6|2001:db8::|32|20000426|allocated\n")
	return []byte(b.String())
}

// CNSites is how many suffixes the "cn" list of DLC has: site0.cn-test.example
// and so on.
const CNSites = 1100

// DLC returns a domain-list-community data file with a "cn" list and the
// given extra lists. An entry is a domain suffix, or "full:name",
// "keyword:text" or "regexp:expression".
func DLC(extra map[string][]string) []byte {
	cn := make([]string, 0, CNSites+2)
	for i := range CNSites {
		cn = append(cn, fmt.Sprintf("site%d.cn-test.example", i))
	}
	cn = append(cn, "full:exact.cn-full.example", "regexp:^skipped\\d+$")
	out := site("CN", cn)
	for name, entries := range extra {
		out = append(out, site(name, entries)...)
	}
	return out
}

// site encodes one GeoSite as field 1 of GeoSiteList.
func site(code string, entries []string) []byte {
	msg := field(1, []byte(code))
	for _, e := range entries {
		kind, value := 2, e // RootDomain
		switch {
		case strings.HasPrefix(e, "full:"):
			kind, value = 3, e[5:]
		case strings.HasPrefix(e, "keyword:"):
			kind, value = 0, e[8:]
		case strings.HasPrefix(e, "regexp:"):
			kind, value = 1, e[7:]
		}
		domain := append([]byte{1 << 3, byte(kind)}, field(2, []byte(value))...)
		msg = append(msg, field(2, domain)...)
	}
	return field(1, msg)
}

// field encodes a length-delimited protobuf field.
func field(num int, data []byte) []byte {
	out := []byte{byte(num<<3 | 2)}
	n := len(data)
	for n >= 0x80 {
		out = append(out, byte(n)|0x80)
		n >>= 7
	}
	out = append(out, byte(n))
	return append(out, data...)
}
