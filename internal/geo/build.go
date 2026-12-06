package geo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"go4.org/netipx"
)

// This file turns the upstream sources into the two data files of this
// package. cmd/geogen uses it to produce the embedded copies, the app uses
// it to update them online, so both always agree on the format.

// Where the upstream data is published.
const (
	IPSourceURL   = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"
	SiteSourceURL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
)

// Mirrors of the same files, for networks that cannot reach the origin. The
// other regional registries republish the APNIC delegation file; jsDelivr
// serves the release branch of the domain list project, which holds dlc.dat
// (and may lag the origin by some hours).
var (
	IPMirrorURLs = []string{
		"https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-latest",
		"https://ftp.lacnic.net/pub/stats/apnic/delegated-apnic-latest",
	}
	SiteMirrorURLs = []string{
		"https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat",
		"https://fastly.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat",
	}
)

// Categories are the lists of v2fly/domain-list-community that are kept.
// The whole collection has well over a thousand lists and would add several
// megabytes; these are the ones routing rules are commonly written with.
// Anything else can be brought in with a rule subscription.
var Categories = []string{
	// regions
	"cn", "geolocation-!cn", "tld-cn", "private",
	// blocking
	"category-ads-all",
	// groups
	"category-ai-!cn", "category-games", "category-scholar-!cn", "category-dev",
	// services
	"google", "youtube", "github", "telegram", "twitter", "facebook", "instagram", "whatsapp",
	"netflix", "disney", "spotify", "twitch", "tiktok", "discord", "reddit", "wikimedia",
	"openai", "anthropic", "apple", "icloud", "microsoft", "onedrive", "amazon", "cloudflare",
	"steam", "epicgames", "paypal", "speedtest", "bilibili",
}

// minEntries is the size below which the mainland China data is taken for a
// truncated or wrong download rather than the real thing.
const minEntries = 1000

const generatedPrefix = "# Generated "

// BuildIP makes cn.txt, the IP ranges allocated to mainland China, from the
// APNIC delegation file: the registry's own public record of which address
// blocks were handed to which economy.
func BuildIP(apnic []byte, now time.Time) ([]byte, error) {
	var builder netipx.IPSetBuilder
	records := 0
	scanner := bufio.NewScanner(bytes.NewReader(apnic))
	for scanner.Scan() {
		// apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
		// apnic|CN|ipv6|2001:250::|35|20000426|allocated
		f := strings.Split(scanner.Text(), "|")
		if len(f) < 7 || f[1] != "CN" || (f[2] != "ipv4" && f[2] != "ipv6") {
			continue // other economies, and "asn" records
		}
		start, err := netip.ParseAddr(f[3])
		if err != nil {
			return nil, fmt.Errorf("bad address %q: %w", f[3], err)
		}
		n, err := strconv.ParseUint(f[4], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad size %q: %w", f[4], err)
		}
		if f[2] == "ipv4" {
			// The value is a host count, which is not always a power of two.
			if !start.Is4() || n == 0 || n > 1<<32 {
				return nil, fmt.Errorf("bad IPv4 record %q", scanner.Text())
			}
			a := start.As4()
			first := uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3])
			last := first + n - 1
			if last > 0xffffffff {
				return nil, fmt.Errorf("bad IPv4 record %q", scanner.Text())
			}
			end := netip.AddrFrom4([4]byte{byte(last >> 24), byte(last >> 16), byte(last >> 8), byte(last)})
			builder.AddRange(netipx.IPRangeFrom(start, end))
		} else {
			// The value is a prefix length.
			if !start.Is6() || n > 128 {
				return nil, fmt.Errorf("bad IPv6 record %q", scanner.Text())
			}
			builder.AddPrefix(netip.PrefixFrom(start, int(n)))
		}
		records++
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if records < minEntries {
		return nil, fmt.Errorf("only %d mainland China records in the delegation file; it looks truncated", records)
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("# Mainland China IP ranges, generated from the APNIC delegation file.\n")
	fmt.Fprintf(&b, "%s%s. Do not edit by hand.\n", generatedPrefix, now.UTC().Format(time.DateOnly))
	for _, p := range set.Prefixes() { // merged and sorted
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}

// dlc.dat is a protobuf message. Its schema is tiny and stable, so it is
// decoded by hand here rather than pulling in a protobuf dependency:
//
//	message GeoSiteList { repeated GeoSite entry = 1; }
//	message GeoSite     { string country_code = 1; repeated Domain domain = 2; }
//	message Domain      { Type type = 1; string value = 2; ... }
//	enum Type           { Plain = 0; Regex = 1; RootDomain = 2; Full = 3; }
const (
	typeKeyword = 0
	typeSuffix  = 2
	typeFull    = 3
)

// walk calls fn for every field of a protobuf message.
func walk(b []byte, fn func(num int, varint uint64, data []byte) error) error {
	for len(b) > 0 {
		key, n := uvarint(b)
		if n <= 0 {
			return errors.New("bad field key")
		}
		b = b[n:]
		num := int(key >> 3)
		switch key & 7 {
		case 0:
			v, n := uvarint(b)
			if n <= 0 {
				return errors.New("bad varint")
			}
			b = b[n:]
			if err := fn(num, v, nil); err != nil {
				return err
			}
		case 1:
			if len(b) < 8 {
				return errors.New("truncated fixed64")
			}
			b = b[8:]
		case 2:
			l, n := uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return errors.New("truncated field")
			}
			if err := fn(num, 0, b[n:n+int(l)]); err != nil {
				return err
			}
			b = b[n+int(l):]
		case 5:
			if len(b) < 4 {
				return errors.New("truncated fixed32")
			}
			b = b[4:]
		default:
			return fmt.Errorf("unsupported wire type %d", key&7)
		}
	}
	return nil
}

func uvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

type siteList struct {
	suffixes, fulls, keywords map[string]bool
}

// BuildSites makes sites.txt.gz, the domain lists behind "geosite" rules,
// from dlc.dat of the v2fly domain-list-community project. A category the
// file does not have is left out; the "cn" list must be there.
func BuildSites(dlc []byte, now time.Time) ([]byte, error) {
	wanted := map[string]bool{}
	for _, c := range Categories {
		wanted[c] = true
	}
	lists := map[string]*siteList{}
	err := walk(dlc, func(num int, _ uint64, entry []byte) error {
		if num != 1 || entry == nil {
			return nil
		}
		code := ""
		var domains [][]byte
		if err := walk(entry, func(num int, _ uint64, d []byte) error {
			switch {
			case num == 1 && d != nil:
				code = strings.ToLower(string(d))
			case num == 2 && d != nil:
				domains = append(domains, d)
			}
			return nil
		}); err != nil {
			return err
		}
		if !wanted[code] {
			return nil
		}
		l := &siteList{suffixes: map[string]bool{}, fulls: map[string]bool{}, keywords: map[string]bool{}}
		lists[code] = l
		for _, d := range domains {
			kind, value := typeKeyword, ""
			if err := walk(d, func(num int, v uint64, s []byte) error {
				switch {
				case num == 1 && s == nil:
					kind = int(v)
				case num == 2 && s != nil:
					value = string(s)
				}
				return nil
			}); err != nil {
				return err
			}
			value = strings.Trim(strings.ToLower(strings.TrimSpace(value)), ".")
			if value == "" || strings.ContainsAny(value, " \t=~#[]") {
				continue
			}
			switch kind {
			case typeSuffix:
				l.suffixes[value] = true
			case typeFull:
				l.fulls[value] = true
			case typeKeyword:
				l.keywords[value] = true
			default:
				// Regular expressions (a handful of entries) are left out:
				// the runtime matcher is map lookups plus a few keywords.
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the domain list file is damaged: %w", err)
	}
	if cn := lists["cn"]; cn == nil || len(cn.suffixes) < minEntries {
		return nil, errors.New(`the "cn" domain list is missing or implausibly small`)
	}

	var b bytes.Buffer
	b.WriteString("# Domain lists generated from v2fly/domain-list-community (MIT).\n")
	b.WriteString("# [name] starts a list; a line is a domain suffix, \"=\" marks an exact name, \"~\" a keyword.\n")
	fmt.Fprintf(&b, "%s%s. Do not edit by hand.\n", generatedPrefix, now.UTC().Format(time.DateOnly))
	for _, name := range Categories {
		l := lists[name]
		if l == nil {
			continue
		}
		// Drop what a shorter suffix already covers.
		covered := func(domain string, self bool) bool {
			for {
				if !self && l.suffixes[domain] {
					return true
				}
				self = false
				i := strings.IndexByte(domain, '.')
				if i < 0 {
					return false
				}
				domain = domain[i+1:]
			}
		}
		var lines []string
		for s := range l.suffixes {
			if !covered(s, true) {
				lines = append(lines, s)
			}
		}
		for f := range l.fulls {
			if !covered(f, false) {
				lines = append(lines, "="+f)
			}
		}
		for k := range l.keywords {
			lines = append(lines, "~"+k)
		}
		sort.Strings(lines)
		fmt.Fprintf(&b, "[%s]\n", name)
		for _, line := range lines {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}

	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	_, _ = zw.Write(b.Bytes())
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return gz.Bytes(), nil
}
