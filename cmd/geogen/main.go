// Command geogen regenerates the data embedded by internal/geo:
//
//   - cn.txt, the IP ranges allocated to mainland China ("geoip,cn"), from the
//     APNIC delegation file;
//   - sites.txt.gz, the domain lists behind "geosite" rules, a selection of
//     the v2fly domain-list-community project (dlc.dat).
//
// The conversion itself lives in internal/geo (build.go), which the app also
// uses to update the data online. Run from the repository root whenever the
// embedded copy should be refreshed:
//
//	go run ./cmd/geogen
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"netro/internal/geo"
)

var client = &http.Client{Timeout: 3 * time.Minute}

func main() {
	source := flag.String("url", geo.IPSourceURL, "APNIC delegation file")
	out := flag.String("out", "internal/geo/cn.txt", "IP range output file")
	siteSource := flag.String("site-url", geo.SiteSourceURL, "domain-list-community data file")
	siteOut := flag.String("site-out", "internal/geo/sites.txt.gz", "domain output file")
	flag.Parse()

	now := time.Now()
	ip, err := geo.BuildIP(download(*source), now)
	if err != nil {
		log.Fatal(err)
	}
	sites, err := geo.BuildSites(download(*siteSource), now)
	if err != nil {
		log.Fatal(err)
	}
	// Refuse to write anything the app itself would not accept.
	if _, err := geo.Check(ip, sites); err != nil {
		log.Fatal(err)
	}
	write(*out, ip)
	write(*siteOut, sites)
}

func download(url string) []byte {
	resp, err := client.Get(url)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("GET %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("%s: %d bytes", url, len(data))
	return data
}

func write(path string, data []byte) {
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d bytes\n", path, len(data))
}
