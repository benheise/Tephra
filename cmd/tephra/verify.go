package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// cmdVerify checks every product CPE against the NVD CPE dictionary (US government data, usable as is) and
// records the date in data/verified-cpe.json. -feed reads the extracted dictionary feed
// (https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz -> nvdcpe-2.0-chunks/); -api asks the NVD API one
// CPE at a time (set NVD_API_KEY to go faster), for the CPEs not yet verified.
func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify-cpe", flag.ExitOnError)
	feed := fs.String("feed", "", "directory of nvdcpe-2.0 chunk files")
	api := fs.Bool("api", false, "query the NVD API for CPEs not yet verified")
	recheck := fs.Bool("recheck", false, "with -api, check verified CPEs again")
	_ = fs.Parse(args)
	if (*feed == "") == !*api {
		return fmt.Errorf("give -feed DIR or -api")
	}
	products, _, err := loadSources()
	if err != nil {
		return err
	}
	ver, err := loadVerified()
	if err != nil {
		return err
	}
	want := map[string][]string{}
	for _, p := range products {
		for _, c := range p.CPE {
			want[c] = append(want[c], p.ID)
		}
	}
	today := time.Now().UTC().Format(time.DateOnly)
	var failed []string
	if *feed != "" {
		dict, err := readFeed(*feed)
		if err != nil {
			return err
		}
		if len(dict) < 50000 {
			return fmt.Errorf("the feed holds only %d products; is it complete?", len(dict))
		}
		for c, ids := range want {
			e, ok := dict[c]
			if !ok {
				failed = append(failed, fmt.Sprintf("%s (%s) is not in the NVD CPE dictionary", c, strings.Join(ids, ", ")))
				delete(ver.CPE, c)
				continue
			}
			ver.CPE[c] = VerifiedStem{Checked: today, Names: e.names, Deprecated: e.names > 0 && e.deprecated == e.names, DeprecatedBy: setList(e.by)}
		}
	} else {
		if err := verifyAPI(want, ver, today, *recheck, &failed); err != nil {
			return err
		}
	}
	for c := range ver.CPE {
		if want[c] == nil {
			delete(ver.CPE, c) // no product uses it any more
		}
	}
	ver.Note = "Written by tephra verify-cpe: each CPE stem was found in the NVD CPE dictionary on the date given; names counts its entries; deprecated means every entry is deprecated."
	b, err := json.MarshalIndent(ver, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(verifiedPath, append(b, '\n'), 0o644); err != nil { // #nosec G306
		return err
	}
	sort.Strings(failed)
	for _, f := range failed {
		fmt.Println("FAIL", f)
	}
	fmt.Printf("%d CPEs verified, %d not found\n", len(want)-len(failed), len(failed))
	if len(failed) > 0 {
		return fmt.Errorf("%d CPE(s) not in the dictionary", len(failed))
	}
	return nil
}

type dictEntry struct {
	names, deprecated int
	by                map[string]bool
}

// readFeed reads the NVD CPE 2.0 feed chunks into part:vendor:product stems.
func readFeed(dir string) (map[string]*dictEntry, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("no feed chunks in %s", dir)
	}
	out := map[string]*dictEntry{}
	for _, f := range files {
		fh, err := os.Open(f) // #nosec G304 -- the operator names the feed directory
		if err != nil {
			return nil, err
		}
		var chunk struct {
			Products []struct {
				CPE struct {
					Name         string `json:"cpeName"`
					Deprecated   bool   `json:"deprecated"`
					DeprecatedBy []struct {
						Name string `json:"cpeName"`
					} `json:"deprecatedBy"`
				} `json:"cpe"`
			} `json:"products"`
		}
		err = json.NewDecoder(fh).Decode(&chunk)
		fh.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, p := range chunk.Products {
			stem := cpeStem(p.CPE.Name)
			if stem == "" {
				continue
			}
			e := out[stem]
			if e == nil {
				e = &dictEntry{by: map[string]bool{}}
				out[stem] = e
			}
			e.names++
			if p.CPE.Deprecated {
				e.deprecated++
				for _, d := range p.CPE.DeprecatedBy {
					if s := cpeStem(d.Name); s != "" && s != stem {
						e.by[s] = true
					}
				}
			}
		}
	}
	return out, nil
}

// cpeStem returns cpe:2.3:<part>:<vendor>:<product> of a CPE 2.3 name, escapes kept as NVD writes them.
func cpeStem(name string) string {
	if !strings.HasPrefix(name, "cpe:2.3:") {
		return ""
	}
	var parts []string
	cur := strings.Builder{}
	s := name[len("cpe:2.3:"):]
	for i := 0; i < len(s) && len(parts) < 3; i++ {
		if s[i] == '\\' && i+1 < len(s) {
			cur.WriteByte(s[i])
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == ':' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	if len(parts) < 3 {
		parts = append(parts, cur.String())
	}
	if len(parts) < 3 {
		return ""
	}
	return "cpe:2.3:" + strings.ToLower(strings.Join(parts[:3], ":"))
}

func verifyAPI(want map[string][]string, ver *Verified, today string, recheck bool, failed *[]string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	gap := 6500 * time.Millisecond
	key := os.Getenv("NVD_API_KEY")
	if key != "" {
		gap = 700 * time.Millisecond
	}
	cpes := keys(want)
	var last time.Time
	for _, c := range cpes {
		if ver.CPE[c].Checked != "" && !recheck {
			continue
		}
		time.Sleep(time.Until(last.Add(gap)))
		last = time.Now()
		var res struct {
			Total int `json:"totalResults"`
		}
		code := 0
		for attempt := 0; attempt < 4; attempt++ {
			req, _ := http.NewRequest(http.MethodGet, "https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=1&cpeMatchString="+url.QueryEscape(c), nil)
			req.Header.Set("User-Agent", "tephra-verify (+https://github.com/benheise/tephra)")
			if key != "" {
				req.Header.Set("apiKey", key)
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			code = resp.StatusCode
			if code == http.StatusOK {
				if err := json.Unmarshal(b, &res); err != nil {
					return err
				}
				break
			}
			if code != http.StatusTooManyRequests && code != http.StatusServiceUnavailable && code != http.StatusForbidden {
				break
			}
			time.Sleep(time.Duration(30*(attempt+1)) * time.Second)
		}
		switch {
		case code != http.StatusOK:
			fmt.Printf("%s: NVD HTTP %d; try again later\n", c, code)
		case res.Total == 0:
			*failed = append(*failed, fmt.Sprintf("%s (%s) is not in the NVD CPE dictionary", c, strings.Join(want[c], ", ")))
			delete(ver.CPE, c)
		default:
			ver.CPE[c] = VerifiedStem{Checked: today, Names: res.Total}
			fmt.Printf("ok  %s (%d names)\n", c, res.Total)
		}
	}
	return nil
}

func setList(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
