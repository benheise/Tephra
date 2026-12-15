// Command tephra builds, checks and runs the Tephra fingerprint library. It is a development tool; consumers
// vendor dist/tephra.json and an engine (docs/VENDORING.md).
//
//	tephra build                 data/products -> dist/tephra.json and SHA256SUMS
//	tephra lint                  source checks: vocabularies, regex dialect, CPEs, links, examples, probes
//	tephra verify-cpe -feed DIR  check every product CPE against the NVD CPE dictionary feed (nvdcpe-2.0-chunks)
//	                             and record it in data/verified-cpe.json; -api asks the NVD API instead
//	tephra conformance [-update] run the reference engine over conformance/cases and compare with the expected
//	                             detections (-update rewrites them; review the diff)
//	tephra match FILE...         print the detections for an observation or HTTP-response JSON file
//	tephra explain FILE          print what every rule made of one observation (MATCH / FAIL lines)
//	tephra stats                 counts by basis, kind and field, and the products without a detection rule
//
// Run it from the repository root.
package main

import (
	"fmt"
	"os"
)

const (
	productsDir   = "data/products"
	verifiedPath  = "data/verified-cpe.json"
	retiredPath   = "data/retired.json"
	uncoveredPath = "data/uncovered.json"
	vocabPath     = "spec/vocabulary.json"
	versionPath   = "VERSION"
	distPath      = "dist/tephra.json"
	sumsPath      = "SHA256SUMS"
	casesDir      = "conformance/cases"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "build":
		err = cmdBuild(args)
	case "lint":
		err = cmdLint(args)
	case "verify-cpe":
		err = cmdVerify(args)
	case "conformance":
		err = cmdConformance(args)
	case "match":
		err = cmdMatch(args)
	case "explain":
		err = cmdExplain(args)
	case "stats":
		err = cmdStats(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tephra:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: tephra build | lint | verify-cpe (-feed DIR | -api) | conformance [-update] | match FILE... | explain FILE | stats")
	os.Exit(2)
}
