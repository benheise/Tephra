#!/usr/bin/env python3
"""One-time seed import for Tephra (handoff brief, section 10 step 3).

Reads the three seed sources, all of them Ben's own work:

  geophone   sidecar/fingerprints/technologies.json (656 technologies, Apache-2.0, white-room)
  hinterland src/builtin-rules.json, src/version-rules.json and tools/version/rules.py (evidence classes)
  identify   src/identify-paths.json (the shared clean-room probe list; identical in Outcrop, Hinterland, Craton)

and writes one file per product to data/products/<id>.json in the Tephra format (docs/SPEC.md), plus
tools/import/report.json (merges, renames, held-back rules) and data/reverify-queue.json.

It never reads webappanalyzer, Recog, fingerprintx, Nerva, nuclei-templates or WhatWeb data, and it never reads
Hinterland's WebInventory.rules.wappalyzer.json or WebInventory.rules.recog.json (CLEAN-ROOM.md). Hinterland's
version-only rules whose evidence class is "sample" (taken from published fingerprint databases) are not imported;
only their rule id and product name go to data/reverify-queue.json, so no upstream-derived pattern enters Tephra.

  python3 tools/import/seed.py --geophone ../Geophone --hinterland ../Hinterland --out data

Run it from the repository root with Python 3.9 or later; it uses the standard library only. It is kept as the
record of how the seed data was built (data/products.provenance.md); after the seed, products are edited by hand.
"""
import argparse
import collections
import importlib.util
import json
import pathlib
import re
import sys

# --------------------------------------------------------------------------------------------- vocabularies
# Tephra's category list is Geophone's, extended for the kinds of products only Hinterland covered.
HINTERLAND_CATEGORY = {
    "OS": "Operating system", "App server": "Application server", "Monitoring": "Monitoring", "VPN": "VPN",
    "Web server": "Web server", "Identity": "Identity provider", "CMS": "CMS", "Firewall": "Firewall",
    "Framework": "Web framework", "Collaboration": "Collaboration", "CI/CD": "CI/CD", "DevOps": "DevOps platform",
    "CDN/WAF": "CDN", "Container platform": "Container management", "Printer": "Printing",
    "Admin panel": "IT management", "Network device": "Network appliance", "Mail": "Mail server",
    "Remote access": "Remote access", "Proxy": "Reverse proxy", "Load balancer": "Load balancer",
    "Web application": "Web application", "Storage": "Storage appliance", "Honeypot": "Honeypot",
    "Security": "Security", "Embedded web server": "Web server", "Out-of-band mgmt": "Out-of-band management",
    "Virtualization": "Virtualization", "SIEM": "SIEM", "File transfer": "Managed file transfer",
    "Language": "Programming language", "Database": "Database", "JavaScript libraries": "JavaScript library",
    "Camera/IoT": "IoT device", "Messaging": "Message broker", "Building automation": "Building automation",
    "Search": "Search engine", "VoIP": "VoIP", "Library": "Library", "Server hardware": "Server hardware",
    "Media": "Media server", "Backup": "Backup", "Power": "Power management",
}

# Default product roles by category: Tephra's own judgement, made at import; edit per product as needed.
CATEGORY_ROLES = {
    "VPN": ["vpn-portal"], "Remote access": ["remote-access"], "Managed file transfer": ["mft"],
    "Firewall": ["edge-appliance"], "Network appliance": ["edge-appliance"], "Load balancer": ["edge-appliance"],
    "Application delivery": ["edge-appliance"], "Out-of-band management": ["bmc", "mgmt"],
    "Hosting panel": ["mgmt"], "IT management": ["mgmt"], "Virtualization": ["mgmt"],
    "Container management": ["mgmt"], "Database administration": ["mgmt"], "Orchestration": ["mgmt"],
    "Webmail": ["mail"], "Mail server": ["mail"], "Identity provider": ["idp"],
    "CI/CD": ["devops"], "Source control": ["devops"], "Artifact repository": ["devops"], "DevOps platform": ["devops"],
    "Monitoring": ["monitoring"], "SIEM": ["monitoring"], "Database": ["data-store"], "Search engine": ["data-store"],
    "Message broker": ["data-store"], "Object storage": ["data-store"], "Secrets management": ["secrets"],
    "Honeypot": ["honeypot"], "Printing": ["embedded-device"], "IoT device": ["embedded-device"],
    "Building automation": ["embedded-device"], "VoIP": ["embedded-device"], "Power management": ["embedded-device"],
    "Backup": ["backup"], "Storage appliance": ["storage"], "File sharing": ["file-sharing"],
    "Development server": ["dev-server"], "WAF": ["waf"], "CDN": ["cdn"], "Notebook server": ["devops"],
    "Workflow automation": ["devops"],
}
APPLIANCE_CATEGORIES = {"Firewall", "Network appliance", "Load balancer", "Application delivery", "Storage appliance",
                        "Printing", "IoT device", "Out-of-band management", "Power management", "Building automation",
                        "VoIP", "Server hardware"}
APPLIANCE_VENDORS = {"fortinet", "paloaltonetworks", "cisco", "ivanti", "pulsesecure", "citrix", "f5", "sonicwall",
                     "sophos", "watchguard", "zyxel", "juniper", "checkpoint", "barracuda", "arraynetworks", "sangfor"}

# Hinterland flags -> rule roles (what the rule shows the product exposes) or rule tags.
FLAG_ROLE = {"MgmtInterface": "mgmt", "ADCSWebEnrollment": "pki-enrollment", "DevServer": "dev-server",
             "ShadowIT": "shadow-it", "APIDocs": "api-docs"}
FLAG_TAG = {"DefaultPage": "default-page", "DefaultCert": "default-cert"}

# Hinterland field names -> Tephra field names (docs/SPEC.md, "Fields").
HINTERLAND_FIELD = {"cookiename": "cookie", "scriptsrc": "script", "auth": "header:www-authenticate",
                    "setcookie": "header:set-cookie"}

# identify-paths entries -> product ids (reviewed by hand; the entries name products with qualifiers).
IDENTIFY_PRODUCT = {
    "tomcat-default-page": "tomcat", "tomcat-default-page-debian": "tomcat", "tomcat-host-manager": "tomcat",
    "weblogic-console-redirect": "weblogic", "weblogic-console-loginform": "weblogic",
    "wildfly-welcome": "wildfly", "wildfly-management-api": "wildfly",
    "websphere-console-redirect": "websphere",
    "costpoint-cpweb": "deltek-costpoint", "costpoint-weblogic-root": "deltek-costpoint",
    "costpoint-legacy": "deltek-costpoint", "costpoint-mobile-te": "deltek-costpoint",
    "sap-public-info": "sap-netweaver", "sap-server-header": "sap-netweaver",
    "oracle-ebs-appslogin": "oracle-e-business-suite", "oracle-ebs-icxindex": "oracle-e-business-suite",
    "peoplesoft-signon": "oracle-peoplesoft", "redfish-root": "redfish-service", "redfish-entry": "redfish-service",
    "jenkins": "jenkins", "kibana-status": "kibana", "sonarqube-version": "sonarqube", "gitlab-signin": "gitlab",
    "airflow-health-v2": "airflow", "airflow-health-v3": "airflow", "proxmox-ve": "proxmox", "cockpit": "cockpit",
}
IDENTIFY_NEW = {  # products only identify-paths has: name, vendor, category
    "deltek-costpoint": ("Deltek Costpoint", "Deltek", "ERP"),
    "oracle-e-business-suite": ("Oracle E-Business Suite", "Oracle", "ERP"),
    "oracle-peoplesoft": ("Oracle PeopleSoft", "Oracle", "ERP"),
    "redfish-service": ("Redfish service (BMC)", "", "Out-of-band management"),
}
IDENTIFY_ROLES = {"tomcat-host-manager": ["mgmt"], "weblogic-console-redirect": ["mgmt"],
                  "weblogic-console-loginform": ["mgmt"], "wildfly-management-api": ["mgmt"],
                  "websphere-console-redirect": ["mgmt"]}
IDENTIFY_TAGS = {"tomcat-default-page": ["default-page"], "tomcat-default-page-debian": ["default-page"],
                 "wildfly-welcome": ["default-page"]}

# Hinterland outputs whose name is a template ({1}): split into one rule per product, by hand.
DYNAMIC_SPLITS = {
    "b:os-rocky": [("Rocky Linux", r"\(Rocky Linux\)"), ("AlmaLinux", r"\(AlmaLinux\)"),
                   ("Fedora", r"\(Fedora\)"), ("Oracle Linux", r"\(Oracle Linux\)")],
}

# Hinterland rules rewritten by hand: name templates ({1}) split into one rule per product, and lookarounds (which
# RE2 lacks) replaced by a condition. Each item: output (as in the pack) and the rule fields that change.
MANUAL = {
    "b:t-apache-default": [
        ({"n": "Apache HTTP Server", "c": "Web server", "p": "cpe:2.3:a:apache:http_server:*", "k": 90, "flag": "DefaultPage"},
         {"r": r"^Apache2 (?:Ubuntu|Debian) Default Page"}),
        ({"t": "os", "n": "Ubuntu Linux", "c": "OS", "k": 70}, {"r": r"^Apache2 Ubuntu Default Page"}),
        ({"t": "os", "n": "Debian Linux", "c": "OS", "k": 70}, {"r": r"^Apache2 Debian Default Page"}),
    ],
    "b:t-manageengine": [
        ({"n": "ManageEngine (product not identified)", "c": "Admin panel", "k": 80},
         {"r": r"\bManageEngine [\w ]+?(?:\s*[-|]|$)"}),
    ],
    "b:t-forti": [
        ({"n": n, "c": "Firewall", "k": 90, "flag": "MgmtInterface", "p": cpe}, {"r": r"\bForti%s\b" % suffix})
        for suffix, n, cpe in [
            ("Gate", "FortiGate", "cpe:2.3:o:fortinet:fortios:*"), ("Web", "FortiWeb", "cpe:2.3:a:fortinet:fortiweb:*"),
            ("Mail", "FortiMail", "cpe:2.3:a:fortinet:fortimail:*"),
            ("Manager", "FortiManager", "cpe:2.3:a:fortinet:fortimanager:*"),
            ("Analyzer", "FortiAnalyzer", "cpe:2.3:a:fortinet:fortianalyzer:*"),
            ("ADC", "FortiADC", "cpe:2.3:a:fortinet:fortiadc:*"),
            ("Authenticator", "FortiAuthenticator", "cpe:2.3:a:fortinet:fortiauthenticator:*"),
            ("SIEM", "FortiSIEM", "cpe:2.3:a:fortinet:fortisiem:*"), ("NAC", "FortiNAC", "cpe:2.3:a:fortinet:fortinac:*"),
            ("Proxy", "FortiProxy", "cpe:2.3:a:fortinet:fortiproxy:*"),
            ("Sandbox", "FortiSandbox", "cpe:2.3:a:fortinet:fortisandbox:*")]
    ],
    "b:t-proxmox": [
        ({"n": "Proxmox Virtual Environment", "c": "Virtualization", "k": 95, "flag": "MgmtInterface",
          "p": "cpe:2.3:a:proxmox:virtual_environment:*"}, {"r": r"Proxmox Virtual Environment"}),
        ({"n": "Proxmox Backup Server", "c": "Backup", "k": 95, "flag": "MgmtInterface",
          "p": "cpe:2.3:a:proxmox:backup_server:*"}, {"r": r"Proxmox Backup Server"}),
    ],
    "b:t-idrac": [
        ({"n": "Dell iDRAC", "c": "Out-of-band mgmt", "v": "{1}", "k": 95, "flag": "MgmtInterface"},
         {"r": r"iDRAC ?(\d+)?|Integrated Dell Remote Access Controller"}),
    ],
    "b:snmp-junos": [
        ({"t": "os", "n": "Juniper Junos OS", "c": "OS", "v": "{1}", "p": "cpe:2.3:o:juniper:junos:{v}", "k": 90},
         {"r": r"Juniper Networks, Inc\. \S+ .*JUNOS (\d[\w.\-]+)"}),
    ],
    "b:bn-mysql": [
        ({"n": "MySQL", "c": "Database", "v": "{1}", "p": "cpe:2.3:a:oracle:mysql:{v}", "k": 85},
         {"r": r"^(\d+\.\d+\.\d+)", "and": [{"f": "banner.mysql", "r": "MariaDB", "not": True}]}),
    ],
    "b:ntlm-windows": [
        ({"t": "os", "n": "Microsoft Windows", "c": "OS", "v": "{1}", "k": 70},
         {"r": r"^((?:5|6|10)\.\d\.\d{4,5})$", "and": [{"f": "ntlm.version", "not": True, "r":
          r"^(?:5\.0\.2195|5\.1\.2600|5\.2\.3790|6\.0\.6000|6\.0\.6001|6\.0\.6002|6\.1\.7600|6\.1\.7601|"
          r"6\.2\.9200|6\.3\.9600|10\.0\.10240|10\.0\.10586|10\.0\.14393|10\.0\.15063|10\.0\.16299|"
          r"10\.0\.17134|10\.0\.17763|10\.0\.18362|10\.0\.18363|10\.0\.19041|10\.0\.19042|10\.0\.19043|"
          r"10\.0\.19044|10\.0\.19045|10\.0\.20348|10\.0\.22000|10\.0\.22621|10\.0\.22631|10\.0\.25398|"
          r"10\.0\.26100|10\.0\.26200)$"}]}),
    ],
    "v:jspwiki": [
        ({"n": "Apache JSPWiki", "v": "{1}", "p": "cpe:2.3:a:apache:jspwiki:{v}", "vo": True},
         {"r": r'<div class="wiki-version">JSPWiki v(\d+\.\d+\.\d+)(?:[^\w.-]|$)'}),
    ],
    "v:roundcube": [
        ({"n": "RoundCube", "v": "{a}.{b|int}.{c|int}", "p": "cpe:2.3:a:roundcube:webmail:{v}", "vo": True},
         {"r": r'"rcversion":(?<a>[1-9]\d?)(?<b>\d{2})(?<c>\d{2})[,}]'}),
    ],
    "v:pgadmin": [
        ({"n": "pgAdmin", "v": "{a}.{b|int}", "p": "cpe:2.3:a:pgadmin:pgadmin_4:{v}", "vo": True},
         {"r": r'\.(?:css|js)\?ver=(?<a>[1-9]\d?)(?<b>\d{2})00["\']'}),
    ],
    "v:mastodon": [
        ({"n": "Mastodon", "v": "{1}", "p": "cpe:2.3:a:joinmastodon:mastodon:{v}", "vo": True},
         {"r": r'<script id="initial-state" type="application/json">\{"meta":\{[^<]*?"version":"(\d+\.\d+\.\d+)["+]'}),
    ],
}

# Fields whose values can hold line breaks: Hinterland's default ^/$ semantics (multi-line) are kept there with (?m).
MULTILINE_FIELDS = {"body", "js", "css", "robots", "banner", "snmp.sysdescr"}

# Product id renames after merging, where the first source's id names only part of the merged product, and the
# roles that move from the product to the rules that show them (the product is more than that one interface).
MERGE_INTO = {"exchange-ecp": "owa", "fortinet-fortigate": "fortigate-sslvpn", "sonicwall-sonicos": "sonicwall",
              "atlassian-jira": "jira", "nuxt-js": "nuxt", "proxmox-2": "proxmox", "cisco-asa-2": "cisco-asa",
              "jboss-2": "jboss"}
# Links the sources did not make: iDRAC runs only on PowerEdge servers (Hinterland wrote it as a second output).
IMPLIES_ADD = {"dell-idrac": ["dell-poweredge-server"]}
NEW_PRODUCTS = {"dell-poweredge-server": ("Dell PowerEdge server", "Dell", "hw", "Server hardware")}
ID_RENAMES = {"owa": "exchange-server", "fortigate-sslvpn": "fortigate"}
NAME_FIXES = {"exchange-server": ("Microsoft Exchange Server", "Mail server"),
              "fortigate": ("Fortinet FortiGate (FortiOS)", "Firewall"),
              "sonicwall": ("SonicWall SonicOS", "Firewall"), "cisco-asa": ("Cisco ASA", "Firewall"),
              "jboss": ("Red Hat JBoss (EAP, AS)", "Application server")}
PRODUCT_ROLES = {"fortigate": ["edge-appliance"], "exchange-server": ["mail"], "sonicwall": ["edge-appliance"],
                 "cisco-asa": ["edge-appliance"]}
RULE_ROLES = {  # product -> (pattern on the rule's field and match, role the rule shows)
    "fortigate": [(r"remote/login|SVPN|FortiToken|fgt_lang", "vpn-portal")],
    "exchange-server": [(r"(?i)/ecp/|ecp", "mgmt")],
    "sonicwall": [(r"Virtual Office|/cgi-bin/welcome", "vpn-portal")],
    "cisco-asa": [(r"CSCOE|webvpn|SSL VPN Service", "vpn-portal"), (r"ASDM", "mgmt")],
}

# Flag-only Hinterland rules describe a condition of the service, not a product.
CONDITION_IDS = {"DirectoryListing": ("directory-listing", "Directory listing"),
                 "PhpInfoExposed": ("phpinfo-page", "phpinfo() page"),
                 "DefaultPage": ("default-page", "Default installation page"),
                 "DefaultCert": ("default-certificate", "Vendor default certificate")}

# Hinterland version-rule evidence classes -> Tephra basis. "sample" is not imported (CLEAN-ROOM.md, rule 6).
VERSION_CLASS_BASIS = {"container": "lab", "source": "source", "wordpress": "lab", "library": "docs"}
GEOPHONE_BASIS = {"lab": "lab", "npm": "npm", "docs": "docs", "field": "field"}


def slug(name):
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return re.sub(r"-{2,}", "-", s)


def norm_name(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


# Geophone patterns rewritten at import: the nested-quantifier lint (docs/SPEC.md) flags them.
GEOPHONE_PATCH = {
    ("angularjs", r'\sng-app(?:="[^"]*")?(?:\s+[\w:-]+(?:="[^"]*")?)*\s*/?>'):
        r"<[A-Za-z][^<>]*[\t\n\f\r ]ng-app(?:=(?:\"[^\"]*\"|'[^']*'))?[\t\n\f\r />]",
}

# CPEs a seed source carried that the NVD CPE dictionary does not have (tephra verify-cpe, 2026-12-12).
DROP_CPE = {"cpe:2.3:a:script.aculo.us:script.aculo.us"}


def cpe_stem(cpe):
    """'cpe:2.3:a:vendor:product[:...]' or 'cpe:/a:vendor:product[:...]' -> 'cpe:2.3:a:vendor:product' or ''."""
    if not cpe:
        return ""
    if cpe.startswith("cpe:/"):
        parts = cpe[5:].split(":")
    elif cpe.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", cpe[8:])
    else:
        return ""
    if len(parts) < 3 or any(p in ("", "*", "-") or "{" in p for p in parts[:3]):
        return ""
    stem = "cpe:2.3:" + ":".join(p.lower() for p in parts[:3])
    return "" if stem in DROP_CPE else stem


# --------------------------------------------------------------------------------------------- regex conversion
class Unportable(Exception):
    pass


SHORT_OUT = {"d": "[0-9]", "D": "[^0-9]", "w": "[0-9A-Za-z_]", "W": "[^0-9A-Za-z_]",
             "s": "[\\t\\n\\f\\r ]", "S": "[^\\t\\n\\f\\r ]"}
SHORT_IN = {"d": "0-9", "w": "0-9A-Za-z_", "s": "\\t\\n\\f\\r "}


ANYCHAR = re.compile(r"\[(\\s\\S|\\S\\s|\\d\\D|\\D\\d|\\w\\W|\\W\\w)\]")


def portable(pat, dialect, refs=None):
    """Rewrite a Go (RE2) or .NET pattern into Tephra's portable dialect (docs/SPEC.md, "Regular expressions").

    \\d \\w \\s and their negations become explicit ASCII classes (exactly what they mean in RE2); .NET named groups
    (?<n>...) become (?P<n>...); for .NET, the unnamed groups a version template refers to by number become named
    groups (refs maps the number to the new name). Raises Unportable for constructs the dialect forbids."""
    refs = refs or {}
    pat = ANYCHAR.sub("(?s:.)", pat)
    pat = "".join("\\x%02X" % ord(ch) if 127 < ord(ch) < 256 else ch for ch in pat)
    out = []
    i, n = 0, len(pat)
    in_class = False
    class_first = False
    unnamed = 0
    while i < n:
        c = pat[i]
        if c == "\\":
            if i + 1 >= n:
                raise Unportable("trailing backslash")
            e = pat[i + 1]
            if in_class:
                if e in SHORT_IN:
                    out.append(SHORT_IN[e])
                elif e in "DWS":
                    raise Unportable("negated shorthand inside a class")
                elif e == "b":
                    raise Unportable("\\b inside a class")
                else:
                    out.append(pat[i:i + 2])
            else:
                if e in SHORT_OUT:
                    out.append(SHORT_OUT[e])
                elif e in "AZzGQEpPkK":
                    raise Unportable("\\%s is not portable" % e)
                elif e.isdigit() and e != "0":
                    raise Unportable("backreference")
                else:
                    out.append(pat[i:i + 2])
            i += 2
            class_first = False
            continue
        if in_class:
            if c == "]" and not class_first:
                in_class = False
            elif c == "[" and i + 1 < n and pat[i + 1] == ":":
                raise Unportable("POSIX class")
            elif c == "-" and i + 1 < n and pat[i + 1] == "[":
                raise Unportable(".NET class subtraction")
            out.append(c)
            class_first = False
            i += 1
            continue
        if c == "[":
            in_class = True
            class_first = True
            out.append(c)
            i += 1
            if i < n and pat[i] == "^":
                out.append("^")
                i += 1
            continue
        if c == "(":
            if pat.startswith("(?<", i) and i + 3 < n and pat[i + 3] not in "=!":
                j = pat.index(">", i)
                out.append("(?P<" + pat[i + 3:j] + ">")
                i = j + 1
                continue
            if pat.startswith("(?P<", i) or pat.startswith("(?:", i):
                out.append(pat[i:i + 3] if pat.startswith("(?:", i) else "(?P<")
                i += 3 if pat.startswith("(?:", i) else 4
                continue
            if pat.startswith("(?=", i) or pat.startswith("(?!", i) or pat.startswith("(?<=", i) \
                    or pat.startswith("(?<!", i) or pat.startswith("(?>", i) or pat.startswith("(?'", i):
                raise Unportable("lookaround, atomic group or quoted name")
            if pat.startswith("(?", i):
                m = re.match(r"\(\?([imsx-]+)(\)|:)", pat[i:])
                if not m:
                    raise Unportable("unknown group syntax")
                if "x" in m.group(1):
                    raise Unportable("x flag")
                if m.group(2) == ")" and i != 0:
                    raise Unportable("inline flags not at the start")
                out.append(m.group(0))
                i += len(m.group(0))
                continue
            unnamed += 1
            if dialect == "dotnet" and unnamed in refs:
                out.append("(?P<%s>" % refs[unnamed])
            else:
                out.append("(")
            i += 1
            continue
        if c in "*+?}" and i + 1 < n and pat[i + 1] == "+":
            raise Unportable("possessive quantifier")
        if c == "{" and i + 1 < n and pat[i + 1] == ",":
            raise Unportable("{,n} quantifier")
        out.append(c)
        i += 1
    if in_class:
        raise Unportable("unterminated class")
    res = "".join(out)
    if any(ord(ch) > 127 for ch in res):
        raise Unportable("non-ASCII character")
    return res


def uses_anchor(pat):
    """True when the pattern has an unescaped ^ or $ outside a character class."""
    i, n, in_class, first = 0, len(pat), False, False
    while i < n:
        c = pat[i]
        if c == "\\":
            i += 2
            first = False
            continue
        if in_class:
            if c == "]" and not first:
                in_class = False
            first = False
        elif c == "[":
            in_class, first = True, True
            if i + 1 < n and pat[i + 1] == "^":
                i += 1
        elif c in "^$":
            return True
        i += 1
    return False


def with_flags(pat, flags):
    """Merge flags into the pattern's leading inline-flag group."""
    if not flags:
        return pat
    m = re.match(r"\(\?([ims]+)\)", pat)
    have = set(m.group(1)) if m else set()
    rest = pat[m.end():] if m else pat
    allf = "".join(f for f in "ims" if f in have or f in flags)
    return "(?%s)%s" % (allf, rest)


def literal(s):
    return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", s)


# --------------------------------------------------------------------------------------------- the import
class Library:
    def __init__(self):
        self.products = collections.OrderedDict()
        self.by_cpe = {}
        self.by_name = {}
        self.report = collections.defaultdict(list)
        self.next_rule = collections.Counter()

    def index(self, p):
        for c in p["cpe"]:
            self.by_cpe.setdefault(c, p["id"])
        for nm in [p["name"]] + p["aliases"]:
            self.by_name.setdefault(norm_name(nm), p["id"])

    def new_product(self, pid, name, category, kind="app", vendor="", cpes=(), website=""):
        base, k = pid, 2
        while pid in self.products:
            pid = "%s-%d" % (base, k)
            k += 1
        p = collections.OrderedDict(
            id=pid, name=name, vendor=vendor, kind=kind, category=category, roles=[], appliance=False,
            cpe=[c for c in cpes if c], website=website, npm="", cdnjs="", eol="", implies=[], excludes=[],
            requires=[], aliases=[], legacy=collections.OrderedDict(), rules=[])
        self.products[pid] = p
        self.index(p)
        return p

    def find(self, name, cpe):
        if cpe and cpe in self.by_cpe:
            return self.products[self.by_cpe[cpe]]
        if name and norm_name(name) in self.by_name:
            return self.products[self.by_name[norm_name(name)]]
        return None

    def add_rule(self, p, rule):
        self.next_rule[p["id"]] += 1
        r = collections.OrderedDict(id="%s:%d" % (p["id"], self.next_rule[p["id"]]))
        r.update(rule)
        p["rules"].append(r)
        return r


def load_geophone(lib, path):
    db = json.loads(path.read_text(encoding="utf-8"))
    for t in db["technologies"]:
        cpes = [cpe_stem(c) for c in t.get("cpe", [])]
        p = lib.new_product(t["id"], t["name"], t["category"], cpes=cpes, website=t.get("website", ""))
        for k in ("npm", "cdnjs", "eol"):
            p[k] = t.get(k, "")
        p["implies"] = list(t.get("implies", []))
        p["legacy"]["geophone"] = t["id"]
        basis = GEOPHONE_BASIS[t.get("basis", "docs")]
        evidence = {"lab": "Geophone lab capture (corpus/lab), fingerprints/corpus in benheise/Geophone",
                    "npm": "package files published on npm (Geophone fpcheck npm; corpus/npm)",
                    "docs": "vendor documentation or documented default behaviour (Geophone basis docs)",
                    "field": "Geophone field test (fingerprints/field.json)"}[basis]
        for r in t["rules"]:
            rule = collections.OrderedDict()
            try:
                if r["in"] in ("header", "meta"):
                    rule["field"] = "%s:%s" % (r["in"], r["key"].lower())
                    if r.get("match"):
                        rule["match"] = portable(r["match"], "go")
                elif r["in"] == "cookie":
                    key = r["key"]
                    m = re.fullmatch(r"\^([A-Za-z0-9_.-]+)\$", key)
                    if r.get("match") and m:
                        rule["field"] = "cookie:" + m.group(1).lower()
                        rule["match"] = portable(r["match"], "go")
                    elif r.get("match"):
                        # name regex plus value regex: read the Set-Cookie header ("name=value; ...")
                        name_re = key[1:-1] if key.startswith("^") and key.endswith("$") else key
                        rule["field"] = "header:set-cookie"
                        rule["match"] = portable("^" + name_re + "=" + r["match"].lstrip("^"), "go")
                    else:
                        rule["field"] = "cookie"
                        rule["match"] = portable(key, "go")
                else:
                    rule["field"] = {"html": "body"}.get(r["in"], r["in"])
                    patched = GEOPHONE_PATCH.get((t["id"], r["match"]))
                    rule["match"] = patched if patched else portable(r["match"], "go")
                    if patched:
                        lib.report["geophone_patched"].append({"product": t["id"], "from": r["match"], "to": patched})
            except Unportable as e:
                lib.report["geophone_unportable"].append({"product": t["id"], "rule": r, "why": str(e)})
                continue
            if r.get("version_only"):
                rule["version_only"] = True
            rule["basis"] = basis
            rule["evidence"] = evidence
            lib.add_rule(p, rule)
        p["roles"] = list(CATEGORY_ROLES.get(p["category"], []))


def hinterland_outputs(r):
    if r.get("out"):
        return r["out"]
    return [{k: r[k] for k in ("t", "n", "c", "v", "p", "k", "im", "xs", "rq", "rc", "flag", "vo") if k in r}]


def multiline_field(f):
    return f in MULTILINE_FIELDS or (f.startswith("path:") and f.endswith(".body"))


def convert_hinterland_pattern(r, tpl_fields):
    """Pattern and version template of a Hinterland rule in Tephra form."""
    pat, opts = r["r"], r.get("o", "") or ""
    refs = {}
    tpls = []
    for v in tpl_fields:
        for ref in re.findall(r"\{([0-9]+)\}", v or ""):
            refs[int(ref)] = "v"
    if len(refs) > 1:
        refs = {k: "g%d" % k for k in refs}
    conv = portable(pat, "dotnet", refs)
    for v in tpl_fields:
        t = v or ""
        for k, name in refs.items():
            t = t.replace("{%d}" % k, "{%s}" % name)
        tpls.append(t)
    flags = ""
    if "i" in opts:
        flags += "i"
    if "s" in opts:
        flags += "s"
    if "a" not in opts and uses_anchor(conv) and multiline_field(field_of(r["f"])):
        flags += "m"
    if "b" in opts:
        pass
    return with_flags(conv, flags), tpls


def field_of(f):
    if f in HINTERLAND_FIELD:
        return HINTERLAND_FIELD[f]
    m = re.fullmatch(r"(path:[^ ]+?)\.(auth|cookiename|scriptsrc|setcookie)", f)
    if m:
        return m.group(1) + "." + HINTERLAND_FIELD[m.group(2)]
    if f.startswith("header:") or f.startswith("meta:"):
        k, _, rest = f.partition(":")
        return k + ":" + rest.lower()
    return f


def load_hinterland(lib, root):
    rules = json.loads((root / "src/builtin-rules.json").read_text(encoding="utf-8"))["rules"]
    pending_links = []
    for r in rules:
        rid = r["id"]
        outs = hinterland_outputs(r)
        if rid in MANUAL:
            for o, patch in MANUAL[rid]:
                rr = dict(r)
                rr.pop("out", None)
                rr.update(patch)
                import_hinterland_output(lib, rr, dict(o), pending_links, split=True)
            lib.report["hinterland_manual"].append(rid)
            continue
        if rid in DYNAMIC_SPLITS:
            o = outs[0]
            for name, pat in DYNAMIC_SPLITS[rid]:
                rr = dict(r, r=pat)
                rr.pop("out", None)
                oo = dict(o, n=name)
                import_hinterland_output(lib, rr, oo, pending_links, split=True)
            lib.report["hinterland_split"].append(rid)
            continue
        if any("{" in (o.get("n") or "") for o in outs):
            lib.report["hinterland_dynamic_name"].append({"rule": rid, "names": [o.get("n") for o in outs]})
            continue
        for o in outs:
            import_hinterland_output(lib, r, o, pending_links)
    return pending_links


def import_hinterland_output(lib, r, o, pending_links, split=False, version_rule=None):
    rid = r["id"]
    name = o.get("n")
    kind = {"os": "os", "hw": "hw"}.get(o.get("t") or "", "app")
    flag = o.get("flag") or ""
    tags, roles = [], []
    if flag in FLAG_TAG:
        tags.append(FLAG_TAG[flag])
    if flag in FLAG_ROLE:
        roles.append(FLAG_ROLE[flag])
    if flag.startswith("Honeypot:"):
        roles.append("honeypot")
    if not name:
        if flag not in CONDITION_IDS:
            lib.report["hinterland_flag_only_skipped"].append({"rule": rid, "flag": flag})
            return
        cid, cname = CONDITION_IDS[flag]
        p = lib.products.get(cid) or lib.new_product(cid, cname, "Condition", kind="condition")
        tags = []
    else:
        cpe = cpe_stem(o.get("p", ""))
        cat = HINTERLAND_CATEGORY.get(o.get("c") or "", o.get("c") or "")
        p = lib.find(name, cpe)
        if p is None and version_rule:
            lib.report["version_rule_new_product"].append({"rule": rid, "name": name})
            p = lib.new_product(slug(name), name, "Unclassified", kind=kind, cpes=[cpe])
        if p is None:
            p = lib.new_product(slug(name), name, cat or "Web application", kind=kind, cpes=[cpe])
            p["roles"] = list(CATEGORY_ROLES.get(p["category"], []))
        else:
            if cpe and cpe not in p["cpe"]:
                p["cpe"].append(cpe)
                lib.index(p)
                lib.report["cpe_added_by_hinterland"].append({"product": p["id"], "cpe": cpe, "rule": rid})
            if norm_name(name) != norm_name(p["name"]) and name not in p["aliases"]:
                p["aliases"].append(name)
                lib.index(p)
            if p["kind"] == "app" and kind != "app" and not p["rules"]:
                p["kind"] = kind
        names = p["legacy"].setdefault("hinterland", [])
        if name not in names:
            names.append(name)
    tpl_fields = [o.get("v", "")]
    try:
        pat, tpls = convert_hinterland_pattern(r, tpl_fields)
        conds = []
        for c in r.get("and", []) or []:
            cp = portable(c["r"], "dotnet")
            co = c.get("o", "") or ""
            fl = ("i" if "i" in co else "") + ("s" if "s" in co else "") + \
                ("m" if "a" not in co and uses_anchor(cp) and multiline_field(field_of(c["f"])) else "")
            cond = collections.OrderedDict(field=field_of(c["f"]), match=with_flags(cp, fl))
            if c.get("not"):
                cond["not"] = True
            conds.append(cond)
    except Unportable as e:
        lib.report["hinterland_unportable"].append({"rule": rid, "why": str(e)})
        return
    rule = collections.OrderedDict(field=field_of(r["f"]))
    if pat:
        rule["match"] = pat
    if "b" in (r.get("o") or ""):
        rule["decode"] = "base64"
    if conds:
        rule["and"] = conds
    if r.get("ports"):
        rule["ports"] = list(r["ports"])
    tpl = tpls[0]
    if tpl and tpl != "{v}":
        rule["version"] = tpl
    if o.get("vo"):
        rule["version_only"] = True
    if o.get("k") and not o.get("vo"):
        rule["confidence"] = int(o["k"])
    if roles:
        rule["roles"] = sorted(set(roles))
    if tags:
        rule["tags"] = tags
    if r.get("get"):
        rule["probe"] = collections.OrderedDict(path=r["get"], when="version")
    elif rule["field"].startswith("path:"):
        path = rule["field"][5:].rsplit(".", 1)[0]
        rule["probe"] = collections.OrderedDict(path=path, when="identify")
    if version_rule:
        rule["basis"], rule["evidence"] = version_rule
    else:
        rule["basis"] = "unrecorded"
        rule["evidence"] = "Hinterland built-in pack 2.6.0, written for Hinterland; per-rule evidence not recorded"
    if r.get("ex") is not None and (not split or version_rule):
        ex = collections.OrderedDict(value=r["ex"])
        if r.get("exv") is not None and o.get("v"):
            ex["version"] = r["exv"]
        rule["examples"] = [ex]
    rule["legacy"] = ["hinterland:" + rid]
    lib.add_rule(p, rule)
    for key, field in (("im", "implies"), ("xs", "excludes"), ("rq", "requires")):
        for nm in o.get(key) or []:
            pending_links.append((p["id"], field, nm, rid))
    if o.get("rc"):
        lib.report["requires_category_dropped"].append({"rule": rid, "rc": o["rc"]})


def load_version_rules(lib, root, pending_links):
    spec = importlib.util.spec_from_file_location("hl_version_rules", root / "tools/version/rules.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cls = {}
    ev = {}
    for e in mod.ENTRIES:
        cls[e["id"]] = e.get("cls", "")
        ev[e["id"]] = e.get("ev", "")
    queue = []
    rules = json.loads((root / "src/version-rules.json").read_text(encoding="utf-8"))["rules"]
    for r in rules:
        base = r["id"]
        c = cls.get(base)
        if c is None:  # generated ids carry a suffix per CPE product
            c = next((cls[k] for k in cls if base.startswith(k)), "")
        outs = hinterland_outputs(r)
        if base in MANUAL:
            outs = []
            for o, patch in MANUAL[base]:
                rr = dict(r)
                rr.pop("out", None)
                rr.update(patch)
                ev_text = (ev.get(base) or "") + " (Hinterland %s, lookahead rewritten for RE2)" % base
                import_hinterland_output(lib, rr, dict(o), pending_links, version_rule=(VERSION_CLASS_BASIS[c], ev_text))
            continue
        if c == "sample":
            for o in outs:
                queue.append({"hinterland_rule": base, "product": o.get("n"), "reason":
                              "version evidence from a published sample (handoff rule 6): re-verify from the product's "
                              "own image or source, then write a new rule"})
            continue
        basis = VERSION_CLASS_BASIS.get(c)
        if basis is None:
            lib.report["version_rule_unknown_class"].append({"rule": base, "class": c})
            continue
        evidence = ev.get(base) or next((ev[k] for k in ev if base.startswith(k)), "")
        evidence = (evidence or "Hinterland tools/version/rules.py") + " (Hinterland %s)" % base
        seen = set()
        for o in outs:
            key = (cpe_stem(o.get("p", "")), o.get("n"))
            p = lib.find(o.get("n"), key[0])
            if p is not None and p["id"] in seen:
                continue
            import_hinterland_output(lib, r, o, pending_links, version_rule=(basis, evidence))
            if p is not None:
                seen.add(p["id"])
    return queue


def load_identify(lib, root):
    d = json.loads((root / "src/identify-paths.json").read_text(encoding="utf-8"))
    for e in d["entries"]:
        pid = IDENTIFY_PRODUCT[e["id"]]
        p = lib.products.get(pid)
        if p is None:
            name, vendor, cat = IDENTIFY_NEW[pid]
            p = lib.new_product(pid, name, cat, vendor=vendor, cpes=[cpe_stem(e.get("cpe") or "")])
            p["roles"] = list(CATEGORY_ROLES.get(cat, []))
        cpe = cpe_stem(e.get("cpe") or "")
        if cpe and cpe not in p["cpe"]:
            p["cpe"].append(cpe)
            lib.report["cpe_added_by_identify"].append({"product": pid, "cpe": cpe, "entry": e["id"]})
        p["legacy"].setdefault("identify_paths", []).append(e["id"])
        prov = e["provenance"]
        verified = prov.get("verified_lab") is True
        branches = e["match"].get("any") or [e["match"]]
        for bi, m in enumerate(branches):
            for req in e["requests"]:
                try:
                    rule = identify_rule(e, req, m)
                except Unportable as ex:
                    lib.report["identify_unportable"].append({"entry": e["id"], "why": str(ex)})
                    continue
                if rule is None:
                    continue
                if IDENTIFY_ROLES.get(e["id"]):
                    rule["roles"] = IDENTIFY_ROLES[e["id"]]
                if IDENTIFY_TAGS.get(e["id"]):
                    rule["tags"] = IDENTIFY_TAGS[e["id"]]
                if not verified:
                    rule["unverified"] = True
                rule["basis"] = "lab" if verified else "docs"
                rule["evidence"] = (prov.get("verified_note") or "") if verified else (prov.get("source_url") or "")
                if verified and prov.get("source_url"):
                    rule["evidence"] += "; signal from " + prov["source_url"]
                rule["legacy"] = ["identify-paths:" + e["id"] + ("" if len(branches) == 1 else "#%d" % (bi + 1))]
                lib.add_rule(p, rule)


def identify_rule(e, req, m):
    """One identify-paths request and match branch -> a Tephra rule on path:<p>.* fields."""
    path = req["path"]
    pre = "path:%s." % path
    conds = []

    def cond(field, pattern):
        conds.append(collections.OrderedDict(field=field, match=pattern))

    if m.get("status"):
        cond(pre + "status", "^(?:%s)$" % "|".join(str(s) for s in m["status"]))
    for s in m.get("body_contains") or []:
        cond(pre + "body", literal(s))
    for s in m.get("body_regex") or []:
        p = portable(s, "go")
        if uses_anchor(p):
            p = with_flags(p, "m")
        cond(pre + "body", p)
    if m.get("title_regex"):
        cond(pre + "title", portable(m["title_regex"], "go"))
    for h, rx in (m.get("header_regex") or {}).items():
        cond(pre + "header:" + h.lower(), portable(rx, "go"))
    if m.get("location_regex"):
        cond(pre + "location", portable(m["location_regex"], "go"))
    for s in m.get("negative_body_regex") or []:
        c = collections.OrderedDict(field=pre + "body", match=portable(s, "go"), **{"not": True})
        conds.append(c)
    # The most specific condition is the rule's match; the rest are its conditions. Status alone never is.
    order = sorted(range(len(conds)), key=lambda k: (conds[k]["field"].endswith(".status"), k))
    if not conds or conds[order[0]]["field"].endswith(".status"):
        return None
    head = conds[order[0]]
    rest = [conds[k] for k in order[1:]]
    rule = collections.OrderedDict(field=head["field"], match=head["match"])
    if rest:
        rule["and"] = rest
    vx = (e.get("extract") or {}).get("version_regex")
    if vx:
        vf = (e.get("extract") or {}).get("version_from") or "body"
        vfield = pre + ({"body": "body", "location": "location"}.get(vf) or vf.replace("header:", "header:").lower())
        if vfield == head["field"]:
            rule["match"] = combine_version(head["match"], portable(vx, "go"))
        else:
            rule.setdefault("version_rules", []).append(collections.OrderedDict(field=vfield, match=name_group1(portable(vx, "go"))))
    probe = collections.OrderedDict(path=path, when="identify")
    if req.get("follow_redirects"):
        probe["follow_redirects"] = req["follow_redirects"]
    if e.get("ports_hint"):
        probe["ports_hint"] = list(e["ports_hint"])
    rule["probe"] = probe
    return rule


def name_group1(p):
    i = 0
    while True:
        j = p.find("(", i)
        if j < 0:
            return p
        if (j == 0 or p[j - 1] != "\\") and not p.startswith("(?", j):
            return p[:j] + "(?P<v>" + p[j + 1:]
        i = j + 1


def combine_version(head, vx):
    return head  # versions read from the same field come from a separate version-only rule (see version_rules)


def resolve_links(lib, pending):
    for pid, field, name, rid in pending:
        target = lib.find(name, "")
        if target is None:
            lib.report["unresolved_link"].append({"product": pid, field: name, "rule": rid})
            continue
        if target["id"] != pid and target["id"] not in lib.products[pid][field]:
            lib.products[pid][field].append(target["id"])


def finish(lib):
    # version_rules from identify-paths become version-only rules of the same product
    for p in lib.products.values():
        extra = []
        for r in p["rules"]:
            for vr in r.pop("version_rules", []) or []:
                extra.append((r, vr))
        for r, vr in extra:
            v = collections.OrderedDict(field=vr["field"], match=vr["match"], version_only=True)
            if r.get("unverified"):
                v["unverified"] = True
            v["probe"] = r["probe"]
            v["basis"] = r["basis"]
            v["evidence"] = r["evidence"]
            v["legacy"] = r["legacy"]
            lib.add_rule(p, v)
    # merges: the source product's rules move to the target, renumbered
    for src, dst in MERGE_INTO.items():
        if src not in lib.products or dst not in lib.products:
            continue
        a, b = lib.products.pop(src), lib.products[dst]
        for r in a["rules"]:
            r = collections.OrderedDict((k, v) for k, v in r.items() if k != "id")
            lib.add_rule(b, r)
        for k in ("cpe", "implies", "excludes", "requires"):
            b[k] = b[k] + [x for x in a[k] if x not in b[k]]
        b["aliases"] = b["aliases"] + [a["name"]] + a["aliases"]
        for k, v in a["legacy"].items():
            have = b["legacy"].get(k)
            if have is None:
                b["legacy"][k] = v
            else:
                have = have if isinstance(have, list) else [have]
                b["legacy"][k] = have + (v if isinstance(v, list) else [v])
        for q in lib.products.values():
            for f in ("implies", "excludes", "requires"):
                q[f] = [dst if x == src else x for x in q[f]]
        lib.report["merged"].append({"from": src, "into": dst})
    for pid, (name, vendor, kind, cat) in NEW_PRODUCTS.items():
        if pid not in lib.products:
            lib.new_product(pid, name, cat, kind=kind, vendor=vendor)
    for pid, targets in IMPLIES_ADD.items():
        if pid in lib.products:
            lib.products[pid]["implies"] = sorted(set(lib.products[pid]["implies"]) | set(targets))
    # renames
    for old, new in ID_RENAMES.items():
        if old in lib.products and new not in lib.products:
            p = lib.products.pop(old)
            p["id"] = new
            for r in p["rules"]:
                r["id"] = new + r["id"][len(old):]
            lib.products[new] = p
            for q in lib.products.values():
                for f in ("implies", "excludes", "requires"):
                    q[f] = [new if x == old else x for x in q[f]]
            lib.report["renamed"].append({"from": old, "to": new})
    for pid, (name, cat) in NAME_FIXES.items():
        if pid in lib.products:
            p = lib.products[pid]
            if p["name"] != name:
                p["aliases"].append(p["name"])
                p["name"] = name
            p["category"] = cat
    for pid, roles in PRODUCT_ROLES.items():
        if pid in lib.products:
            lib.products[pid]["roles"] = list(roles)
    for pid, pats in RULE_ROLES.items():
        for r in lib.products.get(pid, {}).get("rules", []):
            for pat, role in pats:
                if re.search(pat, r["field"] + " " + r.get("match", "")):
                    r["roles"] = sorted(set(r.get("roles", []) + [role]))
    # exact duplicates (Geophone and Hinterland wrote the same rule): keep the first, merge the rest into it
    for p in lib.products.values():
        kept, seen = [], {}
        for r in p["rules"]:
            sig = json.dumps([r["field"], r.get("match", ""), r.get("and"), r.get("ports"), r.get("decode"),
                              bool(r.get("version_only"))], sort_keys=True)
            if sig not in seen:
                seen[sig] = r
                kept.append(r)
                continue
            k = seen[sig]
            k["legacy"] = sorted(set(k.get("legacy", []) + r.get("legacy", [])))
            if r.get("confidence", 0) > k.get("confidence", 0):
                k["confidence"] = r["confidence"]
            if k.get("basis") == "unrecorded" and r.get("basis") != "unrecorded":
                k["basis"], k["evidence"] = r["basis"], r["evidence"]
            for f in ("roles", "tags"):
                if r.get(f):
                    k[f] = sorted(set(k.get(f, []) + r[f]))
            if r.get("examples") and not k.get("examples"):
                k["examples"] = r["examples"]
            lib.report["duplicate_rule_merged"].append({"kept": k["id"], "dropped": r["id"]})
        p["rules"] = kept
        for f in ("implies", "excludes", "requires"):
            p[f] = [x for x in p[f] if x != p["id"]]
    for p in lib.products.values():
        vendor = cpe_vendor(p)
        if not p["vendor"] and vendor:
            p["vendor"] = vendor
        if p["category"] in APPLIANCE_CATEGORIES or p["kind"] == "hw":
            p["appliance"] = True
        if p["category"] == "VPN" and any(c.split(":")[3] in APPLIANCE_VENDORS for c in p["cpe"]):
            p["appliance"] = True
            if "edge-appliance" not in p["roles"]:
                p["roles"].append("edge-appliance")
        p["roles"] = sorted(set(p["roles"]))
        p["cpe"] = sorted(set(p["cpe"]))
        for f in ("implies", "excludes", "requires", "aliases"):
            p[f] = sorted(set(p[f]))


VENDOR_DISPLAY = {"f5": "F5", "ibm": "IBM", "sap": "SAP", "hp": "HP", "hpe": "HPE", "vmware": "VMware",
                  "jfrog": "JFrog", "gitlab": "GitLab", "github": "GitHub", "phpmyadmin": "phpMyAdmin",
                  "wordpress": "WordPress", "redhat": "Red Hat", "paloaltonetworks": "Palo Alto Networks",
                  "sonicwall": "SonicWall", "netapp": "NetApp", "sonarsource": "SonarSource",
                  "hashicorp": "HashiCorp", "mongodb": "MongoDB", "postgresql": "PostgreSQL", "mysql": "MySQL",
                  "openssl": "OpenSSL", "php": "PHP", "nodejs": "Node.js", "jquery": "jQuery",
                  "microsoft": "Microsoft", "apache": "Apache", "oracle": "Oracle", "cisco": "Cisco",
                  "fortinet": "Fortinet", "citrix": "Citrix", "ivanti": "Ivanti", "atlassian": "Atlassian",
                  "elastic": "Elastic", "grafana": "Grafana Labs", "jenkins": "Jenkins", "canonical": "Canonical",
                  "debian": "Debian", "google": "Google", "amazon": "Amazon", "cloudflare": "Cloudflare"}


def cpe_vendor(p):
    """A display vendor from the product's first CPE (the NVD vendor token, lightly prettified)."""
    for c in p["cpe"]:
        v = c.split(":")[3]
        if v in VENDOR_DISPLAY:
            return VENDOR_DISPLAY[v]
        return " ".join(w.capitalize() for w in re.split(r"[_]+", v) if w)
    return ""


def write(lib, out, queue):
    pdir = out / "products"
    pdir.mkdir(parents=True, exist_ok=True)
    for f in pdir.glob("*.json"):
        f.unlink()
    for p in lib.products.values():
        clean = collections.OrderedDict()
        for k, v in p.items():
            if v in ("", [], {}, False) and k not in ("id", "name", "kind", "category", "rules"):
                continue
            clean[k] = v
        (pdir / (p["id"] + ".json")).write_text(json.dumps(clean, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "reverify-queue.json").write_text(json.dumps({
        "_note": "Hinterland version-only rules whose evidence came from published fingerprint databases (handoff "
                 "rule 6). Not imported: only the rule id and product name are recorded here. Write a new Tephra rule "
                 "from the product's own image or source, then remove the line.",
        "queue": queue}, indent=1) + "\n", encoding="utf-8")
    rep = collections.OrderedDict((k, lib.report[k]) for k in sorted(lib.report))
    (pathlib.Path(__file__).parent / "report.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--geophone", required=True, type=pathlib.Path)
    ap.add_argument("--hinterland", required=True, type=pathlib.Path)
    ap.add_argument("--out", default="data", type=pathlib.Path)
    ap.add_argument("--verified", type=pathlib.Path, help="data/verified-cpe.json: add the successor of each "
                    "deprecated CPE beside it (older CVEs keep the old name)")
    a = ap.parse_args()
    lib = Library()
    load_geophone(lib, a.geophone / "sidecar/fingerprints/technologies.json")
    pending = load_hinterland(lib, a.hinterland)
    queue = load_version_rules(lib, a.hinterland, pending)
    load_identify(lib, a.hinterland)
    resolve_links(lib, pending)
    finish(lib)
    if a.verified and a.verified.exists():
        ver = json.loads(a.verified.read_text(encoding="utf-8"))["cpe"]
        for p in lib.products.values():
            for c in list(p["cpe"]):
                for succ in ver.get(c, {}).get("deprecated_by", []):
                    if succ not in p["cpe"]:
                        p["cpe"].append(succ)
                        lib.report["cpe_successor_added"].append({"product": p["id"], "deprecated": c, "added": succ})
            p["cpe"] = sorted(set(p["cpe"]))
    write(lib, a.out, queue)
    n_rules = sum(len(p["rules"]) for p in lib.products.values())
    print("%d products, %d rules; %d version rules held back for re-verification" % (len(lib.products), n_rules, len(queue)))
    for k in sorted(lib.report):
        print("  %-32s %d" % (k, len(lib.report[k])))


if __name__ == "__main__":
    sys.exit(main())
