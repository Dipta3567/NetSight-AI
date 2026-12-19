"""
Turns raw DNS lookups into "real sites and apps".

  r3---sn-ab5l6n7s.googlevideo.com  -> YouTube
  scontent.xx.fbcdn.net             -> Facebook
  firebaseinstallations.googleapis.com -> (hidden: telemetry/API)
  news.example.org                  -> example.org

Rules come from services.json (editable). When running as the .exe, a copy of
services.json is placed in %LOCALAPPDATA%\\NetSight-AI\\ the first time, and
that copy is the one you edit.
"""
import json
import os
import re
import shutil

import tldextract

from paths import data_dir, is_frozen, resource_dir

# Offline public-suffix list (bundled with tldextract) — never downloads.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_BUNDLED = os.path.join(resource_dir(), "services.json")


def config_path():
    if is_frozen():
        user_copy = os.path.join(data_dir(), "services.json")
        if not os.path.isfile(user_copy) and os.path.isfile(_BUNDLED):
            try:
                shutil.copyfile(_BUNDLED, user_copy)
            except OSError:
                return _BUNDLED
        return user_copy if os.path.isfile(user_copy) else _BUNDLED
    return _BUNDLED


def load_rules(path=None):
    path = path or config_path()
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        cfg = {}
    services = {}
    for name, domains in (cfg.get("services") or {}).items():
        for d in domains:
            services[d.lower().strip(".")] = name
    ignore = [p.lower().strip() for p in (cfg.get("ignore") or []) if p and "/" not in p]
    return {"services": services, "ignore": ignore}


_rules = None


def rules():
    global _rules
    if _rules is None:
        _rules = load_rules()
    return _rules


def reload_rules():
    global _rules
    _rules = load_rules()
    return _rules


def root_domain(domain):
    ext = _extract(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def match_service_key(domain, rules_=None):
    """The longest listed service domain that this domain is (a subdomain of)."""
    r = rules_ or rules()
    parts = domain.lower().strip(".").split(".")
    for i in range(len(parts) - 1):
        key = ".".join(parts[i:])
        if key in r["services"]:
            return key
    return None


def match_service(domain, rules_=None):
    key = match_service_key(domain, rules_)
    return (rules_ or rules())["services"][key] if key else None


_DIGITS = re.compile(r"^\d*$")


def _rule_matches(rule, domain, labels):
    """
    How one 'ignore' rule matches a domain (on label boundaries, never as a
    raw substring, so "local" no longer hides localnews.com and "tracking"
    no longer hides parceltracking.com):
      * rule with a dot ("googleapis.com")   -> the domain is it or a subdomain of it
      * rule with a hyphen ("settings-win")  -> appears inside one label
      * plain word ("telemetry", "ocsp")     -> a whole label, or a hyphen-separated
                                                part of a label, optionally followed
                                                by digits (ocsp2, beacon-eu ...)
    """
    if "." in rule:
        rule = rule.strip(".")
        return domain == rule or domain.endswith("." + rule)
    if "-" in rule:
        return any(rule in lab for lab in labels)
    for lab in labels:
        for tok in lab.split("-"):
            if tok.startswith(rule) and _DIGITS.match(tok[len(rule):]):
                return True
    return False


def ignore_hits(domain, rules_=None):
    r = rules_ or rules()
    d = (domain or "").lower().strip(".")
    labels = d.split(".")
    return [p for p in r["ignore"] if _rule_matches(p, d, labels)]


def is_ignored(domain, rules_=None):
    return bool(ignore_hits(domain, rules_))


def _service_beats(key, rule):
    """A listed service entry wins over an ignore rule only if it is more specific
    (youtubei.googleapis.com beats googleapis.com; tiktok.com loses to 'analytics')."""
    if "." in rule:
        rule = rule.strip(".")
        return key != rule and key.endswith("." + rule)
    return _rule_matches(rule, key, key.split("."))


def classify(domain, rules_=None):
    """
    Returns (label, kind):
      "service"    -> known app/site, label is its friendly name (YouTube ...)
      "site"       -> not in the list but looks like a real site, label = main domain
      "background" -> CDN / API / telemetry / ads / OS noise, label = main domain
    A listed service wins only if its own entry is more specific than every
    ignore rule that matched. So googlevideo.com -> YouTube and the explicitly
    listed youtubei.googleapis.com -> YouTube, but graph.facebook.com
    (ignore rule) or analytics.tiktok.com stay hidden.
    """
    r = rules_ or rules()
    d = (domain or "").lower().strip(".")
    if not d or "." not in d:
        return d, "background"
    key = match_service_key(d, r)
    hits = ignore_hits(d, r)
    if key and all(_service_beats(key, p) for p in hits):
        return r["services"][key], "service"
    if hits:
        return root_domain(d), "background"
    return root_domain(d), "site"
