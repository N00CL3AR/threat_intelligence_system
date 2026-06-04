import os

DEFAULT_SOURCES = [
    {
        "name": "CISA Alerts",
        "url": "https://www.cisa.gov/news.xml",
        "type": "rss",
        "reliability_score": 0.95
    },
    {
        "name": "CISA Known Exploited Vulnerabilities",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "type": "cisa_kev_json",
        "reliability_score": 0.98
    },
    {
        "name": "NVD CVE Recent",
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "type": "nvd_api",
        "reliability_score": 0.95
    },
    {
        "name": "CERT-EU Security Advisories",
        "url": "https://cert.europa.eu/publications/security-advisories-rss",
        "type": "rss",
        "reliability_score": 0.9
    },
    {
        "name": "Microsoft Security Response Center",
        "url": "https://msrc.microsoft.com/blog/feed",
        "type": "rss",
        "reliability_score": 0.9
    },
    {
        "name": "Cisco Security Advisories",
        "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
        "type": "rss",
        "reliability_score": 0.9
    },
    {
        "name": "Google Online Security Blog",
        "url": "https://security.googleblog.com/feeds/posts/default",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "GitHub Security Advisories",
        "url": "https://github.blog/security/feed/",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "Krebs on Security",
        "url": "https://krebsonsecurity.com/feed/",
        "type": "rss",
        "reliability_score": 0.8
    },
    {
        "name": "Dark Reading",
        "url": "https://www.darkreading.com/rss.xml",
        "type": "rss",
        "reliability_score": 0.8
    },
    {
        "name": "SecurityWeek",
        "url": "https://feeds.feedburner.com/securityweek",
        "type": "rss",
        "reliability_score": 0.8
    },
    {
        "name": "SANS Internet Storm Center",
        "url": "https://isc.sans.edu/rssfeed.xml",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "Malwarebytes Labs",
        "url": "https://www.malwarebytes.com/blog/feed/index.xml",
        "type": "rss",
        "reliability_score": 0.8
    },
    {
        "name": "Unit 42 Palo Alto",
        "url": "https://unit42.paloaltonetworks.com/feed/",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "Cisco Talos Blog",
        "url": "https://blog.talosintelligence.com/rss/",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "Microsoft Security Blog",
        "url": "https://www.microsoft.com/en-us/security/blog/feed/",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "Google Project Zero",
        "url": "https://googleprojectzero.blogspot.com/feeds/posts/default",
        "type": "rss",
        "reliability_score": 0.85
    },
    {
        "name": "URLhaus Recent URLs",
        "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "type": "urlhaus_csv",
        "reliability_score": 0.9
    },
    {
        "name": "Feodo Tracker IP Blocklist",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "type": "simple_ioc_csv",
        "reliability_score": 0.9
    },
    {
        "name": "SSLBL Botnet C2 IPs",
        "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        "type": "simple_ioc_csv",
        "reliability_score": 0.9
    },
    {
        "name": "ThreatFox Recent IOCs",
        "url": "https://threatfox.abuse.ch/export/csv/recent/",
        "type": "threatfox_csv",
        "reliability_score": 0.9
    },
    {
        "name": "OpenPhish Feed",
        "url": "https://openphish.com/feed.txt",
        "type": "simple_url_feed",
        "reliability_score": 0.85
    },
    {
        "name": "PhishTank Online Valid",
        "url": "http://data.phishtank.com/data/online-valid.csv",
        "type": "phishtank_csv",
        "reliability_score": 0.85
    },
]

RISK_LEVELS = {
    "low": {
        "title": "Низкий",
        "min": 0,
        "max": 30
    },
    "medium": {
        "title": "Средний",
        "min": 31,
        "max": 60
    },
    "high": {
        "title": "Высокий",
        "min": 61,
        "max": 80
    },
    "critical": {
        "title": "Критический",
        "min": 81,
        "max": 100
    }
}