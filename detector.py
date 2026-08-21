import re
from urllib.parse import urlparse

_BUILTIN_SAFE_DOMAINS: frozenset[str] = frozenset({
    "discord.com",
    "discord.gg",
    "discord.gift",
    "discordapp.com",
    "discordapp.net",
    "discordstatus.com",
    "steamcommunity.com",
    "steampowered.com",
    "epicgames.com",
    "youtube.com",
    "youtu.be",
    "github.com",
    "google.com",
    "microsoft.com",
    "twitter.com",
    "x.com",
    "twitch.tv",
    "spotify.com",
    "imgur.com",
    "reddit.com",
})

_SEVERE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bfree\s+(discord\s+)?nitro\b", re.IGNORECASE),
    re.compile(r"\bnitro\s+free\b", re.IGNORECASE),
    re.compile(r"\bget\s+nitro\b", re.IGNORECASE),
    re.compile(r"\bgift\s+nitro\b", re.IGNORECASE),
    re.compile(r"\bgiving\s+(away\s+)?nitro\b", re.IGNORECASE),
    re.compile(r"\bnitro\s+generation\b", re.IGNORECASE),
    re.compile(r"\bgift\s+from\s+steam\b", re.IGNORECASE),
    re.compile(r"\bsteam\s+gift\b", re.IGNORECASE),
    re.compile(r"\bsteam\s+promotion\b", re.IGNORECASE),
    re.compile(r"\bscan\s+this\s+qr\b", re.IGNORECASE),
    re.compile(r"\bscan\s+qr\s+code\b", re.IGNORECASE),
    re.compile(r"\blogin\s+via\s+qr\b", re.IGNORECASE),
    re.compile(r"\btoken\s+grabber\b", re.IGNORECASE),
]


_CONDITIONAL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bfree\s+(money|cash|paypal|venmo|cashapp)\b", re.IGNORECASE),
    re.compile(r"\bget\s+\$\d+\s+free\b", re.IGNORECASE),
    re.compile(r"\b(money|cash|cashapp)\s+giveaway\b", re.IGNORECASE),
    re.compile(r"\bearn\s+(money|cash|income)\b", re.IGNORECASE),
    re.compile(r"\bwork\s+from\s+home\b", re.IGNORECASE),
    re.compile(
        r"\bfree\s+(amazon|shein|temu|robux|xbox|psn|playstation|itunes|google\s+play)"
        r"\s+(gift\s*card|code|generator)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\brobux\s+generator\b", re.IGNORECASE),
    re.compile(r"\bfree\s+airdrop\b", re.IGNORECASE),
    re.compile(r"\bclaim\s+airdrop\b", re.IGNORECASE),
    re.compile(r"\bfree\s+crypto\b", re.IGNORECASE),
    re.compile(r"\bdouble\s+your\s+(btc|eth|crypto)\b", re.IGNORECASE),
    re.compile(r"\bfree\s+steam\b", re.IGNORECASE),
    re.compile(r"\bverify\s+(your\s+)?(account|wallet|identity)\b", re.IGNORECASE),
    re.compile(r"\bsecurity\s+(breach|compromised|alert)\b", re.IGNORECASE),
]

_BRAND_TARGETS: list[str] = [
    "discord",
    "steam",
    "nitro",
    "steamcommunity",
    "steampowered",
    "discordapp",
]

_URL_RE: re.Pattern[str] = re.compile(
    r"https?://(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?::\d+)?(?:/\S*)?"
)


def _edit_distance(a: str, b: str) -> int:
    """Standard iterative Levenshtein distance."""
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _extract_domains(text: str) -> list[str]:
    """Return the unique host names found in all HTTP/HTTPS URLs in *text*."""
    seen: set[str] = set()
    domains: list[str] = []
    for url in _URL_RE.findall(text):
        try:
            netloc = urlparse(url).netloc.lower()
            host = netloc.split(":")[0]
            host = host.removeprefix("www.")
            if host and host not in seen:
                seen.add(host)
                domains.append(host)
        except Exception:
            continue
    return domains


def _domain_is_allowed(domain: str, allowed: frozenset[str]) -> bool:
    """Return True if *domain* is an exact match or a subdomain of any allowed entry."""
    if domain in allowed:
        return True
    return any(domain.endswith("." + safe) for safe in allowed)


def _check_typosquatting(domain: str) -> tuple[bool, str | None]:
    """
    Return (True, reason) if any part of *domain* looks like a brand typosquat.
    Splits on both '.' and '-' so that 'discord-nitro.gift' is caught.
    """
    for part in re.split(r"[\.\-]", domain):
        if len(part) < 3:
            continue

        for brand in _BRAND_TARGETS:
            if part == brand:
                return True, (
                    f"Domain contains brand name '{brand}' but is not an official domain."
                )

            dist = _edit_distance(part, brand)
            if 0 < dist <= 2 and len(part) >= 4:
                return True, (
                    f"Domain part '{part}' is visually similar to '{brand}' "
                    f"(edit distance {dist})."
                )

            if len(part) > len(brand) and brand in part:
                return True, f"Domain part '{part}' contains brand name '{brand}'."

    return False, None


def analyze_message(
    content: str,
    blocked_domains: list[str] | None = None,
    blocked_keywords: list[str] | None = None,
    allowed_domains: list[str] | None = None,
) -> tuple[bool, str | None]:
    if not content:
        return False, None

    normalized = content.lower()
    if blocked_keywords:
        for kw in blocked_keywords:
            if kw.lower() in normalized:
                return True, f"Matched custom blocked keyword: '{kw}'"

    domains = _extract_domains(content)

    blocked_set: frozenset[str] = (
        frozenset(d.lower().strip() for d in blocked_domains) if blocked_domains else frozenset()
    )
    allowed_set: frozenset[str] = _BUILTIN_SAFE_DOMAINS | (
        frozenset(d.lower().strip() for d in allowed_domains) if allowed_domains else frozenset()
    )

    for domain in domains:
        if _domain_is_allowed(domain, blocked_set):
            return True, f"Domain '{domain}' is in the custom blocklist."

        if _domain_is_allowed(domain, allowed_set):
            continue

        flagged, reason = _check_typosquatting(domain)
        if flagged:
            return True, f"Phishing/Suspicious domain: {reason} (Domain: {domain})"

    for pattern in _SEVERE_PATTERNS:
        if pattern.search(content):
            return True, f"Severe scam phrase detected: '{pattern.pattern}'"

    if domains:
        for pattern in _CONDITIONAL_PATTERNS:
            if pattern.search(content):
                return True, f"Scam keywords + link detected. Pattern: '{pattern.pattern}'"

    return False, None
