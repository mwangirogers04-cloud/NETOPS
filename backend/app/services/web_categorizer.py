"""
Web Categorization & Policy Evaluation Engine for NETOPS.
Maps requested domains to categories:
- streaming (YouTube, Netflix, Prime Video, Disney+, Twitch, radio streams, etc.)
- gaming (Steam, Roblox, Epic Games, Riot Games, Discord, PlayStation, etc.)
- social_media (Facebook, Instagram, TikTok, Twitter/X, Reddit, Snapchat, WhatsApp, etc.)
- gambling_adult (Betway, SportPesa, Betika, 1xBet, OdiBets, Casinos, Adult sites, etc.)
- productivity (Microsoft 365, Google Workspace, GitHub, Zoom, Slack, Jira, AI tools, etc.)
- general (News, Wikipedia, standard websites)
"""

STREAMING_DOMAINS = {
    "youtube.com", "googlevideo.com", "youtu.be", "ytimg.com",
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com",
    "primevideo.com", "amazonvideo.com",
    "disneyplus.com", "bamgrid.com", "disneystreaming.com",
    "hulu.com", "hulustream.com",
    "twitch.tv", "ttvnw.net", "jtvnw.net",
    "vimeo.com", "dailymotion.com",
    "showmax.com", "tubitv.com", "peacocktv.com",
    "hbomax.com", "max.com", "paramountplus.com",
    "spotify.com", "soundcloud.com", "deezer.com", "audiomack.com",
    "boomplay.com", "applemusic.com",
    "fmovies.to", "fmovies.se", "123movies.net", "123moviesfree.net",
    "solarmovie.pe", "myflixer.to", "soap2day.to", "moviebox.ng",
    "tunein.com", "iheart.com", "radio.com", "radio.net",
    "zeno.fm", "zenomedia.com", "radioking.com", "radiojar.com",
    "shoutcast.com", "icecast.org", "streamguys.com",
    "capitalfm.co.ke", "classic105.com", "kiss100.co.ke",
    "radiomaisha.co.ke", "citizen.digital", "nrgradioke.com",
}

GAMING_DOMAINS = {
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamserver.net",
    "epicgames.com", "unrealengine.com", "fortnite.com",
    "roblox.com", "rbxcdn.com",
    "riotgames.com", "leagueoflegends.com", "valgames.com", "pvp.net",
    "blizzard.com", "battle.net", "activision.com",
    "ea.com", "origin.com", "respawn.com",
    "ubisoft.com", "uplay.com",
    "playstation.com", "playstation.net", "sonyentertainmentnetwork.com",
    "xbox.com", "xboxlive.com",
    "nintendo.com", "nintendo.net",
    "discord.com", "discordapp.com", "discord.gg", "discordapp.net",
    "minecraft.net", "mojang.com",
    "garena.com", "supercell.com", "krafton.com", "pubg.com",
    "miniclip.com", "poki.com", "crazygames.com", "chess.com",
}

SOCIAL_MEDIA_DOMAINS = {
    "facebook.com", "fbcdn.net", "fbsbx.com", "m.facebook.com", "messenger.com",
    "instagram.com", "cdninstagram.com",
    "tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-eu.com", "tiktokcdn-us.com",
    "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "musical.ly", "bytedance.com",
    "twitter.com", "x.com", "twimg.com",
    "reddit.com", "redditmedia.com", "redd.it",
    "snapchat.com", "sc-cdn.net",
    "pinterest.com", "pinimg.com",
    "linkedin.com", "licdn.com",
    "threads.net", "bsky.app",
    "t.me", "telegram.org",
    "whatsapp.com", "whatsapp.net",
}

GAMBLING_ADULT_DOMAINS = {
    "betway.com", "betway.co.ke",
    "sportpesa.com", "sportpesa.co.ke",
    "betika.com", "1xbet.com", "22bet.com", "mozzartbet.co.ke", "mozzartbet.com",
    "odibets.com", "betpawa.co.ke", "shabiki.com", "bangbet.com", "cheza.co.ke",
    "maybets.com", "betlion.ke", "kwikbet.co.ke", "helabet.com", "melbet.com",
    "pokerstars.com", "888casino.com", "bet365.com", "stake.com",
    "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "onlyfans.com",
    "redtube.com", "youporn.com", "chaturbate.com",
    "thepiratebay.org", "1337x.to", "yts.mx", "rarbg.to",
}

PRODUCTIVITY_DOMAINS = {
    "microsoft.com", "office.com", "office365.com", "live.com", "outlook.com",
    "sharepoint.com", "microsoftteams.com", "azure.com",
    "google.com", "gmail.com", "google.co.ke", "docs.google.com", "drive.google.com",
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "zoom.us", "zoom.com", "slack.com",
    "notion.so", "trello.com", "atlassian.com", "jira.com",
    "salesforce.com", "hubspot.com", "zendesk.com",
    "aws.amazon.com", "cloudflare.com", "digitalocean.com", "vercel.com", "render.com",
    "canva.com", "figma.com", "adobe.com",
    "stackoverflow.com", "superuser.com",
    "chatgpt.com", "openai.com", "claude.ai", "gemini.google.com",
}

NOISE_DOMAINS = {
    "msftncsi.com",
    "msftconnecttest.com",
    "connectivitycheck.gstatic.com",
    "detectportal.firefox.com",
    "captive.apple.com",
    "api.netops.co.ke",
    "wpad",
    "localhost",
}


def clean_domain(raw_domain: str) -> str:
    """Normalize domain name by lowercasing and stripping protocol/path/trailing dots."""
    if not raw_domain:
        return ""
    d = raw_domain.strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    return d


_MULTI_PART_TLDS = {
    "co.ke", "ac.ke", "or.ke", "go.ke", "ne.ke", "me.ke", "sc.ke", "info.ke",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.za", "org.za", "ac.za", "gov.za", "net.za",
    "com.ng", "org.ng", "gov.ng", "edu.ng",
    "co.tz", "or.tz", "ac.tz", "go.tz",
    "co.ug", "or.ug", "ac.ug", "go.ug",
    "com.br", "net.br", "org.br",
    "co.jp", "ne.jp", "or.jp",
    "co.in", "net.in", "org.in",
    "com.cn", "com.hk", "com.sg", "com.my", "com.mx", "com.tr", "com.gh",
}


def extract_root_domain(raw_domain: str) -> str:
    """
    Collapse subdomains into their registrable root site so multiple hits across
    www.betika.com, api.betika.com, static.betika.com appear once as 'betika.com'.
    """
    d = clean_domain(raw_domain)
    if not d or "." not in d:
        return d
    parts = [p for p in d.split(".") if p]
    if len(parts) <= 2:
        return d
    # Preserve raw IPv4 addresses unchanged
    if all(p.isdigit() for p in parts):
        return d
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_noise_domain(domain: str) -> bool:
    """Return True for non-browsing OS connectivity probes and local mDNS/reverse zones."""
    d = clean_domain(domain)
    if not d or "." not in d:
        return True
    if d.endswith((".arpa", ".local", ".lan", ".home", ".internal", ".localdomain")):
        return True
    for nd in NOISE_DOMAINS:
        if d == nd or d.endswith("." + nd):
            return True
    return False


def parse_domain_list(raw: str | None) -> set[str]:
    """Parse comma/newline/space-separated custom domain rules into normalized hostnames."""
    if not raw:
        return set()
    items = set()
    for token in raw.replace("\n", ",").replace(";", ",").replace(" ", ",").split(","):
        cleaned = clean_domain(token).lstrip("*.")
        if cleaned and "." in cleaned:
            items.add(cleaned)
    return items


def domain_matches_list(domain: str, domain_set: set[str]) -> bool:
    """Check exact or parent-domain match against a set of normalized domains."""
    d = clean_domain(domain)
    if not d or not domain_set:
        return False
    for rule in domain_set:
        if d == rule or d.endswith("." + rule):
            return True
    return False


def categorize_domain(domain: str) -> str:
    """
    Categorize a domain into:
    'streaming', 'gaming', 'social_media', 'gambling_adult', 'productivity', or 'general'.
    """
    d = clean_domain(domain)
    if not d:
        return "general"

    # Exact or suffix match
    for st_dom in STREAMING_DOMAINS:
        if d == st_dom or d.endswith("." + st_dom):
            return "streaming"

    for gm_dom in GAMING_DOMAINS:
        if d == gm_dom or d.endswith("." + gm_dom):
            return "gaming"

    for sm_dom in SOCIAL_MEDIA_DOMAINS:
        if d == sm_dom or d.endswith("." + sm_dom):
            return "social_media"

    for gb_dom in GAMBLING_ADULT_DOMAINS:
        if d == gb_dom or d.endswith("." + gb_dom):
            return "gambling_adult"

    for pr_dom in PRODUCTIVITY_DOMAINS:
        if d == pr_dom or d.endswith("." + pr_dom):
            return "productivity"

    # Pattern heuristics
    if any(k in d for k in ("video", "stream", "movie", "cinema", "tv", "flv", "anime", "radio", "tunein", "zeno", "audio", "podcast", "broadcast")):
        return "streaming"
    if any(k in d for k in ("game", "play", "arcade", "mmo", "rpg", "esport")):
        return "gaming"
    if any(k in d for k in ("bet", "casino", "poker", "lotto", "gamble", "porn", "xxx")):
        return "gambling_adult"

    return "general"


def is_prohibited_during_work(category: str, policy: dict | None = None) -> bool:
    """Check if the given web activity category violates current working hours policy."""
    if not policy:
        # Default: streaming, gaming, gambling are prohibited during work
        return category in ("streaming", "gaming", "gambling_adult")

    if category == "streaming" and policy.get("block_streaming_work_hours", True):
        return True
    if category == "gaming" and policy.get("block_gaming_work_hours", True):
        return True
    if category == "social_media" and policy.get("block_social_media_work_hours", False):
        return True
    if category == "gambling_adult" and policy.get("block_adult_always", True):
        return True

    return False


def evaluate_domain_policy(
    domain: str,
    category: str,
    policy: dict | None,
    in_work_hours: bool,
) -> tuple[bool, str]:
    """
    Evaluate whether a domain is permitted, flagged, or blocked under the active company policy.
    Returns (is_violation, action) where action is 'monitored', 'flagged', or 'blocked'.
    """
    clean_d = clean_domain(domain)
    if not policy:
        if in_work_hours and is_prohibited_during_work(category, None):
            return True, "flagged"
        return False, "monitored"

    allowed_domains = parse_domain_list(policy.get("custom_allowed_domains"))
    if domain_matches_list(clean_d, allowed_domains):
        return False, "monitored"

    blocked_domains = parse_domain_list(policy.get("custom_blocked_domains"))
    if domain_matches_list(clean_d, blocked_domains):
        return True, "blocked"

    if category == "gambling_adult" and policy.get("block_adult_always", True):
        return True, "blocked"

    enforce_schedule = policy.get("enforce_schedule", True)
    should_check_work_rules = in_work_hours or (not enforce_schedule)
    if should_check_work_rules and is_prohibited_during_work(category, policy):
        return True, "blocked"

    return False, "monitored"
