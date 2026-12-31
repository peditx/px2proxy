//! PC-Shunt selective routing, replicating PeDram's PeDitXOS PassWall2 rules
//! for his PC (extracted read-only from the router, 2026-12-27):
//!
//! - default: direct
//! - TCP to a domain in [`SHUNT_DOMAINS`] (his `PC-Direct` list): proxy
//! - TCP to game ports 1119, 3724, 6112-6114 (his `GamePorts` rule): proxy
//! - UDP: proxy, EXCEPT the excluded ranges 443, 5795-5847, 7777-7787,
//!   9987, 22222, 27000-27200 (his `udp_no_redir_ports` + the gaps in his
//!   `UDP` rule), which stay direct — gameplay traffic keeps its low ping.
//!
//! The router needed IP/port/domain guessing because it cannot see which
//! app a packet belongs to; on Windows the process is known, so shunt mode
//! is applied per app (see `AppRoutingMode::Shunt`). Games that are
//! region-blocked from both sides (e.g. Overwatch for Iran/Russia) must NOT
//! use shunt — their gameplay traffic has to exit through the config too,
//! which is `AppRoutingMode::Full`.
//!
//! `geosite:` entries from the router list cannot be honoured literally
//! (px2proxy ships no geosite database), so they are expanded to their
//! well-known apex domains below and marked as expansions. That is an
//! approximation: a geosite category contains more hosts than the apexes.

/// Domain suffixes proxied in shunt mode (TCP). Plain entries are verbatim
/// from the router's PC-Direct list; entries after the marker are apex
/// expansions of its `geosite:` categories.
pub const SHUNT_DOMAINS: &[&str] = &[
    "163.com",
    "2ip.io",
    "activision.com",
    "adobe.com",
    "adobe.io",
    "antigravity.google",
    "approved-proxy.bc.ubisoft.com",
    "apps.microsoft.com",
    "asus.com",
    "aternos.com",
    "aternos.host",
    "aternos.me",
    "aternos.net",
    "aternos.org",
    "bing.com",
    "bingx.com",
    "biostar.com.tw",
    "byteoversea.com",
    "capcut.com",
    "cdn.steamstatic.com",
    "chatgpt.com",
    "cloudflare-dns.com",
    "cloudcode-pa.googleapis.com",
    "cloudflare.com",
    "csfloat.com",
    "discord.com",
    "discord.gg",
    "discord.media",
    "discordapp.com",
    "discordapp.net",
    // Discord attachment upload bytes (signed GCS URL); exact host only,
    // never the shared storage.googleapis.com suffix.
    "discord-attachments-uploads-prd.storage.googleapis.com",
    "ea.com",
    "eapressportal.com",
    "epicgames.com",
    "facebook.com",
    "fcdn.co",
    "fortnite.com",
    "geforce.com",
    "google-analytics.com",
    "google.com",
    "googlevideo.com",
    "gvt1.com",
    "instagram.com",
    "live.com",
    "marvelrivals.com",
    "meta.ai",
    "meta.com",
    "muse.ai",
    "mexc.com",
    "microsoft.com",
    "midi-mixer.com",
    "myaccount.ea.com",
    "netease.com",
    "nvidia.com",
    "openai.com",
    "openwrt.org",
    "origin.com",
    "playstation.com",
    "reachthefinals.com",
    "reddit.com",
    "rockstargames.com",
    "rockstarnorth.com",
    "safepal.com",
    "spotify.com",
    "steamcommunity.com",
    "steamstatic.com",
    "steamusercontent.com",
    "steamuserimages-a.akamaihd.net",
    "store.steampowered.com",
    "t.me",
    "telegram.com",
    "telegram.org",
    "tiktok.com",
    "tiktokv.com",
    "tlauncher.org",
    "trade.it",
    "tradeit.gg",
    "tradingview.com",
    "twitch.tv",
    "twitter.com",
    "ubi.com",
    "ubisoft.com",
    "unrealengine.com",
    "us.download.nvidia.com",
    "whatsapp.com",
    "x.com",
    "xbox.com",
    // Music production / DAW licensing & downloads
    "ableton.com",
    "arturia.com",
    "audacityteam.org",
    "avid.com",
    "bandlab.com",
    "bitwig.com",
    "cakewalk.com",
    "cockos.com",
    "ilok.com",
    "image-line.com",
    "musehub.com",
    "native-instruments.com",
    "paceap.com",
    "presonus.com",
    "reaper.fm",
    "reasonstudios.com",
    "flowmusic.app",
    "flowmusic.google",
    "producer.ai",
    "splice.com",
    "suno.ai",
    "suno.com",
    "steinberg.net",
    "uaudio.com",
    "waves.com",
    // Video editing licensing & downloads
    "adobecc.com",
    "blackmagicdesign.com",
    "capcutapi.com",
    "magix.com",
    "obsproject.com",
    "sony.com",
    "sony.net",
    "techsmith.com",
    "vegascreativesoftware.com",
    "wondershare.com",
    "youtube.com",
    "ytimg.com",
    // Financial / exchanges
    "binance.com","bnbstatic.com","okx.com","okex.com","bybit.com",
    "kucoin.com","kucdn.com","coinbase.com","kraken.com","bitget.com",
    "mexc.com","gate.io","gate.com",
    "tradingview.com","metatrader4.com","metatrader5.com","mql5.com","metaquotes.net","ctrader.com","spotware.com",
    // --- geosite: expansions (approximate apexes, see module docs) ---
    // geosite:blizzard (exact Blizzard/Battle.net + CDN hosts; no broad
    // akamaihd.net/akamaized.net suffix)
    "battle.net",
    "blizzard.com",
    "blizzard.net",
    "battlenet.com",
    "blz-contentstack.com",
    "blzddist1-a.akamaihd.net",
    "blzddistkr1-a.akamaihd.net",
    "bnetcmsus-a.akamaihd.net",
    "bnetproduct-a.akamaihd.net",
    "bnetshopus.akamaized.net",
    "blzmedia-a.akamaihd.net",
    "blznav.akamaized.net",
    "blizzcon-a.akamaihd.net",
    // geosite:discord — discord.com/.gg/.media + discordapp.com/.net above.
    // geosite:rockstar / geosite:take-two — rockstargames.com /
    // rockstarnorth.com above, plus:
    "take2games.com",
    "2k.com",
];

/// UDP destination ports that stay direct in shunt mode (gameplay ranges).
pub const SHUNT_UDP_DIRECT_RANGES: &[(u16, u16)] = &[
    (443, 443),
    (5795, 5847),
    (7777, 7787),
    (9987, 9987),
    (22222, 22222),
    (27000, 27200),
];

/// TCP destination ports proxied in shunt mode (Blizzard game ports).
pub const SHUNT_TCP_PROXY_PORTS: &[u16] = &[1119, 3724, 6112, 6113, 6114];

pub fn udp_stays_direct(port: u16) -> bool {
    SHUNT_UDP_DIRECT_RANGES
        .iter()
        .any(|(lo, hi)| port >= *lo && port <= *hi)
}

pub fn tcp_game_port(port: u16) -> bool {
    SHUNT_TCP_PROXY_PORTS.contains(&port)
}

/// Suffix match like sing-box `domain_suffix`: the host itself or any
/// subdomain of a listed domain.
pub fn domain_matches(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    SHUNT_DOMAINS.iter().any(|d| {
        host == *d
            || host
                .strip_suffix(d)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Shunt verdict for one flow of a shunt-mode app: true = send through the
/// app's assigned config, false = direct. `domain` is the destination host
/// when the engine knows it (sing-box sniffing / WinDivert domain-IP cache);
/// without it, TCP is judged by port alone.
pub fn shunt_proxies(udp: bool, dst_port: u16, domain: Option<&str>) -> bool {
    if udp {
        // Router order: udp_no_redir_ports bypasses the shunt entirely, so
        // excluded UDP is direct even for listed domains.
        !udp_stays_direct(dst_port)
    } else {
        tcp_game_port(dst_port) || domain.is_some_and(domain_matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_excluded_ranges_stay_direct() {
        for p in [443, 5795, 5847, 7777, 7787, 9987, 22222, 27000, 27200] {
            assert!(udp_stays_direct(p), "{p}");
            assert!(!shunt_proxies(true, p, Some("battle.net")), "{p}");
        }
        for p in [53, 442, 444, 5848, 9988, 26999, 27201] {
            assert!(!udp_stays_direct(p), "{p}");
            assert!(shunt_proxies(true, p, None), "{p}");
        }
    }

    #[test]
    fn tcp_game_ports_and_domains_proxy_rest_direct() {
        for p in [1119, 3724, 6112, 6113, 6114] {
            assert!(shunt_proxies(false, p, None), "{p}");
        }
        assert!(shunt_proxies(false, 443, Some("eu.battle.net")));
        for h in [
            "battlenet.com",
            "blz-contentstack.com",
            "blzddist1-a.akamaihd.net",
            "blzddistkr1-a.akamaihd.net",
            "bnetcmsus-a.akamaihd.net",
            "bnetproduct-a.akamaihd.net",
            "bnetshopus.akamaized.net",
            "blzmedia-a.akamaihd.net",
            "blznav.akamaized.net",
            "blizzcon-a.akamaihd.net",
        ] {
            assert!(domain_matches(h), "{h}");
        }
        // Exact CDN hosts only: the shared Akamai suffixes stay unlisted.
        assert!(!domain_matches("akamaihd.net"));
        assert!(!domain_matches("other-a.akamaihd.net"));
        assert!(!domain_matches("akamaized.net"));
        assert!(shunt_proxies(false, 443, Some("discord.com")));
        assert!(shunt_proxies(false, 443, Some("gateway.discord.gg")));
        assert!(shunt_proxies(false, 443, Some("discord-attachments-uploads-prd.storage.googleapis.com")));
        assert!(!domain_matches("storage.googleapis.com"));
        assert!(!domain_matches("other.storage.googleapis.com"));
        assert!(!shunt_proxies(false, 443, Some("example.com")));
        assert!(!shunt_proxies(false, 443, None));
        // Suffix match must not swallow lookalike hosts.
        assert!(!domain_matches("notbattle.net"));
        assert!(!domain_matches("battle.net.evil.com"));
    }
}
