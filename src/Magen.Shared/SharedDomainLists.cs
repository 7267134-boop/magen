namespace Magen.Shared;

using System.Collections.Frozen;
using System.Net;

/// <summary>
/// SCR-20261226-16 (MED-62, MED-64): Single source of truth for DoH bypass endpoints and
/// multi-tenant cloud/CDN/shared-hosting suffixes shared across Magen.FastPath and Magen.Inspect.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Centralizes KnownDohEndpoints (IPv4, IPv6, and hostnames) and MultiTenantCloudSuffixes
///   in Magen.Shared so DNS heuristics, MITM proxy, CategorizedDomainIndex, AdaptiveLearning, and
///   SiteReputationStore enforce identical lists with zero drift.
/// - How: Uses ordinal case-insensitive FrozenSet lookups with AlternateLookup&lt;ReadOnlySpan&lt;char&gt;&gt;
///   for allocation-free hierarchical suffix matching.
/// - Why: Closes MED-62 (missing DoH resolvers and IP literal gaps) and MED-64 (partial/divergent
///   multi-tenant suffix lists risking CDN-wide blocks or cross-tenant FastAllow poisoning).
/// </remarks>
public static class SharedDomainLists
{
    private static readonly int MaxSuffixWalkHops = 12;

    /// <summary>
    /// Canonical superset of known public DNS-over-HTTPS (DoH) resolver IPv4, IPv6, and hostnames.
    /// </summary>
    public static readonly FrozenSet<string> KnownDohEndpoints = new string[]
    {
        // IPv4 resolvers (Cloudflare, Google, Quad9, AdGuard, OpenDNS/Umbrella, ControlD, CleanBrowsing, Mullvad, NextDNS, DNSPod/AliDNS)
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
        "94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16", "94.140.14.140", "94.140.14.141",
        "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
        "76.76.2.0", "76.76.10.0",
        "185.228.168.9", "185.228.169.9", "185.228.168.168", "185.228.169.168",
        "194.242.2.2", "194.242.2.3", "194.242.2.4",
        "45.90.28.0", "45.90.30.0",
        "1.12.12.12", "120.53.53.53",
        "223.5.5.5", "223.6.6.6",

        // IPv6 resolvers
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2606:4700:4700::1112", "2606:4700:4700::1002",
        "2606:4700:4700::1113", "2606:4700:4700::1003",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::11",
        "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
        "2620:119:35::35", "2620:119:53::53",
        "2a07:e340::2", "2a07:e340::3",

        // Hostnames
        "dns.google", "dns.google.com", "dns64.dns.google",
        "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one",
        "family.cloudflare-dns.com", "security.cloudflare-dns.com",
        "odoh.cloudflare-dns.com", "dns.cloudflare.com", "chrome.cloudflare-dns.com",
        "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
        "doh.opendns.com", "dns.opendns.com", "dns.umbrella.com", "doh.umbrella.com",
        "doh.cleanbrowsing.org",
        "dns.adguard.com", "dns.adguard-dns.com", "dns-family.adguard.com", "dns-unfiltered.adguard.com",
        "dns.nextdns.io",
        "dns.mullvad.net", "doh.mullvad.net",
        "dns.controld.com", "freedns.controld.com",
        "doh.dns.sb", "dns.sb",
        "dns.alidns.com", "doh.pub", "doh.360.cn",
        "dns.twnic.tw", "doh.applied-privacy.net", "dns.switch.ch",
        "doh.xfinity.com", "doh.ffmuc.net", "dns.digitale-gesellschaft.ch",
        "dns.brahma.world", "sky.rethinkdns.com", "max.rethinkdns.com",
        "dns.libredns.gr", "doh.libredns.gr", "doh.tiar.app", "doh.li",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Canonical superset of multi-tenant cloud, CDN, storage, and shared-hosting suffixes.
    /// Neither domain-wide adaptive blocks nor domain-wide FastAllow may propagate across tenants.
    /// </summary>
    public static readonly FrozenSet<string> MultiTenantCloudSuffixes = new string[]
    {
        "amazonaws.com", "s3.amazonaws.com", "cloudfront.net",
        "github.io", "gitlab.io", "bitbucket.io", "githubusercontent.com",
        "pages.dev", "workers.dev", "r2.dev", "deno.dev", "surge.sh",
        "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
        "azurewebsites.net", "blob.core.windows.net", "herokuapp.com",
        "googleapis.com", "googleusercontent.com", "gstatic.com", "appspot.com",
        "storage.googleapis.com", "docs.google.com", "drive.google.com", "sites.google.com",
        "blogspot.com", "wordpress.com", "wixsite.com", "squarespace.com",
        "shopify.com", "tumblr.com", "medium.com", "substack.com",
        "cloudflare.net", "cdnjs.cloudflare.com", "fastly.net",
        "akamaiedge.net", "edgekey.net", "akamaized.net", "b-cdn.net",
        "cdn.discordapp.com", "discordapp.com", "discord.com",
        "telegra.ph", "t.me", "telegram.org",
        "fly.dev", "onrender.com", "render.com", "railway.app", "replit.app", "glitch.me",
        "notion.so", "notion.site", "pastebin.com",
        "digitaloceanspaces.com", "backblazeb2.com",
        "jsdelivr.net", "unpkg.com",
        "dropbox.com", "dropboxusercontent.com",
        "onedrive.live.com", "sharepoint.com", "box.com",
        "hf.space", "huggingface.co",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Returns true if <paramref name="canonical"/> matches a known DoH endpoint (IP literal,
    /// bracketed IPv6, IPv4-mapped IPv6, exact hostname, or subdomain of a known DoH host).
    /// </summary>
    public static bool IsKnownDohEndpoint(string? canonical)
    {
        if (string.IsNullOrEmpty(canonical))
            return false;

        var lookup = KnownDohEndpoints.GetAlternateLookup<ReadOnlySpan<char>>();
        ReadOnlySpan<char> span = canonical.AsSpan().Trim().TrimEnd('.');
        if (span.IsEmpty)
            return false;

        if (lookup.Contains(span))
            return true;

        ReadOnlySpan<char> trimmedIp = span.Length >= 2 && span[0] == '[' && span[^1] == ']'
            ? span[1..^1]
            : span;
        if (IPAddress.TryParse(trimmedIp, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();
            if (KnownDohEndpoints.Contains(ip.ToString()))
                return true;
        }

        int pos = 0;
        int hops = 0;
        while (hops++ < MaxSuffixWalkHops)
        {
            int relDot = span[pos..].IndexOf('.');
            if (relDot < 0)
                break;
            pos += relDot + 1;
            if (pos >= span.Length)
                break;
            if (lookup.Contains(span[pos..]))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Returns true if <paramref name="canonical"/> equals or is a subdomain of a multi-tenant
    /// cloud/CDN/shared-hosting suffix (e.g., <c>bucket.s3.eu-central-1.amazonaws.com</c>).
    /// </summary>
    public static bool IsMultiTenantCloudSuffix(ReadOnlySpan<char> canonical)
    {
        canonical = canonical.Trim().TrimEnd('.');
        if (canonical.IsEmpty)
            return false;

        var lookup = MultiTenantCloudSuffixes.GetAlternateLookup<ReadOnlySpan<char>>();
        if (lookup.Contains(canonical))
            return true;

        int pos = 0;
        while (true)
        {
            int relDot = canonical[pos..].IndexOf('.');
            if (relDot < 0)
                break;
            pos += relDot + 1;
            if (pos >= canonical.Length)
                break;
            if (lookup.Contains(canonical[pos..]))
                return true;
        }

        return false;
    }

    /// <summary>
    /// INFO-08 (SCR-20261226-22): Canonical two-label public suffixes (including <c>edu.il</c>)
    /// shared across CategorizedDomainIndex, DnsAdaptiveLearningEngine, and DnsHeuristicAnalyzer.
    /// </summary>
    public static readonly FrozenSet<string> TwoLabelPublicSuffixes = new string[]
    {
        "co.il", "org.il", "net.il", "ac.il", "k12.il", "gov.il", "muni.il", "idf.il", "edu.il",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "net.nz", "govt.nz",
        "com.br", "org.br", "net.br", "gov.br",
        "com.mx", "org.mx", "gob.mx",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.tw", "org.tw", "gov.tw", "edu.tw",
        "com.hk", "org.hk", "gov.hk", "edu.hk",
        "com.sg", "org.sg", "gov.sg", "edu.sg",
        "co.in", "org.in", "net.in", "gov.in", "ac.in",
        "co.za", "org.za", "gov.za", "ac.za",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "co.kr", "or.kr", "go.kr", "ac.kr",
        "com.tr", "org.tr", "gov.tr", "edu.tr",
        "com.ar", "org.ar", "gob.ar",
        "com.ua", "org.ua", "gov.ua",
        "com.pl", "net.pl", "org.pl", "gov.pl",
        "com.es", "com.fr", "com.de", "co.id", "com.my", "com.vn", "com.ph", "com.sa",
        "com.eg", "co.ke", "com.ng", "com.pk", "com.ru", "org.ru", "net.ru", "com.co",
        "com.pe", "com.cl", "com.ve", "com.ec", "com.uy", "co.th", "in.th", "ac.th",
        "com.pt", "com.gr", "com.ro", "com.hr", "com.cy", "com.mt", "com.lb", "com.jo",
        "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae", "co.tz", "co.ug", "co.zw",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Returns true if <paramref name="suffix"/> is a canonical two-label public suffix.</summary>
    public static bool IsTwoLabelPublicSuffix(ReadOnlySpan<char> suffix)
        => TwoLabelPublicSuffixes.GetAlternateLookup<ReadOnlySpan<char>>().Contains(suffix);
}
