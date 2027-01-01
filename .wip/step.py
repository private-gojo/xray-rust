from pathlib import Path
import re

ROOT = Path(".")
def read(path):
    return path.read_text(encoding="utf-8")

def write(path, content):
    path.write_text(content, encoding="utf-8")

def replace_exact(text, old, new, expected, label):
    count = text.count(old)
    assert count == expected, f"{label}: expected {expected} matches, found {count}"
    return text.replace(old, new)

# 1. Model: make the second family explicitly opt-in.
p = Path("crates/xray-config/src/model.rs")
s = read(p)
s = replace_exact(
    s,
    "pub struct DnsFakeIpConfig {\n    pub enabled: bool,\n    pub ipv4_pool: IpCidr,\n",
    "pub struct DnsFakeIpConfig {\n    pub enabled: bool,\n    pub ipv4_pool: IpCidr,\n    pub ipv6_pool: Option<IpCidr>,\n",
    1,
    "DnsFakeIpConfig model",
)
write(p, s)

# 2. Parser: count usable IPv6 addresses in u128 without shifting by 128.
p = Path("crates/xray-config/src/parser/dns.rs")
s = read(p)
old_helper = """pub(super) fn fake_ip_usable_address_count(pool: IpCidr) -> u64 {
    let IpAddr::V4(network) = pool.network() else {
        return 0;
    };

    let address_count = 1_u64 << u32::from(32 - pool.prefix());
    let first_offset = u64::from(address_count > 2);
    let end_offset = if address_count > 2 {
        address_count - 1
    } else {
        address_count
    };
    let mut usable = end_offset - first_offset;

    let mask = if pool.prefix() == 0 {
        0
    } else {
        u32::MAX << u32::from(32 - pool.prefix())
    };
    let network_base = u32::from(network) & mask;
    for reserved in [TUN_DNS_ANCHOR, TUN_CLIENT_IPV4] {
        let reserved_offset = u32::from(reserved)
            .checked_sub(network_base)
            .map(u64::from)
            .filter(|offset| (first_offset..end_offset).contains(offset));
        if reserved_offset.is_some() {
            usable -= 1;
        }
    }

    usable
}
"""
new_helper = old_helper + """
pub(super) fn fake_ip_usable_ipv6_address_count(pool: IpCidr) -> u128 {
    if !matches!(pool.network(), IpAddr::V6(_)) {
        return 0;
    }

    // The network address is never leased. Saturate the /0 count because
    // 2^128 itself cannot be represented by u128.
    let host_bits = u32::from(128 - pool.prefix());
    if host_bits == 128 {
        u128::MAX
    } else {
        (1_u128 << host_bits).saturating_sub(1)
    }
}
"""
s = replace_exact(s, old_helper, new_helper, 1, "IPv6 usable-address helper insertion")

old_ctor = """        Some(DnsFakeIpConfig {
            enabled,
            ipv4_pool: pool,
            pool_size,
            ttl,
        })
"""
new_ctor = """        let ipv6_pool_path = format!("{fake_ip_path}.ipv6Pool");
        let ipv6_pool = match self.optional_string_at(
            fake_ip,
            "ipv6Pool",
            ipv6_pool_path.clone(),
        ) {
            Some(raw_ipv6_pool) => {
                let ipv6_pool = self.parse_ip_cidr(raw_ipv6_pool, &ipv6_pool_path)?;
                if !matches!(ipv6_pool.network(), IpAddr::V6(_)) {
                    self.error(&ipv6_pool_path, "fakeIp ipv6Pool must be an IPv6 CIDR");
                    return None;
                }

                let usable = fake_ip_usable_ipv6_address_count(ipv6_pool);
                if usable == 0 {
                    self.error(&ipv6_pool_path, "fakeIp ipv6Pool has no usable addresses");
                    return None;
                }
                if u128::from(pool_size) > usable {
                    self.error(
                        &ipv6_pool_path,
                        format!(
                            "fakeIp poolSize exceeds the {usable} usable addresses in ipv6Pool"
                        ),
                    );
                    return None;
                }
                Some(ipv6_pool)
            }
            None => None,
        };

        Some(DnsFakeIpConfig {
            enabled,
            ipv4_pool: pool,
            ipv6_pool,
            pool_size,
            ttl,
        })
"""
s = replace_exact(s, old_ctor, new_ctor, 1, "dns.fakeIp IPv6 parsing")
# Xray fakeDns/fakedns/split remains IPv4-only.
old_root_ctor = """        Some(DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: pool,
            pool_size,
            ttl: XRAY_FAKE_DNS_TTL,
        })
"""
new_root_ctor = """        Some(DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: pool,
            ipv6_pool: None,
            pool_size,
            ttl: XRAY_FAKE_DNS_TTL,
        })
"""
s = replace_exact(s, old_root_ctor, new_root_ctor, 1, "Xray fakeDns IPv4-only constructor")
write(p, s)

# 3. Surface contract.
p = Path("crates/xray-config/src/surface.rs")
s = read(p)
s = replace_exact(
    s,
    '    FAKE_IP: ("$.dns.fakeIp",\n        ["enabled", "ipv4Pool", "poolSize", "ttl"],\n        "IPv4 only. Positive poolSize must fit the usable pool after reserved addresses; ttl is positive."),',
    '    FAKE_IP: ("$.dns.fakeIp",\n        ["enabled", "ipv4Pool", "ipv6Pool", "poolSize", "ttl"],\n        "ipv4Pool is required; ipv6Pool is optional and enables AAAA FakeDNS only when configured. Positive poolSize must fit each enabled family\\'s usable pool; ttl is positive."),',
    1,
    "FAKE_IP surface",
)
write(p, s)

# 4. Update every remaining Rust struct literal under crates. Keep explicit
# parser and Xray fakeDns values above; all legacy/test constructors default
# the new optional family to None.
literal_count = 0
for p in Path("crates").rglob("*.rs"):
    s = read(p)
    cursor = 0
    edits = []
    while True:
        marker = "DnsFakeIpConfig {"
        start = s.find(marker, cursor)
        if start < 0:
            break
        brace = s.find("{", start)
        depth = 0
        end = None
        for i in range(brace, len(s)):
            if s[i] == "{":
                depth += 1
            elif s[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        assert end is not None, f"unclosed DnsFakeIpConfig literal in {p}"
        block = s[start:end]
        prefix = s[max(0, start - 40):start]
        is_declaration = "struct " in prefix
        if not is_declaration:
            literal_count += 1
            if "ipv6_pool" not in block:
                match = re.search(r"(?m)^(\s*)ipv4_pool\s*:[^\n]*\n", block)
                if match:
                    insertion = match.end()
                    indent = match.group(1)
                else:
                    match = re.search(r"(?m)^(\s*)\.\.[^\n]*\n", block)
                    assert match, f"cannot locate insertion point for DnsFakeIpConfig literal in {p}: {block}"
                    insertion = match.start()
                    indent = match.group(1)
                block = block[:insertion] + f"{indent}ipv6_pool: None,\n" + block[insertion:]
                edits.append((start, end, block))
        cursor = end
    for start, end, replacement in reversed(edits):
        s = s[:start] + replacement + s[end:]
    if edits:
        write(p, s)

assert literal_count >= 2, f"expected to find config constructors, found {literal_count}"

# 5. Keep the tooling fixture as a non-IPv6 rejection case.
p = Path("tests/fixtures/config-tooling/cases.json")
s = read(p)
s = replace_exact(
    s,
    '"name": "fake-ip-ipv6",\n      "accepted": false,\n      "errorPath": "$.dns.fakeIp.ipv6Pool",\n      "base": "dns-policy",\n      "set": {\n        "/dns/fakeIp/ipv6Pool": "2001:db8::/64"',
    '"name": "fake-ip-ipv6",\n      "accepted": false,\n      "errorPath": "$.dns.fakeIp.ipv6Pool",\n      "base": "dns-policy",\n      "set": {\n        "/dns/fakeIp/ipv6Pool": "198.18.0.0/16"',
    1,
    "fake-ip-ipv6 tooling fixture",
)
write(p, s)

# 6. Parser-level integration coverage.
p = Path("crates/xray-config/tests/fake_dns_tests.rs")
s = read(p)
test = r'''

#[test]
fn optional_ipv6_fake_ip_pool_is_parsed_and_validated() {
    let parsed = parse(&profile(json!({"dns": {
        "fakeIp": {
            "enabled": true,
            "ipv4Pool": "198.18.0.0/15",
            "ipv6Pool": "2001:db8::/64",
            "poolSize": 1024
        }
    }})));
    let fake_ip = parsed.config.dns.fake_ip.expect("fake IP enabled");
    assert_eq!(
        fake_ip.ipv6_pool,
        Some(IpCidr::new("2001:db8::".parse().unwrap(), 64).unwrap())
    );

    let absent = parse(&profile(json!({"dns": {
        "fakeIp": {"enabled": true, "ipv4Pool": "198.18.0.0/15"}
    }})));
    assert_eq!(absent.config.dns.fake_ip.unwrap().ipv6_pool, None);

    for (ipv6_pool, pool_size) in [
        ("198.18.0.0/16", 1024),
        ("2001:db8::/128", 1),
        ("2001:db8::/127", 2),
    ] {
        let raw = profile(json!({"dns": {
            "fakeIp": {
                "enabled": true,
                "ipv4Pool": "198.18.0.0/15",
                "ipv6Pool": ipv6_pool,
                "poolSize": pool_size
            }
        }}));
        assert_eq!(
            error_paths(&raw),
            ["$.dns.fakeIp.ipv6Pool"],
            "ipv6Pool={ipv6_pool}, poolSize={pool_size}"
        );
    }
}
'''
s = replace_exact(s, "\n", "\n", 1, "fake_dns_tests sanity")
assert "fn optional_ipv6_fake_ip_pool_is_parsed_and_validated()" not in s
s += test
write(p, s)

print(f"STEP 1 source edits prepared; DnsFakeIpConfig literals checked: {literal_count}")
