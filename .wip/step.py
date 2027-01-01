from pathlib import Path

path = Path("crates/xray-core-rs/src/fake_dns.rs")
source = path.read_text()

def replace_once(old: str, new: str, label: str) -> None:
    global source
    count = source.count(old)
    assert count == 1, f"{label}: expected one match, found {count}"
    source = source.replace(old, new, 1)

replace_once(
    "use std::net::{IpAddr, Ipv4Addr};",
    "use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};",
    "IPv6 import",
)

replace_once(
    "    by_ipv4: HashMap<Ipv4Addr, usize>,\n}",
    """    by_ipv4: HashMap<Ipv4Addr, usize>,
    ipv6_pool: Option<FakeIpIpv6Pool>,
    ipv6_next_offset: u128,
    ipv6_entries: Vec<Option<FakeIpIpv6Entry>>,
    ipv6_lease_index: BTreeSet<(Instant, usize)>,
    ipv6_by_domain: HashMap<Arc<str>, usize>,
    ipv6_by_ip: HashMap<Ipv6Addr, usize>,
}""",
    "IPv6 mapper state",
)

replace_once(
    """#[derive(Debug)]
struct FakeIpEntry {
    domain: Arc<str>,
    ip: Ipv4Addr,
    reusable_after: Instant,
}
""",
    """#[derive(Debug)]
struct FakeIpEntry {
    domain: Arc<str>,
    ip: Ipv4Addr,
    reusable_after: Instant,
}

#[derive(Debug)]
struct FakeIpIpv6Entry {
    domain: Arc<str>,
    ip: Ipv6Addr,
    reusable_after: Instant,
}
""",
    "IPv6 lease entry",
)

replace_once(
    """#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FakeIpPool {
    network_base: u32,
    address_count: u64,
    max_mappings: usize,
}
""",
    """#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FakeIpPool {
    network_base: u32,
    address_count: u64,
    max_mappings: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FakeIpIpv6Pool {
    network_base: u128,
    allocation_span: u128,
    max_mappings: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakeIpv6Error {
    NoData,
    Unavailable,
}
""",
    "IPv6 pool identity and error",
)

replace_once(
    """        Self::from_config_with_start(config, query_strategy, reserved_ipv4, rand::random())
    }

    /// Same as [`Self::from_config`], with allocation starting at
    /// `start % allocatable addresses` past the first allocatable address.
    pub(crate) fn from_config_with_start(
        config: &DnsFakeIpConfig,
        query_strategy: DnsQueryStrategy,
        reserved_ipv4: &[Ipv4Addr],
        start: u64,
    ) -> Option<Self> {
""",
    """        Self::from_config_with_starts(
            config,
            query_strategy,
            reserved_ipv4,
            rand::random(),
            rand::random(),
        )
    }

    /// Same as from_config, with deterministic allocation starts for both
    /// address families.
    pub(crate) fn from_config_with_start(
        config: &DnsFakeIpConfig,
        query_strategy: DnsQueryStrategy,
        reserved_ipv4: &[Ipv4Addr],
        start: u64,
    ) -> Option<Self> {
        Self::from_config_with_starts(
            config,
            query_strategy,
            reserved_ipv4,
            start,
            u128::from(start),
        )
    }

    fn from_config_with_starts(
        config: &DnsFakeIpConfig,
        query_strategy: DnsQueryStrategy,
        reserved_ipv4: &[Ipv4Addr],
        start: u64,
        ipv6_start: u128,
    ) -> Option<Self> {
""",
    "constructor split",
)

replace_once(
    """        let available_addresses = allocation_span - reserved_address_count as u64;
        if config.pool_size == 0 || u64::from(config.pool_size) > available_addresses {
            return None;
        }

        Some(Self {
""",
    """        let available_addresses = allocation_span - reserved_address_count as u64;
        if config.pool_size == 0 || u64::from(config.pool_size) > available_addresses {
            return None;
        }

        let ipv6_pool = config.ipv6_pool.and_then(|pool| {
            let IpAddr::V6(network) = pool.network() else {
                return None;
            };
            let prefix = pool.prefix();
            if prefix > 128 {
                return None;
            }
            let host_bits = u32::from(128 - prefix);
            let allocation_span = if host_bits == 128 {
                u128::MAX
            } else {
                (1_u128 << host_bits).saturating_sub(1)
            };
            if allocation_span == 0 || u128::from(config.pool_size) > allocation_span {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << host_bits
            };
            Some(FakeIpIpv6Pool {
                network_base: u128::from(network) & mask,
                allocation_span,
                max_mappings: usize::try_from(config.pool_size).ok()?,
            })
        });

        Some(Self {
""",
    "IPv6 pool construction",
)

replace_once(
    """            by_domain: HashMap::new(),
            by_ipv4: HashMap::new(),
        })
""",
    """            by_domain: HashMap::new(),
            by_ipv4: HashMap::new(),
            ipv6_next_offset: ipv6_pool
                .map_or(0, |pool| ipv6_start % pool.allocation_span),
            ipv6_pool,
            ipv6_entries: Vec::new(),
            ipv6_lease_index: BTreeSet::new(),
            ipv6_by_domain: HashMap::new(),
            ipv6_by_ip: HashMap::new(),
        })
""",
    "IPv6 mapper initialization",
)

replace_once(
    """        allowed
            && self.route_probe.as_ref().is_none_or(|probe| {
""",
    """        allowed
            && (!ipv6 || self.ipv6_pool.is_some())
            && self.route_probe.as_ref().is_none_or(|probe| {
""",
    "IPv6 answers require configured pool",
)

replace_once(
    """    /// Returns a stable synthetic IPv4 address for a normalized DNS name.
""",
    """    /// Returns a stable synthetic IPv6 address for a normalized DNS name.
    pub(crate) fn allocate_ipv6(&mut self, domain: &str) -> Option<Ipv6Addr> {
        self.allocate_ipv6_at(domain, Instant::now())
    }

    fn allocate_ipv6_at(&mut self, domain: &str, now: Instant) -> Option<Ipv6Addr> {
        let pool = self.ipv6_pool?;
        let domain = normalize_dns_domain(domain)?;
        let reusable_after = now.checked_add(Duration::from_secs(u64::from(self.ttl)))?;
        let existing = self.ipv6_by_domain.get(domain.as_str()).copied();
        let slot = match existing {
            Some(slot) => slot,
            None if self.ipv6_by_domain.len() >= pool.max_mappings => {
                let &(expires, slot) = self.ipv6_lease_index.first()?;
                if expires > now {
                    return None;
                }
                slot
            }
            None => self.ipv6_entries.len(),
        };
        let (ip, next_offset) = match self.ipv6_entries.get(slot) {
            Some(entry) => (entry.as_ref()?.ip, self.ipv6_next_offset),
            None => self.next_available_ipv6()?,
        };
        if let Some(entry) = self
            .ipv6_entries
            .get_mut(slot)
            .and_then(Option::as_mut)
        {
            self.ipv6_lease_index.remove(&(entry.reusable_after, slot));
            if existing.is_some() {
                entry.reusable_after = reusable_after;
                self.ipv6_lease_index.insert((reusable_after, slot));
                return Some(ip);
            }
            self.ipv6_by_domain.remove(entry.domain.as_ref());
            self.ipv6_by_ip.remove(&entry.ip);
        }
        self.ipv6_next_offset = next_offset;
        self.insert_ipv6_mapping(slot, Arc::from(domain), ip, reusable_after)?;
        Some(ip)
    }

    /// Answers an AAAA query only when this mapper has an IPv6 pool and the
    /// configured query strategy and route probe allow IPv6. A conditional
    /// IPv4 FakeDNS plan has no IPv6 policy and therefore returns NODATA.
    pub(crate) fn answer_ipv6(
        &mut self,
        domain: &str,
    ) -> Result<Ipv6Addr, FakeIpv6Error> {
        if !self.answers(true) || self.conditional_ipv4.is_some() {
            return Err(FakeIpv6Error::NoData);
        }
        self.allocate_ipv6(domain)
            .ok_or(FakeIpv6Error::Unavailable)
    }

    /// Resolves a synthetic IPv6 address back to its DNS name. Reverse
    /// lookups deliberately do not extend the lease.
    pub(crate) fn domain_for_ipv6(&self, ip: Ipv6Addr) -> Option<Arc<str>> {
        let slot = *self.ipv6_by_ip.get(&ip)?;
        Some(Arc::clone(&self.ipv6_entries.get(slot)?.as_ref()?.domain))
    }

    fn contains_ipv6(&self, ip: Ipv6Addr) -> bool {
        let Some(pool) = self.ipv6_pool else {
            return false;
        };
        u128::from(ip)
            .checked_sub(pool.network_base)
            .is_some_and(|offset| offset != 0 && offset <= pool.allocation_span)
    }

    fn next_available_ipv6(&self) -> Option<(Ipv6Addr, u128)> {
        let pool = self.ipv6_pool?;
        let mut next = self.ipv6_next_offset;
        for _ in 0..pool.allocation_span {
            let offset = next.checked_add(1)?;
            next = (next + 1) % pool.allocation_span;
            let raw_ip = pool.network_base.checked_add(offset)?;
            let ip = Ipv6Addr::from(raw_ip);
            if !self.ipv6_by_ip.contains_key(&ip) {
                return Some((ip, next));
            }
        }
        None
    }

    fn insert_ipv6_mapping(
        &mut self,
        slot: usize,
        domain: Arc<str>,
        ip: Ipv6Addr,
        reusable_after: Instant,
    ) -> Option<()> {
        let entry = FakeIpIpv6Entry {
            domain: Arc::clone(&domain),
            ip,
            reusable_after,
        };
        if slot == self.ipv6_entries.len() {
            self.ipv6_entries.push(Some(entry));
        } else {
            *self.ipv6_entries.get_mut(slot)? = Some(entry);
        }
        self.ipv6_by_domain.insert(domain, slot);
        self.ipv6_by_ip.insert(ip, slot);
        self.ipv6_lease_index
            .insert((reusable_after, slot))
            .then_some(())
    }

    fn is_allocatable_ipv6(&self, ip: Ipv6Addr) -> bool {
        self.contains_ipv6(ip)
    }

    /// Returns a stable synthetic IPv4 address for a normalized DNS name.
""",
    "IPv6 allocator and lookup methods",
)

replace_once(
    """        FakeIpSnapshot {
            pool: self.pool(),
            entries: self
                .entries
                .iter()
                .flatten()
                .map(|entry| (Arc::clone(&entry.domain), entry.ip, entry.reusable_after))
                .collect(),
        }
    }

    /// Adopts the mappings of a stopped mapper with the same pool, returning
""",
    """        FakeIpSnapshot {
            ipv4_pool: self.pool(),
            ipv4_entries: self
                .entries
                .iter()
                .flatten()
                .map(|entry| (Arc::clone(&entry.domain), entry.ip, entry.reusable_after))
                .collect(),
            ipv6_pool: self.ipv6_pool,
            ipv6_entries: self
                .ipv6_entries
                .iter()
                .flatten()
                .map(|entry| (Arc::clone(&entry.domain), entry.ip, entry.reusable_after))
                .collect(),
        }
    }

    /// Adopts each address family's mappings independently when that family's
    /// pool identity matches, returning the total number adopted.
""",
    "dual-family snapshot",
)

old_restore = """    fn restore(&mut self, snapshot: FakeIpSnapshot, now: Instant) -> usize {
        if snapshot.pool != self.pool() {
            return 0;
        }
        let extended = now.checked_add(Duration::from_secs(u64::from(self.ttl)));
        let mut restored = 0;
        for (domain, ip, saved) in snapshot.entries {
            if self.by_domain.len() >= self.max_mappings {
                break;
            }
            if !self.is_allocatable(ip)
                || self.by_ipv4.contains_key(&ip)
                || self.by_domain.contains_key(&domain)
            {
                continue;
            }
            let reusable_after = match extended {
                Some(extended) if saved > now => saved.max(extended),
                _ => saved,
            };
            if self
                .insert_mapping(self.entries.len(), domain, ip, reusable_after)
                .is_some()
            {
                restored += 1;
            }
        }
        restored
    }
"""
new_restore = """    fn restore(&mut self, snapshot: FakeIpSnapshot, now: Instant) -> usize {
        let extended = now.checked_add(Duration::from_secs(u64::from(self.ttl)));
        let mut restored = 0;

        if snapshot.ipv4_pool == self.pool() {
            for (domain, ip, saved) in snapshot.ipv4_entries {
                if self.by_domain.len() >= self.max_mappings {
                    break;
                }
                if !self.is_allocatable(ip)
                    || self.by_ipv4.contains_key(&ip)
                    || self.by_domain.contains_key(&domain)
                {
                    continue;
                }
                let reusable_after = match extended {
                    Some(extended) if saved > now => saved.max(extended),
                    _ => saved,
                };
                if self
                    .insert_mapping(self.entries.len(), domain, ip, reusable_after)
                    .is_some()
                {
                    restored += 1;
                }
            }
        }

        if snapshot.ipv6_pool == self.ipv6_pool {
            if let Some(pool) = self.ipv6_pool {
                for (domain, ip, saved) in snapshot.ipv6_entries {
                    if self.ipv6_by_domain.len() >= pool.max_mappings {
                        break;
                    }
                    if !self.is_allocatable_ipv6(ip)
                        || self.ipv6_by_ip.contains_key(&ip)
                        || self.ipv6_by_domain.contains_key(&domain)
                    {
                        continue;
                    }
                    let reusable_after = match extended {
                        Some(extended) if saved > now => saved.max(extended),
                        _ => saved,
                    };
                    if self
                        .insert_ipv6_mapping(self.ipv6_entries.len(), domain, ip, reusable_after)
                        .is_some()
                    {
                        restored += 1;
                    }
                }
            }
        }
        restored
    }
"""
replace_once(old_restore, new_restore, "dual-family restore")

replace_once(
    """struct FakeIpSnapshot {
    pool: FakeIpPool,
    entries: Vec<(Arc<str>, Ipv4Addr, Instant)>,
}
""",
    """struct FakeIpSnapshot {
    ipv4_pool: FakeIpPool,
    ipv4_entries: Vec<(Arc<str>, Ipv4Addr, Instant)>,
    ipv6_pool: Option<FakeIpIpv6Pool>,
    ipv6_entries: Vec<(Arc<str>, Ipv6Addr, Instant)>,
}
""",
    "snapshot fields",
)

replace_once(
    """            .as_ref()
            .map_or(0, |snapshot| snapshot.entries.len())
""",
    """            .as_ref()
            .map_or(0, |snapshot| {
                snapshot.ipv4_entries.len() + snapshot.ipv6_entries.len()
            })
""",
    "store held count",
)

replace_once(
    """        if mapper.by_domain.is_empty() {
            return;
        }
""",
    """        if mapper.by_domain.is_empty() && mapper.ipv6_by_domain.is_empty() {
            return;
        }
""",
    "carry-over drop empty check",
)

replace_once(
    """        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 123);
        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIpv6, &[]).unwrap();

        assert_eq!(mapper.ttl(), 123);
        assert!(mapper.answers(true));
        assert!(!mapper.answers(false));
""",
    """        let mut config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 123);
        config.ipv6_pool = Some(
            IpCidr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)),
                64,
            )
            .unwrap(),
        );
        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIpv6, &[]).unwrap();

        assert_eq!(mapper.ttl(), 123);
        assert!(mapper.answers(true));
        assert!(!mapper.answers(false));
""",
    "existing family strategy test",
)

replace_once(
    """    #[test]
    fn disabled_config_does_not_construct_mapper() {
""",
    """    fn config_with_ipv6(
        ipv4_network: Ipv4Addr,
        ipv4_prefix: u8,
        ipv6_network: Ipv6Addr,
        ipv6_prefix: u8,
        pool_size: u32,
        ttl: u32,
    ) -> DnsFakeIpConfig {
        let mut config = config(ipv4_network, ipv4_prefix, pool_size, ttl);
        config.ipv6_pool = Some(IpCidr::new(IpAddr::V6(ipv6_network), ipv6_prefix).unwrap());
        config
    }

    #[derive(Debug)]
    struct BothRoutes;

    impl RouteProbe for BothRoutes {
        fn families(&self) -> RouteFamilies {
            RouteFamilies::BOTH
        }
    }

    #[test]
    fn ipv6_allocation_is_stable_and_reverse_lookup_normalizes_domain() {
        let config = config_with_ipv6(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            126,
            2,
            60,
        );
        let mut mapper = FakeIpMapper::from_config_with_starts(
            &config,
            DnsQueryStrategy::UseIp,
            &[],
            0,
            0,
        )
        .unwrap();

        let first = mapper.allocate_ipv6("Example.COM.").unwrap();
        let second = mapper.allocate_ipv6("example.com").unwrap();

        assert_eq!(first, Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1));
        assert_eq!(second, first);
        assert_eq!(mapper.domain_for_ipv6(first).as_deref(), Some("example.com"));
        assert!(mapper.answers(true));
    }

    #[test]
    fn ipv6_pool_exhaustion_waits_for_the_advertised_ttl() {
        let config = config_with_ipv6(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0),
            126,
            1,
            60,
        );
        let mut mapper = FakeIpMapper::from_config_with_starts(
            &config,
            DnsQueryStrategy::UseIp,
            &[],
            0,
            0,
        )
        .unwrap();
        let start = Instant::now();
        let first = mapper.allocate_ipv6_at("first.example", start).unwrap();

        assert_eq!(
            mapper.allocate_ipv6_at("second.example", start + Duration::from_secs(59)),
            None
        );
        assert_eq!(
            mapper.allocate_ipv6_at("second.example", start + Duration::from_secs(60)),
            Some(first)
        );
        assert_eq!(
            mapper.domain_for_ipv6(first).as_deref(),
            Some("second.example")
        );
    }

    #[test]
    fn aaaa_requires_an_ipv6_pool_and_a_strategy_that_answers_ipv6() {
        let no_pool = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 60);
        let mut mapper =
            FakeIpMapper::from_config(&no_pool, DnsQueryStrategy::UseIp, &[]).unwrap();
        assert!(!mapper.answers(true));
        assert_eq!(
            mapper.answer_ipv6("missing-pool.example"),
            Err(FakeIpv6Error::NoData)
        );

        let with_pool = config_with_ipv6(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0),
            126,
            2,
            60,
        );
        let mut ipv4_only =
            FakeIpMapper::from_config(&with_pool, DnsQueryStrategy::UseIpv4, &[]).unwrap();
        assert!(!ipv4_only.answers(true));
        assert_eq!(
            ipv4_only.answer_ipv6("ipv4-only.example"),
            Err(FakeIpv6Error::NoData)
        );
    }

    #[test]
    fn conditional_ipv4_fake_dns_returns_nodata_for_aaaa() {
        let config = config_with_ipv6(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0),
            126,
            2,
            60,
        );
        let mut mapper =
            FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[])
                .unwrap()
                .with_conditional_ipv4(
                    Arc::new(FakeDnsSplit::new(Vec::new(), 0)),
                    false,
                    false,
                    Arc::new(BothRoutes),
                );

        assert_eq!(
            mapper.answer_ipv6("conditional.example"),
            Err(FakeIpv6Error::NoData)
        );
        assert_eq!(mapper.ipv6_by_domain.len(), 0);
    }

    #[test]
    fn carry_over_restores_ipv6_leases_and_extends_running_ttl() {
        let config = config_with_ipv6(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 0),
            126,
            2,
            60,
        );
        let start = Instant::now();
        let mut stopped = FakeIpMapper::from_config_with_starts(
            &config,
            DnsQueryStrategy::UseIp,
            &[],
            0,
            0,
        )
        .unwrap();
        let ip = stopped
            .allocate_ipv6_at("carried-v6.example", start)
            .unwrap();
        stopped
            .allocate_ipv6_at("carried-v6-second.example", start + Duration::from_secs(10))
            .unwrap();
        let mut started = FakeIpMapper::from_config_with_starts(
            &config,
            DnsQueryStrategy::UseIp,
            &[],
            1,
            1,
        )
        .unwrap();

        assert_eq!(started.restore(stopped.snapshot(), start + Duration::from_secs(30)), 2);
        assert_eq!(
            started.domain_for_ipv6(ip).as_deref(),
            Some("carried-v6.example")
        );
        assert_eq!(
            started.allocate_ipv6_at("new.example", start + Duration::from_secs(89)),
            None
        );
        assert!(started
            .allocate_ipv6_at("new.example", start + Duration::from_secs(90))
            .is_some());
    }

    #[test]
    fn ipv4_and_ipv6_pool_identity_are_restored_independently() {
        let config_a = config_with_ipv6(
            Ipv4Addr::new(192, 0, 2, 0),
            29,
            Ipv6Addr::new(0x2001, 0xdb8, 6, 0, 0, 0, 0, 0),
            125,
            4,
            60,
        );
        let mut stopped = FakeIpMapper::from_config_with_starts(
            &config_a,
            DnsQueryStrategy::UseIp,
            &[],
            0,
            0,
        )
        .unwrap();
        let v4 = stopped.allocate_ipv4("same-v4.example").unwrap();
        let v6 = stopped.allocate_ipv6("same-v6.example").unwrap();
        let snapshot = stopped.snapshot();

        let config_changed_v6 = config_with_ipv6(
            Ipv4Addr::new(192, 0, 2, 0),
            29,
            Ipv6Addr::new(0x2001, 0xdb8, 7, 0, 0, 0, 0, 0),
            125,
            4,
            60,
        );
        let mut v4_only = FakeIpMapper::from_config(
            &config_changed_v6,
            DnsQueryStrategy::UseIp,
            &[],
        )
        .unwrap();
        assert_eq!(v4_only.restore(snapshot, Instant::now()), 1);
        assert_eq!(v4_only.domain_for_ipv4(v4).as_deref(), Some("same-v4.example"));
        assert_eq!(v4_only.domain_for_ipv6(v6), None);

        let config_changed_v4 = config_with_ipv6(
            Ipv4Addr::new(198, 20, 0, 0),
            29,
            Ipv6Addr::new(0x2001, 0xdb8, 6, 0, 0, 0, 0, 0),
            125,
            4,
            60,
        );
        let mut v6_only =
            FakeIpMapper::from_config(&config_changed_v4, DnsQueryStrategy::UseIp, &[]).unwrap();
        let mut stopped_again = FakeIpMapper::from_config_with_starts(
            &config_a,
            DnsQueryStrategy::UseIp,
            &[],
            0,
            0,
        )
        .unwrap();
        stopped_again.allocate_ipv4("same-v4.example").unwrap();
        stopped_again.allocate_ipv6("same-v6.example").unwrap();
        assert_eq!(v6_only.restore(stopped_again.snapshot(), Instant::now()), 1);
        assert_eq!(v6_only.domain_for_ipv4(v4), None);
        assert_eq!(v6_only.domain_for_ipv6(v6).as_deref(), Some("same-v6.example"));
    }

    #[test]
    fn carry_over_drop_saves_ipv6_only_mappings() {
        let config = config_with_ipv6(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            Ipv6Addr::new(0x2001, 0xdb8, 8, 0, 0, 0, 0, 0),
            126,
            2,
            60,
        );
        let store = FakeIpStore::new();
        let mapper = || {
            Some(Arc::new(Mutex::new(
                FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap(),
            )))
        };
        let carry = FakeIpCarryOver::adopt(&store, mapper()).unwrap();
        let ip = carry
            .mapper()
            .lock()
            .unwrap()
            .allocate_ipv6("only-v6.example")
            .unwrap();
        drop(carry);

        assert_eq!(store.held(), 1);
        let restored = FakeIpCarryOver::adopt(&store, mapper()).unwrap();
        assert_eq!(restored.adopted(), 1);
        assert_eq!(
            restored
                .mapper()
                .lock()
                .unwrap()
                .domain_for_ipv6(ip)
                .as_deref(),
            Some("only-v6.example")
        );
    }

    #[test]
    fn disabled_config_does_not_construct_mapper() {
""",
    "IPv6 allocator regression tests",
)

replace_once(
    """mod tests {
    use super::*;
    use xray_config::IpCidr;
""",
    """mod tests {
    use super::*;
    use xray_config::IpCidr;
    use xray_transport::RouteFamilies;
""",
    "test route family import",
)

replace_once(
    "    ipv6_next_offset: u128,",
    "    #[allow(dead_code)]\n    ipv6_next_offset: u128,",
    "IPv6 allocator pending integration field",
)

replace_once(
    "pub(crate) enum FakeIpv6Error {",
    "#[allow(dead_code)]\npub(crate) enum FakeIpv6Error {",
    "IPv6 error pending integration",
)

for signature, label in [
    ("    pub(crate) fn from_config_with_start(", "test-only deterministic constructor"),
    ("    pub(crate) fn allocate_ipv6(", "IPv6 allocator pending integration"),
    ("    fn allocate_ipv6_at(", "IPv6 TTL allocator pending integration"),
    ("    pub(crate) fn answer_ipv6(", "AAAA answer pending integration"),
    ("    pub(crate) fn domain_for_ipv6(", "IPv6 reverse lookup pending integration"),
    ("    fn next_available_ipv6(", "IPv6 pool scan pending integration"),
]:
    attribute = "#[cfg(test)]\n" if "from_config_with_start" in signature else "#[allow(dead_code)]\n"
    replace_once(signature, attribute + signature, label)

path.write_text(source)
print("STEP 2: updated fake_dns.rs with IPv6 leases, carry-over, and tests")
