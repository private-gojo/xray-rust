use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use xray_config::{DnsFakeIpConfig, DnsQueryStrategy};
pub(crate) use xray_transport::FakeIpv4Error;
use xray_transport::{FakeDnsPolicy, FakeDnsSplit, RouteProbe};

/// The addresses of a shared mapper, as a split `fakedns` hands them out.
pub(crate) struct FakeIpAddresses(pub(crate) Arc<Mutex<FakeIpMapper>>);

impl xray_transport::FakeAddressSource for FakeIpAddresses {
    fn fake_ipv4(&self, domain: &str) -> Option<(Ipv4Addr, Duration)> {
        let mut mapper = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let address = mapper.allocate_ipv4(domain)?;
        Some((address, Duration::from_secs(u64::from(mapper.ttl()))))
    }

    fn fake_ipv4_for_policy(
        &self,
        domain: &str,
        policy: &FakeDnsPolicy,
    ) -> Result<(Ipv4Addr, Duration), FakeIpv4Error> {
        let mut mapper = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let address = mapper
            .allocate_ipv4_matching(domain, Instant::now(), |ip| policy.accepts_fake_ipv4(ip))?;
        Ok((address, Duration::from_secs(u64::from(mapper.ttl()))))
    }
}

/// Stateful, bounded mapping between DNS names and synthetic IPv4 addresses.
///
/// The mapper owns no ingress or transport concerns. Callers decide how DNS
/// messages are parsed and synthesized, and which addresses must be reserved
/// by their embedding.
#[derive(Debug)]
pub(crate) struct FakeIpMapper {
    query_strategy: DnsQueryStrategy,
    conditional_ipv4: Option<Arc<ConditionalIpv4>>,
    /// Set for `queryStrategy: "UseSystem"`: a family without a route gets
    /// no answers, as Xray-core's `checkSystem` leaves it.
    route_probe: Option<Arc<dyn RouteProbe>>,
    ttl: u32,
    network_base: u32,
    address_count: u64,
    first_offset: u64,
    allocation_span: u64,
    max_mappings: usize,
    reserved_ipv4: Box<[Ipv4Addr]>,
    next_offset: u64,
    entries: Vec<Option<FakeIpEntry>>,
    lease_index: BTreeSet<(Instant, usize)>,
    by_domain: HashMap<Arc<str>, usize>,
    by_ipv4: HashMap<Ipv4Addr, usize>,
    ipv6_pool: Option<FakeIpIpv6Pool>,
    #[allow(dead_code)]
    ipv6_next_offset: u128,
    ipv6_entries: Vec<Option<FakeIpIpv6Entry>>,
    ipv6_lease_index: BTreeSet<(Instant, usize)>,
    ipv6_by_domain: HashMap<Arc<str>, usize>,
    ipv6_by_ip: HashMap<Ipv6Addr, usize>,
}

#[derive(Debug)]
struct ConditionalIpv4 {
    clients: Arc<FakeDnsSplit>,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    route_probe: Arc<dyn RouteProbe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FakeIpLookup {
    Mapped(Arc<str>),
    InPoolUnmapped,
    Outside,
}

#[derive(Debug)]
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

/// The pool definition carried-over mappings must share to be adopted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[allow(dead_code)]
pub(crate) enum FakeIpv6Error {
    NoData,
    Unavailable,
}

impl FakeIpMapper {
    /// Builds a mapper from core DNS configuration.
    ///
    /// Sequential allocation starts at a random point of the pool, so a core
    /// restart does not hand the same first addresses to different domains
    /// while applications may still hold previously advertised fake IPs.
    ///
    /// Returns `None` when TTL is zero, the pool is not IPv4, has no
    /// allocatable address, or is smaller than the configured mapping capacity
    /// after reservations.
    pub(crate) fn from_config(
        config: &DnsFakeIpConfig,
        query_strategy: DnsQueryStrategy,
        reserved_ipv4: &[Ipv4Addr],
    ) -> Option<Self> {
        Self::from_config_with_starts(
            config,
            query_strategy,
            reserved_ipv4,
            rand::random(),
            rand::random(),
        )
    }

    /// Same as from_config, with deterministic allocation starts for both
    /// address families.
    #[cfg(test)]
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
        if !config.enabled || config.ttl == 0 {
            return None;
        }
        let IpAddr::V4(ipv4_network) = config.ipv4_pool.network() else {
            return None;
        };
        let ipv4_prefix = config.ipv4_pool.prefix();
        if ipv4_prefix > 32 {
            return None;
        }

        let address_count = 1_u64 << u32::from(32 - ipv4_prefix);
        let first_offset: u64 = if address_count > 2 { 1 } else { 0 };
        let allocation_span = if address_count > 2 {
            address_count - 2
        } else {
            address_count
        };
        if allocation_span == 0 {
            return None;
        }

        let mask = if ipv4_prefix == 0 {
            0
        } else {
            u32::MAX << u32::from(32 - ipv4_prefix)
        };
        let network_base = u32::from(ipv4_network) & mask;
        let allocation_range = first_offset..first_offset.saturating_add(allocation_span);
        let mut reserved_ipv4 = reserved_ipv4.to_vec();
        reserved_ipv4.sort_unstable();
        reserved_ipv4.dedup();
        let reserved_address_count = reserved_ipv4
            .iter()
            .filter(|ip| {
                u32::from(**ip)
                    .checked_sub(network_base)
                    .map(u64::from)
                    .is_some_and(|offset| allocation_range.contains(&offset))
            })
            .count();
        let available_addresses = allocation_span - reserved_address_count as u64;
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
            query_strategy,
            conditional_ipv4: None,
            route_probe: None,
            ttl: config.ttl,
            network_base,
            address_count,
            first_offset,
            allocation_span,
            max_mappings: usize::try_from(config.pool_size).ok()?,
            reserved_ipv4: reserved_ipv4.into_boxed_slice(),
            next_offset: start % allocation_span,
            entries: Vec::new(),
            lease_index: BTreeSet::new(),
            by_domain: HashMap::new(),
            by_ipv4: HashMap::new(),
            ipv6_next_offset: ipv6_pool.map_or(0, |pool| ipv6_start % pool.allocation_span),
            ipv6_pool,
            ipv6_entries: Vec::new(),
            ipv6_lease_index: BTreeSet::new(),
            ipv6_by_domain: HashMap::new(),
            ipv6_by_ip: HashMap::new(),
        })
    }

    pub(crate) fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Narrows the answers to the families `probe` reports a route for.
    pub(crate) fn with_route_probe(mut self, probe: Arc<dyn RouteProbe>) -> Self {
        self.route_probe = Some(probe);
        self
    }

    pub(crate) fn with_conditional_ipv4(
        mut self,
        clients: Arc<FakeDnsSplit>,
        disable_fallback: bool,
        disable_fallback_if_match: bool,
        route_probe: Arc<dyn RouteProbe>,
    ) -> Self {
        self.conditional_ipv4 = Some(Arc::new(ConditionalIpv4 {
            clients,
            disable_fallback,
            disable_fallback_if_match,
            route_probe,
        }));
        self
    }

    /// Applies higher-priority FakeDNS clients before advertising or
    /// renewing a lease from an imported plain first client's pool.
    pub(crate) fn answer_ipv4(&mut self, domain: &str) -> Result<Ipv4Addr, FakeIpv4Error> {
        let Some(policy) = self.conditional_ipv4.clone() else {
            return self.allocate_ipv4(domain).ok_or(FakeIpv4Error::Unavailable);
        };
        let mut clients = policy
            .clients
            .plain_first_ipv4_clients(
                domain,
                policy.disable_fallback,
                policy.disable_fallback_if_match,
            )
            .filter(|client| {
                client.query_strategy != xray_transport::DnsQueryStrategy::UseIpv6
                    && (!client.check_system_routes || policy.route_probe.families().ipv4)
            })
            .peekable();
        if clients.peek().is_none() {
            return Err(FakeIpv4Error::NoData);
        }
        self.allocate_ipv4_matching(domain, Instant::now(), |ip| {
            clients.any(|client| client.accepts_fake_ipv4(ip))
        })
    }

    /// Whether an `A` query (or with `ipv6`, an `AAAA` query) may be
    /// answered: the strategy allows the family, and with a route probe the
    /// system has a route for it.
    pub(crate) fn answers(&self, ipv6: bool) -> bool {
        let allowed = match self.query_strategy {
            DnsQueryStrategy::UseIp => true,
            DnsQueryStrategy::UseIpv4 => !ipv6,
            DnsQueryStrategy::UseIpv6 => ipv6,
        };
        allowed
            && (!ipv6 || self.ipv6_pool.is_some())
            && self.route_probe.as_ref().is_none_or(|probe| {
                let routes = probe.families();
                if ipv6 {
                    routes.ipv6
                } else {
                    routes.ipv4
                }
            })
    }

    #[cfg(test)]
    pub(crate) fn mapping_count(&self) -> usize {
        self.by_domain.len()
    }

    /// Returns a stable synthetic IPv6 address for a normalized DNS name.
    #[allow(dead_code)]
    pub(crate) fn allocate_ipv6(&mut self, domain: &str) -> Option<Ipv6Addr> {
        self.allocate_ipv6_at(domain, Instant::now())
    }

    #[allow(dead_code)]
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
        if let Some(entry) = self.ipv6_entries.get_mut(slot).and_then(Option::as_mut) {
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
    #[allow(dead_code)]
    pub(crate) fn answer_ipv6(&mut self, domain: &str) -> Result<Ipv6Addr, FakeIpv6Error> {
        if !self.answers(true) || self.conditional_ipv4.is_some() {
            return Err(FakeIpv6Error::NoData);
        }
        self.allocate_ipv6(domain).ok_or(FakeIpv6Error::Unavailable)
    }

    /// Resolves a synthetic IPv6 address back to its DNS name. Reverse
    /// lookups deliberately do not extend the lease.
    #[allow(dead_code)]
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

    #[allow(dead_code)]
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
    ///
    /// A mapping is never reassigned before the TTL most recently advertised
    /// for it has elapsed. Capacity exhaustion therefore fails closed until
    /// the earliest lease becomes reusable.
    pub(crate) fn allocate_ipv4(&mut self, domain: &str) -> Option<Ipv4Addr> {
        self.allocate_ipv4_at(domain, Instant::now())
    }

    fn allocate_ipv4_at(&mut self, domain: &str, now: Instant) -> Option<Ipv4Addr> {
        self.allocate_ipv4_matching(domain, now, |_| true).ok()
    }

    fn allocate_ipv4_matching(
        &mut self,
        domain: &str,
        now: Instant,
        accepts: impl FnOnce(Ipv4Addr) -> bool,
    ) -> Result<Ipv4Addr, FakeIpv4Error> {
        use FakeIpv4Error::{NoData, Unavailable};
        let domain = normalize_dns_domain(domain).ok_or(Unavailable)?;
        let reusable_after = now
            .checked_add(Duration::from_secs(u64::from(self.ttl)))
            .ok_or(Unavailable)?;
        let existing = self.by_domain.get(domain.as_str()).copied();
        let slot = match existing {
            Some(slot) => slot,
            None if self.by_domain.len() >= self.max_mappings => {
                let &(expires, slot) = self.lease_index.first().ok_or(Unavailable)?;
                if expires > now {
                    return Err(Unavailable);
                }
                slot
            }
            None => self.entries.len(),
        };
        let (ip, next_offset) = match self.entries.get(slot) {
            Some(entry) => (entry.as_ref().ok_or(Unavailable)?.ip, self.next_offset),
            None => self.next_available_ipv4().ok_or(Unavailable)?,
        };
        // A rejected candidate must not renew a lease, evict its previous
        // owner or appear in reverse lookups.
        if !accepts(ip) {
            return Err(NoData);
        }
        if let Some(entry) = self.entries.get_mut(slot).and_then(Option::as_mut) {
            self.lease_index.remove(&(entry.reusable_after, slot));
            if existing.is_some() {
                entry.reusable_after = reusable_after;
                self.lease_index.insert((reusable_after, slot));
                return Ok(ip);
            }
            self.by_domain.remove(entry.domain.as_ref());
        }
        self.next_offset = next_offset;
        self.insert_mapping(slot, Arc::from(domain), ip, reusable_after)
            .ok_or(Unavailable)?;
        Ok(ip)
    }

    /// Resolves a synthetic IPv4 address back to its DNS name. Reverse lookups
    /// deliberately do not extend the lease because they advertise no DNS TTL.
    pub(crate) fn domain_for_ipv4(&mut self, ip: Ipv4Addr) -> Option<Arc<str>> {
        let slot = *self.by_ipv4.get(&ip)?;
        Some(Arc::clone(&self.entries.get(slot)?.as_ref()?.domain))
    }

    /// Classifies a client-supplied IPv4 address without erasing whether an
    /// absent mapping still belongs to the configured fake-IP pool.
    pub(crate) fn lookup_ipv4(&mut self, ip: Ipv4Addr) -> FakeIpLookup {
        if let Some(domain) = self.domain_for_ipv4(ip) {
            return FakeIpLookup::Mapped(domain);
        }
        if self.contains_ipv4(ip) {
            FakeIpLookup::InPoolUnmapped
        } else {
            FakeIpLookup::Outside
        }
    }

    /// Classifies a client-supplied IPv6 address without extending its lease.
    pub(crate) fn lookup_ipv6(&self, ip: Ipv6Addr) -> FakeIpLookup {
        if let Some(domain) = self.domain_for_ipv6(ip) {
            return FakeIpLookup::Mapped(domain);
        }
        if self.contains_ipv6(ip) {
            FakeIpLookup::InPoolUnmapped
        } else {
            FakeIpLookup::Outside
        }
    }

    fn contains_ipv4(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(self.network_base)
            .map(u64::from)
            .is_some_and(|offset| offset < self.address_count)
    }

    fn next_available_ipv4(&self) -> Option<(Ipv4Addr, u64)> {
        let mut next = self.next_offset;
        for _ in 0..self.allocation_span {
            let offset = self.first_offset + next;
            next = (next + 1) % self.allocation_span;
            let raw_ip = self.network_base.checked_add(u32::try_from(offset).ok()?)?;
            let ip = Ipv4Addr::from(raw_ip);
            if self.reserved_ipv4.binary_search(&ip).is_ok() {
                continue;
            }
            if !self.by_ipv4.contains_key(&ip) {
                return Some((ip, next));
            }
        }
        None
    }

    fn insert_mapping(
        &mut self,
        slot: usize,
        domain: Arc<str>,
        ip: Ipv4Addr,
        reusable_after: Instant,
    ) -> Option<()> {
        let entry = FakeIpEntry {
            domain: Arc::clone(&domain),
            ip,
            reusable_after,
        };
        if slot == self.entries.len() {
            self.entries.push(Some(entry));
        } else {
            *self.entries.get_mut(slot)? = Some(entry);
        }
        self.by_domain.insert(domain, slot);
        self.by_ipv4.insert(ip, slot);
        self.lease_index
            .insert((reusable_after, slot))
            .then_some(())
    }

    fn pool(&self) -> FakeIpPool {
        FakeIpPool {
            network_base: self.network_base,
            address_count: self.address_count,
            max_mappings: self.max_mappings,
        }
    }

    /// Whether this mapper could have handed out `ip`: an allocatable pool
    /// address the embedding did not reserve.
    fn is_allocatable(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(self.network_base)
            .map(u64::from)
            .and_then(|offset| offset.checked_sub(self.first_offset))
            .is_some_and(|position| position < self.allocation_span)
            && self.reserved_ipv4.binary_search(&ip).is_err()
    }

    fn snapshot(&self) -> FakeIpSnapshot {
        FakeIpSnapshot {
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
    /// how many. A lease still running is extended to at least a full TTL
    /// from `now`, since applications keep addresses past it; one already
    /// run out stays reusable, so a table full of stale mappings cannot fail
    /// the new mapper closed. Allocation goes on from this mapper's own
    /// random start and skips the adopted addresses as it skips any mapped
    /// one.
    fn restore(&mut self, snapshot: FakeIpSnapshot, now: Instant) -> usize {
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
}

/// The mappings of a stopped mapper, at most `poolSize` of them.
struct FakeIpSnapshot {
    ipv4_pool: FakeIpPool,
    ipv4_entries: Vec<(Arc<str>, Ipv4Addr, Instant)>,
    ipv6_pool: Option<FakeIpIpv6Pool>,
    ipv6_entries: Vec<(Arc<str>, Ipv6Addr, Instant)>,
}

static PROCESS_FAKE_IP_STORE: LazyLock<FakeIpStore> = LazyLock::new(FakeIpStore::new);

/// Where a stopping [`Core`](crate::Core) leaves its fake-IP mappings for
/// the next `Core` started with the same store.
///
/// Applications keep the fake IPs they were given in caches and connection
/// pools past the DNS TTL. A `Core` started with fake IP takes the mappings
/// held here and, when they come from the same `ipv4Pool` and `poolSize`,
/// adopts them, so those addresses keep naming the same domains instead of
/// being unmapped. Any other `Core` started with the store drops them. A
/// store holds at most one set, at most `poolSize` mappings, replaced each
/// time a `Core` using it stops; nothing is written to disk.
///
/// Every `Core` uses [`FakeIpStore::process`] unless given another with
/// [`Core::with_fake_ip_store`](crate::Core::with_fake_ip_store). Clones
/// share what is held.
#[derive(Clone, Default)]
pub struct FakeIpStore(Arc<Mutex<Option<FakeIpSnapshot>>>);

impl FakeIpStore {
    /// An empty store of its own, shared only by the cores given it or one
    /// of its clones.
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide store every `Core` uses by default.
    pub fn process() -> Self {
        PROCESS_FAKE_IP_STORE.clone()
    }

    /// Drops the held mappings, for a host done with fake IP before it is
    /// done with the process.
    pub fn clear(&self) {
        drop(self.take());
    }

    fn take(&self) -> Option<FakeIpSnapshot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn save(&self, snapshot: FakeIpSnapshot) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(snapshot);
    }

    /// How many mappings the store holds.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |snapshot| {
                snapshot.ipv4_entries.len() + snapshot.ipv6_entries.len()
            })
    }
}

impl std::fmt::Debug for FakeIpStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FakeIpStore")
            .finish_non_exhaustive()
    }
}

/// Carries a running core's fake-IP mappings across a restart.
///
/// Built as the core starts, it moves the mappings its store holds into the
/// new mapper. Dropped as the core stops, or with a running core, it leaves
/// the mapper's mappings in the store for the next core.
pub(crate) struct FakeIpCarryOver {
    mapper: Arc<Mutex<FakeIpMapper>>,
    store: FakeIpStore,
    adopted: usize,
}

impl FakeIpCarryOver {
    /// Takes what `store` holds: `mapper` adopts the mappings when they come
    /// from its pool, and they are dropped otherwise, as they are by a core
    /// without fake IP (`None`), which carries nothing over.
    pub(crate) fn adopt(
        store: &FakeIpStore,
        mapper: Option<Arc<Mutex<FakeIpMapper>>>,
    ) -> Option<Self> {
        let held = store.take();
        let mapper = mapper?;
        let adopted = held.map_or(0, |snapshot| {
            mapper
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .restore(snapshot, Instant::now())
        });
        Some(Self {
            mapper,
            store: store.clone(),
            adopted,
        })
    }

    /// How many mappings the mapper took over as the core started.
    pub(crate) fn adopted(&self) -> usize {
        self.adopted
    }

    #[cfg(test)]
    pub(crate) fn mapper(&self) -> &Arc<Mutex<FakeIpMapper>> {
        &self.mapper
    }
}

impl Drop for FakeIpCarryOver {
    fn drop(&mut self) {
        let mapper = self.mapper.lock().unwrap_or_else(PoisonError::into_inner);
        // A mapper without mappings leaves what another core saved meanwhile.
        if mapper.by_domain.is_empty() && mapper.ipv6_by_domain.is_empty() {
            return;
        }
        let snapshot = mapper.snapshot();
        drop(mapper);
        self.store.save(snapshot);
    }
}

impl std::fmt::Debug for FakeIpCarryOver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FakeIpCarryOver")
            .field("adopted", &self.adopted)
            .finish_non_exhaustive()
    }
}

fn normalize_dns_domain(domain: &str) -> Option<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_config::IpCidr;
    use xray_transport::RouteFamilies;

    fn config(network: Ipv4Addr, prefix: u8, pool_size: u32, ttl: u32) -> DnsFakeIpConfig {
        DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: IpCidr::new(IpAddr::V4(network), prefix).unwrap(),
            ipv6_pool: None,
            pool_size,
            ttl,
        }
    }

    #[test]
    fn allocation_is_stable_and_reverse_lookup_normalizes_domain() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 32_768, 60);
        let mut mapper = FakeIpMapper::from_config(
            &config,
            DnsQueryStrategy::UseIp,
            &[Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)],
        )
        .unwrap();

        let first = mapper.allocate_ipv4("Example.COM.").unwrap();
        let second = mapper.allocate_ipv4("example.com").unwrap();

        assert_ne!(mapper.lookup_ipv4(first), FakeIpLookup::Outside);
        assert!(![Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)].contains(&first));
        assert_eq!(second, first);
        assert_eq!(
            mapper.domain_for_ipv4(first).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn allocation_skips_embedding_reservations_without_double_counting_duplicates() {
        let config = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let reserved = [
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 3),
        ];
        let mut mapper =
            FakeIpMapper::from_config_with_start(&config, DnsQueryStrategy::UseIp, &reserved, 0)
                .unwrap();

        let first = mapper.allocate_ipv4("first.example").unwrap();
        let second = mapper.allocate_ipv4("second.example").unwrap();

        assert_eq!(first, Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(second, Ipv4Addr::new(192, 0, 2, 4));
    }

    #[test]
    fn capacity_fails_closed_until_the_earliest_advertised_lease_expires() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 120);
        let mut mapper =
            FakeIpMapper::from_config_with_start(&config, DnsQueryStrategy::UseIp, &[], 0).unwrap();
        let start = Instant::now();
        let first = mapper.allocate_ipv4_at("first.example", start).unwrap();
        let second = mapper
            .allocate_ipv4_at("second.example", start + Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            mapper.allocate_ipv4_at("first.example", start + Duration::from_secs(60)),
            Some(first)
        );
        assert_eq!(
            mapper.domain_for_ipv4(second).as_deref(),
            Some("second.example")
        );

        assert_eq!(
            mapper.allocate_ipv4_at("third.example", start + Duration::from_secs(120)),
            None
        );
        let third = mapper
            .allocate_ipv4_at("third.example", start + Duration::from_secs(121))
            .unwrap();

        assert_eq!(first, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(second, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(third, second);
        assert_eq!(
            mapper.lookup_ipv4(second),
            FakeIpLookup::Mapped(Arc::from("third.example"))
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
            FakeIpLookup::Outside
        );
    }

    #[test]
    fn rejected_conditional_ipv4_neither_renews_nor_reassigns_a_lease() {
        let config = config(Ipv4Addr::new(198, 19, 0, 1), 32, 1, 60);
        let mut mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let start = Instant::now();
        let ip = mapper.allocate_ipv4_at("old.test", start).unwrap();
        let expiry = start + Duration::from_secs(60);
        assert_eq!(
            mapper.allocate_ipv4_matching("old.test", expiry - Duration::from_secs(1), |_| false),
            Err(FakeIpv4Error::NoData)
        );
        assert_eq!(
            mapper.allocate_ipv4_matching("denied.test", expiry, |_| false),
            Err(FakeIpv4Error::NoData)
        );
        assert_eq!(mapper.domain_for_ipv4(ip).as_deref(), Some("old.test"));
        assert_eq!(mapper.allocate_ipv4_at("allowed.test", expiry), Some(ip));
        assert_eq!(mapper.domain_for_ipv4(ip).as_deref(), Some("allowed.test"));
    }

    #[test]
    fn full_single_address_pool_never_reassigns_before_refreshed_ttl() {
        let config = config(Ipv4Addr::new(198, 19, 0, 1), 32, 1, 60);
        let mut mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let start = Instant::now();
        let first_ip = mapper.allocate_ipv4_at("first.example", start).unwrap();

        assert_eq!(
            mapper.allocate_ipv4_at("first.example", start + Duration::from_secs(30)),
            Some(first_ip)
        );
        assert_eq!(
            mapper.allocate_ipv4_at("second.example", start + Duration::from_secs(60)),
            None
        );
        assert_eq!(
            mapper.lookup_ipv4(first_ip),
            FakeIpLookup::Mapped(Arc::from("first.example"))
        );

        assert_eq!(
            mapper.allocate_ipv4_at("second.example", start + Duration::from_secs(90)),
            Some(first_ip)
        );
        assert_eq!(
            mapper.lookup_ipv4(first_ip),
            FakeIpLookup::Mapped(Arc::from("second.example"))
        );
    }

    #[test]
    fn lookup_distinguishes_live_mapping_from_unmapped_pool_addresses() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 30, 1, 60);
        let mut mapper = FakeIpMapper::from_config(
            &config,
            DnsQueryStrategy::UseIp,
            &[Ipv4Addr::new(198, 18, 0, 1)],
        )
        .unwrap();
        let mapped = mapper.allocate_ipv4("mapped.example").unwrap();

        assert_eq!(
            mapper.lookup_ipv4(mapped),
            FakeIpLookup::Mapped(Arc::from("mapped.example"))
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 1)),
            FakeIpLookup::InPoolUnmapped
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 0)),
            FakeIpLookup::InPoolUnmapped
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 3)),
            FakeIpLookup::InPoolUnmapped
        );
    }

    #[test]
    fn allocation_start_differs_between_mappers_so_restarts_do_not_reuse_addresses() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 32_768, 60);
        let reserved = [Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)];
        let firsts: Vec<_> = (0..8)
            .map(|_| {
                FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &reserved)
                    .unwrap()
                    .allocate_ipv4("example.com")
                    .unwrap()
            })
            .collect();

        assert!(firsts.iter().any(|ip| *ip != firsts[0]), "{firsts:?}");
    }

    #[test]
    fn seeded_start_allocates_sequentially_and_wraps_past_reservations() {
        let config = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let reserved = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 3)];
        // Allocatable offsets are .1..=.6; start 4 points at .5.
        let mut mapper =
            FakeIpMapper::from_config_with_start(&config, DnsQueryStrategy::UseIp, &reserved, 4)
                .unwrap();

        let allocated: Vec<_> = ["a.example", "b.example", "c.example", "d.example"]
            .into_iter()
            .map(|domain| mapper.allocate_ipv4(domain).unwrap())
            .collect();

        assert_eq!(
            allocated,
            [
                Ipv4Addr::new(192, 0, 2, 5),
                Ipv4Addr::new(192, 0, 2, 6),
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 4),
            ]
        );
    }

    #[test]
    fn restore_adopts_a_stopped_mappers_mappings_and_extends_only_running_leases() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 60);
        let start = Instant::now();
        let mut stopped = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let expired = stopped.allocate_ipv4_at("expired.example", start).unwrap();
        let running = stopped
            .allocate_ipv4_at("running.example", start + Duration::from_secs(40))
            .unwrap();

        let mut started = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let now = start + Duration::from_secs(70);
        assert_eq!(started.restore(stopped.snapshot(), now), 2);

        assert_eq!(
            started.lookup_ipv4(expired),
            FakeIpLookup::Mapped(Arc::from("expired.example"))
        );
        assert_eq!(
            started.lookup_ipv4(running),
            FakeIpLookup::Mapped(Arc::from("running.example"))
        );
        // The expired lease makes room at once; the running one was extended
        // from its own deadline at 100 s to a full TTL from the restore.
        assert_eq!(
            started.allocate_ipv4_at("new.example", start + Duration::from_secs(75)),
            Some(expired)
        );
        assert_eq!(
            started.allocate_ipv4_at("newer.example", start + Duration::from_secs(129)),
            None
        );
        assert_eq!(
            started.allocate_ipv4_at("newer.example", start + Duration::from_secs(130)),
            Some(running)
        );
    }

    #[test]
    fn restore_skips_another_pool_and_addresses_the_new_mapper_reserves() {
        let config_a = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let mut stopped =
            FakeIpMapper::from_config_with_start(&config_a, DnsQueryStrategy::UseIp, &[], 0)
                .unwrap();
        let first = stopped.allocate_ipv4("first.example").unwrap();
        let second = stopped.allocate_ipv4("second.example").unwrap();
        assert_eq!(first, Ipv4Addr::new(192, 0, 2, 1));

        let other_size = config(Ipv4Addr::new(192, 0, 2, 0), 29, 3, 60);
        let mut other =
            FakeIpMapper::from_config(&other_size, DnsQueryStrategy::UseIp, &[]).unwrap();
        assert_eq!(other.restore(stopped.snapshot(), Instant::now()), 0);
        assert_eq!(other.mapping_count(), 0);

        let mut reserving =
            FakeIpMapper::from_config(&config_a, DnsQueryStrategy::UseIp, &[first]).unwrap();
        assert_eq!(reserving.restore(stopped.snapshot(), Instant::now()), 1);
        assert_eq!(reserving.lookup_ipv4(first), FakeIpLookup::InPoolUnmapped);
        assert_eq!(
            reserving.domain_for_ipv4(second).as_deref(),
            Some("second.example")
        );
        assert_ne!(reserving.allocate_ipv4("first.example"), Some(first));
    }

    #[test]
    fn a_store_hands_its_mappings_to_the_next_mapper_of_the_pool_and_drops_them_otherwise() {
        let config_a = config(Ipv4Addr::new(198, 18, 0, 0), 15, 64, 60);
        let config_b = config(Ipv4Addr::new(198, 20, 0, 0), 15, 64, 60);
        let mapper = |config: &DnsFakeIpConfig| {
            Some(Arc::new(Mutex::new(
                FakeIpMapper::from_config(config, DnsQueryStrategy::UseIp, &[]).unwrap(),
            )))
        };
        let store = FakeIpStore::new();
        let leave = |config: &DnsFakeIpConfig| {
            let carry_over = FakeIpCarryOver::adopt(&store, mapper(config)).unwrap();
            let ip = carry_over
                .mapper()
                .lock()
                .unwrap()
                .allocate_ipv4("carried.example")
                .unwrap();
            drop(carry_over);
            ip
        };

        let ip = leave(&config_a);
        assert_eq!(store.held(), 1);
        let carry_over = FakeIpCarryOver::adopt(&store, mapper(&config_a)).unwrap();
        assert_eq!(carry_over.adopted(), 1);
        assert_eq!(store.held(), 0);
        assert_eq!(
            carry_over
                .mapper()
                .lock()
                .unwrap()
                .domain_for_ipv4(ip)
                .as_deref(),
            Some("carried.example")
        );
        drop(carry_over);
        assert_eq!(store.held(), 1);

        // A core without fake IP, or with another pool, drops them.
        assert!(FakeIpCarryOver::adopt(&store, None).is_none());
        assert_eq!(store.held(), 0);
        leave(&config_a);
        let carry_over = FakeIpCarryOver::adopt(&store, mapper(&config_b)).unwrap();
        assert_eq!(carry_over.adopted(), 0);
        assert_eq!(store.held(), 0);
        // Its mapper made no mapping, so stopping it leaves nothing.
        drop(carry_over);
        assert_eq!(store.held(), 0);

        leave(&config_a);
        store.clear();
        assert_eq!(store.held(), 0);
        assert_eq!(FakeIpStore::new().held(), 0);
    }

    #[test]
    fn response_metadata_is_preserved_from_core_config() {
        let mut config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 123);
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
    }

    fn config_with_ipv6(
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
        let mut mapper =
            FakeIpMapper::from_config_with_starts(&config, DnsQueryStrategy::UseIp, &[], 0, 0)
                .unwrap();

        let first = mapper.allocate_ipv6("Example.COM.").unwrap();
        let second = mapper.allocate_ipv6("example.com").unwrap();

        assert_eq!(first, Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1));
        assert_eq!(second, first);
        assert_eq!(
            mapper.domain_for_ipv6(first).as_deref(),
            Some("example.com")
        );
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
        let mut mapper =
            FakeIpMapper::from_config_with_starts(&config, DnsQueryStrategy::UseIp, &[], 0, 0)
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
        let mut mapper = FakeIpMapper::from_config(&no_pool, DnsQueryStrategy::UseIp, &[]).unwrap();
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
        let mut mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[])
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
        let mut stopped =
            FakeIpMapper::from_config_with_starts(&config, DnsQueryStrategy::UseIp, &[], 0, 0)
                .unwrap();
        let ip = stopped
            .allocate_ipv6_at("carried-v6.example", start)
            .unwrap();
        stopped
            .allocate_ipv6_at("carried-v6-second.example", start + Duration::from_secs(10))
            .unwrap();
        let mut started =
            FakeIpMapper::from_config_with_starts(&config, DnsQueryStrategy::UseIp, &[], 1, 1)
                .unwrap();

        assert_eq!(
            started.restore(stopped.snapshot(), start + Duration::from_secs(30)),
            2
        );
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
        let mut stopped =
            FakeIpMapper::from_config_with_starts(&config_a, DnsQueryStrategy::UseIp, &[], 0, 0)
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
        let mut v4_only =
            FakeIpMapper::from_config(&config_changed_v6, DnsQueryStrategy::UseIp, &[]).unwrap();
        assert_eq!(v4_only.restore(snapshot, Instant::now()), 1);
        assert_eq!(
            v4_only.domain_for_ipv4(v4).as_deref(),
            Some("same-v4.example")
        );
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
        let mut stopped_again =
            FakeIpMapper::from_config_with_starts(&config_a, DnsQueryStrategy::UseIp, &[], 0, 0)
                .unwrap();
        stopped_again.allocate_ipv4("same-v4.example").unwrap();
        stopped_again.allocate_ipv6("same-v6.example").unwrap();
        assert_eq!(v6_only.restore(stopped_again.snapshot(), Instant::now()), 1);
        assert_eq!(v6_only.domain_for_ipv4(v4), None);
        assert_eq!(
            v6_only.domain_for_ipv6(v6).as_deref(),
            Some("same-v6.example")
        );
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
        let mut config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 60);
        config.enabled = false;

        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]);

        assert!(mapper.is_none());
    }

    #[test]
    fn zero_ttl_config_does_not_construct_mapper() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 0);

        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]);

        assert!(mapper.is_none());
    }
}
