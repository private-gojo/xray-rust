from pathlib import Path

def patch(path: str, replacements: list[tuple[str, str, str]]) -> None:
    file = Path(path)
    source = file.read_text()
    for old, new, label in replacements:
        count = source.count(old)
        assert count == 1, f"{path}: {label}: expected one match, found {count}"
        source = source.replace(old, new, 1)
    file.write_text(source)

patch("crates/xray-core-rs/src/fake_dns.rs", [
    (
        """    pub(crate) fn lookup_ipv4(&mut self, ip: Ipv4Addr) -> FakeIpLookup {
        if let Some(domain) = self.domain_for_ipv4(ip) {
            return FakeIpLookup::Mapped(domain);
        }
        if self.contains_ipv4(ip) {
            FakeIpLookup::InPoolUnmapped
        } else {
            FakeIpLookup::Outside
        }
    }
""",
        """    pub(crate) fn lookup_ipv4(&mut self, ip: Ipv4Addr) -> FakeIpLookup {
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
""",
        "IPv6 reverse lookup classification",
    ),
])

patch("crates/xray-core-rs/src/dns_outbound_runtime.rs", [
    (
        "use std::net::{IpAddr, SocketAddr};",
        "use std::net::{IpAddr, SocketAddr};",
        "keep IPv6 test-only import out of production",
    ),
    (
        "    use std::net::Ipv4Addr;",
        "    use std::net::{Ipv4Addr, Ipv6Addr};",
        "IPv6 test import",
    ),
    (
        """    /// Restores a client-supplied fake IPv4 target before sniffing, routing,
    /// or dialing. Internal/control-plane targets deliberately never call this
    /// method, so DNS bootstrap and outbound server addresses cannot recurse
    /// through FakeDNS state.
    pub(crate) fn restore_client_target(&self, target: &Target) -> RestoredClientTarget {
        let TargetAddr::Ip(IpAddr::V4(ip)) = target.addr else {
            return RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::Outside,
            };
        };
        let Some(mapper) = self.restore_fake_ip_mapper.as_ref() else {
            return RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::Outside,
            };
        };
        let lookup = mapper
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .lookup_ipv4(ip);
        match lookup {
            FakeIpLookup::Mapped(domain) => RestoredClientTarget {
                target: Target::new(
                    TargetAddr::Domain(domain.to_string()),
                    target.port,
                    target.network,
                ),
                provenance: FakeIpTargetProvenance::Mapped,
            },
            FakeIpLookup::InPoolUnmapped => RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::InPoolUnmapped,
            },
            FakeIpLookup::Outside => RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::Outside,
            },
        }
    }
""",
        """    /// Restores a client-supplied fake IPv4 or IPv6 target before sniffing,
    /// routing, or dialing. Internal/control-plane targets deliberately never
    /// call this method, so DNS bootstrap and outbound server addresses cannot
    /// recurse through FakeDNS state.
    pub(crate) fn restore_client_target(&self, target: &Target) -> RestoredClientTarget {
        let Some(mapper) = self.restore_fake_ip_mapper.as_ref() else {
            return RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::Outside,
            };
        };
        let lookup = {
            let mut mapper = mapper
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match target.addr {
                TargetAddr::Ip(IpAddr::V4(ip)) => mapper.lookup_ipv4(ip),
                TargetAddr::Ip(IpAddr::V6(ip)) => mapper.lookup_ipv6(ip),
                TargetAddr::Domain(_) => FakeIpLookup::Outside,
            }
        };
        match lookup {
            FakeIpLookup::Mapped(domain) => RestoredClientTarget {
                target: Target::new(
                    TargetAddr::Domain(domain.to_string()),
                    target.port,
                    target.network,
                ),
                provenance: FakeIpTargetProvenance::Mapped,
            },
            FakeIpLookup::InPoolUnmapped => RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::InPoolUnmapped,
            },
            FakeIpLookup::Outside => RestoredClientTarget {
                target: target.clone(),
                provenance: FakeIpTargetProvenance::Outside,
            },
        }
    }
""",
        "dual-stack client target restoration",
    ),
    (
        """            DNS_TYPE_AAAA => Some(HijackResolution::NoData),
            _ => Some(HijackResolution::ServerFailure),
""",
        """            DNS_TYPE_AAAA => Some(match mapper.answer_ipv6(&fake_domain) {
                Ok(address) => HijackResolution::Answers {
                    addresses: vec![IpAddr::V6(address)],
                    ttl: mapper.ttl(),
                },
                Err(crate::fake_dns::FakeIpv6Error::NoData) => HijackResolution::NoData,
                Err(crate::fake_dns::FakeIpv6Error::Unavailable) => {
                    HijackResolution::ServerFailure
                }
            }),
            _ => Some(HijackResolution::ServerFailure),
""",
        "AAAA FakeIP answer",
    ),
    (
        """    #[test]
    fn client_target_restoration_recovers_a_poisoned_fake_ip_mapper() {
""",
        """    fn test_runtime_with_ipv6_fake_ip() -> (DnsOutboundRuntime, Arc<Mutex<FakeIpMapper>>) {
        let config = DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 29).unwrap(),
            ipv6_pool: Some(
                IpCidr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0)),
                    126,
                )
                .unwrap(),
            ),
            pool_size: 2,
            ttl: 60,
        };
        let mapper = Arc::new(Mutex::new(
            FakeIpMapper::from_config(&config, xray_config::DnsQueryStrategy::UseIp, &[])
                .unwrap(),
        ));
        let mut runtime = test_runtime();
        runtime.fake_ip_mapper = Some(Arc::clone(&mapper));
        runtime.restore_fake_ip_mapper = Some(Arc::clone(&mapper));
        (runtime, mapper)
    }

    #[tokio::test]
    async fn fake_ip_hijack_answers_aaaa_with_an_ipv6_fake_address() {
        let (runtime, mapper) = test_runtime_with_ipv6_fake_ip();
        let response = hijack_reply(
            &runtime,
            Bytes::from(query_with_flags_and_type(
                0x2303,
                "dualstack.example",
                0x0100,
                DNS_TYPE_AAAA,
            )),
        )
        .await;
        let question = parse_dns_query(&query_with_flags_and_type(
            0x2303,
            "dualstack.example",
            0x0100,
            DNS_TYPE_AAAA,
        ))
        .unwrap();
        let answer_start = question.question_section_end();

        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(
            u16::from_be_bytes([response[answer_start + 2], response[answer_start + 3]]),
            DNS_TYPE_AAAA
        );
        assert_eq!(
            u16::from_be_bytes([response[answer_start + 10], response[answer_start + 11]]),
            16
        );
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&response[answer_start + 12..answer_start + 28]).unwrap(),
        );
        assert_eq!(
            mapper.lock().unwrap().domain_for_ipv6(address).as_deref(),
            Some("dualstack.example")
        );
    }

    #[test]
    fn ipv6_fake_ip_restoration_preserves_provenance_for_tcp_and_udp() {
        let (runtime, mapper) = test_runtime_with_ipv6_fake_ip();
        let mapped_ip = mapper
            .lock()
            .unwrap()
            .allocate_ipv6("mapped-v6.example")
            .unwrap();
        let unmapped_ip = Ipv6Addr::from(u128::from(mapped_ip) + 1);
        let outside_ip = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);

        for network in [RoutingNetwork::Tcp, RoutingNetwork::Udp] {
            let mapped = Target::new(TargetAddr::Ip(IpAddr::V6(mapped_ip)), 443, network);
            let restored = runtime.restore_client_target(&mapped);
            assert_eq!(restored.provenance, FakeIpTargetProvenance::Mapped);
            assert_eq!(
                restored.target,
                Target::new(
                    TargetAddr::Domain("mapped-v6.example".to_owned()),
                    443,
                    network,
                )
            );

            let in_pool = Target::new(TargetAddr::Ip(IpAddr::V6(unmapped_ip)), 443, network);
            assert_eq!(
                runtime.restore_client_target(&in_pool).provenance,
                FakeIpTargetProvenance::InPoolUnmapped
            );

            let outside = Target::new(TargetAddr::Ip(IpAddr::V6(outside_ip)), 443, network);
            assert_eq!(
                runtime.restore_client_target(&outside).provenance,
                FakeIpTargetProvenance::Outside
            );
        }
    }

    #[test]
    fn tun_aaaa_fake_ip_restores_the_original_tcp_target_to_its_domain() {
        let (runtime, mapper) = test_runtime_with_ipv6_fake_ip();
        let fake_ip = mapper
            .lock()
            .unwrap()
            .allocate_ipv6("tun-tcp.example")
            .unwrap();
        let restored = runtime.restore_client_target(&Target::new(
            TargetAddr::Ip(IpAddr::V6(fake_ip)),
            443,
            RoutingNetwork::Tcp,
        ));

        assert_eq!(restored.provenance, FakeIpTargetProvenance::Mapped);
        assert_eq!(
            restored.target.addr,
            TargetAddr::Domain("tun-tcp.example".to_owned())
        );
    }

    #[test]
    fn client_target_restoration_recovers_a_poisoned_fake_ip_mapper() {
""",
        "IPv6 runtime tests",
    ),
])

patch("crates/xray-core-rs/src/tun.rs", [
    (
        """            return Some(build_dns_response(query, &question, ip, self.ttl(), rcode));
        }

        if matches!(question.qtype, DNS_TYPE_A | DNS_TYPE_AAAA) || respond_nodata_for_unsupported {
""",
        """            return Some(build_dns_response(
                query,
                &question,
                ip.map(IpAddr::V4),
                self.ttl(),
                rcode,
            ));
        }

        if question.qtype == DNS_TYPE_AAAA && question.qclass == DNS_CLASS_IN {
            if !self.answers(true) {
                return Some(build_dns_response(
                    query,
                    &question,
                    None,
                    self.ttl(),
                    DNS_RCODE_NOERROR,
                ));
            }
            let (ip, rcode) = match self.answer_ipv6(&question.domain) {
                Ok(ip) => (Some(IpAddr::V6(ip)), DNS_RCODE_NOERROR),
                Err(crate::fake_dns::FakeIpv6Error::NoData) => (None, DNS_RCODE_NOERROR),
                Err(crate::fake_dns::FakeIpv6Error::Unavailable) => {
                    (None, DNS_RCODE_SERVFAIL)
                }
            };
            return Some(build_dns_response(query, &question, ip, self.ttl(), rcode));
        }

        if matches!(question.qtype, DNS_TYPE_A | DNS_TYPE_AAAA) || respond_nodata_for_unsupported {
""",
        "TUN AAAA response handling",
    ),
    (
        """    answer: Option<Ipv4Addr>,
    ttl: u32,
    rcode: u16,
) -> Bytes {
    let has_answer =
        rcode == DNS_RCODE_NOERROR && answer.is_some() && question.qclass == DNS_CLASS_IN;
""",
        """    answer: Option<IpAddr>,
    ttl: u32,
    rcode: u16,
) -> Bytes {
    let has_answer = rcode == DNS_RCODE_NOERROR
        && matches!(
            (question.qtype, answer),
            (DNS_TYPE_A, Some(IpAddr::V4(_))) | (DNS_TYPE_AAAA, Some(IpAddr::V6(_)))
        )
        && question.qclass == DNS_CLASS_IN;
""",
        "family-aware TUN DNS response signature",
    ),
    (
        """    let mut response = Vec::with_capacity(question.question_end + 16);
""",
        """    let answer_len = match answer {
        Some(IpAddr::V4(_)) => 4,
        Some(IpAddr::V6(_)) => 16,
        None => 0,
    };
    let mut response = Vec::with_capacity(question.question_end + 12 + answer_len);
""",
        "TUN response capacity",
    ),
    (
        """    if let Some(ip) = answer.filter(|_| has_answer) {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&ip.octets());
    }
""",
        """    if let Some(ip) = answer.filter(|_| has_answer) {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&question.qtype.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        match ip {
            IpAddr::V4(address) => {
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
        }
    }
""",
        "family-aware TUN DNS answer encoding",
    ),
    (
        """    #[test]
    fn fake_dns_response_returns_nodata_for_aaaa_query() {
""",
        """    #[test]
    fn fake_dns_response_answers_aaaa_with_a_16_byte_ipv6_fake_ip() {
        let config = xray_config::DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: xray_config::IpCidr::new(
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)),
                15,
            )
            .unwrap(),
            ipv6_pool: Some(
                xray_config::IpCidr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0)),
                    126,
                )
                .unwrap(),
            ),
            pool_size: 2,
            ttl: 120,
        };
        let mut mapper = FakeIpMapper::from_config(
            &config,
            ConfigDnsQueryStrategy::UseIp,
            &[],
        )
        .unwrap();
        let query = build_dns_query(0x120a, "www.example.com", DNS_TYPE_AAAA, DNS_CLASS_IN);
        let question = parse_dns_question(&query).unwrap();

        let response = mapper.fake_dns_response(&query, false).unwrap();
        let answer_start = question.question_end;
        let address = Ipv6Addr::from(
            <[u8; 16]>::try_from(&response[answer_start + 12..answer_start + 28]).unwrap(),
        );

        assert_eq!(dns_response_id(&response), Some(0x120a));
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(
            u16::from_be_bytes([response[answer_start + 2], response[answer_start + 3]]),
            DNS_TYPE_AAAA
        );
        assert_eq!(
            u16::from_be_bytes([response[answer_start + 10], response[answer_start + 11]]),
            16
        );
        assert_eq!(
            mapper.domain_for_ipv6(address).as_deref(),
            Some("www.example.com")
        );
    }

    #[test]
    fn fake_dns_response_returns_nodata_for_aaaa_query() {
""",
        "TUN AAAA response test",
    ),
])
