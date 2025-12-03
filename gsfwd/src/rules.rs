use std::collections::HashSet;

use gsfw_api::FirewallChangeRequest;
use log::debug;

use crate::config::RuleConfig;

pub struct Rules {
    cfg: RuleConfig,
    ruleset: RuleSet,
}

#[derive(Debug, PartialEq)]
pub enum Reason {
    DisallowIpv4,
    DisallowIpv6,
    DisallowLoopback,
    DisallowFishy,
    DisallowName,
    Redacted, // In case you don't want to tell the client what the issue is
}

#[derive(Debug, PartialEq)]
pub enum EvalResult {
    Granted,
    Denied(Reason),
}

impl Rules {
    pub fn new(cfg: &RuleConfig) -> Self {
        Rules {
            cfg: cfg.clone(),
            ruleset: RuleSet::from(cfg),
        }
    }
    pub(crate) fn eval(&self, req: &FirewallChangeRequest) -> EvalResult {
        debug!(
            "Eval reqeust to {:?} service {} for ip {}",
            req.action, req.name, req.ip
        );
        if !self.cfg.allow_ipv4.unwrap_or(false) && req.ip.is_ipv4() {
            return EvalResult::Denied(Reason::DisallowIpv4);
        }
        if !self.cfg.allow_ipv6.unwrap_or(false) && req.ip.is_ipv6() {
            return EvalResult::Denied(Reason::DisallowIpv6);
        }
        if !self.cfg.allow_loopback.unwrap_or(false) && req.ip.is_loopback() {
            return EvalResult::Denied(Reason::DisallowLoopback);
        }
        if !self.cfg.allow_fishy.unwrap_or(false)
            && (
                // todo doc and bench once stabilized
                req.ip.is_multicast() || req.ip.is_unspecified()
            )
        {
            return EvalResult::Denied(Reason::DisallowFishy);
        }
        if !self.ruleset.has_service(&req.name) {
            return EvalResult::Denied(Reason::DisallowName);
        }
        EvalResult::Granted
    }
}

struct RuleSet {
    names: HashSet<String>,
}

impl From<&RuleConfig> for RuleSet {
    fn from(value: &RuleConfig) -> Self {
        let names = value
            .service
            .clone()
            .into_iter()
            .map(|it| it.name)
            .collect();
        RuleSet { names }
    }
}
impl RuleSet {
    fn has_service(&self, svc: &str) -> bool {
        self.names.contains(svc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RuleConfig, ServiceConfig};
    use gsfw_api::FirewallChangeRequest;
    use std::net::{IpAddr, Ipv4Addr}; // Assuming ServiceConfig is part of your config module

    fn create_test_request(ip: IpAddr) -> FirewallChangeRequest {
        FirewallChangeRequest {
            action: gsfw_api::FirewallChangeAction::Open,
            name: "boring".into(),
            ip,
        }
    }
    fn create_test_service() -> Vec<ServiceConfig> {
        vec![ServiceConfig {
            name: "boring".into(),
            protocol: crate::config::Protocol::Udp,
            ports: vec![],
        }]
    }
    #[test]
    fn test_eval_granted() {
        let config = RuleConfig {
            allow_ipv4: Some(true),
            allow_ipv6: Some(true),
            allow_loopback: Some(true),
            allow_fishy: Some(true),
            service: create_test_service(),
        };
        let rules = Rules::new(&config);
        let request = create_test_request(IpAddr::V4("1.1.1.1".parse().unwrap()));
        assert_eq!(rules.eval(&request), EvalResult::Granted);
    }

    #[test]
    fn test_eval_granted_with_ok_ipv4() {
        let rules = Rules::new(&RuleConfig {
            allow_ipv4: Some(true),
            service: create_test_service(),
            ..Default::default()
        });
        let request = create_test_request(IpAddr::V4("1.1.1.1".parse().unwrap()));
        assert_eq!(rules.eval(&request), EvalResult::Granted);
    }

    #[test]
    fn test_eval_granted_with_ok_ipv6() {
        let rules = Rules::new(&RuleConfig {
            allow_ipv6: Some(true),
            service: create_test_service(),
            ..Default::default()
        });
        let request = create_test_request(IpAddr::V6(
            "2a02:8071:6740:cbc0:2d8:61ff:fe9f:3bbc".parse().unwrap(),
        ));
        assert_eq!(rules.eval(&request), EvalResult::Granted);
    }

    #[test]
    fn test_eval_denied_ipv4_disallowed() {
        let rules = Rules::new(&RuleConfig {
            service: create_test_service(),
            ..Default::default()
        });
        let request: FirewallChangeRequest =
            create_test_request(IpAddr::V4("1.1.1.1".parse().unwrap()));
        assert_eq!(
            rules.eval(&request),
            EvalResult::Denied(Reason::DisallowIpv4)
        );
    }

    #[test]
    fn test_eval_denied_ipv6_disallowed() {
        let config = RuleConfig {
            allow_ipv4: Some(true),
            allow_ipv6: Some(false),
            service: create_test_service(),
            ..Default::default()
        };
        let rules = Rules::new(&config);
        let request = create_test_request(IpAddr::V6(
            "2a02:8071:6740:cbc0:2d8:61ff:fe9f:3bbc".parse().unwrap(),
        ));
        assert_eq!(
            rules.eval(&request),
            EvalResult::Denied(Reason::DisallowIpv6)
        );
    }

    #[test]
    fn test_eval_denied_loopback_disallowed() {
        let config = RuleConfig {
            allow_ipv4: Some(true),
            allow_loopback: Some(false),
            service: create_test_service(),
            ..Default::default()
        };
        let rules = Rules::new(&config);
        let request = create_test_request(IpAddr::V4("127.0.0.1".parse().unwrap()));
        assert_eq!(
            rules.eval(&request),
            EvalResult::Denied(Reason::DisallowLoopback)
        );

        let request = create_test_request(IpAddr::V4("127.0.0.2".parse().unwrap()));
        assert_eq!(
            rules.eval(&request),
            EvalResult::Denied(Reason::DisallowLoopback)
        );
    }

    #[test]
    fn test_eval_denied_fishy_multicast_disallowed() {
        let config = RuleConfig {
            allow_ipv4: Some(true),
            allow_fishy: Some(false),
            service: create_test_service(),
            ..Default::default()
        };
        let rules = Rules::new(&config);
        let request = create_test_request(IpAddr::V4("224.0.0.1".parse().unwrap()));
        assert_eq!(
            rules.eval(&request),
            EvalResult::Denied(Reason::DisallowFishy)
        );
    }

    #[test]
    fn test_eval_denied_name_not_in_ruleset() {
        let config = RuleConfig {
            allow_ipv4: Some(true),
            service: vec![ServiceConfig {
                name: "another service name".to_string(),
                protocol: crate::config::Protocol::Tcp,
                ports: vec![],
            }],
            ..Default::default()
        };
        let rules = Rules::new(&config);
        let request = create_test_request(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(
            rules.eval(&request),
            EvalResult::Denied(Reason::DisallowName)
        );
    }
}
