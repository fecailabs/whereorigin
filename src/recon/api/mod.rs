pub mod censys;
pub mod criminalip;
pub mod fofa;
pub mod netlas;
pub mod securitytrails;
pub mod shodan;
pub mod virustotal;
pub mod zoomeye;

use crate::model::Pair;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default)]
pub struct PassiveHit {
    pub subdomains: BTreeSet<String>,
    pub ips: BTreeSet<String>,
    pub pairs: BTreeSet<Pair>,
}

impl PassiveHit {
    pub fn record(&mut self, host: Option<String>, ip: Option<String>) {
        match (host, ip) {
            (Some(h), Some(i)) => {
                self.subdomains.insert(h.clone());
                self.ips.insert(i.clone());
                self.pairs.insert(Pair {
                    subdomain: h,
                    ip: i,
                });
            }
            (Some(h), None) => {
                self.subdomains.insert(h);
            }
            (None, Some(i)) => {
                self.ips.insert(i);
            }
            (None, None) => {}
        }
    }
}
