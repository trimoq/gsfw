use std::ffi::CString;

use gsfw_api::FirewallChangeRequest;
use log::{debug, info, trace};
use nftnl::set::{Set, SetKey};
use nftnl::{Batch, Chain, FinalizedBatch, ProtoFamily, Rule, Table, nft_expr};

use crate::config::{FirewallConfig, Protocol, RuleConfig};
pub type FwResult = std::result::Result<(), FwError>;

pub struct Firewall {
    fw_cfg: FirewallConfig,
    rule_cfg: RuleConfig,
}

#[derive(thiserror::Error, Debug)]
pub enum FwError {
    #[error("Could not open socket for netlink")]
    NtlOpen(#[source] std::io::Error),
    #[error("Could not receive from netlink socket")]
    NtlRecv(#[source] std::io::Error),
    #[error("Could not execute runqueue for netlink socket")]
    NtlRun(#[source] std::io::Error),
    #[error("Could not create CString from rust string")]
    CString(#[source] std::ffi::NulError),
    #[error("Unknown error")]
    Unknown,
}

impl Firewall {
    pub fn new(fw_cfg: &FirewallConfig, rule_cfg: &RuleConfig) -> Self {
        Firewall {
            fw_cfg: fw_cfg.clone(),
            rule_cfg: rule_cfg.clone(),
        }
    }

    pub async fn prepare(&self) -> FwResult {
        let mut batch = Batch::new();
        let table = get_table(self.fw_cfg.table.as_str())?;

        // let's add the jump chain to be sure it exists later on
        let jump_chain = get_chain(&table, self.fw_cfg.jump_chain.as_str())?;
        batch.add(&jump_chain, nftnl::MsgType::Add);

        for svc in &self.rule_cfg.service {
            debug!("Preparing svc {}", svc.name);
            let filter_chain_name = self.filter_chain_frrom_name(&svc.name);
            add_chain(&mut batch, &table, filter_chain_name.as_str())?;
            let port_set = add_port_set(&mut batch, &table, &svc.ports)?;
            add_jump_rule(
                &mut batch,
                &jump_chain,
                filter_chain_name.as_str(),
                port_set,
                &svc.protocol,
            )?;
        }

        Self::send_and_process(&batch.finalize())?;
        info!("Prepared firewall");

        Ok(())
    }

    pub fn apply(&self, req: FirewallChangeRequest) -> FwResult {
        debug!("FW applying request: {req:#?}");

        let mut batch: Batch = Batch::new();
        let table = get_table(self.fw_cfg.table.as_str())?;
        let filter_chain_name = self.filter_chain_frrom_name(&req.name);
        let filter_chain = get_chain(&table, &filter_chain_name)?;
        add_chain(&mut batch, &table, filter_chain_name.as_str())?;

        let ip = req.ip;
        let mut filter_rule = Rule::new(&filter_chain);

        match ip {
            std::net::IpAddr::V4(ip) => {
                filter_rule.add_expr(&nft_expr!(meta nfproto));
                filter_rule.add_expr(&nft_expr!(cmp == libc::NFPROTO_IPV4 as u8));
                filter_rule.add_expr(&nft_expr!(payload ipv4 saddr));
                filter_rule.add_expr(&nft_expr!(cmp == ip));
            }
            std::net::IpAddr::V6(ip) => {
                filter_rule.add_expr(&nft_expr!(meta nfproto));
                filter_rule.add_expr(&nft_expr!(cmp == libc::NFPROTO_IPV6 as u8));
                filter_rule.add_expr(&nft_expr!(payload ipv6 saddr));
                filter_rule.add_expr(&nft_expr!(cmp == ip));
            }
        }

        filter_rule.add_expr(&nft_expr!(verdict accept));

        let op = match req.action {
            gsfw_api::FirewallChangeAction::Open => nftnl::MsgType::Add,
            gsfw_api::FirewallChangeAction::Close => nftnl::MsgType::Del,
        };

        batch.add(&filter_rule, op);
        Self::send_and_process(&batch.finalize())?;
        info!("Added fw rule for {ip} to svc {}", req.name);
        Ok(())
    }

    pub async fn close(&self) -> FwResult {
        let mut batch: Batch = Batch::new();

        let table = get_table(self.fw_cfg.table.as_str())?;
        let jump_chain = get_chain(&table, self.fw_cfg.jump_chain.as_str())?;
        // The jump chain has to be added to the batch, otherwise nft complains
        // It will not be delted, as it is referenced from the outside
        batch.add(&jump_chain, nftnl::MsgType::Add);

        // This deletes an "empty rule"
        // That is what `do_command_flush` in nftables does via `mnl_nft_rule_del`
        let filter_rule = Rule::new(&jump_chain);
        batch.add(&filter_rule, nftnl::MsgType::Del);

        // delete each filter rule individually
        for svc in &self.rule_cfg.service {
            debug!("Removing svc {}", svc.name);
            let filter_chain_name = self.filter_chain_frrom_name(&svc.name);
            let chain = get_chain(&table, &filter_chain_name)?;
            batch.add(&chain, nftnl::MsgType::Add);
            batch.add(&chain, nftnl::MsgType::Del);
        }

        Self::send_and_process(&batch.finalize())?;
        info!("Cleaned up fw chains");
        Ok(())
    }

    // closely inspired by the sample code of nftnl
    fn send_and_process(batch: &FinalizedBatch) -> FwResult {
        let socket = mnl::Socket::new(mnl::Bus::Netfilter).map_err(FwError::NtlOpen)?;
        socket.send_all(batch).map_err(FwError::NtlOpen)?;

        debug!("Socket sent of data, waiting for response");
        let portid = socket.portid();
        let mut buffer = vec![0; nftnl::nft_nlmsg_maxsize() as usize];
        let seq = 0;
        while let Some(message) =
            Self::socket_recv(&socket, &mut buffer[..]).map_err(FwError::NtlRecv)?
        {
            trace!("socker_recv triggered, seeq={seq}, portid={portid}");
            match mnl::cb_run(message, seq, portid).map_err(FwError::NtlRun)? {
                mnl::CbResult::Stop => {
                    trace!("CbResult Stop");
                    break;
                }
                mnl::CbResult::Ok => {
                    trace!("CbResult Ok");
                }
            }
        }
        Ok(())
    }
    fn socket_recv<'a>(
        socket: &mnl::Socket,
        buf: &'a mut [u8],
    ) -> std::io::Result<Option<&'a [u8]>> {
        let ret = socket.recv(buf)?;
        if ret > 0 {
            Ok(Some(&buf[..ret]))
        } else {
            Ok(None)
        }
    }
    fn filter_chain_frrom_name(&self, name: &str) -> String {
        format!("{}-{}", self.fw_cfg.filter_chain_prefix, name)
    }
}

fn add_jump_rule(
    batch: &mut Batch,
    jump_chain: &Chain<'_>,
    name: &str,
    s: Set<'_, Port>,
    proto: &Protocol,
) -> FwResult {
    match proto {
        Protocol::Tcp => batch.add(
            &get_jump_rule(jump_chain, name, &s, proto)?,
            nftnl::MsgType::Add,
        ),
        Protocol::Udp => batch.add(
            &get_jump_rule(jump_chain, name, &s, proto)?,
            nftnl::MsgType::Add,
        ),
        Protocol::TcpUdp => {
            batch.add(
                &get_jump_rule(jump_chain, name, &s, &Protocol::Tcp)?,
                nftnl::MsgType::Add,
            );
            batch.add(
                &get_jump_rule(jump_chain, name, &s, &Protocol::Tcp)?,
                nftnl::MsgType::Add,
            );
        }
    }
    Ok(())
}

fn get_jump_rule<'a>(
    jump_chain: &'a Chain<'a>,
    name: &str,
    s: &Set<'a, Port>,
    proto: &Protocol,
) -> Result<Rule<'a>, FwError> {
    let filter_chain_name = CString::new(name).map_err(FwError::CString)?;
    let mut jump_rule: Rule = Rule::new(jump_chain);

    if *proto != Protocol::TcpUdp {
        let proto_num = proto_to_num(proto);
        jump_rule.add_expr(&nft_expr!(meta l4proto));
        jump_rule.add_expr(&nft_expr!(cmp == proto_num));
    }

    match proto {
        Protocol::Tcp => jump_rule.add_expr(&nft_expr!(payload tcp dport)),
        Protocol::Udp => jump_rule.add_expr(&nft_expr!(payload udp dport)),
        Protocol::TcpUdp => todo!(),
    }
    jump_rule.add_expr(&nft_expr!(lookup s));
    jump_rule.add_expr(&nft_expr!(verdict jump filter_chain_name));
    Ok(jump_rule)
}

fn proto_to_num(proto: &Protocol) -> u8 {
    let proto_num = match proto {
        Protocol::Tcp => libc::IPPROTO_TCP,
        Protocol::Udp => libc::IPPROTO_UDP,
        Protocol::TcpUdp => todo!(),
    };
    proto_num as u8
}

fn add_chain(batch: &mut Batch, table: &Table, name: &str) -> FwResult {
    let filter_chain = get_chain(table, name)?;
    batch.add(&filter_chain, nftnl::MsgType::Add);
    Ok(())
}

fn add_port_set<'a>(
    batch: &mut Batch,
    table: &'a Table,
    ports: &[u16],
) -> Result<Set<'a, Port>, FwError> {
    let setname = &CString::new("__set%d").map_err(FwError::CString)?;
    let mut s = Set::new(setname, 0, table, ProtoFamily::Inet);
    for port in ports {
        s.add(&Port(*port));
    }
    batch.add(&s, nftnl::MsgType::Add);

    let iter = s.elems_iter();
    for i in iter {
        batch.add(&i, nftnl::MsgType::Add);
    }
    Ok(s)
}

fn get_chain<'a>(table: &'a Table, name: &str) -> Result<Chain<'a>, FwError> {
    let jump_chain_name = CString::new(name).map_err(FwError::CString)?;
    let jump_chain = Chain::new(&jump_chain_name, table);
    Ok(jump_chain)
}

fn get_table(table_name: &str) -> Result<Table, FwError> {
    let table_name = CString::new(table_name).map_err(FwError::CString)?;

    Ok(Table::new(&table_name, ProtoFamily::Inet))
}

struct Port(u16);

impl SetKey for Port {
    const TYPE: u32 = 13;
    const LEN: u32 = 2;

    fn data(&self) -> Box<[u8]> {
        Box::new(self.0.to_be_bytes())
    }
}
