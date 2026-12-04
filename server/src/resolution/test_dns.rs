use pkarr::dns::{rdata::RData, Packet, ResourceRecord, CLASS, QCLASS, QTYPE, RCODE, TYPE};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket;

/// Serves A records on loopback and returns NXDOMAIN for missing names.
/// Tests with blocking bootstrap lookups need a separate Tokio runtime worker.
pub(crate) async fn local_dns_server<Addresses: IntoIterator<Item = Ipv4Addr>>(
    lookup: impl Fn(&str) -> Addresses + Send + 'static,
) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let mut reply = Packet::parse(&buffer[..len]).unwrap().into_reply();
            let question = &reply.questions[0];
            if question.qtype == QTYPE::TYPE(TYPE::A) && question.qclass == QCLASS::CLASS(CLASS::IN) {
                for ip in lookup(&question.qname.to_string()) {
                    reply.answers.push(ResourceRecord::new(
                        question.qname.clone(),
                        CLASS::IN,
                        300,
                        RData::A(ip.into()),
                    ));
                }
                if reply.answers.is_empty() {
                    *reply.rcode_mut() = RCODE::NameError;
                }
            }
            socket.send_to(&reply.build_bytes_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}
