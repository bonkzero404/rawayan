//! Discovery TXT queries and answers (SPEC §12.8), built and parsed with
//! `simple-dns`. There is no EDNS, so a UDP message is at most 512 bytes; the
//! 150-byte domain bound keeps the longest answer under that.

use std::fmt;

use simple_dns::rdata::{RData, TXT};
use simple_dns::{
    CLASS, CharacterString, Name, OPCODE, Packet, PacketFlag, QCLASS, QTYPE, Question, RCODE,
    ResourceRecord, TYPE,
};

use super::domain;
use crate::id::NodeId;

/// The largest DNS message over UDP without EDNS.
pub const MAX_MESSAGE: usize = 512;
/// The TTL of every answer.
pub const TTL: u32 = 300;
/// The first label of every discovery name: `_rawayan.<z32>.<domain>`.
pub const LABEL: &str = "_rawayan";

/// The most answer, authority or additional records a reply may announce.
const MAX_RECORDS: u16 = 8;

/// Why a query cannot be built or an answer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DnsError {
    /// The domain is not 1 to 150 bytes of lowercase LDH labels.
    Domain,
    /// Not a DNS message within the bounds above, or not one TXT string.
    Malformed,
    /// Not a response, or its ID or question differs from the query.
    Mismatch,
    /// The server answered with an error code, NXDOMAIN included.
    Rcode,
    /// The answer holds no TXT record for the name.
    NoRecord,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Domain => "discovery domain is not valid",
            Self::Malformed => "DNS message is malformed",
            Self::Mismatch => "DNS answer does not match the query",
            Self::Rcode => "DNS server returned an error",
            Self::NoRecord => "DNS answer holds no discovery record",
        })
    }
}

impl std::error::Error for DnsError {}

/// A discovery record as received, before [`Record::verify`](super::record::Record::verify).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The TXT character-string, at most 255 bytes.
    pub record: Vec<u8>,
    /// The TTL the server gave, in seconds.
    pub ttl: u32,
}

/// Builds the TXT query for `node_id` under `domain`, with recursion
/// desired since it usually goes to the system resolver.
pub fn query(id: u16, node_id: &NodeId, domain: &str) -> Result<Vec<u8>, DnsError> {
    let name = discovery_name(node_id, domain)?;
    let mut packet = Packet::new_query(id);
    packet.set_flags(PacketFlag::RECURSION_DESIRED);
    packet.questions.push(txt_question(&name)?);
    packet.build_bytes_vec().map_err(|_| DnsError::Malformed)
}

/// Parses the reply to [`query`]`(id, node_id, domain)`: it must be a
/// response with that ID and exactly that question, and hold exactly one IN
/// TXT record for the name with one character-string. The caller checks the
/// source address.
pub fn parse_answer(
    reply: &[u8],
    id: u16,
    node_id: &NodeId,
    domain: &str,
) -> Result<Answer, DnsError> {
    let name = discovery_name(node_id, domain)?;
    let expected = txt_question(&name)?;
    let packet = parse_bounded(reply, |[qd, an, ns, ar]| {
        qd == 1 && an <= MAX_RECORDS && ns <= MAX_RECORDS && ar <= MAX_RECORDS
    })?;
    let same_question = match packet.questions.as_slice() {
        [q] => {
            q.qname == expected.qname
                && q.qtype == expected.qtype
                && q.qclass == expected.qclass
                && !q.unicast_response
        }
        _ => false,
    };
    if !packet.has_flags(PacketFlag::RESPONSE)
        || packet.id() != id
        || packet.opcode() != OPCODE::StandardQuery
        || !same_question
    {
        return Err(DnsError::Mismatch);
    }
    if packet.rcode() != RCODE::NoError {
        return Err(DnsError::Rcode);
    }
    let mut found = packet
        .answers
        .iter()
        .filter(|rr| rr.name == expected.qname && rr.class == CLASS::IN)
        .filter_map(|rr| match &rr.rdata {
            RData::TXT(txt) => Some((txt, rr.ttl)),
            _ => None,
        });
    let (txt, ttl) = found.next().ok_or(DnsError::NoRecord)?;
    if found.next().is_some() {
        return Err(DnsError::Malformed);
    }
    // simple-dns exposes TXT strings only split at the first '=', and skips
    // empty strings and those starting with '=', so the rebuilt string is
    // compared with the whole RDATA to refuse any extra string.
    let (key, value) = txt.iter_raw().next().ok_or(DnsError::Malformed)?;
    let mut record = key.to_vec();
    if let Some(value) = value {
        record.push(b'=');
        record.extend_from_slice(value);
    }
    let one = CharacterString::new(&record).map_err(|_| DnsError::Malformed)?;
    if TXT::new().with_char_string(one) != *txt {
        return Err(DnsError::Malformed);
    }
    Ok(Answer { record, ttl })
}

/// The server side: answers `query` for the zone `domain`, taking the record
/// from `lookup`, or returns `None` when it must be dropped.
///
/// Dropped: anything over 512 bytes, not exactly one question with no
/// answer or authority records and at most one additional (the EDNS OPT),
/// unparseable, or itself a response. REFUSED, echoing the question: another
/// opcode, type (ANY included), class, or a name that is not
/// `_rawayan.<z32>.<domain>`, so nothing needing recursion is answered. A
/// valid name without a record gets NXDOMAIN. Replies carry no OPT. A reply
/// without a record is never longer than its query, and every reply is
/// under 512 bytes.
pub fn answer_query(
    query: &[u8],
    domain: &str,
    lookup: impl FnOnce(&NodeId) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    if !domain::is_valid(domain) {
        return None;
    }
    // Known limit: a QTYPE or QCLASS simple-dns does not know fails to parse, so the query is
    // dropped, not REFUSED; parse the question by hand if resolvers need the refusal.
    let packet = parse_bounded(query, |[qd, an, ns, ar]| {
        qd == 1 && an == 0 && ns == 0 && ar <= 1
    })
    .ok()?;
    if packet.has_flags(PacketFlag::RESPONSE) {
        return None;
    }
    let [question] = packet.questions.as_slice() else {
        return None;
    };
    let node = (packet.opcode() == OPCODE::StandardQuery
        && question.qtype == QTYPE::TYPE(TYPE::TXT)
        && question.qclass == QCLASS::CLASS(CLASS::IN)
        && !question.unicast_response)
        .then(|| zone_node(&question.qname, domain))
        .flatten();
    let record = node.as_ref().and_then(lookup);

    let mut reply = Packet::new_reply(packet.id());
    if packet.has_flags(PacketFlag::RECURSION_DESIRED) {
        reply.set_flags(PacketFlag::RECURSION_DESIRED);
    }
    reply.questions.push(question.clone());
    match (node, &record) {
        (None, _) => *reply.rcode_mut() = RCODE::Refused,
        (Some(_), None) => {
            reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
            *reply.rcode_mut() = RCODE::NameError;
        }
        (Some(_), Some(record)) => {
            reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
            let txt = TXT::new().with_char_string(CharacterString::new(record).ok()?);
            reply.answers.push(ResourceRecord::new(
                question.qname.clone(),
                CLASS::IN,
                TTL,
                RData::TXT(txt),
            ));
        }
    }
    // Compression turns the answer's name into a pointer to the question.
    let bytes = reply.build_bytes_vec_compressed().ok()?;
    // A question name that points into the header grows when echoed, so a
    // reply without a record is held to the query's own length.
    let limit = match record {
        Some(_) => MAX_MESSAGE - 1,
        None => query.len(),
    };
    (bytes.len() <= limit).then_some(bytes)
}

fn discovery_name(node_id: &NodeId, domain: &str) -> Result<String, DnsError> {
    if !domain::is_valid(domain) {
        return Err(DnsError::Domain);
    }
    Ok(format!("{LABEL}.{node_id}.{domain}"))
}

fn txt_question(name: &str) -> Result<Question<'_>, DnsError> {
    Ok(Question::new(
        Name::new(name).map_err(|_| DnsError::Malformed)?,
        QTYPE::TYPE(TYPE::TXT),
        QCLASS::CLASS(CLASS::IN),
        false,
    ))
}

/// The NodeId `name` asks for if it is `_rawayan.<z32>.<domain>`. DNS names
/// are case-insensitive and resolvers may randomize case, so labels compare
/// ignoring ASCII case.
fn zone_node(name: &Name<'_>, domain: &str) -> Option<NodeId> {
    let [first, id, zone @ ..] = name.get_labels() else {
        return None;
    };
    let in_zone = first.as_ref().eq_ignore_ascii_case(LABEL.as_bytes())
        && zone.len() == domain.split('.').count()
        && zone
            .iter()
            .zip(domain.split('.'))
            .all(|(l, d)| l.as_ref().eq_ignore_ascii_case(d.as_bytes()));
    if !in_zone {
        return None;
    }
    std::str::from_utf8(id.as_ref())
        .ok()?
        .to_ascii_lowercase()
        .parse()
        .ok()
}

/// Parses `data` after checking its size and the four header counts with
/// `counts_ok`: simple-dns reserves capacity from those counts before
/// reading the records, so unchecked they would let 12 bytes allocate
/// megabytes.
fn parse_bounded(
    data: &[u8],
    counts_ok: impl FnOnce([u16; 4]) -> bool,
) -> Result<Packet<'_>, DnsError> {
    let header = data.get(4..12).ok_or(DnsError::Malformed)?;
    let mut counts = [0u16; 4];
    for (count, pair) in counts.iter_mut().zip(header.as_chunks::<2>().0) {
        *count = u16::from_be_bytes(*pair);
    }
    if data.len() > MAX_MESSAGE || !counts_ok(counts) {
        return Err(DnsError::Malformed);
    }
    Packet::parse(data).map_err(|_| DnsError::Malformed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::id::SecretKey;
    use crate::wire::record::{Record, RecordError};

    const DOMAIN: &str = "example.org";

    fn node() -> NodeId {
        SecretKey::from_bytes(&[9; 32]).node_id()
    }

    fn domain_150() -> String {
        format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(22))
    }

    fn rcode(reply: &[u8]) -> RCODE {
        Packet::parse(reply).unwrap().rcode()
    }

    /// A query with `name`, `qtype` and `qclass`, sent the way a recursive
    /// resolver asks an authority: recursion not desired.
    fn raw_query(name: &str, qtype: QTYPE, qclass: QCLASS) -> Vec<u8> {
        let mut packet = Packet::new_query(77);
        packet.questions.push(Question::new(
            Name::new(name).unwrap(),
            qtype,
            qclass,
            false,
        ));
        packet.build_bytes_vec().unwrap()
    }

    fn txt() -> (QTYPE, QCLASS) {
        (QTYPE::TYPE(TYPE::TXT), QCLASS::CLASS(CLASS::IN))
    }

    #[test]
    fn query_answer_roundtrip() {
        let q = query(7, &node(), DOMAIN).unwrap();
        let reply = answer_query(&q, DOMAIN, |id| {
            (*id == node()).then(|| b"\x01rec=x".to_vec())
        })
        .unwrap();
        let p = Packet::parse(&reply).unwrap();
        assert!(p.has_flags(PacketFlag::AUTHORITATIVE_ANSWER | PacketFlag::RECURSION_DESIRED));
        assert!(!p.has_flags(PacketFlag::RECURSION_AVAILABLE));
        assert_eq!(
            parse_answer(&reply, 7, &node(), DOMAIN),
            Ok(Answer {
                record: b"\x01rec=x".to_vec(),
                ttl: TTL
            })
        );
        assert_eq!(
            parse_answer(&reply, 8, &node(), DOMAIN),
            Err(DnsError::Mismatch)
        );
        let other = SecretKey::from_bytes(&[10; 32]).node_id();
        assert_eq!(
            parse_answer(&reply, 7, &other, DOMAIN),
            Err(DnsError::Mismatch)
        );
        assert_eq!(
            parse_answer(&reply, 7, &node(), "example.com"),
            Err(DnsError::Mismatch)
        );
        // A query is not an answer.
        assert_eq!(
            parse_answer(&q, 7, &node(), DOMAIN),
            Err(DnsError::Mismatch)
        );
    }

    #[test]
    fn unknown_node_gets_nxdomain() {
        let q = query(7, &node(), DOMAIN).unwrap();
        let reply = answer_query(&q, DOMAIN, |_| None).unwrap();
        assert_eq!(rcode(&reply), RCODE::NameError);
        assert_eq!(
            parse_answer(&reply, 7, &node(), DOMAIN),
            Err(DnsError::Rcode)
        );
    }

    #[test]
    fn max_record_for_150_byte_domain_fits() {
        let domain = domain_150();
        let key = SecretKey::from_bytes(&[9; 32]);
        let bytes = crate::wire::record::tests::max_record()
            .sign(&key, &domain)
            .unwrap();
        assert_eq!(bytes.len(), crate::wire::record::MAX_LEN);
        let q = query(1, &key.node_id(), &domain).unwrap();
        let reply = answer_query(&q, &domain, |_| Some(bytes.clone())).unwrap();
        // SPEC 12.8: about 345 bytes plus the domain.
        assert_eq!(reply.len(), 346 + domain.len());
        let answer = parse_answer(&reply, 1, &key.node_id(), &domain).unwrap();
        assert_eq!(answer.record, bytes);
    }

    #[test]
    fn domain_over_150_refused() {
        let over = format!("{}c", domain_150());
        assert_eq!(query(1, &node(), &over), Err(DnsError::Domain));
        let q = raw_query(&format!("{LABEL}.{}.{over}", node()), txt().0, txt().1);
        assert_eq!(answer_query(&q, &over, |_| Some(vec![1])), None);
        let key = SecretKey::from_bytes(&[9; 32]);
        let record = crate::wire::record::tests::max_record();
        assert_eq!(record.sign(&key, &over), Err(RecordError::Domain));
        let ok = record.sign(&key, &domain_150()).unwrap();
        assert_eq!(
            Record::verify(&ok, &over, &key.node_id(), 0, 0),
            Err(RecordError::Domain)
        );
    }

    #[test]
    fn any_and_out_of_zone_refused() {
        let name = format!("{LABEL}.{}.{DOMAIN}", node());
        let (t, c) = txt();
        let refused = [
            raw_query(&name, QTYPE::ANY, c),
            raw_query(&name, QTYPE::TYPE(TYPE::A), c),
            raw_query(&name, t, QCLASS::ANY),
            raw_query(&name, t, QCLASS::CLASS(CLASS::CH)),
            raw_query("example.com", t, c),
            raw_query(DOMAIN, t, c),
            raw_query(&format!("{}.{DOMAIN}", node()), t, c),
            raw_query(&format!("_other.{}.{DOMAIN}", node()), t, c),
            raw_query(&format!("{LABEL}.{}.example.org.evil", node()), t, c),
            raw_query(&format!("{LABEL}.{}.org", node()), t, c),
            raw_query(&format!("{LABEL}.x.{}.{DOMAIN}", node()), t, c),
            raw_query(&format!("{LABEL}.notanodeid.{DOMAIN}"), t, c),
        ];
        for q in refused {
            let reply = answer_query(&q, DOMAIN, |_| Some(vec![1])).unwrap();
            assert_eq!(rcode(&reply), RCODE::Refused);
            assert!(reply.len() <= q.len());
            assert_eq!(Packet::parse(&reply).unwrap().answers.len(), 0);
        }
        // Recursion desired for a name outside the zone is refused too.
        let outside = raw_query("example.com", t, c);
        let mut p = Packet::parse(&outside).unwrap();
        p.set_flags(PacketFlag::RECURSION_DESIRED);
        let q = p.build_bytes_vec().unwrap();
        assert_eq!(
            rcode(&answer_query(&q, DOMAIN, |_| None).unwrap()),
            RCODE::Refused
        );
    }

    #[test]
    fn name_case_ignored_and_echoed() {
        let name = format!("_RaWaYaN.{}.Example.ORG", node().to_string().to_uppercase());
        let (t, c) = txt();
        let q = raw_query(&name, t, c);
        let reply = answer_query(&q, DOMAIN, |id| (*id == node()).then(|| vec![1])).unwrap();
        let p = Packet::parse(&reply).unwrap();
        assert_eq!(p.rcode(), RCODE::NoError);
        assert_eq!(p.answers.len(), 1);
        assert_eq!(p.questions[0].qname.to_string(), name);
    }

    #[test]
    fn dropped_queries() {
        let q = query(7, &node(), DOMAIN).unwrap();
        // A response is never answered, even one shaped like a query.
        let reply = answer_query(&q, DOMAIN, |_| None).unwrap();
        assert_eq!(Packet::parse(&reply).unwrap().answers.len(), 0);
        assert_eq!(answer_query(&reply, DOMAIN, |_| Some(vec![1])), None);
        // Two questions.
        let mut p = Packet::parse(&q).unwrap();
        p.questions.push(p.questions[0].clone());
        assert_eq!(
            answer_query(&p.build_bytes_vec().unwrap(), DOMAIN, |_| None),
            None
        );
        // Header counts that would reserve megabytes.
        let mut big = q.clone();
        big[6..12].copy_from_slice(&[0xff; 6]);
        assert_eq!(answer_query(&big, DOMAIN, |_| None), None);
        assert_eq!(
            parse_answer(&big, 7, &node(), DOMAIN),
            Err(DnsError::Malformed)
        );
        // Over 512 bytes, truncated, empty.
        let mut long = q.clone();
        long.resize(MAX_MESSAGE + 1, 0);
        assert_eq!(answer_query(&long, DOMAIN, |_| None), None);
        assert_eq!(answer_query(&q[..q.len() - 1], DOMAIN, |_| None), None);
        assert_eq!(answer_query(&[], DOMAIN, |_| None), None);
        // The known limit in answer_query: a QTYPE simple-dns does not know is dropped.
        let mut unknown = q.clone();
        let at = unknown.len() - 4;
        unknown[at..at + 2].copy_from_slice(&65280u16.to_be_bytes());
        assert_eq!(answer_query(&unknown, DOMAIN, |_| None), None);
    }

    #[test]
    fn server_refuses_other_opcode_and_unicast_bit() {
        let q = query(7, &node(), DOMAIN).unwrap();
        let mut notify = Packet::parse(&q).unwrap();
        *notify.opcode_mut() = OPCODE::Notify;
        let mut unicast = Packet::parse(&q).unwrap();
        unicast.questions[0].unicast_response = true;
        for p in [notify, unicast] {
            let reply = answer_query(&p.build_bytes_vec().unwrap(), DOMAIN, |_| Some(vec![1]));
            assert_eq!(rcode(&reply.unwrap()), RCODE::Refused);
        }
    }

    /// A reply with ID 7, `question` and one TXT record for `rr_name`.
    fn reply_with(opcode: OPCODE, question: Question<'_>, rr_name: &str, class: CLASS) -> Vec<u8> {
        let mut p = Packet::new_reply(7);
        *p.opcode_mut() = opcode;
        p.questions.push(question);
        p.answers.push(ResourceRecord::new(
            Name::new(rr_name).unwrap(),
            class,
            TTL,
            RData::TXT(TXT::new().with_char_string(CharacterString::new(b"\x01ab").unwrap())),
        ));
        p.build_bytes_vec().unwrap()
    }

    #[test]
    fn answer_must_match_query() {
        let name = format!("{LABEL}.{}.{DOMAIN}", node());
        let other = format!(
            "{LABEL}.{}.{DOMAIN}",
            SecretKey::from_bytes(&[10; 32]).node_id()
        );
        let (t, c) = txt();
        let question = |qtype, unicast| Question::new(Name::new(&name).unwrap(), qtype, c, unicast);
        let parse = |reply: Vec<u8>| parse_answer(&reply, 7, &node(), DOMAIN);
        let std = OPCODE::StandardQuery;
        assert!(parse(reply_with(std, question(t, false), &name, CLASS::IN)).is_ok());
        assert_eq!(
            parse(reply_with(
                OPCODE::Notify,
                question(t, false),
                &name,
                CLASS::IN
            )),
            Err(DnsError::Mismatch)
        );
        assert_eq!(
            parse(reply_with(std, question(t, true), &name, CLASS::IN)),
            Err(DnsError::Mismatch)
        );
        assert_eq!(
            parse(reply_with(
                std,
                question(QTYPE::TYPE(TYPE::A), false),
                &name,
                CLASS::IN
            )),
            Err(DnsError::Mismatch)
        );
        // A TXT record for another name or class is not the answer.
        assert_eq!(
            parse(reply_with(std, question(t, false), &other, CLASS::IN)),
            Err(DnsError::NoRecord)
        );
        assert_eq!(
            parse(reply_with(std, question(t, false), &name, CLASS::CH)),
            Err(DnsError::NoRecord)
        );
    }

    #[test]
    fn refusal_never_grows() {
        // ID 0x0300 makes the header read as one 3-byte label, and the
        // question name is a pointer to it: echoed in full it is 3 bytes longer.
        let q = [3, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 16, 0, 1];
        assert_eq!(Packet::parse(&q).unwrap().questions.len(), 1);
        assert_eq!(answer_query(&q, DOMAIN, |_| None), None);
    }

    #[test]
    fn section_counts_bounded() {
        let q = query(7, &node(), DOMAIN).unwrap();
        // A well-formed query that also carries an answer record is dropped.
        let mut p = Packet::parse(&q).unwrap();
        let name = format!("{LABEL}.{}.{DOMAIN}", node());
        let rr = ResourceRecord::new(
            Name::new(&name).unwrap(),
            CLASS::IN,
            TTL,
            RData::TXT(TXT::new().with_char_string(CharacterString::new(b"\x01").unwrap())),
        );
        p.answers.push(rr.clone());
        assert_eq!(
            answer_query(&p.build_bytes_vec().unwrap(), DOMAIN, |_| None),
            None
        );
        // So is one with an authority record or two additional records.
        let mut p = Packet::parse(&q).unwrap();
        p.name_servers.push(rr.clone());
        assert_eq!(
            answer_query(&p.build_bytes_vec().unwrap(), DOMAIN, |_| None),
            None
        );
        let mut p = Packet::parse(&q).unwrap();
        p.additional_records.push(rr.clone());
        p.additional_records.push(rr.clone());
        assert_eq!(
            answer_query(&p.build_bytes_vec().unwrap(), DOMAIN, |_| None),
            None
        );
        // A reply announcing more than MAX_RECORDS in one section is refused.
        let mut reply = Packet::parse(&q).unwrap().into_reply();
        reply.answers.push(rr.clone());
        let ok = reply.build_bytes_vec().unwrap();
        assert!(parse_answer(&ok, 7, &node(), DOMAIN).is_ok());
        for _ in 0..=MAX_RECORDS {
            reply.name_servers.push(rr.clone());
        }
        let many = reply.build_bytes_vec_compressed().unwrap();
        assert!(many.len() < MAX_MESSAGE);
        assert_eq!(
            parse_answer(&many, 7, &node(), DOMAIN),
            Err(DnsError::Malformed)
        );
    }

    #[test]
    fn answer_needs_one_string_and_one_record() {
        let q = query(7, &node(), DOMAIN).unwrap();
        let name = format!("{LABEL}.{node}.{DOMAIN}", node = node());
        let build = |txts: Vec<TXT<'static>>| {
            let mut p = Packet::parse(&q).unwrap().into_reply();
            for txt in txts {
                p.answers.push(ResourceRecord::new(
                    Name::new(&name).unwrap(),
                    CLASS::IN,
                    TTL,
                    RData::TXT(txt),
                ));
            }
            p.build_bytes_vec().unwrap()
        };
        let one = || TXT::new().with_char_string(CharacterString::new(b"\x01ab").unwrap());
        assert!(parse_answer(&build(vec![one()]), 7, &node(), DOMAIN).is_ok());
        assert_eq!(
            parse_answer(&build(vec![]), 7, &node(), DOMAIN),
            Err(DnsError::NoRecord)
        );
        assert_eq!(
            parse_answer(&build(vec![one(), one()]), 7, &node(), DOMAIN),
            Err(DnsError::Malformed)
        );
        let two = one().with_char_string(CharacterString::new(b"\x01cd").unwrap());
        assert_eq!(
            parse_answer(&build(vec![two]), 7, &node(), DOMAIN),
            Err(DnsError::Malformed)
        );
        // simple-dns skips empty strings and ones starting with '='.
        for skipped in [&b""[..], &b"=junk"[..]] {
            let padded = TXT::new()
                .with_char_string(CharacterString::new(skipped).unwrap())
                .with_char_string(CharacterString::new(b"\x01ab").unwrap());
            assert_eq!(
                parse_answer(&build(vec![padded]), 7, &node(), DOMAIN),
                Err(DnsError::Malformed)
            );
        }
    }
}
