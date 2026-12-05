//! Match the serialized MRS indexes without materializing rule strings.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;

use crate::config::RuleBehavior;

use super::{
    decompress, domain_layout, ip_layout, read_mrs_header, Cursor, MrsDomainLayout, Words,
};

pub(crate) struct MrsMatcher {
    data: Box<[u8]>,
    index: Index,
    pub(crate) count: usize,
}

enum Index {
    Domain(DomainTrie),
    IpCidr(Range<usize>),
}

impl fmt::Debug for MrsMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MrsMatcher")
            .field("count", &self.count)
            .field("decoded_bytes", &self.data.len())
            .finish()
    }
}

impl MrsMatcher {
    pub(crate) fn decode(compressed: &[u8], behavior: RuleBehavior) -> Result<Self, String> {
        let data = decompress(compressed)?;
        let mut input = Cursor { data: &data, at: 0 };
        let (kind, count) = read_mrs_header(&mut input)?;
        let count = usize::try_from(count).map_err(|_| "MRS rule count is invalid".to_string())?;
        let index = match (behavior, kind) {
            (RuleBehavior::Domain, 0) => {
                Index::Domain(DomainTrie::new(domain_layout(&mut input)?, &data)?)
            }
            (RuleBehavior::IpCidr, 1) => {
                let range = ip_layout(&mut input)?;
                let mut previous_end = None;
                for row in data[range.clone()].chunks_exact(32) {
                    let from = ip(&row[..16]);
                    let to = ip(&row[16..]);
                    if from.is_ipv4() != to.is_ipv4()
                        || from > to
                        || previous_end.is_some_and(|end| end >= from)
                    {
                        return Err("MRS IP ranges are invalid or out of order".to_string());
                    }
                    previous_end = Some(to);
                }
                Index::IpCidr(range)
            }
            (RuleBehavior::Classical, _) => {
                return Err(
                    "MRS payloads carry domain or ipcidr sets, not classical rules".to_string(),
                );
            }
            _ => return Err("MRS behavior does not match the provider behavior".to_string()),
        };
        Ok(Self {
            data: data.into_boxed_slice(),
            index,
            count,
        })
    }

    pub(crate) fn matches_domain(&self, host: &str) -> bool {
        match &self.index {
            Index::Domain(trie) => !host.is_empty() && trie.matches(&self.data, host),
            Index::IpCidr(_) => false,
        }
    }

    pub(crate) fn matches_ip(&self, address: IpAddr) -> bool {
        let Index::IpCidr(range) = &self.index else {
            return false;
        };
        let address = address.to_canonical();
        let ranges = self.data[range.clone()].as_chunks::<32>().0;
        let next = ranges.partition_point(|row| ip(&row[..16]) <= address);
        next != 0 && address <= ip(&ranges[next - 1][16..])
    }
}

fn ip(bytes: &[u8]) -> IpAddr {
    Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("MRS endpoint is 16 bytes")).to_canonical()
}

struct DomainTrie {
    layout: MrsDomainLayout,
    /// Number of node delimiters before each bitmap word.
    ranks: Box<[u32]>,
}

impl DomainTrie {
    fn new(layout: MrsDomainLayout, data: &[u8]) -> Result<Self, String> {
        let corrupt = || "MRS domain trie is corrupt".to_string();
        let labels = &data[layout.labels.clone()];
        let nodes = labels.len() + 1;
        let expected_bits = labels.len() + nodes;
        let bitmap_bytes = expected_bits.div_ceil(64) * 8;
        if layout.leaves.len() < nodes.div_ceil(64) * 8 || layout.bitmap.len() < bitmap_bytes {
            return Err(corrupt());
        }

        let mut ranks = Vec::with_capacity(bitmap_bytes / 8 + 1);
        let mut node = 0;
        let mut assigned = 0;
        for (index, chunk) in data[layout.bitmap.start..layout.bitmap.start + bitmap_bytes]
            .chunks_exact(8)
            .enumerate()
        {
            ranks.push(node as u32);
            let mut word = u64::from_be_bytes(chunk.try_into().expect("8 bytes"));
            while word != 0 {
                let delimiter = index * 64 + word.trailing_zeros() as usize;
                let end = delimiter.checked_sub(node).ok_or_else(corrupt)?;
                let edges = labels.get(assigned..end).ok_or_else(corrupt)?;
                if delimiter >= expected_bits
                    || node > assigned
                    || edges.windows(2).any(|p| p[0] >= p[1])
                {
                    return Err(corrupt());
                }
                assigned = end;
                node += 1;
                word &= word - 1;
            }
        }
        if node != nodes || assigned != labels.len() {
            return Err(corrupt());
        }
        ranks.push(node as u32);
        Ok(Self {
            layout,
            ranks: ranks.into_boxed_slice(),
        })
    }

    fn delimiter(&self, bitmap: &Words<'_>, node: usize) -> usize {
        let target = node as u32;
        let word_index = self.ranks.partition_point(|&rank| rank <= target) - 1;
        let mut word = bitmap.get(word_index).expect("validated MRS rank index");
        for _ in self.ranks[word_index]..target {
            word &= word - 1;
        }
        word_index * 64 + word.trailing_zeros() as usize
    }

    fn matches(&self, data: &[u8], host: &str) -> bool {
        let leaves = Words(&data[self.layout.leaves.clone()]);
        let bitmap = Words(&data[self.layout.bitmap.clone()]);
        let labels = &data[self.layout.labels.clone()];
        // Mihomo reverses Unicode code points, but walks ASCII in reverse
        // directly. Its Unicode lowercase mapping is one code point at a time.
        let unicode = (!host.is_ascii()).then(|| {
            host.chars()
                .rev()
                .map(|c| c.to_lowercase().next().unwrap_or(c))
                .collect::<String>()
        });
        let length = unicode.as_ref().map_or(host.len(), String::len);
        let byte_at = |at: usize| match &unicode {
            Some(reversed) => reversed.as_bytes()[at],
            None => host.as_bytes()[length - 1 - at].to_ascii_lowercase(),
        };
        let mut pending = Vec::new();
        let (mut node, mut at) = (0, 0);
        loop {
            if at == length {
                if leaves
                    .get(node / 64)
                    .is_some_and(|word| word & (1 << (node % 64)) != 0)
                {
                    return true;
                }
            } else {
                let first = if node == 0 {
                    0
                } else {
                    self.delimiter(&bitmap, node - 1) + 1
                } - node;
                let end = self.delimiter(&bitmap, node) - node;
                let edges = &labels[first..end];
                if edges.binary_search(&b'+').is_ok() {
                    return true;
                }
                let exact = edges
                    .binary_search(&byte_at(at))
                    .ok()
                    .map(|child| (first + child + 1, at + 1));
                let wildcard = edges.binary_search(&b'*').ok().map(|child| {
                    let end = (at..length)
                        .find(|&at| byte_at(at) == b'.')
                        .unwrap_or(length);
                    (first + child + 1, end)
                });
                match (exact, wildcard) {
                    (Some(next), Some(alternative)) => {
                        pending.push(alternative);
                        (node, at) = next;
                        continue;
                    }
                    (Some(next), None) | (None, Some(next)) => {
                        (node, at) = next;
                        continue;
                    }
                    (None, None) => {}
                }
            }
            let Some(next) = pending.pop() else {
                return false;
            };
            (node, at) = next;
        }
    }
}
