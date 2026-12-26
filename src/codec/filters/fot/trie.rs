use super::wire::*;
use std::{collections::BTreeMap, sync::OnceLock};

pub(super) const NONE: u16 = u16::MAX;

#[derive(Clone, Copy)]
pub(super) struct Node {
    parent: u32,
    base: u32,
    pub id: u16,
    pub cost: u16,
}
const EMPTY: Node = Node {
    parent: u32::MAX,
    base: 0,
    id: NONE,
    cost: 0,
};

#[derive(Default)]
struct Prefix {
    edges: BTreeMap<u8, usize>,
    rank: Option<u16>,
}

fn prefixes() -> Vec<Prefix> {
    let vocab = vocab();
    let mut nodes = vec![Prefix::default()];
    for rank in 0..SIZE {
        let mut p = 0;
        for &b in vocab.word(rank) {
            let next = nodes.len();
            p = *nodes[p].edges.entry(b).or_insert(next);
            if p == next {
                nodes.push(Prefix::default());
            }
        }
        nodes[p].rank = Some(rank as u16);
    }
    nodes
}

fn build() -> Vec<Node> {
    let prefixes = prefixes();
    let mut slots = vec![EMPTY; 257];
    let mut indices = vec![0; prefixes.len()];
    let mut cursor = 1;
    for (p, prefix) in prefixes.iter().enumerate() {
        let at = indices[p];
        if let Some(id) = prefix.rank {
            slots[at].id = id;
            slots[at].cost = (256.0 * ((id as f64 + 2.0).log2() + 3.0)) as u16;
        }
        let Some((&first, _)) = prefix.edges.first_key_value() else {
            continue;
        };
        while slots[cursor].parent != u32::MAX {
            cursor += 1;
        }
        let mut base = cursor.saturating_sub(first as usize).max(1);
        while prefix.edges.keys().any(|&b| {
            slots
                .get(base + b as usize)
                .is_some_and(|n| n.parent != u32::MAX)
        }) {
            base += 1;
        }
        slots[at].base = base as u32;
        slots.resize(slots.len().max(base + 257), EMPTY);
        for (&byte, &child) in &prefix.edges {
            let slot = base + byte as usize;
            slots[slot].parent = at as u32;
            indices[child] = slot;
        }
    }
    slots
}

pub(super) fn trie() -> &'static [Node] {
    static TRIE: OnceLock<Vec<Node>> = OnceLock::new();
    TRIE.get_or_init(build)
}

#[inline]
pub(super) fn matches(nodes: &[Node], data: &[u8], mut visit: impl FnMut(usize, Node)) {
    let mut state = 0;
    for (i, &b) in data.iter().enumerate() {
        let next = nodes[state].base as usize + b as usize;
        let node = nodes[next];
        if node.parent as usize != state {
            break;
        }
        if node.id != NONE {
            visit(i + 1, node);
        }
        if node.base == 0 {
            break;
        }
        state = next;
    }
}
