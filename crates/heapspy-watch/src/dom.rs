//! Dominators and retained sizes of the cached graph, with the analyzer's
//! Lengauer–Tarjan code, and the per-round frames the video is drawn from.

use heapspy_analyzer::dominators::{dominators, retained, Csr, NONE};
use heapspy_reader::cpython::Session;
use serde::Serialize;

use crate::graph::{Activity, FastMap, Graph};

pub struct DomResult {
    /// Dense id of each slot (NONE for dead slots).
    pub dense_of: Vec<u32>,
    pub slot_of: Vec<u32>,
    pub addr_of: Vec<u64>,
    pub idom: Vec<u32>,
    pub retained: Vec<u64>,
    pub count: Vec<u32>,
    /// The super-root's dense id.
    pub root: u32,
    pub round: u32,
    /// Children in the dominator tree: those of `v` are
    /// `kids[kids_start[v]..kids_start[v + 1]]`.
    pub kids_start: Vec<u32>,
    pub kids: Vec<u32>,
}

impl DomResult {
    pub fn children(&self, v: u32) -> &[u32] {
        &self.kids[self.kids_start[v as usize] as usize..self.kids_start[v as usize + 1] as usize]
    }

    /// Dense id of a graph slot, if the slot is the object this result saw.
    pub fn dense(&self, g: &Graph, slot: u32) -> Option<u32> {
        let v = *self.dense_of.get(slot as usize)?;
        (v != NONE && self.addr_of[v as usize] == g.nodes[slot as usize].addr).then_some(v)
    }
}

fn children_index(idom: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let n = idom.len();
    let mut start = vec![0u32; n + 1];
    for &p in idom {
        if p != NONE {
            start[p as usize + 1] += 1;
        }
    }
    for i in 0..n {
        start[i + 1] += start[i];
    }
    let mut fill = start.clone();
    let mut kids = vec![0u32; start[n] as usize];
    for (v, &p) in idom.iter().enumerate() {
        if p != NONE {
            kids[fill[p as usize] as usize] = v as u32;
            fill[p as usize] += 1;
        }
    }
    (start, kids)
}

/// The graph as the dominator solver needs it, copied out of [`Graph`] so
/// the solve can run on another thread while rounds go on.
pub struct Prepared {
    csr: Csr,
    sizes: Vec<u64>,
    dense_of: Vec<u32>,
    slot_of: Vec<u32>,
    addr_of: Vec<u64>,
    root: u32,
    round: u32,
}

/// Copy the graph out. The super-root points at every root and at every
/// live object nothing else points at (tracked objects on no path from a
/// root: garbage the collector has not run on yet, or objects only C code
/// holds).
pub fn prepare(g: &Graph) -> Prepared {
    let mut dense_of = vec![NONE; g.nodes.len()];
    let mut slot_of = Vec::with_capacity(g.live as usize + 1);
    for (i, n) in g.nodes.iter().enumerate() {
        if n.live {
            dense_of[i] = slot_of.len() as u32;
            slot_of.push(i as u32);
        }
    }
    let n = slot_of.len();
    let root = n as u32;
    let mut offsets = Vec::with_capacity(n + 2);
    let mut targets = Vec::new();
    for &s in &slot_of {
        offsets.push(targets.len() as u32);
        for &t in g.nodes[s as usize].edges.iter() {
            targets.push(dense_of[t as usize]);
        }
    }
    offsets.push(targets.len() as u32);
    let mut seen = vec![false; n];
    for (s, _, _) in &g.roots {
        let d = dense_of[*s as usize];
        if d != NONE && !seen[d as usize] {
            seen[d as usize] = true;
            targets.push(d);
        }
    }
    for (d, &s) in slot_of.iter().enumerate() {
        if !seen[d] && g.nodes[s as usize].indeg == 0 {
            targets.push(d as u32);
        }
    }
    offsets.push(targets.len() as u32);
    let mut sizes: Vec<u64> = slot_of.iter().map(|&s| g.nodes[s as usize].size).collect();
    sizes.push(0);
    let addr_of = slot_of.iter().map(|&s| g.nodes[s as usize].addr).collect();
    Prepared {
        csr: Csr { offsets, targets },
        sizes,
        dense_of,
        slot_of,
        addr_of,
        root,
        round: g.round,
    }
}

impl Prepared {
    pub fn solve(self) -> DomResult {
        let d = dominators(&self.csr, self.root);
        let (ret, count) = retained(&d, |v| self.sizes[v as usize]);
        let (kids_start, kids) = children_index(&d.idom);
        DomResult {
            kids_start,
            kids,
            dense_of: self.dense_of,
            slot_of: self.slot_of,
            addr_of: self.addr_of,
            idom: d.idom,
            retained: ret,
            count,
            root: self.root,
            round: self.round,
        }
    }
}

/// The dominator tree of `g` now, from the tree `old` of the graph as it
/// was when [`Graph::dom_reset`] was last called and the slots `touched`
/// since (see [`crate::incdom`]): only the part of the tree the changes
/// can have moved is solved again; retained sizes are summed over the
/// whole tree (one pass).
pub fn update(g: &Graph, old: &DomResult, touched: &[u32]) -> (DomResult, crate::incdom::Stats) {
    // The old tree by slot (slots are never reused).
    const OLD_ROOT: u32 = u32::MAX - 1;
    let mut old_idom = vec![NONE; old.dense_of.len()];
    for (d, &slot) in old.slot_of.iter().enumerate() {
        let p = old.idom[d];
        old_idom[slot as usize] = if p == NONE {
            NONE
        } else if p == old.root {
            OLD_ROOT
        } else {
            old.slot_of[p as usize]
        };
    }
    // The root's edges, as `prepare` gives them.
    let mut root_edges: Vec<u32> = g.roots.iter().map(|r| r.0).collect();
    root_edges.extend(
        g.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.live && n.indeg == 0)
            .map(|(i, _)| i as u32),
    );
    let now = crate::incdom::Now {
        n: g.nodes.len() as u32,
        alive: |v: u32| g.nodes[v as usize].live,
        edges: |v: u32| &g.nodes[v as usize].edges[..],
        root_edges: &root_edges,
    };
    let (idom_slot, st) = crate::incdom::update(&now, &old_idom, OLD_ROOT, touched);
    drop(old_idom);

    // Dense ids, as a full solve numbers them.
    let mut dense_of = vec![NONE; g.nodes.len()];
    let mut slot_of = Vec::with_capacity(g.live as usize + 1);
    for (i, n) in g.nodes.iter().enumerate() {
        if n.live {
            dense_of[i] = slot_of.len() as u32;
            slot_of.push(i as u32);
        }
    }
    let n = slot_of.len();
    let root = n as u32;
    let slot_root = g.nodes.len() as u32;
    let mut idom = vec![NONE; n + 1];
    for (d, &s) in slot_of.iter().enumerate() {
        let p = idom_slot[s as usize];
        idom[d] = if p == NONE {
            NONE
        } else if p == slot_root {
            root
        } else {
            dense_of[p as usize]
        };
    }
    drop(idom_slot);
    let (kids_start, kids) = children_index(&idom);
    // Retained sizes: the tree top-down, then summed bottom-up.
    let mut order: Vec<u32> = Vec::with_capacity(n + 1);
    order.push(root);
    let mut i = 0;
    while i < order.len() {
        let v = order[i] as usize;
        order.extend_from_slice(&kids[kids_start[v] as usize..kids_start[v + 1] as usize]);
        i += 1;
    }
    let mut retained = vec![0u64; n + 1];
    let mut count = vec![0u32; n + 1];
    for &v in order.iter().skip(1) {
        retained[v as usize] = g.nodes[slot_of[v as usize] as usize].size;
        count[v as usize] = 1;
    }
    count[n] = 1;
    for &v in order.iter().skip(1).rev() {
        let p = idom[v as usize] as usize;
        retained[p] += retained[v as usize];
        count[p] += count[v as usize];
    }
    let addr_of = slot_of.iter().map(|&s| g.nodes[s as usize].addr).collect();
    (
        DomResult {
            dense_of,
            slot_of,
            addr_of,
            idom,
            retained,
            count,
            root,
            round: g.round,
            kids_start,
            kids,
        },
        st,
    )
}

/// How two results for the same graph differ: nodes whose immediate
/// dominator, retained size or retained count is not the same.
pub fn differing(a: &DomResult, b: &DomResult) -> u64 {
    if a.slot_of != b.slot_of {
        return u64::MAX;
    }
    (0..a.slot_of.len())
        .filter(|&d| {
            a.idom[d] != b.idom[d] || a.retained[d] != b.retained[d] || a.count[d] != b.count[d]
        })
        .count() as u64
}

pub fn compute(g: &Graph) -> DomResult {
    prepare(g).solve()
}

#[derive(Clone, Debug, Serialize)]
pub struct Holder {
    pub addr: u64,
    pub type_name: String,
    pub retained: u64,
    pub count: u32,
}

/// The `k` objects with the largest retained size.
pub fn top_holders(g: &Graph, d: &DomResult, k: usize) -> Vec<Holder> {
    let mut v: Vec<u32> = (0..d.slot_of.len() as u32).collect();
    v.sort_unstable_by_key(|&i| std::cmp::Reverse(d.retained[i as usize]));
    v.truncate(k);
    v.into_iter()
        .map(|i| {
            let n = &g.nodes[d.slot_of[i as usize] as usize];
            Holder {
                addr: n.addr,
                type_name: g.type_name(n.type_id).to_string(),
                retained: d.retained[i as usize],
                count: d.count[i as usize],
            }
        })
        .collect()
}

// ---- frames for the video ---------------------------------------------------

#[derive(Clone, Debug, Default, Serialize)]
pub struct FrameNode {
    pub id: String,
    pub parent: Option<String>,
    pub label: String,
    pub type_name: String,
    pub retained: u64,
    pub count: u64,
    /// This round: objects re-read, whose edges changed, added, freed.
    pub reread: u64,
    pub changed: u64,
    pub added: u64,
    pub freed: u64,
    pub added_bytes: u64,
    pub freed_bytes: u64,
}

/// Which nodes of the dominator tree a frame shows: everything retaining at
/// least `min_share` of the heap, at most `max` of them, plus per shown node
/// up to three aggregate bubbles (children too small to show, by type).
pub struct Layout {
    nodes: Vec<FrameNode>,
    /// dense id -> index in `nodes`, for shown nodes.
    shown: FastMap<u32, usize>,
    /// (shown parent dense id, type id) -> index in `nodes`, for aggregates.
    agg: FastMap<(u32, u32), usize>,
}

pub fn layout(
    g: &Graph,
    d: &DomResult,
    sess: &Session<'_, '_>,
    min_share: f64,
    max: usize,
) -> Layout {
    layout_from(g, d, sess, d.root, min_share, max)
}

/// [`layout`] of the dominator subtree under dense node `start`, for
/// zooming in: `min_share` is relative to what `start` retains.
pub fn layout_from(
    g: &Graph,
    d: &DomResult,
    sess: &Session<'_, '_>,
    start: u32,
    min_share: f64,
    max: usize,
) -> Layout {
    let total = d.retained[start as usize].max(1);
    let min = (total as f64 * min_share) as u64;
    let root_labels: FastMap<u32, String> =
        g.roots.iter().map(|(s, _, l)| (*s, l.clone())).collect();

    let mut out = Layout {
        nodes: Vec::new(),
        shown: FastMap::default(),
        agg: FastMap::default(),
    };
    let id_of = |v: u32| -> String {
        if v == d.root {
            "root".into()
        } else {
            format!("{:x}", d.addr_of[v as usize])
        }
    };
    // Best-first by retained size.
    let mut heap = std::collections::BinaryHeap::new();
    heap.push((d.retained[start as usize], start, NONE));
    while let Some((ret, v, parent)) = heap.pop() {
        if out.nodes.len() >= max {
            break;
        }
        let (label, ty) = if v == d.root {
            ("heap".to_string(), String::new())
        } else {
            let slot = d.slot_of[v as usize];
            let node = &g.nodes[slot as usize];
            let ty = g.type_name(node.type_id).to_string();
            (node_label(g, d, sess, v, &root_labels), ty)
        };
        out.shown.insert(v, out.nodes.len());
        out.nodes.push(FrameNode {
            id: id_of(v),
            parent: (parent != NONE).then(|| id_of(parent)),
            label,
            type_name: ty,
            retained: ret,
            count: d.count[v as usize] as u64,
            ..FrameNode::default()
        });
        // Children: big ones are candidates, small ones go into aggregates.
        let mut small: FastMap<u32, (u64, u64)> = FastMap::default();
        for &c in d.children(v) {
            let r = d.retained[c as usize];
            if r >= min {
                heap.push((r, c, v));
            } else {
                let t = g.nodes[d.slot_of[c as usize] as usize].type_id.0;
                let e = small.entry(t).or_default();
                e.0 += r;
                e.1 += 1;
            }
        }
        let mut small: Vec<_> = small.into_iter().collect();
        small.sort_unstable_by_key(|(_, (r, _))| std::cmp::Reverse(*r));
        for (t, (r, cnt)) in small.into_iter().take(3) {
            if r < min / 2 {
                break;
            }
            let ty = g.type_names.get(&t).cloned().unwrap_or_else(|| "?".into());
            out.agg.insert((v, t), out.nodes.len());
            out.nodes.push(FrameNode {
                id: format!("{}:{}", id_of(v), ty),
                parent: Some(id_of(v)),
                label: format!("{cnt} \u{d7} {ty}"),
                type_name: ty,
                retained: r,
                count: cnt,
                ..FrameNode::default()
            });
        }
    }
    out
}

/// A short name for dense node `v`: its root label, the module whose
/// globals it is, or the key its dominator holds it under.
pub fn node_label(
    g: &Graph,
    d: &DomResult,
    sess: &Session<'_, '_>,
    v: u32,
    root_labels: &FastMap<u32, String>,
) -> String {
    let slot = d.slot_of[v as usize];
    let node = &g.nodes[slot as usize];
    let parent = d.idom[v as usize];
    let mut label = root_labels.get(&slot).cloned().unwrap_or_default();
    if label.is_empty() && parent == d.root {
        // Held by several roots (a module dict is held by its module and by
        // every frame running in it): name it after a module root that
        // points at it.
        if let Some((_, _, l)) = g.roots.iter().find(|(r, k, _)| {
            *k == heapspy_snapshot::RootKind::ModuleDict
                && g.nodes[*r as usize].edges.contains(&slot)
        }) {
            let m = l
                .strip_prefix("sys.modules['")
                .and_then(|x| x.strip_suffix("']"))
                .unwrap_or(l);
            label = format!("{m} globals");
        }
    }
    if label.is_empty() && parent != NONE && parent != d.root {
        let pn = &g.nodes[d.slot_of[parent as usize] as usize];
        if g.type_name(pn.type_id) == "dict" {
            if let Some(k) = sess.dict_key_for(pn.addr, node.addr) {
                label = k;
            }
        }
    }
    label
}

impl Layout {
    /// The frame node a dense id's activity counts towards: the nearest
    /// shown ancestor, or the aggregate of that ancestor's child on the path.
    fn target(
        &self,
        d: &DomResult,
        g: &Graph,
        mut v: u32,
        memo: &mut FastMap<u32, usize>,
    ) -> Option<usize> {
        let first = v;
        let mut prev = NONE;
        loop {
            if let Some(&i) = memo.get(&v) {
                memo.insert(first, i);
                return (i != usize::MAX).then_some(i);
            }
            if let Some(&i) = self.shown.get(&v) {
                let r = if prev != NONE {
                    let t = g.nodes[d.slot_of[prev as usize] as usize].type_id.0;
                    self.agg.get(&(v, t)).copied().unwrap_or(i)
                } else {
                    i
                };
                memo.insert(first, r);
                return Some(r);
            }
            let p = d.idom[v as usize];
            if p == NONE {
                // Outside the subtree shown.
                memo.insert(first, usize::MAX);
                return None;
            }
            prev = v;
            v = p;
        }
    }

    /// Fill in this round's activity and return the frame's nodes.
    /// `drift` adds bytes added and freed since the dominators were computed
    /// to the retained sizes, as an estimate until the next computation.
    pub fn frame(
        &self,
        g: &Graph,
        d: &DomResult,
        act: &Activity,
        drift: &mut FastMap<usize, i64>,
    ) -> Vec<FrameNode> {
        let mut nodes = self.nodes.clone();
        let mut memo = FastMap::default();
        let dense = |s: u32| -> Option<u32> {
            let v = *d.dense_of.get(s as usize)?;
            (v != NONE && d.addr_of[v as usize] == g.nodes[s as usize].addr).then_some(v)
        };
        // Where new slots belong: their dominator node, or their finder's.
        let mut new_home: FastMap<u32, usize> = FastMap::default();
        let root = self.shown.get(&d.root).copied();
        let home = |s: u32, memo: &mut FastMap<u32, usize>, nh: &FastMap<u32, usize>| {
            if let Some(v) = dense(s) {
                self.target(d, g, v, memo)
            } else {
                nh.get(&s).copied()
            }
        };
        for &s in &act.reparsed {
            if let Some(i) = home(s, &mut memo, &new_home) {
                nodes[i].reread += 1;
            }
        }
        for &s in &act.changed {
            if let Some(i) = home(s, &mut memo, &new_home) {
                nodes[i].changed += 1;
            }
        }
        for &(s, from) in &act.added {
            let i = if from == NONE {
                root
            } else {
                home(from, &mut memo, &new_home)
            };
            let Some(i) = i else { continue };
            new_home.insert(s, i);
            nodes[i].added += 1;
            let sz = g.nodes[s as usize].size;
            nodes[i].added_bytes += sz;
            *drift.entry(i).or_default() += sz as i64;
        }
        for &(s, sz) in &act.freed {
            let i = match d.dense_of.get(s as usize) {
                Some(&v) if v != NONE => self.target(d, g, v, &mut memo),
                _ => root,
            };
            let Some(i) = i else { continue };
            nodes[i].freed += 1;
            nodes[i].freed_bytes += sz;
            *drift.entry(i).or_default() -= sz as i64;
        }
        // Drift of a node counts towards all its shown ancestors too.
        let idx: FastMap<&str, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.as_str(), i))
            .collect();
        let mut total = vec![0i64; nodes.len()];
        for (&i, &b) in drift.iter() {
            let mut j = Some(i);
            while let Some(k) = j {
                total[k] += b;
                j = nodes[k].parent.as_deref().and_then(|p| idx.get(p).copied());
            }
        }
        for (n, t) in nodes.iter_mut().zip(total) {
            n.retained = (n.retained as i64 + t).max(0) as u64;
        }
        nodes
    }
}
