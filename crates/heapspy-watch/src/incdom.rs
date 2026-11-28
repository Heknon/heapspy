//! Dominators after a change, without solving the whole graph again.
//!
//! Given the dominator tree of the graph as it was and the set of nodes the
//! change touched, every subtree of the old tree with no touched node in it
//! is still right inside: no edge in it changed, and nothing new points
//! into it except at its top, so its top still dominates the rest. Such a
//! subtree is collapsed into its top node, which keeps the edges that leave
//! the subtree. What is left (touched nodes, their ancestors in the old
//! tree, the collapsed tops, new nodes) is a much smaller graph when the
//! change is small; Lengauer–Tarjan runs on that, and the nodes inside
//! collapsed subtrees keep the immediate dominator they had.
//!
//! "Touched" must include every node whose out-edges changed, every node
//! that gained or lost an in-edge (the root's edges count), and every
//! removed node. New nodes need not be listed.

use heapspy_analyzer::dominators::{dominators, Csr, NONE};

/// What the solve did, for the log.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct Stats {
    /// Nodes of the reduced graph, and its edges.
    pub reduced_nodes: u64,
    pub reduced_edges: u64,
    /// Old-tree nodes left open (touched, or above a touched node).
    pub open: u64,
    /// Subtrees collapsed into their top.
    pub collapsed: u64,
    pub new_nodes: u64,
    /// Reduced nodes whose dominator had to be looked for inside a
    /// collapsed subtree.
    pub refined: u64,
}

/// The graph now. Node ids are `0..n`; the root is `n` (its edges are
/// `root_edges`). Ids are stable across changes: a removed node's id is
/// not alive and is never given to another node.
pub struct Now<'a, E: Fn(u32) -> &'a [u32] + Sync, A: Fn(u32) -> bool + Sync> {
    pub n: u32,
    pub alive: A,
    pub edges: E,
    pub root_edges: &'a [u32],
}

/// Immediate dominators of the graph `now`, from `old_idom` (those of the
/// graph before; indexed by node id, the old root given as `old_root`,
/// `NONE` for ids that were not in it) and the nodes `touched` since.
/// The result is indexed by node id, with the root as `now.n` and `NONE`
/// for nodes that are not alive or not reachable.
pub fn update<'a, E, A>(
    now: &Now<'a, E, A>,
    old_idom: &[u32],
    old_root: u32,
    touched: &[u32],
) -> (Vec<u32>, Stats)
where
    E: Fn(u32) -> &'a [u32] + Sync,
    A: Fn(u32) -> bool + Sync,
{
    let n = now.n as usize;
    let root = now.n;
    let mut st = Stats::default();
    // The old tree in today's ids: parent of each node (root -> `root`).
    let parent = |v: u32| -> u32 {
        match old_idom.get(v as usize) {
            Some(&p) if p == old_root => root,
            Some(&p) => p,
            None => NONE,
        }
    };
    let in_old = |v: u32| parent(v) != NONE;

    // Open nodes: touched ones and everything above them in the old tree.
    let mut open = vec![false; n + 1];
    open[n] = true;
    let mut touch = |t: u32, open: &mut Vec<bool>| {
        let mut x = t;
        while (x as usize) < n && in_old(x) && !open[x as usize] {
            open[x as usize] = true;
            st.open += 1;
            x = parent(x);
        }
    };
    for &t in touched {
        touch(t, &mut open);
    }
    // A node the old tree did not have (new, or unreachable then) may be
    // reachable now: what it points at can be entered from it, whatever
    // the old tree said.
    for v in 0..n as u32 {
        if !in_old(v) && (now.alive)(v) {
            for &t in (now.edges)(v) {
                touch(t, &mut open);
            }
        }
    }

    // rep[v]: v itself when it is in the reduced graph (open, the top of a
    // collapsed subtree, or new), else the top of the subtree it is in.
    let mut rep = vec![NONE; n + 1];
    rep[n] = root;
    let mut path: Vec<u32> = Vec::new();
    for v in 0..n as u32 {
        if rep[v as usize] != NONE {
            continue;
        }
        if !in_old(v) {
            rep[v as usize] = v;
            continue;
        }
        // Climb until a node whose rep is known or that is a top.
        let mut x = v;
        let r = loop {
            if rep[x as usize] != NONE {
                break rep[x as usize];
            }
            let p = parent(x);
            if open[x as usize] || open[p as usize] {
                break x;
            }
            path.push(x);
            x = p;
        };
        if rep[x as usize] == NONE {
            rep[x as usize] = r;
        }
        for y in path.drain(..) {
            rep[y as usize] = r;
        }
    }

    // Reduced graph: ids for its nodes, then its edges.
    let mut hid = vec![NONE; n + 1];
    let mut node_of: Vec<u32> = Vec::new();
    for v in 0..n as u32 {
        if rep[v as usize] == v && (now.alive)(v) {
            hid[v as usize] = node_of.len() as u32;
            node_of.push(v);
            if !in_old(v) {
                st.new_nodes += 1;
            } else if !open[v as usize] {
                st.collapsed += 1;
            }
        }
    }
    let hroot = node_of.len() as u32;
    hid[n] = hroot;
    node_of.push(root);
    // (from, to, the node the edge really leaves).
    let mut pairs: Vec<(u32, u32, u32)> = Vec::new();
    for v in 0..n as u32 {
        if !(now.alive)(v) {
            continue;
        }
        let from = rep[v as usize];
        let hf = hid[from as usize];
        if hf == NONE {
            continue;
        }
        for &t in (now.edges)(v) {
            if !(now.alive)(t) {
                continue;
            }
            // Inside one collapsed subtree (or a self-loop): not an edge
            // of the reduced graph.
            let to = rep[t as usize];
            if to == from {
                continue;
            }
            let ht = hid[to as usize];
            if ht != NONE {
                pairs.push((hf, ht, v));
            }
        }
    }
    for &t in now.root_edges {
        if (now.alive)(t) {
            let ht = hid[rep[t as usize] as usize];
            if ht != NONE {
                pairs.push((hroot, ht, root));
            }
        }
    }
    pairs.sort_unstable();
    let hn = node_of.len();
    let mut offsets = vec![0u32; hn + 1];
    let mut targets: Vec<u32> = Vec::with_capacity(pairs.len());
    let mut last = (NONE, NONE);
    for &(f, t, _) in &pairs {
        if (f, t) != last {
            last = (f, t);
            offsets[f as usize + 1] += 1;
            targets.push(t);
        }
    }
    for i in 0..hn {
        offsets[i + 1] += offsets[i];
    }
    st.reduced_nodes = hn as u64;
    st.reduced_edges = targets.len() as u64;
    let d = dominators(&Csr { offsets, targets }, hroot);

    // A collapsed subtree stands for all of its nodes, so a reduced node
    // found to be dominated by a collapsed top may really be dominated by a
    // node inside that subtree (a shared object whose other referrers
    // went away now hangs under the one holder left, deep in a subtree
    // that did not change). For those, the real dominator is the nearest
    // common ancestor, in the old tree below the top, of where their
    // in-edges really come from; found by iterating to a fixed point, as
    // some of those sources are reduced nodes being placed as well.
    let is_collapsed = |h: u32| {
        let v = node_of[h as usize];
        v != root && in_old(v) && !open[v as usize]
    };
    let mut refine: Vec<u32> = (0..hroot)
        .filter(|&h| d.idom[h as usize] != NONE && is_collapsed(d.idom[h as usize]))
        .collect();
    let mut refined: Vec<u32> = Vec::new();
    if !refine.is_empty() {
        st.refined = refine.len() as u64;
        refine.sort_unstable();
        // In-edges of the nodes to place: (to, from, real source).
        let mut ins: Vec<(u32, u32, u32)> = pairs
            .iter()
            .filter(|p| {
                refine.binary_search(&p.1).is_ok() && d.idom[p.0 as usize] != NONE || p.0 == hroot
            })
            .filter(|p| refine.binary_search(&p.1).is_ok())
            .map(|&(f, t, s)| (t, f, s))
            .collect();
        ins.sort_unstable();
        // Depth of an old-tree node below the collapsed top `c`.
        let depth = |mut x: u32, c: u32| {
            let mut k = 0u32;
            while x != c {
                x = parent(x);
                k += 1;
            }
            k
        };
        let nca = |a: u32, b: u32, c: u32| {
            let (mut a, mut b) = (a, b);
            let (mut da, mut db) = (depth(a, c), depth(b, c));
            while da > db {
                a = parent(a);
                da -= 1;
            }
            while db > da {
                b = parent(b);
                db -= 1;
            }
            while a != b {
                a = parent(a);
                b = parent(b);
            }
            a
        };
        // The child of `c` in the reduced tree that `h` is under (or is).
        let child_of = |mut h: u32, c: u32| {
            while d.idom[h as usize] != c {
                h = d.idom[h as usize];
            }
            h
        };
        refined = vec![NONE; refine.len()];
        let mut again = true;
        while again {
            again = false;
            for (i, &w) in refine.iter().enumerate() {
                let c = d.idom[w as usize];
                let cv = node_of[c as usize];
                let lo = ins.partition_point(|e| e.0 < w);
                let mut cand = NONE;
                for &(_, f, src) in ins[lo..].iter().take_while(|e| e.0 == w) {
                    let z = if f == c {
                        src
                    } else {
                        let s2 = child_of(f, c);
                        if s2 == w {
                            continue;
                        }
                        // Itself being placed, or directly under `c`.
                        match refine.binary_search(&s2) {
                            Ok(j) if refined[j] == NONE => continue,
                            Ok(j) => refined[j],
                            Err(_) => cv,
                        }
                    };
                    cand = if cand == NONE { z } else { nca(cand, z, cv) };
                }
                if cand != NONE && cand != refined[i] {
                    refined[i] = cand;
                    again = true;
                }
            }
        }
    }

    // Back to node ids: reduced nodes take the new result, the rest keep
    // their old parent if the top of their subtree is still reachable.
    let mut idom = vec![NONE; n + 1];
    for (h, &v) in node_of.iter().enumerate() {
        if v != root && d.idom[h] != NONE {
            idom[v as usize] = node_of[d.idom[h] as usize];
        }
    }
    for (&w, &z) in refine.iter().zip(&refined) {
        if z != NONE {
            idom[node_of[w as usize] as usize] = z;
        }
    }
    for v in 0..n as u32 {
        let r = rep[v as usize];
        if r != v && (now.alive)(v) && idom[r as usize] != NONE {
            idom[v as usize] = parent(v);
        }
    }
    (idom, st)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self, m: u32) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) % m as u64) as u32
        }
    }

    /// Full solve in node-id space: root is `n`; dead nodes have no edges.
    fn full(adj: &[Vec<u32>], alive: &[bool], roots: &[u32]) -> Vec<u32> {
        let n = adj.len();
        let mut offsets = vec![0u32];
        let mut targets = Vec::new();
        for v in 0..n {
            if alive[v] {
                targets.extend(adj[v].iter().copied().filter(|&t| alive[t as usize]));
            }
            offsets.push(targets.len() as u32);
        }
        targets.extend(roots.iter().copied().filter(|&t| alive[t as usize]));
        offsets.push(targets.len() as u32);
        dominators(&Csr { offsets, targets }, n as u32).idom
    }

    #[test]
    fn matches_full_solve_on_random_changes() {
        let mut rng = Rng(42);
        let (mut collapsed, mut refined) = (0, 0);
        for case in 0..4000 {
            let n0 = 2 + rng.next(if case % 2 == 0 { 40 } else { 160 }) as usize;
            let mut adj: Vec<Vec<u32>> = (0..n0)
                .map(|_| (0..rng.next(4)).map(|_| rng.next(n0 as u32)).collect())
                .collect();
            let mut alive = vec![true; n0];
            let mut roots: Vec<u32> = (0..1 + rng.next(3)).map(|_| rng.next(n0 as u32)).collect();
            let mut old = full(&adj, &alive, &roots);
            let mut old_root = n0 as u32;
            // Several rounds of changes, each from the previous result.
            for _ in 0..4 {
                let mut touched: Vec<u32> = Vec::new();
                for _ in 0..rng.next(6) {
                    let n = adj.len() as u32;
                    match rng.next(5) {
                        0 => {
                            // Add an edge.
                            let (u, v) = (rng.next(n), rng.next(n));
                            adj[u as usize].push(v);
                            touched.extend([u, v]);
                        }
                        1 => {
                            // Remove an edge.
                            let u = rng.next(n);
                            if let Some(v) = adj[u as usize].pop() {
                                touched.extend([u, v]);
                            }
                        }
                        2 => {
                            // Remove a node (its in-edges dangle, as in the
                            // graph: referrers are fixed when re-read).
                            let u = rng.next(n);
                            if alive[u as usize] {
                                alive[u as usize] = false;
                                touched.push(u);
                                touched.extend(adj[u as usize].iter().copied());
                            }
                        }
                        3 => {
                            // A new node with edges, pointed at by one.
                            let u = rng.next(n);
                            let out: Vec<u32> = (0..rng.next(3)).map(|_| rng.next(n)).collect();
                            touched.extend(out.iter().copied());
                            touched.push(u);
                            adj.push(out);
                            alive.push(true);
                            adj[u as usize].push(n);
                        }
                        _ => {
                            // Change the roots.
                            let v = rng.next(n);
                            touched.push(v);
                            if let Some(p) = roots.iter().position(|&r| r == v) {
                                roots.remove(p);
                            } else {
                                roots.push(v);
                            }
                        }
                    }
                }
                let want = full(&adj, &alive, &roots);
                let now = Now {
                    n: adj.len() as u32,
                    alive: |v: u32| alive[v as usize],
                    edges: |v: u32| adj[v as usize].as_slice(),
                    root_edges: &roots,
                };
                let (got, st) = update(&now, &old, old_root, &touched);
                collapsed += st.collapsed;
                refined += st.refined;
                for v in 0..adj.len() {
                    let w = if alive[v] { want[v] } else { NONE };
                    assert_eq!(
                        got[v], w,
                        "case {case}, node {v}\nadj {adj:?}\nalive {alive:?}\nroots {roots:?}\n\
                         old {old:?} old_root {old_root}\ntouched {touched:?}\nwant {want:?}\ngot {got:?}"
                    );
                }
                old = got;
                old_root = adj.len() as u32;
            }
        }
        // The test is only worth something if both paths were taken.
        assert!(collapsed > 10_000 && refined > 100, "{collapsed} {refined}");
    }
}
