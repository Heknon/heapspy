//! `--serve`: a small HTTP server for the interactive live view.
//!
//! It runs on the watch loop's own thread, between rounds (the loop waits
//! for the next round by serving requests), so it reads the graph without
//! locks and never sees one half patched. A request waits at most one
//! round, and every request has to stay cheap: the next round waits for it.
//! Endpoints (all JSON but `/`):
//!
//! | path | what |
//! |---|---|
//! | `/` | the page (`ui.html`) |
//! | `/api/frame` | the latest round: stats and the top of the dominator tree, with what changed under each node |
//! | `/api/subtree/<addr>` | the same for the dominator subtree under one object (zoom in); when that subtree is only a few aggregates ("180000 × dict"), their largest members are added as `sample` nodes |
//! | `/api/object/<addr>?offset=N` | one object: fields with labels (read now; 300 from `offset`), fields by type, referrers, dominator path, what it holds, history |
//! | `/api/children/<addr>?type=T&offset=N&limit=K` | the objects `addr` (or `root`, the super-root) dominates, largest first, optionally of one type, labelled, with the spread of their retained sizes |
//! | `/api/search?q=Q` | objects by address, roots by label, and types by name (with their largest objects) |
//! | `/api/types` | live objects and bytes per type (own sizes), largest first |
//! | `/api/threads` | every thread's Python stack, innermost first, with the line and opcode it is at |
//!
//! Values of `str`, `int`, `float` and `bool` objects (as field values and
//! as dict keys in labels) are only sent with `--show-contents`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use anyhow::Result;
use heapspy_analyzer::dominators::NONE;
use heapspy_reader::cpython::frames::{self, FrameOffsets};
use heapspy_reader::cpython::Session;
use heapspy_reader::MemorySourceExt;
use serde_json::{json, Value};

use crate::dom::{self, DomResult};
use crate::graph::{Activity, FastMap, Graph};
use crate::source::Tracer;

const UI: &str = include_str!("ui.html");

/// Containers with more edges than this are labelled from [`Labels`]
/// (parsed once, kept for a while) instead of being parsed per request.
const PARSE_NOW_MAX: usize = 5_000;
/// Containers larger than this are not parsed for labels at all.
const PARSE_MAX: usize = 2_000_000;
/// Rounds a cached parse of a large container is used for, and the fewest
/// rounds between two parses of it (one takes ~0.5 s for 180000 entries,
/// and holds up the round).
const LABELS_TTL: u32 = 240;
const LABELS_MIN_AGE: u32 = 20;

pub struct Server {
    listener: TcpListener,
    pub requests: u64,
    pub busy: Duration,
    labels: Labels,
}

/// The labels of one large container's edges, by target address: parsing
/// a 180000-entry dict takes a good part of a second, so it is done once,
/// when someone looks at the container, and kept for [`LABELS_TTL`] rounds
/// (keys of existing entries rarely change).
#[derive(Default)]
struct Labels {
    parent: u64,
    round: u32,
    /// target -> (label, the key object when the target is a dict value)
    map: FastMap<u64, (String, Option<u64>)>,
}

/// What a request can look at.
pub struct Ctx<'a> {
    pub g: &'a Graph,
    pub d: &'a DomResult,
    pub act: &'a Activity,
    pub frame: &'a str,
    pub src: &'a Tracer,
    pub fo: Option<&'a FrameOffsets>,
    pub runtime: u64,
    pub show_contents: bool,
    pub min_share: f64,
    pub max_nodes: usize,
    pub codes: &'a mut FastMap<u64, frames::CodeInfo>,
}

impl Server {
    pub fn bind(addr: &str) -> Result<Server> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        eprintln!("serving the live view on http://{}", listener.local_addr()?);
        Ok(Server {
            listener,
            requests: 0,
            busy: Duration::ZERO,
            labels: Labels::default(),
        })
    }

    /// Answer requests until `deadline`.
    pub fn serve_until(
        &mut self,
        deadline: Instant,
        sess: &mut Session<'_, '_>,
        ctx: &mut Ctx<'_>,
    ) {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let t = Instant::now();
                    let mut r = Req {
                        sess: &mut *sess,
                        ctx: &mut *ctx,
                        labels: &mut self.labels,
                    };
                    let _ = handle(stream, &mut r);
                    self.requests += 1;
                    self.busy += t.elapsed();
                }
                Err(_) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return;
                    }
                    std::thread::sleep((deadline - now).min(Duration::from_millis(3)));
                }
            }
        }
    }
}

/// One request's view of the world.
struct Req<'r, 's, 'a, 'b> {
    sess: &'r mut Session<'s, 'a>,
    ctx: &'r mut Ctx<'b>,
    labels: &'r mut Labels,
}

fn handle(mut s: TcpStream, r: &mut Req<'_, '_, '_, '_>) -> Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65536 {
        let n = s.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req = String::from_utf8_lossy(&buf);
    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
    let (status, ctype, body) = route(&path, r);
    write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    s.write_all(body.as_bytes())?;
    Ok(())
}

fn parse_addr(s: &str) -> Option<u64> {
    let s = s.trim();
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.is_empty() || h.len() > 16 {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// `%xx` and `+` in a query value.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                Some(v) => {
                    out.push(v);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn route(path: &str, r: &mut Req<'_, '_, '_, '_>) -> (&'static str, &'static str, String) {
    let (p, query) = path.split_once('?').unwrap_or((path, ""));
    let q: BTreeMap<&str, String> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k, unescape(v)))
        .collect();
    let num = |k: &str, def: usize| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(def);
    let json_ok = |v: Value| ("200 OK", "application/json", v.to_string());
    let not_found = |what: &str| {
        (
            "404 Not Found",
            "application/json",
            json!({ "error": what }).to_string(),
        )
    };
    if p == "/" || p == "/index.html" {
        return ("200 OK", "text/html; charset=utf-8", UI.to_string());
    }
    if p == "/api/frame" {
        return ("200 OK", "application/json", r.ctx.frame.to_string());
    }
    if p == "/api/threads" {
        return json_ok(threads(r.ctx));
    }
    if p == "/api/types" {
        return json_ok(types(r.ctx));
    }
    if p == "/api/search" {
        return json_ok(search(r, q.get("q").map(String::as_str).unwrap_or("")));
    }
    let Some((kind, rest)) = p.strip_prefix("/api/").and_then(|r| r.split_once('/')) else {
        return not_found("no such path");
    };
    if kind == "children" && rest == "root" {
        let ty = q.get("type").map(String::as_str);
        let k = num("limit", 200).min(1000);
        let root = r.ctx.d.root;
        return json_ok(children(r, root, ty, num("offset", 0), k));
    }
    let Some(addr) = parse_addr(rest) else {
        return not_found("bad address");
    };
    let Some(&slot) = r.ctx.g.map.get(&addr) else {
        return not_found("no such object in the graph (freed, or never seen)");
    };
    match kind {
        "object" => json_ok(object(r, slot, num("offset", 0))),
        "subtree" => match r.ctx.d.dense(r.ctx.g, slot) {
            Some(v) => json_ok(subtree(r, v)),
            None => not_found("object is newer than the last dominator tree"),
        },
        "children" => match r.ctx.d.dense(r.ctx.g, slot) {
            Some(v) => {
                let ty = q.get("type").map(String::as_str);
                let k = num("limit", 200).min(1000);
                json_ok(children(r, v, ty, num("offset", 0), k))
            }
            None => not_found("object is newer than the last dominator tree"),
        },
        _ => not_found("no such path"),
    }
}

fn brief(g: &Graph, d: &DomResult, slot: u32) -> Value {
    let n = &g.nodes[slot as usize];
    let (ret, cnt) = match d.dense(g, slot) {
        Some(v) => (Some(d.retained[v as usize]), Some(d.count[v as usize])),
        None => (None, None),
    };
    json!({
        "addr": format!("{:x}", n.addr), "type": g.type_name(n.type_id),
        "size": n.size, "retained": ret, "retained_count": cnt, "live": n.live,
    })
}

/// The value of a `str`, `int`, `float` or `bool` in the graph, short, as
/// text (`'abc'`, `42`). Only with `--show-contents`: values can hold user
/// data.
fn short_value(r: &Req<'_, '_, '_, '_>, addr: u64) -> Option<String> {
    if !r.ctx.show_contents {
        return None;
    }
    let g = r.ctx.g;
    let &slot = g.map.get(&addr)?;
    let src = r.ctx.src;
    match g.type_name(g.nodes[slot as usize].type_id) {
        "str" => r
            .sess
            .str_text(addr, 60)
            .map(|s| py_str(&s, s.chars().count() >= 60)),
        "float" => src
            .read_u64(addr + 16)
            .ok()
            .map(|b| format!("{}", f64::from_bits(b))),
        // 3.12+: lv_tag (digit count << 3 | sign), then 30-bit digits.
        ty @ ("int" | "bool") => {
            let tag = src.read_u64(addr + 16).ok()?;
            let nd = tag >> 3;
            let neg = tag & 3 == 2;
            if nd > 2 {
                return Some(format!("<int of {} bits>", nd * 30));
            }
            let mut v: u64 = 0;
            for i in 0..nd {
                v |= (src.read_u32(addr + 24 + 4 * i).ok()? as u64 & 0x3fff_ffff) << (30 * i);
            }
            if ty == "bool" {
                return Some(if v != 0 { "True" } else { "False" }.into());
            }
            Some(if neg { format!("-{v}") } else { v.to_string() })
        }
        _ => None,
    }
}

/// `s` as Python would print it (`'it\'s'`), with `…` if it was cut.
fn py_str(s: &str, cut: bool) -> String {
    let mut t = String::with_capacity(s.len() + 3);
    t.push('\'');
    for c in s.chars() {
        match c {
            '\\' => t.push_str("\\\\"),
            '\'' => t.push_str("\\'"),
            '\n' => t.push_str("\\n"),
            '\t' => t.push_str("\\t"),
            c if c.is_control() => t.push_str(&format!("\\x{:02x}", c as u32)),
            c => t.push(c),
        }
    }
    if cut {
        t.push('…');
    }
    t.push('\'');
    t
}

/// A raw label from the parser, with the dict key's value in it when the
/// edge is a dict value and contents may be shown.
fn nice_label(r: &Req<'_, '_, '_, '_>, raw: &str, key: Option<u64>) -> String {
    match key.and_then(|k| short_value(r, k)) {
        Some(v) => format!("[{v}]"),
        None => raw.to_string(),
    }
}

/// Parse `addr` and pair each dict value with its key.
fn parse_pairs(
    sess: &mut Session<'_, '_>,
    addr: u64,
    tracked: bool,
) -> Option<Vec<(u64, String, Option<u64>)>> {
    let (o, labels) = sess.parse_labeled(addr, tracked).ok()??;
    let mut out = Vec::with_capacity(o.edges.len());
    let mut key: Option<u64> = None;
    for (t, l) in o.edges.into_iter().zip(labels) {
        if l.starts_with("<key") {
            key = Some(t);
            out.push((t, l, None));
        } else {
            out.push((t, l, key.take()));
        }
    }
    Some(out)
}

/// Labels of the edges from `parent` to each of `targets`, by parsing it
/// now (small) or from the [`Labels`] cache (large).
/// `may_parse: false` (for requests the page repeats, like `subtree`) only
/// uses a parse of a large container that is already cached.
fn labels_for(
    r: &mut Req<'_, '_, '_, '_>,
    parent: u32,
    targets: &[u64],
    may_parse: bool,
) -> Vec<Option<String>> {
    let g = r.ctx.g;
    let p = &g.nodes[parent as usize];
    if targets.is_empty() || p.edges.len() > PARSE_MAX {
        return vec![None; targets.len()];
    }
    // Lists and tuples: the index, from the graph's edges (kept in order).
    if matches!(g.type_name(p.type_id), "list" | "tuple") {
        let mut at: FastMap<u32, usize> = targets
            .iter()
            .filter_map(|t| g.map.get(t).map(|&s| (s, usize::MAX)))
            .collect();
        for (i, e) in p.edges.iter().enumerate() {
            if let Some(x) = at.get_mut(e) {
                if *x == usize::MAX {
                    *x = i;
                }
            }
        }
        return targets
            .iter()
            .map(|t| {
                let i = *at.get(g.map.get(t)?)?;
                (i != usize::MAX).then(|| format!("[{i}]"))
            })
            .collect();
    }
    if p.edges.len() <= PARSE_NOW_MAX {
        let Some(pairs) = parse_pairs(r.sess, p.addr, p.tracked) else {
            return vec![None; targets.len()];
        };
        let mut m: FastMap<u64, (String, Option<u64>)> = FastMap::default();
        for (t, l, k) in pairs {
            m.entry(t).or_insert((l, k));
        }
        return targets
            .iter()
            .map(|t| m.get(t).map(|(l, k)| nice_label(r, l, *k)))
            .collect();
    }
    let stale = r.labels.parent != p.addr || g.round.saturating_sub(r.labels.round) > LABELS_TTL;
    // A target the cached parse lacks may be new: parse again, but not
    // more often than every few rounds (some targets are not edges at all).
    let missing = !stale && targets.iter().any(|t| !r.labels.map.contains_key(t));
    let old = g.round.saturating_sub(r.labels.round) >= LABELS_MIN_AGE;
    if may_parse && (stale || (missing && old)) {
        let t0 = Instant::now();
        r.ctx.src.invalidate();
        let mut m: FastMap<u64, (String, Option<u64>)> = FastMap::default();
        if let Some(pairs) = parse_pairs(r.sess, p.addr, p.tracked) {
            m.reserve(pairs.len());
            for (t, l, k) in pairs {
                m.entry(t).or_insert((l, k));
            }
        }
        if t0.elapsed() > Duration::from_millis(50) {
            eprintln!(
                "serve: labels of {:x} ({} edges) parsed in {:.0} ms",
                p.addr,
                p.edges.len(),
                t0.elapsed().as_secs_f64() * 1e3
            );
        }
        *r.labels = Labels {
            parent: p.addr,
            round: g.round,
            map: m,
        };
    }
    if r.labels.parent != p.addr {
        return vec![None; targets.len()];
    }
    let found: Vec<Option<(String, Option<u64>)>> = targets
        .iter()
        .map(|t| r.labels.map.get(t).cloned())
        .collect();
    found
        .into_iter()
        .map(|x| x.map(|(l, k)| nice_label(r, &l, k)))
        .collect()
}

/// The label `parent` holds `child` under.
fn label_in(r: &mut Req<'_, '_, '_, '_>, parent: u32, child_addr: u64) -> Option<String> {
    labels_for(r, parent, &[child_addr], true).pop().flatten()
}

/// Count and retained bytes per type name, largest first.
fn by_type(g: &Graph, d: &DomResult, slots: impl Iterator<Item = u32>, k: usize) -> Vec<Value> {
    let mut m: FastMap<u32, (u64, u64)> = FastMap::default();
    for s in slots {
        let n = &g.nodes[s as usize];
        let e = m.entry(n.type_id.0).or_default();
        e.0 += 1;
        e.1 += d
            .dense(g, s)
            .map(|v| d.retained[v as usize])
            .unwrap_or(n.size);
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_unstable_by_key(|(_, (_, b))| std::cmp::Reverse(*b));
    v.into_iter()
        .take(k)
        .map(|(t, (c, b))| {
            json!({
                "type": g.type_names.get(&t).map(String::as_str).unwrap_or("?"),
                "count": c, "retained": b,
            })
        })
        .collect()
}

fn object(r: &mut Req<'_, '_, '_, '_>, slot: u32, offset: usize) -> Value {
    let (g, d, src) = (r.ctx.g, r.ctx.d, r.ctx.src);
    src.invalidate();
    let n = &g.nodes[slot as usize];
    let ty = g.type_name(n.type_id).to_string();
    let mut out = brief(g, d, slot);
    let o = out.as_object_mut().unwrap();
    o.insert("tracked".into(), json!(n.tracked));
    o.insert(
        "refcount".into(),
        json!(src.read_u64(n.addr).ok().map(|r| r & 0xffff_ffff)),
    );
    o.insert("round".into(), json!(g.round));
    o.insert("dom_round".into(), json!(d.round));
    o.insert(
        "history".into(),
        json!(g.history.get(&slot).copied().unwrap_or_default()),
    );
    let roots: Vec<&str> = g
        .roots
        .iter()
        .filter(|r| r.0 == slot)
        .map(|r| r.2.as_str())
        .collect();
    o.insert("roots".into(), json!(roots));
    o.insert("show_contents".into(), json!(r.ctx.show_contents));

    // Value: only with --show-contents (contents can hold user data).
    if r.ctx.show_contents && matches!(ty.as_str(), "str" | "int" | "float" | "bool") {
        let v = if ty == "str" {
            r.sess.str_text(n.addr, 300)
        } else {
            short_value(r, n.addr)
        };
        o.insert("value".into(), json!(v));
    }

    // Fields, read now (small objects) or from the cached parse (large
    // containers), `offset` onwards.
    const PAGE: usize = 300;
    let total_edges = n.edges.len();
    let mut fields = Vec::new();
    if n.edges.len() <= PARSE_NOW_MAX {
        if let Some(pairs) = parse_pairs(r.sess, n.addr, n.tracked) {
            for (t, l, k) in pairs.into_iter().skip(offset).take(PAGE) {
                let mut b = match g.map.get(&t) {
                    Some(&s) => brief(g, d, s),
                    None => json!({ "addr": format!("{t:x}"), "type": "?" }),
                };
                b["label"] = json!(nice_label(r, &l, k));
                if let Some(v) = short_value(r, t) {
                    b["value"] = json!(v);
                }
                fields.push(b);
            }
        }
    } else {
        let page: Vec<u32> = n.edges.iter().skip(offset).take(PAGE).copied().collect();
        let addrs: Vec<u64> = page.iter().map(|&s| g.nodes[s as usize].addr).collect();
        let labels = labels_for(r, slot, &addrs, true);
        let seq = matches!(ty.as_str(), "list" | "tuple");
        for (i, (&s, l)) in page.iter().zip(labels).enumerate() {
            let mut b = brief(g, d, s);
            b["label"] = json!(l.or_else(|| seq.then(|| format!("[{}]", offset + i))));
            if let Some(v) = short_value(r, g.nodes[s as usize].addr) {
                b["value"] = json!(v);
            }
            fields.push(b);
        }
    }
    let o = out.as_object_mut().unwrap();
    o.insert("fields".into(), json!(fields));
    o.insert("fields_offset".into(), json!(offset));
    o.insert("fields_total".into(), json!(total_edges));
    o.insert(
        "fields_by_type".into(),
        json!(by_type(g, d, n.edges.iter().copied(), 8)),
    );

    // Referrers: a scan of the graph's edges (no reverse index is kept).
    let mut refs = Vec::new();
    let mut refs_total = 0u64;
    for (i, m) in g.nodes.iter().enumerate() {
        if m.live && m.edges.contains(&slot) {
            refs_total += 1;
            if refs.len() < 30 {
                refs.push(i as u32);
            }
        }
    }
    let mut referrers = Vec::new();
    for (k, &rs) in refs.iter().enumerate() {
        let mut b = brief(g, d, rs);
        if k < 12 {
            b["label"] = json!(label_in(r, rs, n.addr));
        }
        referrers.push(b);
    }
    let o = out.as_object_mut().unwrap();
    o.insert("referrers".into(), json!(referrers));
    o.insert("referrers_total".into(), json!(refs_total));

    // Dominator path, root first.
    if let Some(v) = d.dense(g, slot) {
        let mut chain = vec![v];
        while let Some(&p) = chain.last().map(|&c| &d.idom[c as usize]) {
            if p == NONE || p == d.root {
                break;
            }
            chain.push(p);
        }
        chain.reverse();
        let mut path = Vec::new();
        let mut prev: Option<u32> = None;
        for c in chain {
            let s = d.slot_of[c as usize];
            let mut b = brief(g, d, s);
            b["label"] = json!(match prev {
                Some(p) => label_in(r, p, g.nodes[s as usize].addr),
                None => g.roots.iter().find(|r| r.0 == s).map(|r| r.2.clone()),
            });
            path.push(b);
            prev = Some(s);
        }
        let holds = children(r, v, None, 0, 40);
        let o = out.as_object_mut().unwrap();
        o.insert("path".into(), json!(path));
        o.insert("holds".into(), holds);
    }
    out
}

/// What dense node `v` dominates, largest first (`offset`, at most `k`),
/// optionally of one type, with labels when they are direct edges of `v`.
fn children(
    r: &mut Req<'_, '_, '_, '_>,
    v: u32,
    ty: Option<&str>,
    offset: usize,
    k: usize,
) -> Value {
    let (g, d) = (r.ctx.g, r.ctx.d);
    let ty_of = |c: u32| g.type_name(g.nodes[d.slot_of[c as usize] as usize].type_id);
    let mut kids: Vec<u32> = d
        .children(v)
        .iter()
        .copied()
        .filter(|&c| ty.is_none_or(|t| ty_of(c) == t))
        .collect();
    let types = by_type(
        g,
        d,
        d.children(v).iter().map(|&c| d.slot_of[c as usize]),
        12,
    );
    let total = kids.len();
    let total_retained: u64 = kids.iter().map(|&c| d.retained[c as usize]).sum();
    kids.sort_unstable_by_key(|&c| std::cmp::Reverse(d.retained[c as usize]));
    // Spread of retained sizes (kids are sorted, largest first).
    let at = |q: f64| {
        (!kids.is_empty())
            .then(|| d.retained[kids[((kids.len() - 1) as f64 * q) as usize] as usize])
    };
    let dist =
        json!({ "max": at(0.0), "p10": at(0.1), "p50": at(0.5), "p90": at(0.9), "min": at(1.0) });
    let page: Vec<u32> = kids.iter().skip(offset).take(k).copied().collect();
    let addrs: Vec<u64> = page
        .iter()
        .map(|&c| g.nodes[d.slot_of[c as usize] as usize].addr)
        .collect();
    let labels = if v == d.root {
        vec![None; page.len()]
    } else {
        labels_for(r, d.slot_of[v as usize], &addrs, true)
    };
    let mut items = Vec::with_capacity(page.len());
    for ((&c, l), &a) in page.iter().zip(labels).zip(&addrs) {
        let mut b = brief(g, d, d.slot_of[c as usize]);
        if l.is_some() {
            b["label"] = json!(l);
        }
        if let Some(v) = short_value(r, a) {
            b["value"] = json!(v);
        }
        items.push(b);
    }
    json!({
        "total": total, "offset": offset, "total_retained": total_retained,
        "items": items, "by_type": types, "dist": dist,
    })
}

/// [`dom::layout_from`] under `v`, and when that shows few objects one by
/// one (a container of 180000 small dicts is one aggregate bubble), the
/// largest members of its aggregates as `sample` nodes under them.
fn subtree(r: &mut Req<'_, '_, '_, '_>, v: u32) -> Value {
    let (g, d) = (r.ctx.g, r.ctx.d);
    let l = dom::layout_from(g, d, r.sess, v, r.ctx.min_share * 4.0, r.ctx.max_nodes);
    let mut drift = FastMap::default();
    let nodes = l.frame(g, d, r.ctx.act, &mut drift);
    let singles = nodes.iter().filter(|n| !n.id.contains(':')).count();
    let mut aggs: Vec<(String, String, String, u64)> = nodes
        .iter()
        .filter_map(|n| {
            let (p, t) = n.id.split_once(':')?;
            Some((n.id.clone(), p.to_string(), t.to_string(), n.retained))
        })
        .collect();
    let mut out: Vec<Value> = nodes.into_iter().map(|n| json!(n)).collect();
    if singles < 12 && !aggs.is_empty() {
        aggs.sort_unstable_by_key(|a| std::cmp::Reverse(a.3));
        let room = r.ctx.max_nodes.saturating_sub(out.len());
        let per = (room / aggs.len()).clamp(4, 36);
        for (id, parent, ty, _) in aggs {
            let Some(&ps) = parse_addr(&parent).and_then(|a| g.map.get(&a)) else {
                continue;
            };
            let Some(pv) = d.dense(g, ps) else { continue };
            let mut kids: Vec<u32> = d
                .children(pv)
                .iter()
                .copied()
                .filter(|&c| g.type_name(g.nodes[d.slot_of[c as usize] as usize].type_id) == ty)
                .collect();
            if kids.len() < 2 {
                continue;
            }
            let n = per.min(kids.len());
            kids.select_nth_unstable_by_key(n - 1, |&c| std::cmp::Reverse(d.retained[c as usize]));
            kids.truncate(n);
            kids.sort_unstable_by_key(|&c| std::cmp::Reverse(d.retained[c as usize]));
            let addrs: Vec<u64> = kids
                .iter()
                .map(|&c| g.nodes[d.slot_of[c as usize] as usize].addr)
                .collect();
            let labels = labels_for(r, ps, &addrs, false);
            for ((&c, &a), l) in kids.iter().zip(&addrs).zip(labels) {
                out.push(json!({
                    "id": format!("{a:x}"), "parent": id, "label": l.unwrap_or_default(),
                    "type_name": ty, "retained": d.retained[c as usize],
                    "count": d.count[c as usize], "reread": 0, "changed": 0,
                    "added": 0, "freed": 0, "added_bytes": 0, "freed_bytes": 0,
                    "sample": true,
                }));
            }
        }
    }
    json!({ "dom_round": d.round, "round": g.round, "nodes": out })
}

/// Live objects and their own bytes per type.
fn types(ctx: &Ctx<'_>) -> Value {
    let g = ctx.g;
    let mut m: FastMap<u32, (u64, u64)> = FastMap::default();
    for n in g.nodes.iter().filter(|n| n.live) {
        let e = m.entry(n.type_id.0).or_default();
        e.0 += 1;
        e.1 += n.size;
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_unstable_by_key(|(_, (_, b))| std::cmp::Reverse(*b));
    let total: u64 = v.iter().map(|(_, (_, b))| b).sum();
    json!({
        "round": g.round, "objects": g.live, "bytes": total,
        "types": v.iter().take(60).map(|(t, (c, b))| json!({
            "type": g.type_names.get(t).map(String::as_str).unwrap_or("?"),
            "count": c, "bytes": b,
        })).collect::<Vec<_>>(),
    })
}

/// Objects by address, roots by label, types by name.
fn search(r: &mut Req<'_, '_, '_, '_>, q: &str) -> Value {
    let (g, d) = (r.ctx.g, r.ctx.d);
    let q = q.trim();
    let ql = q.to_lowercase();
    if ql.is_empty() {
        return json!({ "objects": [], "roots": [], "types": [] });
    }
    let mut objects = Vec::new();
    if let Some(&s) = parse_addr(q).and_then(|a| g.map.get(&a)) {
        if g.nodes[s as usize].live {
            objects.push(brief(g, d, s));
        }
    }
    let mut roots = Vec::new();
    for (s, _, l) in &g.roots {
        if roots.len() >= 12 {
            break;
        }
        if l.to_lowercase().contains(&ql) && g.nodes[*s as usize].live {
            let mut b = brief(g, d, *s);
            b["label"] = json!(l);
            roots.push(b);
        }
    }
    // Types: exact name first, then by bytes.
    let matching: FastMap<u32, ()> = g
        .type_names
        .iter()
        .filter(|(_, n)| n.to_lowercase().contains(&ql))
        .map(|(&t, _)| (t, ()))
        .collect();
    let mut types = Vec::new();
    if !matching.is_empty() {
        // type -> (count, bytes, its 8 largest as (retained, slot))
        type Tally = (u64, u64, Vec<(u64, u32)>);
        let mut per: FastMap<u32, Tally> = FastMap::default();
        for (i, n) in g.nodes.iter().enumerate() {
            if !n.live || !matching.contains_key(&n.type_id.0) {
                continue;
            }
            let e = per.entry(n.type_id.0).or_default();
            e.0 += 1;
            e.1 += n.size;
            let ret = d
                .dense(g, i as u32)
                .map(|v| d.retained[v as usize])
                .unwrap_or(n.size);
            // Keep the 8 largest per type.
            if e.2.len() < 8 {
                e.2.push((ret, i as u32));
                e.2.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
            } else if ret > e.2[7].0 {
                e.2[7] = (ret, i as u32);
                e.2.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
            }
        }
        let mut v: Vec<_> = per.into_iter().collect();
        v.sort_unstable_by_key(|(t, (_, b, _))| {
            let exact = g.type_names.get(t).is_some_and(|n| n.to_lowercase() == ql);
            (!exact, std::cmp::Reverse(*b))
        });
        for (t, (c, b, top)) in v.into_iter().take(8) {
            types.push(json!({
                "type": g.type_names.get(&t).map(String::as_str).unwrap_or("?"),
                "count": c, "bytes": b,
                "largest": top.iter().map(|&(_, s)| brief(g, d, s)).collect::<Vec<_>>(),
            }));
        }
    }
    json!({ "objects": objects, "roots": roots, "types": types })
}

/// Every thread's Python stack, read now: function, file, line, and the
/// opcode byte the frame is at (a first step towards showing execution).
fn threads(ctx: &mut Ctx<'_>) -> Value {
    let Some(fo) = ctx.fo else {
        return json!({ "error": "no frame layout for this Python" });
    };
    let src = ctx.src;
    src.invalidate();
    let Ok(ts) = frames::thread_states(src, fo, ctx.runtime) else {
        return json!({ "threads": [] });
    };
    let mut out = Vec::new();
    for t in ts {
        let Ok(stack) = frames::read_stack(src, fo, t.addr, 64) else {
            continue;
        };
        let mut fs = Vec::new();
        for f in stack.frames {
            if let std::collections::hash_map::Entry::Vacant(e) = ctx.codes.entry(f.code) {
                if let Ok(c) = frames::read_code(src, fo, f.code) {
                    e.insert(c);
                }
            }
            let Some(c) = ctx.codes.get(&f.code) else {
                continue;
            };
            let line = match (&c.linetable, f.instr_offset) {
                (Some(t), Some(off)) => heapspy_alloc::linetable::line_at(t, c.firstlineno, off),
                _ => None,
            };
            let opcode = f
                .instr_offset
                .and_then(|off| src.read_u8(f.code + fo.co_code_adaptive + off as u64).ok());
            fs.push(json!({
                "function": c.qualname, "file": c.filename, "line": line,
                "offset": f.instr_offset, "opcode": opcode,
            }));
        }
        out.push(json!({ "tid": t.native_thread_id, "frames": fs }));
    }
    json!({ "threads": out })
}
