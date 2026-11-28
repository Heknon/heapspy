//! `--serve`: a small HTTP server for the interactive live view.
//!
//! It runs on the watch loop's own thread, between rounds (the loop waits
//! for the next round by serving requests), so it reads the graph without
//! locks and never sees one half patched. A request waits at most one
//! round. Endpoints (all JSON but `/`):
//!
//! | path | what |
//! |---|---|
//! | `/` | the page (`ui.html`) |
//! | `/api/frame` | the latest round: stats and the top of the dominator tree, with what changed under each node |
//! | `/api/subtree/<addr>` | the same for the dominator subtree under one object (zoom in) |
//! | `/api/object/<addr>` | one object: fields with labels (read now), referrers, dominator path, what it holds, history |
//! | `/api/children/<addr>?type=T` | the objects `addr` dominates, largest first, optionally of one type |
//! | `/api/threads` | every thread's Python stack, innermost first, with the line and opcode it is at |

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

pub struct Server {
    listener: TcpListener,
    pub requests: u64,
    pub busy: Duration,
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
                    let _ = handle(stream, sess, ctx);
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

fn handle(mut s: TcpStream, sess: &mut Session<'_, '_>, ctx: &mut Ctx<'_>) -> Result<()> {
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
    let (status, ctype, body) = route(&path, sess, ctx);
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
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

fn route(
    path: &str,
    sess: &mut Session<'_, '_>,
    ctx: &mut Ctx<'_>,
) -> (&'static str, &'static str, String) {
    let (p, query) = path.split_once('?').unwrap_or((path, ""));
    let q: BTreeMap<&str, &str> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .collect();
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
        return ("200 OK", "application/json", ctx.frame.to_string());
    }
    if p == "/api/threads" {
        return json_ok(threads(ctx));
    }
    let Some((kind, rest)) = p.strip_prefix("/api/").and_then(|r| r.split_once('/')) else {
        return not_found("no such path");
    };
    let Some(addr) = parse_addr(rest) else {
        return not_found("bad address");
    };
    let Some(&slot) = ctx.g.map.get(&addr) else {
        return not_found("no such object in the graph (freed, or never seen)");
    };
    match kind {
        "object" => json_ok(object(sess, ctx, slot)),
        "subtree" => match ctx.d.dense(ctx.g, slot) {
            Some(v) => {
                let l = dom::layout_from(ctx.g, ctx.d, sess, v, ctx.min_share * 4.0, ctx.max_nodes);
                let mut drift = FastMap::default();
                let nodes = l.frame(ctx.g, ctx.d, ctx.act, &mut drift);
                json_ok(json!({ "dom_round": ctx.d.round, "round": ctx.g.round, "nodes": nodes }))
            }
            None => not_found("object is newer than the last dominator tree"),
        },
        "children" => match ctx.d.dense(ctx.g, slot) {
            Some(v) => json_ok(children(ctx, v, q.get("type").copied(), 200)),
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

/// The label `parent` holds `child` under, by parsing `parent` now.
/// Large containers are not re-parsed for this (a million-entry dict).
fn label_in(sess: &mut Session<'_, '_>, g: &Graph, parent: u32, child_addr: u64) -> Option<String> {
    let p = &g.nodes[parent as usize];
    if p.edges.len() > 200_000 {
        if g.type_name(p.type_id) == "dict" {
            return sess
                .dict_key_for(p.addr, child_addr)
                .map(|k| format!("['{k}']"));
        }
        return None;
    }
    let (o, labels) = sess.parse_labeled(p.addr, p.tracked).ok()??;
    let i = o.edges.iter().position(|&t| t == child_addr)?;
    labels.into_iter().nth(i)
}

fn object(sess: &mut Session<'_, '_>, ctx: &mut Ctx<'_>, slot: u32) -> Value {
    let (g, d, src) = (ctx.g, ctx.d, ctx.src);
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

    // Value: only with --show-contents (contents can hold user data).
    if ctx.show_contents && matches!(ty.as_str(), "str" | "int" | "float" | "bool") {
        let v = match ty.as_str() {
            "str" => sess.str_text(n.addr, 300).map(Value::from),
            "float" => src
                .read_u64(n.addr + 16)
                .ok()
                .map(|b| json!(f64::from_bits(b))),
            "bool" | "int" => src.read_u64(n.addr + 24).ok().map(|w| json!(w as u32)),
            _ => None,
        };
        o.insert("value".into(), json!(v));
    }

    // Fields, read now.
    let mut fields = Vec::new();
    let mut total_edges = 0;
    if n.edges.len() <= 200_000 {
        if let Ok(Some((p, labels))) = sess.parse_labeled(n.addr, n.tracked) {
            total_edges = p.edges.len();
            for (t, l) in p.edges.iter().zip(labels).take(300) {
                let mut b = match g.map.get(t) {
                    Some(&s) => brief(g, d, s),
                    None => json!({ "addr": format!("{t:x}"), "type": "?" }),
                };
                b["label"] = json!(l);
                fields.push(b);
            }
        }
    } else {
        total_edges = n.edges.len();
        for &t in n.edges.iter().take(300) {
            fields.push(brief(g, d, t));
        }
    }
    o.insert("fields".into(), json!(fields));
    o.insert("fields_total".into(), json!(total_edges));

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
    let referrers: Vec<Value> = refs
        .iter()
        .enumerate()
        .map(|(k, &r)| {
            let mut b = brief(g, d, r);
            if k < 12 {
                b["label"] = json!(label_in(sess, g, r, n.addr));
            }
            b
        })
        .collect();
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
                Some(p) => label_in(sess, g, p, g.nodes[s as usize].addr),
                None => g.roots.iter().find(|r| r.0 == s).map(|r| r.2.clone()),
            });
            path.push(b);
            prev = Some(s);
        }
        o.insert("path".into(), json!(path));
        o.insert("holds".into(), children(ctx, v, None, 40));
    }
    out
}

/// What dense node `v` dominates, largest first, grouped by type too.
fn children(ctx: &Ctx<'_>, v: u32, ty: Option<&str>, k: usize) -> Value {
    let (g, d) = (ctx.g, ctx.d);
    let mut kids: Vec<u32> = d
        .children(v)
        .iter()
        .copied()
        .filter(|&c| {
            ty.is_none_or(|t| g.type_name(g.nodes[d.slot_of[c as usize] as usize].type_id) == t)
        })
        .collect();
    let mut by_type: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for &c in d.children(v) {
        let e = by_type
            .entry(
                g.type_name(g.nodes[d.slot_of[c as usize] as usize].type_id)
                    .to_string(),
            )
            .or_default();
        e.0 += 1;
        e.1 += d.retained[c as usize];
    }
    let total = kids.len();
    kids.sort_unstable_by_key(|&c| std::cmp::Reverse(d.retained[c as usize]));
    kids.truncate(k);
    let mut types: Vec<_> = by_type
        .into_iter()
        .map(|(t, (n, r))| json!({ "type": t, "count": n, "retained": r }))
        .collect();
    types.sort_by_key(|x| std::cmp::Reverse(x["retained"].as_u64().unwrap_or(0)));
    json!({
        "total": total,
        "items": kids.iter().map(|&c| brief(g, d, d.slot_of[c as usize])).collect::<Vec<_>>(),
        "by_type": types,
    })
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
